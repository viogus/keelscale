//! TS2021 outer HTTP/1.1 + TLS listener (`/health`, `/key`, `/ts2021` `Noise_IK` upgrade) and
//! inner authenticated HTTP/2 server (`/machine/register`, `/machine/map`, `/machine/ping-response`).

use std::{
    collections::BTreeSet, convert::Infallible, fs, io::Read as _, net::IpAddr, path::Path,
    sync::Arc, time::Duration,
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
    sync::{mpsc, watch},
};
use tokio_rustls::TlsAcceptor;
use ts_keys::{MachineKeyPair, MachinePrivateKey, MachinePublicKey};
use zeroize::Zeroizing;

use crate::sys::{
    PrefixedIo, ensure_safe_key_parent_fd_upg, ensure_safe_key_parent_upg,
    write_private_file_atomic,
};

pub(crate) use super::admission::ConnectionPools;
#[cfg(test)]
pub(crate) use super::admission::{EvictingStagePool, HandshakeRateLimiter, MachineSessionLimiter};
pub use super::admission::{
    HARD_MAX_SESSIONS_PER_MACHINE, MAX_ACTIVE_NOISE_SESSIONS, MAX_DYNAMIC_NOISE_SESSIONS,
    MAX_PREAUTH_HANDSHAKES, MAX_SESSIONS_PER_MACHINE, MAX_UNAUTH_H2_SESSIONS,
    MAX_UNAUTH_RPC_BODY_BYTES, MIN_STAGE_EVICT_GRACE, STATIC_RESERVED_NOISE_SESSIONS,
};
use super::{
    admission::{
        ActiveMapStreamGuard, ConnAuthTracker, StageCancelRx, StageSlotGuard, UnauthFlightReject,
    },
    metrics::{ControlMetrics, RpcEndpoint, RpcResult},
    state::{ControlState, MapReject, MapSessionGuard},
    state_helpers::{MAX_REGISTER_AUTH_KEY_BYTES, matches_external_ping_response_path},
    wire::{
        MAX_CONTROL_RPC_BODY_BYTES, WireMapRequest, WireMapResponse, WireRegisterRequest,
        WireRegisterResponse, encode_map_frame,
    },
};

const MAX_KEY_FILE_BYTES: u64 = 1024;
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_KEEPALIVE_REQUESTS: usize = 16;
const MAX_H2_STREAMS_PER_CONN: u32 = 4;
const PREAUTH_TIMEOUT: Duration = Duration::from_secs(5);
pub const POST_UPGRADE_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(50);
pub(crate) const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

type RpcBody = BoxBody<Bytes, Infallible>;

/// Load or atomically initialize the TS2021 `Noise_IK` static server `MachineKeyPair` (`0600`),
/// accepting both `privkey:<64hex>` (Headscale `noise_private.key` format) and raw `<64hex>`.
pub fn load_or_init_noise_key(path: &Path) -> Result<MachineKeyPair, String> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let abs_path = crate::sys::absolutize_checked_path(path, "Noise key path")?;
    let path = abs_path.as_path();

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            let (_resolved, dir_fd) = ensure_safe_key_parent_fd_upg(path, false)?;
            #[cfg(not(unix))]
            ensure_safe_key_parent_upg(path, false)?;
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

            #[cfg(unix)]
            let file = {
                use std::os::fd::AsFd as _;
                let name = path
                    .file_name()
                    .ok_or_else(|| format!("Noise key path {} has no file name", path.display()))?;
                crate::sys::open_regular_file_at(dir_fd.as_fd(), name)
                    .map_err(|e| format!("open Noise key {}: {e}", path.display()))?
            };
            #[cfg(not(unix))]
            let file = {
                let mut opts = fs::OpenOptions::new();
                opts.read(true);
                opts.open(path)
                    .map_err(|e| format!("open Noise key {}: {e}", path.display()))?
            };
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
                if mode & 0o7077 != 0 {
                    return Err(format!(
                        "Noise key {} has unsafe mode {:04o} (expected 0600 without special bits)",
                        path.display(),
                        mode & 0o7777
                    ));
                }
                if fd_meta.nlink() != 1 {
                    return Err(format!(
                        "Noise key {} has {} hardlinks (expected 1)",
                        path.display(),
                        fd_meta.nlink()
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
            let raw_bytes = Zeroizing::new(<[u8; 32]>::from(priv_key.clone()));
            if raw_bytes.iter().all(|&b| b == 0) {
                return Err(format!("Noise key {} cannot be all zeros", path.display()));
            }
            Ok(MachineKeyPair::from(priv_key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure_safe_key_parent_upg(path, true)?;
            let keypair = MachineKeyPair::new();
            let serialized = Zeroizing::new(format!("{}\n", keypair.private));
            write_private_file_atomic(path, serialized.as_bytes(), false)
                .map_err(|err| format!("write Noise key {}: {err}", path.display()))?;
            Ok(keypair)
        }
        Err(e) => Err(format!("stat Noise key {}: {e}", path.display())),
    }
}

#[cfg(not(unix))]
pub(crate) fn sync_parent_dir(target_path: &Path) -> Result<(), String> {
    let abs_target = crate::sys::absolutize_checked_path(target_path, "sync target path")?;
    let sync_parent = match abs_target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let dir = opts
            .open(sync_parent)
            .map_err(|e| format!("open parent dir {}: {e}", sync_parent.display()))?;
        if let Err(err) = dir.sync_all()
            && err.raw_os_error() != Some(libc::EINVAL)
        {
            return Err(format!("fsync parent dir {}: {err}", sync_parent.display()));
        }
    }
    #[cfg(not(unix))]
    if let Ok(dir) = fs::File::open(sync_parent) {
        drop(dir.sync_all());
    }
    Ok(())
}

/// Accept loop driving outer TCP (+ optional rustls TLS) connections into TS2021 HTTP/1.1 &
/// `Noise_IK` HTTP/2 sessions until `shutdown_rx` signals `true`, then draining in-flight
/// connections and background tasks up to `drain_timeout` before aborting any wedged tasks.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_accept_loop(
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    noise_keys: Arc<MachineKeyPair>,
    state: Arc<ControlState>,
    pools: ConnectionPools,
    metrics: Arc<ControlMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut bg_tasks: tokio::task::JoinSet<()>,
    drain_timeout: Duration,
) -> Result<(), String> {
    let mut conn_tasks = tokio::task::JoinSet::new();

    loop {
        while conn_tasks.try_join_next().is_some() {}
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(error = %err, "TCP accept transient error on control listener");
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };
        drop(tcp.set_nodelay(true));

        let peer_ip = peer_addr.ip();
        let Some((preauth_slot, preauth_cancel)) = pools
            .preauth_pool
            .try_acquire(peer_ip, &pools.preauth_ip_limiter)
        else {
            continue;
        };

        let tls = tls_acceptor.clone();
        let keys = Arc::clone(&noise_keys);
        let st = Arc::clone(&state);
        let conn_pools = pools.clone();
        let conn_metrics = Arc::clone(&metrics);
        let conn_shutdown = shutdown_rx.clone();

        conn_tasks.spawn(async move {
            handle_incoming_tcp(
                tcp,
                peer_ip,
                tls,
                keys,
                st,
                preauth_slot,
                preauth_cancel,
                conn_pools,
                conn_metrics,
                conn_shutdown,
            )
            .await;
        });
    }

    // Stop accepting new TCP connections immediately, then drain in-flight connection handlers
    // and background reload/auth-sync/HA/metrics tasks within the bounded `drain_timeout`.
    drop(listener);
    if !conn_tasks.is_empty() || !bg_tasks.is_empty() {
        let drain = async {
            while conn_tasks.join_next().await.is_some() {}
            while bg_tasks.join_next().await.is_some() {}
        };
        if tokio::time::timeout(drain_timeout, drain).await.is_err() {
            let remaining_conns = conn_tasks.len();
            let remaining_bg = bg_tasks.len();
            tracing::warn!(
                remaining_conns,
                remaining_bg,
                timeout_ms = drain_timeout.as_millis() as u64,
                "keel-control shutdown drain timed out; aborting remaining tasks"
            );
            conn_tasks.abort_all();
            bg_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
            while bg_tasks.join_next().await.is_some() {}
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_tcp(
    tcp: TcpStream,
    peer_ip: IpAddr,
    tls: Option<TlsAcceptor>,
    noise_keys: Arc<MachineKeyPair>,
    state: Arc<ControlState>,
    preauth_slot: StageSlotGuard,
    mut preauth_cancel: StageCancelRx,
    pools: ConnectionPools,
    metrics: Arc<ControlMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) {
    match tls {
        Some(acceptor) => {
            let tls_stream = tokio::select! {
                biased;
                () = preauth_cancel.cancelled() => return,
                res = tokio::time::timeout(PREAUTH_TIMEOUT, acceptor.accept(tcp)) => {
                    match res {
                        Ok(Ok(s)) => s,
                        _ => return,
                    }
                }
            };
            handle_outer_stream(
                tls_stream,
                peer_ip,
                noise_keys,
                state,
                preauth_slot,
                preauth_cancel,
                pools,
                metrics,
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
                preauth_slot,
                preauth_cancel,
                pools,
                metrics,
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

struct DisconnectScopeGuard(Arc<ConnAuthTracker>);

impl Drop for DisconnectScopeGuard {
    fn drop(&mut self) {
        self.0.close_on_disconnect();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_outer_stream<S>(
    stream: S,
    peer_ip: IpAddr,
    noise_keys: Arc<MachineKeyPair>,
    state: Arc<ControlState>,
    preauth_slot: StageSlotGuard,
    mut preauth_cancel: StageCancelRx,
    pools: ConnectionPools,
    metrics: Arc<ControlMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let outcome = tokio::select! {
        biased;
        () = preauth_cancel.cancelled() => None,
        res = tokio::time::timeout(
            PREAUTH_TIMEOUT,
            serve_outer_http1(stream, peer_ip, &noise_keys, &state, &metrics, &mut shutdown_rx),
        ) => Some(res),
    };

    // Release pre-auth handshake slot as soon as `/key` finishes or `Noise_IK` succeeds.
    drop(preauth_slot);

    let Some(Ok(Ok(OuterOutcome::Upgraded {
        transport,
        client_machine_key,
    }))) = outcome
    else {
        return;
    };

    let Some((unauth_slot, mut unauth_cancel)) = pools
        .unauth_h2_pool
        .try_acquire(peer_ip, &pools.unauth_h2_ip_limiter)
    else {
        return;
    };
    let (authed_cancel_tx, mut authed_cancel_rx) = watch::channel(false);
    let auth_tracker = ConnAuthTracker::new(
        peer_ip,
        client_machine_key,
        unauth_slot,
        authed_cancel_tx,
        &pools,
    );
    let _disconnect_guard = DisconnectScopeGuard(Arc::clone(&auth_tracker));

    let svc_tracker = Arc::clone(&auth_tracker);
    let svc_state = Arc::clone(&state);
    let svc_metrics = Arc::clone(&metrics);
    let svc_shutdown = shutdown_rx.clone();
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&svc_state);
        let mt = Arc::clone(&svc_metrics);
        let sd = svc_shutdown.clone();
        let tracker = Arc::clone(&svc_tracker);
        async move {
            Ok::<_, Infallible>(
                handle_noise_h2_request(req, client_machine_key, st, mt, sd, tracker).await,
            )
        }
    });

    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .max_concurrent_streams(MAX_H2_STREAMS_PER_CONN)
        .max_frame_size(65_536)
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535)
        .keep_alive_interval(Some(Duration::from_secs(45)))
        .keep_alive_timeout(Duration::from_secs(20));

    let conn_fut = builder.serve_connection(TokioIo::new(*transport), service);
    tokio::pin!(conn_fut);
    let auth_deadline = tokio::time::sleep(POST_UPGRADE_AUTH_TIMEOUT);
    tokio::pin!(auth_deadline);
    let mut auth_checked = false;
    let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut graceful_initiated = false;

    loop {
        tokio::select! {
            _ = &mut conn_fut => break,
            _ = async {
                unauth_cancel.cancelled().await;
                if auth_tracker.is_authed() {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::debug!(%peer_ip, "evicted unauthenticated post-101 Noise HTTP/2 session under pool pressure");
                break;
            }
            _ = async {
                while !*authed_cancel_rx.borrow() {
                    if authed_cancel_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                tracing::debug!(%peer_ip, %client_machine_key, "closed Noise HTTP/2 session on machine eviction or repeated auth failure");
                break;
            }
            () = &mut auth_deadline, if !auth_checked && !auth_tracker.is_authed() => {
                auth_checked = true;
                if !auth_tracker.is_authed() {
                    tracing::debug!(%peer_ip, "closing unauthenticated post-101 Noise HTTP/2 session after deadline");
                    break;
                }
            }
            _ = idle_tick.tick() => {
                if auth_tracker.is_streamless_idle(Duration::from_secs(60)) {
                    tracing::debug!(%peer_ip, %client_machine_key, "closing idle streamless authenticated Noise HTTP/2 session");
                    break;
                }
            }
            _ = async {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            }, if !graceful_initiated => {
                graceful_initiated = true;
                conn_fut.as_mut().graceful_shutdown();
            }
        }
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

    let method = req.method.ok_or(OuterH1ParseError::Malformed)?.to_string();
    let raw_target = req.path.ok_or(OuterH1ParseError::Malformed)?;
    let origin_target =
        normalize_h1_request_target(raw_target).ok_or(OuterH1ParseError::Malformed)?;
    let (path, query) = match origin_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (origin_target.to_string(), None),
    };
    if !path.starts_with('/') {
        return Err(OuterH1ParseError::Malformed);
    }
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
    peer_ip: IpAddr,
    noise_keys: &MachineKeyPair,
    state: &ControlState,
    metrics: &ControlMetrics,
    shutdown_rx: &mut watch::Receiver<bool>,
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
                    let n = if served > 0 && buf.is_empty() {
                        if *shutdown_rx.borrow() {
                            return Ok(OuterOutcome::Closed);
                        }
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    return Ok(OuterOutcome::Closed);
                                }
                                continue;
                            }
                            res = stream.read(&mut tmp[..cap]) => res?,
                        }
                    } else {
                        stream.read(&mut tmp[..cap]).await?
                    };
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
            if path == "/ts2021" {
                metrics.record_noise_handshake(false);
            } else if path == "/health" {
                metrics.record_rpc(RpcEndpoint::Health, RpcResult::Rejected);
            } else if path == "/key" {
                metrics.record_rpc(RpcEndpoint::Key, RpcResult::Rejected);
            } else if matches_external_ping_response_path(path, state.external_base_url()) {
                metrics.record_rpc(RpcEndpoint::PingResponse, RpcResult::Rejected);
            }
            write_h1_simple(&mut stream, "400 Bad Request", "text/plain", b"", true).await?;
            return Ok(OuterOutcome::Closed);
        }

        if path == "/ts2021" {
            if is_http10 || !matches!(method.as_str(), "POST" | "GET") || !is_ts2021_upgrade {
                metrics.record_noise_handshake(false);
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
                        metrics.record_noise_handshake(false);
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
                            metrics.record_noise_handshake(true);
                            let upgraded = PrefixedIo::new(stream, Bytes::new());
                            let client_mk = ok.0.client_machine_key;
                            return Ok(OuterOutcome::Upgraded {
                                transport: Box::new(ok.0.into_transport(upgraded)),
                                client_machine_key: client_mk,
                            });
                        }
                        Err(_) => {
                            metrics.record_noise_handshake(false);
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
                    struct RawHandshakeCancelGuard<'a> {
                        metrics: &'a ControlMetrics,
                        armed: bool,
                    }
                    impl Drop for RawHandshakeCancelGuard<'_> {
                        fn drop(&mut self) {
                            if self.armed {
                                self.metrics.record_noise_handshake(false);
                            }
                        }
                    }
                    let mut hs_guard = RawHandshakeCancelGuard {
                        metrics,
                        armed: true,
                    };
                    stream
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n",
                        )
                        .await?;
                    stream.flush().await?;
                    let mut upgraded = PrefixedIo::new(stream, leftover);
                    let mut init_raw = [0u8; ts_control::noise::INITIATION_WIRE_LEN];
                    if let Err(err) = upgraded.read_exact(&mut init_raw).await {
                        hs_guard.armed = false;
                        metrics.record_noise_handshake(false);
                        return Err(err);
                    }
                    match ts_control::noise::Handshake::accept_raw(&noise_keys.private, &init_raw) {
                        Ok((acc, resp_51)) => {
                            upgraded.write_all(&resp_51).await?;
                            upgraded.flush().await?;
                            hs_guard.armed = false;
                            metrics.record_noise_handshake(true);
                            let client_mk = acc.client_machine_key;
                            return Ok(OuterOutcome::Upgraded {
                                transport: Box::new(acc.into_transport(upgraded)),
                                client_machine_key: client_mk,
                            });
                        }
                        Err(_) => {
                            hs_guard.armed = false;
                            metrics.record_noise_handshake(false);
                            return Ok(OuterOutcome::Closed);
                        }
                    }
                }
            }
        }

        buf.drain(..header_end);
        served += 1;
        let force_close =
            close_requested || served >= MAX_KEEPALIVE_REQUESTS || *shutdown_rx.borrow();
        let head_only = method == "HEAD";

        match (method.as_str(), path) {
            ("GET" | "HEAD", "/health") => {
                let (status, payload, rpc_res): (&str, &[u8], RpcResult) =
                    if !state.is_persist_healthy() {
                        (
                            "503 Service Unavailable",
                            b"{\"status\":\"fail\",\"reason\":\"state_persistence_failed\"}\n",
                            RpcResult::Error,
                        )
                    } else if !state.is_auth_keys_healthy() {
                        (
                            "503 Service Unavailable",
                            b"{\"status\":\"fail\",\"reason\":\"authorized_keys_sync_failed\"}\n",
                            RpcResult::Error,
                        )
                    } else {
                        ("200 OK", b"{\"status\":\"pass\"}\n", RpcResult::Ok)
                    };
                metrics.record_rpc(RpcEndpoint::Health, rpc_res);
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
                metrics.record_rpc(RpcEndpoint::Key, RpcResult::Ok);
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
            ("HEAD" | "GET" | "POST", p)
                if matches_external_ping_response_path(p, state.external_base_url()) =>
            {
                let accepted = query
                    .and_then(|q| extract_query_param(q, "id"))
                    .is_some_and(|id| state.record_ha_pong_from_ip(id, None, Some(peer_ip)));
                metrics.record_rpc(
                    RpcEndpoint::PingResponse,
                    if accepted {
                        RpcResult::Ok
                    } else {
                        RpcResult::Rejected
                    },
                );
                if accepted {
                    write_h1_response(&mut stream, "200 OK", "text/plain", b"", true, force_close)
                        .await?;
                } else {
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

fn encode_register_http_response(reg_resp: &WireRegisterResponse) -> Response<RpcBody> {
    match serde_json::to_vec(reg_resp) {
        Ok(json) => json_response(StatusCode::OK, Bytes::from(json)),
        Err(_) => text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode RegisterResponse",
        ),
    }
}

fn map_reject_http_response(rej: MapReject) -> Response<RpcBody> {
    match rej {
        MapReject::Unauthorized => text_response(StatusCode::UNAUTHORIZED, "unauthorized node"),
        MapReject::BadRequest => text_response(StatusCode::BAD_REQUEST, "missing NodeKey"),
        MapReject::TooManyStreams => text_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent map streams for node",
        ),
        MapReject::RateLimited => text_response(
            StatusCode::TOO_MANY_REQUESTS,
            "per-node map update rate limit exceeded",
        ),
        MapReject::PersistFailed => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "control plane state persistence failed",
        ),
    }
}

fn map_reject_rpc_result(rej: MapReject) -> RpcResult {
    match rej {
        MapReject::TooManyStreams | MapReject::RateLimited => RpcResult::RateLimited,
        MapReject::PersistFailed => RpcResult::Error,
        MapReject::Unauthorized | MapReject::BadRequest => RpcResult::Rejected,
    }
}

async fn handle_noise_h2_request(
    req: Request<Incoming>,
    client_machine_key: MachinePublicKey,
    state: Arc<ControlState>,
    metrics: Arc<ControlMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    auth_tracker: Arc<ConnAuthTracker>,
) -> Response<RpcBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToOwned::to_owned);

    match (&method, path.as_str()) {
        (&Method::HEAD | &Method::GET | &Method::POST, p)
            if p == "/machine/ping-response"
                || matches_external_ping_response_path(p, state.external_base_url()) =>
        {
            let Ok(mut ticket) = auth_tracker.begin_rpc(false) else {
                metrics.record_rpc(RpcEndpoint::PingResponse, RpcResult::RateLimited);
                return empty_response(StatusCode::TOO_MANY_REQUESTS);
            };
            let Ok(collected_res) = tokio::time::timeout(
                Duration::from_secs(5),
                Limited::new(req.into_body(), 0).collect(),
            )
            .await
            else {
                auth_tracker.record_body_timeout();
                metrics.record_rpc(RpcEndpoint::PingResponse, RpcResult::Rejected);
                return text_response(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
            };
            let Ok(collected) = collected_res else {
                auth_tracker.record_authed_preflight_reject(Duration::ZERO);
                metrics.record_rpc(RpcEndpoint::PingResponse, RpcResult::Rejected);
                return text_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "ping-response body must be empty",
                );
            };
            if !collected.to_bytes().is_empty() {
                auth_tracker.record_authed_preflight_reject(Duration::ZERO);
                metrics.record_rpc(RpcEndpoint::PingResponse, RpcResult::Rejected);
                return text_response(StatusCode::BAD_REQUEST, "ping-response body must be empty");
            }
            let mut matched = false;
            if let Some(ref q) = query
                && let Some(id) = extract_query_param(q, "id")
                && let Some(tier) = state.can_accept_ha_pong(id, Some(client_machine_key))
                && auth_tracker.check_rpc_tier(tier)
                && let Some(reservation) = auth_tracker.try_reserve(tier)
                && state.record_ha_pong(id, Some(client_machine_key))
                && auth_tracker.commit(reservation)
            {
                ticket.mark_succeeded();
                matched = true;
            }
            if !matched {
                auth_tracker.record_authed_preflight_reject(Duration::ZERO);
            }
            metrics.record_rpc(
                RpcEndpoint::PingResponse,
                if matched {
                    RpcResult::Ok
                } else {
                    RpcResult::Rejected
                },
            );
            empty_response(StatusCode::OK)
        }
        (&Method::POST, "/machine/register") => {
            let mut ticket = match auth_tracker.begin_rpc(true) {
                Ok(t) => t,
                Err(UnauthFlightReject::BusyOrClosed) => {
                    metrics.record_rpc(RpcEndpoint::Register, RpcResult::RateLimited);
                    return text_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        "concurrent unauthenticated control RPC not permitted",
                    );
                }
                Err(UnauthFlightReject::BodyBudgetExhausted) => {
                    metrics.record_rpc(RpcEndpoint::Register, RpcResult::Error);
                    return text_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "unauthenticated request body budget exhausted",
                    );
                }
            };
            let (body_cap, body_timeout) = if auth_tracker.is_authed() {
                (MAX_CONTROL_RPC_BODY_BYTES, Duration::from_secs(3))
            } else {
                (MAX_UNAUTH_RPC_BODY_BYTES, Duration::from_secs(10))
            };
            let body_started = std::time::Instant::now();
            struct BodyReadCancelGuard<'a> {
                tracker: &'a crate::admission::ConnAuthTracker,
                started: std::time::Instant,
                armed: bool,
            }
            impl Drop for BodyReadCancelGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        let elapsed = self.started.elapsed();
                        self.tracker.record_authed_body_dwell(elapsed);
                        self.tracker.record_body_read_failure(elapsed);
                    }
                }
            }
            let mut body_cancel_guard = BodyReadCancelGuard {
                tracker: &auth_tracker,
                started: body_started,
                armed: auth_tracker.is_authed(),
            };
            let collected_res_opt = tokio::time::timeout(
                body_timeout,
                Limited::new(req.into_body(), body_cap).collect(),
            )
            .await;
            body_cancel_guard.armed = false;
            let Ok(collected_res) = collected_res_opt else {
                auth_tracker.record_authed_body_dwell(body_started.elapsed());
                auth_tracker.record_body_timeout();
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::Rejected);
                return text_response(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
            };
            let Ok(collected) = collected_res else {
                let body_elapsed = body_started.elapsed();
                auth_tracker.record_authed_body_dwell(body_elapsed);
                auth_tracker.record_body_read_failure(body_elapsed);
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::Rejected);
                return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            };
            let body_bytes = collected.to_bytes();
            let body_elapsed = body_started.elapsed();
            auth_tracker.record_authed_body_dwell(body_elapsed);
            let Ok(reg_req) = serde_json::from_slice::<WireRegisterRequest>(&body_bytes) else {
                auth_tracker.record_body_read_failure(body_elapsed);
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::Rejected);
                return text_response(StatusCode::BAD_REQUEST, "invalid RegisterRequest JSON");
            };
            drop(body_bytes);
            ticket.release_body_permit();
            if reg_req
                .auth
                .as_ref()
                .is_some_and(|a| a.auth_key.trim().len() > MAX_REGISTER_AUTH_KEY_BYTES)
            {
                auth_tracker.record_authed_preflight_reject(body_elapsed);
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::Rejected);
                return text_response(
                    StatusCode::BAD_REQUEST,
                    "RegisterRequest auth key exceeds maximum length",
                );
            }
            if !state.try_acquire_register_quota(client_machine_key, &reg_req) {
                auth_tracker.record_authed_preflight_reject(body_elapsed);
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::RateLimited);
                return text_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "per-machine register rate limit exceeded",
                );
            }
            let tier = match state.preflight_register(client_machine_key, &reg_req) {
                Ok(t) => t,
                Err(early_resp) => {
                    auth_tracker.record_authed_preflight_reject(body_elapsed);
                    metrics.record_rpc(RpcEndpoint::Register, RpcResult::Rejected);
                    return encode_register_http_response(&early_resp);
                }
            };
            if !auth_tracker.check_rpc_tier(tier) {
                auth_tracker.record_authed_preflight_reject(body_elapsed);
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::Rejected);
                return text_response(
                    StatusCode::FORBIDDEN,
                    "cross-tier dynamic RPC on static-authenticated connection not permitted",
                );
            }
            let Some(reservation) = auth_tracker.try_reserve(tier) else {
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::Error);
                return text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authenticated session capacity reached",
                );
            };
            let (reg_resp, _) = state
                .handle_register_prechecked_async(client_machine_key, reg_req)
                .await;
            if reg_resp.machine_authorized
                && !reg_resp.node_key_expired
                && reg_resp.error.is_empty()
            {
                if !auth_tracker.commit(reservation) {
                    metrics.record_rpc(RpcEndpoint::Register, RpcResult::Error);
                    return text_response(StatusCode::SERVICE_UNAVAILABLE, "connection closed");
                }
                ticket.mark_succeeded();
                metrics.record_rpc(RpcEndpoint::Register, RpcResult::Ok);
            } else {
                let outcome = crate::state::classify_register_error(&reg_resp.error);
                if outcome != RpcResult::Error {
                    auth_tracker.record_authed_preflight_reject(body_elapsed);
                }
                metrics.record_rpc(RpcEndpoint::Register, outcome);
            }
            encode_register_http_response(&reg_resp)
        }
        (&Method::POST, "/machine/map") => {
            let mut ticket = match auth_tracker.begin_rpc(true) {
                Ok(t) => t,
                Err(UnauthFlightReject::BusyOrClosed) => {
                    metrics.record_rpc(RpcEndpoint::MapPoll, RpcResult::RateLimited);
                    return text_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        "concurrent unauthenticated control RPC not permitted",
                    );
                }
                Err(UnauthFlightReject::BodyBudgetExhausted) => {
                    metrics.record_rpc(RpcEndpoint::MapPoll, RpcResult::Error);
                    return text_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "unauthenticated request body budget exhausted",
                    );
                }
            };
            let (body_cap, body_timeout) = if auth_tracker.is_authed() {
                (MAX_CONTROL_RPC_BODY_BYTES, Duration::from_secs(3))
            } else {
                (MAX_UNAUTH_RPC_BODY_BYTES, Duration::from_secs(10))
            };
            let body_started = std::time::Instant::now();
            struct BodyReadCancelGuard<'a> {
                tracker: &'a crate::admission::ConnAuthTracker,
                started: std::time::Instant,
                armed: bool,
            }
            impl Drop for BodyReadCancelGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        let elapsed = self.started.elapsed();
                        self.tracker.record_authed_body_dwell(elapsed);
                        self.tracker.record_body_read_failure(elapsed);
                    }
                }
            }
            let mut body_cancel_guard = BodyReadCancelGuard {
                tracker: &auth_tracker,
                started: body_started,
                armed: auth_tracker.is_authed(),
            };
            let collected_res_opt = tokio::time::timeout(
                body_timeout,
                Limited::new(req.into_body(), body_cap).collect(),
            )
            .await;
            body_cancel_guard.armed = false;
            let Ok(collected_res) = collected_res_opt else {
                auth_tracker.record_authed_body_dwell(body_started.elapsed());
                auth_tracker.record_body_timeout();
                metrics.record_rpc(RpcEndpoint::MapPoll, RpcResult::Rejected);
                return text_response(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
            };
            let Ok(collected) = collected_res else {
                let body_elapsed = body_started.elapsed();
                auth_tracker.record_authed_body_dwell(body_elapsed);
                auth_tracker.record_body_read_failure(body_elapsed);
                metrics.record_rpc(RpcEndpoint::MapPoll, RpcResult::Rejected);
                return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            };
            let body_bytes = collected.to_bytes();
            let body_elapsed = body_started.elapsed();
            auth_tracker.record_authed_body_dwell(body_elapsed);
            let Ok(map_req) = serde_json::from_slice::<WireMapRequest>(&body_bytes) else {
                auth_tracker.record_body_read_failure(body_elapsed);
                metrics.record_rpc(RpcEndpoint::MapPoll, RpcResult::Rejected);
                return text_response(StatusCode::BAD_REQUEST, "invalid MapRequest JSON");
            };
            drop(body_bytes);
            ticket.release_body_permit();
            let map_ep = if map_req.stream {
                RpcEndpoint::MapStream
            } else {
                RpcEndpoint::MapPoll
            };
            let tier = match state.preflight_map(client_machine_key, &map_req) {
                Ok(t) => t,
                Err(rej) => {
                    auth_tracker.record_authed_preflight_reject(body_elapsed);
                    metrics.record_rpc(map_ep, map_reject_rpc_result(rej));
                    return map_reject_http_response(rej);
                }
            };
            if !auth_tracker.check_rpc_tier(tier) {
                auth_tracker.record_authed_preflight_reject(body_elapsed);
                metrics.record_rpc(map_ep, RpcResult::Rejected);
                return text_response(
                    StatusCode::FORBIDDEN,
                    "cross-tier dynamic RPC on static-authenticated connection not permitted",
                );
            }
            let Some(reservation) = auth_tracker.try_reserve(tier) else {
                metrics.record_rpc(map_ep, RpcResult::Error);
                return text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authenticated session capacity reached",
                );
            };
            let compress_zstd = map_req.compress.eq_ignore_ascii_case("zstd");
            let omit_peers = map_req.omit_peers;
            let read_only = map_req.read_only;
            let keep_alive = map_req.keep_alive;

            if !map_req.stream {
                let req_node_key = map_req.node_key;
                let node_id = match state
                    .apply_map_update_async(client_machine_key, map_req)
                    .await
                {
                    Ok(id) => id,
                    Err(rej) => {
                        auth_tracker.record_authed_preflight_reject(body_elapsed);
                        metrics.record_rpc(map_ep, map_reject_rpc_result(rej));
                        return map_reject_http_response(rej);
                    }
                };
                if !auth_tracker.commit(reservation) {
                    metrics.record_rpc(map_ep, RpcResult::Error);
                    return text_response(StatusCode::SERVICE_UNAVAILABLE, "connection closed");
                }
                ticket.mark_succeeded();
                if omit_peers && read_only != Some(true) {
                    metrics.record_rpc(map_ep, RpcResult::Ok);
                    return empty_response(StatusCode::OK);
                }
                let Some(expected_node_key) = req_node_key else {
                    metrics.record_rpc(map_ep, RpcResult::Rejected);
                    return text_response(StatusCode::BAD_REQUEST, "missing node_key");
                };
                let mut seen = BTreeSet::new();
                let Some(resp) = state.build_map_response_for_identity(
                    node_id,
                    expected_node_key,
                    client_machine_key,
                    &mut seen,
                ) else {
                    metrics.record_rpc(map_ep, RpcResult::Rejected);
                    return text_response(StatusCode::UNAUTHORIZED, "node expired");
                };
                return match encode_map_frame_async(resp, compress_zstd).await {
                    Ok(frame) => {
                        metrics.record_rpc(map_ep, RpcResult::Ok);
                        octet_response_with_drain_watchdog(
                            StatusCode::OK,
                            frame,
                            Arc::clone(&auth_tracker),
                        )
                    }
                    Err(_) => {
                        metrics.record_rpc(map_ep, RpcResult::Error);
                        text_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "failed to encode MapResponse",
                        )
                    }
                };
            }

            let (session_guard, ping_rx, rev_rx) = match state
                .open_map_session_async(client_machine_key, map_req)
                .await
            {
                Ok(ok) => ok,
                Err(rej) => {
                    auth_tracker.record_authed_preflight_reject(body_elapsed);
                    metrics.record_rpc(map_ep, map_reject_rpc_result(rej));
                    return map_reject_http_response(rej);
                }
            };
            if !auth_tracker.commit(reservation) {
                drop(session_guard);
                metrics.record_rpc(map_ep, RpcResult::Error);
                return text_response(StatusCode::SERVICE_UNAVAILABLE, "connection closed");
            }
            ticket.mark_succeeded();
            metrics.record_rpc(map_ep, RpcResult::Ok);
            let active_stream_guard = auth_tracker.enter_map_stream();

            let stream_body = build_map_stream_body(
                Arc::clone(&state),
                session_guard,
                ping_rx,
                rev_rx,
                shutdown_rx,
                compress_zstd,
                keep_alive,
                Arc::clone(&auth_tracker),
                active_stream_guard,
            );
            let mut resp = Response::new(stream_body);
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/octet-stream"),
            );
            resp
        }
        _ => {
            let Ok(_ticket) = auth_tracker.begin_rpc(false) else {
                return empty_response(StatusCode::TOO_MANY_REQUESTS);
            };
            auth_tracker.record_authed_preflight_reject(Duration::ZERO);
            text_response(StatusCode::NOT_FOUND, "not found")
        }
    }
}

fn compression_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static COMPRESSION_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    COMPRESSION_SEM.get_or_init(|| {
        let hw = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4);
        Arc::new(tokio::sync::Semaphore::new(hw.clamp(2, 16)))
    })
}

pub(crate) fn should_offload_map_frame_compression(
    resp: &WireMapResponse,
    compress_zstd: bool,
) -> bool {
    compress_zstd
        && (resp.peers.as_ref().is_some_and(|p| p.len() >= 16)
            || resp.peers_changed.as_ref().is_some_and(|p| p.len() >= 16))
}

async fn encode_map_frame_async(
    resp: WireMapResponse,
    compress_zstd: bool,
) -> Result<Bytes, String> {
    if should_offload_map_frame_compression(&resp, compress_zstd) {
        let permit = Arc::clone(compression_semaphore())
            .acquire_owned()
            .await
            .map_err(|_| "map frame compression semaphore closed".to_string())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            encode_map_frame(&resp, true)
        })
        .await
        .map_err(|e| format!("map frame encoder worker failed: {e}"))?
    } else {
        encode_map_frame(&resp, compress_zstd)
    }
}

struct MapStreamCtx {
    state: Arc<ControlState>,
    guard: MapSessionGuard,
    ping_rx: mpsc::Receiver<String>,
    rev_rx: watch::Receiver<u64>,
    cancel_rx: watch::Receiver<bool>,
    shutdown_rx: watch::Receiver<bool>,
    keepalive: tokio::time::Interval,
    want_keepalive: bool,
    compress_zstd: bool,
    cursor: crate::state::MapStreamCursor,
    pending_frame: Bytes,
    drain_progress: Arc<std::sync::atomic::AtomicU64>,
    drain_active: Arc<std::sync::atomic::AtomicBool>,
    drain_notify: Arc<tokio::sync::Notify>,
    _active_stream_guard: ActiveMapStreamGuard,
}

const H2_FRAME_CHUNK_BYTES: usize = 16 * 1024;
const H2_DRAIN_STALL_TIMEOUT: Duration = Duration::from_secs(15);
const MAP_CANCEL_REAP_TIMEOUT: Duration = Duration::from_secs(3);
const MAP_DRAIN_CHECK_INTERVAL: Duration = Duration::from_secs(3);

/// Merged external guardian for streaming `/machine/map` responses (`RES-05` + `[M-10]`):
/// - Sleeps at **0 timer wakeups/sec** on `cancel_watch`, `shutdown_rx`, and `drain_notify` while
///   no yielded chunk is awaiting HTTP/2 flow-control consumption (`!active`).
/// - Switches to `drain_check_interval` stall checks (`15s` `H2_DRAIN_STALL_TIMEOUT`) only while a
///   chunk is actively draining (`active == true`).
/// - Always runs **outside** `StreamBody::poll_frame` so an attacker stalling HTTP/2 stream
///   `WINDOW_SIZE = 0` after cancellation (`SIGHUP` revocation, expiry, rotation, HA ping overflow)
///   is still reaped via `force_close_conn()` after `cancel_reap_delay` (`3s`).
#[allow(clippy::too_many_arguments)]
fn spawn_map_stream_guardian(
    tracker: Arc<ConnAuthTracker>,
    mut cancel_watch: watch::Receiver<bool>,
    dropped_flag: Arc<std::sync::atomic::AtomicBool>,
    mut shutdown_rx: watch::Receiver<bool>,
    progress: Arc<std::sync::atomic::AtomicU64>,
    active: Arc<std::sync::atomic::AtomicBool>,
    drain_notify: Arc<tokio::sync::Notify>,
    done: Arc<std::sync::atomic::AtomicBool>,
    cancel_reap_delay: Duration,
    drain_check_interval: Duration,
    stall_timeout: Duration,
    #[cfg(test)] loop_ticks: Option<Arc<std::sync::atomic::AtomicUsize>>,
) {
    tokio::spawn(async move {
        let mut last_seen = progress.load(std::sync::atomic::Ordering::Acquire);
        let mut stall_since: Option<tokio::time::Instant> = None;
        loop {
            #[cfg(test)]
            if let Some(ref counter) = loop_ticks {
                counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
            if dropped_flag.load(std::sync::atomic::Ordering::Acquire)
                || done.load(std::sync::atomic::Ordering::Acquire)
                || *shutdown_rx.borrow()
            {
                return;
            }
            if *cancel_watch.borrow() {
                break;
            }

            let notified = drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if !active.load(std::sync::atomic::Ordering::Acquire) {
                stall_since = None;
                tokio::select! {
                    res = cancel_watch.changed() => {
                        if res.is_err() && !*cancel_watch.borrow() {
                            return;
                        }
                    }
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    () = &mut notified => {}
                }
                continue;
            }

            if stall_since.is_none() {
                last_seen = progress.load(std::sync::atomic::Ordering::Acquire);
                stall_since = Some(tokio::time::Instant::now());
            }
            tokio::select! {
                res = cancel_watch.changed() => {
                    if res.is_err() && !*cancel_watch.borrow() {
                        return;
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                () = tokio::time::sleep(drain_check_interval) => {
                    if dropped_flag.load(std::sync::atomic::Ordering::Acquire)
                        || done.load(std::sync::atomic::Ordering::Acquire)
                    {
                        return;
                    }
                    let cur = progress.load(std::sync::atomic::Ordering::Acquire);
                    if !active.load(std::sync::atomic::Ordering::Acquire) {
                        stall_since = None;
                    } else if cur != last_seen {
                        last_seen = cur;
                        stall_since = Some(tokio::time::Instant::now());
                    } else if stall_since.is_some_and(|t| t.elapsed() >= stall_timeout) {
                        tracker.force_close_conn();
                        return;
                    }
                }
            }
        }

        tokio::time::sleep(cancel_reap_delay).await;
        if !dropped_flag.load(std::sync::atomic::Ordering::Acquire) {
            tracker.force_close_conn();
        }
    });
}

fn spawn_drain_watchdog(
    tracker: Arc<ConnAuthTracker>,
    progress: Arc<std::sync::atomic::AtomicU64>,
    active: Arc<std::sync::atomic::AtomicBool>,
    done: Arc<std::sync::atomic::AtomicBool>,
) {
    tokio::spawn(async move {
        let mut last_seen = progress.load(std::sync::atomic::Ordering::Acquire);
        let mut stall_since = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if done.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let cur = progress.load(std::sync::atomic::Ordering::Acquire);
            if !active.load(std::sync::atomic::Ordering::Acquire) || cur != last_seen {
                last_seen = cur;
                stall_since = tokio::time::Instant::now();
            } else if stall_since.elapsed() >= H2_DRAIN_STALL_TIMEOUT {
                tracker.force_close_conn();
                return;
            }
        }
    });
}

struct DoneFlagGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for DoneFlagGuard {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

fn chunk_frame(
    pending: &mut Bytes,
    active: &std::sync::atomic::AtomicBool,
    progress: &std::sync::atomic::AtomicU64,
) -> Bytes {
    let take = pending.len().min(H2_FRAME_CHUNK_BYTES);
    let chunk = pending.split_to(take);
    progress.fetch_add(1, std::sync::atomic::Ordering::Release);
    // Keep the drain watchdog active until the stream is polled again after Hyper consumes the
    // yielded chunk (`[L-03]`).
    active.store(true, std::sync::atomic::Ordering::Release);
    chunk
}

fn chunk_map_frame(
    pending: &mut Bytes,
    active: &std::sync::atomic::AtomicBool,
    progress: &std::sync::atomic::AtomicU64,
    drain_notify: &tokio::sync::Notify,
) -> Bytes {
    let take = pending.len().min(H2_FRAME_CHUNK_BYTES);
    let chunk = pending.split_to(take);
    progress.fetch_add(1, std::sync::atomic::Ordering::Release);
    if !active.swap(true, std::sync::atomic::Ordering::AcqRel) {
        drain_notify.notify_one();
    }
    chunk
}

#[allow(clippy::too_many_arguments)]
fn build_map_stream_body(
    state: Arc<ControlState>,
    guard: MapSessionGuard,
    ping_rx: mpsc::Receiver<String>,
    rev_rx: watch::Receiver<u64>,
    shutdown_rx: watch::Receiver<bool>,
    compress_zstd: bool,
    want_keepalive: bool,
    tracker: Arc<ConnAuthTracker>,
    active_stream_guard: ActiveMapStreamGuard,
) -> RpcBody {
    build_map_stream_body_inner(
        state,
        guard,
        ping_rx,
        rev_rx,
        shutdown_rx,
        compress_zstd,
        want_keepalive,
        tracker,
        active_stream_guard,
        MAP_CANCEL_REAP_TIMEOUT,
        MAP_DRAIN_CHECK_INTERVAL,
        H2_DRAIN_STALL_TIMEOUT,
        #[cfg(test)]
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_map_stream_body_for_test(
    state: Arc<ControlState>,
    guard: MapSessionGuard,
    ping_rx: mpsc::Receiver<String>,
    rev_rx: watch::Receiver<u64>,
    shutdown_rx: watch::Receiver<bool>,
    compress_zstd: bool,
    want_keepalive: bool,
    tracker: Arc<ConnAuthTracker>,
    active_stream_guard: ActiveMapStreamGuard,
    cancel_reap_delay: Duration,
    drain_check_interval: Duration,
    loop_ticks: Option<Arc<std::sync::atomic::AtomicUsize>>,
) -> RpcBody {
    build_map_stream_body_inner(
        state,
        guard,
        ping_rx,
        rev_rx,
        shutdown_rx,
        compress_zstd,
        want_keepalive,
        tracker,
        active_stream_guard,
        cancel_reap_delay,
        drain_check_interval,
        H2_DRAIN_STALL_TIMEOUT,
        loop_ticks,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_map_stream_body_with_stall_for_test(
    state: Arc<ControlState>,
    guard: MapSessionGuard,
    ping_rx: mpsc::Receiver<String>,
    rev_rx: watch::Receiver<u64>,
    shutdown_rx: watch::Receiver<bool>,
    compress_zstd: bool,
    want_keepalive: bool,
    tracker: Arc<ConnAuthTracker>,
    active_stream_guard: ActiveMapStreamGuard,
    cancel_reap_delay: Duration,
    drain_check_interval: Duration,
    stall_timeout: Duration,
    loop_ticks: Option<Arc<std::sync::atomic::AtomicUsize>>,
) -> RpcBody {
    build_map_stream_body_inner(
        state,
        guard,
        ping_rx,
        rev_rx,
        shutdown_rx,
        compress_zstd,
        want_keepalive,
        tracker,
        active_stream_guard,
        cancel_reap_delay,
        drain_check_interval,
        stall_timeout,
        loop_ticks,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_map_stream_body_inner(
    state: Arc<ControlState>,
    guard: MapSessionGuard,
    ping_rx: mpsc::Receiver<String>,
    rev_rx: watch::Receiver<u64>,
    shutdown_rx: watch::Receiver<bool>,
    compress_zstd: bool,
    want_keepalive: bool,
    tracker: Arc<ConnAuthTracker>,
    active_stream_guard: ActiveMapStreamGuard,
    cancel_reap_delay: Duration,
    drain_check_interval: Duration,
    stall_timeout: Duration,
    #[cfg(test)] loop_ticks: Option<Arc<std::sync::atomic::AtomicUsize>>,
) -> RpcBody {
    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + MAP_KEEPALIVE_INTERVAL,
        MAP_KEEPALIVE_INTERVAL,
    );
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let cancel_rx = guard.cancelled_rx();
    let dropped_flag = guard.dropped_flag();
    let drain_progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let drain_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let drain_notify = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    spawn_map_stream_guardian(
        tracker,
        cancel_rx.clone(),
        dropped_flag,
        shutdown_rx.clone(),
        Arc::clone(&drain_progress),
        Arc::clone(&drain_active),
        Arc::clone(&drain_notify),
        Arc::clone(&done),
        cancel_reap_delay,
        drain_check_interval,
        stall_timeout,
        #[cfg(test)]
        loop_ticks,
    );
    let done_guard = DoneFlagGuard(done);

    let ctx = (
        MapStreamCtx {
            state,
            guard,
            ping_rx,
            rev_rx,
            cancel_rx,
            shutdown_rx,
            keepalive,
            want_keepalive,
            compress_zstd,
            cursor: crate::state::MapStreamCursor::new(),
            pending_frame: Bytes::new(),
            drain_progress,
            drain_active,
            drain_notify,
            _active_stream_guard: active_stream_guard,
        },
        done_guard,
    );

    let frame_stream = stream::unfold(ctx, async |(mut ctx, done_guard)| {
        if !ctx.pending_frame.is_empty() {
            let chunk = chunk_map_frame(
                &mut ctx.pending_frame,
                &ctx.drain_active,
                &ctx.drain_progress,
                &ctx.drain_notify,
            );
            return Some((Ok::<_, Infallible>(Frame::data(chunk)), (ctx, done_guard)));
        }

        if !ctx.cursor.sent_initial {
            let cur_rev = *ctx.rev_rx.borrow_and_update();
            let resp = ctx
                .state
                .build_map_stream_update(&ctx.guard, cur_rev, &mut ctx.cursor)
                .ok()??;
            ctx.pending_frame = encode_map_frame_async(resp, ctx.compress_zstd).await.ok()?;
            let chunk = chunk_map_frame(
                &mut ctx.pending_frame,
                &ctx.drain_active,
                &ctx.drain_progress,
                &ctx.drain_notify,
            );
            return Some((Ok::<_, Infallible>(Frame::data(chunk)), (ctx, done_guard)));
        }

        loop {
            ctx.drain_active
                .store(false, std::sync::atomic::Ordering::Release);
            if *ctx.shutdown_rx.borrow() || *ctx.cancel_rx.borrow() {
                return None;
            }
            tokio::select! {
                _ = ctx.shutdown_rx.changed() => {
                    if *ctx.shutdown_rx.borrow() {
                        return None;
                    }
                }
                res = ctx.cancel_rx.changed() => {
                    if res.is_err() || *ctx.cancel_rx.borrow() {
                        return None;
                    }
                }
                changed = ctx.rev_rx.changed() => {
                    if changed.is_err() {
                        return None;
                    }
                    let prev_rev = ctx.cursor.last_observed_rev();
                    let cur_rev = *ctx.rev_rx.borrow_and_update();
                    if ctx.state.can_skip_single_node_rev(
                        prev_rev,
                        cur_rev,
                        &ctx.guard,
                        ctx.cursor.visible_peers(),
                    ) {
                        ctx.cursor.last_observed_rev = cur_rev;
                        continue;
                    }
                    let Some(resp) = ctx
                        .state
                        .build_map_stream_update(&ctx.guard, cur_rev, &mut ctx.cursor)
                        .ok()?
                    else {
                        continue;
                    };
                    ctx.pending_frame = encode_map_frame_async(resp, ctx.compress_zstd).await.ok()?;
                    let chunk = chunk_map_frame(
                        &mut ctx.pending_frame,
                        &ctx.drain_active,
                        &ctx.drain_progress,
                        &ctx.drain_notify,
                    );
                    return Some((Ok(Frame::data(chunk)), (ctx, done_guard)));
                }
                maybe_probe = ctx.ping_rx.recv() => {
                    let probe_id = maybe_probe?;
                    let resp = WireMapResponse::ha_ping_frame(
                        &probe_id,
                        ctx.state.external_base_url(),
                    );
                    ctx.pending_frame = encode_map_frame(&resp, ctx.compress_zstd).ok()?;
                    let chunk = chunk_map_frame(
                        &mut ctx.pending_frame,
                        &ctx.drain_active,
                        &ctx.drain_progress,
                        &ctx.drain_notify,
                    );
                    return Some((Ok(Frame::data(chunk)), (ctx, done_guard)));
                }
                _ = ctx.keepalive.tick(), if ctx.want_keepalive => {
                    ctx.pending_frame = crate::wire::encoded_keep_alive_frame(ctx.compress_zstd);
                    if ctx.pending_frame.is_empty() {
                        return None;
                    }
                    let chunk = chunk_map_frame(
                        &mut ctx.pending_frame,
                        &ctx.drain_active,
                        &ctx.drain_progress,
                        &ctx.drain_notify,
                    );
                    return Some((Ok(Frame::data(chunk)), (ctx, done_guard)));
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

fn octet_response_with_drain_watchdog(
    status: StatusCode,
    payload: Bytes,
    tracker: Arc<ConnAuthTracker>,
) -> Response<RpcBody> {
    let drain_progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let drain_active = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    spawn_drain_watchdog(
        tracker,
        Arc::clone(&drain_progress),
        Arc::clone(&drain_active),
        Arc::clone(&done),
    );
    let done_guard = DoneFlagGuard(done);
    let body_stream = stream::unfold(
        (payload, drain_progress, drain_active, done_guard),
        async |(mut pending, progress, active, done_guard)| {
            if pending.is_empty() {
                return None;
            }
            let chunk = chunk_frame(&mut pending, &active, &progress);
            Some((
                Ok::<_, Infallible>(Frame::data(chunk)),
                (pending, progress, active, done_guard),
            ))
        },
    );
    let mut resp = Response::new(StreamBody::new(body_stream).boxed());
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

fn normalize_h1_request_target(raw: &str) -> Option<&str> {
    if raw.starts_with('/') {
        return Some(raw);
    }
    let after_scheme = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))?;
    if after_scheme.is_empty() {
        return None;
    }
    let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    if authority_end == 0 {
        return None;
    }
    let rest = &after_scheme[authority_end..];
    if rest.is_empty() {
        Some("/")
    } else if rest.starts_with('/') {
        Some(rest)
    } else {
        None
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

#[cfg(test)]
mod drain_tests {
    use std::{
        fs,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::{Duration, Instant},
    };

    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpStream,
    };

    use crate::{ControlConfig, spawn_control_server_with_drain_timeout, tests::TempControlDir};

    #[tokio::test]
    async fn control_server_drains_inflight_request_and_caps_stalled_peer_on_shutdown() {
        let tmp = TempControlDir::new("shutdown_drain");
        let manifest_path = tmp.path().join("tailnet.hujson");
        fs::write(
            &manifest_path,
            r#"{ "domain": "drain.example.net", "nodes": [] }"#,
        )
        .expect("write manifest");

        let drain_cap = Duration::from_millis(150);
        let cfg = ControlConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            listen_v4_fallback: false,
            manifest_path,
            noise_key_path: tmp.path().join("noise.key"),
            state_path: None,
            tls_cert_and_key: None,
            allow_insecure_http: true,
            authorized_keys_out: None,
            derper_pid_file: None,
            public_url: None,
            metrics_listen: None,
            metrics_token_file: None,
        };
        let handle =
            spawn_control_server_with_drain_timeout(cfg, drain_cap).expect("spawn control server");

        // 1. Slowloris/stalled peer sends partial headers and never completes the request.
        let mut stalled_peer = TcpStream::connect(handle.bound_addr)
            .await
            .expect("connect stalled peer");
        stalled_peer
            .write_all(b"GET /health HTTP/1.1\r\nHost: loc")
            .await
            .expect("write partial stalled request");

        // 2. Fast in-flight peer connects and starts its request before shutdown is signalled.
        let mut fast_peer = TcpStream::connect(handle.bound_addr)
            .await
            .expect("connect fast peer");
        fast_peer
            .write_all(b"GET /health HTTP/1.1\r\n")
            .await
            .expect("write start of fast request");

        // Give the accept loop a moment to admit both sockets into its JoinSet.
        tokio::time::sleep(Duration::from_millis(25)).await;

        let shutdown_started = Instant::now();
        handle.shutdown_tx.send(true).expect("send shutdown");

        // Complete the fast in-flight request after shutdown has been initiated.
        fast_peer
            .write_all(b"Host: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("finish fast request");
        let mut resp = Vec::new();
        fast_peer
            .read_to_end(&mut resp)
            .await
            .expect("read fast response");
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(
            resp_text.starts_with("HTTP/1.1 200 OK\r\n") && resp_text.contains("\"status\":\"pass\""),
            "expected fast in-flight /health request to complete cleanly, got: {resp_text:?}"
        );

        // Server shutdown must finish promptly once the bounded drain timeout expires,
        // without waiting for PREAUTH_TIMEOUT (5s) on `stalled_peer`.
        let join_res = handle.join.await.expect("control server join");
        assert!(join_res.is_ok(), "unexpected server error: {join_res:?}");
        let elapsed = shutdown_started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_millis(500),
            "shutdown drain should cap stalled peer near {drain_cap:?}, took {elapsed:?}"
        );
        drop(stalled_peer);
    }
}
