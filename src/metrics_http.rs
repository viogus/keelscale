//! Isolated Prometheus `0.0.4` HTTP/1.1 (+ optional hot-reloading TLS) exposition listener
//! shared by `keelscaled` and `keel-derper`.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ring::{
    hmac,
    rand::{SecureRandom as _, SystemRandom},
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};
#[cfg(feature = "derper")]
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

#[cfg(feature = "derper")]
pub(crate) type OptionalTlsAcceptor = Option<TlsAcceptor>;
#[cfg(not(feature = "derper"))]
pub(crate) type OptionalTlsAcceptor = Option<core::convert::Infallible>;

/// Minimum length (in trimmed ASCII bytes) required for a `/metrics` Bearer token.
pub const MIN_METRICS_TOKEN_BYTES: usize = 16;
/// Maximum length (in trimmed ASCII bytes) accepted for a `/metrics` Bearer token.
pub const MAX_METRICS_TOKEN_BYTES: usize = 512;
/// Maximum concurrent TCP connections accepted by `--metrics-listen` before active eviction.
pub const MAX_CONCURRENT_METRICS_CONNS: usize = 16;
const MAX_METRICS_HARD_INFLIGHT: usize = MAX_CONCURRENT_METRICS_CONNS + 8;
const MAX_METRICS_CONNS_PER_IP: usize = 4;
const METRICS_BURST_PER_IP_MT: u64 = 32_000;
const METRICS_REFILL_PER_SEC: u64 = 8;
const METRICS_RATE_IDLE_TTL: Duration = Duration::from_secs(60);
const MAX_RATE_BUCKETS: usize = 4096;
const METRICS_STAGE_EVICT_GRACE: Duration = Duration::from_millis(250);
/// Maximum HTTP/1.1 request header block accepted on `--metrics-listen`.
pub const MAX_METRICS_HEADER_BYTES: usize = 4 * 1024;
const MAX_METRICS_HEADERS: usize = 32;
const METRICS_HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const METRICS_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOKEN_FILE_BYTES: u64 = 4 * 1024;

pub(crate) fn escape_prom_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

#[cfg_attr(not(feature = "derper"), allow(dead_code))]
pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Constant-time HMAC-SHA256 Bearer token verifier storing only an ephemeral CSPRNG-keyed MAC tag
/// in memory (verified via `ring::hmac::verify`'s C `CRYPTO_memcmp`).
#[derive(Clone)]
pub(crate) struct MetricsAuth {
    hmac_key: Arc<hmac::Key>,
    expected_tag: Arc<Zeroizing<[u8; 32]>>,
}

impl MetricsAuth {
    pub(crate) fn from_raw_token(raw: &str, source_label: &'static str) -> Result<Self, String> {
        let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.len() < MIN_METRICS_TOKEN_BYTES {
            return Err(format!(
                "{source_label} must contain at least {MIN_METRICS_TOKEN_BYTES} trimmed ASCII characters"
            ));
        }
        if trimmed.len() > MAX_METRICS_TOKEN_BYTES {
            return Err(format!(
                "{source_label} exceeds {MAX_METRICS_TOKEN_BYTES}-byte maximum length"
            ));
        }
        if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(format!(
                "{source_label} must contain only printable non-whitespace ASCII characters (0x21..=0x7e)"
            ));
        }
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *key_bytes)
            .map_err(|_| "CSPRNG failure while initializing metrics HMAC verifier".to_string())?;
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &*key_bytes);
        let tag = hmac::sign(&hmac_key, trimmed.as_bytes());
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(tag.as_ref());
        Ok(Self {
            hmac_key: Arc::new(hmac_key),
            expected_tag: Arc::new(arr),
        })
    }

    fn verify_headers(&self, headers: &[httparse::Header<'_>]) -> bool {
        let mut auth_count = 0usize;
        let mut candidate: &[u8] = &[];
        let mut format_ok = false;

        for h in headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("authorization"))
        {
            auth_count += 1;
            if auth_count == 1
                && let Ok(val) = std::str::from_utf8(h.value)
            {
                let trimmed = val.trim_matches([' ', '\t']);
                if let Some(rest) = trimmed
                    .get(..6)
                    .filter(|p| p.eq_ignore_ascii_case("bearer"))
                    .and_then(|_| trimmed.get(6..))
                    && rest.starts_with([' ', '\t'])
                {
                    let tok = rest.trim_start_matches([' ', '\t']);
                    if !tok.is_empty()
                        && tok.len() <= MAX_METRICS_TOKEN_BYTES
                        && tok.bytes().all(|b| (0x21..=0x7e).contains(&b))
                    {
                        candidate = tok.as_bytes();
                        format_ok = true;
                    }
                }
            }
        }

        // Unconditionally execute HMAC-SHA256 + `ring` constant-time 32-byte tag verification so
        // neither missing header nor token length/prefix leaks via timing.
        let eq = hmac::verify(&self.hmac_key, candidate, &**self.expected_tag).is_ok();
        auth_count == 1 && format_ok && eq
    }
}

pub(crate) struct MetricsServerConfig {
    pub(crate) listen: Option<SocketAddr>,
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) allow_insecure_http: bool,
    pub(crate) conflict_listen: Option<SocketAddr>,
    pub(crate) tls_acceptor: OptionalTlsAcceptor,
    pub(crate) realm: &'static str,
}

pub(crate) enum MetricsListenerBind {
    Bound(TcpListener),
    DeferredOverlay {
        addr: SocketAddr,
        conflict_listen: Option<SocketAddr>,
    },
}

pub(crate) struct PreparedMetricsListener {
    pub(crate) bind: MetricsListenerBind,
    #[cfg_attr(not(feature = "derper"), allow(dead_code))]
    pub(crate) bound_addr: SocketAddr,
    pub(crate) auth: Option<MetricsAuth>,
    pub(crate) tls_acceptor: OptionalTlsAcceptor,
    pub(crate) realm: &'static str,
}

pub(crate) fn addresses_conflict(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || b.port() == 0 || a.port() != b.port() {
        return false;
    }
    let ca = a.ip().to_canonical();
    let cb = b.ip().to_canonical();
    ca == cb || ca.is_unspecified() || cb.is_unspecified()
}

fn is_non_ephemeral_tailscale_overlay_addr(addr: SocketAddr) -> bool {
    addr.port() != 0 && ts_control::is_tailscale_ip(addr.ip().to_canonical())
}

fn bind_metrics_tcp_listener(addr: SocketAddr) -> std::io::Result<(TcpListener, SocketAddr)> {
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let only_v6 = !addr.ip().is_unspecified();
        drop(sock.set_only_v6(only_v6));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if is_non_ephemeral_tailscale_overlay_addr(addr) {
        if addr.is_ipv4() {
            drop(sock.set_freebind_v4(true));
        } else {
            drop(sock.set_freebind_v6(true));
        }
    }
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    sock.listen(128)?;
    let std_listener: std::net::TcpListener = sock.into();
    let local = std_listener.local_addr()?;
    let tokio_listener = TcpListener::from_std(std_listener)?;
    Ok((tokio_listener, local))
}

#[cfg_attr(not(feature = "derper"), allow(dead_code))]
pub(crate) fn prevalidate_metrics_config(
    listen: Option<SocketAddr>,
    token_file: Option<&PathBuf>,
    allow_insecure_http: bool,
    conflict_listen: Option<SocketAddr>,
    has_tls: bool,
) -> Result<(), String> {
    let Some(addr) = listen else {
        return Ok(());
    };
    if let Some(conflict) = conflict_listen
        && addresses_conflict(addr, conflict)
    {
        return Err(format!(
            "refusing --metrics-listen {addr} conflicting with service --listen {conflict}; bind an isolated port"
        ));
    }
    let auth = load_metrics_auth(token_file)?;
    if !addr.ip().to_canonical().is_loopback() {
        if auth.is_none() {
            return Err(format!(
                "refusing unauthenticated non-loopback --metrics-listen {addr}; configure a >= {MIN_METRICS_TOKEN_BYTES}-byte Bearer token via --metrics-token-file <PATH> (mode 0600) or KEEL_METRICS_TOKEN, or bind loopback (127.0.0.1 / [::1])"
            ));
        }
        if !has_tls && !allow_insecure_http {
            return Err(format!(
                "refusing unencrypted non-loopback --metrics-listen {addr} without TLS; bind loopback (127.0.0.1 / [::1]) or pass --allow-insecure-metrics-http alongside --metrics-token-file <PATH> when binding to an encrypted overlay interface"
            ));
        }
    }
    Ok(())
}

pub(crate) fn load_metrics_auth(
    token_file: Option<&PathBuf>,
) -> Result<Option<MetricsAuth>, String> {
    if let Some(token_path) = token_file {
        if std::env::var_os("KEEL_METRICS_TOKEN")
            .is_some_and(|v| !v.is_empty())
        {
            tracing::warn!(
                "both --metrics-token-file and KEEL_METRICS_TOKEN are set; using --metrics-token-file"
            );
        }
        let bytes = crate::state::read_secret_file_limited(
            token_path,
            MAX_TOKEN_FILE_BYTES,
            "metrics token",
        )?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            format!(
                "metrics token file {} is not valid UTF-8",
                token_path.display()
            )
        })?;
        Ok(Some(MetricsAuth::from_raw_token(
            text,
            "--metrics-token-file token",
        )?))
    } else if let Some(raw_os) = std::env::var_os("KEEL_METRICS_TOKEN") {
        let raw_str = raw_os
            .into_string()
            .map(Zeroizing::new)
            .map_err(|_| "KEEL_METRICS_TOKEN is not valid UTF-8".to_string())?;
        if raw_str.trim().is_empty() {
            Ok(None)
        } else {
            Ok(Some(MetricsAuth::from_raw_token(
                &raw_str,
                "KEEL_METRICS_TOKEN",
            )?))
        }
    } else {
        Ok(None)
    }
}

pub(crate) fn validate_and_prepare_metrics_listener(
    cfg: &MetricsServerConfig,
) -> Result<Option<PreparedMetricsListener>, String> {
    let Some(addr) = cfg.listen else {
        if cfg.token_file.is_some() {
            tracing::warn!(
                "--metrics-token-file is set while --metrics-listen is disabled; /metrics listener will not start"
            );
        }
        return Ok(None);
    };

    if let Some(conflict) = cfg.conflict_listen
        && addresses_conflict(addr, conflict)
    {
        return Err(format!(
            "refusing --metrics-listen {addr} conflicting with service --listen {conflict}; bind an isolated port"
        ));
    }

    let auth = load_metrics_auth(cfg.token_file.as_ref())?;
    let req_is_loopback = addr.ip().to_canonical().is_loopback();
    if !req_is_loopback {
        if auth.is_none() {
            return Err(format!(
                "refusing unauthenticated non-loopback --metrics-listen {addr}; configure a >= {MIN_METRICS_TOKEN_BYTES}-byte Bearer token via --metrics-token-file <PATH> (mode 0600) or KEEL_METRICS_TOKEN, or bind loopback (127.0.0.1 / [::1])"
            ));
        }
        if cfg.tls_acceptor.is_none() && !cfg.allow_insecure_http {
            return Err(format!(
                "refusing unencrypted non-loopback --metrics-listen {addr} without TLS; bind loopback (127.0.0.1 / [::1]) or pass --allow-insecure-metrics-http alongside --metrics-token-file <PATH> when binding to an encrypted overlay interface"
            ));
        }
    }

    let (bind, bound_addr) = match bind_metrics_tcp_listener(addr) {
        Ok((listener, actual)) => (MetricsListenerBind::Bound(listener), actual),
        Err(err)
            if err.kind() == std::io::ErrorKind::AddrNotAvailable
                && is_non_ephemeral_tailscale_overlay_addr(addr) =>
        {
            tracing::info!(
                metrics_listen = %addr,
                "overlay IP not yet assigned on host; deferring /metrics TCP bind until TUN interface comes up"
            );
            (
                MetricsListenerBind::DeferredOverlay {
                    addr,
                    conflict_listen: cfg.conflict_listen,
                },
                addr,
            )
        }
        Err(err) => return Err(format!("bind metrics TCP listener on {addr}: {err}")),
    };
    let bound_is_loopback = bound_addr.ip().to_canonical().is_loopback();
    if !bound_is_loopback && auth.is_none() {
        return Err(format!(
            "refusing unauthenticated non-loopback bound metrics listener {bound_addr}"
        ));
    }
    if let Some(conflict) = cfg.conflict_listen
        && addresses_conflict(bound_addr, conflict)
    {
        return Err(format!(
            "refusing --metrics-listen {bound_addr} sharing port with service listener {conflict}"
        ));
    }

    let tls_acceptor = if bound_is_loopback {
        None
    } else if cfg.allow_insecure_http {
        tracing::warn!(
            metrics_listen = %bound_addr,
            "running non-loopback --metrics-listen with --allow-insecure-metrics-http transmits Authorization: Bearer tokens over unencrypted HTTP; bind only to an encrypted WireGuard/Keelscale overlay IP or behind a local TLS proxy"
        );
        None
    } else {
        match cfg.tls_acceptor.clone() {
            #[cfg(feature = "derper")]
            Some(acc) => Some(acc),
            #[cfg(not(feature = "derper"))]
            Some(never) => match never {},
            None => {
                return Err(format!(
                    "refusing unencrypted non-loopback --metrics-listen {bound_addr} without TLS"
                ));
            }
        }
    };

    Ok(Some(PreparedMetricsListener {
        bind,
        bound_addr,
        auth,
        tls_acceptor,
        realm: cfg.realm,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpBucketKey {
    V4([u8; 4]),
    V6TailnetHost([u8; 16]),
    V6Slash48([u8; 6]),
    Loopback,
}

fn ip_bucket_key(ip: IpAddr) -> IpBucketKey {
    let canon = ip.to_canonical();
    if canon.is_loopback() {
        return IpBucketKey::Loopback;
    }
    match canon {
        IpAddr::V4(v4) => IpBucketKey::V4(v4.octets()),
        IpAddr::V6(v6) => {
            if ts_control::is_tailscale_ip(IpAddr::V6(v6)) {
                IpBucketKey::V6TailnetHost(v6.octets())
            } else {
                let mut s48 = [0u8; 6];
                s48.copy_from_slice(&v6.octets()[..6]);
                IpBucketKey::V6Slash48(s48)
            }
        }
    }
}

struct SlotEntry {
    bucket: IpBucketKey,
    inserted_at: Instant,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct EvictingMetricsPoolInner {
    next_id: u64,
    slots: BTreeMap<u64, SlotEntry>,
    slots_per_bucket: HashMap<IpBucketKey, usize>,
    inflight_per_bucket: HashMap<IpBucketKey, usize>,
    rate_buckets: HashMap<IpBucketKey, (u64, Instant)>,
}

struct EvictingMetricsPool {
    hard_sem: Arc<Semaphore>,
    inner: Mutex<EvictingMetricsPoolInner>,
}

struct MetricsSlotGuard {
    pool: Arc<EvictingMetricsPool>,
    slot_id: u64,
    bucket: IpBucketKey,
    _hard_permit: OwnedSemaphorePermit,
}

impl Drop for MetricsSlotGuard {
    fn drop(&mut self) {
        let mut g = self
            .pool
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.slots.remove(&self.slot_id).is_some()
            && let Some(sc) = g.slots_per_bucket.get_mut(&self.bucket)
        {
            *sc = sc.saturating_sub(1);
            if *sc == 0 {
                g.slots_per_bucket.remove(&self.bucket);
            }
        }
        if let Some(cnt) = g.inflight_per_bucket.get_mut(&self.bucket) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                g.inflight_per_bucket.remove(&self.bucket);
            }
        }
    }
}

impl EvictingMetricsPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            hard_sem: Arc::new(Semaphore::new(MAX_METRICS_HARD_INFLIGHT)),
            inner: Mutex::new(EvictingMetricsPoolInner {
                next_id: 1,
                ..EvictingMetricsPoolInner::default()
            }),
        })
    }

    fn try_acquire(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        now: Instant,
    ) -> Option<(MetricsSlotGuard, watch::Receiver<bool>)> {
        let hard_permit = Arc::clone(&self.hard_sem).try_acquire_owned().ok()?;
        let bucket = ip_bucket_key(peer_ip);
        let is_loopback = bucket == IpBucketKey::Loopback;
        let max_per_bucket = if is_loopback {
            MAX_METRICS_HARD_INFLIGHT
        } else {
            MAX_METRICS_CONNS_PER_IP
        };
        let (burst_mt, refill_per_sec) = if is_loopback {
            (256_000u64, 64u64)
        } else {
            (METRICS_BURST_PER_IP_MT, METRICS_REFILL_PER_SEC)
        };

        let mut victim_cancel = None;
        let (slot_id, cancel_rx) = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            if g.inflight_per_bucket.get(&bucket).copied().unwrap_or(0) >= max_per_bucket {
                return None;
            }

            if g.rate_buckets.len() >= MAX_RATE_BUCKETS && !g.rate_buckets.contains_key(&bucket) {
                g.rate_buckets
                    .retain(|_, (_, last)| now.saturating_duration_since(*last) < METRICS_RATE_IDLE_TTL);
                if g.rate_buckets.len() >= MAX_RATE_BUCKETS
                    && let Some(oldest) = g
                        .rate_buckets
                        .iter()
                        .min_by_key(|(_, (_, last))| *last)
                        .map(|(&k, _)| k)
                {
                    g.rate_buckets.remove(&oldest);
                }
            }
            let rate_entry = g.rate_buckets.entry(bucket).or_insert((burst_mt, now));
            let raw_ms = now.saturating_duration_since(rate_entry.1).as_millis();
            let elapsed_ms = raw_ms.min(60_000) as u64;
            if elapsed_ms > 0 {
                let added = elapsed_ms.saturating_mul(refill_per_sec);
                rate_entry.0 = rate_entry.0.saturating_add(added).min(burst_mt);
                if rate_entry.0 >= burst_mt || raw_ms >= 60_000 {
                    rate_entry.1 = now;
                } else {
                    rate_entry.1 += Duration::from_millis(elapsed_ms);
                }
            }
            if rate_entry.0 < 1_000 {
                return None;
            }

            if g.slots.len() >= MAX_CONCURRENT_METRICS_CONNS {
                let multi_non_loop = g
                    .slots
                    .iter()
                    .filter(|(_, e)| e.bucket != IpBucketKey::Loopback)
                    .filter_map(|(&id, e)| {
                        let cnt = g.slots_per_bucket.get(&e.bucket).copied().unwrap_or(0);
                        (cnt > 1).then_some((cnt, id))
                    })
                    .max_by_key(|&(cnt, id)| (cnt, std::cmp::Reverse(id)))
                    .map(|(_, id)| id);
                let aged_non_loop = multi_non_loop.or_else(|| {
                    g.slots.iter().find_map(|(&id, e)| {
                        (e.bucket != IpBucketKey::Loopback
                            && now.saturating_duration_since(e.inserted_at)
                                >= METRICS_STAGE_EVICT_GRACE)
                            .then_some(id)
                    })
                });
                let aged_any = aged_non_loop.or_else(|| {
                    g.slots.iter().find_map(|(&id, e)| {
                        (now.saturating_duration_since(e.inserted_at) >= METRICS_STAGE_EVICT_GRACE)
                            .then_some(id)
                    })
                });
                let multi_any = aged_any.or_else(|| {
                    g.slots
                        .iter()
                        .filter_map(|(&id, e)| {
                            let cnt = g.slots_per_bucket.get(&e.bucket).copied().unwrap_or(0);
                            (cnt > 1).then_some((cnt, id))
                        })
                        .max_by_key(|&(cnt, id)| (cnt, std::cmp::Reverse(id)))
                        .map(|(_, id)| id)
                });
                let loopback_emergency = if multi_any.is_none() && is_loopback {
                    g.slots
                        .iter()
                        .find_map(|(&id, e)| (e.bucket != IpBucketKey::Loopback).then_some(id))
                        .or_else(|| g.slots.keys().next().copied())
                } else {
                    None
                };
                let vid = multi_any.or(loopback_emergency)?;
                if let Some(evicted) = g.slots.remove(&vid) {
                    if let Some(sc) = g.slots_per_bucket.get_mut(&evicted.bucket) {
                        *sc = sc.saturating_sub(1);
                        if *sc == 0 {
                            g.slots_per_bucket.remove(&evicted.bucket);
                        }
                    }
                    victim_cancel = Some(evicted.cancel_tx);
                }
            }

            if let Some(re) = g.rate_buckets.get_mut(&bucket) {
                re.0 -= 1_000;
            }
            let id = g.next_id;
            g.next_id = g.next_id.wrapping_add(1);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            g.slots.insert(
                id,
                SlotEntry {
                    bucket,
                    inserted_at: now,
                    cancel_tx,
                },
            );
            *g.slots_per_bucket.entry(bucket).or_insert(0) += 1;
            *g.inflight_per_bucket.entry(bucket).or_insert(0) += 1;
            (id, cancel_rx)
        };

        if let Some(tx) = victim_cancel {
            tx.send_replace(true);
        }
        Some((
            MetricsSlotGuard {
                pool: Arc::clone(self),
                slot_id,
                bucket,
                _hard_permit: hard_permit,
            },
            cancel_rx,
        ))
    }
}

pub(crate) async fn serve_metrics_listener(
    prepared: PreparedMetricsListener,
    renderer: Arc<dyn Fn() -> String + Send + Sync>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let PreparedMetricsListener {
        bind,
        bound_addr: _,
        auth,
        tls_acceptor,
        realm,
    } = prepared;
    let listener = match bind {
        MetricsListenerBind::Bound(listener) => listener,
        MetricsListenerBind::DeferredOverlay {
            addr,
            conflict_listen,
        } => loop {
            if *shutdown_rx.borrow() {
                return;
            }
            match bind_metrics_tcp_listener(addr) {
                Ok((listener, actual)) => {
                    if !actual.ip().to_canonical().is_loopback() && auth.is_none() {
                        tracing::error!(
                            metrics_listen = %actual,
                            "refusing unauthenticated non-loopback deferred metrics listener"
                        );
                        return;
                    }
                    if let Some(conflict) = conflict_listen
                        && addresses_conflict(actual, conflict)
                    {
                        tracing::error!(
                            metrics_listen = %actual,
                            service_listen = %conflict,
                            "refusing deferred metrics listener conflicting with service listener"
                        );
                        return;
                    }
                    tracing::info!(
                        metrics_listen = %actual,
                        "deferred overlay Prometheus /metrics listener bound"
                    );
                    break listener;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable => {
                    tokio::select! {
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(500)) => {}
                    }
                }
                Err(err) => {
                    tracing::error!(
                        metrics_listen = %addr,
                        error = %err,
                        "failed to bind deferred overlay /metrics listener"
                    );
                    return;
                }
            }
        },
    };
    let pool = EvictingMetricsPool::new();

    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let accepted = tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(error = %err, "TCP accept transient error on metrics listener");
                tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };

        let Some((slot_guard, mut cancel_rx)) = pool.try_acquire(peer_addr.ip(), Instant::now())
        else {
            drop(tcp);
            continue;
        };
        drop(tcp.set_nodelay(true));

        let au = auth.clone();
        let tls = tls_acceptor.clone();
        let rd = Arc::clone(&renderer);
        let mut sd = shutdown_rx.clone();

        tokio::spawn(async move {
            let _slot_guard = slot_guard;
            let serve_fut = async move {
                match tls {
                    #[cfg(feature = "derper")]
                    Some(acceptor) => {
                        let Ok(Ok(tls_stream)) =
                            tokio::time::timeout(METRICS_HEADER_TIMEOUT, acceptor.accept(tcp)).await
                        else {
                            return;
                        };
                        drop(handle_metrics_http1(tls_stream, au, realm, rd).await);
                    }
                    #[cfg(not(feature = "derper"))]
                    Some(never) => match never {},
                    None => {
                        drop(handle_metrics_http1(tcp, au, realm, rd).await);
                    }
                }
            };
            tokio::select! {
                biased;
                _ = async {
                    if *cancel_rx.borrow() {
                        return;
                    }
                    while cancel_rx.changed().await.is_ok() {
                        if *cancel_rx.borrow() {
                            return;
                        }
                    }
                    std::future::pending::<()>().await;
                } => {}
                _ = async {
                    while !*sd.borrow() {
                        if sd.changed().await.is_err() {
                            break;
                        }
                    }
                } => {}
                _ = tokio::time::timeout(METRICS_CONN_TIMEOUT, serve_fut) => {}
            }
        });
    }
}

fn has_nonzero_or_chunked_body(headers: &[httparse::Header<'_>]) -> bool {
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

fn has_header_terminator(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
}

async fn write_metrics_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    extra_headers: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         {extra_headers}\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !head_only && !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    drop(stream.shutdown().await);
    let mut drain_buf = Zeroizing::new([0u8; 1024]);
    let mut drained = 0usize;
    drop(
        tokio::time::timeout(Duration::from_millis(50), async {
            while drained < 8 * 1024 {
                match stream.read(&mut *drain_buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained += n,
                }
            }
        })
        .await,
    );
    Ok(())
}

async fn handle_metrics_http1<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    auth: Option<MetricsAuth>,
    realm: &'static str,
    renderer: Arc<dyn Fn() -> String + Send + Sync>,
) -> std::io::Result<()> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_METRICS_HEADER_BYTES));
    let mut tmp = Zeroizing::new([0u8; 1024]);
    let header_deadline = tokio::time::Instant::now() + METRICS_HEADER_TIMEOUT;

    loop {
        if !has_header_terminator(&buf) {
            if buf.len() >= MAX_METRICS_HEADER_BYTES {
                return write_metrics_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "",
                    "text/plain; charset=utf-8",
                    b"headers too large\n",
                    false,
                )
                .await;
            }
            let cap = (MAX_METRICS_HEADER_BYTES - buf.len()).min(tmp.len());
            let Ok(read_res) =
                tokio::time::timeout_at(header_deadline, stream.read(&mut tmp[..cap])).await
            else {
                return Ok(());
            };
            let n = read_res?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
            continue;
        }

        let mut headers = [httparse::EMPTY_HEADER; MAX_METRICS_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(header_end)) => {
                let Some(method) = req.method else {
                    return write_metrics_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "text/plain; charset=utf-8",
                        b"bad request\n",
                        false,
                    )
                    .await;
                };
                let head_only = method == "HEAD";
                let Some(raw_target) = req.path else {
                    return write_metrics_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "text/plain; charset=utf-8",
                        b"bad request\n",
                        head_only,
                    )
                    .await;
                };
                if !raw_target.starts_with('/')
                    || has_nonzero_or_chunked_body(req.headers)
                    || !buf[header_end..].is_empty()
                {
                    return write_metrics_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "text/plain; charset=utf-8",
                        b"bad request\n",
                        head_only,
                    )
                    .await;
                }

                if let Some(ref verifier) = auth
                    && !verifier.verify_headers(req.headers)
                {
                    let www_auth = format!("WWW-Authenticate: Bearer realm=\"{realm}\"\r\n");
                    return write_metrics_response(
                        &mut stream,
                        "401 Unauthorized",
                        &www_auth,
                        "text/plain; charset=utf-8",
                        b"unauthorized\n",
                        head_only,
                    )
                    .await;
                }

                if method != "GET" && method != "HEAD" {
                    return write_metrics_response(
                        &mut stream,
                        "405 Method Not Allowed",
                        "Allow: GET, HEAD\r\n",
                        "text/plain; charset=utf-8",
                        b"method not allowed\n",
                        head_only,
                    )
                    .await;
                }

                let (path, _) = raw_target.split_once('?').unwrap_or((raw_target, ""));
                if path != "/metrics" {
                    return write_metrics_response(
                        &mut stream,
                        "404 Not Found",
                        "",
                        "text/plain; charset=utf-8",
                        b"not found\n",
                        head_only,
                    )
                    .await;
                }

                drop(buf);
                drop(tmp);
                let rendered = renderer();
                return write_metrics_response(
                    &mut stream,
                    "200 OK",
                    "",
                    "text/plain; version=0.0.4; charset=utf-8",
                    rendered.as_bytes(),
                    head_only,
                )
                .await;
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() >= MAX_METRICS_HEADER_BYTES {
                    return write_metrics_response(
                        &mut stream,
                        "431 Request Header Fields Too Large",
                        "",
                        "text/plain; charset=utf-8",
                        b"headers too large\n",
                        false,
                    )
                    .await;
                }
                let cap = (MAX_METRICS_HEADER_BYTES - buf.len()).min(tmp.len());
                let Ok(read_res) =
                    tokio::time::timeout_at(header_deadline, stream.read(&mut tmp[..cap])).await
                else {
                    return Ok(());
                };
                let n = read_res?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(_) => {
                return write_metrics_response(
                    &mut stream,
                    "400 Bad Request",
                    "",
                    "text/plain; charset=utf-8",
                    b"bad request\n",
                    false,
                )
                .await;
            }
        }
    }
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    if (tag & 0x1f) == 0x1f {
        return None;
    }
    let rest = input.get(1..)?;
    let &first_len = rest.first()?;
    let (hdr_len_bytes, body_len) = if (first_len & 0x80) == 0 {
        (1usize, usize::from(first_len))
    } else {
        let n_bytes = usize::from(first_len & 0x7f);
        if n_bytes == 0 || n_bytes > 4 {
            return None;
        }
        let len_octets = rest.get(1..1 + n_bytes)?;
        if *len_octets.first()? == 0 {
            return None;
        }
        let mut acc = 0usize;
        for &b in len_octets {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 128 {
            return None;
        }
        (1 + n_bytes, acc)
    };
    let after_hdr = rest.get(hdr_len_bytes..)?;
    let body = after_hdr.get(..body_len)?;
    let rem = after_hdr.get(body_len..)?;
    Some((tag, body, rem))
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

const fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

const fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

fn utc_ymdhms_to_unix(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<i64> {
    if !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    days.checked_mul(86_400)?.checked_add(
        i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec),
    )
}

fn parse_x509_der_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let (year, tail) = match tag {
        // RFC 5280 §4.1.2.5.1 UTCTime: `YYMMDDHHMMSSZ` (1950..=2049 window).
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return None;
            }
            let yy = i32::try_from(parse_ascii_u32(&bytes[0..2])?).ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        // RFC 5280 §4.1.2.5.2 GeneralizedTime: `YYYYMMDDHHMMSSZ`.
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return None;
            }
            let year = i32::try_from(parse_ascii_u32(&bytes[0..4])?).ok()?;
            (year, &bytes[4..14])
        }
        _ => return None,
    };
    let month = parse_ascii_u32(&tail[0..2])?;
    let day = parse_ascii_u32(&tail[2..4])?;
    let hour = parse_ascii_u32(&tail[4..6])?;
    let min = parse_ascii_u32(&tail[6..8])?;
    let sec = parse_ascii_u32(&tail[8..10])?;
    utc_ymdhms_to_unix(year, month, day, hour, min, sec)
}

/// Parse the X.509 leaf certificate `notAfter` validity timestamp (Unix epoch seconds) from DER
/// bytes without `unsafe` code or external ASN.1 dependencies.
#[cfg_attr(not(feature = "derper"), allow(dead_code))]
pub(crate) fn parse_x509_leaf_not_after_unix(der: &[u8]) -> Option<i64> {
    let (cert_tag, cert_body, cert_rem) = read_der_tlv(der)?;
    if cert_tag != 0x30 || !cert_rem.is_empty() {
        return None;
    }
    let (tbs_tag, tbs_body, after_tbs) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let (outer_sig_alg_tag, _, after_outer_sig_alg) = read_der_tlv(after_tbs)?;
    if outer_sig_alg_tag != 0x30 {
        return None;
    }
    let (sig_val_tag, sig_val_body, cert_tail) = read_der_tlv(after_outer_sig_alg)?;
    if sig_val_tag != 0x03 || sig_val_body.is_empty() || !cert_tail.is_empty() {
        return None;
    }

    let (t0, v0_body, rem0) = read_der_tlv(tbs_body)?;
    let after_serial = if t0 == 0xa0 {
        let (ver_tag, ver_body, ver_rem) = read_der_tlv(v0_body)?;
        if ver_tag != 0x02 || !ver_rem.is_empty() || !matches!(ver_body, [1] | [2]) {
            return None;
        }
        let (serial_tag, serial_body, rem_serial) = read_der_tlv(rem0)?;
        if serial_tag != 0x02 || serial_body.is_empty() {
            return None;
        }
        rem_serial
    } else if t0 == 0x02 && !v0_body.is_empty() {
        rem0
    } else {
        return None;
    };
    let (sig_tag, _, after_sig) = read_der_tlv(after_serial)?;
    if sig_tag != 0x30 {
        return None;
    }
    let (issuer_tag, _, after_issuer) = read_der_tlv(after_sig)?;
    if issuer_tag != 0x30 {
        return None;
    }
    let (validity_tag, validity_body, _) = read_der_tlv(after_issuer)?;
    if validity_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_val, after_nb) = read_der_tlv(validity_body)?;
    let not_before = parse_x509_der_time(nb_tag, nb_val)?;
    let (na_tag, na_val, after_na) = read_der_tlv(after_nb)?;
    if !after_na.is_empty() {
        return None;
    }
    let not_after = parse_x509_der_time(na_tag, na_val)?;
    (not_after >= not_before).then_some(not_after)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn build_synthetic_x509_der(
        include_v3_version: bool,
        not_before_tag: u8,
        not_before: &[u8],
        not_after_tag: u8,
        not_after: &[u8],
        issuer_pad_len: usize,
    ) -> Vec<u8> {
        let mut tbs_fields = Vec::new();
        if include_v3_version {
            let v3_int = der_tlv(0x02, &[0x02]);
            tbs_fields.extend_from_slice(&der_tlv(0xa0, &v3_int));
        }
        tbs_fields.extend_from_slice(&der_tlv(0x02, &[0x00, 0x9f, 0x12, 0x34]));
        tbs_fields.extend_from_slice(&der_tlv(
            0x30,
            &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        ));
        let issuer_inner = der_tlv(0x04, &vec![b'x'; issuer_pad_len]);
        tbs_fields.extend_from_slice(&der_tlv(0x30, &issuer_inner));
        let mut validity_inner = der_tlv(not_before_tag, not_before);
        validity_inner.extend_from_slice(&der_tlv(not_after_tag, not_after));
        tbs_fields.extend_from_slice(&der_tlv(0x30, &validity_inner));
        tbs_fields.extend_from_slice(&der_tlv(0x30, &[]));
        tbs_fields.extend_from_slice(&der_tlv(0x30, &[]));

        let tbs = der_tlv(0x30, &tbs_fields);
        let sig_alg = der_tlv(0x30, &[]);
        let sig_val = der_tlv(0x03, &[0x00, 0xaa, 0xbb]);
        let mut cert_inner = tbs;
        cert_inner.extend_from_slice(&sig_alg);
        cert_inner.extend_from_slice(&sig_val);
        der_tlv(0x30, &cert_inner)
    }

    #[test]
    fn x509_der_not_after_civil_parser_matches_rfc5280_vectors() {
        let v3_utc = build_synthetic_x509_der(
            true,
            0x17,
            b"260101000000Z",
            0x17,
            b"261231235959Z",
            200,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&v3_utc), Some(1_798_761_599));

        let v3_1999 = build_synthetic_x509_der(
            true,
            0x17,
            b"990101000000Z",
            0x17,
            b"991231235959Z",
            16,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&v3_1999), Some(946_684_799));

        let v1_gen = build_synthetic_x509_der(
            false,
            0x17,
            b"260101000000Z",
            0x18,
            b"20550102030405Z",
            32,
        );
        assert_eq!(
            parse_x509_leaf_not_after_unix(&v1_gen),
            Some(2_682_471_845)
        );

        let y1950 =
            build_synthetic_x509_der(true, 0x17, b"500101000000Z", 0x17, b"500101000001Z", 8);
        assert_eq!(parse_x509_leaf_not_after_unix(&y1950), Some(-631_151_999));

        let bad_feb29 =
            build_synthetic_x509_der(true, 0x17, b"260101000000Z", 0x17, b"260229000000Z", 8);
        assert_eq!(parse_x509_leaf_not_after_unix(&bad_feb29), None);

        let good_feb29 =
            build_synthetic_x509_der(true, 0x17, b"240101000000Z", 0x17, b"240229000000Z", 8);
        assert!(parse_x509_leaf_not_after_unix(&good_feb29).is_some());
    }

    #[tokio::test]
    async fn v098_tailnet_ipv6_buckets_eviction_grace_and_overlay_bind() {
        // 1. Distinct tailnet IPv6 nodes inside fd7a:115c:a1e0::/48 MUST NOT share a /48 bucket,
        // while non-tailnet public IPv6 /64s inside the same /48 DO share V6Slash48.
        let ts_a: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let ts_b: IpAddr = "fd7a:115c:a1e0::2".parse().unwrap();
        assert_ne!(ip_bucket_key(ts_a), ip_bucket_key(ts_b));

        let pub_a: IpAddr = "2001:db8:abcd:0001::1".parse().unwrap();
        let pub_b: IpAddr = "2001:db8:abcd:0002::1".parse().unwrap();
        assert_eq!(ip_bucket_key(pub_a), ip_bucket_key(pub_b));

        // 2. EvictingMetricsPool MUST track live slots separately from un-dropped inflight guards
        // so evicting 2 of A's 3 slots never evicts A's sole remaining <250ms grace-protected slot
        // while B still holds 2 slots, AND multi_any handles loopback-filled wildcard pools.
        let pool = EvictingMetricsPool::new();
        let now = Instant::now();
        let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
        let ip_b: IpAddr = "198.51.100.20".parse().unwrap();
        let mut a_guards = Vec::new();
        for _ in 0..3 {
            a_guards.push(pool.try_acquire(ip_a, now).expect("A slot"));
        }
        let mut b_guards = Vec::new();
        for _ in 0..2 {
            b_guards.push(pool.try_acquire(ip_b, now).expect("B slot"));
        }
        let mut single_guards = Vec::new();
        for idx in 1..=11u8 {
            let ip: IpAddr = format!("203.0.113.{idx}").parse().unwrap();
            single_guards.push(pool.try_acquire(ip, now).expect("single slot"));
        }
        // Pool has 16 == MAX_CONCURRENT_METRICS_CONNS slots; keep guards alive (simulating tasks
        // not yet scheduled by Tokio to drop MetricsSlotGuard).
        let c1 = pool
            .try_acquire("203.0.113.201".parse().unwrap(), now)
            .expect("evict A #1");
        let c2 = pool
            .try_acquire("203.0.113.202".parse().unwrap(), now)
            .expect("evict A #2 or B #1");
        let c3 = pool
            .try_acquire("203.0.113.203".parse().unwrap(), now)
            .expect("evict remaining duplicate slot");
        // Exactly 2 of A's 3 slots and 1 of B's 2 slots must have been cancelled; A's 3rd slot
        // and B's 2nd slot MUST both remain un-cancelled under <250ms grace protection!
        let a_cancelled = a_guards.iter().filter(|(_, rx)| *rx.borrow()).count();
        let b_cancelled = b_guards.iter().filter(|(_, rx)| *rx.borrow()).count();
        assert_eq!(a_cancelled, 2);
        assert_eq!(b_cancelled, 1);
        drop((c1, c2, c3, a_guards, b_guards, single_guards));

        // 3. Overlay IP bind (`100.64.99.99:59092`) with valid token + --allow-insecure-metrics-http
        // succeeds via IP_FREEBIND (Linux) or DeferredOverlay (FreeBSD/macOS), whereas non-overlay
        // `192.0.2.99:59092` fails fast with EADDRNOTAVAIL.
        let dir = std::env::temp_dir().join(format!(
            "keel-metrics-overlay-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let tok_path = dir.join("metrics.token");
        std::fs::write(&tok_path, "overlay-metrics-bearer-token-012345\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let overlay_prepared = validate_and_prepare_metrics_listener(&MetricsServerConfig {
            listen: Some("100.64.99.99:59092".parse().unwrap()),
            token_file: Some(tok_path.clone()),
            allow_insecure_http: true,
            conflict_listen: None,
            tls_acceptor: None,
            realm: "keelscaled-metrics",
        })
        .expect("overlay Tailscale IP must prepare cleanly at cold boot")
        .expect("prepared");
        let (sd_tx, sd_rx) = watch::channel(true);
        serve_metrics_listener(overlay_prepared, Arc::new(|| "ok\n".to_string()), sd_rx).await;
        drop(sd_tx);

        // Non-Tailscale unconfigured IP `192.0.2.99:59092` (TEST-NET-1) must NOT defer on non-Linux
        // or without freebind.
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert!(
            validate_and_prepare_metrics_listener(&MetricsServerConfig {
                listen: Some("192.0.2.99:59092".parse().unwrap()),
                token_file: Some(tok_path),
                allow_insecure_http: true,
                conflict_listen: None,
                tls_acceptor: None,
                realm: "keelscaled-metrics",
            })
            .is_err()
        );
        drop(std::fs::remove_dir_all(&dir));
    }
}
