//! Isolated Prometheus `0.0.4` text exposition endpoint (`/metrics`) and lock-free control-plane
//! observability counters for `keel-control`.

use std::{
    fmt::Write as _,
    net::SocketAddr,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ring::{
    hmac,
    rand::{SecureRandom as _, SystemRandom},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::TcpListener,
    sync::watch,
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::{
    ControlConfig,
    admission::{ConnectionPools, EvictingStagePool, HandshakeRateLimiter},
    state::ControlState,
    tls::{ReloadableCertResolver, read_secret_file_limited},
};

/// Minimum length (in trimmed ASCII bytes) required for a `/metrics` Bearer token.
pub const MIN_METRICS_TOKEN_BYTES: usize = 16;
/// Maximum length (in trimmed ASCII bytes) accepted for a `/metrics` Bearer token.
pub const MAX_METRICS_TOKEN_BYTES: usize = 512;
/// Maximum concurrent TCP connections accepted by the isolated `--metrics-listen` server.
pub const MAX_CONCURRENT_METRICS_CONNS: usize = 16;
const MAX_METRICS_HARD_INFLIGHT: usize = MAX_CONCURRENT_METRICS_CONNS + 8;
const MAX_METRICS_CONNS_PER_IP: usize = 4;
const METRICS_BURST_PER_IP: u32 = 32;
const METRICS_REFILL_PER_SEC: u32 = 8;
const METRICS_STAGE_EVICT_GRACE: Duration = Duration::from_millis(250);
/// Maximum HTTP/1.1 request header block accepted on `--metrics-listen`.
pub const MAX_METRICS_HEADER_BYTES: usize = 4 * 1024;
const MAX_METRICS_HEADERS: usize = 32;
const METRICS_HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const METRICS_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOKEN_FILE_BYTES: u64 = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum RpcEndpoint {
    Key = 0,
    Health = 1,
    Register = 2,
    MapPoll = 3,
    MapStream = 4,
    PingResponse = 5,
}

impl RpcEndpoint {
    const ALL: [(Self, &'static str); 6] = [
        (Self::Key, "key"),
        (Self::Health, "health"),
        (Self::Register, "register"),
        (Self::MapPoll, "map_poll"),
        (Self::MapStream, "map_stream"),
        (Self::PingResponse, "ping_response"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum RpcResult {
    Ok = 0,
    Rejected = 1,
    RateLimited = 2,
    Error = 3,
}

impl RpcResult {
    const ALL: [(Self, &'static str); 4] = [
        (Self::Ok, "ok"),
        (Self::Rejected, "rejected"),
        (Self::RateLimited, "rate_limited"),
        (Self::Error, "error"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ReloadTarget {
    Manifest = 0,
    Tls = 1,
}

impl ReloadTarget {
    const ALL: [(Self, &'static str); 2] = [(Self::Manifest, "manifest"), (Self::Tls, "tls")];
}

/// Lock-free atomic counters tracking `keel-control` outer handshakes, inner TS2021 RPCs, and
/// `SIGHUP` / periodic mtime reloads.
pub struct ControlMetrics {
    started_at: Instant,
    noise_handshakes_ok: AtomicU64,
    noise_handshakes_err: AtomicU64,
    rpc_totals: [[AtomicU64; 4]; 6],
    reloads_ok: [AtomicU64; 2],
    reloads_err: [AtomicU64; 2],
    last_reload_success_unix: [AtomicI64; 2],
}

impl Default for ControlMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            noise_handshakes_ok: AtomicU64::new(0),
            noise_handshakes_err: AtomicU64::new(0),
            rpc_totals: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            reloads_ok: std::array::from_fn(|_| AtomicU64::new(0)),
            reloads_err: std::array::from_fn(|_| AtomicU64::new(0)),
            last_reload_success_unix: [AtomicI64::new(0), AtomicI64::new(0)],
        }
    }

    #[inline]
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    #[inline]
    pub fn record_noise_handshake(&self, ok: bool) {
        if ok {
            self.noise_handshakes_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.noise_handshakes_err.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_rpc(&self, endpoint: RpcEndpoint, result: RpcResult) {
        self.rpc_totals[endpoint as usize][result as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn rpc_count(&self, endpoint: RpcEndpoint, result: RpcResult) -> u64 {
        self.rpc_totals[endpoint as usize][result as usize].load(Ordering::Relaxed)
    }

    #[inline]
    pub fn record_initial_load_unix(&self, target: ReloadTarget, unix_secs: i64) {
        self.last_reload_success_unix[target as usize].store(unix_secs, Ordering::Release);
    }

    #[inline]
    pub fn record_reload(&self, target: ReloadTarget, ok: bool, unix_secs: i64) {
        if ok {
            self.reloads_ok[target as usize].fetch_add(1, Ordering::Relaxed);
            self.last_reload_success_unix[target as usize].store(unix_secs, Ordering::Release);
        } else {
            self.reloads_err[target as usize].fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Constant-time HMAC-SHA256 Bearer token verifier storing only an ephemeral CSPRNG-keyed MAC tag
/// in memory (verified via `ring::hmac::verify`'s C `CRYPTO_memcmp`).
#[derive(Clone)]
pub(crate) struct MetricsAuth {
    hmac_key: Arc<hmac::Key>,
    expected_tag: Arc<Zeroizing<[u8; 32]>>,
}

impl MetricsAuth {
    fn from_raw_token(raw: &str, source_label: &'static str) -> Result<Self, String> {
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

        // Always execute HMAC-SHA256 + `ring` C constant-time 32-byte tag verify regardless of
        // header presence or token length so neither expected length nor prefix timing leaks.
        let eq = hmac::verify(&self.hmac_key, candidate, &**self.expected_tag).is_ok();
        auth_count == 1 && format_ok && eq
    }
}

pub(crate) struct PreparedMetricsListener {
    pub(crate) listener: TcpListener,
    pub(crate) bound_addr: SocketAddr,
    pub(crate) auth: Option<MetricsAuth>,
    pub(crate) tls_acceptor: Option<TlsAcceptor>,
}

fn addresses_conflict(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || b.port() == 0 || a.port() != b.port() {
        return false;
    }
    let ca = a.ip().to_canonical();
    let cb = b.ip().to_canonical();
    ca == cb || ca.is_unspecified() || cb.is_unspecified()
}

/// Validate `--metrics-listen` / `--metrics-token-file` / `KEEL_CONTROL_METRICS_TOKEN` up front
/// before `spawn_control_server` creates key files or signals co-located daemons.
pub(crate) fn validate_and_load_metrics_auth(
    cfg: &ControlConfig,
) -> Result<Option<MetricsAuth>, String> {
    let Some(addr) = cfg.metrics_listen else {
        if cfg.metrics_token_file.is_some() {
            tracing::warn!(
                "--metrics-token-file is set while --metrics-listen is disabled; /metrics listener will not start"
            );
        }
        return Ok(None);
    };

    if addresses_conflict(addr, cfg.listen) {
        return Err(format!(
            "refusing --metrics-listen {addr} conflicting with public control --listen {}; bind an isolated port (for example 127.0.0.1:9091)",
            cfg.listen
        ));
    }

    let auth = if let Some(ref token_path) = cfg.metrics_token_file {
        if std::env::var_os("KEEL_CONTROL_METRICS_TOKEN").is_some() {
            tracing::warn!(
                "both --metrics-token-file and KEEL_CONTROL_METRICS_TOKEN are set; using --metrics-token-file"
            );
        }
        let bytes = read_secret_file_limited(token_path, MAX_TOKEN_FILE_BYTES, "metrics token")
            .map_err(|e| e.to_string())?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("metrics token file {} is not valid UTF-8", token_path.display()))?;
        Some(MetricsAuth::from_raw_token(
            text,
            "--metrics-token-file token",
        )?)
    } else if let Some(raw_os) = std::env::var_os("KEEL_CONTROL_METRICS_TOKEN") {
        let raw_str = raw_os
            .into_string()
            .map(Zeroizing::new)
            .map_err(|_| "KEEL_CONTROL_METRICS_TOKEN is not valid UTF-8".to_string())?;
        Some(MetricsAuth::from_raw_token(
            &raw_str,
            "KEEL_CONTROL_METRICS_TOKEN",
        )?)
    } else {
        None
    };

    if !addr.ip().is_loopback() && auth.is_none() {
        return Err(format!(
            "refusing unauthenticated non-loopback --metrics-listen {addr}; configure a >= {MIN_METRICS_TOKEN_BYTES}-byte Bearer token via --metrics-token-file <PATH> (mode 0600) or KEEL_CONTROL_METRICS_TOKEN, or bind loopback (127.0.0.1:9091 / [::1]:9091)"
        ));
    }

    Ok(auth)
}

pub(crate) fn bind_metrics_listener(
    cfg: &ControlConfig,
    auth: Option<MetricsAuth>,
    public_bound_addr: SocketAddr,
    outer_tls_acceptor: Option<TlsAcceptor>,
) -> Result<Option<PreparedMetricsListener>, String> {
    let Some(addr) = cfg.metrics_listen else {
        return Ok(None);
    };
    if addresses_conflict(addr, public_bound_addr) {
        return Err(format!(
            "refusing --metrics-listen {addr} conflicting with public control --listen {public_bound_addr}; bind an isolated port (for example 127.0.0.1:9091)"
        ));
    }

    let (listener, bound_addr) = crate::sys::bind_tcp_listener(addr, false)
        .map_err(|e| format!("bind metrics TCP listener on {addr}: {e}"))?;
    if !bound_addr.ip().is_loopback() && auth.is_none() {
        return Err(format!(
            "refusing unauthenticated non-loopback bound metrics listener {bound_addr}"
        ));
    }
    if addresses_conflict(bound_addr, public_bound_addr) {
        return Err(format!(
            "refusing --metrics-listen {bound_addr} sharing port with public control listener {public_bound_addr}"
        ));
    }

    // Loopback (`127.0.0.1` / `[::1]`) serves plain HTTP/1.1 for zero-friction local scraping;
    // non-loopback automatically wraps `/metrics` in TLS when `--cert-path`/`--key-path` is
    // configured so `Authorization: Bearer <token>` never crosses the network in cleartext, and
    // emits an explicit warning if `--allow-insecure-http` was set.
    let tls_acceptor = if bound_addr.ip().is_loopback() {
        None
    } else {
        match outer_tls_acceptor {
            Some(acc) => Some(acc),
            None => {
                tracing::warn!(
                    metrics_listen = %bound_addr,
                    "running non-loopback --metrics-listen with --allow-insecure-http transmits Authorization: Bearer tokens over unencrypted HTTP; bind to an encrypted WireGuard/Keelscale overlay IP or place behind a TLS proxy"
                );
                None
            }
        }
    };

    Ok(Some(PreparedMetricsListener {
        listener,
        bound_addr,
        auth,
        tls_acceptor,
    }))
}

fn escape_prom_label_value(raw: &str) -> String {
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

static VERSION_ESCAPED: LazyLock<String> =
    LazyLock::new(|| escape_prom_label_value(env!("CARGO_PKG_VERSION")));

pub(crate) fn render_prometheus_metrics(
    state: &ControlState,
    pools: &ConnectionPools,
    cert_resolver: Option<&ReloadableCertResolver>,
    metrics: &ControlMetrics,
    now_unix: i64,
) -> String {
    let st = state.metrics_snapshot();
    let pm = pools.metrics_snapshot();
    let mut out = String::with_capacity(8192);

    let version_escaped = VERSION_ESCAPED.as_str();
    let _ = writeln!(
        out,
        "# HELP keel_control_build_info Static build metadata for keel-control.\n\
         # TYPE keel_control_build_info gauge\n\
         keel_control_build_info{{version=\"{version_escaped}\"}} 1"
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_uptime_seconds Monotonic seconds elapsed since keel-control started.\n\
         # TYPE keel_control_uptime_seconds gauge\n\
         keel_control_uptime_seconds {}",
        metrics.uptime_secs()
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_state_persistence_healthy 1 if the most recent control-state.json write succeeded (or --state-file=none), 0 on error.\n\
         # TYPE keel_control_state_persistence_healthy gauge\n\
         keel_control_state_persistence_healthy {}",
        u8::from(st.state_persistence_healthy)
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_authorized_keys_sync_healthy 1 if the most recent --authorized-keys-out sync succeeded (or unset), 0 on error.\n\
         # TYPE keel_control_authorized_keys_sync_healthy gauge\n\
         keel_control_authorized_keys_sync_healthy {}",
        u8::from(st.authorized_keys_sync_healthy)
    );

    let tls_enabled = cert_resolver.is_some();
    let _ = writeln!(
        out,
        "# HELP keel_control_tls_enabled 1 if outer TLS termination is active, 0 when --allow-insecure-http is active.\n\
         # TYPE keel_control_tls_enabled gauge\n\
         keel_control_tls_enabled {}",
        u8::from(tls_enabled)
    );
    if let Some(not_after) = cert_resolver.and_then(ReloadableCertResolver::leaf_not_after_unix) {
        let remaining = not_after.saturating_sub(now_unix);
        let _ = writeln!(
            out,
            "# HELP keel_control_tls_cert_not_after_timestamp_seconds Active leaf X.509 certificate notAfter Unix epoch timestamp.\n\
             # TYPE keel_control_tls_cert_not_after_timestamp_seconds gauge\n\
             keel_control_tls_cert_not_after_timestamp_seconds {not_after}\n\
             # HELP keel_control_tls_cert_remaining_seconds Seconds remaining before active leaf X.509 certificate expiry (negative if expired).\n\
             # TYPE keel_control_tls_cert_remaining_seconds gauge\n\
             keel_control_tls_cert_remaining_seconds {remaining}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP keel_control_nodes Active non-expired tailnet nodes partitioned by disjoint lifecycle kind (static, durable dynamic, ephemeral).\n\
         # TYPE keel_control_nodes gauge\n\
         keel_control_nodes{{kind=\"static\"}} {}\n\
         keel_control_nodes{{kind=\"dynamic\"}} {}\n\
         keel_control_nodes{{kind=\"ephemeral\"}} {}",
        st.nodes_static, st.nodes_dynamic, st.nodes_ephemeral
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_nodes_expired Retained expired dynamic tailnet node records.\n\
         # TYPE keel_control_nodes_expired gauge\n\
         keel_control_nodes_expired {}",
        st.nodes_expired
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_nodes_online Active non-expired tailnet nodes with at least one open /machine/map stream.\n\
         # TYPE keel_control_nodes_online gauge\n\
         keel_control_nodes_online {}",
        st.nodes_online
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_map_streams_active Total open TS2021 /machine/map long-poll streams across active non-expired nodes.\n\
         # TYPE keel_control_map_streams_active gauge\n\
         keel_control_map_streams_active {}",
        st.map_streams_active
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_netmap_revision Monotonic control-plane network map revision.\n\
         # TYPE keel_control_netmap_revision gauge\n\
         keel_control_netmap_revision {}\n\
         # HELP keel_control_policy_revision Monotonic compiled PacketFilter policy revision.\n\
         # TYPE keel_control_policy_revision gauge\n\
         keel_control_policy_revision {}",
        st.netmap_revision, st.policy_revision
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_ha_primary_routes Prefixes currently assigned an elected HA PrimaryRoutes owner.\n\
         # TYPE keel_control_ha_primary_routes gauge\n\
         keel_control_ha_primary_routes {}\n\
         # HELP keel_control_ha_unhealthy_routers HA subnet/exit routers currently marked unhealthy by PingRequest probes.\n\
         # TYPE keel_control_ha_unhealthy_routers gauge\n\
         keel_control_ha_unhealthy_routers {}\n\
         # HELP keel_control_ha_pending_probes In-flight HA router PingRequest health probes awaiting pong.\n\
         # TYPE keel_control_ha_pending_probes gauge\n\
         keel_control_ha_pending_probes {}",
        st.ha_primary_routes, st.ha_unhealthy_routers, st.ha_pending_probes
    );

    let _ = writeln!(
        out,
        "# HELP keel_control_sessions_active Live control connections by admission stage.\n\
         # TYPE keel_control_sessions_active gauge\n\
         keel_control_sessions_active{{stage=\"preauth\"}} {}\n\
         keel_control_sessions_active{{stage=\"unauth_h2\"}} {}\n\
         keel_control_sessions_active{{stage=\"authed_static\"}} {}\n\
         keel_control_sessions_active{{stage=\"authed_dynamic\"}} {}",
        pm.preauth_active,
        pm.unauth_h2_active,
        pm.authed_static_active,
        pm.authed_dynamic_active
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_stage_evictions_total Stalled unauthenticated stage connections evicted under pool pressure.\n\
         # TYPE keel_control_stage_evictions_total counter\n\
         keel_control_stage_evictions_total{{stage=\"preauth\"}} {}\n\
         keel_control_stage_evictions_total{{stage=\"unauth_h2\"}} {}",
        pm.preauth_evicted_total, pm.unauth_h2_evicted_total
    );
    let _ = writeln!(
        out,
        "# HELP keel_control_rate_limited_connections_total Incoming connections dropped by per-IP or /48 prefix limiters.\n\
         # TYPE keel_control_rate_limited_connections_total counter\n\
         keel_control_rate_limited_connections_total{{stage=\"preauth\"}} {}\n\
         keel_control_rate_limited_connections_total{{stage=\"unauth_h2\"}} {}\n\
         keel_control_rate_limited_connections_total{{stage=\"session_ip\"}} {}",
        pm.preauth_rate_limited_total,
        pm.unauth_h2_rate_limited_total,
        pm.session_ip_rate_limited_total
    );

    let _ = writeln!(
        out,
        "# HELP keel_control_noise_handshakes_total Outer TS2021 /ts2021 Noise_IK handshake outcomes.\n\
         # TYPE keel_control_noise_handshakes_total counter\n\
         keel_control_noise_handshakes_total{{result=\"ok\"}} {}\n\
         keel_control_noise_handshakes_total{{result=\"err\"}} {}",
        metrics.noise_handshakes_ok.load(Ordering::Relaxed),
        metrics.noise_handshakes_err.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP keel_control_rpc_requests_total Control-plane HTTP/1.1 and Noise HTTP/2 RPC outcomes (pre-parse /machine/map rejections count under map_poll).\n\
         # TYPE keel_control_rpc_requests_total counter"
    );
    for (ep, ep_label) in RpcEndpoint::ALL {
        for (res, res_label) in RpcResult::ALL {
            let count = metrics.rpc_totals[ep as usize][res as usize].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "keel_control_rpc_requests_total{{endpoint=\"{ep_label}\",result=\"{res_label}\"}} {count}"
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP keel_control_reloads_total Live SIGHUP and mtime-triggered reload outcomes.\n\
         # TYPE keel_control_reloads_total counter"
    );
    for (target, target_label) in ReloadTarget::ALL {
        let ok = metrics.reloads_ok[target as usize].load(Ordering::Relaxed);
        let err = metrics.reloads_err[target as usize].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "keel_control_reloads_total{{target=\"{target_label}\",result=\"ok\"}} {ok}\n\
             keel_control_reloads_total{{target=\"{target_label}\",result=\"err\"}} {err}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP keel_control_last_reload_success_timestamp_seconds Unix timestamp of initial load or most recent successful reload (0 if TLS disabled).\n\
         # TYPE keel_control_last_reload_success_timestamp_seconds gauge"
    );
    for (target, target_label) in ReloadTarget::ALL {
        let ts = metrics.last_reload_success_unix[target as usize].load(Ordering::Acquire);
        let _ = writeln!(
            out,
            "keel_control_last_reload_success_timestamp_seconds{{target=\"{target_label}\"}} {ts}"
        );
    }

    out
}

pub(crate) async fn serve_metrics_listener(
    prepared: PreparedMetricsListener,
    state: Arc<ControlState>,
    pools: ConnectionPools,
    cert_resolver: Option<Arc<ReloadableCertResolver>>,
    metrics: Arc<ControlMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let PreparedMetricsListener {
        listener,
        bound_addr: _,
        auth,
        tls_acceptor,
    } = prepared;
    let stage_pool = Arc::new(EvictingStagePool::with_grace(
        MAX_CONCURRENT_METRICS_CONNS,
        MAX_METRICS_HARD_INFLIGHT,
        METRICS_STAGE_EVICT_GRACE,
        "metrics",
    ));
    let ip_limiter = Arc::new(HandshakeRateLimiter::with_token_bucket(
        MAX_METRICS_CONNS_PER_IP,
        METRICS_BURST_PER_IP,
        METRICS_REFILL_PER_SEC,
        "metrics",
    ));
    // Loopback (`127.0.0.1` / `[::1]`) shares a single source IP across local scrapers and reverse
    // proxies; size its per-IP ceiling to `MAX_METRICS_HARD_INFLIGHT` so `EvictingStagePool` can
    // evict stalled local sockets instead of dropping legitimate local scrapes at 4 connections.
    let loopback_limiter = Arc::new(HandshakeRateLimiter::with_token_bucket(
        MAX_METRICS_HARD_INFLIGHT,
        256,
        64,
        "metrics-loopback",
    ));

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
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };

        let peer_ip = peer_addr.ip();
        let active_limiter = if peer_ip.to_canonical().is_loopback() {
            &loopback_limiter
        } else {
            &ip_limiter
        };
        let Some((slot_guard, mut slot_cancel)) = stage_pool.try_acquire(peer_ip, active_limiter)
        else {
            drop(tcp);
            continue;
        };
        drop(tcp.set_nodelay(true));

        let st = Arc::clone(&state);
        let pl = pools.clone();
        let cr = cert_resolver.clone();
        let mt = Arc::clone(&metrics);
        let au = auth.clone();
        let tls = tls_acceptor.clone();
        let mut sd = shutdown_rx.clone();

        tokio::spawn(async move {
            let _slot_guard = slot_guard;
            let serve_fut = async move {
                match tls {
                    Some(acceptor) => {
                        let Ok(Ok(tls_stream)) =
                            tokio::time::timeout(METRICS_HEADER_TIMEOUT, acceptor.accept(tcp)).await
                        else {
                            return;
                        };
                        drop(handle_metrics_http1(tls_stream, au, st, pl, cr, mt).await);
                    }
                    None => {
                        drop(handle_metrics_http1(tcp, au, st, pl, cr, mt).await);
                    }
                }
            };
            tokio::select! {
                biased;
                () = slot_cancel.cancelled() => {}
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
    // Briefly drain unread client request bytes (up to 8 KiB / 50 ms) after `SHUT_WR` (RFC 9112
    // §9.6 graceful close) so closing the socket never emits a TCP RST before the client reads
    // `400` / `401` / `431` responses.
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
    state: Arc<ControlState>,
    pools: ConnectionPools,
    cert_resolver: Option<Arc<ReloadableCertResolver>>,
    metrics: Arc<ControlMetrics>,
) -> std::io::Result<()> {
    // Wrap request buffers in `Zeroizing` so `Authorization: Bearer <token>` bytes are wiped on drop.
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
                    return write_metrics_response(
                        &mut stream,
                        "401 Unauthorized",
                        "WWW-Authenticate: Bearer realm=\"keel-control-metrics\"\r\n",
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
                let rendered = render_prometheus_metrics(
                    &state,
                    &pools,
                    cert_resolver.as_deref(),
                    &metrics,
                    chrono::Utc::now().timestamp(),
                );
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
