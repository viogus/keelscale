//! Lock-free Prometheus `0.0.4` observability counters and gauges for `keelscaled derper` /
//! `keel-derper`.

use std::{
    fmt::Write as _,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use super::{
    server::DerpServerState, tls::ReloadableCertResolver, verify::ReloadableAuthorizedKeys,
};
use crate::metrics_http::escape_prom_label_value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum DerpHandshakeResult {
    Ok = 0,
    Unauthorized = 1,
    RateLimited = 2,
    Error = 3,
}

impl DerpHandshakeResult {
    const ALL: [(Self, &'static str); 4] = [
        (Self::Ok, "ok"),
        (Self::Unauthorized, "unauthorized"),
        (Self::RateLimited, "rate_limited"),
        (Self::Error, "error"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum DerpReloadTarget {
    Tls = 0,
    AuthorizedKeys = 1,
}

impl DerpReloadTarget {
    const ALL: [(Self, &'static str); 2] = [
        (Self::Tls, "tls"),
        (Self::AuthorizedKeys, "authorized_keys"),
    ];
}

/// Lock-free atomic counters tracking DERP handshakes, packet relay/drop counts, STUN queries,
/// and `SIGHUP`/mtime reloads.
pub(crate) struct DerperMetrics {
    started_at: Instant,
    handshakes: [AtomicU64; 4],
    packets_relayed_total: AtomicU64,
    packets_relayed_bytes_total: AtomicU64,
    packets_dropped_total: AtomicU64,
    stun_requests_total: AtomicU64,
    reloads_ok: [AtomicU64; 2],
    reloads_err: [AtomicU64; 2],
}

impl Default for DerperMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl DerperMetrics {
    pub(crate) fn new() -> Self {
        Self {
            started_at: Instant::now(),
            handshakes: std::array::from_fn(|_| AtomicU64::new(0)),
            packets_relayed_total: AtomicU64::new(0),
            packets_relayed_bytes_total: AtomicU64::new(0),
            packets_dropped_total: AtomicU64::new(0),
            stun_requests_total: AtomicU64::new(0),
            reloads_ok: std::array::from_fn(|_| AtomicU64::new(0)),
            reloads_err: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    pub(crate) fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    #[inline]
    pub(crate) fn record_handshake(&self, res: DerpHandshakeResult) {
        self.handshakes[res as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_packet_relayed(&self, payload_bytes: usize) {
        self.packets_relayed_total.fetch_add(1, Ordering::Relaxed);
        self.packets_relayed_bytes_total
            .fetch_add(payload_bytes as u64, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_packet_dropped(&self) {
        self.packets_dropped_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_stun_request(&self) {
        self.stun_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_reload(&self, target: DerpReloadTarget, ok: bool) {
        if ok {
            self.reloads_ok[target as usize].fetch_add(1, Ordering::Relaxed);
        } else {
            self.reloads_err[target as usize].fetch_add(1, Ordering::Relaxed);
        }
    }
}

static DERPER_VERSION_ESCAPED: LazyLock<String> =
    LazyLock::new(|| escape_prom_label_value(env!("CARGO_PKG_VERSION")));

pub(crate) fn render_derper_prometheus_metrics(
    state: &DerpServerState,
    auth_keys: Option<&ReloadableAuthorizedKeys>,
    cert_resolver: &ReloadableCertResolver,
    now_unix: i64,
) -> String {
    let mut out = String::with_capacity(4096);
    let version_escaped = DERPER_VERSION_ESCAPED.as_str();
    let m = &state.metrics;

    let _ = writeln!(
        out,
        "# HELP keel_derper_build_info Static build metadata for keel-derper.\n\
         # TYPE keel_derper_build_info gauge\n\
         keel_derper_build_info{{version=\"{version_escaped}\"}} 1"
    );
    let _ = writeln!(
        out,
        "# HELP keel_derper_uptime_seconds Monotonic seconds elapsed since keel-derper started.\n\
         # TYPE keel_derper_uptime_seconds gauge\n\
         keel_derper_uptime_seconds {}",
        m.uptime_secs()
    );
    let _ = writeln!(
        out,
        "# HELP keel_derper_client_verification_enabled 1 if --authorized-keys-file or --verify-socket admission is active, 0 if open.\n\
         # TYPE keel_derper_client_verification_enabled gauge\n\
         keel_derper_client_verification_enabled {}",
        u8::from(state.verifier.is_configured())
    );
    let _ = writeln!(
        out,
        "# HELP keel_derper_clients_active Currently connected authenticated DERP client sessions.\n\
         # TYPE keel_derper_clients_active gauge\n\
         keel_derper_clients_active {}",
        state.active_client_connections()
    );
    let _ = writeln!(
        out,
        "# HELP keel_derper_authorized_keys Static node keys currently loaded from --authorized-keys-file (0 if unset).\n\
         # TYPE keel_derper_authorized_keys gauge\n\
         keel_derper_authorized_keys {}",
        auth_keys.map_or(0, ReloadableAuthorizedKeys::len)
    );

    if let Some(not_after) = cert_resolver.leaf_not_after_unix() {
        let remaining = not_after.saturating_sub(now_unix);
        let _ = writeln!(
            out,
            "# HELP keel_derper_tls_cert_not_after_timestamp_seconds Active leaf X.509 certificate notAfter Unix epoch timestamp.\n\
             # TYPE keel_derper_tls_cert_not_after_timestamp_seconds gauge\n\
             keel_derper_tls_cert_not_after_timestamp_seconds {not_after}\n\
             # HELP keel_derper_tls_cert_remaining_seconds Seconds remaining before active leaf X.509 certificate expiry (negative if expired).\n\
             # TYPE keel_derper_tls_cert_remaining_seconds gauge\n\
             keel_derper_tls_cert_remaining_seconds {remaining}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP keel_derper_handshakes_total DERP client handshake outcomes partitioned by result.\n\
         # TYPE keel_derper_handshakes_total counter"
    );
    for (res, label) in DerpHandshakeResult::ALL {
        let count = m.handshakes[res as usize].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "keel_derper_handshakes_total{{result=\"{label}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP keel_derper_packets_relayed_total DERP client-to-client packets enqueued for relay.\n\
         # TYPE keel_derper_packets_relayed_total counter\n\
         keel_derper_packets_relayed_total {}\n\
         # HELP keel_derper_packets_relayed_bytes_total Payload bytes enqueued for DERP client-to-client relay.\n\
         # TYPE keel_derper_packets_relayed_bytes_total counter\n\
         keel_derper_packets_relayed_bytes_total {}\n\
         # HELP keel_derper_packets_dropped_total DERP packets dropped due to absent target, queue full, or sender rate limits.\n\
         # TYPE keel_derper_packets_dropped_total counter\n\
         keel_derper_packets_dropped_total {}",
        m.packets_relayed_total.load(Ordering::Relaxed),
        m.packets_relayed_bytes_total.load(Ordering::Relaxed),
        m.packets_dropped_total.load(Ordering::Relaxed),
    );
    let _ = writeln!(
        out,
        "# HELP keel_derper_stun_requests_total Valid RFC 5389 UDP STUN Binding Requests served.\n\
         # TYPE keel_derper_stun_requests_total counter\n\
         keel_derper_stun_requests_total {}",
        m.stun_requests_total.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP keel_derper_reloads_total Live SIGHUP and mtime-triggered reload outcomes.\n\
         # TYPE keel_derper_reloads_total counter"
    );
    for (target, label) in DerpReloadTarget::ALL {
        let ok = m.reloads_ok[target as usize].load(Ordering::Relaxed);
        let err = m.reloads_err[target as usize].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "keel_derper_reloads_total{{target=\"{label}\",result=\"ok\"}} {ok}\n\
             keel_derper_reloads_total{{target=\"{label}\",result=\"err\"}} {err}"
        );
    }

    out
}
