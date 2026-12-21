use alloc::{collections::VecDeque, string::String};
use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use std::sync::Arc;

use tokio::{sync::Semaphore, task::JoinSet};
use ts_control_serde::{C2NVIPServicesResponse, PingRequest, PingType};
use ts_http_util::{BytesBody, ClientExt, EmptyBody, Http2, Method, Request};
use url::Url;

use crate::StateUpdate;

/// Maximum accepted length of `PingRequest.url` on the wire.
const MAX_PING_URL_LEN: usize = 4096;

/// Bounded deduplication window for recently handled `PingRequest.url` values.
const RECENT_PING_URLS_CAP: usize = 32;

/// Maximum concurrent off-Noise HTTP/TLS `HEAD` ping callbacks per `/machine/map` session.
pub(super) const MAX_INFLIGHT_HEAD_PINGS: usize = 4;

/// Maximum `PingRequest.types` entries accepted per control frame.
const MAX_PING_TYPES: usize = 8;

/// DNS lookup deadline for external `HEAD` ping callbacks.
const HEAD_PING_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-address TCP connect timeout for external `HEAD` ping callbacks so unreachable dual-stack
/// entries cannot consume the entire [`HEAD_PING_TIMEOUT`] before fallback families are tried.
const HEAD_PING_PER_ADDR_CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);

/// End-to-end deadline for answering a URL-only `HEAD` or `c2n` `PingRequest`.
const HEAD_PING_TIMEOUT: Duration = Duration::from_secs(10);

/// Path requested via a Control-to-Node (C2N) [`ts_control_serde::PingRequest`] to invoke the C2N
/// echo handler, which writes the request body back.
///
/// Method-agnostic, as upstream is: it registers this one as `req("/echo")`, the no-method form its
/// route table documents as the fallback for any method.
const C2N_PATH_ECHO: &str = "/echo";
/// Path requested in HTTP GET via a C2N [`ts_control_serde::PingRequest`] to fetch the VIP services
/// this node hosts (Go `c2n` `GET /vip-services`). Answered with a JSON
/// [`C2NVIPServicesResponse`].
///
/// Unlike [`C2N_PATH_ECHO`] this route is **method-specific**: upstream registers it as
/// `req("GET /vip-services")`, so any other method on it is a
/// [bad-method refusal](C2N_BAD_METHOD), not a response.
const C2N_PATH_VIP_SERVICES: &str = "/vip-services";
/// C2N URL path **prefix** under which requests are proxied into this node's LocalAPI, whatever the
/// LocalAPI version (`v0`, `v1`, …). Go `feature/remoteconfig`'s `c2nPrefix`, registered with
/// `ipnlocal.RegisterC2NPrefix`. Unlike every other route here this matches by prefix, so it is
/// tried only after the exact-path handlers above miss (Go `handleC2N` does the same).
const C2N_PREFIX_REMOTE_API: &str = "/remoteapi/localapi/";
/// The portion of [`C2N_PREFIX_REMOTE_API`] stripped from an incoming c2n path to yield the LocalAPI
/// path (Go `feature/remoteconfig`'s `localAPIStrip`).
const C2N_REMOTE_API_STRIP: &str = "/remoteapi";
/// What a stripped [`C2N_PREFIX_REMOTE_API`] path must begin with to be a LocalAPI path. Go
/// re-checks this after the strip so a mis-registered prefix cannot proxy somewhere else.
const C2N_LOCAL_API_PREFIX: &str = "/localapi/";
/// HTTP 400 Bad Request response sent for all unimplemented C2N methods/paths.
const C2N_PATH_UNKNOWN: &str = "HTTP/1.1 400 Bad Request\r\n\r\nunknown c2n path";
/// HTTP 405 Method Not Allowed response sent when a path this node *does* serve is requested with
/// a method that path does not serve.
///
/// Go `handleC2N` (`ipn/ipnlocal/c2n.go`) keeps `c2nHandlerPaths` — every registered path with its
/// method dropped — purely to split its final refusal in two: a path in that set answers
/// `http.Error(w, "bad method", http.StatusMethodNotAllowed)`, and only a path outside it gets
/// [`C2N_PATH_UNKNOWN`]. The distinction is the useful half of the answer, because it tells control
/// "this build has the feature, retry it correctly" rather than "this build does not have it".
const C2N_BAD_METHOD: &str = "HTTP/1.1 405 Method Not Allowed\r\n\r\nbad method";
/// HTTP 403 Forbidden response sent when control invokes the `/remoteapi/localapi/*` proxy but the
/// local machine has not opted in via [`crate::Config::remote_config`] (Go
/// `handleC2NRemoteAPI`'s `http.Error(w, "remote config not enabled by local machine",
/// http.StatusForbidden)`).
const C2N_REMOTE_CONFIG_DISABLED: &str =
    "HTTP/1.1 403 Forbidden\r\n\r\nremote config not enabled by local machine";
/// HTTP 400 Bad Request response sent when a `/remoteapi/…` path does not survive the
/// `/remoteapi` strip into a `/localapi/` path (Go `handleC2NRemoteAPI`'s three
/// `http.Error(w, "unexpected remote-config path", http.StatusBadRequest)` refusals).
const C2N_REMOTE_API_BAD_PATH: &str =
    "HTTP/1.1 400 Bad Request\r\n\r\nunexpected remote-config path";
/// The start of an HTTP/1.1 200 response with no headers, just missing the body. Intended for use
/// with C2N echo responses, which can append the request body.
const C2N_RESPONSE_ECHO_PREAMBLE: &str = "HTTP/1.1 200 OK\r\n\r\n";

/// Build the full HTTP/1.1 response to a c2n `GET /vip-services` request from a node's config: a
/// `200 OK` with a JSON [`C2NVIPServicesResponse`] body listing the validated hosted VIP services
/// and their hash (which matches the `HostInfo.ServicesHash` the node advertises). Factored out as a
/// pure function so the response shape is unit-testable without a live control connection.
fn build_vip_services_response(config: &crate::Config) -> String {
    let vip_services = config.advertised_vip_services();
    let services_hash = crate::services_hash(&vip_services);
    let response = C2NVIPServicesResponse {
        vip_services,
        services_hash,
    };
    // Serialization of an owned VIP-service list never fails; fall back to an empty list on the
    // impossible error rather than panicking in the network loop.
    let body = serde_json::to_string(&response).unwrap_or_else(|_| {
        tracing::error!("serializing c2n /vip-services response");
        String::from(r#"{"VIPServices":[],"ServicesHash":""}"#)
    });
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}")
}

/// Route a parsed C2N request to the full HTTP/1.1 response this node sends back to control.
///
/// This mirrors Go's `handleC2N` (`ipn/ipnlocal/c2n.go`), including its dispatch *order*: exact
/// method-and-path matches are tried first, then exact path matches for the routes registered
/// without a method, then the prefix handlers registered with `ipnlocal.RegisterC2NPrefix`. Only
/// then does Go refuse, and it refuses in one of two ways — `405 bad method` if the path is one it
/// serves under some other method, `400 unknown c2n path` otherwise. Only the routes listed below
/// are registered here; both refusals are the contract for everything else, so they are asserted by
/// test rather than left implicit.
///
/// The method half of a route is part of the port, not decoration. Upstream registers `/echo` with
/// no method (its `req()` helper's documented "fallback" form, matching any method) but
/// `/vip-services` as `GET` only, so this node answers an `/echo` of any method and refuses a
/// non-`GET` `/vip-services` with `405`. The refusals are not interchangeable: a `400` would tell
/// control this build has no VIP-services support at all, which would be a lie, and a `200` would
/// tell it a write-shaped request had been accepted.
///
/// Go's 405 set is every path in its route table, including the many handlers this tree does not
/// implement (`/update`, `/sockstats`, `/posture/identity`, …). Those paths are deliberately *not*
/// in the set here: this node has no handler for them under any method, so `400 unknown c2n path` is
/// the honest answer and a `405` would claim a feature that is absent.
///
/// The one prefix route is [`C2N_PREFIX_REMOTE_API`] — the LocalAPI proxy — and it exists only when
/// a [`LocalApi`](crate::LocalApi) is installed on the config, mirroring upstream's
/// `feature/remoteconfig` build tag: with the feature omitted, `RegisterC2NPrefix` is never called,
/// no prefix matches, and the path takes the same 400 as any other unknown path. Its capability
/// version (142) is not declared either — the declaration is held at 125 for the reasons below — so
/// control does not yet know to send one. The route is here so that raising the declaration is a
/// declaration change and not also a port.
///
/// ## Debug paths this node deliberately does not serve
///
/// Upstream gained three c2n debug endpoints that this tree has no subsystem to answer, so they
/// take the 400 fallthrough like any other unregistered path:
///
/// - `GET|POST /debug/netmap` (Go `handleC2NDebugNetMap`, `ipn/ipnlocal/c2n.go`) marshals the
///   client's whole `netmap.NetworkMap` — returned as an opaque `json.RawMessage` inside
///   `tailcfg.C2NDebugNetmapResponse` precisely because that struct is Go-internal and unstable —
///   and, for a `POST`, re-derives a *candidate* netmap from a supplied `MapResponse` via
///   `controlclient.NetmapFromMapResponseForDebug`. There is no `NetworkMap` aggregate in this
///   tree at all: the netmap arrives as a stream of [`StateUpdate`] deltas and is accumulated by
///   the runtime's peer tracker, which this responder cannot see. Answering with an approximation
///   would be worse than the 400 — control unmarshals the body into Go's `netmap.NetworkMap`, so
///   every field we could not fill would silently read back as a zero value rather than as
///   "unknown".
/// - `/debug/health` (Go `handleC2NDebugHealth`, `ipn/ipnlocal/c2n.go`) marshals
///   `health.Tracker.CurrentState()`. This fork has no health subsystem — see the `LockedOut`
///   discussion in `ts_runtime::control_runner`, which logs where Go would raise a health warning.
/// - `/debug/tka/log` (Go `handleC2NDebugTKALog`, `feature/tailnetlock/tailnetlock.go`) serves the
///   Tailnet Lock AUM chain; Tailnet Lock is not supported here.
///
/// The declared [`CapabilityVersion::CURRENT`](ts_capability::CapabilityVersion::CURRENT) is
/// held below the versions that promise these handlers (127, 128 and 138) so the declaration and
/// the responder agree; see that constant's documentation before raising it.
async fn build_c2n_response(request: &Request<String>, config: &crate::Config) -> String {
    let c2n_request_path = request.uri().path();
    let c2n_request_method = request.method();
    // Exact-path handlers first, each matching on the method its upstream registration names.
    match c2n_request_path {
        // Go registers this one as `req("/echo")` — the no-method form, which its comment documents
        // as the fallback for *any* method — so every method reaches the echo handler.
        C2N_PATH_ECHO => {
            tracing::trace!(c2n_request_path, "handling c2n echo");
            return format!("{}{}", C2N_RESPONSE_ECHO_PREAMBLE, request.body());
        }
        // `req("GET /vip-services")`, so only a GET is served here; anything else falls through to
        // the bad-method refusal below rather than being answered as though it were a GET.
        C2N_PATH_VIP_SERVICES if *c2n_request_method == Method::GET => {
            tracing::trace!(c2n_request_path, "handling c2n vip-services fetch");
            return build_vip_services_response(config);
        }
        _ => {}
    }
    // Then prefix handlers, exactly as Go walks `c2nPrefixHandlers` after both exact-match lookups
    // miss. Registered only when this node has a LocalAPI to proxy into (see the fn docs).
    if let Some(local_api) = &config.local_api
        && c2n_request_path.starts_with(C2N_PREFIX_REMOTE_API)
    {
        tracing::trace!(
            c2n_request_path,
            "handling c2n remote-config localapi proxy"
        );
        return handle_c2n_remote_api(request, local_api.as_ref(), config.remote_config).await;
    }
    // Last, Go's split refusal: a path this node serves, reached with a method it does not serve, is
    // a 405 rather than a 400. The set to check against is this node's *own* route table with the
    // methods dropped (Go's `c2nHandlerPaths`), which here is `/echo` and `/vip-services` — and
    // `/echo` serves every method, so only `/vip-services` can land on this branch.
    if c2n_request_path == C2N_PATH_VIP_SERVICES {
        tracing::debug!(
            c2n_request_path,
            %c2n_request_method,
            "c2n path does not serve this method"
        );
        return C2N_BAD_METHOD.to_string();
    }
    tracing::debug!(c2n_request_path, "no handler for c2n path");
    C2N_PATH_UNKNOWN.to_string()
}

/// Proxy a c2n request under `/remoteapi/localapi/*` into this node's LocalAPI at `/localapi/*`,
/// with full read/write permission, when the local machine has opted in via
/// [`Config::remote_config`](crate::Config::remote_config).
///
/// A faithful port of Go `handleC2NRemoteAPI` (`feature/remoteconfig/remoteconfig.go`), refusals
/// included and in upstream's order:
///
/// 1. The pref gate comes **first**: with `RemoteConfig` off the answer is
///    `403 remote config not enabled by local machine`, and the path is never even parsed. This is
///    the whole of the authorization decision — upstream builds the proxied LocalAPI handler with
///    `Actor: ipnauth.Self`, `PermitRead`/`PermitWrite` set and no `RequiredPassword`, so nothing
///    downstream re-checks it.
/// 2. The prefix is re-checked inside the handler, so a mis-registered prefix refuses with
///    `400 unexpected remote-config path` instead of proxying an unrelated path.
/// 3. `/remoteapi` is stripped; if the strip changed nothing Go refuses "rather than looping".
///    Here that case *is* the failed `strip_prefix`, so the two collapse into one refusal.
/// 4. The stripped path must land under `/localapi/`, else the same 400. Upstream's own comment is
///    that the rewrite must not be able to aim the LocalAPI handler at an arbitrary path.
///
/// Only then is the request handed to the LocalAPI. The query string rides along: Go rewrites
/// `URL.Path` only, leaving `RawQuery` untouched, so a LocalAPI endpoint that reads query
/// parameters still sees them.
async fn handle_c2n_remote_api(
    request: &Request<String>,
    local_api: &dyn crate::LocalApi,
    remote_config: bool,
) -> String {
    if !remote_config {
        tracing::debug!("refusing c2n remote-config request: pref not enabled by local machine");
        return C2N_REMOTE_CONFIG_DISABLED.to_string();
    }
    let path = request.uri().path();
    if !path.starts_with(C2N_PREFIX_REMOTE_API) {
        tracing::debug!(
            c2n_request_path = path,
            "remote-config path outside the c2n prefix"
        );
        return C2N_REMOTE_API_BAD_PATH.to_string();
    }
    let Some(local_api_path) = path
        .strip_prefix(C2N_REMOTE_API_STRIP)
        .filter(|stripped| stripped.starts_with(C2N_LOCAL_API_PREFIX))
    else {
        tracing::debug!(
            c2n_request_path = path,
            "remote-config path is not a LocalAPI path"
        );
        return C2N_REMOTE_API_BAD_PATH.to_string();
    };
    let lower = local_api_path.to_ascii_lowercase();
    let bad_segment = local_api_path.contains("//")
        || local_api_path.contains('\\')
        || local_api_path
            .split('/')
            .any(|seg| seg == "." || seg == "..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c");
    if bad_segment {
        tracing::debug!(
            c2n_request_path = path,
            "refusing c2n remote-config path with traversal or ambiguous encoding"
        );
        return C2N_REMOTE_API_BAD_PATH.to_string();
    }
    let target = match request.uri().query() {
        Some(query) => format!("{local_api_path}?{query}"),
        None => local_api_path.to_string(),
    };
    local_api
        .serve(request.method().as_str(), &target, request.body())
        .await
}

#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
pub enum PingError {
    #[error("HTTP error")]
    Http,
    #[error("URL parsing error")]
    Url,
    #[error("Ping request with invalid format (missing payload)")]
    MessageFormat,
    #[error("Network error")]
    NetworkError,
}

impl From<ts_http_util::Error> for PingError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "HTTP error handling ping");

        if crate::http_error_is_recoverable(error) {
            PingError::NetworkError
        } else {
            PingError::Http
        }
    }
}

impl From<url::ParseError> for PingError {
    fn from(error: url::ParseError) -> Self {
        tracing::error!(%error, "Error parsing URL");
        PingError::Url
    }
}

/// Parses the payload of a Control-to-Node (C2N) [`ts_control_serde::PingRequest`] as an HTTP/1.1
/// request, or returns an error.
fn parse_c2n_ping(payload: &str) -> Result<Request<String>, PingError> {
    let req = ts_http_util::http1::parse_request(payload.as_bytes())?;
    tracing::trace!(
        payload_len = req.body().len(),
        payload = req.body(),
        "extracted payload from ping request body"
    );
    Ok(req)
}

/// Bounded ring buffer of recently handled `PingRequest.url` values.
///
/// Per `tailcfg.PingRequest` (`crates/ts_control_serde/src/ping.rs`) and upstream Go
/// `controlclient.Direct.isUniquePingRequest`, every legitimate control ping uses a unique URL
/// (e.g. `/machine/ping-response?id=<pingID>` or `/c2n/s1/<node>/<nonce>`), and duplicate
/// deliveries of an already-seen URL must be ignored.
#[derive(Debug, Default)]
pub(super) struct RecentPingUrls {
    seen: VecDeque<String>,
}

impl RecentPingUrls {
    /// Returns `true` if `url` is a valid non-duplicate candidate without recording it yet.
    pub(super) fn is_fresh_valid(&self, url: &str) -> bool {
        !url.is_empty()
            && url.len() <= MAX_PING_URL_LEN
            && !self.seen.iter().any(|existing| existing == url)
    }

    /// Records `url` if it is non-empty, within [`MAX_PING_URL_LEN`], and not currently in the
    /// deduplication window. Returns `true` when the caller should handle this ping.
    pub(super) fn insert(&mut self, url: &str) -> bool {
        if !self.is_fresh_valid(url) {
            return false;
        }
        if self.seen.len() >= RECENT_PING_URLS_CAP {
            self.seen.pop_front();
        }
        self.seen.push_back(String::from(url));
        true
    }
}

/// Validates basic wire invariants on a `PingRequest.url`: bounded length, no embedded userinfo
/// credentials, and a normal origin-form path (`/...`, never `//authority/...`).
fn validate_ping_url_basics(url: &Url) -> Result<(), PingError> {
    if url.as_str().is_empty()
        || url.as_str().len() > MAX_PING_URL_LEN
        || !url.username().is_empty()
        || url.password().is_some()
        || !url.path().starts_with('/')
        || url.path().starts_with("//")
    {
        tracing::warn!(url = %url, "rejecting malformed PingRequest callback URL");
        return Err(PingError::Url);
    }
    Ok(())
}

/// Rewrites a Noise-bound callback URL onto `control_url`'s scheme/authority while preserving
/// `target`'s exact path and query string (`?id=...`) and stripping any fragment.
///
/// Avoids `Url::join(target.path())`, which both drops query parameters and treats a leading `//`
/// path as a network-path authority replacement.
fn noise_callback_url(control_url: &Url, target: &Url) -> Result<Url, PingError> {
    validate_ping_url_basics(target)?;
    let mut url = control_url.clone();
    url.set_path(target.path());
    url.set_query(target.query());
    url.set_fragment(None);
    Ok(url)
}

/// Whether `a` and `b` share the exact same `(scheme, host, effective_port)` origin.
fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host().is_some()
        && a.host() == b.host()
        && a.port_or_known_default().is_some()
        && a.port_or_known_default() == b.port_or_known_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalHeadMode {
    SameOriginHttp,
    SameOriginHttps,
    OffOriginHttps,
}

/// Classifies and validates an off-Noise (`url_is_noise == false`) `HEAD` callback URL.
///
/// - `https://` on the same origin as `control_url` dials directly via `http1::connect_tls`.
/// - `http://` is permitted **only** when `target` is same-origin with an `http://` `control_url`
///   and HTTP control bootstrap is explicitly enabled (`allow_http_key_fetch` or compile-time
///   `insecure-keyfetch`); `https -> http` downgrades and off-origin `http://` are always rejected.
/// - Off-origin `https://` requires every resolved IP to be a globally routable public unicast
///   address ([`is_forbidden_off_origin_ping_ip`]) and dials the validated `SocketAddr` directly
///   to prevent SSRF and DNS-rebinding TOCTOU.
fn validate_external_head_url(
    target: &Url,
    control_url: &Url,
    allow_http_key_fetch: bool,
    exit_node_configured: bool,
) -> Result<ExternalHeadMode, PingError> {
    validate_ping_url_basics(target)?;
    let Some(port) = target.port_or_known_default() else {
        return Err(PingError::Url);
    };
    if target.host_str().is_none() {
        return Err(PingError::Url);
    }
    match target.scheme() {
        "https" => {
            if is_same_origin(target, control_url) {
                Ok(ExternalHeadMode::SameOriginHttps)
            } else if exit_node_configured {
                tracing::warn!(
                    url = %target,
                    "refusing off-origin PingRequest callback while exit node is configured (anti-leak)"
                );
                Err(PingError::Url)
            } else if port != 443 {
                tracing::warn!(
                    url = %target,
                    port,
                    "refusing off-origin HTTPS PingRequest callback on non-443 port"
                );
                Err(PingError::Url)
            } else {
                Ok(ExternalHeadMode::OffOriginHttps)
            }
        }
        "http" => {
            let http_permitted = allow_http_key_fetch || cfg!(feature = "insecure-keyfetch");
            if http_permitted && is_same_origin(target, control_url) {
                Ok(ExternalHeadMode::SameOriginHttp)
            } else {
                tracing::warn!(
                    url = %target,
                    "refusing plaintext HTTP PingRequest callback URL"
                );
                Err(PingError::Url)
            }
        }
        _ => {
            tracing::warn!(url = %target, "refusing unsupported PingRequest URL scheme");
            Err(PingError::Url)
        }
    }
}

/// Returns `true` if `ip` is forbidden on a DNS-resolved **same-origin** `PingRequest` callback
/// when `control_url` was configured as a hostname (blocking DNS rebinding to loopback, cloud IMDS,
/// Azure WireServer, Tailscale/CGNAT `100.64.0.0/10`, multicast, or unspecified addresses while
/// still allowing RFC 1918 self-hosted LAN / Docker Headscale instances).
fn is_forbidden_same_origin_rebind_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 0
                || oct[0] >= 240
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18)
                || (oct[0] == 192 && oct[1] == 88 && oct[2] == 99)
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64)
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
            let is_v4_compat = seg[..6] == [0, 0, 0, 0, 0, 0];
            let is_siit = seg[..6] == [0, 0, 0, 0, 0xffff, 0];
            let is_6to4 = seg[0] == 0x2002;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            let is_doc = (seg[0] == 0x2001 && seg[1] == 0x0db8)
                || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0);
            let is_discard = seg[0] == 0x0100 && seg[1..4] == [0, 0, 0];
            let is_orchid = seg[0] == 0x2001 && (0x0010..=0x003f).contains(&seg[1]);
            let is_bench = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0;
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_non_global_non_ula = (seg[0] & 0xe000) != 0x2000 && !v6.is_unique_local();
            let is_ts_ula = seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0;
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || is_nat64
                || is_v4_compat
                || is_siit
                || is_6to4
                || is_teredo
                || is_doc
                || is_discard
                || is_orchid
                || is_bench
                || is_site_local
                || is_non_global_non_ula
                || is_ts_ula
                || is_aws_imds_v6
        }
    }
}

fn is_private_or_ula(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

/// Returns `true` if `ip` must never be dialed for an **off-origin** `PingRequest` callback
/// (loopback, RFC 1918, CGNAT/Tailscale `100.64.0.0/10`, link-local/IMDS, cloud WireServer,
/// multicast, documentation/benchmark/reserved, ULA, NAT64, Teredo, 6to4, ORCHID, or non-global IPv6).
fn is_forbidden_off_origin_ping_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 0 // 0.0.0.0/8 ("this network")
                || v4.is_loopback() // 127.0.0.0/8
                || v4.is_private() // 10/8, 172.16/12, 192.168/16
                || v4.is_link_local() // 169.254.0.0/16 (cloud IMDS)
                || v4.is_multicast() // 224.0.0.0/4
                || v4.is_broadcast() // 255.255.255.255
                || v4.is_documentation() // 192.0.2/24, 198.51.100/24, 203.0.113/24
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // 100.64.0.0/10 (CGNAT / Tailscale / Alibaba IMDS)
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // 192.0.0.0/24
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18) // 198.18.0.0/15 (benchmarking)
                || (oct[0] == 192 && oct[1] == 88 && oct[2] == 99) // 192.88.99.0/24 (6to4 relay)
                || (oct[0] & 0xf0) == 240 // 240.0.0.0/4 (Class E reserved)
                || v4 == Ipv4Addr::new(168, 63, 129, 16) // Azure WireServer
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || (seg[0] & 0xe000) != 0x2000 // outside IANA global unicast 2000::/3 (blocks ::/96, 64:ff9b::/96 NAT64, 100::/64)
                || seg[0] == 0x2002 // 2002::/16 deprecated 6to4 (RFC 7526)
                || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0) // 3fff::/20 documentation (RFC 9637)
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 documentation
                || (seg[0] == 0x2001 && seg[1] == 0x0000) // 2001::/32 Teredo
                || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000) // 2001:2::/48 benchmarking
                || (seg[0] == 0x2001 && (0x0010..=0x003f).contains(&seg[1])) // ORCHID / ORCHIDv2 / Drone Remote ID / 2001:10..=3f::/32
        }
    }
}

fn strip_ipv6_brackets(host_raw: &str) -> &str {
    host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw)
}

fn interleave_address_families(
    addrs: alloc::vec::Vec<core::net::SocketAddr>,
) -> alloc::vec::Vec<core::net::SocketAddr> {
    let mut v4s = alloc::vec::Vec::new();
    let mut v6s = alloc::vec::Vec::new();
    let first_is_v6 = addrs.first().is_some_and(|a| a.is_ipv6());
    for a in addrs {
        if a.is_ipv6() {
            v6s.push(a);
        } else {
            v4s.push(a);
        }
    }
    let mut out = alloc::vec::Vec::with_capacity(v4s.len() + v6s.len());
    let mut i4 = v4s.into_iter();
    let mut i6 = v6s.into_iter();
    loop {
        let (a, b) = if first_is_v6 {
            (i6.next(), i4.next())
        } else {
            (i4.next(), i6.next())
        };
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(x) = a {
            out.push(x);
        }
        if let Some(y) = b {
            out.push(y);
        }
    }
    out
}

async fn connect_validated_same_origin(
    target: &Url,
    tls_enabled: bool,
    control_peer_ip: Option<IpAddr>,
    exit_node_configured: bool,
) -> Result<ts_http_util::Http1<EmptyBody>, PingError> {
    let host_raw = target.host_str().ok_or(PingError::Url)?;
    let host = strip_ipv6_brackets(host_raw);
    let port = target.port_or_known_default().ok_or(PingError::Url)?;
    let is_ip_literal = host.parse::<IpAddr>().is_ok();
    let is_explicit_localhost =
        host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.");

    // Under an active exit node, pin directly to the already-connected `control_peer_ip` without
    // emitting an underlay DNS lookup (`[M-01]`), preventing both DNS leaks and false rejections
    // on multi-A/dual-stack control hostnames.
    let addrs = if exit_node_configured && !is_ip_literal && !is_explicit_localhost {
        let Some(peer_ip) = control_peer_ip.map(|ip| ip.to_canonical()) else {
            tracing::warn!(
                host,
                "refusing same-origin HEAD ping without pinned control peer IP under exit node"
            );
            return Err(PingError::Url);
        };
        if is_forbidden_same_origin_rebind_ip(peer_ip) {
            tracing::warn!(host, %peer_ip, "refusing same-origin HEAD ping to forbidden pinned peer IP");
            return Err(PingError::Url);
        }
        vec![SocketAddr::new(peer_ip, port)]
    } else {
        let resolved = tokio::time::timeout(
            HEAD_PING_CONNECT_TIMEOUT,
            ts_http_util::lookup_host_marked(host, port),
        )
        .await
        .map_err(|_| PingError::NetworkError)?
        .map_err(|e| {
            tracing::warn!(error = %e, host, "resolving same-origin HEAD ping host failed");
            PingError::NetworkError
        })?;

        let valid_localhost = is_explicit_localhost
            && resolved
                .iter()
                .all(|addr| addr.ip().to_canonical().is_loopback());
        let any_forbidden = !is_ip_literal
            && !valid_localhost
            && resolved
                .iter()
                .any(|addr| is_forbidden_same_origin_rebind_ip(addr.ip()));
        if resolved.is_empty() || any_forbidden {
            tracing::warn!(
                host,
                "refusing same-origin HEAD ping resolving to forbidden IP"
            );
            return Err(PingError::Url);
        }
        let any_private = !is_ip_literal
            && !valid_localhost
            && resolved.iter().any(|addr| is_private_or_ula(addr.ip()));
        if any_private {
            let Some(peer_ip) = control_peer_ip
                .map(|ip| ip.to_canonical())
                .filter(|ip| is_private_or_ula(*ip))
            else {
                tracing::warn!(
                    host,
                    "refusing same-origin HEAD ping resolving to private/ULA IP without matching private control peer"
                );
                return Err(PingError::Url);
            };
            let pinned: Vec<SocketAddr> = resolved
                .into_iter()
                .filter(|addr| addr.ip().to_canonical() == peer_ip)
                .collect();
            if pinned.is_empty() {
                tracing::warn!(
                    host,
                    "refusing same-origin HEAD ping: pinned control peer IP absent from DNS response"
                );
                return Err(PingError::Url);
            }
            pinned
        } else {
            resolved
        }
    };

    let mut tcp = None;
    for addr in interleave_address_families(addrs) {
        if let Ok(stream) =
            ts_http_util::connect_tcp_marked(addr, Some(HEAD_PING_PER_ADDR_CONNECT_TIMEOUT)).await
        {
            tcp = Some(stream);
            break;
        }
    }
    let tcp = tcp.ok_or(PingError::NetworkError)?;
    if tls_enabled {
        let server_name = ts_http_util::tls::server_name(target)
            .ok_or(PingError::Url)?
            .to_owned();
        let tls = ts_http_util::tls::connect_alpn(server_name, tcp, [b"http/1.1".to_vec()])
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "TLS handshake for same-origin HEAD ping failed");
                PingError::NetworkError
            })?;
        Ok(ts_http_util::http1::connect(tls).await?)
    } else {
        Ok(ts_http_util::http1::connect(tcp).await?)
    }
}

/// Dials an off-origin `https://` target after resolving once and verifying that every returned
/// address is a globally routable public IP (preventing DNS-rebinding TOCTOU and split-record
/// fallback to private IPs).
async fn connect_validated_off_origin_https(
    target: &Url,
) -> Result<ts_http_util::Http1<EmptyBody>, PingError> {
    let host_raw = target.host_str().ok_or(PingError::Url)?;
    let host = strip_ipv6_brackets(host_raw);
    let port = target.port_or_known_default().ok_or(PingError::Url)?;

    if let Ok(ip) = host.parse::<IpAddr>()
        && is_forbidden_off_origin_ping_ip(ip)
    {
        tracing::warn!(%ip, "refusing off-origin HEAD ping to non-public IP literal");
        return Err(PingError::Url);
    }
    let server_name = ts_http_util::tls::server_name(target)
        .ok_or(PingError::Url)?
        .to_owned();

    let addrs = tokio::time::timeout(
        HEAD_PING_CONNECT_TIMEOUT,
        ts_http_util::lookup_host_marked(host, port),
    )
    .await
    .map_err(|_| PingError::NetworkError)?
    .map_err(|e| {
        tracing::warn!(error = %e, host, "resolving off-origin HEAD ping host failed");
        PingError::NetworkError
    })?;

    if addrs.is_empty()
        || addrs
            .iter()
            .any(|addr| is_forbidden_off_origin_ping_ip(addr.ip()))
    {
        tracing::warn!(
            host,
            "refusing off-origin HEAD ping resolving to non-public IP"
        );
        return Err(PingError::Url);
    }

    let mut tcp = None;
    for addr in interleave_address_families(addrs) {
        if let Ok(stream) =
            ts_http_util::connect_tcp_marked(addr, Some(HEAD_PING_PER_ADDR_CONNECT_TIMEOUT)).await
        {
            tcp = Some(stream);
            break;
        }
    }
    let tcp = tcp.ok_or(PingError::NetworkError)?;
    let tls = ts_http_util::tls::connect_alpn(server_name, tcp, [b"http/1.1".to_vec()])
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "TLS handshake for off-origin HEAD ping failed");
            PingError::NetworkError
        })?;
    Ok(ts_http_util::http1::connect(tls).await?)
}

/// Sends an external (`url_is_noise == false`) HTTP `HEAD` callback bounded by
/// [`HEAD_PING_TIMEOUT`].
async fn send_external_head_ping(
    target: &Url,
    mode: ExternalHeadMode,
    control_peer_ip: Option<IpAddr>,
    exit_node_configured: bool,
    log_success: bool,
) -> Result<(), PingError> {
    let outcome = tokio::time::timeout(HEAD_PING_TIMEOUT, async {
        let client = match mode {
            ExternalHeadMode::SameOriginHttp => {
                connect_validated_same_origin(target, false, control_peer_ip, exit_node_configured)
                    .await?
            }
            ExternalHeadMode::SameOriginHttps => {
                connect_validated_same_origin(target, true, control_peer_ip, exit_node_configured)
                    .await?
            }
            ExternalHeadMode::OffOriginHttps => connect_validated_off_origin_https(target).await?,
        };
        let response = client.head(target, None).await?;
        if !response.status().is_success() {
            tracing::warn!(
                status = %response.status(),
                "control HEAD ping callback returned non-success status"
            );
            return Err(PingError::Http);
        }
        if log_success {
            tracing::info!("answered control HEAD ping request");
        } else {
            tracing::debug!("answered control HEAD ping request");
        }
        Ok(())
    })
    .await;

    match outcome {
        Ok(res) => res,
        Err(_) => {
            tracing::warn!("control HEAD ping callback timed out");
            Err(PingError::NetworkError)
        }
    }
}

/// Sends a `url_is_noise == true` HTTP `HEAD` callback over the established Noise HTTP/2 stream,
/// preserving the callback URL's path and query string (`?id=...`).
async fn send_noise_head_ping(
    ping_request: &PingRequest,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
) -> Result<(), PingError> {
    let callback_url = noise_callback_url(control_url, &ping_request.url)?;
    let response = tokio::time::timeout(HEAD_PING_TIMEOUT, http2_client.head(&callback_url, None))
        .await
        .map_err(|_| {
            tracing::warn!("noise HEAD ping callback timed out");
            PingError::NetworkError
        })??;
    if !response.status().is_success() {
        tracing::warn!(
            status = %response.status(),
            "noise HEAD ping callback returned non-success status"
        );
        return Err(PingError::Http);
    }
    if ping_request.log {
        tracing::info!("answered control noise HEAD ping request");
    } else {
        tracing::debug!("answered control noise HEAD ping request");
    }
    Ok(())
}

/// Answers a non-empty `types` (`c2n`) [`PingRequest`] over `http2_client`.
async fn handle_typed_ping(
    ping_request: &PingRequest,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
    config: &crate::Config,
) -> Result<(), PingError> {
    if ping_request.types.len() > MAX_PING_TYPES {
        tracing::warn!(
            count = ping_request.types.len(),
            max = MAX_PING_TYPES,
            "rejecting PingRequest with excessive types count"
        );
        return Err(PingError::MessageFormat);
    }
    let mut handled_c2n = false;
    for typ in &ping_request.types {
        if typ != &PingType::C2N {
            tracing::warn!(ping_type = ?typ, "ignoring unsupported ping type");
            continue;
        }
        if handled_c2n {
            continue;
        }
        handled_c2n = true;

        let ping_request_body = ping_request.payload.as_ref().ok_or_else(|| {
            tracing::error!("message format error in ping request: missing payload");
            PingError::MessageFormat
        })?;
        let c2n_request = match parse_c2n_ping(ping_request_body) {
            Ok(c2n_request) => {
                tracing::trace!(?c2n_request, "parsed c2n ping");
                c2n_request
            }
            Err(_) => {
                tracing::warn!(?ping_request_body, "ignoring malformed c2n ping");
                continue;
            }
        };

        let c2n_response = build_c2n_response(&c2n_request, config).await;

        let ping_response_url = noise_callback_url(control_url, &ping_request.url)?;
        tracing::trace!(%ping_response_url, ?c2n_response, "posting c2n response");
        let response = tokio::time::timeout(
            HEAD_PING_TIMEOUT,
            http2_client.post(&ping_response_url, None, c2n_response.into()),
        )
        .await
        .map_err(|_| {
            tracing::warn!("c2n ping response POST timed out");
            PingError::NetworkError
        })??;
        if !response.status().is_success() {
            tracing::error!(status = %response.status(), "responding to c2n ping");
        } else {
            tracing::debug!("c2n response sent");
        }
    }

    Ok(())
}

/// Dispatches a [`StateUpdate::ping`] from the `/machine/map` stream loop:
/// - Deduplicates repeated `PingRequest.url` deliveries via [`RecentPingUrls`].
/// - Spawns off-Noise (`types.is_empty() && !url_is_noise`) HTTP/TLS `HEAD` callbacks onto
///   `head_tasks`, gated by `head_sem` ([`MAX_INFLIGHT_HEAD_PINGS`]) and [`HEAD_PING_TIMEOUT`], so
///   a slow or unreachable external callback never blocks `/machine/map` frame reception or leaks
///   unbounded sockets.
/// - Handles Noise-in-band (`url_is_noise == true` `HEAD` and `c2n` `POST`) callbacks directly on
///   `http2_client`.
pub(super) async fn dispatch_map_ping(
    state: &StateUpdate,
    control_url: &Url,
    control_peer_ip: Option<IpAddr>,
    http2_client: &Http2<BytesBody>,
    config: &crate::Config,
    recent_urls: &mut RecentPingUrls,
    head_tasks: &mut JoinSet<()>,
    head_sem: &Arc<Semaphore>,
) -> Result<(), PingError> {
    let Some(ping_request) = &state.ping else {
        return Ok(());
    };
    if !recent_urls.is_fresh_valid(ping_request.url.as_str()) {
        tracing::debug!(url = %ping_request.url, "ignoring duplicate or oversized PingRequest URL");
        return Ok(());
    }

    tracing::trace!(request = ?ping_request, "handling ping request");
    if ping_request.types.is_empty() {
        if ping_request.url_is_noise {
            recent_urls.insert(ping_request.url.as_str());
            return send_noise_head_ping(ping_request, control_url, http2_client).await;
        }
        let exit_node_configured = config.is_exit_node_configured();
        let mode = validate_external_head_url(
            &ping_request.url,
            control_url,
            config.allow_http_key_fetch,
            exit_node_configured,
        )?;
        while head_tasks.try_join_next().is_some() {}
        let Ok(permit) = Arc::clone(head_sem).try_acquire_owned() else {
            tracing::warn!(
                max_inflight = MAX_INFLIGHT_HEAD_PINGS,
                "dropping external HEAD ping: max in-flight probes reached"
            );
            return Ok(());
        };
        recent_urls.insert(ping_request.url.as_str());
        let target = ping_request.url.clone();
        let log_success = ping_request.log;
        head_tasks.spawn(async move {
            let _permit = permit;
            let _ = send_external_head_ping(
                &target,
                mode,
                control_peer_ip,
                exit_node_configured,
                log_success,
            )
            .await;
        });
        return Ok(());
    }

    recent_urls.insert(ping_request.url.as_str());
    handle_typed_ping(ping_request, control_url, http2_client, config).await
}

/// Handles [`ts_control_serde::PingRequest`]s from the control plane to this Tailscale node.
///
/// Supports both:
/// - **URL-only liveness / HA probe pings** (`types.is_empty()`, e.g. Headscale's
///   `HAHealthProber` `/machine/ping-response?id=...` and `/debug/ping`), answered with an HTTP
///   `HEAD` request over Noise (`url_is_noise == true`) or HTTP/TLS (`url_is_noise == false`); and
/// - **Control-to-Node (C2N)** requests (`PingType::C2N`): `/echo` (any method), `GET /vip-services`,
///   and — when a [`LocalApi`](crate::LocalApi) is installed on `config` — `/remoteapi/localapi/*`,
///   returning `400 Bad Request` for unknown paths and `405 Method Not Allowed` for unsupported
///   methods on registered paths.
#[cfg_attr(not(test), allow(dead_code))]
pub async fn handle_ping(
    state: &StateUpdate,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
    config: &crate::Config,
) -> Result<(), PingError> {
    let Some(ping_request) = &state.ping else {
        return Ok(());
    };
    validate_ping_url_basics(&ping_request.url)?;

    tracing::trace!(request = ?ping_request, "handling ping request");
    if ping_request.types.is_empty() {
        if ping_request.url_is_noise {
            return send_noise_head_ping(ping_request, control_url, http2_client).await;
        }
        let exit_node_configured = config.is_exit_node_configured();
        let mode = validate_external_head_url(
            &ping_request.url,
            control_url,
            config.allow_http_key_fetch,
            exit_node_configured,
        )?;
        return send_external_head_ping(
            &ping_request.url,
            mode,
            None,
            exit_node_configured,
            ping_request.log,
        )
        .await;
    }

    handle_typed_ping(ping_request, control_url, http2_client, config).await
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    /// Parse a raw HTTP/1.1 request exactly as it arrives inside a C2N
    /// [`ts_control_serde::PingRequest`] payload, so the routing tests exercise the same parse the
    /// network path uses rather than a hand-built [`Request`].
    fn c2n_request(raw: &str) -> Request<String> {
        parse_c2n_ping(raw).expect("control sends a well-formed HTTP/1.1 c2n request")
    }

    /// The three c2n debug endpoints upstream added above this node's declared capability version
    /// must answer with Go's exact fallthrough: `handleC2N` (`ipn/ipnlocal/c2n.go`) ends with
    /// `http.Error(w, "unknown c2n path", http.StatusBadRequest)` for any path with no registered
    /// handler, and none of these three is registered here.
    ///
    /// - `/debug/netmap` — Go `handleC2NDebugNetMap` (capver 127); needs a `netmap.NetworkMap`
    ///   aggregate this tree does not have.
    /// - `/debug/health` — Go `handleC2NDebugHealth` (capver 128); needs a `health.Tracker`
    ///   this fork does not have.
    /// - `/debug/tka/log` — Go `handleC2NDebugTKALog`
    ///   (`feature/tailnetlock/tailnetlock.go`, capver 138); needs the AUM chain, which lives in
    ///   `ts_runtime`, not in this crate.
    ///
    /// The query-string case pins that the match is on the path alone, so
    /// `/debug/tka/log?limit=60` (the form Go's handler reads its `limit` from) cannot accidentally
    /// route somewhere else.
    #[tokio::test]
    async fn c2n_debug_endpoints_answer_unknown_path() {
        let config = crate::Config::default();
        for raw in [
            "GET /debug/netmap HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /debug/netmap HTTP/1.1\r\nHost: c2n\r\nContent-Length: 2\r\n\r\n{}",
            "GET /debug/health HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka/log HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka/log?limit=60 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 400 Bad Request\r\n\r\nunknown c2n path",
                "{raw} must take the unknown-c2n-path fallthrough"
            );
        }
    }

    /// The 400 fallthrough is the contract for *every* unregistered path, not just the three debug
    /// endpoints — including other handlers Go registers that this node does not implement. Losing
    /// it (e.g. by routing a prefix) would make control believe an unimplemented feature works.
    #[tokio::test]
    async fn c2n_unknown_path_still_answers_400() {
        let config = crate::Config::default();
        for raw in [
            "GET /debug/goroutines HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /netfilter-kind HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /not-a-real-path HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 400 Bad Request\r\n\r\nunknown c2n path",
                "{raw} must take the unknown-c2n-path fallthrough"
            );
        }
    }

    /// A stand-in for this node's LocalAPI: records what the proxy handed it and answers with a
    /// fixed `200`, so the rewrite the proxy performs is observable without standing up a live
    /// LocalAPI server. The real implementation is installed by the `tsnet` facade.
    #[derive(Default)]
    struct RecordingLocalApi {
        /// Every `(method, target, body)` triple [`crate::LocalApi::serve`] was called with.
        seen: std::sync::Mutex<alloc::vec::Vec<(String, String, String)>>,
    }

    impl crate::LocalApi for RecordingLocalApi {
        fn serve<'a>(
            &'a self,
            method: &'a str,
            target: &'a str,
            body: &'a str,
        ) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = String> + Send + 'a>>
        {
            alloc::boxed::Box::pin(async move {
                self.seen
                    .lock()
                    .expect("no test panics while holding it")
                    .push((method.to_string(), target.to_string(), body.to_string()));
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"Target\":\"{target}\"}}"
                )
            })
        }
    }

    /// A config with a [`RecordingLocalApi`] installed, plus a handle to inspect what it recorded.
    fn config_with_local_api(
        remote_config: bool,
    ) -> (crate::Config, alloc::sync::Arc<RecordingLocalApi>) {
        let local_api = alloc::sync::Arc::new(RecordingLocalApi::default());
        let config = crate::Config {
            remote_config,
            local_api: Some(local_api.clone()),
            ..Default::default()
        };
        (config, local_api)
    }

    /// The one prefix route: `/remoteapi/localapi/*` is proxied into this node's LocalAPI at
    /// `/localapi/*` once the local machine has opted in (Go `handleC2NRemoteAPI`,
    /// `feature/remoteconfig/remoteconfig.go`). The proxy must strip exactly `/remoteapi`, keep the
    /// method and body, and leave the query string on — Go rewrites `URL.Path` only and never
    /// touches `RawQuery`. The version segment is deliberately not matched: the prefix ends at
    /// `/localapi/`, so a future `v1` proxies the same way `v0` does.
    #[tokio::test]
    async fn c2n_remote_api_proxies_into_the_local_api() {
        let (config, local_api) = config_with_local_api(true);

        let status = build_c2n_response(
            &c2n_request("GET /remoteapi/localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        assert_eq!(
            status,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"Target\":\"/localapi/v0/status\"}",
            "the LocalAPI's own response is returned to control verbatim"
        );

        let set = build_c2n_response(
            &c2n_request(
                "POST /remoteapi/localapi/v1/prefs?exit-node=hq HTTP/1.1\r\nHost: c2n\r\nContent-Length: 14\r\n\r\n{\"RouteAll\":1}",
            ),
            &config,
        )
        .await;
        assert!(
            set.starts_with("HTTP/1.1 200 OK"),
            "a LocalAPI version the prefix does not name proxies the same way; got {set}"
        );

        let seen = local_api
            .seen
            .lock()
            .expect("no test panics while holding it")
            .clone();
        assert_eq!(
            seen,
            alloc::vec![
                (
                    "GET".to_string(),
                    "/localapi/v0/status".to_string(),
                    String::new()
                ),
                (
                    "POST".to_string(),
                    "/localapi/v1/prefs?exit-node=hq".to_string(),
                    "{\"RouteAll\":1}".to_string(),
                ),
            ],
            "method, the `/remoteapi`-stripped target (query string kept) and body all cross intact"
        );
    }

    /// The trust gate. Go checks `Prefs.RemoteConfig` *before* it looks at the path at all, and
    /// answers `403 remote config not enabled by local machine` when it is off. This fork's pref
    /// defaults to `false`, so an un-opted-in node refuses control's LocalAPI proxy and the request
    /// never reaches the LocalAPI.
    #[tokio::test]
    async fn c2n_remote_api_refuses_when_pref_disabled() {
        let (config, local_api) = config_with_local_api(false);

        for raw in [
            "GET /remoteapi/localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /remoteapi/localapi/v0/prefs HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 403 Forbidden\r\n\r\nremote config not enabled by local machine",
                "{raw} must be refused while the local machine has not opted in"
            );
        }
        assert!(
            local_api
                .seen
                .lock()
                .expect("no test panics while holding it")
                .is_empty(),
            "a refused request must never reach the LocalAPI"
        );
    }

    /// The prefix must match in full, trailing slash included — everything else keeps taking the
    /// `unknown c2n path` 400, *even with a LocalAPI installed*. Go registers the prefix as
    /// `"/remoteapi/localapi/"` and `handleC2N` prefix-matches on exactly that string, so
    /// `/remoteapi/localapi` (no slash), a sibling path under `/remoteapi/`, and a path that merely
    /// starts with the same bytes all fall through. Losing this would make control believe an
    /// unimplemented endpoint works.
    #[tokio::test]
    async fn c2n_remote_api_near_miss_paths_still_answer_400() {
        let (config, local_api) = config_with_local_api(true);

        for raw in [
            "GET /remoteapi/localapi HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapinot/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/ HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi?v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 400 Bad Request\r\n\r\nunknown c2n path",
                "{raw} must take the unknown-c2n-path fallthrough"
            );
        }
        assert!(
            local_api
                .seen
                .lock()
                .expect("no test panics while holding it")
                .is_empty(),
            "no near-miss path may reach the LocalAPI"
        );
    }

    /// With no LocalAPI installed the prefix route is not registered at all, so the proxy path
    /// takes the same `unknown c2n path` 400 as any other unregistered path — and does so *before*
    /// the pref is consulted, so it is indistinguishable from a node that never had the feature.
    /// This is upstream's omitted-`remoteconfig`-build behaviour: the `init` that calls
    /// `ipnlocal.RegisterC2NPrefix` never runs, so `handleC2N` finds no prefix to match.
    #[tokio::test]
    async fn c2n_remote_api_unknown_without_a_local_api() {
        for remote_config in [false, true] {
            let config = crate::Config {
                remote_config,
                local_api: None,
                ..Default::default()
            };
            let resp = build_c2n_response(
                &c2n_request("GET /remoteapi/localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n"),
                &config,
            )
            .await;
            assert_eq!(
                resp, "HTTP/1.1 400 Bad Request\r\n\r\nunknown c2n path",
                "with no LocalAPI to proxy into, the prefix route does not exist \
                 (remote_config = {remote_config})"
            );
        }
    }

    /// Go's handler re-derives the LocalAPI path itself and refuses with
    /// `400 unexpected remote-config path` if the strip does not land under `/localapi/` — a
    /// defensive check against a mis-registered prefix, which is why it is unreachable through the
    /// dispatcher and is exercised on the handler directly.
    #[tokio::test]
    async fn c2n_remote_api_handler_refuses_a_path_it_cannot_rewrite() {
        let local_api = RecordingLocalApi::default();

        for raw in [
            // Strips to `/v0/status`, which is not under `/localapi/`.
            "GET /remoteapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // Nothing to strip: Go refuses "rather than looping" when the rewrite is a no-op.
            "GET /localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // Under the strip prefix but not under the registered c2n prefix.
            "GET /remoteapi/localapi HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = handle_c2n_remote_api(&c2n_request(raw), &local_api, true).await;
            assert_eq!(
                resp, "HTTP/1.1 400 Bad Request\r\n\r\nunexpected remote-config path",
                "{raw} is not rewritable into a LocalAPI path"
            );
        }
        assert!(
            local_api
                .seen
                .lock()
                .expect("no test panics while holding it")
                .is_empty(),
            "a path the handler cannot rewrite must never reach the LocalAPI"
        );
    }

    /// The two paths this node *does* serve still route through the same dispatcher, so the
    /// fallthrough above is proven to be a real routing decision and not a blanket 400.
    /// Go's `handleC2NEcho` writes the request body back verbatim with a bare 200.
    #[tokio::test]
    async fn c2n_echo_and_vip_services_still_route() {
        let config = crate::Config {
            advertise_services: alloc::vec!["svc:web".to_string()],
            ..Default::default()
        };

        let echo = build_c2n_response(
            &c2n_request("GET /echo HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"),
            &config,
        )
        .await;
        assert_eq!(echo, "HTTP/1.1 200 OK\r\n\r\nhello");

        let vip = build_c2n_response(
            &c2n_request("GET /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        let (status, json) = parse_response(&vip);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(json["VIPServices"][0]["Name"].as_str().unwrap(), "svc:web");
    }

    /// `/vip-services` is registered upstream as `req("GET /vip-services")` — method-specific — so
    /// any other method on it takes `handleC2N`'s other refusal:
    /// `http.Error(w, "bad method", http.StatusMethodNotAllowed)`, reached because the path *is* in
    /// `c2nHandlerPaths`. Answering a `POST` with the GET body would report this node's services as
    /// though a write-shaped request had been accepted, and answering it with the `400` would
    /// instead tell control this build has no VIP-services support at all.
    ///
    /// A config with services advertised is used on purpose: a node with nothing to report would
    /// make a wrongly-routed 200 harder to tell apart from a refusal.
    #[tokio::test]
    async fn c2n_vip_services_refuses_a_method_it_does_not_serve() {
        let config = crate::Config {
            advertise_services: alloc::vec!["svc:web".to_string()],
            ..Default::default()
        };

        for raw in [
            "POST /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /vip-services HTTP/1.1\r\nHost: c2n\r\nContent-Length: 2\r\n\r\n{}",
            "PUT /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "DELETE /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // The method check is on the method alone, so a query string does not route around it.
            "POST /vip-services?refresh=1 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 405 Method Not Allowed\r\n\r\nbad method",
                "{raw} is a known path with a method it does not serve"
            );
        }

        // The GET this node does serve is unaffected, including with a query string.
        let resp = build_c2n_response(
            &c2n_request("GET /vip-services?refresh=1 HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        let (status, json) = parse_response(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(json["VIPServices"][0]["Name"].as_str().unwrap(), "svc:web");
    }

    /// The method check must not spread to `/echo`, which upstream registers with the no-method form
    /// `req("/echo")` — documented there as the fallback used when no method-specific entry matches,
    /// i.e. every method. Go's own `handleC2NEcho` writes the request body back whatever the method
    /// was, so a `POST /echo` must echo and not refuse.
    #[tokio::test]
    async fn c2n_echo_serves_every_method() {
        let config = crate::Config::default();

        for method in ["GET", "POST", "PUT", "DELETE"] {
            let raw =
                format!("{method} /echo HTTP/1.1\r\nHost: c2n\r\nContent-Length: 5\r\n\r\nhello");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 200 OK\r\n\r\nhello",
                "{method} /echo must echo: upstream registers /echo for every method"
            );
        }
    }

    /// A path this node does not serve keeps the `400`, whatever the method — the 405 branch is
    /// scoped to this node's own route table, not to upstream's. Go would answer `405` for some of
    /// these (`/update`, `/sockstats` and `/netfilter-kind` are all in its `c2nHandlerPaths`), but
    /// here there is no handler for them under any method, so claiming "bad method" would claim a
    /// feature that is absent; `unknown c2n path` is the true answer.
    #[tokio::test]
    async fn c2n_unknown_path_keeps_400_for_every_method() {
        let config = crate::Config::default();
        for raw in [
            "POST /update HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /update HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /sockstats HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /netfilter-kind HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "PUT /vip-services-other HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 400 Bad Request\r\n\r\nunknown c2n path",
                "{raw} has no handler here under any method"
            );
        }
    }

    /// Split the HTTP/1.1 response built by [`build_vip_services_response`] into its status line and
    /// JSON body for assertions.
    fn parse_response(resp: &str) -> (&str, serde_json::Value) {
        let (head, body) = resp.split_once("\r\n\r\n").expect("response has a body");
        let status = head.lines().next().unwrap();
        let json: serde_json::Value = serde_json::from_str(body).expect("body is JSON");
        (status, json)
    }

    #[test]
    fn vip_services_response_lists_configured_services() {
        let config = crate::Config {
            advertise_services: alloc::vec!["svc:samba".to_string(), "svc:web".to_string()],
            ..Default::default()
        };
        let resp = build_vip_services_response(&config);
        let (status, json) = parse_response(&resp);

        assert_eq!(status, "HTTP/1.1 200 OK");
        let names: alloc::vec::Vec<&str> = json["VIPServices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["Name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"svc:samba"));
        assert!(names.contains(&"svc:web"));
        // The response hash must match the standalone hash over the same advertised set.
        let expected = crate::services_hash(&config.advertised_vip_services());
        assert_eq!(json["ServicesHash"].as_str().unwrap(), expected);
        assert!(!expected.is_empty());
    }

    #[test]
    fn vip_services_response_empty_when_none_configured() {
        let config = crate::Config::default();
        let resp = build_vip_services_response(&config);
        let (status, json) = parse_response(&resp);

        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(json["VIPServices"].as_array().unwrap().is_empty());
        // Empty set -> empty hash sentinel.
        assert_eq!(json["ServicesHash"].as_str().unwrap(), "");
    }

    #[test]
    fn vip_services_response_drops_invalid_names() {
        let config = crate::Config {
            advertise_services: alloc::vec![
                "svc:good".to_string(),
                "not-a-service".to_string(), // missing svc: prefix -> dropped
            ],
            ..Default::default()
        };
        let resp = build_vip_services_response(&config);
        let (_, json) = parse_response(&resp);

        let services = json["VIPServices"].as_array().unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0]["Name"].as_str().unwrap(), "svc:good");
    }

    #[test]
    fn recent_ping_urls_dedupes_and_evicts_fifo_past_cap() {
        let mut recent = RecentPingUrls::default();
        assert!(!recent.insert(""));
        let oversized = format!("https://hs.example/{}", "a".repeat(MAX_PING_URL_LEN));
        assert!(!recent.insert(&oversized));

        for i in 0..RECENT_PING_URLS_CAP {
            let u = format!("https://hs.example/machine/ping-response?id={i}");
            assert!(recent.insert(&u), "first insert of {u} must succeed");
            assert!(!recent.insert(&u), "duplicate {u} must be suppressed");
        }

        // Inserting entry 32 evicts entry 0 (FIFO), while entry 1 remains suppressed.
        assert!(recent.insert("https://hs.example/machine/ping-response?id=extra"));
        assert!(!recent.insert("https://hs.example/machine/ping-response?id=1"));
        assert!(recent.insert("https://hs.example/machine/ping-response?id=0"));
    }

    #[test]
    fn noise_callback_url_preserves_query_strips_fragment_and_rejects_bad_paths() {
        let control = Url::parse("https://control.example:8443/base").unwrap();
        let target = Url::parse("https://unused/machine/ping-response?id=abc123&v=2#frag").unwrap();
        let rewritten = noise_callback_url(&control, &target).expect("valid noise callback URL");
        assert_eq!(
            rewritten.as_str(),
            "https://control.example:8443/machine/ping-response?id=abc123&v=2"
        );

        // Authority-confusing `//evil/...` path and embedded userinfo must be rejected.
        let double_slash = Url::parse("https://unused//evil.example/ping?id=1").unwrap();
        assert_eq!(
            noise_callback_url(&control, &double_slash),
            Err(PingError::Url)
        );
        let with_creds = Url::parse("https://user:pass@unused/ping?id=1").unwrap();
        assert_eq!(
            noise_callback_url(&control, &with_creds),
            Err(PingError::Url)
        );
    }

    #[test]
    fn external_head_url_policy_enforces_scheme_and_origin_rules() {
        let https_ctl = Url::parse("https://hs.example:8443").unwrap();
        let http_ctl = Url::parse("http://127.0.0.1:8080").unwrap();

        // Same-origin HTTPS -> SameOriginHttps.
        assert_eq!(
            validate_external_head_url(
                &Url::parse("https://hs.example:8443/machine/ping-response?id=1").unwrap(),
                &https_ctl,
                false,
                false,
            ),
            Ok(ExternalHeadMode::SameOriginHttps)
        );

        // Off-origin HTTPS -> OffOriginHttps (port 443 only, no active exit, subject to global-IP validation).
        assert_eq!(
            validate_external_head_url(
                &Url::parse("https://probe.example/ping/1").unwrap(),
                &https_ctl,
                false,
                false,
            ),
            Ok(ExternalHeadMode::OffOriginHttps)
        );

        // HTTPS control -> plaintext HTTP callback downgrade is ALWAYS rejected, even with
        // `allow_http_key_fetch = true`.
        assert_eq!(
            validate_external_head_url(
                &Url::parse("http://hs.example:8443/machine/ping-response?id=1").unwrap(),
                &https_ctl,
                true,
                false,
            ),
            Err(PingError::Url)
        );

        // Off-origin plaintext HTTP is ALWAYS rejected, even when control itself is HTTP.
        assert_eq!(
            validate_external_head_url(
                &Url::parse("http://127.0.0.1:9090/machine/ping-response?id=1").unwrap(),
                &http_ctl,
                true,
                false,
            ),
            Err(PingError::Url)
        );

        // Same-origin plaintext HTTP is allowed when `allow_http_key_fetch = true`.
        assert_eq!(
            validate_external_head_url(
                &Url::parse("http://127.0.0.1:8080/machine/ping-response?id=1").unwrap(),
                &http_ctl,
                true,
                false,
            ),
            Ok(ExternalHeadMode::SameOriginHttp)
        );
        if !cfg!(feature = "insecure-keyfetch") {
            assert_eq!(
                validate_external_head_url(
                    &Url::parse("http://127.0.0.1:8080/machine/ping-response?id=1").unwrap(),
                    &http_ctl,
                    false,
                    false,
                ),
                Err(PingError::Url)
            );
        }
    }

    #[test]
    fn forbidden_off_origin_ping_ip_blocks_private_cgnat_imds_wireserver_ula_nat64_6to4() {
        for forbidden in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "100.100.100.100",
            "100.100.100.200",
            "169.254.169.254",
            "168.63.129.16",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd7a:115c:a1e0::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "64:ff9b::a9fe:a9fe",
            "100::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "2002:0101:0101::1",
            "3fff::1",
            "3fff:0fff::1",
        ] {
            let ip: IpAddr = forbidden.parse().unwrap();
            assert!(
                is_forbidden_off_origin_ping_ip(ip),
                "{forbidden} must be blocked for off-origin PingRequest callbacks"
            );
        }

        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "3fff:1000::1"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_forbidden_off_origin_ping_ip(ip),
                "{allowed} is a global public IP and must be allowed"
            );
        }
    }

    async fn dummy_h2_pair() -> (
        Http2<BytesBody>,
        tokio::sync::mpsc::UnboundedReceiver<(Method, String)>,
    ) {
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper::body::Incoming;

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
            let tx = tx.clone();
            async move {
                let target = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_owned())
                    .unwrap_or_default();
                drop(tx.send((req.method().clone(), target)));
                Ok::<_, core::convert::Infallible>(ts_http_util::Response::new(Full::new(
                    Bytes::new(),
                )))
            }
        });
        tokio::spawn(
            hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(hyper_util::rt::TokioIo::new(server_io), svc),
        );
        let h2 = ts_http_util::http2::connect(client_io)
            .await
            .expect("duplex http2 connect");
        (h2, rx)
    }

    #[tokio::test]
    async fn handle_ping_answers_same_origin_http_head_and_dedupes_in_dispatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local listener");
        let addr = listener.local_addr().unwrap();
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen_tx = seen_tx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let mut n = 0usize;
                    while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = stream.read(&mut buf[n..]).await.unwrap_or(0);
                        if read == 0 {
                            return;
                        }
                        n += read;
                    }
                    let req_line = core::str::from_utf8(&buf[..n])
                        .unwrap()
                        .lines()
                        .next()
                        .unwrap()
                        .to_owned();
                    drop(seen_tx.send(req_line));
                    drop(
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await,
                    );
                });
            }
        });

        let control_url = Url::parse(&format!("http://{addr}")).unwrap();
        let config = crate::Config {
            server_url: control_url.clone(),
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let (h2, mut h2_rx) = dummy_h2_pair().await;

        let state1: StateUpdate = StateUpdate {
            ping: Some(
                serde_json::from_str(&format!(
                    r#"{{"URL":"http://{addr}/machine/ping-response?id=hs-probe-42"}}"#
                ))
                .unwrap(),
            ),
            ..Default::default()
        };

        let mut recent = RecentPingUrls::default();
        let mut tasks = JoinSet::new();
        let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_HEAD_PINGS));

        dispatch_map_ping(
            &state1,
            &control_url,
            None,
            &h2,
            &config,
            &mut recent,
            &mut tasks,
            &sem,
        )
        .await
        .expect("first ping dispatch");
        let first_line = tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .expect("HEAD request arrived in time")
            .expect("channel open");
        assert_eq!(
            first_line,
            "HEAD /machine/ping-response?id=hs-probe-42 HTTP/1.1"
        );
        while tasks.join_next().await.is_some() {}

        // Re-delivering the exact same PingRequest URL must be ignored without opening a second
        // connection.
        dispatch_map_ping(
            &state1,
            &control_url,
            None,
            &h2,
            &config,
            &mut recent,
            &mut tasks,
            &sem,
        )
        .await
        .expect("duplicate ping dispatch");
        assert!(
            tasks.is_empty(),
            "duplicate PingRequest URL must not spawn a callback task"
        );
        assert!(seen_rx.try_recv().is_err());

        // A fresh PingRequest URL is answered normally, and Noise HTTP/2 was never touched.
        let state2 = StateUpdate {
            ping: Some(
                serde_json::from_str(&format!(
                    r#"{{"URL":"http://{addr}/machine/ping-response?id=hs-probe-43"}}"#
                ))
                .unwrap(),
            ),
            ..Default::default()
        };
        handle_ping(&state2, &control_url, &h2, &config)
            .await
            .expect("direct handle_ping");
        let second_line = tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .expect("second HEAD request arrived")
            .expect("channel open");
        assert_eq!(
            second_line,
            "HEAD /machine/ping-response?id=hs-probe-43 HTTP/1.1"
        );
        assert!(
            h2_rx.try_recv().is_err(),
            "URLIsNoise=false must not use Noise h2"
        );
    }

    #[tokio::test]
    async fn handle_ping_answers_noise_head_preserving_query_id() {
        let control_url = Url::parse("https://control.example:8443").unwrap();
        let config = crate::Config::default();
        let (h2, mut h2_rx) = dummy_h2_pair().await;

        let state = StateUpdate {
            ping: Some(
                serde_json::from_str(
                    r#"{"URL":"https://unused/machine/ping-response?id=noise-99","URLIsNoise":true}"#,
                )
                .unwrap(),
            ),
            ..Default::default()
        };

        handle_ping(&state, &control_url, &h2, &config)
            .await
            .expect("noise HEAD ping");
        let (method, target) = h2_rx.try_recv().expect("noise h2 request captured");
        assert_eq!(method, Method::HEAD);
        assert_eq!(target, "/machine/ping-response?id=noise-99");
    }

    #[tokio::test]
    async fn handle_ping_rejects_off_origin_https_to_private_ip_exit_or_non443_without_dialing() {
        let control_url = Url::parse("https://control.example").unwrap();
        let config = crate::Config::default();
        let (h2, _h2_rx) = dummy_h2_pair().await;

        for bad_url in [
            "https://127.0.0.1/ping?id=1",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.100/dns-query",
            "https://[::1]/ping?id=1",
            "https://[2002:cb00:7101::1]/ping?id=1",
            "https://[3fff::1]/ping?id=1",
            "https://[2001:20::1]/ping?id=1",
            "https://203.0.113.10/ping?id=1",
            "https://8.8.8.8:8443/ping?id=1",
        ] {
            let state = StateUpdate {
                ping: Some(serde_json::from_str(&format!(r#"{{"URL":"{bad_url}"}}"#)).unwrap()),
                ..Default::default()
            };
            assert_eq!(
                handle_ping(&state, &control_url, &h2, &config).await,
                Err(PingError::Url),
                "{bad_url} must be rejected before dialing"
            );
        }

        // Off-origin `url_is_noise == false` must also be rejected when an exit node is configured.
        let off_origin =
            Url::parse("https://probe.example.com/machine/ping-response?id=9").unwrap();
        assert_eq!(
            validate_external_head_url(&off_origin, &control_url, false, true),
            Err(PingError::Url)
        );
        let same_origin = Url::parse("https://control.example/machine/ping-response?id=9").unwrap();
        assert_eq!(
            validate_external_head_url(&same_origin, &control_url, false, true),
            Ok(ExternalHeadMode::SameOriginHttps)
        );

        // Saturated semaphore must not poison `RecentPingUrls` before permit acquisition.
        let mut recent = RecentPingUrls::default();
        let mut tasks = JoinSet::new();
        let zero_sem = Arc::new(Semaphore::new(0));
        let same_http_ctrl = Url::parse("http://127.0.0.1:18080").unwrap();
        let http_cfg = crate::Config {
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let state_retry = StateUpdate {
            ping: Some(
                serde_json::from_str(
                    r#"{"URL":"http://127.0.0.1:18080/machine/ping-response?id=retry-1"}"#,
                )
                .unwrap(),
            ),
            ..Default::default()
        };
        dispatch_map_ping(
            &state_retry,
            &same_http_ctrl,
            None,
            &h2,
            &http_cfg,
            &mut recent,
            &mut tasks,
            &zero_sem,
        )
        .await
        .unwrap();
        assert!(
            recent.is_fresh_valid("http://127.0.0.1:18080/machine/ping-response?id=retry-1"),
            "dropped external ping must remain eligible for retry"
        );
    }

    #[tokio::test]
    async fn post_e7ead44_c2n_remote_api_rejects_dot_and_encoded_separators() {
        let local_api = RecordingLocalApi::default();
        for raw in [
            "GET /remoteapi/localapi/v0/../debug HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi/v0/./status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi//v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi/v0\\status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi/v0/%2e%2e/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi/v0%2Fstatus HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi/v0%5cstatus HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = handle_c2n_remote_api(&c2n_request(raw), &local_api, true).await;
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request"),
                "unsafe C2N path must be rejected: {raw} -> {resp}"
            );
        }
        assert!(local_api.seen.lock().unwrap().is_empty());
    }
}
