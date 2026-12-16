//! peerAPI listener + request router.
//!
//! Go tsnet runs **one** peerAPI HTTP server per node that serves the `/dns-query` DoH exit-node
//! endpoint ([`crate::peerapi_doh`]) on the node's overlay IPv4 at
//! [`Config::peerapi_port`][ts_control::Config::peerapi_port] (or the TUN tailnet IPv4 in TUN mode);
//! anything else returns `404`.
//!
//! ## Anti-leak / IPv4-only
//!
//! The listener binds the overlay IPv4 only (`0.0.0.0:port` on the netstack — never a host socket).
//! Requests are size-capped; a saturated server drops the flow (fail-closed, [`MAX_INFLIGHT`]); a
//! slow request is timed out ([`REQUEST_TIMEOUT`]).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use netstack::{netcore::Channel, netsock::TcpStream};
use tokio::{
    io::AsyncReadExt,
    sync::{Semaphore, watch},
    time::timeout,
};

use crate::{
    forwarder_actor::OverlayChannel,
    magic_dns::DnsView,
    packetfilter::LiveFilterRx,
    peerapi_doh::{find_header_end, write_status},
};

/// Max concurrent in-flight peerAPI requests served at once. Bounds per-flow spawn fan-out so a
/// flood can't grow tasks without limit; saturated => drop the flow (fail-closed). Mirrors the
/// `fallback_tcp` / forwarder cap.
const MAX_INFLIGHT: usize = 512;

/// Per-peer concurrent connection cap on PeerAPI so a single peer cannot exhaust all server slots.
const MAX_INFLIGHT_PER_PEER: usize = 16;

/// How long reading HTTP request headers may take before disconnecting (anti-Slowloris).
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one peerAPI connection may take to be fully serviced before we give up (DoH forwarding
/// uses a 5s upstream/client timeout).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Largest header block we will read before the `\r\n\r\n` terminator. Anything past this with no
/// header terminator is `400` and the connection closed.
const MAX_HEADERS: usize = 16 * 1024;

/// Run the single peerAPI server on `channel`, accepting on `0.0.0.0:port` of the overlay netstack
/// and validating each request before delegating to DoH. Returns on bind/accept failure — fail-closed:
/// no server means peers can't use this node's peerAPI at all.
///
/// Binding the unspecified overlay address (rather than this node's specific tailnet IPv4) avoids a
/// startup dependency on the self IP, which isn't known until the first netmap; the interface owns
/// the node's tailnet address, so a peer dialing `<our-tailnet-ipv4>:port` is accepted here. IPv4-only.
///
/// `view_rx` is the live [`DnsView`] shared with the MagicDNS responder (same control/peer state);
/// the DoH handler resolves queries against it. `filter_rx` is the live control-derived packet
/// filter, which the DoH handler consults to decide whether the *querying peer* may use this node's
/// DNS proxy at all (`peerapi_doh::dns_source_allowed`, Go `isPeerAPIDNSAllowed`).
/// `forward_exit_egress` gates DoH recursive resolution; `host_resolver`, when set, is where it goes
/// (this host's resolver, as Go's exit-node DNS uses the OS resolver) instead of the overlay.
pub(crate) trait PeerStream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
    fn peer_remote_addr(&self) -> SocketAddr;
}

impl PeerStream for TcpStream {
    fn peer_remote_addr(&self) -> SocketAddr {
        self.remote_addr()
    }
}

impl PeerStream for tokio::net::TcpStream {
    fn peer_remote_addr(&self) -> SocketAddr {
        self.peer_addr()
            .unwrap_or_else(|_| SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)))
    }
}

struct PeerConnTracker {
    counts: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
}

impl PeerConnTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: std::net::IpAddr) -> Option<PeerConnGuard> {
        let mut map = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        let entry = map.entry(ip).or_insert(0);
        if *entry >= MAX_INFLIGHT_PER_PEER {
            return None;
        }
        *entry += 1;
        Some(PeerConnGuard {
            tracker: Arc::clone(self),
            ip,
        })
    }
}

struct PeerConnGuard {
    tracker: Arc<PeerConnTracker>,
    ip: std::net::IpAddr,
}

impl Drop for PeerConnGuard {
    fn drop(&mut self) {
        let mut map = self
            .tracker
            .counts
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

fn accept_peer_allowed(view: &DnsView, peer_ip: std::net::IpAddr) -> bool {
    view.peers
        .as_ref()
        .is_some_and(|peers| peers.get(&peer_ip).is_some())
}

pub(crate) async fn serve(
    channel: Channel,
    port: u16,
    view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
) {
    use std::net::Ipv4Addr;

    use netstack::CreateSocket;

    let addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
    let listener = match channel.tcp_listen(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, %addr, "peerapi: tcp listen failed; server inert");
            return;
        }
    };
    tracing::debug!(%addr, "peerapi server accepting");

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let per_peer = PeerConnTracker::new();

    loop {
        let stream = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "peerapi: accept failed, stopping server");
                return;
            }
        };

        let peer_ip = stream.remote_addr().ip();
        if !accept_peer_allowed(&view_rx.borrow(), peer_ip) {
            tracing::debug!(%peer_ip, "peerapi drop: source is not an active tailnet peer");
            continue;
        }
        let Some(peer_guard) = per_peer.try_acquire(peer_ip) else {
            tracing::warn!(%peer_ip, "peerapi drop: per-peer limit reached ({MAX_INFLIGHT_PER_PEER})");
            continue;
        };

        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            tracing::warn!(
                peer = %stream.remote_addr(),
                "peerapi drop: at max in-flight requests ({MAX_INFLIGHT})"
            );
            // Dropping `stream` closes the flow; fail-closed.
            continue;
        };

        let channel = OverlayChannel::Ready(channel.clone());
        let view_rx = view_rx.clone();
        let filter_rx = filter_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _peer_guard = peer_guard;
            if let Err(e) = timeout(
                REQUEST_TIMEOUT,
                route_conn(
                    stream,
                    &channel,
                    &view_rx,
                    &filter_rx,
                    forward_exit_egress,
                    host_resolver,
                ),
            )
            .await
            {
                tracing::debug!(error = %e, "peerapi: connection timed out");
            }
        });
    }
}

/// Bind peerAPI directly onto the node's own TUN tailnet IPv4 (`<self_v4>:<port>`) in TUN mode so
/// clients dialing `http://<exit_v4>:<port>/dns-query` reach DoH without colliding with `Forwarder`.
#[cfg(feature = "tun")]
pub(crate) async fn serve_host(
    bind_addr: SocketAddr,
    channel: crate::forwarder_actor::LazyForwarderChannel,
    view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
) {
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, %bind_addr, "peerapi host listener bind failed; server inert");
            return;
        }
    };
    tracing::debug!(%bind_addr, "peerapi host listener accepting");

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let per_peer = PeerConnTracker::new();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "peerapi host accept failed, stopping server");
                return;
            }
        };

        let peer_ip = peer.ip();
        if !accept_peer_allowed(&view_rx.borrow(), peer_ip) {
            tracing::debug!(%peer_ip, "peerapi host drop: source is not an active tailnet peer");
            continue;
        }
        let Some(peer_guard) = per_peer.try_acquire(peer_ip) else {
            tracing::warn!(%peer_ip, "peerapi host drop: per-peer limit reached ({MAX_INFLIGHT_PER_PEER})");
            continue;
        };

        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "peerapi host drop: at max in-flight requests ({MAX_INFLIGHT})");
            continue;
        };

        let channel = match bind_addr {
            SocketAddr::V4(v4) => OverlayChannel::TunHost(*v4.ip()),
            SocketAddr::V6(_) => OverlayChannel::Lazy(channel.clone()),
        };
        let view_rx = view_rx.clone();
        let filter_rx = filter_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _peer_guard = peer_guard;
            match timeout(
                REQUEST_TIMEOUT,
                route_conn(
                    stream,
                    &channel,
                    &view_rx,
                    &filter_rx,
                    forward_exit_egress,
                    host_resolver,
                ),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "peerapi host connection error");
                }
                Err(e) => {
                    tracing::debug!(error = %e, "peerapi host connection timed out");
                }
            }
        });
    }
}

/// Read one request's headers off `stream`, validate origin/Host, and dispatch to the DoH handler.
async fn route_conn<S: PeerStream>(
    mut stream: S,
    channel: &OverlayChannel,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
) -> std::io::Result<()> {
    let (seed, header_end) = match timeout(HEADER_READ_TIMEOUT, read_headers(&mut stream))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "peerapi header timeout")
        })?? {
        Some(v) => v,
        None => return Ok(()), // peer closed before sending anything
    };

    // Parse just the request line + headers to validate Origin/Referer/Host.
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(&seed) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) | Err(_) => {
            return write_status(&mut stream, "400 Bad Request").await;
        }
    }

    // Validate the request as a genuine peerAPI call (no browser Referer/Origin; Host is `peer` or a
    // self address) BEFORE dispatch, guarding against DNS-rebinding / cross-origin drive-by.
    let valid = validate_peerapi_request(&req, &view_rx.borrow());
    if !valid {
        tracing::debug!(
            peer = %stream.peer_remote_addr(),
            "peerapi: rejecting request that failed origin/host validation"
        );
        return write_status(&mut stream, "403 Forbidden").await;
    }

    crate::peerapi_doh::handle_conn(
        stream,
        seed,
        header_end,
        channel,
        view_rx,
        filter_rx,
        forward_exit_egress,
        host_resolver,
    )
    .await
}

/// Read from `stream` until the `\r\n\r\n` header terminator, returning the buffered bytes (which
/// may include the start of the body) and the offset just past the terminator. `Ok(None)` if the
/// peer closed before sending any bytes. Caps the header block at [`MAX_HEADERS`].
async fn read_headers<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<Option<(Vec<u8>, usize)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            return Ok(Some((buf, pos)));
        }
        if buf.len() > MAX_HEADERS {
            // No terminator within the cap: treat as a malformed/abusive request. Returning the
            // oversized buffer with header_end past the end lets the caller emit 400 deterministically
            // — but simpler to signal here by returning an empty header_end sentinel is fragile, so
            // we just return what we have and let httparse fail (Partial) → 400.
            return Ok(Some((buf, 0)));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(if buf.is_empty() { None } else { Some((buf, 0)) });
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Look up a request header value case-insensitively.
fn header_value<'a>(req: &'a httparse::Request<'_, '_>, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

/// Whether `addr` is one of this node's own tailnet addresses, mirroring Go
/// `peerAPIHandler.isAddressValid` (the `Host`-header destination check). The peerAPI is reachable
/// only on the node's own overlay IPs, so a request whose `Host` names any other address is not a
/// genuine peer call to us.
///
/// Tracking limitation vs Go: Go's `isAddressValid` first checks the per-peer masquerade addresses
/// (`SelfNodeV4MasqAddrForThisPeer`/`V6`) and, when set, validates the `Host` against *those* instead
/// of the node's own addresses. This fork does not thread per-peer masquerade into the runtime
/// [`Node`][ts_control::Node] (the wire field exists but is unused), so masquerade is not implemented
/// at all and there is no current divergence. If masquerade is ever added, this check MUST also
/// accept the masq address, or a masqueraded peer's legitimate request would be wrongly rejected.
fn is_self_address(view: &DnsView, addr: std::net::IpAddr) -> bool {
    view.self_node.as_ref().is_some_and(|n| {
        std::net::IpAddr::from(n.tailnet_address.ipv4.addr()) == addr
            || std::net::IpAddr::from(n.tailnet_address.ipv6.addr()) == addr
    })
}

/// Validate a peerAPI request before dispatch, mirroring Go `peerAPIHandler.validatePeerAPIRequest`
/// (`ipn/ipnlocal/peerapi.go`). The peerAPI is a private, peer-to-peer surface reachable only over
/// the tailnet; a browser or cross-origin caller must never be able to drive it (a DNS-rebinding /
/// CSRF guard). Three checks, all of which a genuine peer call passes and a hijacked browser request
/// fails:
///
/// 1. **No `Referer`** — a browser navigation/fetch sets one; a peer client does not.
/// 2. **No `Origin`** — likewise set by a browser for cross-origin requests.
/// 3. **`Host` is `peer` or one of our own tailnet addresses** — Go uses the literal `"peer"`
///    sentinel or an `addr:port` (`netip.ParseAddrPort`) that resolves to a self address
///    (`isAddressValid`); a rebinding attack arrives with the attacker's `Host`.
///
/// Returns `true` if the request is a legitimate peerAPI call. Applied to *every* route (taildrop,
/// ingress, DoH) at the single `route_conn` chokepoint, exactly as Go runs it in `ServeHTTP` before
/// any route dispatch.
fn validate_peerapi_request(req: &httparse::Request<'_, '_>, view: &DnsView) -> bool {
    // A browser sets Referer/Origin; a peer API client never does. Reject if either is present
    // (Go: non-empty Referer or Origin → "invalid peerapi request").
    if header_value(req, "referer").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if header_value(req, "origin").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    // Host must be the `peer` sentinel or an `addr:port` whose address is one of ours. We require the
    // `addr:port` form (parse as `SocketAddr`), exactly as Go's `netip.ParseAddrPort(r.Host)` does —
    // a bare IP with no port is rejected. Every real caller sends one (our own clients emit
    // `Host: <ip>:<port>`, and a Go peer dials `http://<ip>:<port>`), so this is strict-but-faithful.
    match header_value(req, "host") {
        Some("peer") => true,
        Some(host) => host
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|sa| is_self_address(view, sa.ip())),
        // A peer client always sends a Host (HTTP/1.1 requires it, and our own peers set it); a
        // missing Host is not a legitimate peerAPI call.
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    /// Build a minimal tailnet `Node` at `ipv4` with the given stable id.
    fn node_at(stable: &str, ipv4: &str) -> ts_control::Node {
        use ts_control::{Node, NodeCapMap, StableNodeId, TailnetAddress};
        Node {
            id: 1,
            stable_id: StableNodeId(stable.to_string()),
            hostname: stable.to_string(),
            user_id: 0,
            tailnet: Some("user.ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                format!("{ipv4}/32").parse().unwrap(),
                "fd7a::1/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: format!("{ipv4}/32").parse().unwrap(),
                ipv6: "fd7a::1/128".parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: NodeCapMap::new(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
        }
    }

    fn view_with(peer_ips: &[Ipv4Addr]) -> DnsView {
        use crate::peer_tracker::PeerDb;

        let self_node = node_at("self", "100.64.0.1");
        let mut db = PeerDb::default();
        for (i, ip) in peer_ips.iter().enumerate() {
            db.upsert(&node_at(&format!("peer{i}"), &ip.to_string()));
        }

        DnsView {
            self_node: Some(self_node),
            peers: Some(Arc::new(db)),
            accept_dns: true,
            ..Default::default()
        }
    }

    /// Parse a raw request head and run `validate_peerapi_request` against it. `view`'s self IP is
    /// `100.64.0.1` (from `view_with`/`node_at`).
    fn validates(raw: &[u8], view: &DnsView) -> bool {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        req.parse(raw).expect("parse test request");
        validate_peerapi_request(&req, view)
    }

    #[test]
    fn peerapi_validation_accepts_genuine_peer_calls() {
        let v = view_with(&["100.64.0.9".parse().unwrap()]);
        assert!(validates(
            b"PUT /v0/put/x HTTP/1.1\r\nHost: 100.64.0.1:443\r\n\r\n",
            &v
        ));
        assert!(validates(
            b"POST /dns-query HTTP/1.1\r\nHost: 100.64.0.1:8080\r\n\r\n",
            &v
        ));
        assert!(validates(
            b"GET /dns-query HTTP/1.1\r\nHost: peer\r\n\r\n",
            &v
        ));
    }

    #[test]
    fn peerapi_validation_rejects_browser_and_rebinding() {
        let v = view_with(&["100.64.0.9".parse().unwrap()]);
        assert!(!validates(
            b"PUT /v0/put/x HTTP/1.1\r\nHost: 100.64.0.1\r\nOrigin: https://evil.example\r\n\r\n",
            &v
        ));
        assert!(!validates(
            b"GET /v0/put/x HTTP/1.1\r\nHost: 100.64.0.1\r\nReferer: https://evil.example/page\r\n\r\n",
            &v
        ));
        assert!(!validates(
            b"GET /dns-query HTTP/1.1\r\nHost: evil.example:8080\r\n\r\n",
            &v
        ));
        assert!(!validates(
            b"POST /dns-query HTTP/1.1\r\nHost: 100.64.0.1\r\n\r\n",
            &v
        ));
        assert!(!validates(b"GET /dns-query HTTP/1.1\r\n\r\n", &v));
    }
}
