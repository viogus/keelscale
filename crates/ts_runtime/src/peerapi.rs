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

type EstablishedMarker = Arc<dyn Fn(std::net::IpAddr, u16, std::net::IpAddr, u16) + Send + Sync>;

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
    if view
        .self_node
        .as_ref()
        .is_some_and(|n| n.expired || n.unsigned_peer_api_only)
    {
        return false;
    }
    let Some(peers) = view.peers.as_ref() else {
        return false;
    };
    peers.get(&peer_ip).is_some_and(|(pid, node)| {
        !node.expired && !node.unsigned_peer_api_only && peers.is_tunnel_peer_owner(pid)
    })
}

pub(crate) async fn serve(
    channel: Channel,
    port: u16,
    view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
    exit_proxy: Option<ts_forwarder::ProxyConfig>,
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
    let overlay_channel = OverlayChannel::Ready(channel);
    serve_on_netstack(
        listener,
        overlay_channel,
        port,
        view_rx,
        filter_rx,
        forward_exit_egress,
        host_resolver,
        exit_proxy,
        None,
    )
    .await;
}

/// Serve peerAPI over a pre-bound in-datapath TUN service netstack (`listener`), routing
/// outbound DNS/DoH lookups through `forward_channel` (`OverlayChannel::Lazy`) so platforms
/// without OS TUN interface pinning (e.g., FreeBSD) never expose an unpinned host TCP socket.
#[cfg(feature = "tun")]
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_tun_netstack(
    listener: netstack::netsock::TcpListener,
    forward_channel: crate::forwarder_actor::LazyForwarderChannel,
    port: u16,
    view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
    exit_proxy: Option<ts_forwarder::ProxyConfig>,
    established_marker: Option<EstablishedMarker>,
) {
    let overlay_channel = OverlayChannel::Lazy(forward_channel);
    serve_on_netstack(
        listener,
        overlay_channel,
        port,
        view_rx,
        filter_rx,
        forward_exit_egress,
        host_resolver,
        exit_proxy,
        established_marker,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_on_netstack(
    listener: netstack::netsock::TcpListener,
    overlay_channel: OverlayChannel,
    port: u16,
    view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
    exit_proxy: Option<ts_forwarder::ProxyConfig>,
    established_marker: Option<EstablishedMarker>,
) {
    tracing::debug!(%port, "peerapi server accepting");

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

        if let Some(mark) = &established_marker {
            let remote = stream.remote_addr();
            let local = stream.local_addr();
            mark(remote.ip(), remote.port(), local.ip(), local.port());
        }

        let channel = overlay_channel.clone();
        let view_rx = view_rx.clone();
        let filter_rx = filter_rx.clone();
        let exit_proxy = exit_proxy.clone();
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
                    exit_proxy.as_ref(),
                    Some(port),
                ),
            )
            .await
            {
                tracing::debug!(error = %e, "peerapi: connection timed out");
            }
        });
    }
}

#[cfg_attr(
    any(
        not(feature = "tun"),
        not(any(target_os = "linux", target_os = "macos"))
    ),
    allow(dead_code)
)]
fn require_tun_name(tun_name: Option<&str>) -> std::io::Result<&str> {
    match tun_name {
        Some(name) if !name.is_empty() => Ok(name),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "peerapi host listener requires a non-empty TUN interface name",
        )),
    }
}

/// Bind peerAPI directly onto the node's own TUN tailnet IPv4 (`<self_v4>:<port>`) in TUN mode so
/// clients dialing `http://<exit_v4>:<port>/dns-query` reach DoH without colliding with `Forwarder`.
#[cfg(feature = "tun")]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(crate) async fn serve_host(
    bind_addr: SocketAddr,
    tun_name: Option<String>,
    channel: crate::forwarder_actor::LazyForwarderChannel,
    view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
    exit_proxy: Option<ts_forwarder::ProxyConfig>,
) {
    if bind_addr.ip().is_unspecified() {
        tracing::error!(%bind_addr, "peerapi host listener refusing unspecified bind address");
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let bind_res = (|| -> std::io::Result<tokio::net::TcpListener> {
        let domain = match bind_addr {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let sock = socket2::Socket::new(domain, socket2::Type::STREAM, None)?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        let tun = require_tun_name(tun_name.as_deref())?;
        #[cfg(target_os = "linux")]
        sock.bind_device(Some(tun.as_bytes()))?;
        #[cfg(target_os = "macos")]
        {
            let idx = ts_host_net::interface_index(tun).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("peerapi host listener TUN interface '{tun}' not found"),
                )
            })?;
            match bind_addr {
                SocketAddr::V4(_) => sock.bind_device_by_index_v4(Some(idx))?,
                SocketAddr::V6(_) => sock.bind_device_by_index_v6(Some(idx))?,
            }
        }
        sock.bind(&bind_addr.into())?;
        sock.listen(128)?;
        tokio::net::TcpListener::from_std(sock.into())
    })();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let bind_res: std::io::Result<tokio::net::TcpListener> = {
        let _ = &tun_name;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "peerapi host listener requires OS TUN interface pinning (SO_BINDTODEVICE/IP_BOUND_IF)",
        ))
    };
    let listener = match bind_res {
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
                tracing::warn!(error = %e, "peerapi host accept failed; backing off 50ms");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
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

        // Keep `OverlayChannel::TunHost` on IPv4 binds even when `exit_proxy` is configured:
        // `ForwarderActor`'s netstack has no self tailnet IPv4 and never loops self-originated
        // dials through `PortGate` (`[H-01]`). `peerapi_doh::resolve` tunnels non-overlay DNS/DoH
        // hops directly through `ProxyExitDialer` while forbidding raw `UnderlayHost` sockets.
        let channel = match bind_addr {
            SocketAddr::V4(v4) => OverlayChannel::TunHost(*v4.ip()),
            SocketAddr::V6(_) => OverlayChannel::Lazy(channel.clone()),
        };
        let view_rx = view_rx.clone();
        let filter_rx = filter_rx.clone();
        let exit_proxy = exit_proxy.clone();
        let expected_port = bind_addr.port();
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
                    exit_proxy.as_ref(),
                    Some(expected_port),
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
    exit_proxy: Option<&ts_forwarder::ProxyConfig>,
    expected_port: Option<u16>,
) -> std::io::Result<()> {
    let (seed, header_end) = match timeout(HEADER_READ_TIMEOUT, read_headers(&mut stream))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "peerapi header timeout")
        })?? {
        Some(v) => v,
        None => return Ok(()), // peer closed before sending anything
    };

    // Parse just the request line + headers to validate Origin/Referer/Sec-Fetch-*/Host (`[M-17]`).
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let parsed = match req.parse(&seed) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) | Err(_) => {
            return write_status(&mut stream, "400 Bad Request").await;
        }
    };
    if header_end == 0 || parsed != header_end {
        return write_status(&mut stream, "400 Bad Request").await;
    }

    // Validate the request as a genuine peerAPI call (no browser Referer/Origin; Host is `peer` or a
    // self address) BEFORE dispatch, guarding against DNS-rebinding / cross-origin drive-by.
    let valid = validate_peerapi_request_for_port(&req, &view_rx.borrow(), expected_port);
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
        exit_proxy,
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
    let mut scanned = 0usize;
    loop {
        let start = scanned.saturating_sub(3);
        // Only accept a terminator that *ends* within MAX_HEADERS: never let a 16 KiB + terminator
        // boundary overrun slip past the cap.
        let limit = buf.len().min(MAX_HEADERS);
        if start < limit
            && let Some(rel) = find_header_end(&buf[start..limit])
        {
            let end = start + rel;
            if end <= MAX_HEADERS {
                return Ok(Some((buf, end)));
            }
        }
        scanned = buf.len();
        if buf.len() >= MAX_HEADERS {
            // No terminator within the cap: signal malformed/abusive request with header_end 0.
            return Ok(Some((buf, 0)));
        }
        let remaining = MAX_HEADERS - buf.len();
        let cap = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..cap]).await?;
        if n == 0 {
            return Ok(if buf.is_empty() { None } else { Some((buf, 0)) });
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn is_self_address(view: &DnsView, addr: std::net::IpAddr) -> bool {
    if addr.is_unspecified() {
        return false;
    }
    view.self_node.as_ref().is_some_and(|n| {
        !n.expired
            && !n.unsigned_peer_api_only
            && (std::net::IpAddr::from(n.tailnet_address.ipv4.addr()) == addr
                || std::net::IpAddr::from(n.tailnet_address.ipv6.addr()) == addr)
    })
}

#[cfg(test)]
fn validate_peerapi_request(req: &httparse::Request<'_, '_>, view: &DnsView) -> bool {
    validate_peerapi_request_for_port(req, view, None)
}

fn validate_peerapi_request_for_port(
    req: &httparse::Request<'_, '_>,
    view: &DnsView,
    expected_port: Option<u16>,
) -> bool {
    // Inspect raw header names and bytes directly (`[M-17]`):
    // 1. Reject ANY `Referer`, `Origin`, or `Sec-Fetch-*` browser header regardless of value
    //    (even empty, duplicate, or invalid UTF-8 bytes that `std::str::from_utf8` would skip).
    // 2. Require a single valid UTF-8 `Host` header equal to `"peer"` or `<self_ip>:<port>`.
    let mut host_val: Option<&str> = None;
    for h in req.headers.iter() {
        if h.name.is_empty() {
            break;
        }
        if h.name.eq_ignore_ascii_case("referer")
            || h.name.eq_ignore_ascii_case("origin")
            || h.name.eq_ignore_ascii_case("sec-fetch-site")
            || h.name.eq_ignore_ascii_case("sec-fetch-mode")
            || h.name.eq_ignore_ascii_case("sec-fetch-dest")
            || h.name.eq_ignore_ascii_case("sec-fetch-user")
        {
            return false;
        }
        if h.name.eq_ignore_ascii_case("host") {
            if host_val.is_some() {
                return false;
            }
            let Ok(s) = std::str::from_utf8(h.value) else {
                return false;
            };
            host_val = Some(s.trim());
        }
    }
    match host_val {
        Some("peer") => view
            .self_node
            .as_ref()
            .is_some_and(|n| !n.expired && !n.unsigned_peer_api_only),
        Some(host) => host.parse::<std::net::SocketAddr>().is_ok_and(|sa| {
            is_self_address(view, sa.ip()) && expected_port.is_none_or(|p| sa.port() == p)
        }),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn post_644bda6_peerapi_serve_host_tun_name_fail_closed() {
        assert_eq!(
            require_tun_name(None).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            require_tun_name(Some("")).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(require_tun_name(Some("utun0")).unwrap(), "utun0");
    }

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
            unsigned_wire_caps: vec![],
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
        // `[M-17]`: Empty or non-UTF-8 Origin/Referer, Sec-Fetch-* headers, and duplicate Host
        // headers must all be rejected.
        assert!(!validates(
            b"GET /dns-query HTTP/1.1\r\nHost: 100.64.0.1:8080\r\nOrigin:\r\n\r\n",
            &v
        ));
        assert!(!validates(
            b"GET /dns-query HTTP/1.1\r\nHost: 100.64.0.1:8080\r\nOrigin: \xff\xfe\r\n\r\n",
            &v
        ));
        assert!(!validates(
            b"GET /dns-query HTTP/1.1\r\nHost: 100.64.0.1:8080\r\nSec-Fetch-Site: cross-site\r\n\r\n",
            &v
        ));
        assert!(!validates(
            b"GET /dns-query HTTP/1.1\r\nHost: 100.64.0.1:8080\r\nHost: evil.example:80\r\n\r\n",
            &v
        ));
    }

    #[test]
    fn post_d1d7da5_host_peer_rejected_when_self_expired_or_unsigned() {
        let mut v = view_with(&["100.64.0.9".parse().unwrap()]);
        assert!(validates(
            b"GET /dns-query HTTP/1.1\r\nHost: peer\r\n\r\n",
            &v
        ));
        v.self_node.as_mut().unwrap().expired = true;
        assert!(!validates(
            b"GET /dns-query HTTP/1.1\r\nHost: peer\r\n\r\n",
            &v
        ));
        assert!(!accept_peer_allowed(&v, "100.64.0.9".parse().unwrap()));
        v.self_node.as_mut().unwrap().expired = false;
        v.self_node.as_mut().unwrap().unsigned_peer_api_only = true;
        assert!(!validates(
            b"GET /dns-query HTTP/1.1\r\nHost: peer\r\n\r\n",
            &v
        ));
        assert!(!accept_peer_allowed(&v, "100.64.0.9".parse().unwrap()));
    }
    #[tokio::test]
    async fn read_headers_accepts_terminator_ending_at_cap() {
        let mut payload = vec![b'a'; MAX_HEADERS - 4];
        payload.extend_from_slice(b"\r\n\r\n");
        let (mut client, mut server) = tokio::io::duplex(MAX_HEADERS + 16);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            client.write_all(&payload).await.unwrap();
        });
        let (buf, end) = read_headers(&mut server).await.unwrap().unwrap();
        writer.await.unwrap();
        assert_eq!(buf.len(), MAX_HEADERS);
        assert_eq!(end, MAX_HEADERS);
    }

    #[tokio::test]
    async fn read_headers_rejects_terminator_crossing_cap() {
        let mut payload = vec![b'a'; MAX_HEADERS - 2];
        payload.extend_from_slice(b"\r\n\r\n");
        let (mut client, mut server) = tokio::io::duplex(MAX_HEADERS + 16);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            client.write_all(&payload).await.unwrap();
        });
        let (buf, end) = read_headers(&mut server).await.unwrap().unwrap();
        writer.await.unwrap();
        assert_eq!(buf.len(), MAX_HEADERS);
        assert_eq!(end, 0);
    }
}
