//! peerAPI DoH server (`/dns-query`) — the exit-node DNS-proxy half of Go tsnet's peerAPI.
//!
//! When this node is selected as another peer's exit node, that peer routes its non-MagicDNS
//! lookups to us over the overlay as RFC 8484 DNS-over-HTTPS (here plain HTTP/1.1 over the
//! encrypted WireGuard overlay — exactly what Go does: `http://<peer-ip>:<peerapi>/dns-query`). We
//! bind a TCP listener on this node's overlay IPv4 at [`Config::peerapi_port`][ts_control::Config::peerapi_port]
//! and answer those queries.
//!
//! ## What we answer
//!
//! The request DNS bytes are fed through [`decide_for_peerapi`] (ignoring the exit host's own local
//! `accept_dns` gate so `--accept-dns=false` exit nodes still answer routed clients, and skipping
//! local overlay lookups so `PeerDb`, `dns-subdomain-resolve` subtrees, `self_node`, and
//! `ExtraRecords` never leak across ACL boundaries), keeping `!cfg.magic_dns` and all three
//! fail-closed anti-leak `NXDOMAIN` guards (`is_tailnet_name`, `100.64.0.0/10` CGNAT reverse PTR,
//! and `ip6.arpa` reverse PTR) intact.
//!
//! Matching Go (`HandlePeerDNSQuery` in `net/dns/resolver/tsdns.go`), an exit node's `/dns-query`
//! never answers from its own local MagicDNS peer table or static records — routed clients resolve
//! their own ACL-scoped MagicDNS names locally and delegate only off-tailnet recursion here. Once
//! forwarded, every allowed non-tailnet name goes to [`Env::exit_host_resolver`][crate::env::Env::exit_host_resolver]
//! when configured (split-DNS names included), or otherwise over the overlay to the tailnet's
//! configured resolvers.
//!
//! ## Which peers we answer at all
//!
//! Before any of that: a peerAPI DNS query is refused `403` unless the querying peer would be
//! accepted by the live packet filter for TCP port 53 to an off-tailnet destination — Go's
//! `isPeerAPIDNSAllowed` (`ipn/ipnlocal/peerapi.go`), evaluated once per connection in
//! [`dns_source_allowed`]. It is a gate on *which peers*, orthogonal to the divergence above about
//! *which names*: control's ACL has to actually grant that peer internet access through this node
//! before we resolve anything for it, recursive or authoritative.
//!
//! Two more server-side rules, on the *names* rather than the peer, layer on top:
//!
//! - **Exit-node filtered set** ([`DnsConfig::exit_node_filters`]): a name in control's
//!   `ExitNodeFilteredSet` is `REFUSED` before anything else (Go `dnsConfigForNetmap`'s filter).
//! - **Recursive egress is gated** ([`Env::forward_exit_egress`]): a query that `decide` would
//!   forward to a real upstream resolver only proceeds when this node has explicitly opted into
//!   exit egress. Otherwise it is `REFUSED` — **fail-closed**. This is the same anti-leak opt-in
//!   that governs the TCP exit path: a cloud exit node (default `forward_exit_egress == false`)
//!   never resolves a peer's public name through its real host resolver, so the cloud host's real
//!   IP can't leak. A residential node that sets `forward_exit_egress = true` opts into serving
//!   recursion. That recursion goes to the exit host's own resolver over a host socket when one is
//!   configured and no exit proxy is (the same egress the node's exit traffic takes), and otherwise
//!   out over the **overlay** netstack (same as MagicDNS).
//!
//! ## Two paths for a forwarded client's DNS (tsr-c39)
//!
//! Exit-node DNS for a routed client is **client-side** in Go, and there are exactly two paths — we
//! implement both, neither requiring exit-side DNS interception:
//! 1. **DoH delegation (this server).** A modern client redirects its catch-all resolver to this
//!    node's `/dns-query` (Go `dnsConfigForNetmap`/`exitNodeCanProxyDNS`); we answer here.
//! 2. **Raw UDP:53 forwarding.** If the client instead emits a plain DNS datagram to a public
//!    resolver, it is just part of the `0.0.0.0/0` traffic the [`crate::forwarder`] forwards — the
//!    forwarder does **not** special-case port 53, so it egresses via the same dialer (host IP, or a
//!    residential proxy) as all other forwarded traffic, fail-closed under `DirectDialer`. So a
//!    forwarded client's DNS always shares the forwarded-traffic egress; there is no separate DNS
//!    egress that could leak the origin IP (asserted by `ts_forwarder`'s antileak_runtime tests).
//!
//! ## Anti-leak / IPv6-off
//!
//! The listener binds the overlay IPv4 only. Without a host resolver, recursive forwarding reuses
//! [`forward_query`], which binds `0.0.0.0:0` on the overlay netstack for both of its hops — the UDP
//! query and the TCP hop raced against it — never a host socket. With one, the only host socket this
//! path opens is to that resolver. A saturated server drops the flow (fail-closed).
//! Requests are size-capped; one request is answered per connection then it is closed.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use crate::dns_wire::{Rcode, decode_query, encode_response};
use base64::Engine;
use netstack::{CreateSocket, netcore::Channel};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::timeout,
};
use ts_packetfilter::FilterExt;

#[cfg(test)]
use crate::magic_dns::check_response_size_and_set_tc;
use crate::{
    magic_dns::{
        ClientTransport, Decision, DnsView, UpstreamTarget, UpstreamTransport, cap_response,
        decide_for_peerapi, response_matches_query,
    },
    packetfilter::LiveFilterRx,
};

/// Largest HTTP request (headers + body) we will read for one DoH query. A DNS message is at most
/// 65,535 bytes, but a peerAPI DoH query is a single small question; cap well below that to bound
/// memory and reject abuse. Anything larger is answered `413` and the connection closed.
const MAX_REQUEST: usize = 8 * 1024;

/// How long the DoH *client* waits for the exit node to answer a delegated query before giving up
/// and returning the fallback NXDOMAIN. Matches the local UDP upstream timeout.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The transport family this node answers a peer's DoH query as — Go's `family` argument, threaded
/// into `checkResponseSizeAndSetTC`. `Resolver.HandlePeerDNSQuery` forwards a peer's query with
/// `packet{q, "tcp", from}`, so the size check is a no-op for everything the DoH *server* returns.
///
/// It is not a claim that HTTP is TCP. It is a claim about *whose* datagram budget is at stake: the
/// peer that POSTed the query holds it, and runs its own `checkResponseSizeAndSetTC` over our answer
/// against its own client's family before relaying it onward. Marking the answer here as well would
/// set `TC` on a reply the peer's client can receive perfectly well, sending it off to a TCP retry
/// it has no reason to make.
#[cfg(any(feature = "tun", test))]
const PEER_CLIENT_TRANSPORT: ClientTransport = ClientTransport::Tcp;

/// Cap on a DoH response body we read into memory from the exit node. A delegated answer is one DNS
/// message, and a DNS message is at most 65,535 bytes — that is all a DNS-over-TCP two-byte length
/// prefix (RFC 1035 §4.2.2) can frame. Capping here bounds the allocation a misbehaving/hostile exit
/// node can force *and* keeps every delegated answer relayable: a 65,536-byte body is not a DNS
/// message we could ever put back on the wire to a TCP stub resolver, so it is rejected at the read
/// rather than carried to [`crate::dns_over_tcp`] where the framing would fail and take the client's
/// connection down with it. Anything past this is treated as a failure (the caller's `fallback`).
const MAX_CLIENT_RESPONSE: usize = u16::MAX as usize;

/// Delegate a recursive DNS `query` to an exit node's peerAPI DoH endpoint at `doh_addr`, over the
/// overlay netstack `channel`. Returns the exit node's DNS answer bytes, or the caller-supplied
/// `fallback` buffer on any failure (connect, write, malformed HTTP, timeout) — **fail-closed,
/// never a fallback to a local resolver**: when an exit node is selected, recursive DNS must egress
/// from the exit node, so a failure here resolves to the `fallback` rather than silently leaking the
/// query (and this host's real IP) to a local upstream. The caller supplies the rcode: the client
/// recursive path passes a SERVFAIL (a forward failure is soft, not a cacheable non-existence).
///
/// Anti-leak: the connection is made over the overlay (`channel.tcp_connect(0.0.0.0:0, doh_addr)`),
/// so it rides the encrypted WireGuard tunnel to the peer — never a host socket. IPv4-only:
/// `doh_addr` is always the peer's tailnet IPv4 (see [`Node::peerapi_doh_addr`]).
///
/// When the delegated answer is relayed back to a **UDP** stub resolver it is marked truncated if
/// it exceeds the buffer size `query` advertised (see [`crate::magic_dns::check_response_size_and_set_tc`]), exactly
/// as on the plain UDP forward. The DoH transport itself has no such limit; the limit belongs to the
/// client we answer, not to the hop we fetched over — which is why `client` selects it, and why a
/// [`ClientTransport::Tcp`] client (RFC 7766 §8: no message-size bound) is never marked. Upstream
/// does the same: Go's `forwarder.send` calls `checkResponseSizeAndSetTC(res, fq.packet, fq.family)`
/// on the `http://` (peerAPI DoH) branch, and `fq.family` is the *requesting client's* transport,
/// not HTTP.
fn finish_doh_round_trip(
    res: Result<std::io::Result<Vec<u8>>, tokio::time::error::Elapsed>,
    doh_addr: SocketAddr,
    client_query: &[u8],
    wire_query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    label: &str,
) -> Vec<u8> {
    match res {
        Ok(Ok(resp)) if response_matches_query(wire_query, &resp) => {
            // Compute client UDP limit from the original `client_query`, NOT `wire_query`
            // (which may carry an injected RFC 7871 Option 8 OPT record with RDLEN > 0).
            cap_response(client_query, resp, client, UpstreamTransport::Tcp)
        }
        Ok(Ok(_)) => {
            // A broken or mismatched exit-node recursive response must fail closed to SERVFAIL,
            // surfaced at warn so the operator has signal.
            tracing::warn!(%doh_addr, "{label}: empty or mismatched response from exit node");
            fallback
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, %doh_addr, "{label}: delegation failed");
            fallback
        }
        Err(_) => {
            tracing::warn!(%doh_addr, "{label}: delegation timed out");
            fallback
        }
    }
}

#[allow(dead_code)]
pub(crate) async fn forward_doh(
    channel: &Channel,
    doh_addr: SocketAddr,
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
) -> Vec<u8> {
    forward_doh_with_wire_query(channel, doh_addr, query, query, fallback, client).await
}

pub(crate) async fn forward_doh_with_wire_query(
    channel: &Channel,
    doh_addr: SocketAddr,
    client_query: &[u8],
    wire_query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
) -> Vec<u8> {
    let res = timeout(CLIENT_TIMEOUT, doh_round_trip(channel, doh_addr, wire_query)).await;
    finish_doh_round_trip(
        res,
        doh_addr,
        client_query,
        wire_query,
        fallback,
        client,
        "peerapi doh client",
    )
}

/// Delegate a recursive DNS `query` in kernel TUN mode over an **unmarked** host TCP socket bound
/// explicitly to `bind_v4:0`, so Linux policy routing (`table 5280`) carries DoH through `keel0`
/// without hitting `ForwarderActor`'s unaddressed userspace netstack.
#[cfg(feature = "tun")]
#[allow(dead_code)]
pub(crate) async fn forward_doh_tun_host(
    bind_v4: Option<Ipv4Addr>,
    doh_addr: SocketAddr,
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
) -> Vec<u8> {
    forward_doh_tun_host_with_wire_query(bind_v4, doh_addr, query, query, fallback, client).await
}

#[cfg(feature = "tun")]
pub(crate) async fn forward_doh_tun_host_with_wire_query(
    bind_v4: Option<Ipv4Addr>,
    doh_addr: SocketAddr,
    client_query: &[u8],
    wire_query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
) -> Vec<u8> {
    let Some(bind_v4) = bind_v4 else {
        tracing::warn!(%doh_addr, "peerapi doh tun client: missing active self_v4");
        return fallback;
    };
    let io = async {
        let sock = tokio::net::TcpSocket::new_v4()?;
        // NO `try_set_so_mark`: exit-node DoH must route via `table 5280` -> `keel0`.
        sock.bind(SocketAddr::from((bind_v4, 0)))?;
        let mut stream = sock.connect(doh_addr).await?;
        write_doh_request(&mut stream, doh_addr, wire_query).await?;
        read_doh_response(&mut stream).await
    };
    let res = timeout(CLIENT_TIMEOUT, io).await;
    finish_doh_round_trip(
        res,
        doh_addr,
        client_query,
        wire_query,
        fallback,
        client,
        "peerapi doh tun client",
    )
}

async fn write_doh_request<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    doh_addr: SocketAddr,
    query: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {doh_addr}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    let mut buf = Vec::with_capacity(head.len() + query.len());
    buf.extend_from_slice(head.as_bytes());
    buf.extend_from_slice(query);
    stream.write_all(&buf).await?;
    stream.flush().await
}

/// Perform one DoH `POST /dns-query` round trip to `doh_addr` over the overlay and return the
/// response body (the DNS answer). Errors on connect/write/read failure or a malformed HTTP reply.
async fn doh_round_trip(
    channel: &Channel,
    doh_addr: SocketAddr,
    query: &[u8],
) -> std::io::Result<Vec<u8>> {
    let local = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
    let mut stream = channel
        .tcp_connect(local, doh_addr)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    write_doh_request(&mut stream, doh_addr, query).await?;
    read_doh_response(&mut stream).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseBodyFraming {
    ContentLength(usize),
    Chunked,
}

/// Read an HTTP/1.1 DoH response from `stream` and return its body (the DNS answer). Requires a
/// `200` status; any other status, a missing/oversized body, or a malformed response is an error
/// (the caller maps that to NXDOMAIN — fail-closed). Supports `Content-Length` and bounded
/// `Transfer-Encoding: chunked` (`[L-10]`).
async fn read_doh_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let mut scanned = 0usize;

    let header_end = loop {
        let start = scanned.saturating_sub(3);
        if let Some(rel) = find_header_end(&buf[start..]) {
            break start + rel;
        }
        scanned = buf.len();
        if buf.len() > MAX_CLIENT_RESPONSE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "doh response headers too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before doh response headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    match parse_response_framing(&buf[..header_end])? {
        ResponseBodyFraming::ContentLength(content_length) => {
            let mut body = buf[header_end..].to_vec();
            while body.len() < content_length {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "eof before doh response body complete",
                    ));
                }
                body.extend_from_slice(&tmp[..n]);
                if body.len() > MAX_CLIENT_RESPONSE {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "doh response body too large",
                    ));
                }
            }
            body.truncate(content_length);
            Ok(body)
        }
        ResponseBodyFraming::Chunked => {
            let mut raw = buf[header_end..].to_vec();
            let mut cursor = 0usize;
            let mut state = ChunkDecodeState::SizeLine { scanned: 0 };
            let mut decoded = Vec::new();
            let mut total_raw = raw.len();
            loop {
                if advance_chunked_decoder(&raw, &mut cursor, &mut state, &mut decoded)? {
                    return Ok(decoded);
                }
                if cursor > 0 {
                    raw.drain(..cursor);
                    cursor = 0;
                }
                if total_raw > MAX_CLIENT_RESPONSE.saturating_add(4096) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "doh chunked response too large",
                    ));
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "eof before doh chunked body terminator",
                    ));
                }
                total_raw = total_raw.saturating_add(n);
                raw.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

const MAX_CHUNK_SIZE_LINE_BYTES: usize = 1024;
const MAX_CHUNK_TRAILERS_BYTES: usize = 4096;

enum ChunkDecodeState {
    SizeLine { scanned: usize },
    Data { remaining: usize },
    DataCrlf,
    Trailers { total_bytes: usize },
}

fn advance_chunked_decoder(
    raw: &[u8],
    cursor: &mut usize,
    state: &mut ChunkDecodeState,
    out: &mut Vec<u8>,
) -> std::io::Result<bool> {
    loop {
        match state {
            ChunkDecodeState::SizeLine { scanned } => {
                let avail = raw.len().saturating_sub(*cursor);
                let search_from = (*scanned).saturating_sub(1).min(avail);
                let Some(rel_crlf) = raw[*cursor + search_from..]
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .map(|p| search_from + p)
                else {
                    if avail > MAX_CHUNK_SIZE_LINE_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "doh chunk size line too large",
                        ));
                    }
                    *scanned = avail;
                    return Ok(false);
                };
                if rel_crlf > MAX_CHUNK_SIZE_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "doh chunk size line too large",
                    ));
                }
                let line = &raw[*cursor..*cursor + rel_crlf];
                let hex_part = line.split(|&b| b == b';').next().unwrap_or(line);
                let trimmed = hex_part.trim_ascii();
                if trimmed.is_empty()
                    || trimmed.len() > 16
                    || !trimmed.iter().all(u8::is_ascii_hexdigit)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid chunk size hex",
                    ));
                }
                let size_str = std::str::from_utf8(trimmed).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size utf8")
                })?;
                let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size hex")
                })?;
                *cursor += rel_crlf + 2;
                if chunk_len == 0 {
                    *state = ChunkDecodeState::Trailers { total_bytes: 0 };
                } else {
                    if out.len().saturating_add(chunk_len) > MAX_CLIENT_RESPONSE {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "doh chunked body exceeds MAX_CLIENT_RESPONSE",
                        ));
                    }
                    *state = ChunkDecodeState::Data {
                        remaining: chunk_len,
                    };
                }
            }
            ChunkDecodeState::Data { remaining } => {
                let avail = raw.len().saturating_sub(*cursor);
                if avail == 0 {
                    return Ok(false);
                }
                let take = avail.min(*remaining);
                out.extend_from_slice(&raw[*cursor..*cursor + take]);
                *cursor += take;
                *remaining -= take;
                if *remaining == 0 {
                    *state = ChunkDecodeState::DataCrlf;
                }
            }
            ChunkDecodeState::DataCrlf => {
                let avail = raw.len().saturating_sub(*cursor);
                if avail < 2 {
                    return Ok(false);
                }
                if &raw[*cursor..*cursor + 2] != b"\r\n" {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "missing chunk trailing CRLF",
                    ));
                }
                *cursor += 2;
                *state = ChunkDecodeState::SizeLine { scanned: 0 };
            }
            ChunkDecodeState::Trailers { total_bytes } => {
                let Some(rel_crlf) = raw[*cursor..].windows(2).position(|w| w == b"\r\n") else {
                    if total_bytes.saturating_add(raw[*cursor..].len()) > MAX_CHUNK_TRAILERS_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "doh chunked trailers too large",
                        ));
                    }
                    return Ok(false);
                };
                let consumed = rel_crlf + 2;
                *total_bytes = total_bytes.saturating_add(consumed);
                if *total_bytes > MAX_CHUNK_TRAILERS_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "doh chunked trailers too large",
                    ));
                }
                *cursor += consumed;
                if rel_crlf == 0 {
                    return Ok(true);
                }
            }
        }
    }
}

#[cfg(test)]
fn try_decode_chunked_body(raw: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
    let mut cursor = 0usize;
    let mut state = ChunkDecodeState::SizeLine { scanned: 0 };
    let mut out = Vec::new();
    if advance_chunked_decoder(raw, &mut cursor, &mut state, &mut out)? {
        Ok(Some(out))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
fn parse_response_head(buf: &[u8]) -> std::io::Result<usize> {
    match parse_response_framing(buf)? {
        ResponseBodyFraming::ContentLength(len) => Ok(len),
        ResponseBodyFraming::Chunked => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunked response has no fixed Content-Length",
        )),
    }
}

fn parse_response_framing(buf: &[u8]) -> std::io::Result<ResponseBodyFraming> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(n)) if n == buf.len() => {}
        Ok(httparse::Status::Complete(_)) | Ok(httparse::Status::Partial) | Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed doh response headers",
            ));
        }
    }

    if resp.code != Some(200) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("doh response status {:?}", resp.code),
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for h in resp.headers.iter() {
        if h.name.is_empty() {
            break;
        }
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            let val = std::str::from_utf8(h.value).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid transfer-encoding header",
                )
            })?;
            if val.trim().eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unsupported transfer-encoding",
                ));
            }
        } else if h.name.eq_ignore_ascii_case("content-length") {
            let len = std::str::from_utf8(h.value)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid doh content-length",
                    )
                })?;
            if content_length.is_some_and(|prev| prev != len) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "conflicting doh content-length headers",
                ));
            }
            content_length = Some(len);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "doh response carries both Transfer-Encoding and Content-Length",
        ));
    }
    if is_chunked {
        return Ok(ResponseBodyFraming::Chunked);
    }

    let content_length = content_length.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "doh response missing length",
        )
    })?;

    if content_length > MAX_CLIENT_RESPONSE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "doh response body too large",
        ));
    }

    Ok(ResponseBodyFraming::ContentLength(content_length))
}

/// Service one DoH connection: read the HTTP request, resolve the DNS query, write the response.
/// Closes the connection afterward (one request per connection).
///
/// `seed` carries the header bytes the shared peerAPI router ([`crate::peerapi`]) already read off
/// the stream while it determined the route, and `header_end` is the offset just past the
/// `\r\n\r\n` header terminator within `seed`. The DoH parser resumes from there, so no bytes are
/// lost when the router hands the connection over.
///
/// The querying peer is gated once, here, before any resolution: see [`dns_source_allowed`], which
/// answers `403` for a peer control's ACL does not grant internet access through this node.
pub(crate) async fn handle_conn<S: crate::peerapi::PeerStream>(
    mut stream: S,
    seed: Vec<u8>,
    header_end: usize,
    channel: &crate::forwarder_actor::OverlayChannel,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
    exit_proxy: Option<&ts_forwarder::ProxyConfig>,
) -> std::io::Result<()> {
    let request = match read_request(&mut stream, seed, header_end).await? {
        Some(r) => r,
        None => return Ok(()),
    };

    let query = match request {
        DohRequest::TooLarge => {
            return write_status(&mut stream, "413 Payload Too Large").await;
        }
        DohRequest::BadRequest => {
            return write_status(&mut stream, "400 Bad Request").await;
        }
        DohRequest::NotFound => {
            return write_status(&mut stream, "404 Not Found").await;
        }
        DohRequest::Query(bytes) => bytes,
    };

    let view = view_rx.borrow().clone();
    // Both `borrow()` guards are dropped at the end of their own `let` — a `watch::Ref` is not
    // `Send`, and this task is spawned.
    let filter = filter_rx.borrow().clone();

    // The source gate, run once for this connection *before* anything is resolved — Go's
    // `handleDNSQuery` answering `403` when `isPeerAPIDNSAllowed` says no.
    let src = stream.peer_remote_addr().ip();
    if !dns_source_allowed(&view, filter.as_ref().map(|f| &*f.0), src) {
        tracing::debug!(
            %src,
            "peerapi doh: 403, the ACL does not grant this peer internet access through us"
        );
        return write_status(&mut stream, "403 Forbidden").await;
    }

    let response = resolve(
        &view,
        &query,
        channel,
        forward_exit_egress,
        host_resolver,
        exit_proxy,
    )
    .await;
    write_dns_response(&mut stream, &response).await
}

/// Go `packet.TCPSyn`: the SYN bit of a TCP flags byte. `CheckTCP` builds its probe packet with
/// exactly this flag set, so the probe is a connection *opening* — the one segment an inbound ACL
/// has any say over.
const TCP_SYN_FLAG: u8 = 0x02;

/// The destination a `CheckTCP` probe for a `src` of this family names — Go's
/// `isPeerAPIDNSAllowed`: `0.0.0.0` for an IPv4 peer, `2000::` for an IPv6 one. Both are
/// off-tailnet (outside `100.64.0.0/10` / `fd7a:115c:a1e0::/48`) and outside any private range, so
/// a rule matches them only if it grants this peer the *internet* through us — which is exactly the
/// question being asked. `2000::` is the base of the IANA global-unicast block, chosen upstream for
/// that reason.
fn internet_probe_dst(src: std::net::IpAddr) -> std::net::IpAddr {
    match src {
        std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        std::net::IpAddr::V6(_) => std::net::Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0).into(),
    }
}

/// Whether the peer at `src` may have its DNS queries answered by this node's peerAPI DoH server at
/// all — the port of Go's `isPeerAPIDNSAllowed` (`ipn/ipnlocal/peerapi.go`), which `handleDNSQuery`
/// runs ahead of any resolution and answers `403 DNS access denied` when it refuses.
///
/// Upstream needs this check *inside* the handler because peerAPI deliberately bypasses the packet
/// filter: `net/tstun/wrap.go` flips an ACL-refused inbound SYN back to `Accept` when its
/// destination is the peerAPI port ("Let peerapi through the filter; its ACLs are handled at L7, not
/// at the packet level"). This fork has no such packet-level carve-out — a peer only reaches this
/// port if the ACL already admits it there — but the common tailnet policy is permissive about
/// *ports* and specific about *internet access*, and it is internet access that a DNS proxy hands
/// out. So the L7 check is still the only thing that asks the right question, and without it any
/// peer that can open a TCP connection to the peerAPI port gets recursive resolution through this
/// node's resolvers (on an exit-egress node) and authoritative MagicDNS answers for this node's
/// tailnet names (on any node).
///
/// Two conditions, both fail-closed:
///
/// 1. `src` must resolve to a node in the current netmap — Go's peerAPI listener resolves the
///    connection's source to a peer (`WhoIs`) before a handler ever runs and drops the connection
///    when it cannot. Same lookup the Taildrop and ingress gates use
///    ([`PeerDb::get`][crate::peer_tracker::PeerDb::get] by tailnet IP, i.e.
///    `PeerTracker::peer_by_tailnet_ip`), so an unknown source is refused before the ACL is asked.
///    This node's *own* address is not special-cased the way the Taildrop and ingress gates do it:
///    nothing dials our own peerAPI DoH (the MagicDNS client delegates to the active exit node,
///    which is a peer), so admitting it would only widen the surface.
/// 2. The live packet filter must accept a TCP SYN from `src` to
///    [`internet_probe_dst`]`:53` — Go's `filter.CheckTCP(remoteIP, 0.0.0.0-or-2000::, 53) ==
///    Accept`. No filter yet (no netmap since start) is a refusal, as it is upstream (`f == nil`).
///
/// **Go's self arm is deliberately not ported.** Upstream short-circuits to allow when the peer is
/// untagged and owned by the same user as this node (`IsSelfUntagged`, tightened from a plain
/// `isSelf` by commit `a4c790224` so a *tagged* node no longer gets the shortcut). This fork carries
/// no self/owner notion on the peerAPI path — `Node::user_id` is present but nothing here
/// establishes "the same user" the way Go's profile state does — so a same-user peer is admitted by
/// the ACL like any other. That is the strictly safer reading of the two: the arm we skip only ever
/// *widens* upstream's answer.
///
/// Pure (no I/O) so both directions are unit-testable.
pub(crate) fn dns_source_allowed(
    view: &DnsView,
    filter: Option<&(dyn ts_packetfilter::Filter + Send + Sync)>,
    src: std::net::IpAddr,
) -> bool {
    if view
        .self_node
        .as_ref()
        .is_some_and(|n| n.expired || n.unsigned_peer_api_only)
    {
        tracing::debug!(%src, "peerapi doh: self node is expired or unsigned");
        return false;
    }
    let Some(peers) = view.peers.as_ref() else {
        tracing::debug!(%src, "peerapi doh: source is not a known tailnet peer");
        return false;
    };
    let Some((pid, peer_node)) = peers.get(&src) else {
        tracing::debug!(%src, "peerapi doh: source is not a known tailnet peer");
        return false;
    };
    if peer_node.expired || peer_node.unsigned_peer_api_only || !peers.is_tunnel_peer_owner(pid) {
        tracing::debug!(%src, "peerapi doh: source peer is expired, unsigned, or displaced");
        return false;
    }

    // Go: `f := b.filterAtomic.Load(); if f == nil { return false }`.
    let Some(filter) = filter else {
        tracing::debug!(%src, "peerapi doh: no packet filter compiled yet; refusing");
        return false;
    };

    let info = ts_packetfilter::PacketInfo {
        src,
        dst: internet_probe_dst(src),
        ip_proto: ts_packetfilter::IpProto::TCP,
        port: 53,
        l4: ts_packetfilter::L4Header::Tcp {
            flags: TCP_SYN_FLAG,
        },
    };

    let caps = peer_node.cap_map.keys().map(String::as_str);
    filter.can_access(&info, caps)
}

/// Resolve a DoH DNS query against `view`, applying the exit-node filtered set and the recursive
/// egress gate. Returns the DNS wire response bytes.
///
/// - Malformed query => `FORMERR` (we still answer something parseable to the peer, never hang).
/// - Filtered name => `REFUSED` (Go `ExitNodeFilteredSet`).
/// - Authoritative answer => returned as-is from [`decide_for_peerapi`].
/// - Recursive forward when `forward_exit_egress` is false => `REFUSED` (fail-closed, no leak).
/// - Recursive forward when enabled => forwarded over the overlay via [`forward_query`].
///
/// A forwarded answer is **never** marked `TC` for size on this path. We are the DoH *server*, and
/// the peer that POSTed the query is the one holding the datagram budget: it runs its own
/// `checkResponseSizeAndSetTC` over our answer, against its own client's family, before relaying it
/// onward. Upstream draws the line the same way — `Resolver.HandlePeerDNSQuery` forwards with
/// `packet{q, "tcp", from}`, and the family guard at the top of `checkResponseSizeAndSetTC` makes
/// the check a no-op for it. Marking it here would set `TC` on an answer the peer's own client can
/// receive, telling it to retry over a transport it has no reason to reach for.
async fn resolve(
    view: &DnsView,
    query: &[u8],
    channel: &crate::forwarder_actor::OverlayChannel,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
    exit_proxy: Option<&ts_forwarder::ProxyConfig>,
) -> Vec<u8> {
    match server_decide(view, query, forward_exit_egress, host_resolver) {
        ServerDecision::Reply(resp) => resp,
        // Go's exit-node DNS forwards to the exit host's own (OS) resolver; with one configured,
        // `server_decide` made it the only upstream, and we ask it over an ordinary host socket. The
        // egress gate there already applied.
        ServerDecision::ForwardHost {
            upstream,
            query,
            servfail,
        } => host_forward(upstream, &query).await.unwrap_or(servfail),
        ServerDecision::Forward {
            upstreams,
            query,
            servfail,
        } => {
            let allow_exit_sa = |sa: SocketAddr| {
                ts_forwarder::refuse_direct_host_exit_dst(ts_forwarder::FlowClass::ExitNode, sa)
                    .is_ok()
            };
            let allow_public_exit_sa = |sa: SocketAddr| {
                if !allow_exit_sa(sa) {
                    return false;
                }
                if let std::net::IpAddr::V4(v4) = sa.ip().to_canonical()
                    && (view.is_overlay_routed_v4(v4, true)
                        || view.is_blocked_unrouted_overlay_v4(v4, true))
                {
                    return false;
                }
                true
            };
            let eff_upstreams: Vec<UpstreamTarget> = upstreams
                .into_iter()
                .filter_map(|u| match u {
                    UpstreamTarget::Udp(sa) => {
                        allow_public_exit_sa(sa).then_some(UpstreamTarget::Udp(sa))
                    }
                    UpstreamTarget::Doh(mut doh) => {
                        if !doh.bootstrap_v4.is_empty() {
                            doh.bootstrap_v4.retain(|ip| {
                                allow_public_exit_sa(SocketAddr::from((*ip, doh.port)))
                            });
                            if doh.bootstrap_v4.is_empty() {
                                return None;
                            }
                        } else if let Ok(ip) = doh.host.parse::<std::net::Ipv4Addr>()
                            && !allow_public_exit_sa(SocketAddr::from((ip, doh.port)))
                        {
                            return None;
                        }
                        Some(UpstreamTarget::Doh(doh))
                    }
                })
                .collect();
            if eff_upstreams.is_empty() {
                return servfail;
            }
            if let Some(proxy_cfg) = exit_proxy {
                return proxy_forward_upstreams(proxy_cfg, &eff_upstreams, &query)
                    .await
                    .unwrap_or(servfail);
            }
            match channel {
                #[cfg(feature = "tun")]
                crate::forwarder_actor::OverlayChannel::TunHost(_)
                | crate::forwarder_actor::OverlayChannel::Lazy(_) => {
                    match crate::magic_dns::tun_forward_plan(view, eff_upstreams, false) {
                        crate::magic_dns::TunForwardPlan::Upstreams(hops) => {
                            // Never let PeerAPI DoH pivot into overlay split-DNS / private upstreams
                            // (`Dual 3B #2`, `RT3 #4/#5`).
                            let filtered_hops: Vec<crate::magic_dns::TunUpstreamHop> = hops
                                .into_iter()
                                .filter_map(|hop| match hop {
                                    crate::magic_dns::TunUpstreamHop::UnderlayHost(sa) => {
                                        allow_exit_sa(sa).then_some(
                                            crate::magic_dns::TunUpstreamHop::UnderlayHost(sa),
                                        )
                                    }
                                    crate::magic_dns::TunUpstreamHop::Overlay(_) => None,
                                    crate::magic_dns::TunUpstreamHop::Doh(mut doh_hop) => {
                                        match doh_hop.bootstrap {
                                            crate::magic_dns::DohBootstrap::Lookup(mut rt) => {
                                                rt.fallback_ns_v4.retain(|ip| {
                                                    allow_exit_sa(SocketAddr::from((*ip, 53)))
                                                });
                                                rt.refuse_private_underlay = true;
                                                doh_hop.bootstrap =
                                                    crate::magic_dns::DohBootstrap::Lookup(rt);
                                                Some(crate::magic_dns::TunUpstreamHop::Doh(doh_hop))
                                            }
                                            crate::magic_dns::DohBootstrap::Ready(ip_hops) => {
                                                let kept: Vec<_> = ip_hops
                                                    .into_iter()
                                                    .filter(|ih| {
                                                        match ih {
                                                        crate::magic_dns::TunIpHop::Overlay(_) => {
                                                            false
                                                        }
                                                        crate::magic_dns::TunIpHop::UnderlayHost(
                                                            sa,
                                                        ) => allow_exit_sa(*sa),
                                                    }
                                                    })
                                                    .collect();
                                                if kept.is_empty() {
                                                    None
                                                } else {
                                                    doh_hop.bootstrap =
                                                        crate::magic_dns::DohBootstrap::Ready(kept);
                                                    Some(crate::magic_dns::TunUpstreamHop::Doh(
                                                        doh_hop,
                                                    ))
                                                }
                                            }
                                        }
                                    }
                                })
                                .collect();
                            if filtered_hops.is_empty() {
                                return servfail;
                            }
                            crate::magic_dns::forward_query_tun(
                                None,
                                &filtered_hops,
                                &query,
                                servfail,
                                PEER_CLIENT_TRANSPORT,
                                view.upstream_tcp_retry(),
                            )
                            .await
                        }
                        crate::magic_dns::TunForwardPlan::Doh(_) => servfail,
                    }
                }
                crate::forwarder_actor::OverlayChannel::Ready(_) => {
                    // Never forward recursive PeerAPI exit DNS back over the overlay netstack
                    // channel; egress directly via marked host sockets after overlay/private
                    // screening (`RT3 #5`).
                    host_forward_upstreams(view, &eff_upstreams, &query)
                        .await
                        .unwrap_or(servfail)
                }
            }
        }
    }
}

/// Forward non-overlay recursive PeerAPI exit DNS/DoH upstreams directly over marked host
/// underlay sockets so Netstack-mode exit nodes never pivot client DNS back into overlay peers.
async fn host_forward_upstreams(
    view: &DnsView,
    upstreams: &[UpstreamTarget],
    query: &[u8],
) -> Option<Vec<u8>> {
    const HOST_DOH_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(4);
    let allow_sa = |sa: SocketAddr| {
        if ts_forwarder::refuse_direct_host_exit_dst(ts_forwarder::FlowClass::ExitNode, sa).is_err()
        {
            return false;
        }
        match sa {
            SocketAddr::V4(v4) => {
                !view.is_overlay_routed_v4(*v4.ip(), true)
                    && !view.is_blocked_unrouted_overlay_v4(*v4.ip(), true)
            }
            SocketAddr::V6(_) => false,
        }
    };
    let mut last_soft: Option<Vec<u8>> = None;
    for target in upstreams {
        match target {
            UpstreamTarget::Udp(addr) => {
                if !allow_sa(*addr) {
                    continue;
                }
                if let Some(ans) = host_forward(*addr, query).await {
                    let rcode = ans.get(3).map(|b| b & 0x0F).unwrap_or(0);
                    if matches!(rcode, 2 | 5) {
                        last_soft = Some(ans);
                        continue;
                    }
                    return Some(ans);
                }
            }
            UpstreamTarget::Doh(doh) => {
                let candidates: Vec<SocketAddr> = if !doh.bootstrap_v4.is_empty() {
                    doh.bootstrap_v4
                        .iter()
                        .map(|ip| SocketAddr::from((*ip, doh.port)))
                        .filter(|sa| allow_sa(*sa))
                        .collect()
                } else {
                    let fb_ns: Vec<std::net::Ipv4Addr> = upstreams
                        .iter()
                        .filter_map(|u| match u {
                            UpstreamTarget::Udp(SocketAddr::V4(v4))
                                if allow_sa(SocketAddr::V4(*v4)) =>
                            {
                                Some(*v4.ip())
                            }
                            _ => None,
                        })
                        .collect();
                    ts_http_util::doh::lookup_doh_bootstrap_v4_with_resolv(
                        &doh.host,
                        &fb_ns,
                        !view.exit_node_configured,
                        false,
                        false,
                    )
                    .await
                    .into_iter()
                    .map(|ip| SocketAddr::from((ip, doh.port)))
                    .filter(|sa| allow_sa(*sa))
                    .collect()
                };
                let params = ts_http_util::doh::DohRequestParams {
                    url: &doh.url,
                    host: &doh.host,
                    host_header: &doh.host_header,
                    path_and_query: &doh.path_and_query,
                };
                for cand in candidates {
                    let res = tokio::time::timeout(HOST_DOH_TIMEOUT, async {
                        let tcp = ts_http_util::connect_tcp_marked(cand, Some(HOST_DOH_TIMEOUT))
                            .await
                            .ok()?;
                        ts_http_util::doh::exchange_tls(tcp, params, query)
                            .await
                            .ok()
                    })
                    .await;
                    if let Ok(Some(ans)) = res
                        && response_matches_query(query, &ans)
                    {
                        let rcode = ans.get(3).map(|b| b & 0x0F).unwrap_or(0);
                        if matches!(rcode, 2 | 5) {
                            last_soft = Some(ans);
                            continue;
                        }
                        return Some(ans);
                    }
                }
            }
        }
    }
    last_soft
}

/// Forward non-overlay DNS/DoH upstreams over TCP through the configured upstream `exit_proxy`
/// (`ProxyExitDialer`) so `--exit-proxy` exit nodes resolve peerAPI DoH queries without leaking
/// host-IP UDP sockets or routing into the unaddressed `ForwarderActor` netstack (`[H-01]`).
async fn proxy_forward_upstreams(
    proxy_cfg: &ts_forwarder::ProxyConfig,
    upstreams: &[UpstreamTarget],
    query: &[u8],
) -> Option<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use ts_forwarder::{FlowClass, ProxyExitDialer, RealDialer};

    const PROXY_DNS_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(4);
    let dialer = ProxyExitDialer::new(proxy_cfg.clone());
    let mut last_soft: Option<Vec<u8>> = None;
    for target in upstreams {
        match target {
            UpstreamTarget::Udp(addr) => {
                let res = tokio::time::timeout(PROXY_DNS_TIMEOUT, async {
                    let mut tcp = dialer.dial_tcp(FlowClass::ExitNode, *addr).await.ok()?;
                    let len = u16::try_from(query.len()).ok()?;
                    tcp.write_all(&len.to_be_bytes()).await.ok()?;
                    tcp.write_all(query).await.ok()?;
                    tcp.flush().await.ok()?;
                    let mut rlen_buf = [0u8; 2];
                    tcp.read_exact(&mut rlen_buf).await.ok()?;
                    let rlen = usize::from(u16::from_be_bytes(rlen_buf));
                    if !(12..=65535).contains(&rlen) {
                        return None;
                    }
                    let mut ans = vec![0u8; rlen];
                    tcp.read_exact(&mut ans).await.ok()?;
                    response_matches_query(query, &ans).then_some(ans)
                })
                .await;
                if let Ok(Some(ans)) = res {
                    let rcode = ans.get(3).map(|b| b & 0x0F).unwrap_or(0);
                    if matches!(rcode, 2 | 5) {
                        last_soft = Some(ans);
                        continue;
                    }
                    return Some(ans);
                }
            }
            UpstreamTarget::Doh(doh) => {
                let candidates: Vec<SocketAddr> = if !doh.bootstrap_v4.is_empty() {
                    doh.bootstrap_v4
                        .iter()
                        .map(|ip| SocketAddr::from((*ip, doh.port)))
                        .collect()
                } else if let Ok(ip) = doh.host.parse::<std::net::Ipv4Addr>() {
                    vec![SocketAddr::from((ip, doh.port))]
                } else {
                    Vec::new()
                };
                let params = ts_http_util::doh::DohRequestParams {
                    url: &doh.url,
                    host: &doh.host,
                    host_header: &doh.host_header,
                    path_and_query: &doh.path_and_query,
                };
                for cand in candidates {
                    let res = tokio::time::timeout(PROXY_DNS_TIMEOUT, async {
                        let tcp = dialer.dial_tcp(FlowClass::ExitNode, cand).await.ok()?;
                        ts_http_util::doh::exchange_tls(tcp, params, query)
                            .await
                            .ok()
                    })
                    .await;
                    if let Ok(Some(ans)) = res
                        && response_matches_query(query, &ans)
                    {
                        let rcode = ans.get(3).map(|b| b & 0x0F).unwrap_or(0);
                        if matches!(rcode, 2 | 5) {
                            last_soft = Some(ans);
                            continue;
                        }
                        return Some(ans);
                    }
                }
            }
        }
    }
    last_soft
}

/// Ask `resolver` (this host's resolver) for `query` over UDP, retrying over TCP if the answer is
/// truncated. `None` on timeout or error (the caller answers SERVFAIL).
async fn host_forward(resolver: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // One budget for the UDP ask and its TCP retry together: Go's peerAPI DNS handler gives the
    // whole query 5 s (`arbitraryTimeout`, ipn/ipnlocal/peerapi.go), which is also how long the
    // asking peer waits for us ([`CLIENT_TIMEOUT`]).
    const HOST_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);
    let deadline = tokio::time::Instant::now() + HOST_TIMEOUT;
    let udp = async {
        let bind: SocketAddr = if resolver.is_ipv4() {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let std_sock = std::net::UdpSocket::bind(bind).ok()?;
        std_sock.set_nonblocking(true).ok()?;
        ts_http_util::try_set_so_mark(&std_sock);
        let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
        sock.connect(resolver).await.ok()?;
        sock.send(query).await.ok()?;
        let mut buf = vec![0u8; 4096];
        loop {
            let n = sock.recv(&mut buf).await.ok()?;
            if n >= 12 && response_matches_query(query, &buf[..n]) {
                return Some(buf[..n].to_vec());
            }
        }
    };
    let resp = tokio::time::timeout_at(deadline, udp).await.ok()??;
    let truncated = resp.get(2).is_some_and(|flags| flags & 0x02 != 0);
    if !truncated {
        return Some(resp);
    }
    let tcp = async {
        let mut s = ts_http_util::connect_tcp_marked(resolver, Some(HOST_TIMEOUT))
            .await
            .ok()?;
        let len = u16::try_from(query.len()).ok()?;
        s.write_all(&len.to_be_bytes()).await.ok()?;
        s.write_all(query).await.ok()?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.ok()?;
        let mut out = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut out).await.ok()?;
        if !response_matches_query(query, &out) {
            return None;
        }
        Some(out)
    };
    // A truncated UDP answer is still a valid answer if TCP fails.
    Some(
        tokio::time::timeout_at(deadline, tcp)
            .await
            .ok()
            .flatten()
            .unwrap_or(resp),
    )
}

/// The server-side decision for a DoH query: either a complete response (authoritative answer,
/// `REFUSED`, or `FORMERR`) or a request to forward over the overlay.
///
/// Unlike [`decide_for_peerapi`], this also applies the two exit-node-server rules: the
/// [`ExitNodeFilteredSet`][DnsConfig::exit_node_filters] (`REFUSED`) and the recursive-egress gate
/// (`REFUSED` unless `forward_exit_egress`). With a `host_resolver`, it is the one upstream for
/// every name forwarded (Go's resolver order). Pure (no I/O) so all three are unit-testable.
#[derive(Debug)]
enum ServerDecision {
    Reply(Vec<u8>),
    ForwardHost {
        upstream: SocketAddr,
        query: Vec<u8>,
        servfail: Vec<u8>,
    },
    Forward {
        upstreams: Vec<UpstreamTarget>,
        query: Vec<u8>,
        /// Fallback response if every upstream fails — a SERVFAIL, carried over from the shared
        /// [`Decision::Forward`]: an off-tailnet name the exit-node DoH server couldn't forward is a
        /// soft failure, not a cacheable non-existence.
        servfail: Vec<u8>,
    },
}

/// RCODE 2. [`decide_for_peerapi`] answers it only for an off-tailnet name it has no upstream for.
const RCODE_SERVFAIL: u8 = 2;

fn server_decide(
    view: &DnsView,
    query: &[u8],
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
) -> ServerDecision {
    let Ok(decoded) = decode_query(query) else {
        // We can't parse it; answer FORMERR with a best-effort echo of the id if present.
        let id = if query.len() >= 2 {
            u16::from_be_bytes([query[0], query[1]])
        } else {
            0
        };
        return ServerDecision::Reply(encode_formerr(id));
    };

    let canon = decoded.question.name.to_canon();

    // Server-side: a name in control's ExitNodeFilteredSet must never be answered by an exit-node
    // DNS proxy.
    if view.cfg.exit_node_filters(&canon) {
        return ServerDecision::Reply(encode_response(
            decoded.id,
            &decoded.question,
            decoded.recursion_desired,
            Rcode::Refused,
            &[],
            // No SOA: REFUSED asserts nothing about the name, so there is nothing to bound the
            // caching of, and we are not authoritative for a name we are declining to answer.
            None,
        ));
    }

    match decide_for_peerapi(view, query) {
        // Malformed (already handled above) — decide_for_peerapi drops it; answer FORMERR defensively.
        None => ServerDecision::Reply(encode_formerr(decoded.id)),
        // `decide_for_peerapi` answers SERVFAIL only for an off-tailnet name it has nowhere to forward: the
        // tailnet configures no resolver for it, or only IPv6 ones. The host resolver is somewhere,
        // so forward it there like any other off-tailnet name. Go's `HandlePeerDNSQuery` does the
        // same: the tailnet's resolvers are its fallback, not a precondition.
        Some(Decision::Reply(resp))
            if forward_exit_egress
                && let Some(upstream) = host_resolver
                && resp.get(3).is_some_and(|b| b & 0x0F == RCODE_SERVFAIL) =>
        {
            ServerDecision::ForwardHost {
                upstream,
                query: query.to_vec(),
                servfail: resp,
            }
        }
        Some(Decision::Reply(resp))
            if !forward_exit_egress
                && !view.cfg.magic_dns
                && resp.get(3).is_some_and(|b| b & 0x0F == RCODE_SERVFAIL) =>
        {
            ServerDecision::Reply(encode_response(
                decoded.id,
                &decoded.question,
                decoded.recursion_desired,
                Rcode::Refused,
                &[],
                None,
            ))
        }
        Some(Decision::Reply(resp)) => ServerDecision::Reply(resp),
        Some(Decision::Forward {
            upstreams,
            query,
            servfail,
            // The exit-node DNS proxy resolves recursively itself; it never re-delegates to its own
            // exit node, so the client-side recursive flag is irrelevant here.
            recursive: _,
        }) => {
            // Recursive resolution to a real upstream. Gated behind the same anti-leak opt-in as
            // the TCP exit path: a node that hasn't opted into exit egress must NOT resolve a
            // peer's public name through its own resolver (would expose its real IP). Fail-closed.
            if !forward_exit_egress {
                return ServerDecision::Reply(encode_response(
                    decoded.id,
                    &decoded.question,
                    decoded.recursion_desired,
                    Rcode::Refused,
                    &[],
                    None,
                ));
            }
            // Go's `HandlePeerDNSQuery` sends every allowed name to the exit host's own resolver,
            // split-DNS names included, and uses the tailnet's resolvers only when the host has
            // none. A split-DNS resolver such as `10.0.0.53` is an address on the tailnet's side:
            // dialled from a host socket it would reach whatever holds `10.0.0.53` on the exit
            // host's LAN.
            match host_resolver {
                Some(upstream) => ServerDecision::ForwardHost {
                    upstream,
                    query,
                    servfail,
                },
                None => ServerDecision::Forward {
                    upstreams,
                    query,
                    servfail,
                },
            }
        }
    }
}

/// A `FORMERR` (format error, RCODE 1) response carrying only the transaction id. Used when the
/// request body isn't a decodable DNS query, so the peer gets a definite (non-hanging) answer.
fn encode_formerr(id: u16) -> Vec<u8> {
    // 12-byte header: id, flags (QR=1, RCODE=1=FORMERR), zeroed counts.
    let mut msg = vec![0u8; 12];
    msg[0..2].copy_from_slice(&id.to_be_bytes());
    msg[2] = 0x80; // QR=1 (response)
    msg[3] = 0x01; // RCODE = FORMERR
    msg
}

/// The parsed outcome of reading one DoH HTTP request.
enum DohRequest {
    /// A valid DNS query body to resolve.
    Query(Vec<u8>),
    /// The request exceeded [`MAX_REQUEST`].
    TooLarge,
    /// The request was malformed, used an unsupported method, or had a bad `dns` parameter.
    BadRequest,
    /// The path was not `/dns-query`.
    NotFound,
}

/// Parse one DoH HTTP/1.1 request, given the header bytes already read by the shared peerAPI router
/// in `buf` (with `header_end` the offset just past `\r\n\r\n`). Supports `POST /dns-query` (body is
/// the raw DNS message, `Content-Type: application/dns-message`) and `GET /dns-query?dns=<base64url>`
/// (RFC 8484). Reads any remaining body bytes from `stream`. Returns `Ok(None)` if the peer closed
/// before sending a full request.
async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buf: Vec<u8>,
    header_end: usize,
) -> std::io::Result<Option<DohRequest>> {
    let mut tmp = [0u8; 1024];

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let parsed = match req.parse(&buf) {
        Ok(httparse::Status::Complete(n)) => n,
        // We already located \r\n\r\n, so a Partial here means malformed headers.
        Ok(httparse::Status::Partial) => return Ok(Some(DohRequest::BadRequest)),
        Err(_) => return Ok(Some(DohRequest::BadRequest)),
    };
    if header_end == 0 || parsed != header_end {
        return Ok(Some(DohRequest::BadRequest));
    }

    let method = req.method.unwrap_or("");
    let path = req.path.unwrap_or("");

    // Split path and query string.
    let (raw_path, query_str) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    if raw_path != "/dns-query" {
        return Ok(Some(DohRequest::NotFound));
    }

    match method {
        "GET" => {
            if !get_accept_allows_doh(&req) {
                return Ok(Some(DohRequest::BadRequest));
            }
            Ok(Some(parse_get(query_str)))
        }
        "POST" => {
            // Strictly reject ambiguous framing (`Transfer-Encoding`, duplicate `Content-Length`,
            // or duplicate `Content-Type`) per RFC 9112 §6.3 (`[M-13]`).
            let mut cl_count = 0usize;
            let mut ct_count = 0usize;
            for h in req.headers.iter() {
                if h.name.is_empty() {
                    break;
                }
                if h.name.eq_ignore_ascii_case("transfer-encoding") {
                    return Ok(Some(DohRequest::BadRequest));
                }
                if h.name.eq_ignore_ascii_case("content-length") {
                    cl_count += 1;
                } else if h.name.eq_ignore_ascii_case("content-type") {
                    ct_count += 1;
                }
            }
            if cl_count != 1 || ct_count != 1 {
                return Ok(Some(DohRequest::BadRequest));
            }
            let content_length =
                header_value(&req, "content-length").and_then(|v| v.trim().parse::<usize>().ok());
            let Some(len) = content_length else {
                return Ok(Some(DohRequest::BadRequest));
            };
            if len > MAX_REQUEST {
                return Ok(Some(DohRequest::TooLarge));
            }
            // The body must be application/dns-message.
            if !header_value(&req, "content-type")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message"))
            {
                return Ok(Some(DohRequest::BadRequest));
            }

            let mut body = buf[header_end..].to_vec();
            while body.len() < len {
                let remaining = len - body.len();
                let cap = remaining.min(tmp.len());
                let n = stream.read(&mut tmp[..cap]).await?;
                if n == 0 {
                    return Ok(Some(DohRequest::BadRequest));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(len);
            Ok(Some(DohRequest::Query(body)))
        }
        _ => Ok(Some(DohRequest::BadRequest)),
    }
}

/// Parse the `dns` query parameter of a `GET /dns-query` request (RFC 8484: base64url, no padding).
fn parse_get(query_str: Option<&str>) -> DohRequest {
    let Some(qs) = query_str else {
        return DohRequest::BadRequest;
    };
    let Some(dns_param) = qs.split('&').find_map(|kv| kv.strip_prefix("dns=")) else {
        return DohRequest::BadRequest;
    };
    match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(dns_param) {
        Ok(bytes) if bytes.len() <= MAX_REQUEST => DohRequest::Query(bytes),
        Ok(_) => DohRequest::TooLarge,
        Err(_) => DohRequest::BadRequest,
    }
}

/// Require RFC 8484 §4.1 `Accept: application/dns-message` on `GET /dns-query` and reject browser
/// navigation/subresource headers so `<script>`/`<img>`/`<iframe>` GET CSRF cannot trigger DNS
/// queries even on legacy browsers without `Sec-Fetch-*` (`[M-16]`).
fn get_accept_allows_doh(req: &httparse::Request<'_, '_>) -> bool {
    let mut saw_dns_message = false;
    let mut host_is_peer = false;
    let mut saw_non_cors_header = false;
    for h in req.headers.iter() {
        if h.name.is_empty() {
            break;
        }
        if h.name.eq_ignore_ascii_case("upgrade-insecure-requests")
            || h.name.eq_ignore_ascii_case("sec-purpose")
            || h.name.eq_ignore_ascii_case("purpose")
            || h.name.eq_ignore_ascii_case("cookie")
            || h.name.eq_ignore_ascii_case("accept-language")
            || h.name.eq_ignore_ascii_case("dnt")
            || h.name.eq_ignore_ascii_case("sec-gpc")
            || h.name
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("sec-ch-"))
        {
            return false;
        }
        if h.name.eq_ignore_ascii_case("user-agent")
            && h.value
                .windows(8)
                .any(|w| w.eq_ignore_ascii_case(b"mozilla/"))
        {
            return false;
        }
        if h.name.eq_ignore_ascii_case("host")
            && let Ok(v) = std::str::from_utf8(h.value)
        {
            let trimmed = v.trim();
            if trimmed == "peer"
                || trimmed.parse::<std::net::IpAddr>().is_ok()
                || trimmed.parse::<std::net::SocketAddr>().is_ok()
            {
                host_is_peer = true;
            }
        }
        if h.name.eq_ignore_ascii_case("x-tailscale-peerapi") {
            saw_non_cors_header = true;
        }
        if h.name.eq_ignore_ascii_case("accept") {
            let Ok(v) = std::str::from_utf8(h.value) else {
                return false;
            };
            for item in v.split(',') {
                let media = item.split(';').next().unwrap_or("").trim();
                if media.eq_ignore_ascii_case("text/html")
                    || media.eq_ignore_ascii_case("application/xhtml+xml")
                    || media.eq_ignore_ascii_case("text/css")
                    || media.to_ascii_lowercase().starts_with("image/")
                {
                    return false;
                }
                if media.eq_ignore_ascii_case("application/dns-message") {
                    saw_dns_message = true;
                }
            }
        }
    }
    saw_dns_message && (host_is_peer || saw_non_cors_header)
}

/// Look up a request header value case-insensitively.
fn header_value<'a>(req: &'a httparse::Request<'_, '_>, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

/// Find the byte offset just past the `\r\n\r\n` header terminator, if present. Shared with the
/// peerAPI router ([`crate::peerapi`]).
pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Write a `200 OK` DoH response carrying `dns_msg` as `application/dns-message`.
async fn write_dns_response<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    dns_msg: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        dns_msg.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(dns_msg).await?;
    stream.flush().await
}

/// Write a bodyless HTTP error response with the given status line (e.g. `"400 Bad Request"`).
/// Shared with the peerAPI router ([`crate::peerapi`]).
pub(crate) async fn write_status<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
) -> std::io::Result<()> {
    let head = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests;
