//! Upstream DNS UDP/TCP forwarding, racing, framing, and anti-poisoning walk helpers.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

#[cfg(doc)]
use super::DnsView;
use super::{
    ClientTransport, DohUpstream, MAGIC_DNS_IP, MAX_UPSTREAM_RESPONSE, TcpRetry, UPSTREAM_TIMEOUT,
    UpstreamTarget,
};
#[cfg(feature = "tun")]
use super::{DohBootstrap, TunDohHop, TunIpHop, TunUpstreamHop};
use netstack::{CreateSocket, netcore::Channel};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

/// Cap a forwarded upstream response to a single UDP datagram ([`MAX_UPSTREAM_RESPONSE`]) before
/// relaying it, then — for a [`ClientTransport::Udp`] client only — mark it truncated if it is
/// bigger than what `query`'s sender said it can receive ([`check_response_size_and_set_tc`]).
///
/// The two checks **compose**; they are not alternatives. The [`MAX_UPSTREAM_RESPONSE`] cap is this
/// forwarder's own relay bound: when the response is too large it is truncated mid-message, so we
/// set the `TC` (truncation) flag in the DNS header (byte 2, bit `0x02`) telling the stub resolver
/// to retry over TCP — relaying a chopped answer without `TC` would surface a
/// malformed-but-"complete" message. That flag is only set when truncation actually occurs. The
/// second check is the *client's* bound, and never chops the body.
///
/// The cap runs *after* the whole message has been read (see [`MAX_UPSTREAM_RESPONSE`]), so it
/// bounds what we relay, not what we allocate. The netstack's UDP receive ring (4096) is one byte
/// wider than the cap (4095), so on the UDP hop the truncating branch is reachable by exactly one
/// deliverable datagram size — the full-ring 4096-byte answer — which is the same size Go's
/// `maxResponseBytes+1` read buffer exists to catch.
///
/// `via` is the hop the answer came over, and it is why the cap is not unconditional.
/// [`MAX_UPSTREAM_RESPONSE`] is a **datagram** bound, so it applies to any answer that has to cross
/// a datagram in either direction: one fetched over the UDP hop ([`UpstreamTransport::Udp`]), or one
/// relayed to a [`ClientTransport::Udp`] client, which leaves here as a single UDP datagram whatever
/// it arrived on. The one combination exempt from it is TCP end to end — an answer
/// [`ask_upstream`] fetched over the TCP hop ([`UpstreamTransport::Tcp`]) *and* handed to a TCP
/// client, which is the retry path RFC 1035 §4.2.1 exists to provide and the whole point of the
/// upstream TCP hop: chopping there at 4095 would hand the stub resolver the same truncated answer
/// it retried over TCP to escape, and the name would still not resolve. Such an answer is bounded
/// instead by the two-byte length prefix it arrived under (64 KiB), the same bound
/// `dns_over_tcp`'s framing and [`crate::peerapi_doh`]'s `MAX_CLIENT_RESPONSE` already impose on the
/// way back out.
pub(crate) fn cap_response(
    query: &[u8],
    mut resp: Vec<u8>,
    client: ClientTransport,
    via: UpstreamTransport,
) -> Vec<u8> {
    let crosses_a_datagram = client == ClientTransport::Udp || via == UpstreamTransport::Udp;
    if crosses_a_datagram && resp.len() > MAX_UPSTREAM_RESPONSE {
        resp.truncate(MAX_UPSTREAM_RESPONSE);
        // The header is 12 bytes; the TC bit lives in the second flags byte (header byte 2). A
        // capped datagram is always >= the header length, but guard anyway to never panic.
        if let Some(flags_hi) = resp.get_mut(2) {
            *flags_hi |= 0x02;
        }
    }
    check_response_size_and_set_tc(query, resp, client)
}

/// The RFC 1035 §4.2.1 maximum size of a DNS message carried over UDP by a requestor that did not
/// advertise an EDNS(0) buffer size. Go's `defaultUDPSize` in `checkResponseSizeAndSetTC`
/// (net/dns/resolver/forwarder.go @ 9ea7cba44591e0cd840c6c94d23274dd222059bf).
///
/// It is **not** a floor under an advertised size. RFC 6891 §6.2.3 says a value below 512 "MUST be
/// treated as equal to 512", but Go takes the advertised number verbatim (`maxSize = int(ednsSize)`)
/// and only reaches for this constant when the request carries no usable OPT record at all. A stub
/// that advertises 200 is told a 300-byte answer is truncated, and a Rust node on the same tailnet
/// has to say the same thing.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const NO_EDNS_UDP_LIMIT: usize = 512;

/// The RR TYPE of an EDNS(0) OPT pseudo-record (RFC 6891 §6.1.2). In an OPT record the CLASS field
/// is repurposed to carry the requestor's UDP payload size.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const OPT_RR_TYPE: u16 = 41;

/// Wire size of an EDNS(0) OPT record carrying **no** options: NAME (1 byte, the root label) +
/// TYPE (2) + CLASS (2) + TTL (4) + RDLEN (2). Go's `optFixedBytes`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const OPT_FIXED_BYTES: usize = 11;

/// Set the `TC` (truncated) bit on `resp` when it is larger than the UDP payload size the client's
/// `query` advertised — the size in its EDNS(0) OPT record, or 512 bytes when it carries none
/// (RFC 1035). The body is left **intact**: `TC` tells the stub resolver the answer may not fit the
/// datagram it asked for, so it should retry over TCP; it is not a claim that we chopped anything.
///
/// This is Go's `checkResponseSizeAndSetTC` (net/dns/resolver/forwarder.go @
/// 9ea7cba44591e0cd840c6c94d23274dd222059bf), including its first statement — `if family != "udp"
/// { return response }`. `client` is that `family`: it names the transport the client **we answer**
/// used, never the hop we fetched the answer over. A [`ClientTransport::Tcp`] client has no
/// datagram to overflow (RFC 7766 §8) and setting `TC` for it would only send its resolver into
/// another retry of a transport that already has no size bound.
///
/// It runs on every path that returns an answer to a client, exactly as upstream does: the UDP and
/// DoH forwards (via [`cap_response`] / `forward_doh`, Go's `forwarder.send`) **and** the answers
/// this node builds itself (Go calls it in `Resolver.Query` right after `respond` succeeds). The
/// local path is not exempt: `crate::dns_wire` caps an authoritative response at 512 bytes, which only
/// bounds it below a *default* client limit — a client that advertised less than that can still be
/// overflowed by an answer we composed.
pub(crate) fn check_response_size_and_set_tc(
    query: &[u8],
    mut resp: Vec<u8>,
    client: ClientTransport,
) -> Vec<u8> {
    if client == ClientTransport::Tcp {
        return resp;
    }
    // The header is 12 bytes and the TC bit lives in the second flags byte (header byte 2); a
    // response shorter than that is not something we can (or need to) mark. Re-setting a bit that
    // is already set is a no-op, so upstream's `truncatedFlagSet` early return needs no analogue.
    if resp.len() > client_udp_limit(query)
        && let Some(flags_hi) = resp.get_mut(2)
    {
        *flags_hi |= 0x02;
    }
    resp
}

/// The largest UDP DNS response `query`'s sender is willing to receive: the EDNS(0) advertised size
/// verbatim, or [`NO_EDNS_UDP_LIMIT`] when the query carries no valid OPT record. Go's
/// `getEDNSBufferSize` plus the `hasEDNS` branch of `checkResponseSizeAndSetTC`.
pub(super) fn client_udp_limit(query: &[u8]) -> usize {
    find_opt_record(query).map_or(NO_EDNS_UDP_LIMIT, usize::from)
}

/// Return the requestor's UDP payload size from `query`'s EDNS(0) OPT record, or [`None`] when the
/// message carries no OPT record this node will act on.
///
/// A direct port of Go's `findOPTRecord` (net/dns/resolver/forwarder.go @
/// 9ea7cba44591e0cd840c6c94d23274dd222059bf), and deliberately as narrow as it is: the OPT record
/// must occupy the **final 11 bytes** of the message, and it must have a root NAME, TYPE `OPT`,
/// EDNS version 0 and `RDLEN == 0`. Upstream states the restriction outright — "Only OPT records at
/// the very end of the message with no option codes are addressed" — and everything else is
/// `(0, nil)`, i.e. *no EDNS*, i.e. the 512-byte RFC 1035 limit.
///
/// That matters far more often than "malformed query" suggests. A query carrying **any** EDNS
/// option — a DNS cookie (RFC 7873) or EDNS Client Subnet, both of which real stub resolvers send
/// routinely — has `RDLEN != 0`, so upstream ignores the 4096 it advertises and caps the answer at
/// 512. Walking the additional section properly and honouring that 4096 would leave `TC` clear on a
/// 900-byte reply that every Go node on the tailnet marks truncated, and the two nodes would hand
/// the same stub resolver different answers to the same question. Being generous here is the bug.
pub(super) fn find_opt_record(packet: &[u8]) -> Option<u16> {
    /// The only EDNS version defined (RFC 6891 §6.1.3). Go: "Be conservative and don't touch
    /// unknown versions."
    const EDNS0_VERSION: u8 = 0;

    if packet.len() < DNS_HEADER_LEN + OPT_FIXED_BYTES {
        return None;
    }
    // OPT lives in the additional section, so no additional records means no OPT.
    if u16::from_be_bytes([packet[10], packet[11]]) == 0 {
        return None;
    }

    let opt = &packet[packet.len() - OPT_FIXED_BYTES..];
    if opt[0] != 0 {
        return None; // NAME must be the root domain (a single zero byte).
    }
    if u16::from_be_bytes([opt[1], opt[2]]) != OPT_RR_TYPE {
        return None;
    }
    // CLASS is repurposed as the requestor's UDP payload size (RFC 6891 §6.1.2).
    let requested_size = u16::from_be_bytes([opt[3], opt[4]]);
    // opt[5] is the extended RCODE: ignored, as upstream ignores it.
    if opt[6] != EDNS0_VERSION {
        return None;
    }
    // opt[7..9] are the EDNS flags (DO bit and friends): ignored.
    if u16::from_be_bytes([opt[9], opt[10]]) != 0 {
        return None; // RDLEN must be 0 — the record carries no options.
    }
    Some(requested_size)
}

/// The byte length of a fixed DNS header.
const DNS_HEADER_LEN: usize = 12;

/// Return the byte range of the first question section (QNAME + QTYPE + QCLASS) within `msg`,
/// starting just after the 12-byte header. Returns [`None`] if the name is malformed, uses a
/// compression pointer (illegal in a question), or runs past the buffer. Used to byte-compare a
/// forwarded query's question against the upstream response's question.
fn question_range(msg: &[u8]) -> Option<std::ops::Range<usize>> {
    let mut off = DNS_HEADER_LEN;
    // Walk the QNAME label sequence to the terminating root label (0x00).
    loop {
        let len = *msg.get(off)? as usize;
        // A compression pointer (top two bits set) is not valid in a question section.
        if len & 0xC0 != 0 {
            return None;
        }
        off += 1;
        if len == 0 {
            break; // root label: QNAME complete.
        }
        off = off.checked_add(len)?;
        if off > msg.len() {
            return None;
        }
    }
    // QTYPE (2) + QCLASS (2) follow the name.
    let end = off.checked_add(4)?;
    if end > msg.len() {
        return None;
    }
    Some(DNS_HEADER_LEN..end)
}

/// Whether `resp` is a plausible DNS response to `query`: same 16-bit transaction id, the QR
/// (response) bit set, and a byte-identical question section (QNAME + QTYPE + QCLASS). Both buffers
/// carry the DNS header in the first 12 bytes (id at [0..2], flags at [2..4], QR is the high bit of
/// byte 2). Used to reject off-path/forged datagrams before relaying them back to the stub resolver
/// as authoritative: matching only the id + QR lets an injector that guesses the id swap in an
/// answer for a different question, so we also require the echoed question to match.
pub(crate) fn response_matches_query(query: &[u8], resp: &[u8]) -> bool {
    if query.len() < DNS_HEADER_LEN || resp.len() < DNS_HEADER_LEN {
        return false;
    }
    let id_matches = query[0..2] == resp[0..2];
    let is_response = resp[2] & 0x80 != 0;
    let opcode_matches = (query[2] & 0x78) == (resp[2] & 0x78);
    let qdcount_one = u16::from_be_bytes([query[4], query[5]]) == 1
        && u16::from_be_bytes([resp[4], resp[5]]) == 1;
    if !id_matches || !is_response || !opcode_matches || !qdcount_one {
        return false;
    }
    // The response must echo the exact question we asked. Parse both question sections and compare
    // their bytes; a parse failure on either side is treated as a non-match (fail closed).
    match (question_range(query), question_range(resp)) {
        (Some(q), Some(r)) => query[q] == resp[r],
        _ => false,
    }
}

/// SERVFAIL (RCODE 2): the upstream could not process the query. A *soft* error to a forwarder — the
/// name may still resolve through another resolver.
pub(super) const RCODE_SERVFAIL: u8 = 2;
/// REFUSED (RCODE 5): the upstream will not answer this query (policy, an ACL, a view it has no
/// data for). Soft for the same reason: another resolver may well serve it.
pub(super) const RCODE_REFUSED: u8 = 5;

/// The RCODE `msg` carries: the low 4 bits of header byte 3 (RFC 1035 §4.1.1), or `None` when `msg`
/// is too short to have a header. The EDNS(0) *extended* RCODE bits an OPT record can add are
/// ignored, as they are in [`find_opt_record`] and in Go's forwarder, which reads the 4-bit
/// `dnsmessage.Header.RCode`.
pub(super) fn response_rcode(msg: &[u8]) -> Option<u8> {
    msg.get(3).map(|b| b & 0x0F)
}

/// Whether `msg` carries an RCODE a forwarder must treat as a **soft** error — one that means "this
/// resolver could not answer", not "here is the answer": [`RCODE_SERVFAIL`] or [`RCODE_REFUSED`].
/// See [`forward_query`] for what that changes.
fn is_soft_error(msg: &[u8]) -> bool {
    matches!(response_rcode(msg), Some(RCODE_SERVFAIL | RCODE_REFUSED))
}

#[cfg(feature = "tun")]
async fn ask_upstream_host_udp(
    upstream: SocketAddr,
    query: &[u8],
) -> Option<(SocketAddr, Vec<u8>)> {
    let std_sock = match std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, %upstream, "magic dns host upstream udp bind failed");
            return None;
        }
    };
    if let Err(e) = std_sock.set_nonblocking(true) {
        tracing::warn!(error = %e, %upstream, "magic dns host upstream set_nonblocking failed");
        return None;
    }
    ts_http_util::try_set_so_mark(&std_sock);
    let sock = match tokio::net::UdpSocket::from_std(std_sock) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, %upstream, "magic dns host upstream tokio wrap failed");
            return None;
        }
    };
    let io = async {
        sock.connect(upstream).await?;
        sock.send(query).await?;
        let mut buf = vec![0u8; MAX_UPSTREAM_RESPONSE + 1];
        loop {
            let n = sock.recv(&mut buf).await?;
            if n > 0 && response_matches_query(query, &buf[..n]) {
                buf.truncate(n);
                return Ok::<Vec<u8>, std::io::Error>(buf);
            }
        }
    };
    match timeout(UPSTREAM_TIMEOUT, io).await {
        Ok(Ok(resp)) => Some((upstream, resp)),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, %upstream, "magic dns host upstream udp exchange failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns host upstream udp timed out");
            None
        }
    }
}

/// Exchange `query` over an **unmarked** host UDP socket bound explicitly to the TUN tailnet IPv4
/// (`bind_v4:0`), so Linux policy routing (`table 5280`) routes overlay/exit DNS through `keel0` and
/// returns the reply to `bind_v4` instead of `ForwarderActor`'s empty netstack.
#[cfg(feature = "tun")]
async fn ask_upstream_tun_overlay_udp(
    bind_v4: Ipv4Addr,
    upstream: SocketAddr,
    query: &[u8],
) -> Option<(SocketAddr, Vec<u8>)> {
    if !upstream.is_ipv4() {
        return None;
    }
    let std_sock = match std::net::UdpSocket::bind(SocketAddr::from((bind_v4, 0))) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, %bind_v4, %upstream, "magic dns tun overlay udp bind failed");
            return None;
        }
    };
    if let Err(e) = std_sock.set_nonblocking(true) {
        tracing::warn!(error = %e, %upstream, "magic dns tun overlay udp set_nonblocking failed");
        return None;
    }
    // NO `try_set_so_mark`: overlay/exit-node DNS must stay in `table 5280` -> `keel0`.
    let sock = match tokio::net::UdpSocket::from_std(std_sock) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, %upstream, "magic dns tun overlay udp wrap failed");
            return None;
        }
    };
    let io = async {
        sock.connect(upstream).await?;
        sock.send(query).await?;
        let mut buf = vec![0u8; MAX_UPSTREAM_RESPONSE + 1];
        loop {
            let n = sock.recv(&mut buf).await?;
            if n > 0 && response_matches_query(query, &buf[..n]) {
                buf.truncate(n);
                return Ok::<Vec<u8>, std::io::Error>(buf);
            }
        }
    };
    match timeout(UPSTREAM_TIMEOUT, io).await {
        Ok(Ok(resp)) => Some((upstream, resp)),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, %upstream, "magic dns tun overlay udp exchange failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns tun overlay udp timed out");
            None
        }
    }
}

/// Exchange `query` over an **unmarked** host TCP socket bound explicitly to `bind_v4:0` (`keel0`).
#[cfg(feature = "tun")]
async fn ask_upstream_tun_overlay_tcp(
    bind_v4: Ipv4Addr,
    upstream: SocketAddr,
    query: &[u8],
) -> Option<Vec<u8>> {
    if !upstream.is_ipv4() {
        return None;
    }
    let io = async {
        let sock = tokio::net::TcpSocket::new_v4()?;
        // NO `try_set_so_mark`: overlay/exit-node DNS must route through `keel0`.
        sock.bind(SocketAddr::from((bind_v4, 0)))?;
        let mut stream = sock.connect(upstream).await?;
        tcp_exchange(&mut stream, query).await
    };
    match timeout(UPSTREAM_TIMEOUT, io).await {
        Ok(Ok(resp)) if !resp.is_empty() => Some(resp),
        Ok(Ok(_)) => None,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, %upstream, "magic dns tun overlay tcp retry failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns tun overlay tcp retry timed out");
            None
        }
    }
}

#[cfg(feature = "tun")]
async fn ask_upstream_tun_overlay(
    bind_v4: Ipv4Addr,
    upstream: SocketAddr,
    query: &[u8],
    client: ClientTransport,
    retry: TcpRetry,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    race_udp_and_tcp(
        upstream,
        query,
        client,
        retry,
        || ask_upstream_tun_overlay_udp(bind_v4, upstream, query),
        || ask_upstream_tun_overlay_tcp(bind_v4, upstream, query),
    )
    .await
}

#[cfg(feature = "tun")]
async fn ask_upstream_host_tcp(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let io = async {
        let mut stream = ts_http_util::connect_tcp_marked(upstream, None).await?;
        tcp_exchange(&mut stream, query).await
    };
    match timeout(UPSTREAM_TIMEOUT, io).await {
        Ok(Ok(resp)) if !resp.is_empty() => Some(resp),
        Ok(Ok(_)) => None,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, %upstream, "magic dns host upstream tcp retry failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns host upstream tcp retry timed out");
            None
        }
    }
}

#[cfg(feature = "tun")]
async fn ask_upstream_host(
    upstream: SocketAddr,
    query: &[u8],
    client: ClientTransport,
    retry: TcpRetry,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    race_udp_and_tcp(
        upstream,
        query,
        client,
        retry,
        || ask_upstream_host_udp(upstream, query),
        || ask_upstream_host_tcp(upstream, query),
    )
    .await
}

async fn try_doh_stream_exchange<S>(
    addr: SocketAddr,
    stream: S,
    url: &str,
    params: ts_http_util::doh::DohRequestParams<'_>,
    query: &[u8],
) -> Result<UpstreamAnswer, Option<UpstreamFailure>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let resp = match ts_http_util::doh::exchange_tls(stream, params, query).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, %addr, %url, "magic dns doh exchange failed");
            return Err(None);
        }
    };
    if !response_matches_query(query, &resp) {
        tracing::debug!(%addr, %url, "magic dns dropping mismatched doh response");
        return Err(None);
    }
    let answer = UpstreamAnswer {
        from: addr,
        resp,
        via: UpstreamTransport::Tcp,
    };
    if is_soft_error(&answer.resp) {
        return Err(Some(UpstreamFailure::soft(answer)));
    }
    Ok(answer)
}

#[cfg(feature = "tun")]
async fn ask_doh_tun(
    overlay_bind_v4: Option<Ipv4Addr>,
    hop: &TunDohHop,
    query: &[u8],
) -> Result<UpstreamAnswer, UpstreamFailure> {
    let params = ts_http_util::doh::DohRequestParams {
        url: &hop.doh.url,
        host: &hop.doh.host,
        host_header: &hop.doh.host_header,
        path_and_query: &hop.doh.path_and_query,
    };
    let exchange = async {
        let ip_hops: Vec<TunIpHop> = match &hop.bootstrap {
            DohBootstrap::Ready(hops) => hops.clone(),
            DohBootstrap::Lookup(rt) => {
                let exit_recursive = rt.routes.exit_node_configured && rt.routes.recursive;
                let forbid_private_doh = rt.refuse_private_underlay || exit_recursive;
                let ips = ts_http_util::doh::lookup_doh_bootstrap_v4_with_resolv(
                    &hop.doh.host,
                    &rt.fallback_ns_v4,
                    !rt.routes.exit_node_configured,
                    !forbid_private_doh,
                    false,
                )
                .await;
                ips.into_iter()
                    .filter(|&ip| {
                        is_valid_upstream_v4(SocketAddr::from((ip, hop.doh.port)), rt.self_v4)
                            && (!exit_recursive
                                || (!ip.is_private()
                                    && !ip.is_link_local()
                                    && !rt.routes.local_subnets_v4.iter().any(|n| n.contains(&ip))))
                    })
                    .filter_map(|ip| {
                        let hop = rt.routes.classify_v4(ip, hop.doh.port)?;
                        if rt.refuse_private_underlay {
                            match hop {
                                TunIpHop::Overlay(_) => return None,
                                TunIpHop::UnderlayHost(sa) => {
                                    if ts_forwarder::refuse_direct_host_exit_dst(
                                        ts_forwarder::FlowClass::ExitNode,
                                        sa,
                                    )
                                    .is_err()
                                    {
                                        return None;
                                    }
                                }
                            }
                        }
                        Some(hop)
                    })
                    .collect()
            }
        };
        if ip_hops.is_empty() {
            tracing::debug!(url = %hop.doh.url, "magic dns tun doh skipped: no resolved IPv4 bootstrap");
            return Err(UpstreamFailure::default());
        }
        for ip_hop in ip_hops {
            let (addr, stream) = match ip_hop {
                TunIpHop::UnderlayHost(addr) => {
                    match ts_http_util::connect_tcp_marked(addr, None).await {
                        Ok(s) => (addr, s),
                        Err(e) => {
                            tracing::debug!(error = %e, %addr, url = %hop.doh.url, "magic dns tun doh underlay connect failed");
                            continue;
                        }
                    }
                }
                TunIpHop::Overlay(addr) => {
                    let Some(bind_v4) = overlay_bind_v4 else {
                        tracing::debug!(%addr, url = %hop.doh.url, "magic dns tun doh overlay hop skipped: no active self_v4");
                        continue;
                    };
                    let connect = async {
                        let sock = tokio::net::TcpSocket::new_v4()?;
                        // NO `try_set_so_mark`: overlay/exit-node DoH must route via `table 5280` -> `keel0`.
                        sock.bind(SocketAddr::from((bind_v4, 0)))?;
                        sock.connect(addr).await
                    };
                    match connect.await {
                        Ok(s) => (addr, s),
                        Err(e) => {
                            tracing::debug!(error = %e, %addr, url = %hop.doh.url, "magic dns tun doh overlay connect failed");
                            continue;
                        }
                    }
                }
            };
            match try_doh_stream_exchange(addr, stream, &hop.doh.url, params, query).await {
                Ok(answer) => return Ok(answer),
                Err(Some(soft)) => return Err(soft),
                Err(None) => continue,
            }
        }
        Err(UpstreamFailure::default())
    };
    match timeout(UPSTREAM_TIMEOUT, exchange).await {
        Ok(res) => res,
        Err(_) => {
            tracing::debug!(url = %hop.doh.url, "magic dns tun doh upstream timed out");
            Err(UpstreamFailure::default())
        }
    }
}

/// Resolve a single TUN-mode hop (`UnderlayHost` via `SO_MARK` sockets, `Overlay` via unmarked
/// host sockets explicitly bound to the TUN interface's `self_v4`, or encrypted `Doh`).
#[cfg(feature = "tun")]
async fn ask_tun_hop(
    overlay_bind_v4: Option<Ipv4Addr>,
    hop: &TunUpstreamHop,
    query: &[u8],
    client: ClientTransport,
    retry: TcpRetry,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    match hop {
        TunUpstreamHop::UnderlayHost(upstream) => {
            ask_upstream_host(*upstream, query, client, retry).await
        }
        TunUpstreamHop::Overlay(upstream) => {
            let Some(bind_v4) = overlay_bind_v4 else {
                tracing::debug!(%upstream, "magic dns tun overlay hop skipped: no active self_v4");
                return Err(UpstreamFailure::default());
            };
            ask_upstream_tun_overlay(bind_v4, *upstream, query, client, retry).await
        }
        TunUpstreamHop::Doh(tun_doh) => ask_doh_tun(overlay_bind_v4, tun_doh, query).await,
    }
}

/// Forward `query` in TUN mode along `hops`: `UnderlayHost` dials via `SO_MARK` host sockets,
/// `Overlay` dials via unmarked host sockets bound to `overlay_bind_v4` (`table 5280` -> `keel0`),
/// and `Doh` exchanges encrypted RFC 8484 queries over TLS.
#[cfg(feature = "tun")]
pub(crate) async fn forward_query_tun(
    overlay_bind_v4: Option<Ipv4Addr>,
    hops: &[TunUpstreamHop],
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    retry: TcpRetry,
) -> Vec<u8> {
    forward_walk_hops(
        hops,
        TunUpstreamHop::display_addr,
        TunUpstreamHop::matches_source,
        query,
        fallback,
        client,
        |hop| ask_tun_hop(overlay_bind_v4, hop, query, client, retry),
    )
    .await
}

async fn ask_doh_netstack(
    channel: &Channel,
    doh: &DohUpstream,
    query: &[u8],
) -> Result<UpstreamAnswer, UpstreamFailure> {
    if doh.bootstrap_v4.is_empty() {
        tracing::debug!(url = %doh.url, "magic dns doh netstack skipped: no ipv4 bootstrap");
        return Err(UpstreamFailure::default());
    }
    let params = ts_http_util::doh::DohRequestParams {
        url: &doh.url,
        host: &doh.host,
        host_header: &doh.host_header,
        path_and_query: &doh.path_and_query,
    };
    let exchange = async {
        let local = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        for &ip in &doh.bootstrap_v4 {
            let addr = SocketAddr::from((ip, doh.port));
            let tcp = match channel.tcp_connect(local, addr).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(error = %e, %addr, url = %doh.url, "magic dns doh overlay connect failed");
                    continue;
                }
            };
            match try_doh_stream_exchange(addr, tcp, &doh.url, params, query).await {
                Ok(answer) => return Ok(answer),
                Err(Some(soft)) => return Err(soft),
                Err(None) => continue,
            }
        }
        Err(UpstreamFailure::default())
    };
    match timeout(UPSTREAM_TIMEOUT, exchange).await {
        Ok(res) => res,
        Err(_) => {
            tracing::debug!(url = %doh.url, "magic dns doh upstream timed out");
            Err(UpstreamFailure::default())
        }
    }
}

/// Forward `query` to each upstream in order over the **overlay** netstack, returning the first
/// well-formed response that is not a *soft* error, or — once every upstream has failed — the
/// failure `forward_walk` chooses to relay, which is often the prebuilt `fallback` buffer.
///
/// Anti-leak: forwarding goes through the overlay netstack `channel` (for UDP upstreams, a fresh
/// `0.0.0.0:0` overlay UDP socket + raced `0.0.0.0:0` overlay TCP connection; for DoH upstreams,
/// TLS over `channel.tcp_connect(0.0.0.0:0, bootstrap_ip:port)`), NEVER a host socket: the real
/// origin IP can't leak to the resolver, and split-DNS upstreams reachable only over the
/// tailnet/subnet-router work. Each upstream is bounded by [`UPSTREAM_TIMEOUT`] per hop. `client`
/// names the transport the *client* we answer used, not the one we fetched over — it sets how long
/// the UDP hop runs alone before TCP joins it ([`UDP_RACE_TIMEOUT`]) as well as how the answer is
/// capped; `retry` says whether UDP upstreams may use TCP ([`DnsView::upstream_tcp_retry`]).
pub(crate) async fn forward_query(
    channel: &Channel,
    upstreams: &[UpstreamTarget],
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    retry: TcpRetry,
) -> Vec<u8> {
    forward_walk_hops(
        upstreams,
        |target| match target {
            UpstreamTarget::Udp(addr) => *addr,
            UpstreamTarget::Doh(doh) => SocketAddr::from((
                doh.bootstrap_v4
                    .first()
                    .copied()
                    .unwrap_or(Ipv4Addr::UNSPECIFIED),
                doh.port,
            )),
        },
        |target, from| match target {
            UpstreamTarget::Udp(addr) => *addr == from,
            UpstreamTarget::Doh(doh) => {
                from.port() == doh.port
                    && matches!(from.ip(), IpAddr::V4(ip) if doh.bootstrap_v4.contains(&ip))
            }
        },
        query,
        fallback,
        client,
        async |target| match target {
            UpstreamTarget::Udp(upstream) => {
                ask_upstream(channel, *upstream, query, client, retry).await
            }
            UpstreamTarget::Doh(doh) => ask_doh_netstack(channel, doh, query).await,
        },
    )
    .await
}

pub(super) fn is_valid_upstream_v4(addr: SocketAddr, self_v4: Option<Ipv4Addr>) -> bool {
    // AWS EC2 VPC DNS (`AmazonProvidedDNS`) lives at `169.254.169.253:53`; permit that single
    // port-53 VPC resolver while blocking `169.254.169.254` IMDS and every other link-local IP.
    const AWS_VPC_DNS_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 253);
    const AZURE_WIRESERVER_V4: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);
    const ALIYUN_IMDS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
    const ALIYUN_DNS_1: Ipv4Addr = Ipv4Addr::new(100, 100, 2, 136);
    const ALIYUN_DNS_2: Ipv4Addr = Ipv4Addr::new(100, 100, 2, 138);
    let SocketAddr::V4(v4) = addr else {
        return false;
    };
    let ip = *v4.ip();
    let oct = ip.octets();
    let is_this_or_reserved = oct[0] == 0 || oct[0] >= 240;
    let is_disallowed_special = (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        || (oct[0] == 192 && oct[1] == 88 && oct[2] == 99)
        || ((ip == ALIYUN_DNS_1 || ip == ALIYUN_DNS_2) && v4.port() != 53);
    let is_disallowed_link_local = ip.is_link_local() && !(ip == AWS_VPC_DNS_V4 && v4.port() == 53);
    ip != MAGIC_DNS_IP
        && v4.port() != 0
        && !ip.is_loopback()
        && !ip.is_unspecified()
        && !is_disallowed_link_local
        && !is_disallowed_special
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_this_or_reserved
        && ip != AZURE_WIRESERVER_V4
        && ip != ALIYUN_IMDS_V4
        && self_v4 != Some(ip)
}

/// Which transport an upstream answer was fetched over. Not a property of the client we answer
/// (that is [`ClientTransport`]) — it is what [`cap_response`] needs in order to know whether the
/// answer has already survived a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpstreamTransport {
    /// The UDP hop: one datagram, bounded by the netstack's UDP receive ring.
    Udp,
    /// The TCP hop: a length-prefixed message, bounded only by its two-byte prefix. Reached only
    /// through [`ask_upstream`]'s race: the retry of a truncated UDP answer, or the fallback from a
    /// slow or failed UDP hop.
    Tcp,
}

/// One upstream's answer as [`ask_upstream`] hands it to `forward_walk`: the bytes, the address
/// they arrived from, and the hop they arrived over.
#[derive(Debug)]
pub(super) struct UpstreamAnswer {
    /// Where the answer came from, **unfiltered** — `forward_walk` is what checks it against the
    /// upstream we asked.
    pub(super) from: SocketAddr,
    /// The DNS response bytes, verbatim.
    pub(super) resp: Vec<u8>,
    /// The hop that carried them (see [`UpstreamTransport`]).
    pub(super) via: UpstreamTransport,
}

/// How one upstream failed, both hops taken together: Go's per-resolver error, which `Race.Start`
/// hands back as `errors.Join` of each hop's error, in the order the hops settled
/// (util/race/race.go @ `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`).
///
/// `forward_walk` asks two things of that joined error, and these are the two answers. Everything
/// else a hop can fail with — a timeout, a connect or framing error, a message that does not answer
/// the query — carries no bytes and no refusal, so it only ever leaves the default behind.
#[derive(Debug, Default)]
pub(super) struct UpstreamFailure {
    /// The first soft-error response (SERVFAIL or REFUSED, [`is_soft_error`]) either hop brought
    /// back: what Go's `errors.AsType[rcodeResponseError]` finds first in the joined error.
    pub(super) first_soft: Option<UpstreamAnswer>,
    /// Whether either hop was answered REFUSED: Go's `errors.Is(err, errRefused)`, which is true of
    /// a joined error when any part of it refused.
    pub(super) refused: bool,
}

impl UpstreamFailure {
    /// A failure whose first soft error is `soft`.
    pub(super) fn soft(soft: UpstreamAnswer) -> Self {
        let mut failure = Self::default();
        failure.note(soft);
        failure
    }

    /// Add the soft error the next hop to settle came back with.
    pub(super) fn note(&mut self, soft: UpstreamAnswer) {
        self.refused |= response_rcode(&soft.resp) == Some(RCODE_REFUSED);
        self.first_soft.get_or_insert(soft);
    }
}

/// How long the UDP hop has the upstream to itself before the TCP hop joins the race, when the
/// client we answer asked over UDP. A client that asked over TCP gets no head start for UDP at all:
/// both hops start together.
///
/// Go's `udpRaceTimeout` (net/dns/resolver/forwarder.go @
/// `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`). It is what lets a resolver whose UDP path drops or
/// stalls, but whose TCP path answers, still resolve — in about two seconds rather than not at all.
/// It is shorter than [`UPSTREAM_TIMEOUT`] on purpose: waiting that out first would spend the whole
/// UDP budget before TCP was ever tried.
pub(super) const UDP_RACE_TIMEOUT: Duration = std::time::Duration::from_secs(2);

/// Ask one `upstream` for `query` over the overlay and return the answer that came back, or — when
/// neither hop produced one — how the upstream failed ([`UpstreamFailure`]).
///
/// The query is **raced** over UDP and TCP to the same resolver, as Go's forwarder does: `send`
/// hands a `firstUDP` and a `thenTCP` closure to `race.New(timeout, firstUDP, thenTCP)`, and
/// `util/race`'s `Race.Start` runs the first at once and the second when the timeout elapses or
/// the first fails, whichever comes first; the first good answer wins (net/dns/resolver/forwarder.go
/// and util/race/race.go @ `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`). [`race_udp_and_tcp`] is
/// that race; what it means for one query:
///
/// - **A slow or failed UDP hop falls back to TCP.** The TCP hop starts after [`UDP_RACE_TIMEOUT`]
///   for a [`ClientTransport::Udp`] client, at once for a [`ClientTransport::Tcp`] one, and at once
///   whenever the UDP hop has already failed.
/// - **A truncated answer is re-asked over TCP**, RFC 1035 §4.2.1. `firstUDP` maps it to an error so
///   the race waits for the TCP hop.
/// - **A SERVFAIL or REFUSED is a failed hop, not an answer**, on either hop. Go's `sendUDP` and
///   `sendTCP` both turn RCODE 2 and 5 into an `rcodeResponseError`, so a soft error over UDP starts
///   the TCP hop at once, and a soft error over TCP leaves the race to the UDP hop. The resolver
///   answers if either hop does; only when neither does is it a failure, carrying both hops' soft
///   errors for `forward_walk` to weigh.
/// - **The same resolver, never the next one.** Walking on to the next upstream would send the
///   query to a resolver the first one already answered — a second party learning a name it was
///   never asked about. `forward_walk` does the walking; this function only ever talks to the
///   `upstream` it was handed.
/// - **A failed TCP hop returns the truncated UDP answer**, not `SERVFAIL`. A truncated answer is
///   still an answer: its header and question are intact and a stub resolver can act on the `TC`
///   bit. Replacing it with a synthesized failure would be strictly worse than what we already had.
/// - **A TCP message that does not answer this query is a failed TCP hop**, not an answer. The
///   race checks it with [`response_matches_query`] exactly as it checks the datagram, because the
///   hop that loses the race is *dropped*: letting a mismatched message win would throw away the
///   UDP answer — pending, or held truncated — that `forward_walk` would otherwise have relayed,
///   and `forward_walk` would then discard the mismatch too and resolve nothing.
/// - **An answer that fit wins.** Once the UDP hop has one, the TCP hop is dropped (or, before the
///   head start runs out, never started) and its answer is never waited for.
///
/// One place differs from Go, deliberately: Go does **not** re-ask a truncated answer over TCP for
/// a UDP client (`firstUDP` returns it as it came "because the client can retry over TCP itself").
/// Here it is re-asked for every client, as before, because two of this tree's UDP-labelled clients
/// cannot make that retry: the application netstack serves `100.100.100.100:53` over UDP only (the
/// `dns_over_tcp` responder is TUN-mode), and `query_dns` is a programmatic caller with no TCP path
/// at all. Dropping the retry for them would turn names that resolve today into truncated answers.
///
/// `retry` is [`DnsView::upstream_tcp_retry`], and [`TcpRetry::Disabled`] shuts the TCP hop out of
/// the race entirely — no head-start timer, no fallback, no truncation retry — exactly as Go's
/// `thenTCP` waits on the context and never dials under `skipTCP`.
///
/// Anti-leak: both hops ride the overlay netstack `channel` — the TCP one via `channel.tcp_connect`
/// from `0.0.0.0:0`, exactly as the UDP one binds `0.0.0.0:0` there. A host socket would put this
/// node's real origin IP in front of the resolver and would not reach a split-DNS upstream that
/// only exists inside the tailnet, so the coupling is not a convenience.
///
/// This is the whole of [`forward_query`]'s I/O, split out from the walk so the policy above it —
/// anti-poisoning, the soft-error rules, which response is relayed — is decided (and tested) on
/// bytes rather than on sockets. It vouches for nothing about the answer it returns: the source
/// address comes back unfiltered precisely so `forward_walk` can check it. The checks the race
/// does make are not that check moved here — they only decide which hop *wins*, and every answer
/// that wins is still handed to `forward_walk` to accept or discard on its own terms.
pub(super) async fn ask_upstream(
    channel: &Channel,
    upstream: SocketAddr,
    query: &[u8],
    client: ClientTransport,
    retry: TcpRetry,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    race_udp_and_tcp(
        upstream,
        query,
        client,
        retry,
        || ask_upstream_udp(channel, upstream, query),
        || ask_upstream_tcp(channel, upstream, query),
    )
    .await
}

/// What the UDP hop produced, as the race reads it.
enum UdpOutcome {
    /// A good answer: it wins the race.
    Answer(UpstreamAnswer),
    /// A genuine answer that did not fit the datagram ([`did_not_fit_the_datagram`]): the race
    /// waits for the TCP hop, and falls back to this if that hop fails.
    Truncated(UpstreamAnswer),
    /// A SERVFAIL or REFUSED that does answer this query ([`is_soft_error`]). A failed hop, as Go's
    /// `sendUDP` returns it as an `rcodeResponseError`: it starts the TCP hop at once, and it is
    /// kept, because it is what `forward_walk` relays if the TCP hop does no better.
    SoftError(UpstreamAnswer),
    /// A datagram from the wrong source, or one that does not echo the question we asked. It is
    /// not an answer, and it does not start the TCP hop either — see [`race_udp_and_tcp`].
    Unmatched(UpstreamAnswer),
    /// Nothing usable came back.
    Failed,
}

/// Read the UDP hop's `(source address, datagram)` as a [`UdpOutcome`].
fn classify_udp(
    upstream: SocketAddr,
    query: &[u8],
    got: Option<(SocketAddr, Vec<u8>)>,
) -> UdpOutcome {
    let Some((from, resp)) = got else {
        return UdpOutcome::Failed;
    };
    let answer = UpstreamAnswer {
        from,
        resp,
        via: UpstreamTransport::Udp,
    };
    // This repeats `forward_walk`'s check rather than moving it — the answer still goes back
    // unfiltered — so that an off-path injector cannot conscript this node into connecting to a
    // resolver by spraying forged `TC` datagrams it could never have matched the question of.
    if answer.from != upstream || !response_matches_query(query, &answer.resp) {
        return UdpOutcome::Unmatched(answer);
    }
    // The RCODE is read before the TC bit, as Go's `sendUDP` returns on it before `firstUDP` ever
    // looks for truncation: a truncated SERVFAIL is a SERVFAIL.
    if is_soft_error(&answer.resp) {
        UdpOutcome::SoftError(answer)
    } else if did_not_fit_the_datagram(&answer.resp) {
        UdpOutcome::Truncated(answer)
    } else {
        UdpOutcome::Answer(answer)
    }
}

/// What the TCP hop produced, as the race reads it.
enum TcpOutcome {
    /// A good answer: it wins the race.
    Answer(UpstreamAnswer),
    /// A SERVFAIL or REFUSED that answers this query: a failed hop, as Go's `sendTCP` returns it as
    /// an `rcodeResponseError`, kept for `forward_walk` as the UDP one is.
    SoftError(UpstreamAnswer),
    /// Nothing usable came back — including a message that does not answer this query.
    Failed,
}

/// Close out a race no hop won. `failure` is what the hops failed with; `unmatched` is a datagram
/// the UDP hop brought that does not answer the query, which goes back for `forward_walk` to
/// discard, as it always has — unless a hop failed with a soft error, whose bytes the walk may
/// relay and which the discard would throw away.
fn race_lost(
    failure: UpstreamFailure,
    unmatched: Option<UpstreamAnswer>,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    match unmatched {
        Some(datagram) if failure.first_soft.is_none() => Ok(datagram),
        _ => Err(failure),
    }
}

/// The race [`ask_upstream`] runs, over the two hops as plain futures: `udp` returns the
/// `(source address, datagram)` of the UDP hop, `tcp` the message body of the TCP hop. `tcp` is
/// only called when the TCP hop actually starts, so "was a TCP connection opened" is "was `tcp`
/// called".
///
/// The shape is Go's `Race.Start`, with the UDP hop's result classified as `firstUDP` classifies
/// it and the TCP hop's as `sendTCP` does:
///
/// 1. The UDP hop starts at once. For a [`ClientTransport::Udp`] client it runs alone for
///    [`UDP_RACE_TIMEOUT`]; if it settles inside that window, its answer is returned, except that a
///    **failed** hop starts TCP straight away (Go closes `startFallback`) — a SERVFAIL or REFUSED
///    being one — and a **truncated** one does too (Go's `truncatedResponseError`).
/// 2. Otherwise — the head start ran out, or the client asked over TCP and there is none — the TCP
///    hop starts and both run. The first good answer wins; a hop that fails leaves the race to the
///    other; a truncated UDP answer is held and returned only if TCP does not produce one.
///
/// When neither hop answers, the result is an [`UpstreamFailure`] holding every soft error the
/// hops brought back, in the order they settled — Go's `errors.Join` of the two hops' errors. A
/// held truncated answer beats it, as Go's `send` returns a `truncatedResponseError` it finds in the
/// joined error in place of the error.
///
/// A datagram that does not match the query ([`UdpOutcome::Unmatched`]) is the one divergence in
/// how a failed UDP hop is treated. Go's `sendUDP` turns a transaction-id mismatch into an error,
/// which starts the TCP hop at once; here it never *starts* the TCP hop, so a forged datagram buys
/// no connection that silence would not have bought anyway. If the TCP hop is already running it
/// is still waited for, and if it is not the datagram is handed on for `forward_walk` to discard,
/// as it always was.
///
/// Split from the sockets for the same reason `forward_walk` is: the decision — when TCP starts,
/// which answer wins — is the part that can regress silently, and here it is testable without a
/// netstack.
pub(super) async fn race_udp_and_tcp<UdpFut, TcpFut>(
    upstream: SocketAddr,
    query: &[u8],
    client: ClientTransport,
    retry: TcpRetry,
    udp: impl FnOnce() -> UdpFut,
    tcp: impl FnOnce() -> TcpFut,
) -> Result<UpstreamAnswer, UpstreamFailure>
where
    UdpFut: std::future::Future<Output = Option<(SocketAddr, Vec<u8>)>>,
    TcpFut: std::future::Future<Output = Option<Vec<u8>>>,
{
    // The TCP hop's message as the race reads it. A message that does not echo this query is no
    // more use than no message at all: `forward_walk` discards it either way. The difference is
    // what it costs on the way, because the hop that loses this race is dropped unfinished: let a
    // mismatched message win and the UDP answer it beat is gone, and a query that would have
    // resolved resolves as SERVFAIL. So it is scored as a failed hop, which leaves the race to UDP
    // — pending, or held truncated — exactly as a connect error would.
    let over_tcp = |got: Option<Vec<u8>>| {
        let Some(resp) = got else {
            return TcpOutcome::Failed;
        };
        if !response_matches_query(query, &resp) {
            tracing::debug!(%upstream, "magic dns dropping mismatched tcp response");
            return TcpOutcome::Failed;
        }
        let answer = UpstreamAnswer {
            // The TCP peer is the resolver we connected to, by construction of the handshake, so
            // the source address is `upstream` itself and `forward_walk`'s source check passes on
            // a fact rather than on a claim in a datagram header.
            from: upstream,
            resp,
            via: UpstreamTransport::Tcp,
        };
        if is_soft_error(&answer.resp) {
            TcpOutcome::SoftError(answer)
        } else {
            TcpOutcome::Answer(answer)
        }
    };
    // The UDP hop has failed — `failure` is how, `unmatched` any datagram it brought that does not
    // answer the query — and the race is the TCP hop's.
    let then_tcp = |mut failure: UpstreamFailure,
                    unmatched: Option<UpstreamAnswer>,
                    got: Option<Vec<u8>>| match over_tcp(got) {
        TcpOutcome::Answer(answer) => Ok(answer),
        TcpOutcome::SoftError(soft) => {
            failure.note(soft);
            race_lost(failure, unmatched)
        }
        TcpOutcome::Failed => race_lost(failure, unmatched),
    };
    // The TCP hop has failed — `failure` is how — or is not in the race at all, and the race is the
    // UDP hop's, whatever it brings: a truncated answer included, which Go returns in place of the
    // error.
    let then_udp =
        |mut failure: UpstreamFailure, got: Option<(SocketAddr, Vec<u8>)>| match classify_udp(
            upstream, query, got,
        ) {
            UdpOutcome::Answer(answer) | UdpOutcome::Truncated(answer) => Ok(answer),
            UdpOutcome::SoftError(soft) => {
                failure.note(soft);
                Err(failure)
            }
            UdpOutcome::Unmatched(datagram) => race_lost(failure, Some(datagram)),
            UdpOutcome::Failed => Err(failure),
        };
    // A truncated UDP answer is held while the TCP hop retries it; anything short of a TCP answer
    // — a failed hop, a mismatched message, a SERVFAIL or REFUSED — returns the held answer.
    let retry_truncated = |truncated: UpstreamAnswer, got: Option<Vec<u8>>| match over_tcp(got) {
        TcpOutcome::Answer(answer) => answer,
        TcpOutcome::SoftError(_) | TcpOutcome::Failed => {
            tracing::debug!(
                %upstream,
                "magic dns upstream tcp hop failed, relaying the udp answer"
            );
            truncated
        }
    };

    let udp = udp();
    if retry == TcpRetry::Disabled {
        // Control said no (`dns-forwarder-disable-tcp-retries`): the TCP hop never runs, on any
        // arm, so whatever UDP gives us — an answer, truncated or not, a soft error, or nothing —
        // is the whole result.
        return then_udp(UpstreamFailure::default(), udp.await);
    }
    let mut udp = std::pin::pin!(udp);

    // Step 1: the UDP hop's head start. A TCP client gets none.
    if client == ClientTransport::Udp {
        let settled = tokio::select! {
            biased;
            got = &mut udp => Some(classify_udp(upstream, query, got)),
            () = tokio::time::sleep(UDP_RACE_TIMEOUT) => None,
        };
        match settled {
            Some(UdpOutcome::Answer(answer) | UdpOutcome::Unmatched(answer)) => {
                return Ok(answer);
            }
            Some(UdpOutcome::Truncated(truncated)) => {
                tracing::debug!(%upstream, "magic dns upstream answer truncated, retrying over tcp");
                return Ok(retry_truncated(truncated, tcp().await));
            }
            Some(UdpOutcome::SoftError(soft)) => {
                tracing::debug!(
                    %upstream,
                    rcode = response_rcode(&soft.resp),
                    "magic dns upstream udp soft error, trying tcp"
                );
                return then_tcp(UpstreamFailure::soft(soft), None, tcp().await);
            }
            Some(UdpOutcome::Failed) => {
                tracing::debug!(%upstream, "magic dns upstream udp hop failed, trying tcp");
                return then_tcp(UpstreamFailure::default(), None, tcp().await);
            }
            None => {
                tracing::debug!(%upstream, "magic dns upstream udp hop slow, racing tcp");
            }
        }
    }

    // Step 2: both hops run; the first good answer wins.
    let mut tcp = std::pin::pin!(tcp());
    tokio::select! {
        biased;
        got = &mut udp => match classify_udp(upstream, query, got) {
            UdpOutcome::Answer(answer) => Ok(answer),
            UdpOutcome::Truncated(held) => Ok(retry_truncated(held, tcp.await)),
            UdpOutcome::SoftError(soft) => {
                then_tcp(UpstreamFailure::soft(soft), None, tcp.await)
            }
            UdpOutcome::Unmatched(held) => {
                then_tcp(UpstreamFailure::default(), Some(held), tcp.await)
            }
            UdpOutcome::Failed => then_tcp(UpstreamFailure::default(), None, tcp.await),
        },
        got = &mut tcp => match over_tcp(got) {
            TcpOutcome::Answer(answer) => Ok(answer),
            TcpOutcome::SoftError(soft) => then_udp(UpstreamFailure::soft(soft), udp.await),
            TcpOutcome::Failed => then_udp(UpstreamFailure::default(), udp.await),
        },
    }
}

/// Whether `msg` is an upstream answer that did not fit the datagram it came in — the thing the TCP
/// retry exists for. Two ways to be one, and Go's forwarder retries on both:
///
/// - The resolver said so: the `TC` bit, header byte 2, bit `0x02` (RFC 1035 §4.1.1).
/// - It is longer than this forwarder will relay in one datagram ([`MAX_UPSTREAM_RESPONSE`]), so
///   [`cap_response`] is about to cut it and set `TC` itself. That is the same "did not fit" Go
///   detects by reading `sendUDP` into a `maxResponseBytes+1` buffer and then setting `TC` on the
///   reply it returns — which is the very bit its caller then tests. Retrying on it here keeps the
///   one deliverable oversize datagram the netstack's 4096-byte receive ring can hand us from being
///   a name that resolves only as a cut answer.
///
/// A message too short to hold a header is neither — it is garbage, and `forward_walk` discards it.
fn did_not_fit_the_datagram(msg: &[u8]) -> bool {
    msg.len() > MAX_UPSTREAM_RESPONSE || msg.get(2).is_some_and(|flags_hi| flags_hi & 0x02 != 0)
}

/// The UDP hop: one `0.0.0.0:0` overlay socket, one datagram out, the first datagram back as
/// `(source address, bytes)`. `None` on bind/send/recv failure, [`UPSTREAM_TIMEOUT`], or an empty
/// datagram.
async fn ask_upstream_udp(
    channel: &Channel,
    upstream: SocketAddr,
    query: &[u8],
) -> Option<(SocketAddr, Vec<u8>)> {
    let socket = match channel
        .udp_bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, %upstream, "magic dns upstream bind failed");
            return None;
        }
    };

    if let Err(e) = socket.send_to(upstream, query).await {
        tracing::warn!(error = %e, %upstream, "magic dns upstream send failed");
        return None;
    }

    let io = async {
        loop {
            let (from, resp) = socket.recv_from_bytes().await?;
            if from == upstream && !resp.is_empty() && response_matches_query(query, &resp) {
                return Ok::<(SocketAddr, Vec<u8>), std::io::Error>((from, resp.to_vec()));
            }
        }
    };

    match timeout(UPSTREAM_TIMEOUT, io).await {
        Ok(Ok(pair)) => Some(pair),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, %upstream, "magic dns upstream recv failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns upstream timed out");
            None
        }
    }
}

/// The TCP hop: connect to `upstream` over the overlay from `0.0.0.0:0` and exchange one
/// length-prefixed message (RFC 1035 §4.2.2). `None` on any failure — connect refused, framing
/// error, EOF, or [`UPSTREAM_TIMEOUT`] over the whole exchange — which leaves [`race_udp_and_tcp`]
/// with whatever the UDP hop brings, a truncated answer included.
///
/// The timeout covers connect **and** transfer together, so a resolver that accepts the connection
/// and then stalls cannot hold the forward open for longer than a resolver that never answers at
/// all.
async fn ask_upstream_tcp(
    channel: &Channel,
    upstream: SocketAddr,
    query: &[u8],
) -> Option<Vec<u8>> {
    let local = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let exchange = async {
        let mut stream = channel
            .tcp_connect(local, upstream)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        tcp_exchange(&mut stream, query).await
    };

    match timeout(UPSTREAM_TIMEOUT, exchange).await {
        Ok(Ok(resp)) if !resp.is_empty() => Some(resp),
        Ok(Ok(_)) => None,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, %upstream, "magic dns upstream tcp retry failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns upstream tcp retry timed out");
            None
        }
    }
}

/// Write `query` and read one response on `stream`, both under the two-byte big-endian length
/// prefix DNS-over-TCP frames messages with (RFC 1035 §4.2.2).
///
/// Generic over the stream so the framing that actually ships is the framing the tests exercise,
/// without standing up a netstack — the same reason `dns_over_tcp::serve_conn`, which is this
/// framing read from the other end, is generic.
///
/// The prefix and the query go out in **one** write, as RFC 7766 §8 asks, so the length does not
/// leave as its own two-byte segment ahead of the body. The response allocation is bounded by the
/// prefix itself: at most 64 KiB, which is every DNS message that can be framed at all.
pub(super) async fn tcp_exchange<S>(stream: &mut S, query: &[u8]) -> std::io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "query too long to frame over tcp",
        )
    })?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "zero-length dns response over tcp",
        ));
    }
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

/// Walk `hops` in order, asking `ask` for each one's answer, and decide which response the client
/// gets.
///
/// **REFUSED and SERVFAIL are soft errors, not answers** ([`is_soft_error`]). An upstream that
/// answers `REFUSED` (RCODE 5) or `SERVFAIL` (RCODE 2) — on both of [`ask_upstream`]'s hops, since
/// a soft error over UDP is first retried over TCP to the same resolver — does not end the forward:
/// the walk continues to the next upstream, and how the first failure looked is remembered for when
/// the list is exhausted with nothing better. Otherwise a broken or misconfigured resolver that
/// refuses instantly beats a healthy one still doing the work, and the stub resolver is handed the
/// refusal as though it were the answer — complete DNS failure exactly where a split-DNS route or a
/// fallback list names more than one resolver, which is the shape control commonly pushes. Every
/// other RCODE — including NXDOMAIN, which is a real answer — ends the walk on the spot.
///
/// The caller supplies `fallback` (a SERVFAIL response for a forwarded off-tailnet name — an
/// all-upstream failure is a soft "couldn't resolve", not a cacheable non-existence, matching Go
/// forwarder.go:1297-1307). Keeping it caller-supplied means this fn is rcode-agnostic. When every
/// upstream failed, the client gets an upstream's own bytes — which can carry an RFC 8914 extended
/// DNS error saying *why* it failed — in exactly the two cases Go's `forwardWithDestChan` relays
/// them (net/dns/resolver/forwarder.go @ e2ed432399c9b0fda7aa14e9eb27784d2d893c55, `firstErr` /
/// `sawNonRefused`, lines 1309-1383):
///
/// - **every** upstream was refused: the first failure's first soft error is relayed;
/// - otherwise, the first failure's first soft error is relayed only if it is a SERVFAIL.
///
/// Anything else gets `fallback`. So a REFUSED followed by a SERVFAIL, or by an upstream that never
/// answered, is a SERVFAIL — the refusal describes one resolver's policy, not why the forward as a
/// whole failed. "Never answered" is every upstream that timed out, errored, or only ever sent
/// datagrams the anti-poisoning check discarded; it counts as a failure that is not a refusal, as
/// Go's transport errors (and its transaction-id mismatch) do.
///
/// An upstream's failure is both of its hops together ([`UpstreamFailure`]), read the way Go reads
/// the joined error its race returns: the upstream *was refused* when either hop was answered
/// REFUSED (`errors.Is(err, errRefused)`), and its soft error is whichever hop's settled first
/// (`errors.AsType[rcodeResponseError]`). So a SERVFAIL over UDP and a REFUSED over TCP is a
/// refusal whose relayed bytes are the SERVFAIL, as it is in Go.
/// "First" upstream is the walk's order here; Go takes it by arrival, since it asks every resolver
/// at once.
///
/// Every relayed answer goes through [`cap_response`], which caps it at [`MAX_UPSTREAM_RESPONSE`]
/// unless it was TCP end to end, and — for a [`ClientTransport::Udp`] client — marks it truncated
/// when it exceeds what `query` advertised it can receive. That is why an [`UpstreamAnswer`] carries
/// the hop it arrived over all the way to here: the walk never inspects it, it only hands it on. A
/// relayed soft error does not: Go hands it back as it was read ([`relay_soft_error`]).
async fn forward_walk_hops<'a, H, F, Fut>(
    hops: &'a [H],
    addr_of: impl Fn(&H) -> SocketAddr,
    source_matches: impl Fn(&H, SocketAddr) -> bool,
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    mut ask: F,
) -> Vec<u8>
where
    F: FnMut(&'a H) -> Fut,
    Fut: std::future::Future<Output = Result<UpstreamAnswer, UpstreamFailure>>,
{
    // How the first failing upstream failed: Go's `firstErr`.
    let mut first_failure: Option<UpstreamFailure> = None;
    // Whether any upstream failed other than by being refused: Go's `sawNonRefused`.
    let mut saw_non_refused = false;

    for hop in hops {
        let upstream = addr_of(hop);
        let failure = match ask(hop).await {
            // Anti-poisoning: only accept a response that came from the upstream we queried and
            // whose DNS header matches this query (same transaction id, QR=response bit set). An
            // off-path injector racing the real answer is otherwise relayed straight back to the
            // stub resolver as authoritative — and this check runs FIRST, so an injected refusal is
            // not even eligible to become the soft error a fully-refused forward ends up relaying.
            Ok(UpstreamAnswer { from, resp, .. })
                if !source_matches(hop, from) || !response_matches_query(query, &resp) =>
            {
                tracing::debug!(%upstream, %from, "magic dns dropping unsolicited/mismatched response");
                UpstreamFailure::default()
            }
            // [`ask_upstream`] hands soft errors back as failures, but a soft error is not an
            // answer however it arrives.
            Ok(answer) if is_soft_error(&answer.resp) => UpstreamFailure::soft(answer),
            Ok(UpstreamAnswer { resp, via, .. }) => return cap_response(query, resp, client, via),
            Err(failure) => failure,
        };

        // A failure is not an answer: note how the first one looked and give the remaining
        // upstreams their turn.
        tracing::debug!(
            %upstream,
            refused = failure.refused,
            rcode = failure.first_soft.as_ref().and_then(|soft| response_rcode(&soft.resp)),
            "magic dns upstream failed, trying the next upstream"
        );
        saw_non_refused |= !failure.refused;
        first_failure.get_or_insert(failure);
    }

    // Nothing better arrived. Relay an upstream's own bytes (extended DNS error and all) only where
    // Go does: the first failure's soft error when every upstream was refused, or when that soft
    // error is itself a SERVFAIL. A refusal mixed with any other failure, or nobody answering, is
    // `fallback`.
    match first_failure.and_then(|failure| failure.first_soft) {
        Some(soft) if !saw_non_refused || response_rcode(&soft.resp) == Some(RCODE_SERVFAIL) => {
            relay_soft_error(soft, client)
        }
        _ => fallback,
    }
}

#[cfg(test)]
pub(super) async fn forward_walk<F, Fut>(
    upstreams: &[SocketAddr],
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    mut ask: F,
) -> Vec<u8>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<UpstreamAnswer, UpstreamFailure>>,
{
    forward_walk_hops(
        upstreams,
        |u| *u,
        |u, from| *u == from,
        query,
        fallback,
        client,
        |u| ask(*u),
    )
    .await
}

/// Attach RFC 7871 EDNS Client Subnet (Option 8) to a tunnel-forwarded DNS query when split-route
/// ECS auto-direct is enabled and the queried domain is not yet cached. Returns the original query
/// borrowed when disabled, already cached, or malformed.
pub(crate) fn maybe_inject_ecs_query<'a>(
    split_route: Option<&ts_split_route::SplitRouteRuntime>,
    query: &'a [u8],
) -> std::borrow::Cow<'a, [u8]> {
    if let Some(rt) = split_route
        && let Some(injected) = rt.prepare_dns_query_with_ecs(query)
    {
        return std::borrow::Cow::Owned(injected);
    }
    std::borrow::Cow::Borrowed(query)
}

/// Classify a forwarded `NOERROR` DNS response's A/AAAA records against the active `CnCidrTable`
/// and populate `SplitRouteRuntime`'s `IP -> (domain, is_cn)` and bounded ECS domain caches.
pub(crate) fn record_forwarded_dns_response(
    split_route: Option<&ts_split_route::SplitRouteRuntime>,
    original_query: &[u8],
    resp: &[u8],
) {
    if let Some(rt) = split_route
        && response_rcode(resp) == Some(0)
    {
        drop(rt.record_dns_response(original_query, resp));
    }
}

/// An upstream's own SERVFAIL or REFUSED, as `forward_walk` relays it when the forward failed.
///
/// Go relays `rcodeResponseError.res` as it was read. `sendUDP` and `sendTCP` return it from their
/// RCODE switch, ahead of the `TC` fix-up, `checkResponseSizeAndSetTC` and `clampEDNSSize` that an
/// answer goes through, and neither `forwardWithDestChan` nor `Resolver.Query` size-checks it
/// afterwards (net/dns/resolver/forwarder.go and tsdns.go @
/// `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`). So, unlike [`cap_response`], this never sets `TC`
/// — not for the client's advertised EDNS size, and not for anything else.
///
/// The one bound it keeps is [`MAX_UPSTREAM_RESPONSE`], applied without `TC`, to a response that
/// crosses a datagram. Over the UDP hop that bound is Go's own: `sendUDP` cuts what it read to
/// `maxResponseBytes` before it looks at the RCODE. Fetched over TCP for a UDP client, it is this
/// node's datagram bound; Go would send the message whole.
pub(super) fn relay_soft_error(soft: UpstreamAnswer, client: ClientTransport) -> Vec<u8> {
    let UpstreamAnswer { mut resp, via, .. } = soft;
    let crosses_a_datagram = client == ClientTransport::Udp || via == UpstreamTransport::Udp;
    if crosses_a_datagram && resp.len() > MAX_UPSTREAM_RESPONSE {
        resp.truncate(MAX_UPSTREAM_RESPONSE);
    }
    resp
}

#[cfg(test)]
mod ecs_hook_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_query(name: &str) -> Vec<u8> {
        let mut q = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn magic_dns_ecs_hook_injects_opt8_and_records_cn_classification() {
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": {},
                "rules": [{ "name": "cn-direct", "when": "cn", "target": "direct" }],
                "default": "block"
            }"#,
        )
        .unwrap();
        let rt = ts_split_route::SplitRouteRuntime::new(policy);

        let q = sample_query("shop.example.cn");
        // Disabled by default (no ECS prefix): query is borrowed unchanged.
        assert!(matches!(
            maybe_inject_ecs_query(Some(&rt), &q),
            std::borrow::Cow::Borrowed(_)
        ));

        // Enable domestic ECS prefix.
        rt.set_ecs_client_prefix(Some("223.5.5.0/24".parse().unwrap()));
        let injected = maybe_inject_ecs_query(Some(&rt), &q);
        assert!(matches!(injected, std::borrow::Cow::Owned(_)));
        assert!(injected.len() > q.len());

        // Construct a NOERROR A response pointing to 223.5.5.5 (CN baseline).
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 223, 5, 5, 5,
        ]);
        assert!(response_matches_query(&injected, &resp));

        record_forwarded_dns_response(Some(&rt), &q, &resp);
        assert_eq!(rt.ecs_cache_len(), 1);
        assert_eq!(
            rt.direct_bypass_prefixes(),
            vec!["223.5.5.5/32".parse::<ipnet::IpNet>().unwrap()]
        );

        // Second query for the now-cached domain skips ECS re-injection.
        assert!(matches!(
            maybe_inject_ecs_query(Some(&rt), &q),
            std::borrow::Cow::Borrowed(_)
        ));

        // Routing decision for 223.5.5.5 resolves to Direct.
        let decision = rt.decide_flow(
            ts_split_route::FlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                src_port: 40000,
                dst_port: 443,
                proto: 6,
            },
            std::time::Instant::now(),
        );
        assert_eq!(decision, ts_split_route::SplitDecision::Direct);
    }

    #[test]
    fn edns_1232_query_with_ecs_injected_does_not_set_tc_on_900b_response() {
        // Build a client DNS query advertising EDNS(0) UDP payload size = 1232 with RDLEN = 0.
        let mut client_query = sample_query("large.example.com");
        client_query[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
        client_query.push(0x00); // root NAME
        client_query.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT
        client_query.extend_from_slice(&1232u16.to_be_bytes()); // CLASS = 1232 UDP payload
        client_query.extend_from_slice(&[0, 0, 0, 0]); // TTL (ext-rcode=0, ver=0, flags=0)
        client_query.extend_from_slice(&0u16.to_be_bytes()); // RDLEN = 0

        let wire_query = ts_split_route::inject_edns_ecs(
            &client_query,
            "223.5.5.0/24".parse().unwrap(),
        )
        .expect("ECS Option 8 injected into existing OPT RR");
        assert!(wire_query.len() > client_query.len());

        // Regression check: `find_opt_record` returns None on `wire_query` (RDLEN > 0 -> 512B),
        // whereas `client_query` advertises 1232B.
        assert_eq!(client_udp_limit(&client_query), 1232);
        assert_eq!(client_udp_limit(&wire_query), NO_EDNS_UDP_LIMIT);

        // A 900-byte response checked against the original `client_query` MUST NOT set TC=1.
        let mut resp = vec![0u8; 900];
        resp[0..2].copy_from_slice(&client_query[0..2]);
        resp[2] = 0x81; // QR=1, RD=1, TC=0
        let checked = check_response_size_and_set_tc(&client_query, resp, ClientTransport::Udp);
        assert_eq!(
            checked[2] & 0x02,
            0,
            "900B response for 1232B EDNS client must NOT have TC=1 set"
        );
    }
}
