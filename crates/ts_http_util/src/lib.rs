#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use bytes::Bytes;
use http::header::{CONNECTION, UPGRADE};
pub use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header::HOST,
};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use tokio::net::TcpStream;

mod client;
pub mod doh;
mod error;
pub mod http1;
pub mod http2;
pub mod tls;

pub use client::{Client, ClientExt};
pub use error::Error;
pub use http1::{Http1, try_downcast_upgraded};
pub use http2::Http2;
pub use hyper::upgrade::on as upgrade;
pub use sealed::ResponseExt;

/// The body of an HTTP [`Request`] or [`Response`] that's always empty; i.e., the body will always
/// be zero bytes in length.
pub type EmptyBody = Empty<Bytes>;

/// The body of an HTTP [`Request`] or [`Response`] that may contain one or more bytes; i.e., a body
/// may be present.
pub type BytesBody = Full<Bytes>;

/// A connection that has been upgraded from HTTP/1.1 to a different protocol, such as HTTP/2 or
/// DERP, via HTTP/1.1's upgrade mechanism.protocol upgrade
pub type Upgraded = hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>;

/// Upgrade a [`Response`] from HTTP/1.1 to the requested protocol.
pub async fn do_upgrade(resp: Response<Incoming>) -> hyper::Result<Upgraded> {
    let upgraded = hyper::upgrade::on(resp).await?;
    Ok(hyper_util::rt::TokioIo::new(upgraded))
}

mod sealed {
    use futures::TryStreamExt;
    use http_body_util::{BodyExt, Limited};
    use tokio::io::AsyncRead;
    use tokio_util::io::StreamReader;

    use crate::Error;

    /// Helper methods for [`http::Response`].
    pub trait ResponseExt {
        /// Collect the response body into a [`bytes::Bytes`] with **no size limit**.
        ///
        /// Use this only when the body is locally generated or otherwise trusted to be small. For
        /// any body read from a network peer (a control/DERP/upstream server response — all of which
        /// this fork treats as hostile-capable), prefer
        /// [`collect_bytes_limited`][Self::collect_bytes_limited]: `collect()` here buffers the
        /// *entire* body into memory before returning, so a malicious or MITM'd server answering a
        /// short request with a multi-gigabyte streamed body would OOM the client (a length check
        /// *after* `collect_bytes` is too late — the allocation already happened).
        fn collect_bytes(self) -> impl Future<Output = Result<bytes::Bytes, Error>> + Send;
        /// Collect the response body into a [`bytes::Bytes`], failing if it exceeds `max` bytes.
        ///
        /// The body is wrapped in [`http_body_util::Limited`], which aborts collection as soon as
        /// more than `max` bytes arrive — so the allocation is bounded *during* the read, mirroring
        /// Go's `io.LimitedReader`-bounded body reads. An over-limit body yields
        /// [`Error::BodyTooLarge`] (distinct from a transient [`Error::Io`], so callers can treat it
        /// as terminal). This is the body reader every network-response caller should use; pick `max`
        /// to comfortably fit the largest legitimate response for that endpoint.
        fn collect_bytes_limited(
            self,
            max: usize,
        ) -> impl Future<Output = Result<bytes::Bytes, Error>> + Send;
        /// Convert the response body into an [`AsyncRead`].
        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static;
    }

    impl<B> ResponseExt for http::Response<B>
    where
        B: hyper::body::Body + Send + Unpin + 'static,
        B::Data: Send + 'static,
        B::Error: core::error::Error + Send + Sync + 'static,
    {
        async fn collect_bytes(self) -> Result<bytes::Bytes, Error> {
            let buf = self
                .into_body()
                .collect()
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "collecting response body");
                    Error::Io
                })?
                .to_bytes();

            Ok(buf)
        }

        async fn collect_bytes_limited(self, max: usize) -> Result<bytes::Bytes, Error> {
            // `Limited` errors (with a boxed `LengthLimitError`) once the body exceeds `max`, so
            // collection stops there instead of buffering an unbounded body — the cap binds the
            // allocation, not just a post-hoc length check.
            let buf = Limited::new(self.into_body(), max)
                .collect()
                .await
                .map_err(|e| {
                    // Distinguish "the peer exceeded the cap" (terminal — an attack/misconfig signal,
                    // not worth retrying) from a transient mid-read I/O failure. `Limited` boxes a
                    // `LengthLimitError` for the former.
                    if e.downcast_ref::<http_body_util::LengthLimitError>()
                        .is_some()
                    {
                        tracing::error!(max, "response body exceeded the size limit");
                        Error::BodyTooLarge
                    } else {
                        tracing::error!(error = %e, max, "collecting response body (limited)");
                        Error::Io
                    }
                })?
                .to_bytes();

            Ok(buf)
        }

        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static {
            StreamReader::new(
                self.into_body()
                    .into_data_stream()
                    .map_err(tokio::io::Error::other),
            )
        }
    }
}

/// Create a [`Request`] to upgrade from HTTP/1.1 to the given `protocol`, which can be sent to the
/// server via an [`Http1`] client to start the [HTTP/1.1 protocol upgrade] process.
///
/// Some protocols, such as TS2021, require additional headers in the initial request to
/// successfully upgrade; these can be provided via `extra_headers`.
///
/// [HTTP/1.1 protocol upgrade]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Protocol_upgrade_mechanism
pub fn make_upgrade_req(
    u: &url::Url,
    protocol: &str,
    extra_headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>,
) -> Result<Request<EmptyBody>, Error> {
    // Use POST + RFC 7230 §5.3.1 origin-form target (`/derp`, `/ts2021`) with a full `Host`
    // authority header (including non-default ports via `host_header`) so reverse proxies, CDNs,
    // and strict HTTP/1.1 servers never reject absolute-form request lines or portless `Host`.
    let (host_hdr_name, host_hdr_val) = host_header(u).ok_or(Error::InvalidInput)?;
    let origin_target = {
        // RFC 9112 §3.2.1: `origin-form = absolute-path [ "?" query ]` (never send `#fragment`).
        let raw = &u[url::Position::BeforePath..url::Position::AfterQuery];
        if raw.is_empty() { "/" } else { raw }
    };
    let mut req = Request::post(origin_target)
        .header(host_hdr_name, host_hdr_val)
        .header(UPGRADE, protocol)
        .header(CONNECTION, "Upgrade")
        .body(EmptyBody::new())
        .map_err(|e| {
            tracing::error!(error = %e, "creating upgrade request");
            Error::InvalidInput
        })?;

    req.headers_mut().extend(extra_headers);

    Ok(req)
}

/// Produce a `Host` header for the given URL.
///
/// Includes the port when the URL carries a non-default one (`u.port()` is `Some`), per
/// RFC 7230 §5.4 — e.g. `localhost:14000`. Origin servers that reconstruct their own absolute
/// URLs from the `Host` header (such as an ACME directory emitting `newNonce`/`newAccount`
/// endpoints) would otherwise drop the port and advertise unreachable `:443` URLs.
///
/// Returns `None` if `u.host_str()` is `None` or includes non-ascii-printable characters.
pub fn host_header(u: &url::Url) -> Option<(HeaderName, HeaderValue)> {
    let host = match u.port() {
        Some(port) => format!("{}:{port}", u.host_str()?),
        None => u.host_str()?.to_owned(),
    };
    Some((HOST, HeaderValue::from_str(&host).ok()?))
}

/// Linux `SO_MARK` applied to keelscale underlay sockets so policy routing
/// rules (`fwmark 0x90000/0xff0000`) bypass `table 5280` and avoid routing loops.
pub const UNDERLAY_FWMARK: u32 = 0x90000;

/// Apply `UNDERLAY_FWMARK` to a Linux socket descriptor (`SO_MARK`) or optional FreeBSD underlay
/// FIB (`KEEL_UNDERLAY_FIB` -> `SO_SETFIB`) so policy/multi-FIB routing avoids tunnel loops.
#[cfg(target_os = "linux")]
pub fn try_set_so_mark<'a, S>(sock: &'a S)
where
    socket2::SockRef<'a>: From<&'a S>,
{
    if let Err(err) = socket2::SockRef::from(sock).set_mark(UNDERLAY_FWMARK) {
        tracing::debug!(error = %err, mark = UNDERLAY_FWMARK, "SO_MARK skipped on socket");
    }
}

#[cfg(target_os = "freebsd")]
pub fn try_set_so_mark<'a, S>(sock: &'a S)
where
    socket2::SockRef<'a>: From<&'a S>,
{
    use std::os::fd::AsFd as _;

    let sock_ref = socket2::SockRef::from(sock);
    if let Err(err) = ts_host_net::set_freebsd_user_cookie(sock_ref.as_fd(), UNDERLAY_FWMARK) {
        tracing::debug!(error = %err, cookie = UNDERLAY_FWMARK, "SO_USER_COOKIE skipped on socket");
    }
    if let Some(fib) = ts_host_net::configured_freebsd_underlay_fib()
        && let Err(err) = sock_ref.set_fib(fib)
    {
        tracing::debug!(error = %err, fib, "SO_SETFIB skipped on socket");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn try_set_so_mark<S>(_sock: &S) {}

/// Connect a TCP socket to a concrete `SocketAddr`, applying `SO_MARK` on Linux
/// before `SYN` is emitted, with an optional connect timeout.
pub async fn connect_tcp_marked(
    addr: core::net::SocketAddr,
    timeout: Option<std::time::Duration>,
) -> std::io::Result<TcpStream> {
    let sock = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    try_set_so_mark(&sock);
    match timeout {
        Some(dur) => tokio::time::timeout(dur, sock.connect(addr))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp connect timed out")
            })?,
        None => sock.connect(addr).await,
    }
}

/// Resolve `(host, port)` honoring `/etc/hosts` first and, on Linux, querying `/etc/resolv.conf`
/// nameservers over `SO_MARK = UNDERLAY_FWMARK` UDP sockets before falling back to system DNS.
/// This ensures control/DERP/STUN resolution keeps working even when an exit node suppresses
/// non-default `main` routes (`pref 5260` removed).
pub async fn lookup_host_marked(
    host: &str,
    port: u16,
) -> std::io::Result<Vec<core::net::SocketAddr>> {
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<core::net::IpAddr>() {
        return Ok(vec![core::net::SocketAddr::new(ip, port)]);
    }

    let hosts_ips = lookup_etc_hosts(host);
    if !hosts_ips.is_empty() {
        return Ok(hosts_ips
            .into_iter()
            .map(|ip| core::net::SocketAddr::new(ip, port))
            .collect());
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        if let Ok(addrs) = lookup_resolv_marked(host, port).await
            && !addrs.is_empty()
        {
            return Ok(addrs);
        }
    }

    let resolved = tokio::net::lookup_host((host, port)).await?;
    Ok(resolved.collect())
}

fn lookup_etc_hosts(host: &str) -> Vec<core::net::IpAddr> {
    let Ok(raw) = std::fs::read_to_string("/etc/hosts") else {
        return Vec::new();
    };
    lookup_hosts_in_text(&raw, host)
}

pub(crate) fn lookup_etc_hosts_v4(host: &str) -> Vec<core::net::Ipv4Addr> {
    lookup_etc_hosts(host)
        .into_iter()
        .filter_map(|ip| match ip {
            core::net::IpAddr::V4(v4) => Some(v4),
            core::net::IpAddr::V6(_) => None,
        })
        .collect()
}

fn lookup_hosts_in_text(raw: &str, host: &str) -> Vec<core::net::IpAddr> {
    let needle = host.trim_end_matches('.');
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<core::net::IpAddr>() else {
            continue;
        };
        if parts.any(|alias| alias.trim_end_matches('.').eq_ignore_ascii_case(needle))
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn parse_resolv_nameservers(raw: &str) -> Vec<core::net::IpAddr> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = line.split(['#', ';']).next().unwrap_or("").trim();
        let Some(rest) = stripped.strip_prefix("nameserver") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(ip) = token.parse::<core::net::IpAddr>() {
            let ip = ip.to_canonical();
            let allowed = match ip {
                core::net::IpAddr::V4(v4) => {
                    is_usable_bootstrap_target_v4(v4) || is_cloud_dns_v4(v4)
                }
                core::net::IpAddr::V6(v6) => {
                    let segs = v6.segments();
                    let is_global_or_ula = (segs[0] & 0xe000) == 0x2000 || v6.is_unique_local();
                    let is_nat64 = (segs[0] == 0x0064
                        && segs[1] == 0xff9b
                        && segs[2] == 0
                        && segs[3] == 0
                        && segs[4] == 0
                        && segs[5] == 0)
                        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001);
                    let is_v4_compat = segs[..6].iter().all(|&s| s == 0);
                    let is_siit =
                        segs[..4].iter().all(|&s| s == 0) && segs[4] == 0xffff && segs[5] == 0;
                    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
                    let is_discard =
                        segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
                    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
                    let is_bmwg_v6 = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0;
                    let is_orchid_v6 = segs[0] == 0x2001 && (0x0010..=0x003f).contains(&segs[1]);
                    let is_doc_v6 = (segs[0] == 0x2001 && segs[1] == 0x0db8)
                        || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0);
                    let is_6to4 = segs[0] == 0x2002;
                    let is_ts_ula = segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0;
                    let is_ec2_dns =
                        v6 == core::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
                    is_global_or_ula
                        && !v6.is_unspecified()
                        && !v6.is_loopback()
                        && !v6.is_multicast()
                        && !v6.is_unicast_link_local()
                        && !is_nat64
                        && !is_v4_compat
                        && !is_siit
                        && !is_site_local
                        && !is_discard
                        && !is_teredo
                        && !is_bmwg_v6
                        && !is_orchid_v6
                        && !is_doc_v6
                        && !is_6to4
                        && !is_ts_ula
                        && !is_ec2_dns
                }
            };
            if allowed && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn encode_dns_query(id: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(buf)
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn decode_dns_name(msg: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut jumped = false;
    let mut end_offset = offset;
    for _ in 0..64 {
        let len = *msg.get(offset)?;
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            return Some((out, end_offset));
        }
        if (len & 0xc0) == 0xc0 {
            let b2 = *msg.get(offset + 1)?;
            let ptr = usize::from(((u16::from(len & 0x3f)) << 8) | u16::from(b2));
            if ptr >= msg.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
        } else if (len & 0xc0) == 0 {
            let label_len = usize::from(len);
            let label_start = offset.checked_add(1)?;
            let label_end = label_start.checked_add(label_len)?;
            let label = msg.get(label_start..label_end)?;
            let label_str = core::str::from_utf8(label).ok()?;
            if !out.is_empty() {
                out.push('.');
            }
            for ch in label_str.chars() {
                out.push(ch.to_ascii_lowercase());
            }
            if out.len() > 253 {
                return None;
            }
            offset = label_end;
            if !jumped {
                end_offset = offset;
            }
        } else {
            return None;
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
#[derive(Debug, PartialEq, Eq)]
enum DnsWireErr {
    Invalid,
    Truncated,
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn decode_dns_response(
    resp: &[u8],
    expected_id: u16,
    queried_host: &str,
    want_qtype: u16,
) -> Result<Vec<core::net::IpAddr>, DnsWireErr> {
    if resp.len() < 12
        || resp[..2] != expected_id.to_be_bytes()
        || (resp[2] & 0x80) == 0
        || (resp[2] & 0x78) != 0
    {
        return Err(DnsWireErr::Invalid);
    }
    if (resp[2] & 0x02) != 0 {
        return Err(DnsWireErr::Truncated);
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    if qdcount != 1 {
        return Err(DnsWireErr::Invalid);
    }
    let expected_name = queried_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let Some((qname, q_next)) = decode_dns_name(resp, 12) else {
        return Err(DnsWireErr::Invalid);
    };
    if q_next + 4 > resp.len() {
        return Err(DnsWireErr::Invalid);
    }
    let qtype = u16::from_be_bytes([resp[q_next], resp[q_next + 1]]);
    let qclass = u16::from_be_bytes([resp[q_next + 2], resp[q_next + 3]]);
    if qname != expected_name || qtype != want_qtype || qclass != 1 {
        return Err(DnsWireErr::Invalid);
    }
    if (resp[3] & 0x0f) != 0 {
        return Ok(Vec::new());
    }

    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = q_next + 4;
    struct ParsedRr {
        owner: String,
        rtype: u16,
        rclass: u16,
        rdata_start: usize,
        rdata_end: usize,
    }
    let mut rrs = Vec::with_capacity(ancount.min(64));
    for _ in 0..ancount {
        let Some((owner, next)) = decode_dns_name(resp, pos) else {
            return Err(DnsWireErr::Invalid);
        };
        if next + 10 > resp.len() {
            return Err(DnsWireErr::Invalid);
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            return Err(DnsWireErr::Invalid);
        };
        if rdata_end > resp.len() {
            return Err(DnsWireErr::Invalid);
        }
        rrs.push(ParsedRr {
            owner,
            rtype,
            rclass,
            rdata_start,
            rdata_end,
        });
        pos = rdata_end;
    }

    // Follow up to 8 CNAME (`TYPE == 5`) hops starting from `expected_name` so only address RRs
    // owned by the queried name or its authoritative CNAME chain are accepted (`[M-10]`).
    let mut target = expected_name;
    for _ in 0..8 {
        let Some(cname_rr) = rrs
            .iter()
            .find(|rr| rr.rclass == 1 && rr.rtype == 5 && rr.owner == target)
        else {
            break;
        };
        let Some((cname_target, cname_end)) = decode_dns_name(resp, cname_rr.rdata_start) else {
            return Err(DnsWireErr::Invalid);
        };
        if cname_end != cname_rr.rdata_end || cname_target == target {
            break;
        }
        target = cname_target;
    }

    let mut out = Vec::new();
    for rr in &rrs {
        let rdlen = rr.rdata_end - rr.rdata_start;
        if rr.rclass == 1 && rr.rtype == want_qtype && rr.owner == target {
            if want_qtype == 1 && rdlen == 4 {
                let ip = core::net::Ipv4Addr::new(
                    resp[rr.rdata_start],
                    resp[rr.rdata_start + 1],
                    resp[rr.rdata_start + 2],
                    resp[rr.rdata_start + 3],
                );
                out.push(core::net::IpAddr::V4(ip));
            } else if want_qtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&resp[rr.rdata_start..rr.rdata_end]);
                out.push(core::net::IpAddr::V6(core::net::Ipv6Addr::from(octets)));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
fn decode_dns_ips(
    resp: &[u8],
    expected_id: u16,
    queried_host: &str,
    want_qtype: u16,
) -> Vec<core::net::IpAddr> {
    decode_dns_response(resp, expected_id, queried_host, want_qtype).unwrap_or_default()
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn random_dns_tx_id() -> u16 {
    use ring::rand::SecureRandom as _;
    let mut buf = [0u8; 2];
    if ring::rand::SystemRandom::new().fill(&mut buf).is_ok() {
        return u16::from_ne_bytes(buf);
    }
    use std::hash::{BuildHasher as _, Hasher as _};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish() as u16
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
async fn query_dns_tcp_marked(
    ns: core::net::IpAddr,
    host: &str,
    qtype: u16,
) -> std::io::Result<Vec<core::net::IpAddr>> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let tx_id = random_dns_tx_id();
    let query = encode_dns_query(tx_id, host, qtype)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid dns name"))?;
    let len_u16 = u16::try_from(query.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "dns query too long"))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1500);
    let mut stream = connect_tcp_marked(
        core::net::SocketAddr::new(ns, 53),
        Some(std::time::Duration::from_millis(1500)),
    )
    .await?;
    tokio::time::timeout_at(deadline, async {
        stream.write_all(&len_u16.to_be_bytes()).await?;
        stream.write_all(&query).await?;
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let msg_len = u16::from_be_bytes(hdr) as usize;
        if msg_len == 0 || msg_len > 4096 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid dns tcp frame length",
            ));
        }
        let mut buf = vec![0u8; msg_len];
        stream.read_exact(&mut buf).await?;
        decode_dns_response(&buf, tx_id, host, qtype).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid dns tcp response")
        })
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "marked tcp dns timed out"))?
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
async fn query_dns_marked(
    ns: core::net::IpAddr,
    host: &str,
    qtype: u16,
) -> std::io::Result<Vec<core::net::IpAddr>> {
    let bind_addr: core::net::SocketAddr = if ns.is_ipv4() {
        (core::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (core::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let mut last_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "marked dns timed out");
    for _attempt in 0..2 {
        let tx_id = random_dns_tx_id();
        let query = encode_dns_query(tx_id, host, qtype).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid dns name")
        })?;
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        try_set_so_mark(&std_sock);
        let sock = tokio::net::UdpSocket::from_std(std_sock)?;
        sock.connect((ns, 53)).await?;
        sock.send(&query).await?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(450);
        let mut buf = [0u8; 1500];
        loop {
            match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => match decode_dns_response(&buf[..n], tx_id, host, qtype) {
                    Ok(ips) => return Ok(ips),
                    Err(DnsWireErr::Truncated) => {
                        return query_dns_tcp_marked(ns, host, qtype).await;
                    }
                    Err(DnsWireErr::Invalid) => continue,
                },
                Ok(Err(e)) => {
                    last_err = e;
                    break;
                }
                Err(_) => {
                    last_err =
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "marked dns timed out");
                    break;
                }
            }
        }
    }
    Err(last_err)
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid(2)` takes no arguments, cannot fail, and is thread-safe across Unix.
    unsafe { geteuid() }
}

#[cfg(unix)]
/// Open a regular file by `name` under the pinned, verified directory fd `dir_fd` using
/// `openat(2)` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, so no path component is
/// re-resolved and a symlink or directory swap cannot redirect the open.
#[allow(unsafe_code)]
pub(crate) fn open_regular_file_at(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    let c_name = CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "file name contains NUL")
    })?;
    // SAFETY: `dir_fd` is an open directory fd and `c_name` is a valid NUL-terminated component.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` was just returned >= 0 by `openat(2)`.
    Ok(unsafe { std::fs::File::from_raw_fd(raw_fd) })
}

#[cfg(unix)]
#[cfg(any(target_os = "linux", target_os = "freebsd", all(unix, test)))]
pub(crate) fn trusted_open_flags() -> i32 {
    // `O_NOFOLLOW | O_NONBLOCK` across Apple, *BSD, and all Linux architectures (including MIPS /
    // OpenWrt, SPARC, ARM/AArch64, PowerPC, m68k, s390x, RISC-V, LoongArch, and x86/x86_64; `[M-09]`).
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100 | 0x0004
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc64",
            target_arch = "powerpc",
            target_arch = "m68k"
        )
    ))]
    {
        0x8000 | 0x800
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "mips32r6",
            target_arch = "mips64r6"
        )
    ))]
    {
        0x20000 | 0x0080
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x20000 | 0x4000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc64",
            target_arch = "powerpc",
            target_arch = "m68k",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "mips32r6",
            target_arch = "mips64r6",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0x20000 | 0x800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux"
    )))]
    {
        0
    }
}

/// Verify `/run/systemd/resolve` is a real directory under root-owned non-writable `/run` and
/// `/run/systemd`, returning its `(dev, ino, uid)` so `systemd-resolve`-owned resolv files can
/// be trusted alongside `root`.
#[cfg(any(target_os = "linux", target_os = "freebsd", all(unix, test)))]
fn trusted_systemd_resolve_dir() -> Option<(u64, u64, u32)> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    for anc in [
        std::path::Path::new("/run"),
        std::path::Path::new("/run/systemd"),
    ] {
        let meta = std::fs::symlink_metadata(anc).ok()?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || meta.uid() != 0
            || (meta.permissions().mode() & 0o022) != 0
        {
            return None;
        }
    }
    let meta = std::fs::symlink_metadata("/run/systemd/resolve").ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() || (meta.permissions().mode() & 0o022) != 0 {
        return None;
    }
    Some((meta.dev(), meta.ino(), meta.uid()))
}

#[cfg(any(target_os = "linux", target_os = "freebsd", all(unix, test)))]
fn read_trusted_resolv_file_with_uid(
    path: &std::path::Path,
    allowed_uid: u32,
    allow_sticky_after_symlink: bool,
) -> Option<String> {
    use std::{
        io::Read as _,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    };

    // Only absolute, pinned system paths are trusted sources; a relative path must never be
    // silently resolved against `/` or the process cwd.
    if !path.is_absolute() {
        return None;
    }

    const MAX_RESOLV_BYTES: usize = 64 * 1024;
    let systemd_resolve = trusted_systemd_resolve_dir();
    let owner_ok = |uid: u32| uid == 0 || uid == allowed_uid;
    let resolved_dir_match = |m: &std::fs::Metadata| {
        systemd_resolve.is_some_and(|(d, i, u)| (m.dev(), m.ino()) == (d, i) && m.uid() == u)
    };

    let mut cur = path.to_path_buf();
    let mut final_lmeta = None;
    for hop in 0..8 {
        let parent = cur
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("/"));
        let pmeta = std::fs::symlink_metadata(parent).ok()?;
        let pmode = pmeta.permissions().mode();
        let allow_sticky_now = hop > 0 && allow_sticky_after_symlink && pmeta.uid() == 0;
        let parent_is_resolved = resolved_dir_match(&pmeta);
        let writable_ok = (pmode & 0o022) == 0 || (allow_sticky_now && (pmode & 0o1000) != 0);
        if !pmeta.is_dir()
            || pmeta.file_type().is_symlink()
            || !(owner_ok(pmeta.uid()) || parent_is_resolved)
            || !writable_ok
        {
            return None;
        }
        let lmeta = std::fs::symlink_metadata(&cur).ok()?;
        let l_resolved_ok =
            parent_is_resolved && systemd_resolve.is_some_and(|(_, _, u)| lmeta.uid() == u);
        if !(owner_ok(lmeta.uid()) || l_resolved_ok) {
            return None;
        }
        if lmeta.file_type().is_symlink() {
            let target = std::fs::read_link(&cur).ok()?;
            cur = if target.is_absolute() {
                target
            } else {
                parent.join(target)
            };
            continue;
        }
        if !lmeta.file_type().is_file() || (lmeta.permissions().mode() & 0o022) != 0 {
            return None;
        }
        final_lmeta = Some(lmeta);
        break;
    }
    let lmeta = final_lmeta?;

    // Every ancestor directory of the resolved file (canonicalized, so `..` segments and
    // intermediate symlinks from multi-segment relative targets are resolved) must be owned by
    // root / the daemon uid (or the verified `/run/systemd/resolve` owner) and not
    // group/world-writable unless sticky.
    let final_parent = cur
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("/"));
    let canon_parent = std::fs::canonicalize(final_parent).ok()?;
    for anc in canon_parent.ancestors() {
        let ameta = std::fs::symlink_metadata(anc).ok()?;
        let amode = ameta.permissions().mode();
        let writable_ok = (amode & 0o022) == 0 || ((amode & 0o1000) != 0 && ameta.uid() == 0);
        if !ameta.is_dir() || !(owner_ok(ameta.uid()) || resolved_dir_match(&ameta)) || !writable_ok
        {
            return None;
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    let flags = trusted_open_flags();
    if flags != 0 {
        opts.custom_flags(flags);
    }
    let file = opts.open(&cur).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.file_type().is_file()
        || (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino())
        || fmeta.uid() != lmeta.uid()
        || (fmeta.permissions().mode() & 0o022) != 0
    {
        return None;
    }

    let mut buf = Vec::new();
    if file
        .take(MAX_RESOLV_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_RESOLV_BYTES
    {
        return None;
    }
    String::from_utf8(buf).ok()
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn trusted_resolv_servers() -> Vec<core::net::IpAddr> {
    let allowed_uid = current_euid();
    let mut servers = Vec::new();
    let collect = |servers: &mut Vec<core::net::IpAddr>, path: &str, allow_sticky: bool| {
        if let Some(raw) =
            read_trusted_resolv_file_with_uid(std::path::Path::new(path), allowed_uid, allow_sticky)
        {
            for ip in parse_resolv_nameservers(&raw) {
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
        }
    };
    for (path, allow_sticky) in [
        ("/etc/resolv.conf", true),
        ("/var/lib/keelscale/resolv.conf.keel-backup", false),
        ("/var/db/keelscale/resolv.conf.keel-backup", false),
        ("/etc/keelscale/resolv.conf.keel-backup", false),
        ("/run/systemd/resolve/resolv.conf", false),
    ] {
        collect(&mut servers, path, allow_sticky);
    }
    #[cfg(target_os = "freebsd")]
    if servers.is_empty()
        && let Ok(entries) = std::fs::read_dir("/var/run/resolvconf/interfaces")
    {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if name.starts_with("keel") || name.starts_with("tailscale") {
                continue;
            }
            if let Some(path_str) = entry.path().to_str() {
                collect(&mut servers, path_str, false);
            }
        }
    }
    if servers.is_empty()
        && read_trusted_resolv_file_with_uid(
            std::path::Path::new("/etc/openwrt_release"),
            allowed_uid,
            false,
        )
        .is_some()
    {
        collect(&mut servers, "/tmp/resolv.conf.d/resolv.conf.auto", false);
    }
    servers.sort_by_key(|ip| ip.is_ipv6());
    servers
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn is_cloud_dns_v4(ip: core::net::Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [169, 254, 169, 253] | [168, 63, 129, 16] | [100, 100, 2, 136] | [100, 100, 2, 138]
    )
}

/// Return `true` if `ip` is a usable DNS/DoH target even when private underlay addresses are
/// allowed (rejects `0.0.0.0/8`, loopback, link-local / cloud IMDS, multicast, `240.0.0.0/4`
/// incl. broadcast, IANA protocol assignments `192.0.0.0/24`, benchmarking `198.18.0.0/15`,
/// MagicDNS `100.100.100.100`, Alibaba IMDS `100.100.100.200` / VPC DNS `100.100.2.136/.138`,
/// and Azure WireServer `168.63.129.16`).
pub(crate) fn is_usable_bootstrap_target_v4(ip: core::net::Ipv4Addr) -> bool {
    let oct = ip.octets();
    let is_ietf_proto = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
    let is_benchmarking = oct[0] == 198 && (oct[1] & 0xfe) == 18;
    let is_6to4_relay = oct[0] == 192 && oct[1] == 88 && oct[2] == 99;
    oct[0] != 0
        && oct[0] < 240
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_ietf_proto
        && !is_benchmarking
        && !is_6to4_relay
        && ip != core::net::Ipv4Addr::new(100, 100, 100, 100)
        && ip != core::net::Ipv4Addr::new(100, 100, 100, 200)
        && ip != core::net::Ipv4Addr::new(100, 100, 2, 136)
        && ip != core::net::Ipv4Addr::new(100, 100, 2, 138)
        && ip != core::net::Ipv4Addr::new(168, 63, 129, 16)
}

/// Whether `ip` is a public unicast IPv4 DNS bootstrap target (excludes private/RFC1918,
/// loopback, link-local, CGNAT, multicast, broadcast, unspecified, reserved, IANA protocol
/// assignments `192.0.0.0/24`, benchmarking `198.18.0.0/15`, and cloud IMDS). Note: RFC 5737
/// documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) remain allowed for
/// simulated WAN tests and E2E fixtures.
pub fn is_public_bootstrap_ns_v4(ip: core::net::Ipv4Addr) -> bool {
    let oct = ip.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
    let is_this_or_reserved = oct[0] == 0 || oct[0] >= 240;
    let is_ietf_proto = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
    let is_benchmarking = oct[0] == 198 && (oct[1] & 0xfe) == 18;
    let is_6to4_relay = oct[0] == 192 && oct[1] == 88 && oct[2] == 99;
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_cgnat
        && !is_this_or_reserved
        && !is_ietf_proto
        && !is_benchmarking
        && !is_6to4_relay
        && ip != core::net::Ipv4Addr::new(168, 63, 129, 16)
        && ip != core::net::Ipv4Addr::new(100, 100, 100, 200)
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[allow(dead_code)]
pub(crate) async fn lookup_marked_v4_no_system(
    host: &str,
    extra_servers_v4: &[core::net::Ipv4Addr],
) -> Vec<core::net::Ipv4Addr> {
    lookup_marked_v4_no_system_with_resolv(host, extra_servers_v4, true, true).await
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[allow(dead_code)]
pub(crate) async fn lookup_marked_v4_no_system_opts(
    host: &str,
    extra_servers_v4: &[core::net::Ipv4Addr],
    allow_private_underlay: bool,
) -> Vec<core::net::Ipv4Addr> {
    lookup_marked_v4_no_system_with_resolv(host, extra_servers_v4, allow_private_underlay, true)
        .await
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) async fn lookup_marked_v4_no_system_with_resolv(
    host: &str,
    extra_servers_v4: &[core::net::Ipv4Addr],
    allow_private_underlay: bool,
    use_system_resolv: bool,
) -> Vec<core::net::Ipv4Addr> {
    let mut servers = Vec::new();
    for &ns in extra_servers_v4 {
        let allowed = if allow_private_underlay {
            is_usable_bootstrap_target_v4(ns)
        } else {
            is_public_bootstrap_ns_v4(ns)
        };
        if allowed && !servers.contains(&ns) {
            servers.push(ns);
        }
    }
    if allow_private_underlay && use_system_resolv {
        for ip in trusted_resolv_servers() {
            if let core::net::IpAddr::V4(v4) = ip
                && (is_usable_bootstrap_target_v4(v4) || is_cloud_dns_v4(v4))
                && !servers.contains(&v4)
            {
                servers.push(v4);
            }
        }
    }
    for ns in servers.into_iter().take(4) {
        if let Ok(ips) = query_dns_marked(core::net::IpAddr::V4(ns), host, 1).await {
            let mut v4s: Vec<core::net::Ipv4Addr> = ips
                .into_iter()
                .filter_map(|ip| match ip {
                    core::net::IpAddr::V4(v4) => Some(v4),
                    core::net::IpAddr::V6(_) => None,
                })
                .collect();
            v4s.retain(|ip| {
                is_usable_bootstrap_target_v4(*ip)
                    && (allow_private_underlay || is_public_bootstrap_ns_v4(*ip))
            });
            if !v4s.is_empty() {
                return v4s;
            }
        }
    }
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[allow(dead_code)]
pub(crate) async fn lookup_marked_v4_no_system(
    _host: &str,
    _extra_servers_v4: &[core::net::Ipv4Addr],
) -> Vec<core::net::Ipv4Addr> {
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[allow(dead_code)]
pub(crate) async fn lookup_marked_v4_no_system_opts(
    _host: &str,
    _extra_servers_v4: &[core::net::Ipv4Addr],
    _allow_private_underlay: bool,
) -> Vec<core::net::Ipv4Addr> {
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub(crate) async fn lookup_marked_v4_no_system_with_resolv(
    _host: &str,
    _extra_servers_v4: &[core::net::Ipv4Addr],
    _allow_private_underlay: bool,
    _use_system_resolv: bool,
) -> Vec<core::net::Ipv4Addr> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
async fn lookup_resolv_marked(
    host: &str,
    port: u16,
) -> std::io::Result<Vec<core::net::SocketAddr>> {
    let servers = trusted_resolv_servers();
    if servers.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no marked-routable resolv nameservers",
        ));
    }

    const MARKED_LOOKUP_BUDGET: std::time::Duration = std::time::Duration::from_millis(3800);

    tokio::time::timeout(MARKED_LOOKUP_BUDGET, async move {
        for ns in servers.into_iter().take(4) {
            let (r4, r6) = tokio::join!(
                query_dns_marked(ns, host, 1),
                query_dns_marked(ns, host, 28),
            );
            let mut addrs = Vec::new();
            if let Ok(v4s) = r4 {
                addrs.extend(
                    v4s.into_iter()
                        .map(|ip| core::net::SocketAddr::new(ip, port)),
                );
            }
            if let Ok(v6s) = r6 {
                addrs.extend(
                    v6s.into_iter()
                        .map(|ip| core::net::SocketAddr::new(ip, port)),
                );
            }
            if !addrs.is_empty() {
                return Ok(addrs);
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "marked DNS lookup returned no addresses",
        ))
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "marked DNS lookup budget exceeded",
        )
    })?
}

/// Resolve `(host, port)` and connect a `SO_MARK`-tagged TCP stream.
/// If `want_v6` is `Some(true/false)`, restricts candidates to IPv6 or IPv4 respectively.
pub async fn connect_host_marked(
    host: &str,
    port: u16,
    want_v6: Option<bool>,
    timeout: Option<std::time::Duration>,
) -> std::io::Result<TcpStream> {
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<core::net::IpAddr>() {
        if let Some(v6) = want_v6
            && ip.is_ipv6() != v6
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "address family mismatch",
            ));
        }
        return connect_tcp_marked(core::net::SocketAddr::new(ip, port), timeout).await;
    }

    let lookup = lookup_host_marked(host, port);
    let resolved = match timeout {
        Some(dur) => tokio::time::timeout(dur, lookup).await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "dns lookup timed out")
        })??,
        None => lookup.await?,
    };

    let mut last_err = None;
    const MAX_CONNECT_ADDRS: usize = 8;
    let deadline = timeout.map(|d| {
        tokio::time::Instant::now() + d.saturating_mul(3).min(std::time::Duration::from_secs(15))
    });
    let mut attempts = 0usize;
    for addr in resolved {
        if let Some(v6) = want_v6
            && addr.is_ipv6() != v6
        {
            continue;
        }
        if attempts >= MAX_CONNECT_ADDRS {
            break;
        }
        let attempt_timeout = match (timeout, deadline) {
            (Some(per_addr), Some(dl)) => {
                let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    last_err.get_or_insert_with(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "connect deadline exceeded",
                        )
                    });
                    break;
                }
                Some(per_addr.min(rem))
            }
            (Some(per_addr), None) => Some(per_addr),
            (None, _) => None,
        };
        attempts += 1;
        match connect_tcp_marked(addr, attempt_timeout).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no resolved addresses matched requested family",
        )
    }))
}

async fn dial_tcp(url: &url::Url) -> Result<TcpStream, Error> {
    let host_raw = url.host_str().ok_or(Error::InvalidInput)?;
    let host = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
    let port = url
        .port_or_known_default()
        .ok_or(Error::InvalidInput)
        .inspect_err(|_err| tracing::error!("unknown url port"))?;
    let conn = connect_host_marked(host, port, None, Some(std::time::Duration::from_secs(5)))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, %url, "dialing tcp");
            Error::Io
        })?;

    Ok(conn)
}

async fn dial_tls(
    url: &url::Url,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> Result<tls::TlsStream<TcpStream>, Error> {
    let server_name = tls::server_name(url)
        .ok_or_else(|| {
            tracing::error!(%url, "parsing server name");
            Error::InvalidInput
        })?
        .to_owned();

    const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    let conn = dial_tcp(url).await?;

    tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        tls::connect_alpn(server_name, conn, alpn),
    )
    .await
    .map_err(|_| {
        tracing::error!(%url, "tls handshake timed out");
        Error::Io
    })?
    .map_err(|e| {
        tracing::error!(error = %e, "dialing tls connection");

        Error::Io
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> url::Url {
        url::Url::parse(s).unwrap()
    }

    #[test]
    fn host_header_omits_default_https_port() {
        let (name, value) = host_header(&url("https://h/")).unwrap();
        assert_eq!(name, HOST);
        assert_eq!(value, "h");
        assert!(!value.to_str().unwrap().contains(":443"));
    }

    #[test]
    fn host_header_omits_default_http_port() {
        let (name, value) = host_header(&url("http://h/")).unwrap();
        assert_eq!(name, HOST);
        assert_eq!(value, "h");
        assert!(!value.to_str().unwrap().contains(":80"));
    }

    #[test]
    fn host_header_includes_non_default_port() {
        let (name, value) = host_header(&url("https://localhost:14000/")).unwrap();
        assert_eq!(name, HOST);
        assert_eq!(value, "localhost:14000");
    }

    /// `collect_bytes_limited` must accept a body up to and including `max` bytes and reject anything
    /// larger, bounding the allocation during the read (a control/DERP/upstream server can't OOM the
    /// client by streaming an oversized body to a small request). Pins the boundary: `< max` and
    /// `== max` succeed, `max + 1` errors.
    #[tokio::test]
    async fn collect_bytes_limited_caps_the_body() {
        use http_body_util::Full;

        async fn collect(len: usize, max: usize) -> Result<bytes::Bytes, Error> {
            let body = Full::new(Bytes::from(vec![0u8; len]));
            Response::new(body).collect_bytes_limited(max).await
        }

        const MAX: usize = 1024;

        // Below the cap: ok, full body returned.
        let under = collect(MAX - 1, MAX)
            .await
            .expect("a body under the cap is collected");
        assert_eq!(under.len(), MAX - 1);

        // Exactly at the cap: ok (Limited allows == max, rejects only > max).
        let at = collect(MAX, MAX)
            .await
            .expect("a body exactly at the cap is collected");
        assert_eq!(at.len(), MAX);

        // Over the cap: rejected with the distinct BodyTooLarge (not a generic Io), allocation
        // bounded — never buffers the whole oversized body.
        let over = collect(MAX + 1, MAX).await;
        assert!(
            matches!(over, Err(Error::BodyTooLarge)),
            "a body over the cap must be rejected as BodyTooLarge, got {over:?}"
        );
    }

    #[test]
    fn marked_dns_codec_and_hosts_parser() {
        assert_eq!(
            lookup_hosts_in_text(
                "127.0.0.1 localhost\n198.51.100.27 hs.example.com # primary\n",
                "hs.example.com."
            ),
            vec!["198.51.100.27".parse::<core::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            parse_resolv_nameservers(
                "nameserver 100.100.100.100\nnameserver 127.0.0.53\nnameserver 127.0.0.1\nnameserver ::1\nnameserver fe80::1\nnameserver 223.5.5.5\n"
            ),
            vec!["223.5.5.5".parse::<core::net::IpAddr>().unwrap()]
        );
        let q = encode_dns_query(0x1234, "hs.example.com", 1).unwrap();
        assert_eq!(&q[..2], &[0x12, 0x34]);

        // Query packet echoed back (QR == 0) must be rejected as Invalid.
        assert_eq!(
            decode_dns_response(&q, 0x1234, "hs.example.com", 1),
            Err(DnsWireErr::Invalid)
        );
        assert!(decode_dns_ips(&q, 0x1234, "hs.example.com", 1).is_empty());

        // Synthesize DNS answer with compressed name pointer 0xc00c -> A 198.51.100.27.
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 51, 100,
            27,
        ]);
        assert_eq!(
            decode_dns_ips(&resp, 0x1234, "HS.Example.Com.", 1),
            vec!["198.51.100.27".parse::<core::net::IpAddr>().unwrap()]
        );
        // [M-10] Mismatched queried host or poisoned out-of-bailiwick Answer owner must be rejected!
        assert_eq!(
            decode_dns_response(&resp, 0x1234, "other.example.com", 1),
            Err(DnsWireErr::Invalid)
        );
        let mut unowned_ans = q.clone();
        unowned_ans[2] = 0x81;
        unowned_ans[3] = 0x80;
        unowned_ans[6..8].copy_from_slice(&1u16.to_be_bytes());
        // Answer owner `evil.tld` (`\x04evil\x03tld\x00`) instead of `hs.example.com`.
        unowned_ans.extend_from_slice(b"\x04evil\x03tld\x00");
        unowned_ans.extend_from_slice(&[
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 203, 0, 113, 66,
        ]);
        assert!(
            decode_dns_ips(&unowned_ans, 0x1234, "hs.example.com", 1).is_empty(),
            "[M-10] out-of-chain Answer RR owner must never be returned"
        );

        // [M-10] Legitimate CNAME (`hs.example.com` -> `cdn.example.net` -> `198.51.100.88`) succeeds.
        let mut cname_resp = q.clone();
        cname_resp[2] = 0x81;
        cname_resp[3] = 0x80;
        cname_resp[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT = 2
        let cname_rdata = b"\x03cdn\x07example\x03net\x00";
        cname_resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60]);
        cname_resp.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        cname_resp.extend_from_slice(cname_rdata);
        cname_resp.extend_from_slice(cname_rdata);
        cname_resp.extend_from_slice(&[
            0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 198, 51, 100, 88,
        ]);
        assert_eq!(
            decode_dns_ips(&cname_resp, 0x1234, "hs.example.com", 1),
            vec!["198.51.100.88".parse::<core::net::IpAddr>().unwrap()]
        );

        // Non-zero RCODE (e.g., NXDOMAIN = 3) returns empty Ok even if stale RR bytes exist.
        let mut nxdomain = resp.clone();
        nxdomain[3] = 0x83;
        assert_eq!(
            decode_dns_response(&nxdomain, 0x1234, "hs.example.com", 1),
            Ok(Vec::new())
        );

        // TC == 1 triggers TCP fallback error signal.
        let mut truncated = resp;
        truncated[2] = 0x83; // QR=1, TC=1, RD=1
        assert_eq!(
            decode_dns_response(&truncated, 0x1234, "hs.example.com", 1),
            Err(DnsWireErr::Truncated)
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_resolv_reader_blocks_writable_dirs_symlinks_devices_and_oversize() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let dir = std::env::temp_dir().join(format!("ts-resolv-trust-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let uid = std::fs::symlink_metadata(&dir).unwrap().uid();

        let good = dir.join("good.conf");
        std::fs::write(&good, "nameserver 223.5.5.5\n").unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_trusted_resolv_file_with_uid(&good, uid, false).as_deref(),
            Some("nameserver 223.5.5.5\n")
        );

        // Group/world-writable file rejected.
        let writable = dir.join("writable.conf");
        std::fs::write(&writable, "nameserver 1.1.1.1\n").unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_trusted_resolv_file_with_uid(&writable, uid, false).is_none());

        // Non-sticky world-writable parent dir rejected even with sticky=true.
        let nonsticky_dir = dir.join("nonsticky");
        std::fs::create_dir(&nonsticky_dir).unwrap();
        std::fs::set_permissions(&nonsticky_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let in_nonsticky = nonsticky_dir.join("resolv.conf");
        std::fs::write(&in_nonsticky, "nameserver 8.8.8.8\n").unwrap();
        std::fs::set_permissions(&in_nonsticky, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_trusted_resolv_file_with_uid(&in_nonsticky, uid, false).is_none());
        let link_nonsticky = dir.join("link_nonsticky");
        symlink(&in_nonsticky, &link_nonsticky).unwrap();
        assert!(read_trusted_resolv_file_with_uid(&link_nonsticky, uid, true).is_none());

        // Sticky world-writable parent dir rejected on direct path, allowed only after symlink hop.
        let sticky_dir = dir.join("sticky");
        std::fs::create_dir(&sticky_dir).unwrap();
        std::fs::set_permissions(&sticky_dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let in_sticky = sticky_dir.join("resolv.conf");
        std::fs::write(&in_sticky, "nameserver 9.9.9.9\n").unwrap();
        std::fs::set_permissions(&in_sticky, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_trusted_resolv_file_with_uid(&in_sticky, uid, false).is_none());
        let link_sticky = dir.join("link_sticky");
        symlink(&in_sticky, &link_sticky).unwrap();
        if uid == 0 {
            assert_eq!(
                read_trusted_resolv_file_with_uid(&link_sticky, uid, true).as_deref(),
                Some("nameserver 9.9.9.9\n")
            );
        } else {
            assert!(
                read_trusted_resolv_file_with_uid(&link_sticky, uid, true).is_none(),
                "non-root sticky parent dir must not be trusted even after a symlink hop"
            );
        }

        // Symlink to special device (/dev/null or /dev/zero) rejected cleanly.
        let dev_link = dir.join("dev_link");
        symlink("/dev/null", &dev_link).unwrap();
        assert!(read_trusted_resolv_file_with_uid(&dev_link, uid, true).is_none());

        // Multi-segment relative symlink through an intermediate world-writable dir rejected.
        let mid_dir = nonsticky_dir.join("nested");
        std::fs::create_dir(&mid_dir).unwrap();
        std::fs::set_permissions(&mid_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nested_conf = mid_dir.join("resolv.conf");
        std::fs::write(&nested_conf, "nameserver 8.8.4.4\n").unwrap();
        std::fs::set_permissions(&nested_conf, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link_nested = dir.join("link_nested");
        symlink("nonsticky/nested/resolv.conf", &link_nested).unwrap();
        assert!(read_trusted_resolv_file_with_uid(&link_nested, uid, true).is_none());

        // Oversized (> 64 KiB) file rejected without unbounded allocation.
        let big = dir.join("big.conf");
        std::fs::write(&big, vec![b'#'; 64 * 1024 + 16]).unwrap();
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_trusted_resolv_file_with_uid(&big, uid, false).is_none());

        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn url_parsing_with_idna_adapter_patch() {
        let ctrl =
            url::Url::parse("https://ControlPlane.Tailscale.COM/key").expect("ASCII control URL");
        assert_eq!(ctrl.host_str(), Some("controlplane.tailscale.com"));

        let v6 = url::Url::parse("https://[fd7a:115c:a1e0::1]:8443/derp").expect("IPv6 URL");
        assert_eq!(v6.host_str(), Some("[fd7a:115c:a1e0::1]"));
        assert_eq!(v6.port(), Some(8443));

        let v6_default =
            url::Url::parse("https://[fd7a:115c:a1e0::1]:443/derp").expect("IPv6 default port");
        assert_eq!(v6_default.port(), None);
        assert_eq!(v6_default.port_or_known_default(), Some(443));

        let puny = url::Url::parse("https://XN--EXAMPLE-9UA.COM/").expect("punycode URL");
        assert_eq!(puny.host_str(), Some("xn--example-9ua.com"));
        let puny_unicode =
            url::Url::parse("https://xn--bcher-kva.example/").expect("punycode umlaut URL");
        assert_eq!(puny_unicode.host_str(), Some("xn--bcher-kva.example"));
        assert_eq!(
            puny_unicode.origin().unicode_serialization(),
            "https://bücher.example"
        );

        // Non-ASCII and `<ASCII-uppercase><non-ASCII>` labels must fail closed (`Err`), never
        // trip `debug_assert!(!c.is_ascii_uppercase())`.
        assert!(url::Url::parse("https://Aü.example/").is_err());
        assert!(url::Url::parse("https://fooBär.example/").is_err());
        assert!(url::Url::parse("https://bücher.example/").is_err());

        // Punycode decoding to Bidi format controls (U+200F / U+200E), C1 controls (U+0080),
        // or U+FFFD must fail closed without hitting `idna::uts46::Uts46::is_bidi` debug asserts.
        assert!(url::Url::parse("https://xn--3ug.example/").is_err());
        assert!(url::Url::parse("https://xn--2ug.example/").is_err());
        assert!(url::Url::parse("https://xn--a.example/").is_err());
        assert!(url::Url::parse("https://xn--A.example/").is_err());
        assert!(url::Url::parse("https://xn--zn7c.example/").is_err());

        // Punycode ContextJ joiners (U+200C ZWNJ / U+200D ZWJ) must also fail closed.
        assert!(url::Url::parse("https://xn--a-sgn.example/").is_err());
        assert!(url::Url::parse("https://xn--a-ugn.example/").is_err());
    }

    #[test]
    fn make_upgrade_req_strips_url_fragment_and_preserves_query() {
        let u = url::Url::parse("https://derp.example.com:8443/derp?region=1#ignored-frag")
            .expect("valid URL with query and fragment");
        let req = make_upgrade_req(&u, "DERP", None).expect("upgrade request");
        assert_eq!(req.uri().to_string(), "/derp?region=1");
        assert_eq!(
            req.headers().get(HOST).and_then(|v| v.to_str().ok()),
            Some("derp.example.com:8443")
        );
    }

    #[test]
    fn post_33064f1_usable_bootstrap_target_rejects_imds_and_zero_net() {
        for bad in [
            "0.0.0.1",
            "169.254.169.254",
            "169.254.169.253",
            "168.63.129.16",
            "100.100.100.100",
            "100.100.100.200",
            "240.0.0.1",
            "127.0.0.1",
        ] {
            let ip: core::net::Ipv4Addr = bad.parse().unwrap();
            assert!(
                !is_usable_bootstrap_target_v4(ip),
                "{bad} must be rejected as bootstrap target"
            );
        }
        for ok in ["10.0.0.53", "192.168.1.1", "198.51.100.42", "1.1.1.1"] {
            let ip: core::net::Ipv4Addr = ok.parse().unwrap();
            assert!(
                is_usable_bootstrap_target_v4(ip),
                "{ok} must remain permitted as bootstrap target"
            );
        }
    }

    #[test]
    fn post_7f7a06a_bootstrap_and_resolv_reject_reserved_and_imds() {
        for bad in ["192.0.0.1", "198.18.0.1", "100.100.2.136", "100.100.2.138"] {
            let ip: core::net::Ipv4Addr = bad.parse().unwrap();
            assert!(!is_usable_bootstrap_target_v4(ip), "{bad} must be rejected");
        }
        let parsed = parse_resolv_nameservers(
            "nameserver 0.0.0.1\n\
             nameserver 240.0.0.1\n\
             nameserver 169.254.169.254\n\
             nameserver 100.100.100.200\n\
             nameserver 192.0.0.192\n\
             nameserver fd00:ec2::254\n\
             nameserver ::ffff:169.254.169.254\n\
             nameserver 168.63.129.16\n\
             nameserver 198.51.100.42\n",
        );
        assert_eq!(
            parsed,
            vec![
                "168.63.129.16".parse::<core::net::IpAddr>().unwrap(),
                "198.51.100.42".parse::<core::net::IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn post_35f8b10_parse_resolv_blocks_special_v4_and_v6_ranges() {
        let parsed = parse_resolv_nameservers(
            "nameserver 198.18.0.1\n\
             nameserver 192.0.0.1\n\
             nameserver 169.254.1.1\n\
             nameserver 64:ff9b::8.8.8.8\n\
             nameserver 2001::1\n\
             nameserver 2002::1\n\
             nameserver fd7a:115c:a1e0::1\n\
             nameserver 169.254.169.253\n\
             nameserver 198.51.100.42\n",
        );
        assert_eq!(
            parsed,
            vec![
                "169.254.169.253".parse::<core::net::IpAddr>().unwrap(),
                "198.51.100.42".parse::<core::net::IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn post_644bda6_read_trusted_resolv_rejects_relative_paths() {
        let euid = crate::current_euid();
        assert_eq!(
            read_trusted_resolv_file_with_uid(std::path::Path::new("etc/resolv.conf"), euid, false),
            None
        );
        assert_eq!(
            read_trusted_resolv_file_with_uid(std::path::Path::new("resolv.conf"), euid, false),
            None
        );
        assert_eq!(
            read_trusted_resolv_file_with_uid(std::path::Path::new("./resolv.conf"), euid, false),
            None
        );
    }
}
