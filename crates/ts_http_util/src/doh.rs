//! Encrypted RFC 8484 DNS-over-HTTPS (`https://`) client exchange and non-looping bootstrap
//! lookup helpers.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{
    Method, Request, StatusCode,
    header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, HOST},
};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioTimer, tokio::WithHyperIo};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
};
use tokio_rustls::rustls::pki_types::ServerName;

use crate::{BytesBody, ResponseExt};

/// RFC 8484 responses carry a single wire-format DNS message (bounded by TCP 2-byte framing).
pub const MAX_DOH_RESPONSE_BYTES: usize = u16::MAX as usize;

/// Connection-agnostic metadata for a validated RFC 8484 DoH `POST` request.
#[derive(Clone, Copy, Debug)]
pub struct DohRequestParams<'a> {
    /// Full canonical `https://...` URL (used as request URI on HTTP/2).
    pub url: &'a str,
    /// DNS hostname or IPv4 literal used for TLS SNI / certificate verification.
    pub host: &'a str,
    /// HTTP/1.1 `Host` header value (`host` on `:443`, `host:port` otherwise).
    pub host_header: &'a str,
    /// Origin-form path and optional query string (`/...` or `/...?...`).
    pub path_and_query: &'a str,
}

const BOOTSTRAP_CACHE_MAX_ENTRIES: usize = 64;
const BOOTSTRAP_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct CachedBootstrap {
    ips: Vec<Ipv4Addr>,
    expires_at: Instant,
}

type BootstrapCacheKey = (String, bool, bool, bool, Vec<Ipv4Addr>);

static BOOTSTRAP_CACHE: LazyLock<Mutex<HashMap<BootstrapCacheKey, CachedBootstrap>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Resolve IPv4 bootstrap addresses for a DoH hostname **without** calling `getaddrinfo` /
/// `tokio::net::lookup_host` (which would recurse back into `100.100.100.100:53` when
/// `--accept-dns=true`).
///
/// Order:
/// 1. Literal IPv4 address (filtered via [`crate::is_public_bootstrap_ns_v4`] when
///    `allow_private_underlay` is `false`).
/// 2. `/etc/hosts` (filtered to public targets when `allow_private_underlay` is `false`).
/// 3. When `allow_marked_dns` is `true`: a bounded TTL cache backed by `SO_MARK`ed UDP/TCP DNS
///    queries against `fallback_resolvers_v4` (and trusted `resolv.conf` backups when both
///    `allow_private_underlay` and `use_system_resolv` are `true`). Never touches the network
///    when `allow_marked_dns` is `false`.
pub async fn lookup_doh_bootstrap_v4_with_resolv(
    host: &str,
    fallback_resolvers_v4: &[Ipv4Addr],
    allow_marked_dns: bool,
    allow_private_underlay: bool,
    use_system_resolv: bool,
) -> Vec<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if !crate::is_usable_bootstrap_target_v4(ip) {
            return Vec::new();
        }
        if allow_private_underlay || crate::is_public_bootstrap_ns_v4(ip) {
            return vec![ip];
        }
        return Vec::new();
    }

    let mut hosts_v4 = crate::lookup_etc_hosts_v4(host);
    hosts_v4.retain(|&ip| {
        crate::is_usable_bootstrap_target_v4(ip)
            && (allow_private_underlay || crate::is_public_bootstrap_ns_v4(ip))
    });
    if !hosts_v4.is_empty() {
        return hosts_v4;
    }

    if !allow_marked_dns {
        return Vec::new();
    }

    let key = (
        host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase(),
        allow_marked_dns,
        allow_private_underlay,
        use_system_resolv,
        fallback_resolvers_v4.to_vec(),
    );
    let now = Instant::now();
    if let Ok(mut cache) = BOOTSTRAP_CACHE.lock() {
        cache.retain(|_, v| v.expires_at > now);
        if let Some(entry) = cache.get(&key) {
            return entry.ips.clone();
        }
    }

    let ips = crate::lookup_marked_v4_no_system_with_resolv(
        &key.0,
        fallback_resolvers_v4,
        allow_private_underlay,
        use_system_resolv,
    )
    .await;
    if !ips.is_empty()
        && let Ok(mut cache) = BOOTSTRAP_CACHE.lock()
    {
        let now = Instant::now();
        cache.retain(|_, v| v.expires_at > now);
        if cache.len() >= BOOTSTRAP_CACHE_MAX_ENTRIES
            && let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
        cache.insert(
            key,
            CachedBootstrap {
                ips: ips.clone(),
                expires_at: now + BOOTSTRAP_CACHE_TTL,
            },
        );
    }
    ips
}

/// Compatibility wrapper calling [`lookup_doh_bootstrap_v4_with_resolv`] with
/// `use_system_resolv = true`.
pub async fn lookup_doh_bootstrap_v4_opts(
    host: &str,
    fallback_resolvers_v4: &[Ipv4Addr],
    allow_marked_dns: bool,
    allow_private_underlay: bool,
) -> Vec<Ipv4Addr> {
    lookup_doh_bootstrap_v4_with_resolv(
        host,
        fallback_resolvers_v4,
        allow_marked_dns,
        allow_private_underlay,
        true,
    )
    .await
}

/// Compatibility wrapper calling [`lookup_doh_bootstrap_v4_opts`] with `allow_private_underlay = true`.
pub async fn lookup_doh_bootstrap_v4(
    host: &str,
    fallback_resolvers_v4: &[Ipv4Addr],
    allow_marked_dns: bool,
) -> Vec<Ipv4Addr> {
    lookup_doh_bootstrap_v4_opts(host, fallback_resolvers_v4, allow_marked_dns, true).await
}

/// Establish TLS with ALPN `["h2", "http/1.1"]` over an existing stream `io` (host `TcpStream` or
/// userspace `smoltcp` `TcpStream`), negotiate HTTP/2 or HTTP/1.1 per ALPN, POST `query` per RFC
/// 8484, and return the validated `application/dns-message` response bytes.
pub async fn exchange_tls<Io>(
    io: Io,
    params: DohRequestParams<'_>,
    query: &[u8],
) -> std::io::Result<Vec<u8>>
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_name = ServerName::try_from(params.host)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?
        .to_owned();
    let tls =
        crate::tls::connect_alpn(server_name, io, [b"h2".to_vec(), b"http/1.1".to_vec()]).await?;
    exchange_after_tls(tls, params, query).await
}

async fn exchange_after_tls<Io>(
    tls: crate::tls::TlsStream<Io>,
    params: DohRequestParams<'_>,
    query: &[u8],
) -> std::io::Result<Vec<u8>>
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let use_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    if use_h2 {
        exchange_h2(tls, params, query).await
    } else {
        exchange_http1(tls, params, query).await
    }
}

async fn exchange_http1<S>(
    stream: S,
    params: DohRequestParams<'_>,
    query: &[u8],
) -> std::io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(WithHyperIo::new(stream))
        .await
        .map_err(|e| std::io::Error::other(format!("doh http/1.1 handshake failed: {e}")))?;

    let mut runner = JoinSet::new();
    runner.spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "doh http/1.1 connection driver closed");
        }
    });

    let req = Request::builder()
        .version(http::Version::HTTP_11)
        .method(Method::POST)
        .uri(params.path_and_query)
        .header(HOST, params.host_header)
        .header(CONTENT_TYPE, "application/dns-message")
        .header(ACCEPT, "application/dns-message")
        .header(CONTENT_LENGTH, query.len().to_string())
        .header(http::header::CONNECTION, "close")
        .body(BytesBody::new(Bytes::copy_from_slice(query)))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| std::io::Error::other(format!("doh http/1.1 request failed: {e}")))?;
    read_and_validate_doh_response(resp).await
}

async fn exchange_h2<S>(
    stream: S,
    params: DohRequestParams<'_>,
    query: &[u8],
) -> std::io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .handshake(WithHyperIo::new(stream))
        .await
        .map_err(|e| std::io::Error::other(format!("doh http/2 handshake failed: {e}")))?;

    let mut runner = JoinSet::new();
    runner.spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "doh http/2 connection driver closed");
        }
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri(params.url)
        .header(CONTENT_TYPE, "application/dns-message")
        .header(ACCEPT, "application/dns-message")
        .header(CONTENT_LENGTH, query.len().to_string())
        .body(BytesBody::new(Bytes::copy_from_slice(query)))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| std::io::Error::other(format!("doh http/2 request failed: {e}")))?;
    read_and_validate_doh_response(resp).await
}

async fn read_and_validate_doh_response(
    resp: http::Response<hyper::body::Incoming>,
) -> std::io::Result<Vec<u8>> {
    if resp.status() != StatusCode::OK {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("doh unexpected status {}", resp.status()),
        ));
    }

    let valid_ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/dns-message"))
        });
    if !valid_ct {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "doh missing or invalid application/dns-message Content-Type",
        ));
    }

    let body = resp
        .collect_bytes_limited(MAX_DOH_RESPONSE_BYTES)
        .await
        .map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("doh body: {e}"))
        })?;
    if body.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "doh empty response body",
        ));
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use tokio_rustls::{
        TlsAcceptor, TlsConnector,
        rustls::{
            ClientConfig, RootCertStore, ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, ServerName},
        },
    };

    use super::*;

    fn test_tls_material(san: &str, alpn: Vec<Vec<u8>>) -> (ServerConfig, Arc<RootCertStore>) {
        let cert = rcgen::generate_simple_self_signed(vec![san.to_string()]).unwrap();
        let cert_der: CertificateDer<'static> = cert.cert.der().clone();
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();

        let mut server_cfg =
            ServerConfig::builder_with_provider(crate::tls::ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap();
        server_cfg.alpn_protocols = alpn;

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();

        (server_cfg, Arc::new(roots))
    }

    async fn connect_custom_roots(
        addr: std::net::SocketAddr,
        host: &str,
        roots: Arc<RootCertStore>,
    ) -> crate::tls::TlsStream<TcpStream> {
        let mut cfg = ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(host).unwrap().to_owned();
        connector.connect(name, tcp).await.unwrap()
    }

    #[tokio::test]
    async fn doh_http1_content_length_and_chunked_round_trip() {
        let (server_cfg, roots) = test_tls_material("doh.example.test", vec![b"http/1.1".to_vec()]);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let answer = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4,
        ];

        let expected_q = query.clone();
        let reply_a = answer.clone();
        let srv = tokio::spawn(async move {
            for use_chunked in [false, true] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = tls.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&tmp[..n]);
                };
                let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                assert!(
                    head.starts_with("POST /dns-query?ct=1 HTTP/1.1\r\n"),
                    "{head}"
                );
                assert!(
                    head.to_ascii_lowercase()
                        .contains("content-type: application/dns-message")
                );
                while buf.len() < header_end + expected_q.len() {
                    let n = tls.read(&mut tmp).await.unwrap();
                    buf.extend_from_slice(&tmp[..n]);
                }
                assert_eq!(
                    &buf[header_end..header_end + expected_q.len()],
                    expected_q.as_slice()
                );

                if !use_chunked {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        reply_a.len()
                    );
                    tls.write_all(hdr.as_bytes()).await.unwrap();
                    tls.write_all(&reply_a).await.unwrap();
                } else {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: Application/DNS-Message; charset=binary\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    tls.write_all(hdr.as_bytes()).await.unwrap();
                    let chunk_hdr = format!("{:x}\r\n", reply_a.len());
                    tls.write_all(chunk_hdr.as_bytes()).await.unwrap();
                    tls.write_all(&reply_a).await.unwrap();
                    tls.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                }
                tls.shutdown().await.unwrap();
            }
        });

        let url = format!("https://doh.example.test:{}/dns-query?ct=1", addr.port());
        let host_header = format!("doh.example.test:{}", addr.port());
        let params = DohRequestParams {
            url: &url,
            host: "doh.example.test",
            host_header: &host_header,
            path_and_query: "/dns-query?ct=1",
        };

        for _ in 0..2 {
            let stream = connect_custom_roots(addr, "doh.example.test", roots.clone()).await;
            let got = exchange_after_tls(stream, params, &query).await.unwrap();
            assert_eq!(got, answer);
        }
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn doh_h2_alpn_round_trip() {
        let (server_cfg, roots) = test_tls_material("h2doh.example.test", vec![b"h2".to_vec()]);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let query = vec![0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let answer = vec![
            0xaa, 0xbb, 0x81, 0x80, 0x00, 0x01, 0, 1, 0, 0, 0, 0, 9, 9, 9, 9,
        ];

        let expected_q = query.clone();
        let reply_a = answer.clone();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

            let mut preface = [0u8; 24];
            tls.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

            // Send server SETTINGS frame (type=4, flags=0, stream=0, len=0).
            tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            tls.flush().await.unwrap();

            let mut body = Vec::new();
            let mut saw_end_stream = false;
            while !saw_end_stream {
                let mut hdr = [0u8; 9];
                tls.read_exact(&mut hdr).await.unwrap();
                let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                let ty = hdr[3];
                let flags = hdr[4];
                let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
                let mut payload = vec![0u8; len];
                if len > 0 {
                    tls.read_exact(&mut payload).await.unwrap();
                }
                if ty == 4 && (flags & 0x01) == 0 {
                    // ACK client's SETTINGS frame.
                    tls.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
                    tls.flush().await.unwrap();
                } else if ty == 0 && stream_id == 1 {
                    body.extend_from_slice(&payload);
                    if (flags & 0x01) != 0 {
                        saw_end_stream = true;
                    }
                } else if ty == 1 && stream_id == 1 && (flags & 0x01) != 0 {
                    saw_end_stream = true;
                }
            }
            assert_eq!(body, expected_q);

            // HPACK block: :status: 200 (0x88) + content-type: application/dns-message.
            let mut hpack = vec![0x88, 0x00, 12];
            hpack.extend_from_slice(b"content-type");
            hpack.push(23);
            hpack.extend_from_slice(b"application/dns-message");
            let mut hframe = vec![
                (hpack.len() >> 16) as u8,
                (hpack.len() >> 8) as u8,
                hpack.len() as u8,
                1,    // HEADERS
                0x04, // END_HEADERS
                0,
                0,
                0,
                1, // stream 1
            ];
            hframe.extend_from_slice(&hpack);
            tls.write_all(&hframe).await.unwrap();

            let mut dframe = vec![
                (reply_a.len() >> 16) as u8,
                (reply_a.len() >> 8) as u8,
                reply_a.len() as u8,
                0,    // DATA
                0x01, // END_STREAM
                0,
                0,
                0,
                1, // stream 1
            ];
            dframe.extend_from_slice(&reply_a);
            tls.write_all(&dframe).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let url = format!("https://h2doh.example.test:{}/dns-query", addr.port());
        let host_header = format!("h2doh.example.test:{}", addr.port());
        let params = DohRequestParams {
            url: &url,
            host: "h2doh.example.test",
            host_header: &host_header,
            path_and_query: "/dns-query",
        };
        let stream = connect_custom_roots(addr, "h2doh.example.test", roots).await;
        let got = exchange_after_tls(stream, params, &query).await.unwrap();
        assert_eq!(got, answer);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn doh_rejects_bad_status_bad_content_type_oversized_and_untrusted_cert() {
        let (server_cfg, roots) = test_tls_material("bad.example.test", vec![b"http/1.1".to_vec()]);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let query = vec![0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

        let qlen = query.len();
        let srv = tokio::spawn(async move {
            // 1. Non-200 status (502)
            // 2. 200 with text/html (captive portal)
            // 3. 200 with 65536-byte body (> MAX_DOH_RESPONSE_BYTES)
            let cases = [
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\nConnection: close\r\n\r\n012345678901".to_vec(),
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\nConnection: close\r\n\r\n<html></html>".to_vec(),
                {
                    let mut v = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        MAX_DOH_RESPONSE_BYTES + 1
                    ).into_bytes();
                    v.resize(v.len() + MAX_DOH_RESPONSE_BYTES + 1, 0x42);
                    v
                },
            ];
            for reply in cases {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read(&mut tmp).await.unwrap();
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                while buf.len() < head_end + qlen {
                    let n = tls.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                drop(tls.write_all(&reply).await);
                drop(tls.shutdown().await);
            }

            // 4. Untrusted self-signed cert rejected by default `exchange_tls`
            let (tcp, _) = listener.accept().await.unwrap();
            drop(acceptor.accept(tcp).await);
        });

        let url = format!("https://bad.example.test:{}/dns-query", addr.port());
        let host_header = format!("bad.example.test:{}", addr.port());
        let params = DohRequestParams {
            url: &url,
            host: "bad.example.test",
            host_header: &host_header,
            path_and_query: "/dns-query",
        };

        for case_name in ["non-200", "text/html", "oversize"] {
            let stream = connect_custom_roots(addr, "bad.example.test", roots.clone()).await;
            let err = exchange_after_tls(stream, params, &query)
                .await
                .expect_err(case_name);
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{case_name}");
        }

        // Public webpki roots must reject our test self-signed cert via `exchange_tls`.
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(exchange_tls(tcp, params, &query).await.is_err());

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn lookup_doh_bootstrap_handles_literals_and_disabled_marked_dns() {
        assert_eq!(
            lookup_doh_bootstrap_v4("1.1.1.1", &[], false).await,
            vec![Ipv4Addr::new(1, 1, 1, 1)]
        );
        // Unknown domain with `allow_marked_dns = false` (exit-node anti-leak mode) emits no DNS.
        assert!(
            lookup_doh_bootstrap_v4("nonexistent.invalid", &[Ipv4Addr::new(127, 0, 0, 1)], false)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn post_b654850_public_bootstrap_filter_and_cache_key_separation() {
        assert!(crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            10, 0, 0, 1
        )));
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            192, 168, 1, 1
        )));
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            100, 64, 0, 1
        )));
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            169, 254, 169, 254
        )));
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            168, 63, 129, 16
        )));
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            100, 100, 100, 200
        )));

        // Private entry cached under `allow_private_underlay = true` must not leak into `false`.
        {
            let mut cache = BOOTSTRAP_CACHE.lock().unwrap();
            cache.insert(
                (
                    "split.example.test".to_owned(),
                    true,
                    true,
                    true,
                    Vec::new(),
                ),
                CachedBootstrap {
                    ips: vec![Ipv4Addr::new(10, 0, 0, 53)],
                    expires_at: Instant::now() + Duration::from_secs(60),
                },
            );
        }
        let got_pub = lookup_doh_bootstrap_v4_opts("split.example.test", &[], true, false).await;
        assert!(!got_pub.contains(&Ipv4Addr::new(10, 0, 0, 53)));
        let got_priv = lookup_doh_bootstrap_v4_opts("split.example.test", &[], true, true).await;
        assert_eq!(got_priv, vec![Ipv4Addr::new(10, 0, 0, 53)]);
    }

    #[tokio::test]
    async fn post_93fc38e_bootstrap_private_literal_and_skip_system_resolv() {
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            192, 0, 0, 1
        )));
        assert!(!crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            198, 18, 0, 1
        )));
        // RFC 5737 documentation range must remain allowed for WAN simulation & E2E.
        assert!(crate::is_public_bootstrap_ns_v4(Ipv4Addr::new(
            198, 51, 100, 42
        )));
        // Literal private IPv4 host must be blocked when allow_private_underlay == false.
        assert!(
            lookup_doh_bootstrap_v4_with_resolv("10.0.0.53", &[], false, false, false)
                .await
                .is_empty()
        );
        assert_eq!(
            lookup_doh_bootstrap_v4_with_resolv("10.0.0.53", &[], false, true, false).await,
            vec![Ipv4Addr::new(10, 0, 0, 53)]
        );
        assert!(
            lookup_doh_bootstrap_v4_with_resolv("nonexistent.invalid", &[], false, false, false)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn post_e7ead44_usable_bootstrap_target_v4_rejects_loopback_and_magicdns() {
        assert!(!crate::is_usable_bootstrap_target_v4(Ipv4Addr::UNSPECIFIED));
        assert!(!crate::is_usable_bootstrap_target_v4(Ipv4Addr::LOCALHOST));
        assert!(!crate::is_usable_bootstrap_target_v4(Ipv4Addr::new(
            224, 0, 0, 1
        )));
        assert!(!crate::is_usable_bootstrap_target_v4(Ipv4Addr::BROADCAST));
        assert!(!crate::is_usable_bootstrap_target_v4(Ipv4Addr::new(
            100, 100, 100, 100
        )));
        assert!(crate::is_usable_bootstrap_target_v4(Ipv4Addr::new(
            10, 0, 0, 53
        )));
        assert!(crate::is_usable_bootstrap_target_v4(Ipv4Addr::new(
            198, 51, 100, 42
        )));
        for bad in ["127.0.0.1", "0.0.0.0", "100.100.100.100", "224.0.0.1"] {
            assert!(
                lookup_doh_bootstrap_v4_with_resolv(bad, &[], false, true, false)
                    .await
                    .is_empty(),
                "{bad} must be rejected even when allow_private_underlay == true"
            );
        }
    }
}
