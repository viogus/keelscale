//! Logic for connecting to a derp server.

use core::net::{IpAddr, SocketAddr};
use std::io;

use tokio::{net::TcpStream, task::JoinSet};
use ts_http_util::tls::{self, ServerName};

use crate::{IpUsage, ServerConnInfo, TlsValidationConfig};

/// Error that may occur while dialing a derp server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// IO error occurred.
    #[error("io error occurred")]
    Io,

    /// Bad parameter.
    #[error("invalid parameter")]
    InvalidParam,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Io
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

fn parse_derp_server_name(raw: &str) -> Result<ServerName<'static>, Error> {
    ServerName::try_from(strip_ipv6_brackets(raw).to_owned()).map_err(|e| {
        tracing::error!(error = %e, host = %raw, "invalid derp tls server name");
        Error::InvalidParam
    })
}

/// Dial a TLS connection to the first server that can successfully establish a TCP
/// connection (they are tried serially in the order presented).
///
/// A returned error is specifically an error constructing the TLS connection.
///
/// Returns `Ok(None)` iff no server could be reached, either due to connectivity errors or
/// because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
/// Self-signed server certs are supported via SHA-256 cert pinning (see
/// [`TlsValidationConfig::SelfSigned`]).
pub async fn dial_region_tls<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<
    Option<(
        ts_http_util::tls::TlsStream<TcpStream>,
        &'c ServerConnInfo,
        SocketAddr,
    )>,
    Error,
> {
    const MAX_REGION_SERVERS_TRIED: usize = 16;
    const DERP_TLS_HANDSHAKE_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(10);

    let mut dialed: Option<(TcpStream, &'c ServerConnInfo)> = None;
    for server in servers.into_iter().take(MAX_REGION_SERVERS_TRIED) {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            continue;
        }
        if matches!(
            server.tls_validation_config,
            TlsValidationConfig::InvalidPin
        ) {
            return Err(Error::InvalidParam);
        }
        match dial_server(server).await {
            Ok(Some(conn)) => {
                tracing::trace!(
                    remote_addr = %conn.peer_addr().unwrap_or((core::net::Ipv4Addr::UNSPECIFIED, 0).into()),
                    %server.hostname,
                    "derp tcp dial ok",
                );
                dialed = Some((conn, server));
                break;
            }
            Ok(None) => continue,
            Err(e) => {
                tracing::debug!(error = %e, %server.hostname, "failed tcp dialing server");
                continue;
            }
        }
    }
    let Some((conn, server)) = dialed else {
        return Ok(None);
    };
    let remote_addr = conn.peer_addr()?;

    let tls_fut = async {
        match &server.tls_validation_config {
            TlsValidationConfig::InvalidPin => Err(Error::InvalidParam),
            TlsValidationConfig::CommonName { common_name } => {
                Ok(tls::connect(parse_derp_server_name(common_name)?, conn).await?)
            }
            #[cfg(feature = "insecure-for-tests")]
            TlsValidationConfig::InsecureForTests => {
                tracing::warn!(%server.hostname, "using insecure TLS for tests");

                Ok(tls::connect_insecure(parse_derp_server_name(&server.hostname)?, conn).await?)
            }
            TlsValidationConfig::SelfSigned { sha256 } => {
                Ok(
                    tls::connect_pinned(parse_derp_server_name(&server.hostname)?, *sha256, conn)
                        .await?,
                )
            }
        }
    };
    let tls_conn = tokio::time::timeout(DERP_TLS_HANDSHAKE_TIMEOUT, tls_fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP TLS handshake timed out"))??;

    Ok(Some((tls_conn, server, remote_addr)))
}

/// Attempt to establish a TCP connection to one of the listed servers.
///
/// The servers are attempted serially; both IPv4 and IPv6 connections are concurrently
/// attempted for each server (if respectively enabled in the [`ServerConnInfo`]).
///
/// Returns `None` if no server could be dialed, whether due to encountered errors or
/// because they were not configured to be reachable (both ipv4/ipv6 disabled or stun_only).
pub async fn dial_region_tcp<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Option<(TcpStream, &'c ServerConnInfo)> {
    const MAX_REGION_SERVERS_TRIED: usize = 16;
    for server in servers.into_iter().take(MAX_REGION_SERVERS_TRIED) {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            continue;
        }

        // SelfSigned is now supported via SHA-256 cert pinning in dial_region_tls.
        // InsecureForTests is allowed through -- TLS verification is skipped in dial_region_tls.

        match dial_server(server).await {
            Ok(Some(conn)) => {
                tracing::trace!(
                    remote_addr = %conn.peer_addr().unwrap_or((core::net::Ipv4Addr::UNSPECIFIED, 0).into()),
                    %server.hostname,
                    "derp tcp dial ok",
                );
                return Some((conn, server));
            }
            Ok(None) => {
                continue;
            }
            Err(e) => {
                tracing::debug!(error = %e, %server.hostname, "failed tcp dialing server");
                continue;
            }
        }
    }

    None
}

/// Attempt a TCP connection to a single server.
///
/// IPv4 and IPv6 connections are raced concurrently: the first one to establish wins and is
/// used.
///
/// Returns `None` iff the server has both IPv4 and IPv6 configured as [`IpUsage::Disable`].
pub async fn dial_server(server: &ServerConnInfo) -> Result<Option<TcpStream>, Error> {
    if !server.hostname.trim().is_empty() && !is_valid_derp_hostname(server.hostname.trim()) {
        return Err(Error::InvalidParam);
    }
    let mut js = JoinSet::new();

    // TODO(npry): respect ipv6 preference. The go client just adds a flat 200ms sleep to
    //  the ipv4 sample in this case.

    js.spawn(dial_by_ipusage(
        server.ipv4,
        server.hostname.clone(),
        server.https_port,
        false,
        server.allow_loopback_host,
    ));
    js.spawn(dial_by_ipusage(
        server.ipv6,
        server.hostname.clone(),
        server.https_port,
        true,
        server.allow_loopback_host,
    ));

    let mut last_error = None;

    while let Some(task) = js.join_next().await {
        match task {
            Ok(Ok(Some(stream))) => return Ok(Some(stream)),
            Ok(Ok(None)) => continue,
            Ok(Err(e)) => {
                last_error = Some(e);
                continue;
            }
            Err(join_err) => {
                if join_err.is_panic() {
                    std::panic::resume_unwind(join_err.into_panic());
                }
                continue;
            }
        }
    }

    if let Some(e) = last_error {
        Err(e.into())
    } else {
        Ok(None)
    }
}

/// Validate a `DERPMap` server hostname as a bare RFC 1123 domain name or IP literal, rejecting
/// URL path/query/fragment/authority delimiters and control characters (`[H-08]`).
#[must_use]
pub fn is_valid_derp_hostname(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<core::net::Ipv6Addr>().is_ok();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return true;
    }
    let no_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if no_dot.is_empty() {
        return false;
    }
    if trimmed.bytes().any(|b| {
        matches!(
            b,
            b'/' | b'?' | b'#' | b'@' | b':' | b'\\' | b' ' | b'\t' | b'\r' | b'\n'
        ) || b <= 0x20
            || b >= 0x7f
    }) {
        return false;
    }
    no_dot.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Check whether `ip` is a permissible underlay dial target for a DERP/STUN server named
/// `hostname`:
/// - Unconditionally rejects unspecified, `0.0.0.0/8`, `240.0.0.0/4`, link-local / cloud IMDS
///   (`169.254.0.0/16`, `fe80::/10`, `168.63.129.16`), multicast, broadcast, NAT64 well-known
///   (`64:ff9b::/96`), IPv4-compatible `::/96`, and Tailscale overlay CGNAT/ULA addresses.
/// - Permits loopback (`127.0.0.0/8`, `::1`) **only** when `hostname` itself explicitly designates
///   loopback (`localhost` or a loopback IP literal), preventing a remote control server from
///   steering `DERPMap` probes into host loopback services under a public hostname.
#[must_use]
pub fn is_permitted_derp_dial_ip(ip: IpAddr, hostname: &str) -> bool {
    is_permitted_derp_dial_ip_with_loopback(ip, hostname, true)
}

/// Variant of [`is_permitted_derp_dial_ip`] letting callers disallow loopback even when
/// `hostname` claims `localhost` / `127.0.0.1` / `::1` (used when `DERPMap` originates from a
/// non-loopback control plane).
#[must_use]
pub fn is_permitted_derp_dial_ip_with_loopback(
    ip: IpAddr,
    hostname: &str,
    allow_loopback_host: bool,
) -> bool {
    let trimmed_host = hostname
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let host_is_loopback = allow_loopback_host
        && (trimmed_host.eq_ignore_ascii_case("localhost")
            || trimmed_host.eq_ignore_ascii_case("localhost.")
            || trimmed_host
                .parse::<IpAddr>()
                .is_ok_and(|h| h.to_canonical().is_loopback()));

    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_this_or_reserved = oct[0] == 0 || oct[0] >= 240;
            let is_ietf_proto = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
            let is_benchmarking = oct[0] == 198 && (oct[1] & 0xfe) == 18;
            let is_6to4_relay = oct[0] == 192 && oct[1] == 88 && oct[2] == 99;
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
            let is_wireserver = oct == [168, 63, 129, 16];
            if v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_this_or_reserved
                || is_ietf_proto
                || is_benchmarking
                || is_6to4_relay
                || is_cgnat
                || is_wireserver
            {
                return false;
            }
            if v4.is_loopback() {
                return host_is_loopback;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return host_is_loopback;
            }
            let seg = v6.segments();
            let is_global_or_ula = (seg[0] & 0xe000) == 0x2000 || v6.is_unique_local();
            let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
            let is_v4_compat = seg[..6] == [0, 0, 0, 0, 0, 0];
            let is_siit = seg[..6] == [0, 0, 0, 0, 0xffff, 0];
            let is_6to4 = seg[0] == 0x2002;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            let is_bmwg_v6 = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0;
            let is_orchid_v6 = seg[0] == 0x2001 && (0x0010..=0x003f).contains(&seg[1]);
            let is_doc_3fff = seg[0] == 0x3fff && (seg[1] & 0xf000) == 0;
            let is_discard = seg[0] == 0x0100 && seg[1..4] == [0, 0, 0];
            let is_ts_ula = seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0;
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            !(!is_global_or_ula
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || is_site_local
                || is_nat64
                || is_v4_compat
                || is_siit
                || is_6to4
                || is_teredo
                || is_bmwg_v6
                || is_orchid_v6
                || is_doc_3fff
                || is_discard
                || is_ts_ula
                || is_aws_imds_v6)
        }
    }
}

#[tracing::instrument(skip_all, level = "trace")]
async fn dial_by_ipusage(
    ip: IpUsage<impl Into<IpAddr>>,
    hostname: String,
    port: u16,
    want_v6: bool,
    allow_loopback_host: bool,
) -> io::Result<Option<TcpStream>> {
    const DERP_TCP_CONNECT_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);
    const DERP_DNS_LOOKUP_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);
    const MAX_DNS_ADDRS_PER_FAMILY: usize = 8;
    match ip {
        IpUsage::Disable => Ok(None),
        IpUsage::FixedAddr(ip) => {
            let ip = ip.into();
            if !is_permitted_derp_dial_ip_with_loopback(ip, &hostname, allow_loopback_host) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing forbidden DERP target IP {ip} for host '{hostname}'"),
                ));
            }
            ts_http_util::connect_tcp_marked(
                SocketAddr::new(ip, port),
                Some(DERP_TCP_CONNECT_TIMEOUT),
            )
            .await
            .map(Some)
        }
        IpUsage::UseDns => {
            let clean_host = strip_ipv6_brackets(&hostname);
            let resolved = tokio::time::timeout(
                DERP_DNS_LOOKUP_TIMEOUT,
                ts_http_util::lookup_host_marked(clean_host, port),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP DNS lookup timed out"))??;
            let mut last_err = None;
            let mut tried = 0usize;
            for sa in resolved {
                if sa.is_ipv6() != want_v6 {
                    continue;
                }
                if tried >= MAX_DNS_ADDRS_PER_FAMILY {
                    break;
                }
                tried += 1;
                if !is_permitted_derp_dial_ip_with_loopback(sa.ip(), &hostname, allow_loopback_host)
                {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "refusing forbidden DNS-resolved DERP target IP {} for host '{hostname}'",
                            sa.ip()
                        ),
                    ));
                    continue;
                }
                match ts_http_util::connect_tcp_marked(sa, Some(DERP_TCP_CONNECT_TIMEOUT)).await {
                    Ok(stream) => return Ok(Some(stream)),
                    Err(e) => last_err = Some(e),
                }
            }
            match last_err {
                Some(e) => Err(e),
                None => Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn m07_bracketed_ipv6_server_name_parses_and_malformed_pin_fails_closed() {
        assert!(parse_derp_server_name("[2001:db8::42]").is_ok());
        assert!(parse_derp_server_name("2001:db8::42").is_ok());
        assert!(parse_derp_server_name("derp.example.com").is_ok());

        let bad_cfg = TlsValidationConfig::from_str("sha256-raw:not-valid-hex", "derp.example.com");
        assert_eq!(bad_cfg, TlsValidationConfig::InvalidPin);

        let mut srv =
            ServerConnInfo::default_from_url(&"https://derp.example.com".parse().unwrap())
                .expect("valid ServerConnInfo");
        srv.tls_validation_config = bad_cfg;
        let res = dial_region_tls([&srv]).await;
        assert_eq!(res.unwrap_err(), Error::InvalidParam);
    }

    #[test]
    fn h08_m05_derp_hostname_injection_and_fec0_rejected() {
        assert!(is_valid_derp_hostname("derp1.example.com"));
        assert!(is_valid_derp_hostname("[2001:db8::1]"));
        assert!(!is_valid_derp_hostname("derp.example.com/derp?x=1"));
        assert!(!is_valid_derp_hostname("derp.example.com#frag"));
        assert!(!is_valid_derp_hostname("user@derp.example.com"));
        assert!(!is_valid_derp_hostname("derp.example.com:443"));
        assert!(!is_permitted_derp_dial_ip_with_loopback(
            "fec0::1".parse().unwrap(),
            "derp.example.com",
            false
        ));
        assert!(!is_permitted_derp_dial_ip_with_loopback(
            "3fff::1".parse().unwrap(),
            "derp.example.com",
            false
        ));
    }

    #[tokio::test]
    async fn post_d1d7da5_dial_region_tls_preserves_remaining_iterator_and_lazy_pin_check() {
        let mut s1 =
            ServerConnInfo::default_from_url(&"https://derp1.example.com".parse().unwrap())
                .unwrap();
        s1.ipv4 = IpUsage::Disable;
        s1.ipv6 = IpUsage::Disable;
        let mut s2 =
            ServerConnInfo::default_from_url(&"https://derp2.example.com".parse().unwrap())
                .unwrap();
        s2.tls_validation_config = TlsValidationConfig::InvalidPin;
        let mut s3 =
            ServerConnInfo::default_from_url(&"https://derp3.example.com".parse().unwrap())
                .unwrap();
        s3.ipv4 = IpUsage::Disable;
        s3.ipv6 = IpUsage::Disable;

        let list = [&s1, &s2, &s3];
        let mut it = list.into_iter();
        let err = dial_region_tls(&mut it).await.unwrap_err();
        assert_eq!(err, Error::InvalidParam);
        // Trailing s3 must remain unconsumed in `&mut it` (not drained by `.collect()`).
        assert_eq!(
            it.next().map(|s| s.hostname.as_str()),
            Some("derp3.example.com")
        );
    }
}
