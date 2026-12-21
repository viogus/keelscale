use core::fmt::{Debug, Formatter};
use std::time::Instant;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use ts_bitset::{BitsetDyn, dynbitset::DynBitset};
use ts_capability::CapabilityVersion;
use ts_http_util::{BytesBody, Http2};
use url::Url;

use crate::{DialCandidate, DialMode, DialPlan, Error, InternalErrorKind, Operation};

/// Manages state for control dial plan and handles selection of successive dial candidates.
pub struct ControlDialer {
    plan: DialPlan,
    epoch: usize,
    timestamp: Instant,
    attempted_candidates: DynBitset,
    cycle_started_at: Option<Instant>,
    last_peer_ip: Option<core::net::IpAddr>,
}

impl Default for ControlDialer {
    fn default() -> Self {
        Self {
            plan: DialPlan::default(),
            epoch: 0,
            timestamp: Instant::now(),
            attempted_candidates: Default::default(),
            cycle_started_at: None,
            last_peer_ip: None,
        }
    }
}

/// Creates a TCP connection on the basis of a specific [`DialCandidate`].
///
/// Produced by [`ControlDialer::next_dialer`].
pub trait TcpDialer {
    /// Open a TCP connection using the [`DialCandidate`] assigned to this dialer.
    ///
    /// - `host` is used if the [`DialCandidate`] requires DNS lookup.
    ///   **Ignored** for plain IP [`DialCandidate`]s.
    /// - `port` is the TCP port to connect to.
    ///
    /// Calling this function marks the current candidate as "attempted": the next call to
    /// [`ControlDialer::next_dialer`] will use the next available candidate.
    fn dial(
        self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = tokio::io::Result<TcpStream>> + Send;
}

enum ControlTcpDialer<'a> {
    UseDns,
    Planned {
        attempted: &'a mut DynBitset,
        candidate: &'a DialCandidate,
        index: usize,
    },
}

impl Debug for ControlTcpDialer<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            ControlTcpDialer::UseDns => write!(f, "TcpDialer::Dns"),
            ControlTcpDialer::Planned { candidate, .. } => match &candidate.mode {
                DialMode::Ip(ip) => f.debug_tuple("TcpDialer::Ip").field(ip).finish(),
                DialMode::Ace { ip: Some(ip), host } => f
                    .debug_tuple("TcpDialer::Ace")
                    .field(ip)
                    .field(host)
                    .finish(),
                DialMode::Ace { host, .. } => f.debug_tuple("TcpDialer::Ace").field(host).finish(),
            },
        }
    }
}

const CONTROL_TCP_CONNECT_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);
const CONTROL_TLS_HANDSHAKE_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(10);
const CONTROL_POST_TCP_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(20);
const MAX_DIAL_PLAN_CYCLE_BUDGET: core::time::Duration = core::time::Duration::from_secs(45);

fn is_permitted_control_plan_ip(ip: core::net::IpAddr, control_host: &str) -> bool {
    let trimmed_host = control_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let parsed_host_ip = trimmed_host
        .parse::<core::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical());
    let host_is_loopback = trimmed_host.eq_ignore_ascii_case("localhost")
        || parsed_host_ip.is_some_and(|h| h.is_loopback());
    let host_private_ip = parsed_host_ip.filter(|h| match h {
        core::net::IpAddr::V4(v4) => v4.is_private(),
        core::net::IpAddr::V6(v6) => v6.is_unique_local(),
    });

    match ip.to_canonical() {
        core::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_this_or_reserved = oct[0] == 0 || oct[0] >= 240;
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
            let is_wireserver = oct == [168, 63, 129, 16];
            let is_bench_or_ietf = (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18)
                || (oct[0] == 192 && oct[1] == 88 && oct[2] == 99);
            if v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_bench_or_ietf
                || is_this_or_reserved
                || is_cgnat
                || is_wireserver
            {
                return false;
            }
            if v4.is_loopback() {
                return host_is_loopback;
            }
            if v4.is_private() {
                return host_private_ip == Some(core::net::IpAddr::V4(v4));
            }
            true
        }
        core::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
            let is_v4_compat = seg[..6] == [0, 0, 0, 0, 0, 0];
            let is_siit = seg[..6] == [0, 0, 0, 0, 0xffff, 0];
            let is_6to4 = seg[0] == 0x2002;
            let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
            let is_bmwg_v6 = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0;
            let is_orchid_v6 = seg[0] == 0x2001 && (0x0010..=0x003f).contains(&seg[1]);
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_doc = (seg[0] == 0x2001 && seg[1] == 0x0db8)
                || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0);
            let is_discard = seg[0] == 0x0100 && seg[1..4] == [0, 0, 0];
            let is_ts_ula = seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0;
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if v6.is_unspecified()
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
                || is_doc
                || is_discard
                || is_ts_ula
                || is_aws_imds_v6
            {
                return false;
            }
            if v6.is_loopback() {
                return host_is_loopback;
            }
            if v6.is_unique_local() {
                return host_private_ip == Some(core::net::IpAddr::V6(v6));
            }
            (seg[0] & 0xe000) == 0x2000
        }
    }
}

impl TcpDialer for ControlTcpDialer<'_> {
    async fn dial(self, host: &str, port: u16) -> tokio::io::Result<TcpStream> {
        match self {
            ControlTcpDialer::UseDns => {
                ts_http_util::connect_host_marked(
                    host,
                    port,
                    None,
                    Some(CONTROL_TCP_CONNECT_TIMEOUT),
                )
                .await
            }
            ControlTcpDialer::Planned {
                candidate,
                attempted: used,
                index,
            } => {
                used.set(index);

                match candidate.mode {
                    DialMode::Ip(ip) => {
                        if !is_permitted_control_plan_ip(ip, host) {
                            return Err(tokio::io::Error::new(
                                tokio::io::ErrorKind::InvalidInput,
                                format!(
                                    "control dial plan: refusing forbidden candidate IP {ip} for control host '{host}'"
                                ),
                            ));
                        }
                        ts_http_util::connect_tcp_marked(
                            core::net::SocketAddr::new(ip, port),
                            Some(candidate.timeout),
                        )
                        .await
                    }
                    DialMode::Ace { .. } => {
                        // ACE (CONNECT-proxy) dial mode is not implemented. `next_dialer` skips every
                        // `Ace` candidate before it can reach here, so this arm is unreachable today —
                        // but `candidate.mode` is control-supplied wire data, so return a typed error
                        // rather than `unimplemented!()`: a future change that wires Ace dialing
                        // without re-checking the skip must NOT be able to panic the reconnect path on
                        // a hostile/MITM control dial plan (which would drop the node off control).
                        Err(tokio::io::Error::new(
                            tokio::io::ErrorKind::Unsupported,
                            "control dial plan: ACE dial mode is unsupported",
                        ))
                    }
                }
            }
        }
    }
}

impl ControlDialer {
    /// Update the stored dial plan with the new `plan`.
    ///
    /// Returns whether the dial plan changed. Resubmission of the same dial plan is
    /// idempotent.
    pub fn update_dial_plan(&mut self, plan: &DialPlan) -> bool {
        if &self.plan == plan {
            return false;
        }

        self.plan = plan.clone();
        self.epoch += 1;
        self.timestamp = Instant::now();
        self.attempted_candidates.clear_all();
        self.cycle_started_at = None;

        true
    }

    /// Clear the set of attempted dial candidates.
    ///
    /// This will cause future connection attempts to retry all available dialers in
    /// priority order.
    pub fn clear_attempted(&mut self) {
        self.attempted_candidates.clear_all();
        self.cycle_started_at = None;
    }

    /// Remote IP address of the most recently dialed control TCP connection, if known.
    pub fn last_peer_ip(&self) -> Option<core::net::IpAddr> {
        self.last_peer_ip
    }

    /// Get the next dialer candidate from the dial plan.
    ///
    /// If all dialers have already been tried, falls back to system DNS.
    ///
    /// NB: the returned [`TcpDialer`] does not mark its corresponding candidate as having
    /// been attempted until [`TcpDialer::dial`] is called -- it is fine semantically to
    /// drop the returned dialer without calling `dial`.
    pub fn next_dialer(&mut self) -> impl TcpDialer + Debug {
        match &self.plan {
            DialPlan::UseDns => ControlTcpDialer::UseDns,
            DialPlan::Plan(candidates) => {
                let mut selected_candidate: Option<(usize, usize, &DialCandidate)> = None;
                let now = Instant::now();
                let cycle_expired = self.cycle_started_at.is_some_and(|start| {
                    now.saturating_duration_since(start) >= MAX_DIAL_PLAN_CYCLE_BUDGET
                });

                if !cycle_expired {
                    for (i, candidate) in candidates.iter().enumerate() {
                        if self.attempted_candidates.test(i) {
                            continue;
                        }

                        if now.saturating_duration_since(self.timestamp) < candidate.start_delay_sec
                        {
                            continue;
                        }

                        if matches!(candidate.mode, DialMode::Ace { .. }) {
                            // TODO(npry): ACE unsupported
                            continue;
                        }

                        if selected_candidate
                            .is_none_or(|(prio, _idx, _elem)| prio < candidate.priority)
                        {
                            selected_candidate = Some((candidate.priority, i, candidate));
                        }
                    }
                }

                let (i, candidate) = match selected_candidate {
                    Some((_prio, i, elem)) => {
                        self.cycle_started_at.get_or_insert(now);
                        (i, elem)
                    }
                    None => {
                        let any_attempted = candidates.iter().enumerate().any(|(idx, c)| {
                            !matches!(c.mode, DialMode::Ace { .. })
                                && self.attempted_candidates.test(idx)
                        });
                        if any_attempted || cycle_expired {
                            // Reset `attempted_candidates` after yielding one DNS fallback so the
                            // subsequent reconnect cycle starts from the top-priority `DialPlan`
                            // candidate again rather than pinning forever to system DNS (`[H-16]`).
                            self.attempted_candidates.clear_all();
                            self.cycle_started_at = None;
                        }
                        tracing::warn!(
                            "no dialer candidates available: falling back to system dns"
                        );
                        return ControlTcpDialer::UseDns;
                    }
                };

                ControlTcpDialer::Planned {
                    candidate,
                    index: i,
                    attempted: &mut self.attempted_candidates,
                }
            }
        }
    }

    /// Convenience wrapper for [`next_dialer`][ControlDialer::next_dialer] followed by
    /// [`complete_connection`].
    #[tracing::instrument(skip_all, fields(control_url = %url))]
    pub async fn full_connect_next(
        &mut self,
        url: &Url,
        machine_keys: &ts_keys::MachineKeyPair,
        allow_http_key_fetch: bool,
    ) -> Result<Http2<BytesBody>, Error> {
        let next = self.next_dialer();
        tracing::trace!(selected_control_dialer = ?next);

        let host = url.host_str().ok_or(Error::InvalidUrl(url.clone()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| Error::InvalidUrl(url.clone()))?;

        let conn = next.dial(host, port).await.map_err(|e| {
            tracing::error!(error = %e, %url, %host, port, "dialing tcp");
            Error::Internal(InternalErrorKind::Io, Operation::ConnectToControlServer)
        })?;

        let peer_addr = conn.peer_addr().ok();
        self.last_peer_ip = peer_addr.map(|sa| sa.ip().to_canonical());
        tracing::debug!(
            remote_endpoint = ?peer_addr,
            "tcp connection to control"
        );

        let client =
            complete_connection_with_peer(url, machine_keys, conn, peer_addr, allow_http_key_fetch)
                .await?;

        Ok(client)
    }
}

async fn wrap_h1_stream<Io>(
    url: &Url,
    stream: Io,
) -> Result<ts_http_util::Http1<ts_http_util::EmptyBody>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    match url.scheme() {
        "https" => {
            let conn = tokio::time::timeout(
                CONTROL_TLS_HANDSHAKE_TIMEOUT,
                ts_http_util::tls::connect(
                    ts_http_util::tls::server_name(url)
                        .ok_or_else(|| Error::InvalidUrl(url.clone()))?,
                    stream,
                ),
            )
            .await
            .map_err(|_| {
                tracing::error!(%url, "control tls handshake timed out");
                Error::NetworkError(Operation::ConnectToControlServer)
            })?
            .map_err(|e| {
                tracing::error!(error = %e, "establishing tls connection");
                Error::io_error(e, Operation::ConnectToControlServer)
            })?;
            Ok(ts_http_util::http1::connect(conn).await?)
        }
        "http" => Ok(ts_http_util::http1::connect(stream).await?),
        other => {
            tracing::error!(invalid_scheme = other);
            Err(Error::InvalidUrl(url.clone()))
        }
    }
}

async fn complete_connection_with_peer<Io>(
    url: &Url,
    machine_keys: &ts_keys::MachineKeyPair,
    stream: Io,
    peer_addr: Option<core::net::SocketAddr>,
    allow_http_key_fetch: bool,
) -> Result<Http2<BytesBody>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    tokio::time::timeout(
        CONTROL_POST_TCP_TIMEOUT,
        complete_connection_with_peer_inner(
            url,
            machine_keys,
            stream,
            peer_addr,
            allow_http_key_fetch,
        ),
    )
    .await
    .map_err(|_| {
        tracing::error!(%url, "control post-TCP handshake timed out");
        Error::NetworkError(Operation::ConnectToControlServer)
    })?
}

async fn complete_connection_with_peer_inner<Io>(
    url: &Url,
    machine_keys: &ts_keys::MachineKeyPair,
    stream: Io,
    peer_addr: Option<core::net::SocketAddr>,
    allow_http_key_fetch: bool,
) -> Result<Http2<BytesBody>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let h1_client = wrap_h1_stream(url, stream).await?;
    let key_url = crate::tokio::connect::key_fetch_request_url(url, allow_http_key_fetch)
        .map_err(|_| Error::InvalidUrl(url.clone()))?;

    let control_public_key = if key_url.scheme() == url.scheme() {
        // Fetch `GET /key` directly over the already-established `h1_client` stream (`[H-16]`),
        // honoring `ControlDialPlan` / custom `Io` streams without a second system-DNS dial.
        crate::tokio::connect::fetch_control_key_over_client(&h1_client, &key_url).await?
    } else if let Some(sa) = peer_addr
        && let Some(kport) = key_url.port_or_known_default()
        && let Ok(key_tcp) = ts_http_util::connect_tcp_marked(
            core::net::SocketAddr::new(sa.ip(), kport),
            Some(CONTROL_TCP_CONNECT_TIMEOUT),
        )
        .await
        && let Ok(key_h1) = wrap_h1_stream(&key_url, key_tcp).await
    {
        crate::tokio::connect::fetch_control_key_over_client(&key_h1, &key_url).await?
    } else {
        crate::tokio::fetch_control_key(url, allow_http_key_fetch).await?
    };

    let (handshake, init_msg) = crate::noise::Handshake::initialize(
        &crate::tokio::CONTROL_PROTOCOL_VERSION,
        &machine_keys.private,
        &control_public_key,
        CapabilityVersion::CURRENT,
    )?;

    let conn = match crate::tokio::upgrade_ts2021(url, &init_msg, handshake, h1_client).await {
        Ok(c) => c,
        Err(_) if key_url.scheme() == url.scheme() && peer_addr.is_some() => {
            // Server answered `GET /key` with `Connection: close`; re-dial the exact same
            // `peer_addr` IP (no system DNS) for `/ts2021` using the already-fetched key.
            let sa = peer_addr.expect("checked is_some");
            let fresh_tcp = ts_http_util::connect_tcp_marked(sa, Some(CONTROL_TCP_CONNECT_TIMEOUT))
                .await
                .map_err(|e| Error::io_error(e, Operation::ConnectToControlServer))?;
            let fresh_h1 = wrap_h1_stream(url, fresh_tcp).await?;
            let (hs2, init2) = crate::noise::Handshake::initialize(
                &crate::tokio::CONTROL_PROTOCOL_VERSION,
                &machine_keys.private,
                &control_public_key,
                CapabilityVersion::CURRENT,
            )?;
            crate::tokio::upgrade_ts2021(url, &init2, hs2, fresh_h1).await?
        }
        Err(e) => return Err(e.into()),
    };
    let conn = crate::tokio::read_challenge_packet(conn).await?;

    let h2_conn = ts_http_util::http2::connect(conn).await?;
    tracing::debug!("http2 connection to control established");

    Ok(h2_conn)
}

/// Complete a connection to control over the supplied I/O `stream`.
///
/// Establishes an http1 connection over `stream`, wrapping it in a TLS connection if
/// `url`'s scheme is `https`. Then upgrades the connection over ts2021 and establishes an
/// inner http2 connection.
pub async fn complete_connection<Io>(
    url: &Url,
    machine_keys: &ts_keys::MachineKeyPair,
    stream: Io,
    allow_http_key_fetch: bool,
) -> Result<Http2<BytesBody>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    complete_connection_with_peer(url, machine_keys, stream, None, allow_http_key_fetch).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dial_plan::{DialCandidate, DialMode, DialPlan};
    use core::time::Duration;

    #[test]
    fn next_dialer_handles_extreme_start_delay_and_selects_highest_priority() {
        let mut dialer = ControlDialer::default();
        let low = DialCandidate {
            mode: DialMode::Ip("198.51.100.1".parse().unwrap()),
            timeout: Duration::from_secs(2),
            start_delay_sec: Duration::ZERO,
            priority: 10,
        };
        let high = DialCandidate {
            mode: DialMode::Ip("198.51.100.2".parse().unwrap()),
            timeout: Duration::from_secs(2),
            start_delay_sec: Duration::ZERO,
            priority: 100,
        };
        let huge_delay = DialCandidate {
            mode: DialMode::Ip("198.51.100.3".parse().unwrap()),
            timeout: Duration::from_secs(2),
            start_delay_sec: Duration::from_secs(u64::MAX / 2),
            priority: 250,
        };
        assert!(dialer.update_dial_plan(&DialPlan::Plan(vec![low, high, huge_delay])));
        let picked = format!("{:?}", dialer.next_dialer());
        assert!(
            picked.contains("198.51.100.2"),
            "must pick highest ready priority (100) without overflowing on huge start_delay_sec: {picked}"
        );
    }

    #[test]
    fn control_plan_ip_blocks_imds_and_cross_boundary_loopback() {
        assert!(!is_permitted_control_plan_ip(
            "169.254.169.254".parse().unwrap(),
            "control.example.com"
        ));
        assert!(!is_permitted_control_plan_ip(
            "127.0.0.1".parse().unwrap(),
            "control.example.com"
        ));
        assert!(is_permitted_control_plan_ip(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1"
        ));
    }

    #[tokio::test]
    async fn h16_update_dial_plan_and_exhaustion_wraparound_reset_attempted_candidates() {
        let mut dialer = ControlDialer::default();
        let c1 = DialCandidate {
            mode: DialMode::Ip("198.51.100.10".parse().unwrap()),
            timeout: Duration::from_millis(50),
            start_delay_sec: Duration::ZERO,
            priority: 100,
        };
        assert!(dialer.update_dial_plan(&DialPlan::Plan(vec![c1.clone()])));

        // Mark `c1` attempted via `attempted_candidates` (simulating `dial` call).
        if let ControlTcpDialer::Planned {
            attempted, index, ..
        } = match &dialer.plan {
            DialPlan::Plan(c) => ControlTcpDialer::Planned {
                candidate: &c[0],
                index: 0,
                attempted: &mut dialer.attempted_candidates,
            },
            DialPlan::UseDns => unreachable!(),
        } {
            attempted.set(index);
        }

        // Next call falls back to DNS once AND resets `attempted_candidates` so the following
        // reconnect cycle tries `198.51.100.10` again!
        let fallback = format!("{:?}", dialer.next_dialer());
        assert_eq!(fallback, "TcpDialer::Dns");
        let wrapped = format!("{:?}", dialer.next_dialer());
        assert!(
            wrapped.contains("198.51.100.10"),
            "after one DNS fallback, next retry cycle must revisit top DialPlan candidate: {wrapped}"
        );

        // Updating to a new DialPlan must also clear `attempted_candidates`.
        dialer.attempted_candidates.set(0);
        let c2 = DialCandidate {
            mode: DialMode::Ip("198.51.100.20".parse().unwrap()),
            timeout: Duration::from_millis(50),
            start_delay_sec: Duration::ZERO,
            priority: 200,
        };
        assert!(dialer.update_dial_plan(&DialPlan::Plan(vec![c2])));
        let after_update = format!("{:?}", dialer.next_dialer());
        assert!(after_update.contains("198.51.100.20"));
    }
}
