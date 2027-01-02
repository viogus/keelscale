use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, LazyLock, atomic::Ordering},
    time::{Duration, Instant},
};

use super::DaemonCtx;
use crate::{
    ipc::{
        AclDropEntryPayload, AclDropsPayload, DirectCandPayload, NetcheckPayload, PathDiagPayload,
        PingPayload, PortHopPayload, RegionLatencyPayload, RelayCandidatePayload, RelaySlotPayload,
        StatusNodePayload, StatusPayload, WhoIsCapPayload, WhoIsPayload, WhoIsUserPayload,
    },
    state::DEFAULT_TUN_MTU,
};

const ACL_DROP_RING_CAPACITY: usize = 64;

static DAEMON_VERSION_ESCAPED: LazyLock<String> =
    LazyLock::new(|| crate::metrics_http::escape_prom_label_value(env!("CARGO_PKG_VERSION")));

pub(super) fn build_daemon_prometheus_metrics(ctx: &DaemonCtx) -> String {
    let (is_up, acl_drops_total, tun_queues, (peers_total, peers_online), path_health) = {
        let m = ctx
            .metrics_state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match m.live_handle {
            Some(ref h) => (
                h.device_state() == keelscale_engine::DeviceState::Running,
                m.prior_acl_drops.saturating_add(h.acl_drops()),
                h.tun_queues(),
                h.peer_counts(),
                h.peer_path_health_counts(),
            ),
            None => (
                false,
                m.prior_acl_drops,
                0,
                (0, 0),
                keelscale_engine::PathHealthCounts::default(),
            ),
        }
    };

    let datapath_prom = keelscale_engine::write_prometheus_metrics();
    let mut out = String::with_capacity(4096 + datapath_prom.len());
    let version_escaped = DAEMON_VERSION_ESCAPED.as_str();

    let _ = writeln!(
        out,
        "# HELP keelscaled_build_info Static build metadata for keelscaled.\n\
         # TYPE keelscaled_build_info gauge\n\
         keelscaled_build_info{{version=\"{version_escaped}\"}} 1"
    );
    let _ = writeln!(
        out,
        "# HELP keelscaled_uptime_seconds Monotonic seconds elapsed since keelscaled started.\n\
         # TYPE keelscaled_uptime_seconds gauge\n\
         keelscaled_uptime_seconds {}",
        ctx.started_at.elapsed().as_secs()
    );
    let _ = writeln!(
        out,
        "# HELP keelscaled_up 1 if the tailnet engine is in Running state, 0 otherwise.\n\
         # TYPE keelscaled_up gauge\n\
         keelscaled_up {}",
        u8::from(is_up)
    );
    let _ = writeln!(
        out,
        "# HELP keelscaled_acl_drops_total Monotonic count of inbound packets dropped by the compiled ACL / shields-up packet filter.\n\
         # TYPE keelscaled_acl_drops_total counter\n\
         keelscaled_acl_drops_total {acl_drops_total}"
    );
    let _ = writeln!(
        out,
        "# HELP keelscaled_tun_queues Active kernel TUN queues attached to the interface (0 in userspace mode or when stopped).\n\
         # TYPE keelscaled_tun_queues gauge\n\
         keelscaled_tun_queues {tun_queues}"
    );
    let _ = writeln!(
        out,
        "# HELP keelscaled_peers_total Active non-expired peers in the current netmap.\n\
         # TYPE keelscaled_peers_total gauge\n\
         keelscaled_peers_total {peers_total}\n\
         # HELP keelscaled_peers_online Active non-expired peers currently marked online by control.\n\
         # TYPE keelscaled_peers_online gauge\n\
         keelscaled_peers_online {peers_online}\n\
         # HELP keelscaled_peers_udp_direct_active Active non-expired peers currently routed over a confirmed direct UDP leg.\n\
         # TYPE keelscaled_peers_udp_direct_active gauge\n\
         keelscaled_peers_udp_direct_active {}\n\
         # HELP keelscaled_peers_peer_relay_active Active non-expired peers currently routed over a confirmed 2-hop Geneve PeerRelay leg.\n\
         # TYPE keelscaled_peers_peer_relay_active gauge\n\
         keelscaled_peers_peer_relay_active {}\n\
         # HELP keelscaled_peers_derp_fallback_active Active-session peers with recent data traffic currently falling back to DERP (no active UDP leg).\n\
         # TYPE keelscaled_peers_derp_fallback_active gauge\n\
         keelscaled_peers_derp_fallback_active {}\n\
         # HELP keelscaled_peers_mtu_blackhole_active Active non-expired peers whose direct UDP leg currently has an active PMTU blackhole.\n\
         # TYPE keelscaled_peers_mtu_blackhole_active gauge\n\
         keelscaled_peers_mtu_blackhole_active {}\n\
         # HELP keelscaled_peers_header_mask_active Active peers with negotiated cap/udp-header-mask UDP header masking enabled.\n\
         # TYPE keelscaled_peers_header_mask_active gauge\n\
         keelscaled_peers_header_mask_active {}\n\
         # HELP keelscaled_express_lane_packets_total Monotonic count of interactive packets promoted by the TUN outbound express lane.\n\
         # TYPE keelscaled_express_lane_packets_total counter\n\
         keelscaled_express_lane_packets_total {}\n\
         # HELP keelscaled_gso_adaptive_clamps_total Monotonic count of UDP_SEGMENT (GSO) send bursts clamped by adaptive payload ceiling or burst pacing.\n\
         # TYPE keelscaled_gso_adaptive_clamps_total counter\n\
         keelscaled_gso_adaptive_clamps_total {}\n\
         # HELP keelscaled_gso_blackhole_fallbacks_total Monotonic count of peer paths latched onto non-GSO fallback after closed-loop GSO blackhole detection.\n\
         # TYPE keelscaled_gso_blackhole_fallbacks_total counter\n\
         keelscaled_gso_blackhole_fallbacks_total {}\n\
         # HELP keelscaled_exit_lan_drops_total Monotonic count of exit-node transit packets dropped by default host-LAN isolation.\n\
         # TYPE keelscaled_exit_lan_drops_total counter\n\
         keelscaled_exit_lan_drops_total {}\n\
         # HELP keelscaled_split_route_flows_active Active pinned 5-tuple flows in the multi-exit split-routing slab.\n\
         # TYPE keelscaled_split_route_flows_active gauge\n\
         keelscaled_split_route_flows_active {}\n\
         # HELP keelscaled_split_route_fail_closed_drops_total Monotonic count of packets dropped by fail-closed split-route exit groups.\n\
         # TYPE keelscaled_split_route_fail_closed_drops_total counter\n\
         keelscaled_split_route_fail_closed_drops_total {}\n\
         # HELP keelscaled_split_route_ecs_cache_entries Active domain entries cached by the tunnel-ECS CN auto-direct classifier.\n\
         # TYPE keelscaled_split_route_ecs_cache_entries gauge\n\
         keelscaled_split_route_ecs_cache_entries {}\n\
         # HELP keelscaled_fec_recovered_packets_total Monotonic count of missing UDP data packets recovered via GF(256) micro-window FEC.\n\
         # TYPE keelscaled_fec_recovered_packets_total counter\n\
         keelscaled_fec_recovered_packets_total {}\n\
         # HELP keelscaled_fec_parity_tx_total Monotonic count of GF(256) UDP FEC parity shards transmitted.\n\
         # TYPE keelscaled_fec_parity_tx_total counter\n\
         keelscaled_fec_parity_tx_total {}\n\
         # HELP keelscaled_tcp443_fast_fallbacks_total Monotonic count of peer transitions into 1.5-2.5s TCP-TLS 443 (DERP) fast fallback.\n\
         # TYPE keelscaled_tcp443_fast_fallbacks_total counter\n\
         keelscaled_tcp443_fast_fallbacks_total {}",
        path_health.udp_direct_active,
        path_health.peer_relay_active,
        path_health.derp_fallback_active,
        path_health.mtu_blackhole_active,
        path_health.header_mask_peers_active,
        keelscale_engine::express_lane_promoted_packets(),
        keelscale_engine::gso_adaptive_clamps_total(),
        keelscale_engine::gso_blackhole_fallbacks_total(),
        keelscale_engine::exit_lan_drops_total(),
        ts_split_route::split_route_flows_active(),
        ts_split_route::split_route_fail_closed_drops_total(),
        ts_split_route::split_route_ecs_cache_entries(),
        ts_magicsock::fec_recovered_packets_total(),
        ts_magicsock::fec_parity_tx_total(),
        ts_magicsock::tcp443_fast_fallbacks_total(),
    );

    out.push_str(&datapath_prom);
    out
}

pub(super) async fn build_status(ctx: &Arc<DaemonCtx>) -> Result<StatusPayload, String> {
    let (control_url, prefs_snapshot) = {
        let st = ctx
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (st.prefs.control_url.clone(), st.prefs.clone())
    };

    let (
        qh,
        control_url,
        tun_name,
        tun_mtu,
        accept_routes,
        accept_dns,
        snat_subnet_routes,
        advertise_routes,
        advertise_exit_node,
        exit_node,
        exit_node_allow_lan_access,
        exit_node_allow_host_lan,
    ) = {
        let guard = ctx.device.read().await;
        let Some(ref running) = *guard else {
            let is_starting = ctx.starting.load(Ordering::Acquire);
            let relay_ports = prefs_snapshot.effective_relay_server_ports();
            return Ok(StatusPayload {
                backend_state: if is_starting { "Starting" } else { "Stopped" }.to_string(),
                control_url,
                tun_name: ctx
                    .args
                    .tun_name
                    .clone()
                    .unwrap_or_else(|| "userspace".to_string()),
                tun_mtu: if ctx.args.tun_name.is_some() {
                    ctx.args.tun_mtu
                } else {
                    DEFAULT_TUN_MTU
                },
                self_node: None,
                peers: Vec::new(),
                magic_dns_suffix: None,
                preferred_derp: prefs_snapshot.preferred_derp.map(u32::from),
                reflexive_addrs: Vec::new(),
                acl_drops: 0,
                health: vec![if is_starting {
                    "daemon is starting tailnet session...".to_string()
                } else {
                    "device is stopped; run `keel up`".to_string()
                }],
                accept_routes: prefs_snapshot.accept_routes,
                accept_dns: prefs_snapshot.accept_dns,
                snat_subnet_routes: prefs_snapshot.snat_subnet_routes,
                advertise_routes: prefs_snapshot
                    .advertise_routes
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                advertise_exit_node: prefs_snapshot.advertise_exit_node,
                exit_node: prefs_snapshot.exit_node,
                active_exit_node_id: None,
                exit_node_allow_lan_access: prefs_snapshot.exit_node_allow_lan_access,
                exit_node_allow_host_lan: prefs_snapshot.exit_node_allow_host_lan,
                relay_server_port: relay_ports.first().copied(),
                relay_server_ports: relay_ports,
                path_policy: prefs_snapshot
                    .path_policy
                    .clone()
                    .unwrap_or_else(|| "auto".to_string()),
                relay_cost_permille: prefs_snapshot.relay_cost_permille,
                allow_private_relay_addrs: prefs_snapshot.allow_private_relay_addrs,
                port_hop_interval_secs: prefs_snapshot.port_hop_interval_secs,
                udp_fec: prefs_snapshot
                    .udp_fec
                    .clone()
                    .unwrap_or_else(|| "auto".to_string()),
                route_policy: prefs_snapshot.route_policy,
            });
        };
        (
            running.device.query_handle(),
            running.control_url.clone(),
            running.tun_name.clone(),
            running.tun_mtu,
            running.accept_routes,
            running.accept_dns,
            running.snat_subnet_routes,
            running
                .advertise_routes
                .iter()
                .map(ToString::to_string)
                .collect(),
            running.advertise_exit_node,
            running.exit_node.clone(),
            running.exit_node_allow_lan_access,
            running.exit_node_allow_host_lan,
        )
    };

    let st = qh
        .status()
        .await
        .map_err(|e| format!("query device status: {e}"))?;
    let nc = qh.netcheck().await.ok();
    let reflexive = qh
        .reflexive_addrs()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.to_string())
        .collect();

    let relay_ports = prefs_snapshot.effective_relay_server_ports();
    Ok(StatusPayload {
        backend_state: format!("{:?}", qh.device_state()),
        control_url,
        tun_name,
        tun_mtu,
        self_node: st.self_node.as_ref().map(map_status_node),
        peers: st.peers.iter().map(map_status_node).collect(),
        magic_dns_suffix: st.magic_dns_suffix,
        preferred_derp: nc.and_then(|r| r.preferred_derp),
        reflexive_addrs: reflexive,
        acl_drops: qh.acl_drops(),
        health: st.health,
        accept_routes,
        accept_dns,
        snat_subnet_routes,
        advertise_routes,
        advertise_exit_node,
        exit_node,
        active_exit_node_id: qh.active_exit_node().map(|id| id.0),
        exit_node_allow_lan_access,
        exit_node_allow_host_lan,
        relay_server_port: relay_ports.first().copied(),
        relay_server_ports: relay_ports,
        path_policy: prefs_snapshot
            .path_policy
            .unwrap_or_else(|| "auto".to_string()),
        relay_cost_permille: prefs_snapshot.relay_cost_permille,
        allow_private_relay_addrs: prefs_snapshot.allow_private_relay_addrs,
        port_hop_interval_secs: prefs_snapshot.port_hop_interval_secs,
        udp_fec: prefs_snapshot.udp_fec.unwrap_or_else(|| "auto".to_string()),
        route_policy: prefs_snapshot.route_policy,
    })
}

pub(super) fn map_status_node(node: &keelscale_engine::StatusNode) -> StatusNodePayload {
    StatusNodePayload {
        id: node.stable_id.0.clone(),
        dns_name: node.display_name.clone(),
        tailscale_ips: node
            .tailscale_ips
            .iter()
            .filter(|ip| !ip.is_unspecified())
            .map(ToString::to_string)
            .collect(),
        online: node.online,
        cur_addr: node.cur_addr.map(|a| a.to_string()),
        relay: node.relay.clone(),
        peer_relay: node.peer_relay.clone(),
        peer_relay_name: node.peer_relay_name.clone(),
        path_rtt_ms: node.path_rtt_ms,
        path_loss_pct: node.path_loss_pct,
        allowed_routes: node
            .allowed_routes
            .iter()
            .map(ToString::to_string)
            .collect(),
        is_exit_node: node.is_exit_node,
        expired: node.expired,
    }
}

pub(super) fn parse_relay_static_endpoints_arg(raw: &[String]) -> Result<Vec<SocketAddr>, String> {
    const MAX_ENDPOINTS: usize = 16;
    let mut out = Vec::new();
    for item in raw {
        let tok = item.trim();
        if tok.is_empty() || tok.eq_ignore_ascii_case("none") || tok.eq_ignore_ascii_case("off") {
            continue;
        }
        let sa: SocketAddr = tok
            .parse()
            .map_err(|e| format!("invalid --relay-server-static-endpoints entry '{tok}': {e}"))?;
        let canon = SocketAddr::new(sa.ip().to_canonical(), sa.port());
        if canon.port() == 0 {
            return Err(format!(
                "invalid --relay-server-static-endpoints entry '{tok}': port must be non-zero"
            ));
        }
        let bad = match canon.ip() {
            IpAddr::V4(v4) => {
                v4.is_unspecified()
                    || v4.is_loopback()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_link_local()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
            }
            IpAddr::V6(v6) => {
                let seg = v6.segments();
                v6.is_unspecified()
                    || v6.is_loopback()
                    || v6.is_multicast()
                    || (seg[0] & 0xffc0) == 0xfe80
                    || (seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0)
            }
        };
        if bad {
            return Err(format!(
                "invalid --relay-server-static-endpoints entry '{tok}': non-routable or tailnet overlay address"
            ));
        }
        if !out.contains(&canon) {
            if out.len() >= MAX_ENDPOINTS {
                return Err(format!(
                    "--relay-server-static-endpoints exceeds maximum of {MAX_ENDPOINTS} endpoints"
                ));
            }
            out.push(canon);
        }
    }
    Ok(out)
}

pub(super) fn parse_path_policy_arg(raw: &str) -> Result<keelscale_engine::PathPolicy, String> {
    raw.parse::<keelscale_engine::PathPolicy>()
}

pub(super) fn parse_udp_fec_arg(raw: &str) -> Result<keelscale_engine::FecMode, String> {
    raw.parse::<keelscale_engine::FecMode>()
        .map_err(|_| "invalid --udp-fec value; expected off, auto, or on".to_string())
}

pub(super) fn validate_relay_cost_permille(val: u32) -> Result<u32, String> {
    if (100..=10_000).contains(&val) {
        Ok(val)
    } else {
        Err(format!(
            "invalid --relay-cost '{val}': expected permille in 100..=10000 (1000 = 1.00x)"
        ))
    }
}

pub(super) fn validate_port_hop_interval_ipc(val: Option<u64>) -> Result<Option<u64>, String> {
    const MIN_SECS: u64 = 30;
    const MAX_SECS: u64 = 86_400 * 365;
    match val {
        None => Ok(None),
        Some(0) => Ok(Some(0)),
        Some(secs) if (MIN_SECS..=MAX_SECS).contains(&secs) => Ok(Some(secs)),
        Some(secs) => Err(format!(
            "invalid --port-hop-interval '{secs}': expected 0 (off) or an integer in {MIN_SECS}..={MAX_SECS} seconds"
        )),
    }
}

pub(super) fn parse_validated_control_url(raw: &str) -> Result<url::Url, String> {
    let parsed = raw.trim().parse::<url::Url>().map_err(|e| e.to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || parsed.path() != "/"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(
            "expected origin http:// or https:// URL with host and no subpath, credentials, query, or fragment"
                .to_string(),
        );
    }
    Ok(parsed)
}

pub(super) fn same_control_url(a: &str, b: &str) -> bool {
    match (a.trim().parse::<url::Url>(), b.trim().parse::<url::Url>()) {
        (Ok(ua), Ok(ub)) => ua == ub,
        _ => a.trim() == b.trim(),
    }
}

pub(super) fn parse_advertise_tags_arg(raw_tags: &[String]) -> Result<Vec<String>, String> {
    let trimmed: Vec<&str> = raw_tags
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if trimmed.len() == 1 && trimmed[0].eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for tag in trimmed {
        let Some(name) = tag.strip_prefix("tag:") else {
            return Err(format!(
                "invalid --advertise-tags entry '{tag}': tags must start with 'tag:'"
            ));
        };
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return Err(format!(
                "invalid --advertise-tags entry '{tag}': tag name must not be empty"
            ));
        };
        if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!(
                "invalid --advertise-tags entry '{tag}': tag name must start with an ASCII letter and contain only ASCII letters, digits, or '-'"
            ));
        }
        if !out.iter().any(|existing| existing == tag) {
            out.push(tag.to_string());
        }
    }
    Ok(out)
}

pub(super) fn parse_advertise_routes_arg(
    raw_routes: &[String],
) -> Result<(Vec<ipnet::IpNet>, bool), String> {
    let trimmed: Vec<&str> = raw_routes
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if trimmed.len() == 1 && trimmed[0].eq_ignore_ascii_case("none") {
        return Ok((Vec::new(), false));
    }
    let mut nets = Vec::new();
    let mut exit = false;
    for entry in trimmed {
        let net: ipnet::IpNet = entry
            .parse()
            .map_err(|e| format!("invalid --advertise-routes CIDR '{entry}': {e}"))?;
        if net.prefix_len() == 0 {
            exit = true;
        } else if net.prefix_len() == 1 {
            return Err(format!(
                "invalid --advertise-routes CIDR '{entry}': use --advertise-exit-node instead of split-default /1 route"
            ));
        } else if ts_control::is_forbidden_non_exit_prefix(&net) {
            return Err(format!(
                "invalid --advertise-routes CIDR '{entry}': overlaps reserved/host-local address space"
            ));
        } else {
            nets.push(net.trunc());
        }
    }
    Ok((nets, exit))
}

pub(super) async fn handle_debug_port_hop(ctx: &Arc<DaemonCtx>) -> Result<PortHopPayload, String> {
    let guard = ctx.device.read().await;
    let running = guard
        .as_ref()
        .ok_or_else(|| "device is stopped; run `keel up` first".to_string())?;
    match running
        .device
        .hop_ephemeral_port()
        .await
        .map_err(|e| format!("ephemeral port hop failed: {e}"))?
    {
        Some((old_port, new_port)) => Ok(PortHopPayload {
            hopped: true,
            old_port: Some(old_port),
            new_port: Some(new_port),
            current_port: Some(new_port),
            reason: None,
        }),
        None => {
            let (current_port, allowed, only_tcp_443) = running
                .device
                .underlay_port_hop_state()
                .await
                .unwrap_or((None, false, false));
            let reason =
                port_hop_unavailable_reason(current_port, allowed, only_tcp_443, ctx.args.wg_port);
            Ok(PortHopPayload {
                hopped: false,
                old_port: None,
                new_port: None,
                current_port,
                reason: Some(reason),
            })
        }
    }
}

/// Explains why `keel debug port-hop` did not hop, from the `(current_port, allowed, only_tcp_443)`
/// tuple of `underlay_port_hop_state`.
fn port_hop_unavailable_reason(
    current_port: Option<u16>,
    allowed: bool,
    only_tcp_443: bool,
    wg_port: u16,
) -> String {
    // `current_port.is_none()` precedes `!allowed`: `PortHopState` reports `allowed = false` when
    // no UDP socket exists at all (DERP-only), which must not be misreported as a pinned port.
    if only_tcp_443 {
        "only-tcp-443 mode is active".to_string()
    } else if current_port.is_none() {
        "underlay UDP socket is unbound (DERP-only mode)".to_string()
    } else if !allowed {
        format!(
            "fixed UDP listen port {wg_port} is pinned (omit --port or pass --port 0 to enable ephemeral port hopping)"
        )
    } else {
        "ephemeral port hopping returned no distinct port".to_string()
    }
}

pub(super) fn parse_whois_socket_addr(target: &str) -> Result<SocketAddr, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("invalid whois target '': expected <IP> or <IP:PORT>".to_string());
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Ok(SocketAddr::new(sa.ip().to_canonical(), sa.port()));
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip.to_canonical(), 0));
    }
    Err(format!(
        "invalid whois target '{target}': expected <IP> or <IP:PORT>"
    ))
}

pub(super) async fn handle_whois(
    ctx: &Arc<DaemonCtx>,
    target: &str,
) -> Result<WhoIsPayload, String> {
    let sock_addr = parse_whois_socket_addr(target)?;
    let qh = {
        let guard = ctx.device.read().await;
        guard
            .as_ref()
            .ok_or_else(|| "device is stopped; run `keel up` first".to_string())?
            .device
            .query_handle()
    };

    let lookup = qh
        .whois_or_self(sock_addr)
        .await
        .map_err(|e| format!("whois lookup failed: {e}"))?;

    let Some((whois, is_self)) = lookup else {
        if let Ok(st) = qh.status().await
            && let Some(router) = st.peers.iter().find(|p| {
                p.allowed_routes
                    .iter()
                    .any(|net| net.prefix_len() > 1 && net.contains(&sock_addr.ip()))
            })
        {
            return Err(format!(
                "IP {} has no owning tailnet node (subnet routed via peer '{}' ({}))",
                sock_addr.ip(),
                router.display_name,
                router.stable_id.0
            ));
        }
        return Err(format!(
            "IP {} is not owned by any node in the tailnet",
            sock_addr.ip()
        ));
    };

    let status_node = keelscale_engine::StatusNode::from_node(&whois.node);
    let tailscale_ips = status_node
        .tailscale_ips
        .into_iter()
        .filter(|ip| !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .collect();

    Ok(WhoIsPayload {
        node_id: whois.node.stable_id.0.clone(),
        name: whois
            .node
            .fqdn_opt(false)
            .unwrap_or_else(|| whois.node.hostname.clone()),
        tailscale_ips,
        tags: whois.node.tags,
        is_self,
        user_profile: whois.user_profile.map(|u| WhoIsUserPayload {
            id: u.id,
            login_name: u.login_name,
            display_name: u.display_name,
            groups: u.groups,
        }),
        capabilities: whois
            .capabilities
            .into_iter()
            .map(|(name, values)| WhoIsCapPayload { name, values })
            .collect(),
        cap_map: whois
            .cap_map
            .into_iter()
            .map(|(name, values)| WhoIsCapPayload { name, values })
            .collect(),
    })
}

pub(super) async fn handle_acl_drops(
    ctx: &Arc<DaemonCtx>,
    clear: bool,
) -> Result<AclDropsPayload, String> {
    let guard = ctx.device.read().await;
    let running = guard
        .as_ref()
        .ok_or_else(|| "device is stopped; run `keel up` first".to_string())?;

    let total_drops = running.device.acl_drops();
    let entries: Vec<AclDropEntryPayload> = running
        .device
        .acl_drop_log(clear)
        .into_iter()
        .map(|rec| AclDropEntryPayload {
            seq: rec.seq,
            timestamp_ms: rec.timestamp_ms,
            peer_id: rec.peer_id.0,
            src: rec.src.to_string(),
            dst: rec.dst.to_string(),
            ip_proto: rec.ip_proto,
            shields_up: rec.shields_up,
        })
        .collect();

    Ok(AclDropsPayload {
        total_drops,
        retained: entries.len(),
        capacity: ACL_DROP_RING_CAPACITY,
        cleared: clear,
        entries,
    })
}

pub(super) async fn build_netcheck(
    ctx: &Arc<DaemonCtx>,
    refresh: bool,
) -> Result<NetcheckPayload, String> {
    let qh = {
        let guard = ctx.device.read().await;
        guard
            .as_ref()
            .ok_or_else(|| "device is stopped; run `keel up` first".to_string())?
            .device
            .query_handle()
    };

    let mut report = if refresh {
        qh.netcheck_now()
            .await
            .map_err(|e| format!("run netcheck: {e}"))?
    } else {
        qh.netcheck()
            .await
            .map_err(|e| format!("read cached netcheck: {e}"))?
    };

    let reflexive_addrs = qh
        .reflexive_addrs()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.to_string())
        .collect();

    if report.region_latencies.is_empty() && !refresh {
        report = qh.netcheck_now().await.unwrap_or(report);
    }

    Ok(NetcheckPayload {
        preferred_derp: report.preferred_derp,
        region_latencies: report
            .region_latencies
            .into_iter()
            .map(|r| RegionLatencyPayload {
                region_id: r.region_id,
                latency_ms: r.latency.as_secs_f64() * 1000.0,
            })
            .collect(),
        reflexive_addrs,
    })
}

fn find_ping_binary() -> Option<&'static Path> {
    ["/bin/ping", "/usr/bin/ping", "/sbin/ping"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn find_ping6_binary() -> Option<&'static Path> {
    [
        "/sbin/ping6",
        "/usr/sbin/ping6",
        "/bin/ping6",
        "/usr/bin/ping6",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| p.is_file())
}

fn find_icmp_ping_binary(peer_ip: IpAddr) -> Option<&'static Path> {
    #[cfg(target_os = "macos")]
    {
        if peer_ip.is_ipv6() {
            find_ping6_binary()
        } else {
            find_ping_binary()
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        if peer_ip.is_ipv6() {
            find_ping6_binary().or_else(find_ping_binary)
        } else {
            find_ping_binary()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
    {
        let _ = peer_ip;
        find_ping_binary()
    }
}

async fn snapshot_peer_path(
    qh: &keelscale_engine::DeviceQueryHandle,
    peer_stable_id: &ts_control::StableNodeId,
) -> Option<(Option<SocketAddr>, Option<String>, Option<String>, Option<String>)> {
    qh.status().await.ok().and_then(|st| {
        st.peers.iter().find(|p| &p.stable_id == peer_stable_id).map(|p| {
            (
                p.cur_addr,
                p.peer_relay.clone(),
                p.peer_relay_name.clone(),
                p.relay.clone(),
            )
        })
    })
}

/// Classify a successful OS TUN ICMP ping fallback from the peer's live `(cur_addr, peer_relay, peer_relay_name, relay)` snapshot.
pub(super) fn classify_icmp_ping_path(
    cur_addr: Option<SocketAddr>,
    peer_relay: Option<String>,
    peer_relay_name: Option<String>,
    relay: Option<String>,
) -> (Option<String>, Option<String>, Option<String>, &'static str) {
    if let Some(addr) = cur_addr {
        return (Some(addr.to_string()), None, None, "icmp");
    }
    let trim_non_empty = |opt: Option<String>| -> Option<String> {
        let s = opt?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed.len() == s.len() {
            Some(s)
        } else {
            Some(trimmed.to_owned())
        }
    };
    match trim_non_empty(peer_relay_name).or_else(|| trim_non_empty(peer_relay)) {
        Some(pr) => (None, Some(pr), None, "peer-relay+icmp"),
        None => (None, None, relay, "derp+icmp"),
    }
}

/// Format the active path summary (`direct=<addr>`, `peer-relay=<hub|ep>`, or `relay=<code>`) for ping timeout errors.
pub(super) fn format_ping_timeout_path(
    cur_addr: Option<SocketAddr>,
    peer_relay: Option<&str>,
    peer_relay_name: Option<&str>,
    relay: Option<&str>,
) -> String {
    let effective_pr = peer_relay_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .or_else(|| peer_relay.map(str::trim).filter(|pr| !pr.is_empty()));
    match (cur_addr, effective_pr) {
        (Some(addr), _) => format!("direct={addr}"),
        (None, Some(pr)) => format!("peer-relay={pr}"),
        (None, None) => format!("relay={}", relay.unwrap_or("unknown")),
    }
}

pub(super) async fn handle_ping_once(
    ctx: &Arc<DaemonCtx>,
    target: &str,
    timeout: Duration,
    direct_only: bool,
) -> Result<PingPayload, String> {
    let timeout = timeout.clamp(Duration::from_millis(500), Duration::from_secs(15));
    let ping_start = Instant::now();

    let (qh, tun_if) = {
        let guard = ctx.device.read().await;
        let running = guard
            .as_ref()
            .ok_or_else(|| "device is stopped; run `keel up` first".to_string())?;
        (
            running.device.query_handle(),
            ctx.args.tun_name.as_ref().map(|_| running.tun_name.clone()),
        )
    };

    let status = qh
        .status()
        .await
        .map_err(|e| format!("read peer list: {e}"))?;

    let (peer_ip, peer) = find_peer_for_target(&status.peers, target)?;
    let peer_stable_id = peer.stable_id.clone();
    let peer_name = peer.display_name.clone();
    let mut cur_addr = peer.cur_addr;
    let mut peer_relay = peer.peer_relay.clone();
    let mut peer_relay_name = peer.peer_relay_name.clone();
    let mut relay_code = peer.relay.clone();

    let icmp_bin = if direct_only {
        None
    } else {
        tun_if.as_ref().and_then(|_| find_icmp_ping_binary(peer_ip))
    };
    let disco_budget = if icmp_bin.is_some() {
        timeout.min(Duration::from_millis(1500))
    } else {
        timeout
    };
    if direct_only {
        match qh.ping_disco(peer_ip, disco_budget).await {
            Ok(Some((addr, rtt))) => {
                return Ok(PingPayload {
                    target_ip: peer_ip.to_string(),
                    target_name: peer_name,
                    direct: Some(addr.to_string()),
                    relay: None,
                    peer_relay: None,
                    rtt_ms: rtt.as_secs_f64() * 1000.0,
                    method: "disco".to_string(),
                });
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(error = %err, peer = %peer_ip, "direct-only disco ping failed");
            }
        }
    } else {
        match qh.ping_active_disco(peer_ip, disco_budget, false).await {
            Ok(Some((keelscale_engine::ActiveDiscoPingResult::Direct(addr), rtt))) => {
                return Ok(PingPayload {
                    target_ip: peer_ip.to_string(),
                    target_name: peer_name,
                    direct: Some(addr.to_string()),
                    relay: None,
                    peer_relay: None,
                    rtt_ms: rtt.as_secs_f64() * 1000.0,
                    method: "disco".to_string(),
                });
            }
            Ok(Some((
                keelscale_engine::ActiveDiscoPingResult::PeerRelay { relay_name, .. },
                rtt,
            ))) => {
                return Ok(PingPayload {
                    target_ip: peer_ip.to_string(),
                    target_name: peer_name,
                    direct: None,
                    relay: None,
                    peer_relay: Some(relay_name),
                    rtt_ms: rtt.as_secs_f64() * 1000.0,
                    method: "disco-relay".to_string(),
                });
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(error = %err, peer = %peer_ip, "active disco ping failed; trying ICMP fallback");
            }
        }
    }

    if let (Some(tun_name), Some(ping_bin)) = (tun_if.as_ref(), icmp_bin) {
        let remaining = timeout
            .saturating_sub(ping_start.elapsed())
            .max(Duration::from_secs(1));
        let mut cmd = tokio::process::Command::new(ping_bin);
        cmd.args(["-n", "-c", "1"]);
        #[cfg(target_os = "linux")]
        {
            if peer_ip.is_ipv6() {
                cmd.arg("-6");
            }
            let secs = remaining.as_secs().max(1);
            cmd.args(["-W", &secs.to_string(), "-I", tun_name]);
        }
        #[cfg(target_os = "macos")]
        {
            let _ = tun_name;
            if !peer_ip.is_ipv6() {
                let millis = remaining.as_millis().max(500);
                cmd.args(["-W", &millis.to_string()]);
            }
        }
        #[cfg(target_os = "freebsd")]
        {
            let _ = tun_name;
            let is_ping6 = ping_bin
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "ping6");
            if peer_ip.is_ipv6() && !is_ping6 {
                cmd.arg("-6");
            }
            let millis = remaining.as_millis().max(500);
            cmd.args(["-W", &millis.to_string()]);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
        {
            let _ = tun_name;
            if peer_ip.is_ipv6() {
                cmd.arg("-6");
            }
            let secs = remaining.as_secs().max(1);
            cmd.args(["-W", &secs.to_string()]);
        }
        cmd.arg("--")
            .arg(peer_ip.to_string())
            .env_remove("KEEL_AUTHKEY")
            .env_remove("TS_AUTHKEY")
            .kill_on_drop(true);

        let t0 = Instant::now();
        let output_res =
            tokio::time::timeout(remaining + Duration::from_secs(1), cmd.output()).await;
        if let Some((fresh_cur_addr, fresh_peer_relay, fresh_peer_relay_name, fresh_relay)) =
            snapshot_peer_path(&qh, &peer_stable_id).await
        {
            cur_addr = fresh_cur_addr;
            peer_relay = fresh_peer_relay;
            peer_relay_name = fresh_peer_relay_name;
            relay_code = fresh_relay;
        }
        if let Ok(Ok(output)) = output_res {
            let elapsed = t0.elapsed();
            if output.status.success() {
                let parsed_ms = parse_icmp_ping_ms(&String::from_utf8_lossy(&output.stdout))
                    .unwrap_or(elapsed.as_secs_f64() * 1000.0);
                let (direct, peer_relay, relay, method) = classify_icmp_ping_path(
                    cur_addr,
                    peer_relay,
                    peer_relay_name,
                    relay_code,
                );
                return Ok(PingPayload {
                    target_ip: peer_ip.to_string(),
                    target_name: peer_name,
                    direct,
                    relay,
                    peer_relay,
                    rtt_ms: parsed_ms,
                    method: method.to_string(),
                });
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::debug!(
                status = %output.status,
                stderr = %stderr.trim(),
                peer = %peer_ip,
                "ICMP ping fallback exited non-zero"
            );
        }
    } else if let Some((fresh_cur_addr, fresh_peer_relay, fresh_peer_relay_name, fresh_relay)) =
        snapshot_peer_path(&qh, &peer_stable_id).await
    {
        cur_addr = fresh_cur_addr;
        peer_relay = fresh_peer_relay;
        peer_relay_name = fresh_peer_relay_name;
        relay_code = fresh_relay;
    }

    Err(format!(
        "timed out waiting for pong from {} ({}) [{}]",
        peer_name,
        peer_ip,
        format_ping_timeout_path(
            cur_addr,
            peer_relay.as_deref(),
            peer_relay_name.as_deref(),
            relay_code.as_deref()
        )
    ))
}

pub(super) async fn handle_verify_peer_key(
    ctx: &Arc<DaemonCtx>,
    key: ts_keys::NodePublicKey,
) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        let qh = {
            let guard = ctx.device.read().await;
            let running = guard.as_ref()?;
            Some(running.device.query_handle())
        }?;
        Some(qh.verify_peer_key(key).await)
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

fn find_peer_for_target<'a>(
    peers: &'a [keelscale_engine::StatusNode],
    target: &str,
) -> Result<(IpAddr, &'a keelscale_engine::StatusNode), String> {
    let trimmed = target.trim().trim_end_matches('.');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if let Some(peer) = peers.iter().find(|p| p.tailscale_ips.contains(&ip)) {
            return Ok((ip, peer));
        }
        if let Some(peer) = peers.iter().find(|p| {
            p.allowed_routes
                .iter()
                .any(|net| net.prefix_len() > 1 && net.contains(&ip))
        }) {
            return Ok((ip, peer));
        }
        return Err(format!(
            "IP {ip} does not belong to any tailnet peer or advertised subnet route"
        ));
    }

    let needle = trimmed.to_ascii_lowercase();
    for peer in peers {
        let fqdn = peer.display_name.trim_end_matches('.').to_ascii_lowercase();
        let short = fqdn.split('.').next().unwrap_or(&fqdn);
        if fqdn == needle || short == needle {
            let ip = peer
                .tailscale_ips
                .iter()
                .find(|ip| ip.is_ipv4())
                .or_else(|| peer.tailscale_ips.first())
                .copied()
                .ok_or_else(|| format!("peer '{}' has no tailnet IP", peer.display_name))?;
            return Ok((ip, peer));
        }
    }

    Err(format!("unknown tailnet peer or IP: {target}"))
}

#[cfg(test)]
pub(super) fn resolve_peer_target(
    peers: &[keelscale_engine::StatusNode],
    target: &str,
) -> Result<(IpAddr, String, Option<String>), String> {
    let (ip, peer) = find_peer_for_target(peers, target)?;
    Ok((ip, peer.display_name.clone(), peer.relay.clone()))
}

fn parse_icmp_ping_ms(stdout: &str) -> Option<f64> {
    let idx = stdout.find("time=")?;
    let rest = &stdout[idx + 5..];
    let num = rest
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .next()?;
    num.parse::<f64>().ok()
}

fn is_probed_direct_leg_ready(diag: &ts_magicsock::PeerPathDiag) -> bool {
    diag.direct_candidates.iter().any(|c| {
        c.is_best_trusted && !c.is_degraded && !c.mtu_blackhole && c.sample_count >= 1
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbedSplitRttAction {
    Clear,
    Preserve {
        first_hop_ms: Option<u64>,
        two_hop_ms: Option<u64>,
    },
    ReprobeWinningRelay,
}

fn decide_probed_split_rtt_action(
    saved_vni: Option<u32>,
    saved_hop1: Option<u64>,
    saved_hop2: Option<u64>,
    final_leg: Option<keelscale_engine::SelectedUdpLeg>,
) -> ProbedSplitRttAction {
    match final_leg {
        Some(keelscale_engine::SelectedUdpLeg::PeerRelay { vni: final_vni, .. }) => {
            if saved_hop2.is_none() || saved_vni != Some(final_vni) {
                ProbedSplitRttAction::ReprobeWinningRelay
            } else {
                ProbedSplitRttAction::Preserve {
                    first_hop_ms: saved_hop1,
                    two_hop_ms: saved_hop2,
                }
            }
        }
        _ => ProbedSplitRttAction::Clear,
    }
}

pub(super) async fn handle_path_diag(
    ctx: &Arc<DaemonCtx>,
    target: &str,
    probe: bool,
) -> Result<PathDiagPayload, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("target peer hostname, node ID, or tailnet IP is required".to_string());
    }
    let qh = {
        let guard = ctx.device.read().await;
        let Some(ref running) = *guard else {
            return Err("keelscaled is stopped; run `keel up` first".to_string());
        };
        running.device.query_handle()
    };

    let mut report = qh.inspect_peer_path(trimmed.to_string(), probe).await?;
    if probe {
        let saved_hop1 = report.active_relay_first_hop_rtt_ms;
        let saved_hop2 = report.active_relay_two_hop_rtt_ms;
        let saved_vni = match report.diag.as_ref().and_then(|d| d.selected_leg) {
            Some(keelscale_engine::SelectedUdpLeg::PeerRelay { vni, .. }) => Some(vni),
            _ => None,
        };
        let already_settled = report.diag.as_ref().is_some_and(|diag| match diag.selected_leg {
            Some(keelscale_engine::SelectedUdpLeg::Direct { .. }) => {
                is_probed_direct_leg_ready(diag)
            }
            Some(keelscale_engine::SelectedUdpLeg::PeerRelay { .. }) => {
                let trusted_slots = diag.relay_slots.iter().filter(|s| s.trusted).count();
                let total_slots = diag.relay_slots.len();
                saved_hop2.is_some()
                    && ((total_slots <= 1 && trusted_slots >= 1) || trusted_slots >= 2)
            }
            None => false,
        });
        if !already_settled {
            let deadline = Instant::now() + Duration::from_millis(4400);
            let mut relay_first_seen: Option<Instant> = None;
            while Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(200)).await;
                report = qh.inspect_peer_path(trimmed.to_string(), false).await?;
                let Some(ref diag) = report.diag else {
                    break;
                };
                match diag.selected_leg {
                    Some(keelscale_engine::SelectedUdpLeg::Direct { .. }) => {
                        if is_probed_direct_leg_ready(diag) {
                            break;
                        }
                    }
                    Some(keelscale_engine::SelectedUdpLeg::PeerRelay { .. }) => {
                        let first = *relay_first_seen.get_or_insert_with(Instant::now);
                        let trusted_slots = diag.relay_slots.iter().filter(|s| s.trusted).count();
                        let total_slots = diag.relay_slots.len();
                        if (total_slots <= 1 && trusted_slots >= 1)
                            || trusted_slots >= 2
                            || first.elapsed() >= Duration::from_millis(900)
                        {
                            break;
                        }
                    }
                    None => {}
                }
            }
            let final_leg = report.diag.as_ref().and_then(|d| d.selected_leg);
            match decide_probed_split_rtt_action(saved_vni, saved_hop1, saved_hop2, final_leg) {
                ProbedSplitRttAction::ReprobeWinningRelay => {
                    if let Ok(measured) = qh.inspect_peer_path(trimmed.to_string(), true).await {
                        report = measured;
                    }
                }
                ProbedSplitRttAction::Preserve {
                    first_hop_ms,
                    two_hop_ms,
                } => {
                    report.active_relay_first_hop_rtt_ms =
                        report.active_relay_first_hop_rtt_ms.or(first_hop_ms);
                    report.active_relay_two_hop_rtt_ms =
                        report.active_relay_two_hop_rtt_ms.or(two_hop_ms);
                }
                ProbedSplitRttAction::Clear => {
                    report.active_relay_first_hop_rtt_ms = None;
                    report.active_relay_two_hop_rtt_ms = None;
                }
            }
        }
    }

    let st = qh.status().await.ok();
    let peer_derp_code = st.and_then(|s| {
        s.peers
            .into_iter()
            .find(|p| p.stable_id.0 == report.node_id)
            .and_then(|p| p.relay)
    });
    let peer_derp_latency_ms = match (report.peer_derp_region, qh.netcheck().await.ok()) {
        (Some(rid), Some(nc)) => nc
            .region_latencies
            .iter()
            .find(|r| r.region_id == rid)
            .map(|r| r.latency.as_secs_f64() * 1000.0),
        _ => None,
    };

    let map_server_info = |disco: &ts_keys::DiscoPublicKey| -> (String, Option<u32>) {
        report
            .relay_server_names
            .iter()
            .find(|(d, _, _)| d == disco)
            .map(|(_, name, reg)| (name.clone(), *reg))
            .unwrap_or_else(|| (disco.to_string(), None))
    };

    let candidate_relays = report
        .candidate_relays
        .into_iter()
        .map(|c| RelayCandidatePayload {
            rank: c.rank,
            in_initial_race: c.in_initial_race,
            node_id: c.node_id,
            hostname: c.hostname,
            derp_region: c.derp_region,
            first_hop_source: c.first_hop_source.to_string(),
            first_hop_score_ms: c.first_hop_score_ms,
            status: c.status.to_string(),
        })
        .collect();

    let Some(diag) = report.diag else {
        return Ok(PathDiagPayload {
            node_id: report.node_id,
            hostname: report.hostname,
            dns_name: report.dns_name,
            tailscale_ips: report
                .tailscale_ips
                .into_iter()
                .map(|ip| ip.to_string())
                .collect(),
            online: report.online,
            peer_derp_region: report.peer_derp_region,
            peer_derp_code: peer_derp_code.clone(),
            peer_derp_latency_ms,
            path_policy: "auto".to_string(),
            effective_relay_cost_permille: 1150,
            relay_hop_overhead_ms: 5,
            allow_private_relay_addrs: false,
            only_tcp_443: true,
            session_active: false,
            active_duration_ms: None,
            cold_start_grace_ms: 2500,
            wants_relay_standby: false,
            selected_transport: "derp".to_string(),
            selected_endpoint: peer_derp_code,
            selected_relay_server: None,
            selected_vni: None,
            selected_score_ms: None,
            decision_reason: "DERP-only mode (underlay UDP socket unavailable)".to_string(),
            remembered_direct_score_ms: None,
            direct_candidates: Vec::new(),
            relay_slots: Vec::new(),
            candidate_relays,
            active_relay_first_hop_rtt_ms: report.active_relay_first_hop_rtt_ms,
            active_relay_two_hop_rtt_ms: report.active_relay_two_hop_rtt_ms,
            mtu_probe_payload_bytes: report.mtu_probe_payload_bytes,
            local_underlay_port: report.local_underlay_port,
        });
    };

    let (selected_transport, selected_endpoint, selected_relay_server, selected_vni) =
        match diag.selected_leg {
            Some(keelscale_engine::SelectedUdpLeg::Direct { addr, .. }) => {
                ("direct".to_string(), Some(addr.to_string()), None, None)
            }
            Some(keelscale_engine::SelectedUdpLeg::PeerRelay { addr, vni }) => {
                let srv_name = diag
                    .relay_slots
                    .iter()
                    .find(|s| s.vni == vni)
                    .map(|s| map_server_info(&s.server_disco).0);
                (
                    "peer-relay".to_string(),
                    Some(addr.to_string()),
                    srv_name,
                    Some(vni),
                )
            }
            None => {
                let ep = peer_derp_code
                    .clone()
                    .or_else(|| report.peer_derp_region.map(|rid| format!("region-{rid}")));
                ("derp".to_string(), ep, None, None)
            }
        };

    let direct_candidates = diag
        .direct_candidates
        .into_iter()
        .map(|c| DirectCandPayload {
            addr: c.addr.to_string(),
            source: c.source.to_string(),
            local_ip: c.local_ip.map(|ip| ip.to_string()),
            is_best_trusted: c.is_best_trusted,
            last_rtt_ms: c
                .last_rtt
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            ewma_rtt_ms: c
                .ewma_rtt
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            loss_pct: c.loss_pct,
            sample_count: c.sample_count,
            effective_score_ms: c.effective_score_ms,
            is_degraded: c.is_degraded,
            gso_disabled: c.gso_disabled,
            mtu_verified: c.mtu_verified,
            mtu_blackhole: c.mtu_blackhole,
        })
        .collect();

    let relay_slots = diag
        .relay_slots
        .into_iter()
        .map(|s| {
            let (server_name, server_derp_region) = map_server_info(&s.server_disco);
            RelaySlotPayload {
                server_name,
                server_derp_region,
                vni: s.vni,
                lamport_id: s.lamport_id,
                state: s.state.to_string(),
                trusted: s.trusted,
                is_winner: s.is_winner,
                addr: s.addr.map(|a| a.to_string()),
                candidate_addrs: s
                    .candidate_addrs
                    .into_iter()
                    .map(|a| a.to_string())
                    .collect(),
                ewma_rtt_ms: s
                    .ewma_rtt
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                loss_pct: s.loss_pct,
                sample_count: s.sample_count,
                two_hop_raw_score_ms: s.two_hop_raw_score_ms,
                weighted_score_ms: s.weighted_score_ms,
                is_degraded: s.is_degraded,
                age_ms: s.age_ms,
            }
        })
        .collect();

    Ok(PathDiagPayload {
        node_id: report.node_id,
        hostname: report.hostname,
        dns_name: report.dns_name,
        tailscale_ips: report
            .tailscale_ips
            .into_iter()
            .map(|ip| ip.to_string())
            .collect(),
        online: report.online,
        peer_derp_region: report.peer_derp_region,
        peer_derp_code,
        peer_derp_latency_ms,
        path_policy: diag.path_policy.to_string(),
        effective_relay_cost_permille: diag.effective_relay_cost_permille,
        relay_hop_overhead_ms: diag.relay_hop_overhead_ms,
        allow_private_relay_addrs: diag.allow_private_relay_addrs,
        only_tcp_443: diag.only_tcp_443,
        session_active: diag.session_active,
        active_duration_ms: diag.active_duration_ms,
        cold_start_grace_ms: diag.cold_start_grace_ms,
        wants_relay_standby: diag.wants_relay_standby,
        selected_transport,
        selected_endpoint,
        selected_relay_server,
        selected_vni,
        selected_score_ms: diag.selected_score_ms,
        decision_reason: diag.decision_reason,
        remembered_direct_score_ms: diag.remembered_direct_score_ms,
        direct_candidates,
        relay_slots,
        candidate_relays,
        active_relay_first_hop_rtt_ms: report.active_relay_first_hop_rtt_ms,
        active_relay_two_hop_rtt_ms: report.active_relay_two_hop_rtt_ms,
        mtu_probe_payload_bytes: report.mtu_probe_payload_bytes,
        local_underlay_port: report.local_underlay_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use ts_magicsock::{DirectCandidateDiag, PathPolicy, PeerPathDiag, SelectedUdpLeg};

    #[test]
    fn is_probed_direct_leg_ready_waits_when_best_direct_is_mtu_blackholed() {
        let addr = "203.0.113.44:41641".parse().unwrap();
        let mut diag = PeerPathDiag {
            path_policy: PathPolicy::Auto,
            effective_relay_cost_permille: 1000,
            relay_hop_overhead_ms: 8,
            allow_private_relay_addrs: false,
            only_tcp_443: false,
            session_active: true,
            active_duration_ms: Some(1500),
            cold_start_grace_ms: 2500,
            wants_relay_standby: true,
            selected_leg: Some(SelectedUdpLeg::Direct {
                addr,
                local_ip: None,
                allow_gso: true,
            }),
            selected_score_ms: Some(5),
            decision_reason: "test".into(),
            remembered_direct_score_ms: Some(5),
            direct_candidates: vec![DirectCandidateDiag {
                addr,
                source: "netmap",
                local_ip: None,
                is_best_trusted: true,
                last_rtt: Some(Duration::from_millis(5)),
                ewma_rtt: Some(Duration::from_millis(5)),
                loss_pct: 0,
                sample_count: 4,
                effective_score_ms: Some(5),
                is_degraded: false,
                gso_disabled: false,
                mtu_verified: false,
                mtu_blackhole: true,
            }],
            relay_slots: Vec::new(),
        };
        assert!(
            !is_probed_direct_leg_ready(&diag),
            "keel path --probe must not stop early on an MTU-blackholed direct leg"
        );
        diag.direct_candidates[0].mtu_blackhole = false;
        assert!(is_probed_direct_leg_ready(&diag));
    }

    #[test]
    fn decide_probed_split_rtt_action_reprobes_on_top2_vni_switch_and_clears_non_relay() {
        let addr = "198.51.100.10:40000".parse().unwrap();
        // Same winning VNI with measured 2-hop RTT preserves initial SplitRTT.
        assert_eq!(
            decide_probed_split_rtt_action(
                Some(101),
                Some(15),
                Some(55),
                Some(SelectedUdpLeg::PeerRelay { addr, vni: 101 }),
            ),
            ProbedSplitRttAction::Preserve {
                first_hop_ms: Some(15),
                two_hop_ms: Some(55),
            }
        );

        // Top-2 race winner switch (`101 -> 202`) must re-probe winning VNI instead of keeping 101's RTTs.
        assert_eq!(
            decide_probed_split_rtt_action(
                Some(101),
                Some(15),
                Some(55),
                Some(SelectedUdpLeg::PeerRelay { addr, vni: 202 }),
            ),
            ProbedSplitRttAction::ReprobeWinningRelay
        );

        // Cold-wake relay (`saved_hop2 == None`) must also probe the newly confirmed relay leg.
        assert_eq!(
            decide_probed_split_rtt_action(
                None,
                None,
                None,
                Some(SelectedUdpLeg::PeerRelay { addr, vni: 202 }),
            ),
            ProbedSplitRttAction::ReprobeWinningRelay
        );

        // Settling on Direct or DERP must clear both SplitRTT fields.
        assert_eq!(
            decide_probed_split_rtt_action(
                Some(101),
                Some(15),
                Some(55),
                Some(SelectedUdpLeg::Direct {
                    addr,
                    local_ip: None,
                    allow_gso: true,
                }),
            ),
            ProbedSplitRttAction::Clear
        );
        assert_eq!(
            decide_probed_split_rtt_action(Some(101), Some(15), Some(55), None),
            ProbedSplitRttAction::Clear
        );
    }

    #[test]
    fn port_hop_unavailable_reason_reports_derp_only_before_pinned_port() {
        // `PortHopState` replies `(None, false, false)` when `DirectManager.sock` is `None`
        // (DERP-only): the unbound check must win over the `!allowed` pinned-port text.
        let derp_only = port_hop_unavailable_reason(None, false, false, 41641);
        assert_eq!(derp_only, "underlay UDP socket is unbound (DERP-only mode)");
        assert_eq!(
            port_hop_unavailable_reason(None, true, false, 0),
            "underlay UDP socket is unbound (DERP-only mode)"
        );
        // A bound, pinned socket still explains the pin.
        assert!(
            port_hop_unavailable_reason(Some(41641), false, false, 41641)
                .contains("fixed UDP listen port 41641 is pinned")
        );
        // `only-tcp-443` keeps top priority.
        assert_eq!(
            port_hop_unavailable_reason(None, false, true, 41641),
            "only-tcp-443 mode is active"
        );
        assert_eq!(
            port_hop_unavailable_reason(Some(50000), true, false, 0),
            "ephemeral port hopping returned no distinct port"
        );
    }

    #[test]
    fn build_daemon_prometheus_metrics_exports_split_route_metrics_without_pii() {
        use std::net::Ipv4Addr;
        use std::sync::atomic::AtomicBool;
        use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore, watch};

        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": { "clean-home": ["home-isp-pii", "block"] },
                "rules": [{ "name": "secret-rule", "when": "suffix('secret-split-pii.example.com')", "target": "group:clean-home" }],
                "default": "direct"
            }"#,
        )
        .unwrap();
        let rt = ts_split_route::SplitRouteRuntime::new(policy);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        rt.record_domain_ip(dst_ip, Some("api.secret-split-pii.example.com".into()), false);
        let flow = ts_split_route::FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
            dst_ip,
            src_port: 49152,
            dst_port: 443,
            proto: 6,
        };
        assert_eq!(
            rt.decide_flow(flow, Instant::now()),
            ts_split_route::SplitDecision::Block
        );
        // Pin a live non-blocking flow (`Direct`) as well, since `Block` flows are never pinned.
        let live_flow = ts_split_route::FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            src_port: 49153,
            dst_port: 443,
            proto: 6,
        };
        assert_eq!(
            rt.decide_flow(live_flow, Instant::now()),
            ts_split_route::SplitDecision::Direct
        );

        // Also populate an ECS domain cache entry with a synthetic domain to confirm zero PII leakage.
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["ecs-pii", "example", "cn"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 223, 5, 5, 5,
        ]);
        assert_eq!(rt.record_dns_response(&q, &resp).len(), 1);

        let (_tx, shutdown_rx) = watch::channel(false);
        let ctx = DaemonCtx {
            args: crate::daemon::DaemonArgs {
                state_dir: std::path::PathBuf::from("/tmp/keelscale-prom-unit"),
                socket_path: std::path::PathBuf::from("/tmp/keelscale-prom-unit.sock"),
                tun_name: None,
                tun_mtu: DEFAULT_TUN_MTU,
                wg_port: 0,
                wg_port_pinned: false,
                preferred_derp: None,
                metrics_listen: None,
                metrics_token_file: None,
                allow_insecure_metrics_http: false,
            },
            started_at: Instant::now(),
            state: std::sync::Mutex::new(crate::state::KeelState::default()),
            state_write_lock: Arc::new(AsyncMutex::new(())),
            device: RwLock::new(None),
            metrics_state: std::sync::RwLock::new(crate::daemon::DaemonMetricsState {
                prior_acl_drops: 0,
                live_handle: None,
            }),
            lifecycle_lock: AsyncMutex::new(()),
            starting: AtomicBool::new(false),
            auto_boot_cancelled: AtomicBool::new(false),
            env_auto_boot_active: AtomicBool::new(false),
            ipc_sem: Arc::new(Semaphore::new(4)),
            exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
            split_route: std::sync::RwLock::new(None),
            shutdown_rx,
        };

        let text = build_daemon_prometheus_metrics(&ctx);
        drop(rt);
        for (metric, kind) in [
            ("keelscaled_split_route_flows_active", "gauge"),
            ("keelscaled_split_route_fail_closed_drops_total", "counter"),
            ("keelscaled_split_route_ecs_cache_entries", "gauge"),
        ] {
            assert!(
                text.contains(&format!("# HELP {metric} ")),
                "missing HELP for {metric} in:\n{text}"
            );
            assert!(
                text.contains(&format!("# TYPE {metric} {kind}\n{metric} ")),
                "missing TYPE/sample for {metric} in:\n{text}"
            );
            let sample_line = text
                .lines()
                .find(|l| l.starts_with(&format!("{metric} ")))
                .unwrap_or_else(|| panic!("missing sample line for {metric}"));
            let val: u64 = sample_line
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            assert!(val >= 1, "expected {metric} >= 1, got {val}");
        }

        // Strict zero-PII check: no domain, peer name, group name, rule name, or IP from the policy/flow.
        for forbidden in [
            "secret-split-pii",
            "ecs-pii",
            "home-isp-pii",
            "clean-home",
            "secret-rule",
            "198.51.100.42",
            "100.64.0.9",
            "223.5.5.5",
        ] {
            assert!(
                !text.contains(forbidden),
                "PII token {forbidden:?} leaked into Prometheus output:\n{text}"
            );
        }
    }

    #[test]
    fn build_daemon_prometheus_metrics_exports_phase3_fec_and_tcp443_counters_without_pii() {
        use std::sync::atomic::AtomicBool;
        use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore, watch};

        let parity_before = ts_magicsock::fec_parity_tx_total();
        let recovered_before = ts_magicsock::fec_recovered_packets_total();

        // Exercise GF(256) FEC encode + 1-erasure recovery to verify live monotonic counter export.
        let mut enc = ts_magicsock::fec::FecEncoder::new(2, 1).unwrap();
        let mut wire_frames: Vec<Vec<u8>> = Vec::new();
        enc.encode(b"phase3-pii-payload-alpha", |pkt| {
            wire_frames.push(pkt.to_vec());
        })
        .unwrap();
        enc.encode(b"phase3-pii-payload-bravo", |pkt| {
            wire_frames.push(pkt.to_vec());
        })
        .unwrap();
        assert_eq!(wire_frames.len(), 3, "2+1 block must emit 2 data + 1 parity");

        // Drop shard 0; feed shard 1 and parity shard 2 so shard 0 is recovered via GF(256).
        let mut dec = ts_magicsock::fec::FecDecoder::new();
        let mut recovered = 0usize;
        dec.decode(&wire_frames[1], |meta, _| {
            if meta.recovered {
                recovered += 1;
            }
        })
        .unwrap();
        dec.decode(&wire_frames[2], |meta, payload| {
            if meta.recovered {
                recovered += 1;
                assert_eq!(payload, b"phase3-pii-payload-alpha");
            }
        })
        .unwrap();
        assert_eq!(recovered, 1);

        let (_tx, shutdown_rx) = watch::channel(false);
        let ctx = DaemonCtx {
            args: crate::daemon::DaemonArgs {
                state_dir: std::path::PathBuf::from("/tmp/keelscale-prom-phase3-unit"),
                socket_path: std::path::PathBuf::from("/tmp/keelscale-prom-phase3-unit.sock"),
                tun_name: None,
                tun_mtu: DEFAULT_TUN_MTU,
                wg_port: 0,
                wg_port_pinned: false,
                preferred_derp: None,
                metrics_listen: None,
                metrics_token_file: None,
                allow_insecure_metrics_http: false,
            },
            started_at: Instant::now(),
            state: std::sync::Mutex::new(crate::state::KeelState::default()),
            state_write_lock: Arc::new(AsyncMutex::new(())),
            device: RwLock::new(None),
            metrics_state: std::sync::RwLock::new(crate::daemon::DaemonMetricsState {
                prior_acl_drops: 0,
                live_handle: None,
            }),
            lifecycle_lock: AsyncMutex::new(()),
            starting: AtomicBool::new(false),
            auto_boot_cancelled: AtomicBool::new(false),
            env_auto_boot_active: AtomicBool::new(false),
            ipc_sem: Arc::new(Semaphore::new(4)),
            exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
            split_route: std::sync::RwLock::new(None),
            shutdown_rx,
        };

        let text = build_daemon_prometheus_metrics(&ctx);
        for metric in [
            "keelscaled_fec_recovered_packets_total",
            "keelscaled_fec_parity_tx_total",
            "keelscaled_tcp443_fast_fallbacks_total",
        ] {
            assert!(
                text.contains(&format!("# HELP {metric} ")),
                "missing HELP for {metric} in:\n{text}"
            );
            assert!(
                text.contains(&format!("# TYPE {metric} counter\n{metric} ")),
                "missing TYPE/sample for {metric} in:\n{text}"
            );
            // Zero labels: metric must not appear with `{...}` label sets.
            assert!(
                !text.contains(&format!("{metric}{{")),
                "unexpected labels on zero-PII counter {metric} in:\n{text}"
            );
        }

        let parse_sample = |name: &str| -> u64 {
            text.lines()
                .find(|l| l.starts_with(&format!("{name} ")))
                .unwrap_or_else(|| panic!("missing sample line for {name}"))
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap()
        };
        assert!(
            parse_sample("keelscaled_fec_parity_tx_total") > parity_before,
            "expected keelscaled_fec_parity_tx_total to advance"
        );
        assert!(
            parse_sample("keelscaled_fec_recovered_packets_total") > recovered_before,
            "expected keelscaled_fec_recovered_packets_total to advance"
        );
        let _tcp443_val = parse_sample("keelscaled_tcp443_fast_fallbacks_total");

        // Strict zero-PII check: payloads and test identifiers must never appear.
        for forbidden in ["phase3-pii-payload-alpha", "phase3-pii-payload-bravo"] {
            assert!(
                !text.contains(forbidden),
                "PII token {forbidden:?} leaked into Prometheus output:\n{text}"
            );
        }
    }
}
