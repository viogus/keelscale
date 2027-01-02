//! Multi-port `PeerRelay` specification parser (`--relay-server-ports`) and multi-socket pool
//! helpers for [`super::UdpRelayServer`].

use core::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;

use crate::{
    relay::MAX_RELAY_ADDR_PORTS,
    sock::{canonical_socket_addr, tune_socket_buffers_for_queues},
};

/// Parse a compact relay server port specification into a deduplicated, order-preserving list of
/// `1..=MAX_RELAY_ADDR_PORTS` (`8`) non-zero UDP ports (or empty `Ok(vec![])` when disabled).
///
/// Accepted forms:
/// - `"none"`, `"off"`, `"false"`, `"0"` -> `Ok(vec![])`
/// - single port: `"40000"` -> `Ok(vec![40000])`
/// - comma-separated list: `"443,8443,40000"` -> `Ok(vec![443, 8443, 40000])`
/// - inclusive range(s): `"40000-40002"` or `"443,8443,40000-40002"`
///
/// Rejects empty tokens (`""`, `"443,"`, `",443"`), reversed ranges (`"40005-40000"`), port `0`
/// inside multi-port or range specifications (`"443,0"`, `"0-443"`), and specifications expanding
/// to more than `MAX_RELAY_ADDR_PORTS` (`8`) unique ports.
pub fn parse_relay_ports_spec(spec: &str) -> Result<Vec<u16>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("invalid relay port specification '': expected port, list, range, or 'none'".into());
    }
    if trimmed == "0"
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("false")
    {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(MAX_RELAY_ADDR_PORTS);
    for raw_part in trimmed.split(',') {
        let tok = raw_part.trim();
        if tok.is_empty() {
            return Err(format!(
                "invalid relay port specification '{spec}': empty port token"
            ));
        }
        if let Some((start_raw, end_raw)) = tok.split_once('-') {
            let start_s = start_raw.trim();
            let end_s = end_raw.trim();
            if start_s.is_empty() || end_s.is_empty() || end_s.contains('-') {
                return Err(format!(
                    "invalid relay port range '{tok}' in '{spec}': expected START-END"
                ));
            }
            let start: u16 = start_s
                .parse()
                .map_err(|e| format!("invalid relay port '{start_s}' in '{spec}': {e}"))?;
            let end: u16 = end_s
                .parse()
                .map_err(|e| format!("invalid relay port '{end_s}' in '{spec}': {e}"))?;
            if start == 0 || end == 0 {
                return Err(format!(
                    "invalid relay port range '{tok}' in '{spec}': port 0 is not allowed"
                ));
            }
            if start > end {
                return Err(format!(
                    "invalid relay port range '{start}-{end}' in '{spec}': range start exceeds end"
                ));
            }
            for port in start..=end {
                if !out.contains(&port) {
                    if out.len() >= MAX_RELAY_ADDR_PORTS {
                        return Err(format!(
                            "relay port specification '{spec}' exceeds maximum of {MAX_RELAY_ADDR_PORTS} ports"
                        ));
                    }
                    out.push(port);
                }
            }
        } else {
            let port: u16 = tok
                .parse()
                .map_err(|e| format!("invalid relay port '{tok}' in '{spec}': {e}"))?;
            if port == 0 {
                return Err(format!(
                    "invalid relay port specification '{spec}': port 0 cannot be combined with other ports"
                ));
            }
            if !out.contains(&port) {
                if out.len() >= MAX_RELAY_ADDR_PORTS {
                    return Err(format!(
                        "relay port specification '{spec}' exceeds maximum of {MAX_RELAY_ADDR_PORTS} ports"
                    ));
                }
                out.push(port);
            }
        }
    }
    Ok(out)
}

/// One bound UDP socket in a [`super::UdpRelayServer`] multi-port pool.
#[derive(Clone)]
pub(super) struct RelaySocketSlot {
    pub(super) sock: Arc<UdpSocket>,
    pub(super) bound_addr: SocketAddr,
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    pub(super) udp_gro: bool,
}

/// Validate and deduplicate a requested `UdpRelayServer` port slice (`1..=MAX_RELAY_ADDR_PORTS`),
/// preserving any `0` (OS-ephemeral) entries used in unit tests.
pub(super) fn normalize_target_ports(ports: &[u16]) -> std::io::Result<Vec<u16>> {
    if ports.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UdpRelayServer::bind_ports requires at least one port",
        ));
    }
    let mut target_ports = Vec::with_capacity(ports.len().min(MAX_RELAY_ADDR_PORTS));
    for &port in ports {
        if port == 0 || !target_ports.contains(&port) {
            if target_ports.len() >= MAX_RELAY_ADDR_PORTS {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "UdpRelayServer::bind_ports exceeds maximum of {MAX_RELAY_ADDR_PORTS} ports"
                    ),
                ));
            }
            target_ports.push(port);
        }
    }
    Ok(target_ports)
}

/// Bind all ports in `ports` sequentially, rolling back all already-bound sockets if any port
/// fails to bind.
pub(super) fn bind_relay_socket_pool(
    ports: &[u16],
    enable_ipv6: bool,
) -> std::io::Result<Vec<UdpSocket>> {
    let target_ports = normalize_target_ports(ports)?;
    let mut bound = Vec::with_capacity(target_ports.len());
    for port in target_ports {
        match super::bind_relay_socket(port, enable_ipv6) {
            Ok(sock) => bound.push(sock),
            Err(err) => {
                drop(bound);
                return Err(err);
            }
        }
    }
    Ok(bound)
}

/// Pre-bind only the newly added ports (`port == 0` or `!existing_ports.contains(&port)`) before
/// shutting down an existing `UdpRelayServer`. Rolls back all pre-bound sockets cleanly if any
/// newly added port fails to bind, leaving the existing server running untouched (`F3`).
pub(super) fn prebind_added_ports(
    target_ports: &[u16],
    existing_ports: &[u16],
    enable_ipv6: bool,
) -> std::io::Result<Vec<(u16, UdpSocket)>> {
    let mut prebound = Vec::new();
    for &port in target_ports {
        if port != 0 && existing_ports.contains(&port) {
            continue;
        }
        match super::bind_relay_socket(port, enable_ipv6) {
            Ok(sock) => prebound.push((port, sock)),
            Err(err) => {
                drop(prebound);
                return Err(err);
            }
        }
    }
    Ok(prebound)
}

/// Assemble the ordered socket vector for `target_ports` after the previous `UdpRelayServer` has
/// released its overlapping ports, consuming `prebound` for newly added ports and binding the
/// overlapping ports in `target_ports` order.
pub(super) fn finish_overlapping_port_binds(
    target_ports: &[u16],
    mut prebound: Vec<(u16, UdpSocket)>,
    enable_ipv6: bool,
) -> std::io::Result<Vec<UdpSocket>> {
    let mut ordered = Vec::with_capacity(target_ports.len());
    for &port in target_ports {
        if let Some(pos) = prebound.iter().position(|(p, _)| *p == port) {
            ordered.push(prebound.remove(pos).1);
            continue;
        }
        match super::bind_relay_socket(port, enable_ipv6) {
            Ok(sock) => ordered.push(sock),
            Err(err) => {
                drop(ordered);
                drop(prebound);
                return Err(err);
            }
        }
    }
    Ok(ordered)
}

/// Configure kernel socket buffers, `IP_PKTINFO`/`IPV6_RECVPKTINFO`, and optional `UDP_GRO` on
/// every socket in `socks`, dividing the aggregate kernel buffer budget across `socks.len()`.
pub(super) fn prepare_socket_slots(
    socks: Vec<UdpSocket>,
    should_enable_gro: bool,
) -> std::io::Result<Vec<RelaySocketSlot>> {
    if socks.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one bound UDP socket is required",
        ));
    }
    let total_ports = socks.len();
    let mut slots = Vec::with_capacity(total_ports);
    for sock in socks {
        slots.push(prepare_one_socket_slot(
            sock,
            should_enable_gro,
            total_ports,
        )?);
    }
    Ok(slots)
}

fn prepare_one_socket_slot(
    sock: UdpSocket,
    should_enable_gro: bool,
    total_port_sockets: usize,
) -> std::io::Result<RelaySocketSlot> {
    tune_socket_buffers_for_queues(&sock, total_port_sockets.max(1));
    let bound_addr = sock.local_addr()?;
    crate::pktinfo::enable_pktinfo(&sock, bound_addr.is_ipv6());
    let udp_gro = should_enable_gro && crate::pktinfo::enable_udp_gro(&sock);
    Ok(RelaySocketSlot {
        sock: Arc::new(sock),
        bound_addr,
        udp_gro,
    })
}

/// Prepare `RelaySocketSlot`s for newly pre-bound ports prior to stopping the old `UdpRelayServer`.
pub(super) fn prepare_added_socket_slots(
    prebound: Vec<(u16, UdpSocket)>,
    should_enable_gro: bool,
    total_port_sockets: usize,
) -> std::io::Result<Vec<(u16, RelaySocketSlot)>> {
    let mut out = Vec::with_capacity(prebound.len());
    for (port, sock) in prebound {
        out.push((
            port,
            prepare_one_socket_slot(sock, should_enable_gro, total_port_sockets)?,
        ));
    }
    Ok(out)
}

/// Assemble the ordered `RelaySocketSlot` vector for `target_ports` by reusing surviving
/// `Arc<UdpSocket>` handles from `old_slots` directly (zero close/rebind `EADDRINUSE` window even
/// when external `Arc<UdpRelayServer>` clones are still alive, `R2-4`) and consuming `added_slots`
/// for newly added ports.
pub(super) fn assemble_reused_socket_slots(
    target_ports: &[u16],
    old_ports: &[u16],
    old_slots: &[RelaySocketSlot],
    mut added_slots: Vec<(u16, RelaySocketSlot)>,
) -> std::io::Result<Vec<RelaySocketSlot>> {
    let mut ordered = Vec::with_capacity(target_ports.len());
    for &port in target_ports {
        if port != 0
            && let Some(old_idx) = old_ports.iter().position(|&op| op == port)
            && let Some(existing) = old_slots.get(old_idx)
        {
            ordered.push(existing.clone());
            continue;
        }
        if let Some(pos) = added_slots.iter().position(|(p, _)| *p == port) {
            ordered.push(added_slots.remove(pos).1);
            continue;
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("missing bound socket slot for relay port {port}"),
        ));
    }
    Ok(ordered)
}

#[inline]
pub(super) fn can_socket_send_to(bound_addr: SocketAddr, dst: SocketAddr) -> bool {
    if bound_addr.is_ipv4() {
        dst.is_ipv4()
    } else {
        dst.is_ipv6() || bound_addr.ip().is_unspecified()
    }
}

/// Select the egress socket for `dst`, preferring `preferred_idx` (the exact socket the destination
/// peer bound against) and falling back to the first address-family-compatible socket only if
/// `preferred_idx` cannot transmit to `dst`'s address family.
#[inline]
pub(super) fn select_egress_socket(
    sockets: &[RelaySocketSlot],
    preferred_idx: usize,
    dst: SocketAddr,
) -> (usize, &RelaySocketSlot) {
    if let Some(slot) = sockets.get(preferred_idx)
        && can_socket_send_to(slot.bound_addr, dst)
    {
        return (preferred_idx, slot);
    }
    for (idx, slot) in sockets.iter().enumerate() {
        if can_socket_send_to(slot.bound_addr, dst) {
            return (idx, slot);
        }
    }
    (0, &sockets[0])
}

/// Compute up to `MAX_RELAY_ADDR_PORTS` (`8`) advertised `addr:port` candidates across all bound
/// sockets (iterating `(ip, port)` so every bound port is represented on the primary host IP(s)).
///
/// When the dynamic `(ip, port)` candidate set exceeds `MAX_RELAY_ADDR_PORTS`, candidates are
/// interleaved across address families (`v4, v6, v4, v6, ...` per port) so a dual-stack relay with
/// a full port pool still advertises IPv6 instead of filling every slot with IPv4 (`DM-3`). When
/// nothing would be truncated, order and set are unchanged.
pub(super) fn compute_advertised_addrs_multi(
    static_endpoints: &[SocketAddr],
    dynamic_ips: &[IpAddr],
    sockets: &[RelaySocketSlot],
    allow_loopback: bool,
    allow_private_dynamic: bool,
) -> Vec<SocketAddr> {
    let using_dynamic = static_endpoints.is_empty();
    let any_sends_v6 = sockets.iter().any(|s| s.bound_addr.is_ipv6());

    let usable_addr = |raw: SocketAddr, sends_v6: bool| -> Option<SocketAddr> {
        let addr = canonical_socket_addr(raw);
        if addr.port() == 0 {
            return None;
        }
        let usable = match addr.ip() {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                !v4.is_unspecified()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && !v4.is_link_local()
                    && oct[0] != 0
                    && oct[0] < 240
                    && oct != [168, 63, 129, 16]
                    && oct != [100, 100, 100, 100]
                    && !crate::local_addrs::is_tailscale_ip(IpAddr::V4(v4))
                    && (!v4.is_loopback() || allow_loopback)
                    && (!using_dynamic || allow_private_dynamic || !v4.is_private())
            }
            IpAddr::V6(v6) => {
                let is_ula = (v6.segments()[0] & 0xfe00) == 0xfc00;
                sends_v6
                    && !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !v6.is_unicast_link_local()
                    && !crate::local_addrs::is_forbidden_v6_special(v6)
                    && (!v6.is_loopback() || allow_loopback)
                    && (!using_dynamic || allow_private_dynamic || !is_ula)
            }
        };
        usable.then_some(addr)
    };

    if !using_dynamic {
        let mut out = Vec::with_capacity(MAX_RELAY_ADDR_PORTS);
        for &raw in static_endpoints {
            if let Some(addr) = usable_addr(raw, any_sends_v6)
                && !out.contains(&addr)
            {
                out.push(addr);
                if out.len() >= MAX_RELAY_ADDR_PORTS {
                    break;
                }
            }
        }
        return out;
    }

    // Control-path only (endpoint allocation): collect every usable dynamic candidate in IP-major
    // `(ip, port)` order first, so the untruncated case keeps its historical order.
    let mut cands = Vec::with_capacity(dynamic_ips.len().saturating_mul(sockets.len()));
    for &ip in dynamic_ips {
        for slot in sockets {
            if let Some(addr) = usable_addr(
                SocketAddr::new(ip, slot.bound_addr.port()),
                slot.bound_addr.is_ipv6(),
            ) && !cands.contains(&addr)
            {
                cands.push(addr);
            }
        }
    }
    if cands.len() <= MAX_RELAY_ADDR_PORTS {
        return cands;
    }

    // Truncation needed: alternate families so neither starves the other (`DM-3`).
    let mut out = Vec::with_capacity(MAX_RELAY_ADDR_PORTS);
    let mut v4 = cands.iter().copied().filter(SocketAddr::is_ipv4);
    let mut v6 = cands.iter().copied().filter(SocketAddr::is_ipv6);
    while out.len() < MAX_RELAY_ADDR_PORTS {
        let next_v4 = v4.next();
        if let Some(addr) = next_v4 {
            out.push(addr);
            if out.len() >= MAX_RELAY_ADDR_PORTS {
                break;
            }
        }
        let next_v6 = v6.next();
        if let Some(addr) = next_v6 {
            out.push(addr);
        }
        if next_v4.is_none() && next_v6.is_none() {
            break;
        }
    }
    out
}
