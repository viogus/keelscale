//! Pure configuration, route-filtering, WhoIs capability, and fallback-resolver helpers for
//! [`crate::Runtime`].

use crate::{DEFAULT_OVERLAY_MTU, WhoIs, actor, netstack};

/// Build the netstack config shared by the application userspace netstack from the per-deployment
/// `tcp_buffer_size` and `mtu` knobs.
///
/// Factored out of [`crate::Runtime::spawn`] so the mapping is unit-testable without standing up
/// the actors.
pub(crate) fn netstack_config_from(
    tcp_buffer_size: Option<usize>,
    mtu: Option<u16>,
) -> netstack::netcore::Config {
    let mut c = netstack::netcore::Config::default();
    if let Some(tcp_buffer_size) = tcp_buffer_size {
        c.tcp_buffer_size = tcp_buffer_size;
    }
    let mtu = mtu.filter(|&m| m != 0).unwrap_or(DEFAULT_OVERLAY_MTU);
    c.mtu = usize::from(mtu);
    c
}

/// Derive the dedicated forwarder netstack config from [`netstack_config_from`], raising
/// `tcp_buffer_size` to `128 KiB` (`win_shift = 1` in `smoltcp 0.14`) **only** when the caller
/// left `tcp_buffer_size` unset (`None`), so an operator's explicit `Some(64 * 1024)` cap is
/// honored verbatim.
pub(crate) fn forwarder_netstack_config_from(
    base: &netstack::netcore::Config,
    explicit_tcp_buffer_size: Option<usize>,
) -> netstack::netcore::Config {
    let mut c = base.clone();
    let default_cfg = netstack::netcore::Config::default();
    if c.udp_buffer_size == default_cfg.udp_buffer_size {
        c.udp_buffer_size = 16_384;
    }
    if explicit_tcp_buffer_size.is_none() {
        c.tcp_buffer_size = 128 * 1024;
    }
    c
}

/// Filter a requested advertise-route set to the IPv4-only, deduplicated set this fork can honor,
/// mirroring [`ts_control::Config::advertised_routes`].
pub(crate) fn filter_advertise_routes(routes: Vec<ipnet::IpNet>) -> Vec<ipnet::IpNet> {
    let mut filtered: Vec<ipnet::IpNet> = Vec::new();
    for net in routes {
        if net.prefix_len() == 1 || ts_control::is_forbidden_non_exit_prefix(&net) {
            tracing::warn!(
                prefix = %net,
                "dropping split-default /1 or forbidden host-local/infra advertise route"
            );
            continue;
        }
        if matches!(net, ipnet::IpNet::V4(_)) {
            if !filtered.contains(&net) {
                filtered.push(net);
            }
        } else {
            tracing::warn!(prefix = %net, "dropping IPv6 advertise route (IPv6-off posture)");
        }
    }
    filtered
}

/// Compose the final advertised-route set from explicit subnet `routes` and the exit-node flag.
pub(crate) fn compose_advertised_routes(
    routes: Vec<ipnet::IpNet>,
    exit_node: bool,
) -> Vec<ipnet::IpNet> {
    let mut filtered = filter_advertise_routes(routes);
    if exit_node {
        for net in ts_control::exit_node_routes() {
            if !filtered.contains(&net) {
                filtered.push(net);
            }
        }
    }
    filtered
}

/// The runtime's live advertised-route preference: explicit subnet routes plus exit-node flag.
#[derive(Debug, Default, Clone)]
pub(crate) struct AdvertiseState {
    pub(crate) routes: Vec<ipnet::IpNet>,
    pub(crate) exit_node: bool,
}

/// Flatten a [`SendError`](actor::SendError) from the `Logout` ask into [`ts_control::LogoutError`].
pub(crate) fn flatten_logout_send_err<M>(
    e: actor::SendError<M, ts_control::LogoutError>,
) -> ts_control::LogoutError {
    match e {
        actor::SendError::HandlerError(err) => err,
        _ => ts_control::LogoutError::NetworkError,
    }
}

pub(crate) fn peer_whois_caps(
    grants: &[ts_packetfilter::serde_state::CapGrant],
    peer_node: &ts_control::Node,
    peer_ip: core::net::IpAddr,
    self_node: &ts_control::Node,
) -> std::collections::BTreeMap<String, Vec<String>> {
    if peer_node.expired
        || peer_node.unsigned_peer_api_only
        || self_node.expired
        || self_node.unsigned_peer_api_only
        || node_owns_single_ip(self_node, peer_ip)
    {
        return std::collections::BTreeMap::new();
    }
    let self_ip: core::net::IpAddr = if peer_ip.is_ipv6() {
        if !ts_control::is_valid_self_v6_prefix(self_node.tailnet_address.ipv6) {
            return std::collections::BTreeMap::new();
        }
        self_node.tailnet_address.ipv6.addr().into()
    } else {
        if !ts_control::is_valid_self_v4_prefix(self_node.tailnet_address.ipv4) {
            return std::collections::BTreeMap::new();
        }
        self_node.tailnet_address.ipv4.addr().into()
    };
    ts_packetfilter::serde_state::caps_for(grants, peer_ip, self_ip, |cap| {
        peer_node.has_node_attr(cap)
    })
}

pub(crate) fn node_owns_single_ip(node: &ts_control::Node, dst: core::net::IpAddr) -> bool {
    if dst.is_unspecified() {
        return false;
    }
    if ts_control::is_valid_self_v4_prefix(node.tailnet_address.ipv4)
        && core::net::IpAddr::V4(node.tailnet_address.ipv4.addr()) == dst
    {
        return true;
    }
    if ts_control::is_valid_self_v6_prefix(node.tailnet_address.ipv6)
        && core::net::IpAddr::V6(node.tailnet_address.ipv6.addr()) == dst
    {
        return true;
    }
    if ts_control::is_tailscale_ip(dst)
        && !ts_control::is_reserved_infra_ip(dst)
        && node.service_addresses().contains(&dst)
    {
        return true;
    }
    node.addresses.iter().any(|prefix| match prefix {
        ipnet::IpNet::V4(v4) => {
            ts_control::is_valid_self_v4_prefix(*v4) && core::net::IpAddr::V4(v4.addr()) == dst
        }
        ipnet::IpNet::V6(v6) => {
            ts_control::is_valid_self_v6_prefix(*v6) && core::net::IpAddr::V6(v6.addr()) == dst
        }
    })
}

pub(crate) fn build_whois_for_self_node(
    self_node: ts_control::Node,
    user_profile: Option<ts_control::UserProfile>,
    grants: &[ts_packetfilter::serde_state::CapGrant],
    dst: core::net::IpAddr,
) -> Option<WhoIs> {
    if !node_owns_single_ip(&self_node, dst) {
        return None;
    }
    let src: core::net::IpAddr = if dst.is_ipv6() {
        if ts_control::is_valid_self_v6_prefix(self_node.tailnet_address.ipv6) {
            self_node.tailnet_address.ipv6.addr().into()
        } else {
            dst
        }
    } else if ts_control::is_valid_self_v4_prefix(self_node.tailnet_address.ipv4) {
        self_node.tailnet_address.ipv4.addr().into()
    } else {
        dst
    };
    let cap_map = ts_packetfilter::serde_state::caps_for(grants, src, dst, |cap| {
        self_node.has_node_attr(cap)
    });
    let mut whois = WhoIs::from_node_with_profile(self_node, user_profile);
    whois.cap_map = cap_map;
    Some(whois)
}

pub(crate) fn sanitize_host_fallback_resolvers(
    addrs: &[core::net::SocketAddr],
) -> Vec<ts_control::DnsResolver> {
    let mut out: Vec<ts_control::DnsResolver> = Vec::new();
    for addr in addrs {
        let v4 = match addr.ip().to_canonical() {
            core::net::IpAddr::V4(ip) if addr.port() != 0 => {
                core::net::SocketAddrV4::new(ip, addr.port())
            }
            _ => continue,
        };
        let ip = *v4.ip();
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip == core::net::Ipv4Addr::new(100, 100, 100, 100)
        {
            continue;
        }
        let sock = core::net::SocketAddr::V4(v4);
        if out
            .iter()
            .any(|r| matches!(r.transport, ts_control::ResolverTransport::Udp(s) if s == sock))
        {
            continue;
        }
        out.push(ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp(sock),
            use_with_exit_node: false,
        });
        if out.len() == 3 {
            break;
        }
    }
    out
}
