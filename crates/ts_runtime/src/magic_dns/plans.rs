//! Client-side recursive/split-DNS forwarding plans and TUN-mode upstream hop classification.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[cfg(doc)]
use super::Decision;
use super::{
    DnsView, UpstreamTarget, is_blocked_unrouted_overlay_v4, is_tailnet_cgnat,
    live_overlay_routed_by_peers_v4,
};
#[cfg(feature = "tun")]
use super::{DohUpstream, OverlayRouteSnapshot, is_valid_upstream_v4};

/// Client-side plan for a *recursive* forward: keep resolving over configured local upstreams,
/// or delegate the query to the active exit node's peerAPI DoH endpoint over the overlay.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RecursivePlan {
    /// Forward to these validated upstreams (`Udp` or `Doh`). Used when no exit node is active,
    /// or when the config has `use_with_exit_node` resolvers (kept local even with an exit node
    /// selected).
    Upstreams(Vec<UpstreamTarget>),
    /// Delegate the query to the exit node's peerAPI DoH server at this overlay address.
    Doh(SocketAddr),
}

/// Decide whether a recursive forward should stay on configured upstreams or be delegated to the
/// active exit node's DoH endpoint. Pure (no I/O) so the delegation rule is unit-testable.
///
/// - No active exit node ([`DnsView::exit_doh`] is `None`) => keep `default_upstreams`.
/// - Exit node active, but the config has [`use_with_exit_node`][ts_control::DnsResolver::use_with_exit_node]
///   resolvers => those resolvers stay local (Go keeps `UseWithExitNode` resolvers when an exit node
///   is selected); forward to them, do NOT delegate.
/// - Exit node active, no kept-local resolvers => delegate to the exit node's DoH. Recursive DNS
///   then egresses from the exit node, not this host (the whole point of routing through an exit
///   node: this node's real IP is never used to resolve the peer's public names).
///
/// Whether a live, tunnel-owning, non-exit peer currently routes `ip` in the overlay.
///
/// Unlike [`DnsView::is_overlay_routed_v4`], this deliberately ignores `exit_node_configured`: an
/// exit node's default route must not make tailnet CGNAT look overlay-routed, otherwise the CGNAT
/// gate in [`is_safe_exit_recursive_ip_v4`] is dead whenever an exit node is active (`Dual 3A H-1`).
fn live_non_exit_peers_route_v4(view: &DnsView, ip: Ipv4Addr) -> bool {
    let self_expired_or_unsigned = view
        .self_node
        .as_ref()
        .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
    if self_expired_or_unsigned {
        return false;
    }
    view.peers.as_ref().is_some_and(|peers| {
        live_overlay_routed_by_peers_v4(peers, view.accept_routes, view.self_node.as_ref(), ip)
    })
}

pub(super) fn is_safe_exit_recursive_ip_v4(view: &DnsView, ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ts_control::is_reserved_infra_ip(IpAddr::V4(ip))
        // Forbidden address space (0/8, 240/4, cloud metadata 168.63.129.16, …) is never a safe
        // exit-recursive target (`RT3 #1`).
        && !ts_control::is_forbidden_non_exit_prefix(&ipnet::IpNet::V4(ipnet::Ipv4Net::from(ip)))
        // Tailnet CGNAT (including ChromeOS's 100.115.92.0/23) is only safe when live non-exit
        // peers actually route it in the overlay; the exit node's own default route does not count.
        && !(is_tailnet_cgnat(ip) && !live_non_exit_peers_route_v4(view, ip))
        && !view.local_subnets_v4.iter().any(|net| net.contains(&ip))
        && view
            .self_node
            .as_ref()
            .is_none_or(|me| !crate::node_owns_single_ip(me, IpAddr::V4(ip)))
}

pub(super) fn filter_exit_recursive_targets(
    view: &DnsView,
    targets: Vec<UpstreamTarget>,
    check_overlay: bool,
) -> Vec<UpstreamTarget> {
    targets
        .into_iter()
        .filter_map(|target| match target {
            UpstreamTarget::Doh(mut doh) if !doh.bootstrap_v4.is_empty() => {
                doh.bootstrap_v4.retain(|&ip| {
                    is_safe_exit_recursive_ip_v4(view, ip)
                        && (!check_overlay || view.is_overlay_routed_v4(ip, true))
                });
                (!doh.bootstrap_v4.is_empty()).then_some(UpstreamTarget::Doh(doh))
            }
            UpstreamTarget::Doh(_) => None,
            UpstreamTarget::Udp(SocketAddr::V4(v4)) => {
                let ip = *v4.ip();
                (is_safe_exit_recursive_ip_v4(view, ip)
                    && (!check_overlay || view.is_overlay_routed_v4(ip, true)))
                .then_some(UpstreamTarget::Udp(SocketAddr::V4(v4)))
            }
            UpstreamTarget::Udp(SocketAddr::V6(_)) => None,
        })
        .collect()
}

pub(crate) fn recursive_plan(
    view: &DnsView,
    default_upstreams: Vec<UpstreamTarget>,
) -> RecursivePlan {
    // `[H-12]` Fail closed whenever an exit node is configured but currently unsatisfied: never
    // fall through to host/tailnet recursive resolvers.
    if view.exit_node_configured && view.exit_node_unsatisfied {
        return RecursivePlan::Upstreams(Vec::new());
    }
    let self_v4 = view
        .self_node
        .as_ref()
        .map(|me| me.tailnet_address.ipv4.addr());
    let kept = || {
        filter_exit_recursive_targets(
            view,
            view.cfg
                .resolvers_with_exit_node()
                .filter_map(|r| UpstreamTarget::from_resolver(r, self_v4))
                .collect(),
            false,
        )
    };
    let Some(doh) = view.exit_doh else {
        if !view.exit_node_configured {
            return RecursivePlan::Upstreams(default_upstreams);
        }
        let k = kept();
        return if !k.is_empty() {
            RecursivePlan::Upstreams(k)
        } else {
            RecursivePlan::Upstreams(filter_exit_recursive_targets(view, default_upstreams, true))
        };
    };
    let k = kept();
    if k.is_empty() {
        RecursivePlan::Doh(doh)
    } else {
        RecursivePlan::Upstreams(k)
    }
}

/// Which transport the *client* we are answering reached us over.
///
/// The only thing it changes is whether an answer may be marked `TC` for exceeding the
/// UDP payload size the query advertised. That limit describes the **datagram** we would answer in
/// (RFC 1035 §4.2.1, RFC 6891 §6.2.3); a client that reached us over TCP has no such bound
/// (RFC 7766 §8), and marking its answer truncated sends a stub resolver that already retried over
/// TCP — the retry `TC` asked it to make — straight back into another retry. Go draws the same line:
/// `checkResponseSizeAndSetTC` is applied on the UDP answer path, while the TCP DNS handler
/// installed by `acceptTCP`'s `hittingDNS` case writes the answer under a 2-byte length prefix with
/// no size check (wgengine/netstack/netstack.go, net/dns/resolver/tsdns.go @
/// 9ea7cba44591e0cd840c6c94d23274dd222059bf).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientTransport {
    /// A UDP client: the EDNS(0)-advertised (or 512-byte) datagram limit applies.
    Udp,
    /// A TCP client: no datagram limit applies, so no `TC` bit is added for size.
    ///
    /// Two things reach for it: `dns_over_tcp` (compiled with the `tun` feature — the application
    /// netstack has no TCP listener on `100.100.100.100:53` yet), and the peerAPI DoH *server*,
    /// which answers as `"tcp"` because the datagram budget belongs to the peer that asked, not to
    /// us (Go `Resolver.HandlePeerDNSQuery`, see `peerapi_doh::PEER_CLIENT_TRANSPORT`).
    Tcp,
}

/// Turn a [`Decision::Forward`] into the plan that will carry it: a recursive forward consults
/// [`recursive_plan`] (which may delegate to the active exit node's DoH endpoint), a split-DNS
/// forward always goes to its route's own upstreams.
///
/// One line of logic, but it is the point where "recursive" becomes "may egress from the exit node
/// instead of this host", so every caller — the UDP serve loop, the `query_dns` handler, the TUN
/// datapath's `plan_intercept` and the DNS-over-TCP connection loop — reads it from here rather than
/// spelling the branch out again.
pub(crate) fn forward_plan(
    view: &DnsView,
    upstreams: Vec<UpstreamTarget>,
    recursive: bool,
) -> RecursivePlan {
    let self_exp = view
        .self_node
        .as_ref()
        .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
    let filter_blocked = |targets: Vec<UpstreamTarget>| -> Vec<UpstreamTarget> {
        targets
            .into_iter()
            .filter_map(|target| match target {
                UpstreamTarget::Udp(SocketAddr::V4(v4)) => {
                    if is_blocked_unrouted_overlay_v4(
                        view.peers.as_deref(),
                        view.accept_routes,
                        &view.local_subnets_v4,
                        recursive,
                        self_exp,
                        view.self_node.as_ref(),
                        *v4.ip(),
                    ) {
                        None
                    } else {
                        Some(UpstreamTarget::Udp(SocketAddr::V4(v4)))
                    }
                }
                UpstreamTarget::Doh(mut doh) if !doh.bootstrap_v4.is_empty() => {
                    doh.bootstrap_v4.retain(|&ip| {
                        !is_blocked_unrouted_overlay_v4(
                            view.peers.as_deref(),
                            view.accept_routes,
                            &view.local_subnets_v4,
                            recursive,
                            self_exp,
                            view.self_node.as_ref(),
                            ip,
                        )
                    });
                    (!doh.bootstrap_v4.is_empty()).then_some(UpstreamTarget::Doh(doh))
                }
                other => Some(other),
            })
            .collect()
    };
    if recursive {
        match recursive_plan(view, upstreams) {
            RecursivePlan::Doh(doh) => RecursivePlan::Doh(doh),
            RecursivePlan::Upstreams(list) => RecursivePlan::Upstreams(filter_blocked(list)),
        }
    } else if view.exit_node_configured && view.exit_node_unsatisfied {
        // `[M-17]`: When an exit node is configured on ANY platform (Linux, macOS, FreeBSD, or
        // userspace) and is currently unsatisfied, block non-recursive split-DNS queries aimed at
        // public/off-tunnel resolvers so DNS cannot leak outside the unsatisfied exit tunnel. Only
        // explicit split-DNS resolvers on attached LAN subnets or active non-exit overlay routes
        // remain reachable.
        let allowed = upstreams
            .into_iter()
            .filter(|target| match target {
                UpstreamTarget::Udp(SocketAddr::V4(v4)) => {
                    let ip = *v4.ip();
                    view.local_subnets_v4.iter().any(|net| net.contains(&ip))
                        || (!self_exp
                            && view.peers.as_ref().is_some_and(|peers| {
                                live_overlay_routed_by_peers_v4(
                                    peers,
                                    view.accept_routes,
                                    view.self_node.as_ref(),
                                    ip,
                                )
                            }))
                }
                _ => false,
            })
            .collect();
        RecursivePlan::Upstreams(allowed)
    } else {
        RecursivePlan::Upstreams(filter_blocked(upstreams))
    }
}

/// Classified IPv4 socket hop in TUN mode (`UnderlayHost` via `SO_MARK` vs `Overlay` bound to
/// `tun_overlay_bind_v4`).
#[cfg(feature = "tun")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunIpHop {
    UnderlayHost(SocketAddr),
    Overlay(SocketAddr),
}

#[cfg(feature = "tun")]
impl TunIpHop {
    pub(crate) fn addr(self) -> SocketAddr {
        match self {
            Self::UnderlayHost(addr) | Self::Overlay(addr) => addr,
        }
    }
}

/// Deferred runtime bootstrap state when a control-pushed DoH URL carries no bootstrap IPs.
#[cfg(feature = "tun")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DohRuntimeBootstrap {
    pub(crate) fallback_ns_v4: Vec<Ipv4Addr>,
    pub(crate) self_v4: Option<Ipv4Addr>,
    pub(crate) routes: OverlayRouteSnapshot,
    pub(crate) refuse_private_underlay: bool,
}

#[cfg(feature = "tun")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DohBootstrap {
    Ready(Vec<TunIpHop>),
    Lookup(DohRuntimeBootstrap),
}

/// TUN-mode upstream encrypted DoH resolver with resolved or deferred IPv4 routing.
#[cfg(feature = "tun")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TunDohHop {
    pub(crate) doh: DohUpstream,
    pub(crate) bootstrap: DohBootstrap,
}

/// Transport path for a single TUN-mode upstream DNS resolver.
#[cfg(feature = "tun")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TunUpstreamHop {
    /// Underlay / VPC / LAN resolver reachable directly via host `SO_MARK` socket (avoids waking
    /// the userspace `smoltcp` netstack).
    UnderlayHost(SocketAddr),
    /// Tailnet peer, accepted peer subnet route, or exit-node-guarded upstream routed over the
    /// overlay forwarder `Channel` / unmarked `keel0` socket.
    Overlay(SocketAddr),
    /// Encrypted RFC 8484 DNS-over-HTTPS (`https://`) upstream resolver.
    Doh(TunDohHop),
}

#[cfg(feature = "tun")]
impl TunUpstreamHop {
    pub(crate) fn display_addr(&self) -> SocketAddr {
        match self {
            Self::UnderlayHost(addr) | Self::Overlay(addr) => *addr,
            Self::Doh(tun_doh) => match &tun_doh.bootstrap {
                DohBootstrap::Ready(hops) if !hops.is_empty() => hops[0].addr(),
                _ => SocketAddr::from((Ipv4Addr::UNSPECIFIED, tun_doh.doh.port)),
            },
        }
    }

    pub(crate) fn matches_source(&self, from: SocketAddr) -> bool {
        match self {
            Self::UnderlayHost(addr) | Self::Overlay(addr) => *addr == from,
            Self::Doh(tun_doh) => match &tun_doh.bootstrap {
                DohBootstrap::Ready(hops) => hops.iter().any(|h| h.addr() == from),
                DohBootstrap::Lookup(rt) => {
                    from.port() == tun_doh.doh.port
                        && matches!(from.ip(), IpAddr::V4(_))
                        && is_valid_upstream_v4(from, rt.self_v4)
                }
            },
        }
    }
}

/// Resolved forwarding plan for TUN-mode MagicDNS.
#[cfg(feature = "tun")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TunForwardPlan {
    /// Forward sequentially through these classified hops (starting `smoltcp` only if an `Overlay`
    /// hop is reached).
    Upstreams(Vec<TunUpstreamHop>),
    /// Delegate recursive resolution to the active exit node's peerAPI DoH endpoint over overlay.
    Doh(SocketAddr),
}

/// Classify a TUN-mode [`Decision::Forward`] into host-underlay vs overlay vs DoH hops (or exit DoH).
#[cfg(feature = "tun")]
pub(crate) fn tun_forward_plan(
    view: &DnsView,
    upstreams: Vec<UpstreamTarget>,
    recursive: bool,
) -> TunForwardPlan {
    if recursive && view.exit_node_configured && view.exit_node_unsatisfied {
        return TunForwardPlan::Upstreams(Vec::new());
    }
    match forward_plan(view, upstreams, recursive) {
        RecursivePlan::Doh(doh) => TunForwardPlan::Doh(doh),
        RecursivePlan::Upstreams(targets) => {
            let self_v4 = view
                .self_node
                .as_ref()
                .map(|me| me.tailnet_address.ipv4.addr());
            let mut snapshot: Option<OverlayRouteSnapshot> = None;
            let mut fallback_ns_v4: Option<Vec<Ipv4Addr>> = None;
            let hops = targets
                .into_iter()
                .filter_map(|target| match target {
                    UpstreamTarget::Udp(addr) => {
                        if !is_valid_upstream_v4(addr, self_v4) {
                            return None;
                        }
                        let SocketAddr::V4(v4) = addr else {
                            return None;
                        };
                        if recursive
                            && view.exit_node_configured
                            && !is_safe_exit_recursive_ip_v4(view, *v4.ip())
                        {
                            return None;
                        }
                        if view.is_blocked_unrouted_overlay_v4(*v4.ip(), recursive) {
                            return None;
                        }
                        if view.is_overlay_routed_v4(*v4.ip(), recursive) {
                            Some(TunUpstreamHop::Overlay(addr))
                        } else {
                            Some(TunUpstreamHop::UnderlayHost(addr))
                        }
                    }
                    UpstreamTarget::Doh(doh) => {
                        if doh.bootstrap_v4.is_empty() {
                            let routes = snapshot
                                .get_or_insert_with(|| {
                                    OverlayRouteSnapshot::from_view(view, recursive)
                                })
                                .clone();
                            let fb = fallback_ns_v4
                                .get_or_insert_with(|| collect_tun_fallback_ns_v4(view, self_v4))
                                .clone();
                            Some(TunUpstreamHop::Doh(TunDohHop {
                                doh,
                                bootstrap: DohBootstrap::Lookup(DohRuntimeBootstrap {
                                    fallback_ns_v4: fb,
                                    self_v4,
                                    routes,
                                    refuse_private_underlay: false,
                                }),
                            }))
                        } else {
                            let ip_hops: Vec<TunIpHop> = doh
                                .bootstrap_v4
                                .iter()
                                .filter_map(|&ip| {
                                    let addr = SocketAddr::from((ip, doh.port));
                                    if !is_valid_upstream_v4(addr, self_v4)
                                        || (recursive
                                            && view.exit_node_configured
                                            && !is_safe_exit_recursive_ip_v4(view, ip))
                                        || view.is_blocked_unrouted_overlay_v4(ip, recursive)
                                    {
                                        return None;
                                    }
                                    if view.is_overlay_routed_v4(ip, recursive) {
                                        Some(TunIpHop::Overlay(addr))
                                    } else {
                                        Some(TunIpHop::UnderlayHost(addr))
                                    }
                                })
                                .collect();
                            if ip_hops.is_empty() {
                                None
                            } else {
                                Some(TunUpstreamHop::Doh(TunDohHop {
                                    doh,
                                    bootstrap: DohBootstrap::Ready(ip_hops),
                                }))
                            }
                        }
                    }
                })
                .collect();
            TunForwardPlan::Upstreams(hops)
        }
    }
}

#[cfg(feature = "tun")]
fn collect_tun_fallback_ns_v4(view: &DnsView, self_v4: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
    if view.exit_node_configured {
        return Vec::new();
    }
    let mut out = Vec::new();
    for r in &view.host_fallback_resolvers {
        if let Some(addr) = r.udp_addr()
            && is_valid_upstream_v4(addr, self_v4)
            && let SocketAddr::V4(v4) = addr
            && !view.is_blocked_unrouted_overlay_v4(*v4.ip(), true)
            && !view.is_overlay_routed_v4(*v4.ip(), true)
            && !out.contains(v4.ip())
        {
            out.push(*v4.ip());
        }
    }
    out
}
