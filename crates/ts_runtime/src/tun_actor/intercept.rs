//! In-datapath MagicDNS (`100.100.100.100:53`) & service-IP classification, DNS-over-TCP
//! responder startup, [`DnsView`] builders, and the TUN uplink pump (`up_pump`).

use super::*;

/// A MagicDNS query peeled off the TUN datapath: the inner DNS payload plus the original query's
/// source endpoint (so the synthesized reply can be addressed back to it). Returned by
/// [`classify_service_ip`] when (and only when) an inbound packet is IPv4/UDP destined to
/// `100.100.100.100:53`.
pub(super) struct MagicDnsQuery<'a> {
    /// The original query's source `IP:port` (the host stub resolver). The reply's destination.
    pub(super) src: SocketAddrV4,
    /// The DNS wire-format query payload (UDP body), fed verbatim to [`decide`].
    pub(super) dns_payload: &'a [u8],
}

/// What an inbound TUN packet is, relative to the MagicDNS service IP `100.100.100.100`. Produced
/// by the pure [`classify_service_ip`].
pub(super) enum ServiceIpPacket<'a> {
    /// Not addressed to the service IP: none of our business, forwarded to the overlay unchanged.
    Foreign,
    /// A MagicDNS query: IPv4/UDP to `100.100.100.100:53`. Handed to the in-datapath responder.
    DnsQuery(MagicDnsQuery<'a>),
    /// A segment of a DNS-over-TCP connection: IPv4/TCP to `100.100.100.100:53`. Absorbed like
    /// everything else addressed to the service IP, but *terminated* rather than dropped — it is
    /// injected into the service netstack, which runs the TCP state machine and hands the framed
    /// query to [`dns_over_tcp`](crate::dns_over_tcp). Mirrors upstream's
    /// `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53`.
    DnsStream,
    /// Addressed to the service IP but NOT a MagicDNS query — some other port, some other IP
    /// protocol. Absorbed here and never forwarded: the service IP is this node's own, no peer owns
    /// it, and handing it to the overlay would encrypt it to a selected exit node.
    Absorbed {
        /// A synthesized TCP RST to write back into the TUN, for an inbound TCP segment to an
        /// unserved quad-100 port. `None` for every non-TCP packet (and for a TCP RST, which is
        /// never answered with another RST).
        reset: Option<Vec<u8>>,
    },
}

/// Classify an inbound TUN packet against the MagicDNS service IP `100.100.100.100`. Pure (no I/O);
/// the parse mirrors `ts_dataplane`'s inbound classify.
///
/// A packet NOT addressed to the service IP is [`ServiceIpPacket::Foreign`] and is forwarded to the
/// overlay unchanged. Everything addressed to the service IP is consumed here whatever its port or
/// IP protocol — IPv4/UDP to `:53` as a [`ServiceIpPacket::DnsQuery`] for the in-datapath responder,
/// IPv4/TCP to `:53` as a [`ServiceIpPacket::DnsStream`] for the service netstack to terminate,
/// anything else as [`ServiceIpPacket::Absorbed`]. This is Go `wgengine/netstack`'s
/// `handleLocalPackets`, which absorbs the service IP unconditionally rather than for an allow-list
/// of ports, "so such traffic never reaches the conntrack / peer-routing layers". The absorb is what
/// keeps a speculative host probe — a stub resolver trying DoT on `100.100.100.100:853` is
/// upstream's own example — from being routed: `ts_router::overlay`'s outbound table carries a
/// selected exit node's `0.0.0.0/0` as `RouteAction::Wireguard(peer)`, which matches quad-100, so a
/// forwarded service-IP packet would be encrypted and sent to that peer.
///
/// IPv4-only by construction, matching the rest of this module's MagicDNS posture: only
/// `100.100.100.100/32` is steered into the TUN ([`host_routes_from_node`]), the responder binds v4
/// only, and the IPv6 service IP `fd7a:115c:a1e0::53` is neither served nor routed here — so there
/// is no v6 service-IP packet for the host to emit. Any IPv4 packet whose destination bytes match
/// `100.100.100.100` ([`is_ipv4_service_ip`]) is absorbed (`Absorbed { reset: None }`) even when
/// malformed or truncated, because `Packet::get_dst_addr` in the outbound overlay router reads the
/// same 4-byte slice and would otherwise encrypt a malformed quad-100 packet onto an exit node's
/// `0.0.0.0/0` route. Non-IPv4 / `< 20 B` frames are `Foreign` (dropped by the router).
#[cfg(test)]
pub(super) fn classify_service_ip(pkt: &[u8]) -> ServiceIpPacket<'_> {
    classify_service_ip_for(pkt, None)
}

/// Fast-path filter for IPv4 packets addressed to `100.100.100.100`.
///
/// Matches the exact IPv4 destination bytes `Packet::get_dst_addr` inspects (`pkt.len() >= 20`,
/// `(pkt[0] >> 4) == 4`, `pkt[16..20] == MAGIC_DNS_IP.octets()`). Skipping `etherparse` and
/// `dns_view_rx.borrow()` when this is `false` eliminates full IP/L4 header parsing and watch-lock
/// churn on 99.99% of outbound TUN packets while guaranteeing zero quad-100 leakage.
#[inline]
pub(super) fn is_ipv4_service_ip(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[16..20] == MAGIC_DNS_IP.octets()
}

/// Fast-path filter for IPv6 packets addressed to `fd7a:115c:a1e0::53`.
#[inline]
pub(super) fn is_ipv6_service_ip(pkt: &[u8]) -> bool {
    const MAGIC_DNS_IP_V6: [u8; 16] = [
        0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
    ];
    pkt.len() >= 40 && (pkt[0] >> 4) == 6 && pkt[24..40] == MAGIC_DNS_IP_V6
}

pub(super) fn classify_service_ip_for<'a>(
    pkt: &'a [u8],
    allowed_src_v4: Option<&[Ipv4Addr]>,
) -> ServiceIpPacket<'a> {
    if is_ipv6_service_ip(pkt) {
        return ServiceIpPacket::Absorbed { reset: None };
    }
    if !is_ipv4_service_ip(pkt) {
        return ServiceIpPacket::Foreign;
    }

    // `is_ipv4_service_ip` already proved `Packet::get_dst_addr()` will extract `100.100.100.100`,
    // so any L3/L4 parse failure (truncated TCP/UDP/ICMP header, bad IHL, short total_len) MUST
    // absorb the packet rather than letting it fall through to an exit node's `0.0.0.0/0` route.
    let Ok(sliced) = etherparse::SlicedPacket::from_ip(pkt) else {
        return ServiceIpPacket::Absorbed { reset: None };
    };

    let (src_ip, dst_ip) = match sliced.net {
        Some(etherparse::NetSlice::Ipv4(ipv4)) => (
            ipv4.header().source_addr(),
            ipv4.header().destination_addr(),
        ),
        _ => return ServiceIpPacket::Absorbed { reset: None },
    };

    if dst_ip != MAGIC_DNS_IP {
        return ServiceIpPacket::Foreign;
    }

    if let Some(allowed) = allowed_src_v4
        && !allowed.contains(&src_ip)
        && !src_ip.is_loopback()
    {
        return ServiceIpPacket::Absorbed { reset: None };
    }

    match sliced.transport {
        Some(etherparse::TransportSlice::Udp(udp)) if udp.destination_port() == MAGIC_DNS_PORT => {
            ServiceIpPacket::DnsQuery(MagicDnsQuery {
                src: SocketAddrV4::new(src_ip, udp.source_port()),
                // The UDP payload is the DNS wire message.
                dns_payload: udp.payload(),
            })
        }
        // TCP/53 is the transport a stub resolver retries on when a UDP answer came back truncated
        // (RFC 1035 §4.2.1), and upstream serves it: `acceptTCP` computes
        // `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53` and installs the DNS
        // handler for it, reaching `r.Complete(true)` — the RST — only for a quad-100 port it does
        // NOT serve. So the segment is terminated, not reset: it goes to the service netstack.
        Some(etherparse::TransportSlice::Tcp(tcp)) if tcp.destination_port() == MAGIC_DNS_PORT => {
            ServiceIpPacket::DnsStream
        }
        // Any OTHER quad-100 TCP port is RST rather than dropped: nothing in this tree listens on
        // one, so a silent drop would leave the host retransmitting a SYN until its connect
        // timeout. This is upstream's `r.Complete(true)` fallthrough, and it matches what the
        // netstack transport of this fork already does — there quad-100 is a netstack interface
        // address, and smoltcp answers a segment no socket accepts with `rst_reply`.
        Some(etherparse::TransportSlice::Tcp(tcp)) => ServiceIpPacket::Absorbed {
            reset: build_tcp_reset(src_ip, &tcp),
        },
        // Every other IP protocol (and a fragment whose transport header we cannot read) is
        // absorbed silently.
        _ => ServiceIpPacket::Absorbed { reset: None },
    }
}

/// Build the TCP RST answering an inbound segment to an unserved quad-100 port, addressed back to
/// `dst_ip` (the segment's source). Returns the IP packet bytes ready to write into the TUN, or
/// `None` when no RST may be sent.
///
/// Sequence-number rules are the reset generation in RFC 9293 §3.10.7, CLOSED state (the same ones
/// smoltcp's `rst_reply` implements): an inbound RST is never answered with another RST; a segment
/// carrying ACK is answered with a bare
/// RST whose sequence number is that ACK; a segment without ACK is answered with RST|ACK carrying
/// `SEG.SEQ + SEG.LEN` (the payload plus one for each of SYN and FIN, which occupy sequence space).
/// A window of 0 is correct for a RST — the sender is being told to give up, not to send more.
pub(super) fn build_tcp_reset(dst_ip: Ipv4Addr, tcp: &etherparse::TcpSlice<'_>) -> Option<Vec<u8>> {
    // Never reply to a RST with a RST: that is how two ends ping-pong resets forever.
    if tcp.rst() {
        return None;
    }

    let builder = etherparse::PacketBuilder::ipv4(
        MAGIC_DNS_IP.octets(),
        dst_ip.octets(),
        SERVICE_IP_REPLY_TTL,
    )
    .tcp(
        tcp.destination_port(),
        tcp.source_port(),
        // Acknowledged data is where the peer already believes our send sequence is; an
        // unacknowledged segment gets a reply at sequence 0.
        if tcp.ack() {
            tcp.acknowledgment_number()
        } else {
            0
        },
        0,
    )
    .rst();
    // Only the un-ACKed case carries an ACK of its own (SYN and FIN each consume one sequence
    // number on top of the payload).
    let builder = if tcp.ack() {
        builder
    } else {
        let seg_len = tcp.payload().len() as u32 + u32::from(tcp.syn()) + u32::from(tcp.fin());
        builder.ack(tcp.sequence_number().wrapping_add(seg_len))
    };

    let mut out = Vec::with_capacity(builder.size(0));
    // Writing into a `Vec<u8>` is infallible; `PacketBuilder::write` only errors on I/O write
    // failures, which a `Vec` never produces.
    builder
        .write(&mut out, &[])
        .expect("writing an IPv4+TCP packet into a Vec is infallible");
    Some(out)
}

/// Build the IPv4+UDP response packet carrying `dns_response` from `100.100.100.100:53` back to the
/// original query's source `dst` (the host stub resolver), recomputing IPv4 + UDP checksums.
/// Pure: the src/dst are swapped relative to the query (we answer FROM the service IP TO the
/// querier). The returned bytes are an IP packet ready to write into the TUN.
pub(super) fn build_dns_response(dst: SocketAddrV4, dns_response: &[u8]) -> Option<Vec<u8>> {
    let builder = etherparse::PacketBuilder::ipv4(
        MAGIC_DNS_IP.octets(),
        dst.ip().octets(),
        SERVICE_IP_REPLY_TTL,
    )
    .udp(MAGIC_DNS_PORT, dst.port());

    let mut out = Vec::with_capacity(builder.size(dns_response.len()));
    if let Err(e) = builder.write(&mut out, dns_response) {
        tracing::warn!(error = %e, len = dns_response.len(), "magic dns response exceeds IPv4 UDP packet size");
        return None;
    }
    Some(out)
}

/// Build a fresh [`DnsView`] from the latest control `StateUpdate` and (optional) peer database,
/// mirroring [`MagicDnsActor`](crate::magic_dns)'s view construction
/// (`magic_dns::MagicDnsActor`'s `StateUpdate`/`PeerState` handlers). `enable_ipv6` comes from the
/// runtime `Env`.
///
/// `exit_doh` is populated from the active exit peer's peerAPI DoH endpoint so recursive resolution
/// egresses from the exit node (not this host) — same source as the netstack
/// `MagicDnsActor`'s `ActiveExitNode` handler (`magic_dns.rs:751`:
/// `active_exit_peer.and_then(|n| n.peerapi_doh_addr())`). The netstack path receives the
/// already-resolved peer from the route updater's `ActiveExitNode` publication; the TunActor has no
/// such subscription, so it resolves the exit peer locally — exactly as the route updater does
/// (`route_updater.rs:191-272`): resolve [`Env::exit_node`](crate::env::Env::exit_node) against the
/// live peer set to a [`StableId`](ts_control::StableId), then find that peer in the db. No exit
/// node configured, an unmatched selector, or a peer that can't proxy DNS ⇒ `None` (recursion stays
/// local — fail-closed, no leak).
/// Update [`DnsView::tun_overlay_bind_v4`] when the active primary TUN IPv4 address changes.
pub(super) fn set_tun_overlay_bind_v4(
    dns_view: &watch::Sender<Arc<DnsView>>,
    bind_v4: Option<Ipv4Addr>,
) {
    dns_view.send_if_modified(|view| {
        if view.tun_overlay_bind_v4 == bind_v4 {
            false
        } else {
            let mut next = (**view).clone();
            next.tun_overlay_bind_v4 = bind_v4;
            *view = Arc::new(next);
            true
        }
    });
}

#[cfg(test)]
pub(super) fn build_dns_view(
    env: &Env,
    update: &ts_control::StateUpdate,
    peers: Option<Arc<crate::peer_tracker::PeerDb>>,
    enable_ipv6: bool,
) -> DnsView {
    build_dns_view_with_self(env, update, update.node.clone(), peers, enable_ipv6)
}

fn build_dns_view_with_self(
    env: &Env,
    update: &ts_control::StateUpdate,
    effective_self_node: Option<ts_control::Node>,
    peers: Option<Arc<crate::peer_tracker::PeerDb>>,
    enable_ipv6: bool,
) -> DnsView {
    // Resolve the configured exit node to its peerAPI DoH address, mirroring the netstack path's
    // `active_exit_peer.and_then(|n| n.peerapi_doh_addr())` (`magic_dns.rs:751`). Fail closed when
    // the effective self node is expired or `unsigned_peer_api_only`.
    let accept_routes = env.accept_routes();
    let exit_node_configured = env.exit_node().is_some();
    let self_expired_or_unsigned = effective_self_node
        .as_ref()
        .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
    let (exit_doh, exit_node_unsatisfied) = if self_expired_or_unsigned {
        (None, exit_node_configured)
    } else if exit_node_configured {
        let resolved_peer = peers.as_ref().and_then(|peers| {
            let owned_iter = || {
                peers
                    .peers()
                    .iter()
                    .filter(|(pid, p)| {
                        !p.expired && !p.unsigned_peer_api_only && peers.is_tunnel_peer_owner(**pid)
                    })
                    .map(|(_, p)| p)
            };
            let id = env.resolve_exit_node_in_tailnet(owned_iter(), peers.local_tailnet())?;
            owned_iter().find(|peer| {
                peer.stable_id == id
                    && crate::magic_dns::peer_satisfies_exit_v4(peer, accept_routes, &id)
            })
        });
        (
            resolved_peer.and_then(|n| n.peerapi_doh_addr()),
            resolved_peer.is_none(),
        )
    } else {
        (None, false)
    };

    DnsView {
        cfg: update.dns_config.clone().unwrap_or_default(),
        peers,
        self_node: effective_self_node,
        exit_doh,
        enable_ipv6,
        accept_dns: env.accept_dns(),
        serve_tailnet_when_unaccepted: true,
        host_fallback_resolvers: (*env.host_fallback_resolvers()).clone(),
        accept_routes,
        exit_node_configured,
        exit_node_unsatisfied,
        tun_overlay_bind_v4: None,
        local_subnets_v4: local_throw_subnets_v4(&env.advertised_routes()),
    }
}

/// Rebuild the [`DnsView`] for a control `StateUpdate`, keeping the peer db and IPv6 gate from
/// `prev`, and also its DNS config and self node when the update leaves them out.
///
/// Most responses are deltas that carry neither; absent means "no change". Go keeps both in its
/// netmap until a response replaces them (`ms.lastDNSConfig`, `ms.lastNode`), and the netstack
/// `MagicDnsActor` does the same. Taking them from the update alone reset the view on every delta,
/// so MagicDNS in TUN mode stopped answering after the first one.
pub(super) fn rebuild_dns_view(
    env: &Env,
    update: &ts_control::StateUpdate,
    prev: &DnsView,
) -> DnsView {
    let effective_self = update.node.clone().or_else(|| prev.self_node.clone());
    let mut next = build_dns_view_with_self(
        env,
        update,
        effective_self,
        prev.peers.clone(),
        prev.enable_ipv6,
    );
    next.tun_overlay_bind_v4 = prev.tun_overlay_bind_v4;
    if update.dns_config.is_none() {
        next.cfg = prev.cfg.clone();
    }
    next
}

/// Outcome of classifying an inbound TUN packet against the in-datapath MagicDNS responder.
/// Produced by the PURE [`plan_intercept`] (no I/O, unit-testable without a TUN device) and acted on
/// by the UP pump: the slow [`Decision::Forward`] path is handed back as [`Self::Forward`] for the
/// pump to SPAWN, never awaited inline — so one slow upstream cannot head-of-line-block the uplink.
pub(super) enum Intercept {
    /// Not addressed to the MagicDNS service IP; the pump should forward the original packet to the
    /// overlay unchanged.
    NotIntercepted,
    /// A malformed MagicDNS query — consumed (it was quad-100/UDP/53) but dropped silently with no
    /// reply. The pump must NOT forward it to the overlay.
    Dropped,
    /// A quad-100 packet that is not a MagicDNS query at all: absorbed by the service IP whatever
    /// its port or IP protocol, so it never reaches the overlay router (where a selected exit
    /// node's `0.0.0.0/0` would match it). `reset` carries a synthesized TCP RST for the pump to
    /// write back into the TUN when the packet was a TCP segment to an unserved port; `None` means
    /// drop silently. Distinct from [`Self::Dropped`], which is the DNS responder refusing a query
    /// it did parse as its own.
    Absorbed {
        /// The RST reply packet, if one is owed.
        reset: Option<Vec<u8>>,
    },
    /// A segment of a DNS-over-TCP connection to `100.100.100.100:53`. The pump injects the packet
    /// into the service netstack, which terminates the connection and answers through
    /// [`dns_over_tcp`](crate::dns_over_tcp); the reply segments come back out of that netstack and
    /// are written into the TUN. Never forwarded to the overlay — quad-100 is ours.
    DnsStream,
    /// An authoritative [`Decision::Reply`] (cache / in-tailnet name): the synthesized reply bytes
    /// are carried out for the pump to write back into the TUN INLINE (the fast path — no overlay
    /// round-trip). The pump must NOT forward the packet to the overlay.
    Reply {
        /// The DNS wire response to wrap in an IPv4+UDP packet and write back into the TUN.
        response: Vec<u8>,
        /// The reply's destination (the host stub resolver) — the query's source endpoint.
        src: SocketAddrV4,
    },
    /// A [`Decision::Forward`] (recursive / split-DNS). The slow overlay round-trip must be SPAWNED
    /// by the pump rather than awaited inline (anti-HOL-blocking). Carries the already-resolved
    /// [`RecursivePlan`] (computed while the view borrow was held), the original query bytes, the
    /// `servfail` fallback, and the reply destination `src`. The pump must NOT forward the packet to
    /// the overlay.
    Forward {
        /// The resolved forwarding plan (host underlay `SO_MARK` hops, overlay hops, or exit-node DoH).
        plan: TunForwardPlan,
        /// Ground-truth TUN self IPv4 used to bind unmarked overlay/exit-node DNS sockets.
        overlay_bind_v4: Option<Ipv4Addr>,
        /// The original query bytes to forward verbatim.
        query: Vec<u8>,
        /// SERVFAIL response written back if every upstream fails — an off-tailnet name the
        /// forwarder couldn't reach is a soft failure, not a cacheable non-existence (carried over
        /// from [`Decision::Forward`]; matches Go forwarder.go:1297-1307).
        servfail: Vec<u8>,
        /// Whether a truncated upstream answer may be re-asked over TCP
        /// ([`DnsView::upstream_tcp_retry`]). Read here, while the view borrow is held, for the
        /// same reason the plan is: the spawned forward no longer has the view.
        retry: TcpRetry,
        /// The reply's destination (the host stub resolver) — the query's source endpoint.
        src: SocketAddrV4,
    },
}

/// In-datapath MagicDNS classify+decide for the UP pump (Go's `handleLocalPackets`). PURE: no I/O,
/// factored out of the pump loop so the branch behavior — crucially, that a [`Decision::Forward`] is
/// handed back to be SPAWNED rather than awaited inline — is unit-testable without a TUN device
/// (mirrors `magic_dns::decide`'s "factored out of the socket loop" rationale).
///
/// Fast paths resolve synchronously: a packet not addressed to the service IP ⇒
/// [`Intercept::NotIntercepted`]; a quad-100 packet that is not a DNS query ⇒
/// [`Intercept::Absorbed`] (consumed, with a RST for TCP — see [`classify_service_ip`]); a
/// malformed query ⇒ [`Intercept::Dropped`]; an authoritative [`Decision::Reply`] ⇒
/// [`Intercept::Reply`] carrying the response bytes for the pump to write back into the TUN INLINE
/// (no overlay round-trip — no host loopback socket, anti-leak).
///
/// The SLOW path — [`Decision::Forward`] (recursive / split-DNS forwarding, a full overlay DNS
/// round-trip bounded only by a ~5s timeout) — is NOT awaited here. It is returned as
/// [`Intercept::Forward`] carrying the already-resolved [`RecursivePlan`] so the pump can SPAWN it
/// onto a [`JoinSet`] (see the UP pump in the StateUpdate handler), mirroring the netstack serve
/// loop (`magic_dns.rs:598-632`): "a slow upstream never blocks other queries". Awaiting the forward
/// inline (as this did historically) stalls the ENTIRE TUN uplink — all application traffic, not
/// just DNS — for up to the forward timeout while the pump cannot pull the next packet.
///
/// The plan (UDP upstreams vs exit-node DoH) is computed here from the current view; both branches
/// route through `recursive_plan`/the `decide`-built upstreams, so the IPv4-only filter at
/// `magic_dns.rs:385,429` is inherited (we never build a `SocketAddr` here). The `servfail` fallback
/// is carried into the spawned task and written on forward failure — same as before, just from the
/// spawned task rather than inline.
pub(super) fn plan_intercept_for(
    view: &DnsView,
    pkt: &[u8],
    allowed_src_v4: Option<&[Ipv4Addr]>,
) -> Intercept {
    let query = match classify_service_ip_for(pkt, allowed_src_v4) {
        ServiceIpPacket::Foreign => return Intercept::NotIntercepted,
        // Addressed to the service IP but not DNS: absorbed without ever consulting the responder.
        ServiceIpPacket::Absorbed { reset } => return Intercept::Absorbed { reset },
        // DNS over TCP: the connection is terminated by the service netstack, which owns the TCP
        // state machine; the responder is consulted per framed query from there, not here.
        ServiceIpPacket::DnsStream => return Intercept::DnsStream,
        ServiceIpPacket::DnsQuery(query) => query,
    };
    // The reply destination (the query's source endpoint). Bound before the `Decision::Forward`
    // arm shadows `query` with the forward's own owned query bytes.
    let src = query.src;

    match decide_for_tun(view, query.dns_payload) {
        // Malformed query: drop silently. We still consumed it (it was quad-100/UDP/53) so it must
        // NOT be forwarded to the overlay.
        None => Intercept::Dropped,
        // The size check upstream runs on a locally-composed answer too (Go `Resolver.Query`
        // calls `checkResponseSizeAndSetTC` right after `respond`): a quad-100 UDP client that
        // advertised an EDNS buffer smaller than the answer we built is owed the `TC` bit.
        Some(Decision::Reply(response)) => Intercept::Reply {
            response: check_response_size_and_set_tc(
                query.dns_payload,
                response,
                ClientTransport::Udp,
            ),
            src,
        },
        // Forward via host underlay `SO_MARK` socket (or overlay / exit-node DoH), mirroring the
        // netstack serve loop. The round-trip is NOT awaited here — it is handed back for the
        // pump to SPAWN (anti-HOL).
        Some(Decision::Forward {
            upstreams,
            query,
            servfail,
            recursive,
        }) => {
            let plan = tun_forward_plan(view, upstreams, recursive);
            Intercept::Forward {
                plan,
                overlay_bind_v4: view.tun_overlay_bind_v4,
                query,
                servfail,
                retry: view.upstream_tcp_retry(),
                src,
            }
        }
    }
}

pub(super) async fn send_dns_reply_on_queue(
    device: &Arc<AsyncTunTransport>,
    queue_idx: usize,
    src: SocketAddrV4,
    response: &[u8],
) {
    if let Some(pkt) = build_dns_response(src, response) {
        send_local_reply_on_queue(device, queue_idx, pkt, "magic dns tun reply").await;
    }
}

/// Write one locally-synthesized IP packet — a MagicDNS reply, or the RST answering an unserved
/// quad-100 TCP port — back into the TUN. `what` names the packet in the failure log.
pub(super) async fn send_local_reply(device: &Arc<AsyncTunTransport>, pkt: Vec<u8>, what: &str) {
    let q = device.select_tx_queue(&pkt);
    send_local_reply_on_queue(device, q, pkt, what).await;
}

pub(super) async fn send_local_reply_on_queue(
    device: &Arc<AsyncTunTransport>,
    queue_idx: usize,
    pkt: Vec<u8>,
    what: &str,
) {
    if let Err(e) = device
        .send_queue(queue_idx, core::iter::once(ts_packet::PacketMut::from(pkt)))
        .await
    {
        tracing::warn!(error = %e, what, "tun local reply send failed");
    }
}

/// Global ceiling on concurrent in-flight MagicDNS forward tasks across all TUN queues.
pub(super) const MAX_INFLIGHT_FORWARDS: usize = 256;

/// Divide [`ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP`] (`512`) across `n_queues` for
/// full-budget multi-queue uplink lanes (and downlink lanes when inline RX is disabled via
/// `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1`).
#[inline]
pub(super) const fn per_queue_lane_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP / q;
    if div < 16 { 16 } else { div }
}

/// Divide `DATAPLANE_CHANNEL_CAP - 64` (`448`) across `n_queues` for inline multi-queue direct RX
/// lanes so combined `priority + direct` downlink capacity across all `N` queues never exceeds
/// `512` batches (`<= 512` for all `1..=MAX_TUN_QUEUES`).
#[inline]
pub(super) const fn per_queue_direct_down_lane_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let budget = ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP - 64;
    let div = budget / q;
    if div < 16 { 16 } else { div }
}

/// Reserved per-queue downlink channel capacity exclusively for [`down_dispatcher`] (authenticated
/// DERP and fallback frames), isolating DERP flows from direct-UDP batch-slot exhaustion (`<= 64`
/// aggregate batches across `1..=8` queues).
#[inline]
pub(super) const fn per_queue_priority_lane_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = 64 / q;
    if div < 8 { 8 } else { div }
}

/// Divide [`MAX_INFLIGHT_FORWARDS`] across `n_queues` so multi-queue TUN uplink pumps never
/// multiply total concurrent DNS forward tasks by `N`.
#[inline]
pub(super) const fn per_queue_max_forwards(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = MAX_INFLIGHT_FORWARDS / q;
    if div < 16 { 16 } else { div }
}

/// Encrypted `(PeerId, Vec<PacketMut>)` batch handed from stage-2 [`tx_lane_worker`] to stage-3
/// [`udp_tx_worker`] so WireGuard AEAD encryption pipelines concurrently with kernel `sendmmsg`.
pub(super) type EncryptedPeerBatch = (ts_transport::PeerId, Vec<ts_packet::PacketMut>);

/// Per-queue bounded encrypted batch channel depth (`<= 64` aggregate batches across `1..=8` queues).
#[inline]
pub(super) const fn per_queue_udp_tx_cap(n_queues: usize) -> usize {
    let q = if n_queues == 0 { 1 } else { n_queues };
    let div = 64 / q;
    if div < 8 { 8 } else { div }
}

/// Non-blocking handoff onto a bounded plaintext lane channel: tail-drops and zeroizes on `Full`
/// (returning `true` so the producer stays live without growing RSS), and zeroizes + returns
/// `false` when the consumer has closed.
#[inline]
pub(super) fn try_send_plaintext_lane(
    tx: &tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>,
    batch: Vec<ts_packet::PacketMut>,
) -> bool {
    match tx.try_send(crate::dataplane::PlaintextBatch::new(batch)) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Full(dropped)) => {
            drop(dropped);
            true
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(dropped)) => {
            drop(dropped);
            false
        }
    }
}

/// Close, drain, and zeroize any queued plaintext batches remaining in a shutting-down lane receiver.
pub(super) fn drain_and_zeroize_lane_rx(
    rx: &mut tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
) {
    rx.close();
    while let Ok(rem) = rx.try_recv() {
        drop(rem);
    }
}

/// RAII guard for multi-queue plaintext uplink lane workers (`tx_lane_worker`):
/// guarantees that any in-hand `active` batch, overflow `pending` batch, and unread `lane_rx`
/// channel batches are drained and zeroized before returning to `ts_packet::pool` even when the
/// worker task is aborted (`JoinSet::abort_all`) or panics across an `.await` point.
pub(super) struct LaneWorkerGuard {
    active: Option<Vec<ts_packet::PacketMut>>,
    pending: Option<Vec<ts_packet::PacketMut>>,
    lane_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
}

impl LaneWorkerGuard {
    pub(super) fn new(
        lane_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    ) -> Self {
        Self {
            active: None,
            pending: None,
            lane_rx,
        }
    }

    #[inline]
    pub(super) fn set_pending(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.pending.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }

    #[inline]
    fn take_pending(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        self.pending.take()
    }

    #[inline]
    fn set_active(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.active.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }

    #[inline]
    fn take_active(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        self.active.take()
    }

    #[inline]
    fn rx_mut(&mut self) -> &mut tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch> {
        &mut self.lane_rx
    }
}

impl Drop for LaneWorkerGuard {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(active);
        }
        if let Some(pending) = self.pending.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(pending);
        }
        drain_and_zeroize_lane_rx(&mut self.lane_rx);
    }
}

/// Fair two-lane RAII guard for [`down_queue_worker`]: alternates `1:1` between `priority_rx`
/// (authenticated DERP / fallback frames from [`down_dispatcher`]) and `direct_rx` (inline
/// multi-queue direct/PeerRelay UDP workers), preventing uncoalesced direct-UDP bursts from
/// exhausting DERP batch slots or starving DERP service, while closing, draining, and zeroizing
/// all in-hand and queued plaintext batches on `Drop`.
pub(super) struct DownQueueWorkerGuard {
    active: Option<Vec<ts_packet::PacketMut>>,
    pending_priority: Option<Vec<ts_packet::PacketMut>>,
    pending_direct: Option<Vec<ts_packet::PacketMut>>,
    priority_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    direct_rx: Option<tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>>,
    priority_closed: bool,
    direct_closed: bool,
    prefer_priority: bool,
}

impl DownQueueWorkerGuard {
    pub(super) fn new(
        priority_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
        direct_rx: Option<tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>>,
    ) -> Self {
        let direct_closed = direct_rx.is_none();
        Self {
            active: None,
            pending_priority: None,
            pending_direct: None,
            priority_rx,
            direct_rx,
            priority_closed: false,
            direct_closed,
            prefer_priority: true,
        }
    }

    #[inline]
    fn set_active(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.active.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }

    #[inline]
    fn take_active(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        self.active.take()
    }

    #[inline]
    fn try_pop_priority(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        if let Some(p) = self.pending_priority.take() {
            self.prefer_priority = false;
            return Some(p);
        }
        if self.priority_closed {
            return None;
        }
        match self.priority_rx.try_recv() {
            Ok(b) => {
                self.prefer_priority = false;
                Some(b.into_vec())
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => None,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                self.priority_closed = true;
                None
            }
        }
    }

    #[inline]
    fn try_pop_direct(&mut self) -> Option<Vec<ts_packet::PacketMut>> {
        if let Some(p) = self.pending_direct.take() {
            self.prefer_priority = true;
            return Some(p);
        }
        if self.direct_closed {
            return None;
        }
        let Some(ref mut direct_rx) = self.direct_rx else {
            self.direct_closed = true;
            return None;
        };
        match direct_rx.try_recv() {
            Ok(b) => {
                self.prefer_priority = true;
                Some(b.into_vec())
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => None,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                self.direct_closed = true;
                None
            }
        }
    }

    /// Non-blocking fair poll returning `Ok(Some((from_priority, batch)))`, `Ok(None)` when both
    /// lanes are currently empty, or `Err(())` once both lanes have disconnected.
    pub(super) fn try_take_next(&mut self) -> Result<Option<(bool, Vec<ts_packet::PacketMut>)>, ()> {
        let picked = if self.prefer_priority {
            self.try_pop_priority()
                .map(|b| (true, b))
                .or_else(|| self.try_pop_direct().map(|b| (false, b)))
        } else {
            self.try_pop_direct()
                .map(|b| (false, b))
                .or_else(|| self.try_pop_priority().map(|b| (true, b)))
        };
        if picked.is_none() && self.priority_closed && self.direct_closed {
            Err(())
        } else {
            Ok(picked)
        }
    }

    pub(super) fn coalesce_same_source(
        &mut self,
        from_priority: bool,
        bufs: &mut Vec<ts_packet::PacketMut>,
        max_pkts: usize,
    ) {
        let (rx, pending, closed) = if from_priority {
            (
                &mut self.priority_rx,
                &mut self.pending_priority,
                &mut self.priority_closed,
            )
        } else {
            let Some(ref mut direct_rx) = self.direct_rx else {
                self.direct_closed = true;
                return;
            };
            (
                direct_rx,
                &mut self.pending_direct,
                &mut self.direct_closed,
            )
        };
        while bufs.len() < max_pkts && !*closed {
            match rx.try_recv() {
                Ok(more) => {
                    let mut more = more.into_vec();
                    let room = max_pkts - bufs.len();
                    if more.len() <= room {
                        bufs.append(&mut more);
                        ts_packet::pool::recycle_packet_vec(more);
                    } else {
                        bufs.extend(more.drain(..room));
                        if let Some(prev) = pending.replace(more) {
                            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
                        }
                        break;
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    *closed = true;
                    break;
                }
            }
        }
    }

    async fn recv_next(
        &mut self,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Option<(bool, Vec<ts_packet::PacketMut>)> {
        loop {
            if self.priority_closed && self.direct_closed {
                return None;
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => return None,
                res = self.priority_rx.recv(), if !self.priority_closed => match res {
                    Some(b) => {
                        self.prefer_priority = false;
                        return Some((true, b.into_vec()));
                    }
                    None => self.priority_closed = true,
                },
                res = async {
                    match self.direct_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => None,
                    }
                }, if !self.direct_closed => match res {
                    Some(b) => {
                        self.prefer_priority = true;
                        return Some((false, b.into_vec()));
                    }
                    None => self.direct_closed = true,
                },
            }
        }
    }
}

impl Drop for DownQueueWorkerGuard {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(active);
        }
        if let Some(p) = self.pending_priority.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(p);
        }
        if let Some(d) = self.pending_direct.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(d);
        }
        drain_and_zeroize_lane_rx(&mut self.priority_rx);
        if let Some(ref mut direct_rx) = self.direct_rx {
            drain_and_zeroize_lane_rx(direct_rx);
        }
    }
}

/// Iterator adapter that zeroizes and recycles every unyielded [`ts_packet::PacketMut`] on `Drop`,
/// ensuring decrypted plaintext passed into an `async fn` (such as `dev_down.send_queue(...)`) is
/// wiped even if the returned future is dropped by a `biased` `tokio::select!` before its first poll.
pub(crate) struct ZeroizingIter<I: Iterator<Item = ts_packet::PacketMut>>(I);

impl<I: Iterator<Item = ts_packet::PacketMut>> ZeroizingIter<I> {
    #[inline]
    pub(crate) fn new(iter: I) -> Self {
        Self(iter)
    }
}

impl<I: Iterator<Item = ts_packet::PacketMut>> Iterator for ZeroizingIter<I> {
    type Item = ts_packet::PacketMut;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<I: Iterator<Item = ts_packet::PacketMut>> Drop for ZeroizingIter<I> {
    fn drop(&mut self) {
        for pkt in self.0.by_ref() {
            ts_packet::pool::zeroize_and_recycle_packet(pkt);
        }
    }
}

/// RAII wrapper around a plaintext `Vec<PacketMut>` ensuring every remaining packet is zeroized
/// and returned to `ts_packet::pool` on early return, task cancellation, or panic.
struct PlaintextVecGuard(Vec<ts_packet::PacketMut>);

impl PlaintextVecGuard {
    #[inline]
    fn new(vec: Vec<ts_packet::PacketMut>) -> Self {
        Self(vec)
    }

    #[inline]
    fn replace(&mut self, next: Vec<ts_packet::PacketMut>) -> Vec<ts_packet::PacketMut> {
        core::mem::replace(&mut self.0, next)
    }
}

impl Drop for PlaintextVecGuard {
    fn drop(&mut self) {
        let vec = core::mem::take(&mut self.0);
        if !vec.is_empty() || vec.capacity() > 0 {
            ts_packet::pool::zeroize_and_recycle_packet_vec(vec);
        }
    }
}

/// RAII wrapper for [`down_dispatcher`]'s and single-queue `down`'s inbound plaintext channel,
/// active batch, and split overflow `pending` batch so task cancellation (`JoinSet::abort_all`) or
/// early shutdown always closes, drains, and zeroizes remaining decrypted plaintext batches.
pub(super) struct DownDispatcherGuard {
    pub(super) active: Option<Vec<ts_packet::PacketMut>>,
    pub(super) pending: Option<Vec<ts_packet::PacketMut>>,
    pub(super) down: OverlayFromDataplane,
}

impl DownDispatcherGuard {
    pub(super) fn new(down: OverlayFromDataplane) -> Self {
        Self {
            active: None,
            pending: None,
            down,
        }
    }

    #[inline]
    pub(super) fn set_pending(&mut self, batch: Vec<ts_packet::PacketMut>) {
        if let Some(prev) = self.pending.replace(batch) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(prev);
        }
    }
}

impl Drop for DownDispatcherGuard {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(active);
        }
        if let Some(pending) = self.pending.take() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(pending);
        }
        self.down.close();
        while let Ok(rem) = self.down.try_recv() {
            drop(rem);
        }
    }
}

#[inline]
fn bridge_dataplane_halted(
    bridge: Option<&Arc<crate::dataplane::DirectDatapathBridge>>,
    cached_dp: &mut Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>>,
) -> bool {
    let Some(bridge) = bridge else {
        return false;
    };
    let mut dp = cached_dp.as_ref().and_then(std::sync::Weak::upgrade);
    if dp.is_none() {
        *cached_dp = bridge.dataplane_weak();
        dp = cached_dp.as_ref().and_then(std::sync::Weak::upgrade);
    }
    dp.is_some_and(|dp| dp.is_halted())
}

/// Actor-scoped lazy DNS-over-TCP service shared across `1..=N` multi-queue `up_pump` tasks so at
/// most one `100.100.100.100:53` `smoltcp` service stack is ever instantiated, while idle nodes
/// incur zero tasks and zero socket buffers. Automatically detects unexpected service task exit
/// and respawns after `respawn_cooldown` (`1s` in production).
pub(super) struct SharedDnsTcpService {
    inner: tokio::sync::Mutex<SharedDnsTcpInner>,
    respawn_cooldown: std::time::Duration,
}

struct SharedDnsTcpInner {
    tx: Option<netstack::WakingPipeSender>,
    tasks: JoinSet<()>,
    last_init: Option<std::time::Instant>,
}

impl SharedDnsTcpService {
    pub(super) fn new() -> Arc<Self> {
        Self::build(std::time::Duration::from_secs(1))
    }

    #[cfg(test)]
    pub(super) fn new_with_cooldown(respawn_cooldown: std::time::Duration) -> Arc<Self> {
        Self::build(respawn_cooldown)
    }

    fn build(respawn_cooldown: std::time::Duration) -> Arc<Self> {
        Arc::new(Self {
            inner: tokio::sync::Mutex::new(SharedDnsTcpInner {
                tx: None,
                tasks: JoinSet::new(),
                last_init: None,
            }),
            respawn_cooldown,
        })
    }

    pub(super) async fn send_with_init<F, Fut>(&self, pkt: &[u8], init: F)
    where
        F: FnOnce() -> Fut,
        Fut: core::future::Future<Output = (netstack::WakingPipeSender, JoinSet<()>)>,
    {
        let mut guard = self.inner.lock().await;
        if guard.tx.is_some()
            && (guard.tasks.is_empty() || guard.tasks.try_join_next().is_some())
        {
            tracing::warn!(
                "shared DNS-over-TCP service task exited; resetting for re-initialization"
            );
            guard.tasks.abort_all();
            while guard.tasks.try_join_next().is_some() {}
            guard.tx = None;
        }
        if guard.tx.is_none() {
            let now = std::time::Instant::now();
            let cooled_down = guard
                .last_init
                .is_none_or(|prev| now.saturating_duration_since(prev) >= self.respawn_cooldown);
            if cooled_down {
                let (tx, tasks) = init().await;
                guard.tasks = tasks;
                guard.tx = Some(tx);
                guard.last_init = Some(std::time::Instant::now());
            }
        }
        if let Some(tx) = guard.tx.as_ref() {
            let _ = tx.try_send(pkt);
        }
    }
}

/// Run the SLOW [`Decision::Forward`] overlay round-trip and write the synthesized DNS reply back
/// into the TUN. Spawned onto the pump's `JoinSet` so it never blocks the uplink (see
/// [`plan_intercept`] / the UP pump). Mirrors the spawned forward in the netstack serve loop
/// (`magic_dns.rs:614-627`): forward over the overlay (anti-leak: never a host socket), falling back
/// to the pre-built `servfail` on failure (a soft failure for an off-tailnet name we couldn't
/// forward), then write the reply packet into the TUN.
/// The upstreams are carried in `plan` (from `decide`/`recursive_plan`, already v4-only filtered);
/// this fn never constructs an upstream `SocketAddr`, so the IPv4-only egress invariant is inherited.
/// The TUN uplink pump: the highest-traffic datapath, run as a task spawned onto the actor's
/// [`JoinSet`] when the device is built (see the StateUpdate handler). It moves application
/// packets `device -> {in-datapath MagicDNS responder | dataplane}`:
///
/// - For every received packet it runs the PURE [`plan_intercept`] against the latest MagicDNS
///   [`DnsView`] (read fresh per packet; the borrow guard is never held across an `await`):
///   - [`Intercept::NotIntercepted`] — forward the original packet to the overlay (`up`) unchanged.
///   - [`Intercept::Absorbed`] — a quad-100 packet that is not a DNS query: consumed by the service
///     IP whatever its port or protocol, never forwarded; a TCP segment gets a RST written back.
///   - [`Intercept::DnsStream`] — a quad-100 TCP/53 segment: injected into the service netstack
///     (`dns_tcp_tx`), which terminates the connection and answers it over DNS-over-TCP.
///   - [`Intercept::Dropped`] — a malformed quad-100 query: consumed, never forwarded.
///   - [`Intercept::Reply`] — an authoritative reply written straight back into the TUN INLINE
///     (the fast path — no overlay round-trip, no host socket; anti-leak).
///   - [`Intercept::Forward`] — the SLOW recursive / split-DNS overlay round-trip is SPAWNED onto
///     a local `JoinSet` ([`run_forward`]) so one slow upstream never head-of-line-blocks the
///     ENTIRE TUN uplink (all application traffic, not just DNS).
///
/// BACKPRESSURE: in-flight forwards are capped at `MAX_INFLIGHT_FORWARDS` to avoid trading
/// HOL-blocking for unbounded task growth under a DNS flood; at the cap one completed forward is
/// reaped synchronously (`join_next`) before spawning the next. This back-pressures *new DNS
/// forwards only* — the non-DNS uplink and the inline fast paths are never blocked. Returns when
/// the overlay send half (`up`) is closed (the dataplane went away).
struct CachedDirectUnderlay {
    id: ts_transport::UnderlayTransportId,
    sock: std::sync::Weak<ts_magicsock::MagicSock>,
    lookup: crate::direct::CachedPeerToDisco,
}

#[derive(Default)]
struct InlineTxState {
    dp_weak: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>>,
    scratch: ts_dataplane::async_tokio::TxInlineScratch,
    snap_cache: ts_dataplane::async_tokio::SnapCache,
    underlay_gen: u64,
    underlay: Option<CachedDirectUnderlay>,
}

async fn send_one_direct_peer_on_queue(
    sock: &ts_magicsock::MagicSock,
    queue_hint: Option<usize>,
    underlay: &mut CachedDirectUnderlay,
    shutdown: &mut watch::Receiver<bool>,
    peer_id: ts_transport::PeerId,
    pkts: Vec<ts_packet::PacketMut>,
) {
    if !*shutdown.borrow() {
        if let Some(disco_key) = underlay.lookup.resolve(peer_id) {
            let send_fut = async {
                match queue_hint {
                    Some(q) => sock.send_wireguard_batch_on_queue(q, &disco_key, &pkts).await,
                    None => sock.send_wireguard_batch(&disco_key, &pkts).await,
                }
            };
            tokio::select! {
                biased;
                res = send_fut => {
                    if let Err(e) = res {
                        tracing::trace!(error = %e, "sending direct packet inline");
                    }
                }
                _ = shutdown.changed() => {}
            }
        } else {
            tracing::trace!(%peer_id, "dropping direct packet for peer without disco key");
        }
    }
    ts_packet::pool::recycle_packet_vec(pkts);
}

#[inline]
pub(crate) fn arm_idle_trim(
    idle_trim_armed: &std::sync::atomic::AtomicBool,
    idle_trim_notify: &tokio::sync::Notify,
) {
    use std::sync::atomic::Ordering;
    if !idle_trim_armed.load(Ordering::SeqCst) && !idle_trim_armed.swap(true, Ordering::SeqCst) {
        idle_trim_notify.notify_one();
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_inline_outbound_batch(
    batch: Vec<ts_packet::PacketMut>,
    queue_hint: Option<usize>,
    udp_tx: Option<&tokio::sync::mpsc::Sender<EncryptedPeerBatch>>,
    force_inline: bool,
    up: &OverlayToDataplane,
    inline_tx: &mut InlineTxState,
    shutdown: &mut watch::Receiver<bool>,
    idle_trim_armed: &std::sync::atomic::AtomicBool,
    idle_trim_notify: &tokio::sync::Notify,
) -> bool {
    let send_via_channel = |batch: Vec<ts_packet::PacketMut>| match up.send(batch) {
        Ok(()) => {
            arm_idle_trim(idle_trim_armed, idle_trim_notify);
            true
        }
        Err(tokio::sync::mpsc::error::SendError(dropped)) => {
            ts_packet::pool::zeroize_and_recycle_packet_vec(dropped);
            false
        }
    };

    let Some(bridge) = up
        .direct_bridge()
        .filter(|b| force_inline || b.is_inline_enabled())
    else {
        return send_via_channel(batch);
    };
    if up.is_closed() {
        ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
        return false;
    }
    let mut dp = inline_tx.dp_weak.as_ref().and_then(std::sync::Weak::upgrade);
    if dp.is_none() {
        inline_tx.dp_weak = bridge.dataplane_weak();
        dp = inline_tx.dp_weak.as_ref().and_then(std::sync::Weak::upgrade);
    }
    let Some(dp) = dp else {
        return send_via_channel(batch);
    };

    let cur_ur_gen = bridge.underlay_gen();
    if inline_tx.underlay_gen != cur_ur_gen {
        inline_tx.underlay_gen = cur_ur_gen;
        inline_tx.underlay = bridge.weak_underlay().map(|entry| CachedDirectUnderlay {
            id: entry.id,
            sock: entry.sock,
            lookup: crate::direct::CachedPeerToDisco::new(entry.peer_db, entry.peer_db_gen),
        });
    }

    // Check liveness without holding a strong `Arc<MagicSock>` across `process_outbound_inline`.
    let direct_tid = inline_tx
        .underlay
        .as_ref()
        .filter(|u| u.sock.strong_count() > 0)
        .map(|u| u.id);

    up.note_activity();
    let Ok(direct_out) = dp
        .process_outbound_inline(
            &mut inline_tx.scratch,
            &mut inline_tx.snap_cache,
            batch,
            direct_tid,
        )
        .await
    else {
        return false;
    };

    if let Some(udp_tx) = udp_tx {
        async fn enqueue_encrypted(
            udp_tx: &tokio::sync::mpsc::Sender<EncryptedPeerBatch>,
            shutdown: &mut watch::Receiver<bool>,
            item: EncryptedPeerBatch,
        ) -> bool {
            match udp_tx.try_send(item) {
                Ok(()) => true,
                Err(tokio::sync::mpsc::error::TrySendError::Full(item)) => {
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => {
                            ts_packet::pool::recycle_packet_vec(item.1);
                            false
                        }
                        res = udp_tx.reserve() => match res {
                            Ok(permit) => {
                                permit.send(item);
                                true
                            }
                            Err(_) => {
                                ts_packet::pool::recycle_packet_vec(item.1);
                                false
                            }
                        },
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(dropped)) => {
                    ts_packet::pool::recycle_packet_vec(dropped.1);
                    false
                }
            }
        }

        match direct_out {
            ts_dataplane::async_tokio::DirectPeerBatches::Empty => {}
            ts_dataplane::async_tokio::DirectPeerBatches::Single(peer_id, pkts) => {
                if dp.is_halted() || *shutdown.borrow() {
                    ts_packet::pool::recycle_packet_vec(pkts);
                    return false;
                }
                if !enqueue_encrypted(udp_tx, shutdown, (peer_id, pkts)).await {
                    return false;
                }
            }
            ts_dataplane::async_tokio::DirectPeerBatches::Many(mut peer_batches) => {
                if dp.is_halted() || *shutdown.borrow() {
                    for (_, pkts) in peer_batches.drain(..) {
                        ts_packet::pool::recycle_packet_vec(pkts);
                    }
                    inline_tx.scratch.reclaim_direct_peers(peer_batches);
                    return false;
                }
                let mut failed = false;
                {
                    let mut iter = peer_batches.drain(..);
                    while let Some((peer_id, pkts)) = iter.next() {
                        if dp.is_halted() || *shutdown.borrow() {
                            ts_packet::pool::recycle_packet_vec(pkts);
                            for (_, rem) in iter {
                                ts_packet::pool::recycle_packet_vec(rem);
                            }
                            failed = true;
                            break;
                        }
                        if !enqueue_encrypted(udp_tx, shutdown, (peer_id, pkts)).await {
                            for (_, rem) in iter {
                                ts_packet::pool::recycle_packet_vec(rem);
                            }
                            failed = true;
                            break;
                        }
                    }
                }
                inline_tx.scratch.reclaim_direct_peers(peer_batches);
                if failed {
                    return false;
                }
            }
        }
        arm_idle_trim(idle_trim_armed, idle_trim_notify);
        return true;
    }

    match direct_out {
        ts_dataplane::async_tokio::DirectPeerBatches::Empty => {}
        ts_dataplane::async_tokio::DirectPeerBatches::Single(peer_id, pkts) => {
            if dp.is_halted() {
                ts_packet::pool::recycle_packet_vec(pkts);
                return false;
            }
            if let Some(u) = inline_tx.underlay.as_mut()
                && let Some(sock) = u.sock.upgrade()
            {
                send_one_direct_peer_on_queue(&sock, queue_hint, u, shutdown, peer_id, pkts).await;
            } else {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
        }
        ts_dataplane::async_tokio::DirectPeerBatches::Many(mut peer_batches) => {
            if dp.is_halted() {
                for (_, pkts) in peer_batches.drain(..) {
                    ts_packet::pool::recycle_packet_vec(pkts);
                }
                inline_tx.scratch.reclaim_direct_peers(peer_batches);
                return false;
            }
            let mut halted_mid_send = false;
            if let Some(u) = inline_tx.underlay.as_mut()
                && let Some(sock) = u.sock.upgrade()
            {
                let mut iter = peer_batches.drain(..);
                while let Some((peer_id, pkts)) = iter.next() {
                    if dp.is_halted() {
                        ts_packet::pool::recycle_packet_vec(pkts);
                        for (_, rem) in iter {
                            ts_packet::pool::recycle_packet_vec(rem);
                        }
                        halted_mid_send = true;
                        break;
                    }
                    send_one_direct_peer_on_queue(&sock, queue_hint, u, shutdown, peer_id, pkts)
                        .await;
                }
            } else {
                for (_, pkts) in peer_batches.drain(..) {
                    ts_packet::pool::recycle_packet_vec(pkts);
                }
            }
            inline_tx.scratch.reclaim_direct_peers(peer_batches);
            if halted_mid_send {
                return false;
            }
        }
    }
    arm_idle_trim(idle_trim_armed, idle_trim_notify);
    true
}

pub(super) enum OutboundHandoff {
    SingleQueue,
    MultiQueueLane(tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>),
}

#[allow(clippy::too_many_arguments)]
async fn flush_outbound_batch(
    outbound: &mut Vec<ts_packet::PacketMut>,
    handoff: &OutboundHandoff,
    up: &OverlayToDataplane,
    outbound_track: &Option<std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>>,
    inline_tx: &mut InlineTxState,
    shutdown: &mut watch::Receiver<bool>,
    idle_trim_armed: &std::sync::atomic::AtomicBool,
    idle_trim_notify: &tokio::sync::Notify,
) -> bool {
    if outbound.is_empty() {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _ = outbound_track;
    // Record locally-originated ephemeral flows so the PeerAPI datapath can reject spoofed
    // stale SYNs targeting them ([3B-3], [RT3-4]). A poisoned table must never wedge the
    // TUN uplink: packets still forward.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if let Some(outbound_track) = outbound_track.as_ref()
        && let Ok(mut track) = outbound_track.lock()
    {
        let now = std::time::Instant::now();
        for pkt in outbound.iter() {
            track.record(pkt.as_ref(), now);
        }
    }
    let batch = core::mem::replace(outbound, ts_packet::pool::acquire_packet_vec(64));

    match handoff {
        OutboundHandoff::SingleQueue => {
            execute_inline_outbound_batch(
                batch,
                None,
                None,
                false,
                up,
                inline_tx,
                shutdown,
                idle_trim_armed,
                idle_trim_notify,
            )
            .await
        }
        OutboundHandoff::MultiQueueLane(lane_tx) => {
            if up.is_closed() {
                ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
                return false;
            }
            if try_send_plaintext_lane(lane_tx, batch) {
                arm_idle_trim(idle_trim_armed, idle_trim_notify);
                true
            } else {
                false
            }
        }
    }
}

/// Parallel stage-2 TX worker for multi-queue TUN queue `queue_idx`: coalesces up to 128
/// packets in strict FIFO order from `lane_rx`, runs lock-split `DataPlane::process_outbound_inline`,
/// and pipelines encrypted batches onto stage-3 [`udp_tx_worker`] (`MagicSock` queue `queue_idx`).
pub(super) async fn tx_lane_worker(
    queue_idx: usize,
    lane_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    udp_tx: tokio::sync::mpsc::Sender<EncryptedPeerBatch>,
    up: OverlayToDataplane,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    const MAX_LANE_COALESCE: usize = 128;
    let mut guard = LaneWorkerGuard::new(lane_rx);
    let mut inline_tx = InlineTxState::default();
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || up.is_closed() {
            break;
        }
        let mut batch = if let Some(p) = guard.take_pending() {
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                guard.set_active(p);
                tokio::task::yield_now().await;
                if *shutdown.borrow() || up.is_closed() {
                    break;
                }
                guard.take_active().unwrap_or_default()
            } else {
                p
            }
        } else {
            match guard.rx_mut().try_recv() {
                Ok(b) => {
                    let b = b.into_vec();
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        guard.set_active(b);
                        tokio::task::yield_now().await;
                        if *shutdown.borrow() || up.is_closed() {
                            break;
                        }
                        guard.take_active().unwrap_or_default()
                    } else {
                        b
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break,
                        res = guard.rx_mut().recv() => match res {
                            Some(b) => b.into_vec(),
                            None => break,
                        },
                    }
                }
            }
        };
        if *shutdown.borrow() || up.is_closed() {
            ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
            break;
        }

        while batch.len() < MAX_LANE_COALESCE {
            match guard.rx_mut().try_recv() {
                Ok(more) => {
                    let mut more = more.into_vec();
                    let room = MAX_LANE_COALESCE - batch.len();
                    if more.len() <= room {
                        batch.append(&mut more);
                        ts_packet::pool::recycle_packet_vec(more);
                    } else {
                        batch.extend(more.drain(..room));
                        guard.set_pending(more);
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        if !execute_inline_outbound_batch(
            batch,
            Some(queue_idx),
            Some(&udp_tx),
            true,
            &up,
            &mut inline_tx,
            &mut shutdown,
            &idle_trim_armed,
            &idle_trim_notify,
        )
        .await
        {
            break;
        }
    }
}

/// Dedicated stage-3 encrypted UDP TX worker for multi-queue lane `queue_idx`: pipelines kernel
/// `sendmmsg` / veth softirq execution concurrently with stage-2 WireGuard AEAD in
/// [`tx_lane_worker`] while preserving strict per-queue FIFO order and `Weak`-only lifetimes.
pub(super) async fn udp_tx_worker(
    queue_idx: usize,
    udp_rx: tokio::sync::mpsc::Receiver<EncryptedPeerBatch>,
    direct_bridge: Arc<crate::dataplane::DirectDatapathBridge>,
    mut shutdown: watch::Receiver<bool>,
) {
    struct UdpTxGuard {
        active: Option<EncryptedPeerBatch>,
        pending: Option<EncryptedPeerBatch>,
        rx: tokio::sync::mpsc::Receiver<EncryptedPeerBatch>,
    }
    impl Drop for UdpTxGuard {
        fn drop(&mut self) {
            if let Some((_, pkts)) = self.active.take() {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
            if let Some((_, pkts)) = self.pending.take() {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
            while let Ok((_, pkts)) = self.rx.try_recv() {
                ts_packet::pool::recycle_packet_vec(pkts);
            }
        }
    }

    let mut guard = UdpTxGuard {
        active: None,
        pending: None,
        rx: udp_rx,
    };
    let mut cached_dp: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>> = None;
    let mut underlay_gen: u64 = 0;
    let mut underlay: Option<CachedDirectUnderlay> = None;
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp) {
            break;
        }
        let (peer_id, mut pkts) = if let Some(p) = guard.pending.take() {
            guard.active = Some(p);
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                tokio::task::yield_now().await;
                if *shutdown.borrow()
                    || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp)
                {
                    break;
                }
            }
            let Some(item) = guard.active.take() else {
                break;
            };
            item
        } else {
            match guard.rx.try_recv() {
                Ok(item) => {
                    guard.active = Some(item);
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        tokio::task::yield_now().await;
                        if *shutdown.borrow()
                            || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp)
                        {
                            break;
                        }
                    }
                    let Some(item) = guard.active.take() else {
                        break;
                    };
                    item
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break,
                        res = guard.rx.recv() => match res {
                            Some(item) => item,
                            None => break,
                        },
                    }
                }
            }
        };
        if *shutdown.borrow() || bridge_dataplane_halted(Some(&direct_bridge), &mut cached_dp) {
            ts_packet::pool::recycle_packet_vec(pkts);
            break;
        }

        while pkts.len() < 128 {
            match guard.rx.try_recv() {
                Ok((next_peer, mut more))
                    if next_peer == peer_id && pkts.len() + more.len() <= 128 =>
                {
                    pkts.append(&mut more);
                    ts_packet::pool::recycle_packet_vec(more);
                }
                Ok(other) => {
                    guard.pending = Some(other);
                    break;
                }
                Err(_) => break,
            }
        }

        let cur_ur_gen = direct_bridge.underlay_gen();
        if underlay_gen != cur_ur_gen {
            underlay_gen = cur_ur_gen;
            underlay = direct_bridge.weak_underlay().map(|entry| CachedDirectUnderlay {
                id: entry.id,
                sock: entry.sock,
                lookup: crate::direct::CachedPeerToDisco::new(entry.peer_db, entry.peer_db_gen),
            });
        }

        if let Some(u) = underlay.as_mut()
            && let Some(sock) = u.sock.upgrade()
        {
            send_one_direct_peer_on_queue(
                &sock,
                Some(queue_idx),
                u,
                &mut shutdown,
                peer_id,
                pkts,
            )
            .await;
        } else {
            ts_packet::pool::recycle_packet_vec(pkts);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn up_pump(
    dev_up: Arc<AsyncTunTransport>,
    up: OverlayToDataplane,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    dns_channel: LazyForwarderChannel,
    mtu: u16,
    self_v4_rx: watch::Receiver<Vec<Ipv4Addr>>,
    outbound_track: Option<std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>>,
    shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    up_pump_queue(
        0,
        OutboundHandoff::SingleQueue,
        SharedDnsTcpService::new(),
        dev_up,
        up,
        dns_view_rx,
        dns_channel,
        mtu,
        self_v4_rx,
        outbound_track,
        shutdown,
        idle_trim_armed,
        idle_trim_notify,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn up_pump_queue(
    queue_idx: usize,
    handoff: OutboundHandoff,
    shared_dns_tcp: Arc<SharedDnsTcpService>,
    dev_up: Arc<AsyncTunTransport>,
    up: OverlayToDataplane,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    dns_channel: LazyForwarderChannel,
    mtu: u16,
    self_v4_rx: watch::Receiver<Vec<Ipv4Addr>>,
    outbound_track: Option<std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>>,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    let max_forwards = per_queue_max_forwards(dev_up.queue_count());
    let mut forwards: JoinSet<()> = JoinSet::new();
    let mut inline_tx = InlineTxState::default();
    let mut outbound = PlaintextVecGuard::new(ts_packet::pool::acquire_packet_vec(64));
    loop {
        if *shutdown.borrow() {
            return;
        }
        let recv_res = tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            res = dev_up.recv_batch_queue_into(queue_idx, &mut outbound.0) => res,
        };
        if let Err(e) = recv_res {
            tracing::warn!(error = %e, queue = queue_idx, "tun recv error");
        }
        if !outbound
            .0
            .iter()
            .any(|p| is_ipv4_service_ip(p.as_ref()) || is_ipv6_service_ip(p.as_ref()))
        {
            if !flush_outbound_batch(
                &mut outbound.0,
                &handoff,
                &up,
                &outbound_track,
                &mut inline_tx,
                &mut shutdown,
                &idle_trim_armed,
                &idle_trim_notify,
            )
            .await
            {
                return;
            }
            while forwards.try_join_next().is_some() {}
            continue;
        }
        let mut slow_vec = outbound.replace(ts_packet::pool::acquire_packet_vec(64));
        // Reverse in place so `pop()` yields packets in FIFO order while `PlaintextVecGuard`
        // retains ownership of every unprocessed packet across all `.await` points.
        slow_vec.reverse();
        let mut slow_batch = PlaintextVecGuard::new(slow_vec);
        let mut closed = false;
        while let Some(p) = slow_batch.0.pop() {
            if !is_ipv4_service_ip(p.as_ref()) && !is_ipv6_service_ip(p.as_ref()) {
                outbound.0.push(p);
                continue;
            }
            let plan = {
                let allowed_src_v4 = self_v4_rx.borrow();
                plan_intercept_for(
                    &dns_view_rx.borrow(),
                    p.as_ref(),
                    Some(allowed_src_v4.as_slice()),
                )
            };
            match plan {
                Intercept::NotIntercepted => {
                    outbound.0.push(p);
                }
                Intercept::Dropped => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                }
                Intercept::Absorbed { reset } => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                    if let Some(reset) = reset {
                        if !flush_outbound_batch(
                            &mut outbound.0,
                            &handoff,
                            &up,
                            &outbound_track,
                            &mut inline_tx,
                            &mut shutdown,
                            &idle_trim_armed,
                            &idle_trim_notify,
                        )
                        .await
                        {
                            closed = true;
                            break;
                        }
                        send_local_reply_on_queue(
                            &dev_up,
                            queue_idx,
                            reset,
                            "service ip tcp reset",
                        )
                        .await;
                    }
                }
                Intercept::DnsStream => {
                    let p_guard = PlaintextVecGuard::new(vec![p]);
                    if !flush_outbound_batch(
                        &mut outbound.0,
                        &handoff,
                        &up,
                        &outbound_track,
                        &mut inline_tx,
                        &mut shutdown,
                        &idle_trim_armed,
                        &idle_trim_notify,
                    )
                    .await
                    {
                        drop(p_guard);
                        closed = true;
                        break;
                    }
                    let dev_for_dns = dev_up.clone();
                    let view_for_dns = dns_view_rx.clone();
                    let chan_for_dns = dns_channel.clone();
                    shared_dns_tcp
                        .send_with_init(p_guard.0[0].as_ref(), async move || {
                            let mut tasks = JoinSet::new();
                            let tx = spawn_dns_tcp_service(
                                &mut tasks,
                                dev_for_dns,
                                mtu,
                                view_for_dns,
                                chan_for_dns,
                            )
                            .await;
                            (tx, tasks)
                        })
                        .await;
                    drop(p_guard);
                }
                Intercept::Reply { response, src } => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                    if !flush_outbound_batch(
                        &mut outbound.0,
                        &handoff,
                        &up,
                        &outbound_track,
                        &mut inline_tx,
                        &mut shutdown,
                        &idle_trim_armed,
                        &idle_trim_notify,
                    )
                    .await
                    {
                        closed = true;
                        break;
                    }
                    send_dns_reply_on_queue(&dev_up, queue_idx, src, &response).await;
                }
                Intercept::Forward {
                    plan,
                    overlay_bind_v4,
                    query,
                    servfail,
                    retry,
                    src,
                } => {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                    if !flush_outbound_batch(
                        &mut outbound.0,
                        &handoff,
                        &up,
                        &outbound_track,
                        &mut inline_tx,
                        &mut shutdown,
                        &idle_trim_armed,
                        &idle_trim_notify,
                    )
                    .await
                    {
                        closed = true;
                        break;
                    }
                    while forwards.try_join_next().is_some() {}
                    if forwards.len() >= max_forwards {
                        tracing::debug!(
                            max = max_forwards,
                            queue = queue_idx,
                            "magic dns tun drop: at max in-flight forwards"
                        );
                        continue;
                    }
                    forwards.spawn(run_forward(
                        dev_up.clone(),
                        overlay_bind_v4,
                        plan,
                        query,
                        servfail,
                        retry,
                        src,
                    ));
                }
            }
        }
        drop(slow_batch);
        if closed
            || !flush_outbound_batch(
                &mut outbound.0,
                &handoff,
                &up,
                &outbound_track,
                &mut inline_tx,
                &mut shutdown,
                &idle_trim_armed,
                &idle_trim_notify,
            )
            .await
        {
            return;
        }
        while forwards.try_join_next().is_some() {}
    }
}

/// Dedicated per-queue TUN TX worker (`0..device.queue_count()`): alternates fairly between
/// `priority_rx` (authenticated DERP / fallback frames from [`down_dispatcher`]) and `direct_rx`
/// (inline multi-queue direct/PeerRelay UDP decryption workers), coalescing up to 128 flow-hashed
/// packets in FIFO order and writing them to `TUN[queue_idx]` using its private `GroTable`.
pub(super) async fn down_queue_worker(
    queue_idx: usize,
    dev_down: Arc<AsyncTunTransport>,
    priority_rx: tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>,
    lane_rx: Option<tokio::sync::mpsc::Receiver<crate::dataplane::PlaintextBatch>>,
    direct_bridge: Option<Arc<crate::dataplane::DirectDatapathBridge>>,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    const MAX_DOWN_COALESCED_PKTS: usize = 128;
    let mut guard = DownQueueWorkerGuard::new(priority_rx, lane_rx);
    let mut cached_dp: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>> = None;
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            break;
        }
        let (from_priority, mut bufs) = match guard.try_take_next() {
            Ok(Some((from_prio, b))) => {
                fast_turns = fast_turns.saturating_add(1);
                if fast_turns >= 16 {
                    fast_turns = 0;
                    guard.set_active(b);
                    tokio::task::yield_now().await;
                    if *shutdown.borrow()
                        || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp)
                    {
                        break;
                    }
                    (from_prio, guard.take_active().unwrap_or_default())
                } else {
                    (from_prio, b)
                }
            }
            Err(()) => break,
            Ok(None) => {
                fast_turns = 0;
                let Some(next) = guard.recv_next(&mut shutdown).await else {
                    break;
                };
                next
            }
        };
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
            break;
        }

        guard.coalesce_same_source(from_priority, &mut bufs, MAX_DOWN_COALESCED_PKTS);

        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
            break;
        }
        let z_drain = ZeroizingIter::new(bufs.drain(..));
        let send_res = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                ts_packet::pool::recycle_packet_vec(bufs);
                break;
            }
            res = dev_down.send_queue(queue_idx, z_drain) => res,
        };
        ts_packet::pool::recycle_packet_vec(bufs);
        arm_idle_trim(&idle_trim_armed, &idle_trim_notify);
        if let Err(e) = send_res {
            tracing::warn!(error = %e, queue = queue_idx, "tun multiqueue send error");
        }
    }
}

/// Fan out a decrypted inbound plaintext batch across `1..=MAX_TUN_QUEUES` inner-flow-hashed TUN
/// downlink lanes in a single pass.
///
/// When every packet in `bufs` hashes to the same queue `q0` (the common case for single-flow UDP
/// GRO or per-peer bursts), `bufs` is handed directly to `lane_txs[q0]` with zero intermediate
/// `Vec` allocations or element moves. Mixed-flow batches partition packets into per-queue pooled
/// `Vec<PacketMut>` buckets preserving per-flow FIFO order. Overloaded (`Full`) lanes tail-drop
/// and zeroize only their own batch while returning `true`; returns `false` if `lane_txs` is empty
/// or any target lane has closed.
pub(crate) fn dispatch_plaintext_to_tun_lanes(
    lane_txs: &[tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>],
    mut bufs: Vec<ts_packet::PacketMut>,
) -> bool {
    if bufs.is_empty() {
        ts_packet::pool::recycle_packet_vec(bufs);
        return true;
    }
    if lane_txs.is_empty() {
        ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
        return false;
    }
    let n_queues = lane_txs.len().min(ts_transport::tun::MAX_TUN_QUEUES);
    if n_queues == 1 {
        return try_send_plaintext_lane(&lane_txs[0], bufs);
    }

    let q0 = ts_transport::tun::select_tun_tx_queue(bufs[0].as_ref(), n_queues);
    let mut first_mismatch: Option<(usize, usize)> = None;
    for (offset, pkt) in bufs[1..].iter().enumerate() {
        let q = ts_transport::tun::select_tun_tx_queue(pkt.as_ref(), n_queues);
        if q != q0 {
            first_mismatch = Some((offset + 1, q));
            break;
        }
    }
    let Some((mismatch_idx, q_mismatch)) = first_mismatch else {
        return try_send_plaintext_lane(&lane_txs[q0], bufs);
    };

    struct PlaintextBucketsGuard(
        [Vec<ts_packet::PacketMut>; ts_transport::tun::MAX_TUN_QUEUES],
    );
    impl Drop for PlaintextBucketsGuard {
        fn drop(&mut self) {
            for slot in &mut self.0 {
                let batch = core::mem::take(slot);
                if !batch.is_empty() || batch.capacity() > 0 {
                    ts_packet::pool::zeroize_and_recycle_packet_vec(batch);
                }
            }
        }
    }

    let mut buckets = PlaintextBucketsGuard(core::array::from_fn(|_| Vec::new()));
    let mut z_drain = ZeroizingIter::new(bufs.drain(..));
    buckets.0[q0] = ts_packet::pool::acquire_packet_vec(mismatch_idx.max(16));
    for _ in 0..mismatch_idx {
        if let Some(pkt) = z_drain.next() {
            buckets.0[q0].push(pkt);
        }
    }

    if let Some(pkt) = z_drain.next() {
        buckets.0[q_mismatch] = ts_packet::pool::acquire_packet_vec(16);
        buckets.0[q_mismatch].push(pkt);
    }

    for pkt in z_drain {
        let q = ts_transport::tun::select_tun_tx_queue(pkt.as_ref(), n_queues);
        if buckets.0[q].is_empty() {
            buckets.0[q] = ts_packet::pool::acquire_packet_vec(16);
        }
        buckets.0[q].push(pkt);
    }
    ts_packet::pool::recycle_packet_vec(bufs);

    let mut any_closed = false;
    for (tx, slot) in lane_txs[..n_queues]
        .iter()
        .zip(buckets.0[..n_queues].iter_mut())
    {
        if !slot.is_empty() {
            let batch = core::mem::take(slot);
            if !try_send_plaintext_lane(tx, batch) {
                any_closed = true;
            }
        }
    }
    !any_closed
}

/// Demultiplex decrypted inbound batches from `OverlayFromDataplane` across `N` inner-flow-hashed
/// TUN TX queues while driving periodic idle buffer trimming across all queues.
pub(super) async fn down_dispatcher(
    dev_down: Arc<AsyncTunTransport>,
    down: OverlayFromDataplane,
    lane_txs: Vec<tokio::sync::mpsc::Sender<crate::dataplane::PlaintextBatch>>,
    _direct_lanes_keepalive: Option<Arc<crate::dataplane::DirectOverlayDownLanes>>,
    direct_bridge: Option<Arc<crate::dataplane::DirectDatapathBridge>>,
    mut shutdown: watch::Receiver<bool>,
    idle_trim_armed: Arc<std::sync::atomic::AtomicBool>,
    idle_trim_notify: Arc<tokio::sync::Notify>,
) {
    const MAX_DOWN_COALESCED_PKTS: usize = 128;
    const IDLE_TRIM_AFTER: std::time::Duration = ts_packet::pool::POOL_IDLE_TRIM;
    let mut guard = DownDispatcherGuard::new(down);
    let mut cached_dp: Option<std::sync::Weak<ts_dataplane::async_tokio::DataPlane>> = None;
    let mut idle_wait: Option<std::time::Duration> = None;
    let mut fast_turns: u8 = 0;

    loop {
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            break;
        }
        let mut bufs = if let Some(p) = guard.pending.take() {
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                guard.active = Some(p);
                tokio::task::yield_now().await;
                if *shutdown.borrow()
                    || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp)
                {
                    break;
                }
                guard.active.take().unwrap_or_default()
            } else {
                p
            }
        } else {
            match guard.down.try_recv() {
                Ok(bufs) => {
                    let bufs = bufs.into_vec();
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        guard.active = Some(bufs);
                        tokio::task::yield_now().await;
                        if *shutdown.borrow()
                            || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp)
                        {
                            break;
                        }
                        guard.active.take().unwrap_or_default()
                    } else {
                        bufs
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    if let Some(wait) = idle_wait {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = tokio::time::timeout(wait, guard.down.recv()) => match res {
                                Ok(Some(bufs)) => bufs.into_vec(),
                                Ok(None) => break,
                                Err(_elapsed) => {
                                    idle_trim_armed.store(false, std::sync::atomic::Ordering::SeqCst);
                                    idle_wait = dev_down.trim_idle_buffers().await;
                                    continue;
                                }
                            }
                        }
                    } else if idle_trim_armed.load(std::sync::atomic::Ordering::SeqCst) {
                        idle_wait = Some(IDLE_TRIM_AFTER);
                        continue;
                    } else {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = guard.down.recv() => {
                                let Some(bufs) = res else {
                                    break;
                                };
                                bufs.into_vec()
                            }
                            () = idle_trim_notify.notified() => {
                                idle_wait = Some(IDLE_TRIM_AFTER);
                                continue;
                            }
                        }
                    }
                }
            }
        };
        if *shutdown.borrow() || bridge_dataplane_halted(direct_bridge.as_ref(), &mut cached_dp) {
            ts_packet::pool::zeroize_and_recycle_packet_vec(bufs);
            break;
        }

        while bufs.len() < MAX_DOWN_COALESCED_PKTS {
            match guard.down.try_recv() {
                Ok(more) => {
                    let mut more = more.into_vec();
                    let room = MAX_DOWN_COALESCED_PKTS - bufs.len();
                    if more.len() <= room {
                        bufs.append(&mut more);
                        ts_packet::pool::recycle_packet_vec(more);
                    } else {
                        bufs.extend(more.drain(..room));
                        guard.set_pending(more);
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        if bufs.is_empty() {
            ts_packet::pool::recycle_packet_vec(bufs);
            continue;
        }

        if !dispatch_plaintext_to_tun_lanes(&lane_txs, bufs) {
            break;
        }
        idle_wait = Some(IDLE_TRIM_AFTER);
    }

    tracing::warn!("tun multiqueue downlink dispatcher shut down!");
}

pub(super) async fn run_forward(
    device: Arc<AsyncTunTransport>,
    overlay_bind_v4: Option<Ipv4Addr>,
    plan: TunForwardPlan,
    query: Vec<u8>,
    servfail: Vec<u8>,
    retry: TcpRetry,
    src: SocketAddrV4,
) {
    let response = match plan {
        TunForwardPlan::Upstreams(hops) => {
            forward_query_tun(
                overlay_bind_v4,
                &hops,
                &query,
                servfail,
                ClientTransport::Udp,
                retry,
            )
            .await
        }
        TunForwardPlan::Doh(addr) => {
            crate::peerapi_doh::forward_doh_tun_host(
                overlay_bind_v4,
                addr,
                &query,
                servfail,
                ClientTransport::Udp,
            )
            .await
        }
    };
    if let Some(pkt) = build_dns_response(src, &response) {
        send_local_reply(&device, pkt, "magic dns tun forwarded reply").await;
    }
}

/// Per-direction TCP buffer for the service netstack's sockets.
///
/// The netstack allocates one buffer of this size for rx and another for tx on **every** TCP socket
/// it creates, eagerly (there is no window auto-tuning — see
/// [`Config::tcp_buffer_size`](netstack::netcore::Config::tcp_buffer_size)). The workspace default
/// is 256 KiB, sized for bulk application flows; the only thing this netstack ever carries is a DNS
/// message, which a `u16` length prefix caps at 64 KiB and which is in practice a few hundred bytes.
/// 16 KiB keeps a stalled connection's footprint at ~32 KiB instead of ~512 KiB, and cannot throttle
/// anything: a DNS exchange is one round trip, not a bandwidth-delay product.
const DNS_TCP_BUFFER: usize = 16 * 1024;

/// Accept-backlog for the service netstack's DNS listener.
///
/// Each queued half-open connection still pins two [`DNS_TCP_BUFFER`]-sized buffers, so the bound
/// is what stops
/// a SYN flood aimed at `100.100.100.100:53` — a *local* one, since only this host can reach the
/// service IP — from growing the socket set. The clients are this host's own stub resolvers, so
/// the queue never needs to be deep; the workspace default of 128 is sized for a public listener.
const DNS_TCP_BACKLOG: usize = 16;

/// Stand up the netstack that terminates quad-100 TCP, and start the DNS-over-TCP server on it.
///
/// TUN mode has no application netstack — that is the whole point of the mode — so a TCP connection
/// to `100.100.100.100:53` has nothing to terminate it, and before this every such segment was
/// answered with a RST. Upstream has a netstack in both modes and serves that port from it
/// (`acceptTCP`'s `hittingDNS` case, wgengine/netstack/netstack.go @
/// `9ea7cba44591e0cd840c6c94d23274dd222059bf`), so this puts one back — a small, dedicated stack
/// that owns exactly one address and one listener:
///
/// - packets in: the UP pump injects quad-100 TCP/53 segments into the returned pipe sender;
/// - packets out: this stack's downlink is written straight back into the TUN, never to the overlay;
/// - queries: [`dns_over_tcp::serve`] answers them through the same [`DnsView`] the UDP responder
///   uses, forwarding (when it must) over `forward_channel`, the OVERLAY netstack — anti-leak, a
///   host socket is never involved.
///
/// It is deliberately not the forwarder netstack: that one has any-IP acceptance on and its
/// downlink goes to the dataplane, which would put the node's own service-IP traffic on the wire.
///
/// Fail-safe rather than fail-closed, because there is nothing here to leak: if the listener cannot
/// be bound the server is not started, and the stack — which still owns `100.100.100.100` — resets
/// the connection exactly as the old code did.
pub(super) async fn spawn_dns_tcp_service(
    joinset: &mut JoinSet<()>,
    device: Arc<AsyncTunTransport>,
    mtu: u16,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    forward_channel: LazyForwarderChannel,
) -> netstack::WakingPipeSender {
    let (up_tx, mut down_rx) =
        spawn_dns_tcp_netstack(joinset, mtu, dns_view_rx, forward_channel).await;

    // Everything this stack emits is addressed to the host that opened the connection, one hop away
    // across the TUN. Write it there — never to the overlay.
    joinset.spawn(async move {
        while let Some(buf) = down_rx.recv_async().await {
            send_local_reply(&device, buf.to_vec(), "magic dns tcp reply").await;
        }
    });

    up_tx
}

/// The half of [`spawn_dns_tcp_service`] that has no TUN in it: build the stack, give it the
/// service IP, start the server, and hand both ends of its packet pipe back.
///
/// Split out so the whole thing — address assignment, listener, TCP termination, the DNS-over-TCP
/// framing and the responder behind it — is exercisable by feeding raw IP packets in one end and
/// reading raw IP packets out the other, which is exactly what the UP pump and the TUN do to it.
pub(super) async fn spawn_dns_tcp_netstack(
    joinset: &mut JoinSet<()>,
    mtu: u16,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    forward_channel: LazyForwarderChannel,
) -> (netstack::WakingPipeSender, netstack::WakingPipeReceiver) {
    let config = netstack::netcore::Config {
        // Match the TUN's MTU so the MSS this stack advertises fits the interface the segments
        // actually traverse.
        mtu: usize::from(mtu),
        tcp_buffer_size: DNS_TCP_BUFFER,
        tcp_listen_backlog: DNS_TCP_BACKLOG,
        ..Default::default()
    };
    let (
        mut netstack,
        netstack::WakingPipe {
            rx: down_rx,
            tx: up_tx,
        },
    ) = netstack::piped_ingress_bounded(config, 256, 256 * 1024);
    let channel = netstack.command_channel();

    joinset.spawn(async move {
        netstack.run_tokio().await;
        tracing::warn!("magic dns tcp netstack stopped!");
    });

    // Assign the service IP before any segment is pumped in: a stack with no address drops what it
    // cannot claim, and the run loop is already up so this round-trips.
    if let Err(e) = channel.set_ips([core::net::IpAddr::V4(MAGIC_DNS_IP)]).await {
        tracing::error!(error = %e, "magic dns tcp netstack address assignment failed; dns over tcp inert");
        return (up_tx, down_rx);
    }

    // Bind here rather than inside the server task so the listener exists before the pump can hand
    // this stack its first SYN.
    let addr = SocketAddr::V4(SocketAddrV4::new(MAGIC_DNS_IP, MAGIC_DNS_PORT));
    match channel.tcp_listen(addr).await {
        Ok(listener) => {
            joinset.spawn(crate::dns_over_tcp::serve(
                listener,
                dns_view_rx,
                forward_channel,
            ));
        }
        Err(e) => {
            tracing::error!(error = %e, %addr, "magic dns tcp listen failed; dns over tcp inert");
        }
    }

    (up_tx, down_rx)
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
struct ParsedIpv4PeerApi {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_id: u16,
    more_frags: bool,
    frag_offset: usize,
    proto: u8,
    tcp: Option<(u16, u16, u8)>,
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
fn parse_ipv4_peerapi(pkt: &[u8]) -> Option<ParsedIpv4PeerApi> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let end = if total_len == 0 {
        pkt.len()
    } else {
        total_len.min(pkt.len())
    };
    if end < ihl {
        return None;
    }
    let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_frags = (frag_field & 0x2000) != 0;
    let frag_offset = usize::from(frag_field & 0x1fff) * 8;
    let proto = pkt[9];
    let tcp = if proto == 6 && frag_offset == 0 && end >= ihl + 20 {
        let tcp = &pkt[ihl..end];
        Some((
            u16::from_be_bytes([tcp[0], tcp[1]]),
            u16::from_be_bytes([tcp[2], tcp[3]]),
            tcp[13],
        ))
    } else {
        None
    };
    Some(ParsedIpv4PeerApi {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        ip_id: u16::from_be_bytes([pkt[4], pkt[5]]),
        more_frags,
        frag_offset,
        proto,
        tcp,
    })
}

/// Match an inbound non-fragmented IPv4/TCP packet addressed to one of this node's active TUN
/// addresses on `port` so non-Linux/macOS TUN mode can terminate PeerAPI inside the WireGuard
/// datapath rather than on an unpinned host socket (`RT3 S3-5`).
#[cfg(test)]
pub(super) fn is_ipv4_tun_peerapi_tcp(pkt: &[u8], allowed_dst_v4: &[Ipv4Addr], port: u16) -> bool {
    let Some(parsed) = parse_ipv4_peerapi(pkt) else {
        return false;
    };
    if parsed.more_frags || parsed.frag_offset != 0 || parsed.proto != 6 {
        return false;
    }
    if !allowed_dst_v4.contains(&parsed.dst) {
        return false;
    }
    parsed.tcp.is_some_and(|(_, dst_port, _)| dst_port == port)
}

/// What an inbound IPv6 packet is, relative to the in-datapath PeerAPI absorb. Produced by the
/// pure [`parse_ipv6_tcp_peerapi`].
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ipv6PeerApiParse {
    /// Not TCP (or the extension-header chain hits an unrecognized next-header): no PeerAPI
    /// decision to make, the packet may pass to the host.
    NotTcp,
    /// A TCP header was reached: destination port and flags.
    Tcp { dst_port: u16, flags: u8 },
    /// A fragment header is present (first or later fragment): the packet can never be
    /// re-assembled inside our datapath, so it is fail-closed.
    Fragment,
    /// The declared IPv6 payload (or the packet itself) ended inside a header we needed.
    Truncated,
}

/// Parse the IPv6 destination and TCP destination port, walking common extension headers by
/// length (hop-by-hop, routing, destination options, fragment, AH) so an unauthenticated peer
/// cannot bypass PeerAPI absorption with a long header chain or an unrecognized AH header
/// ([3A-5], [3B-6]). The payload length is clamped to the packet, so a spoofed short/long
/// `payload_len` cannot hide or fabricate a TCP header ([3B-6]).
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
fn parse_ipv6_tcp_peerapi(pkt: &[u8]) -> Option<(std::net::Ipv6Addr, Ipv6PeerApiParse)> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let mut dst_octets = [0u8; 16];
    dst_octets.copy_from_slice(&pkt[24..40]);
    let dst = std::net::Ipv6Addr::from(dst_octets);
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let end = 40usize.saturating_add(payload_len).min(pkt.len());
    let mut next = pkt[6];
    let mut off = 40usize;
    loop {
        match next {
            6 => {
                if end.saturating_sub(off) < 20 {
                    return Some((dst, Ipv6PeerApiParse::Truncated));
                }
                let dst_port = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                let flags = pkt[off + 13];
                return Some((dst, Ipv6PeerApiParse::Tcp { dst_port, flags }));
            }
            0 | 43 | 60 => {
                if end.saturating_sub(off) < 8 {
                    return Some((dst, Ipv6PeerApiParse::Truncated));
                }
                let ext_len = (usize::from(pkt[off + 1]) + 1) * 8;
                next = pkt[off];
                off = off.saturating_add(ext_len);
            }
            51 => {
                // AH: (payload-len field + 2) * 4 bytes ([3A-5], [3B-6]).
                if end.saturating_sub(off) < 12 {
                    return Some((dst, Ipv6PeerApiParse::Truncated));
                }
                let ah_len = (usize::from(pkt[off + 1]) + 2) * 4;
                next = pkt[off];
                off = off.saturating_add(ah_len);
            }
            44 => {
                if end.saturating_sub(off) < 8 {
                    return Some((dst, Ipv6PeerApiParse::Truncated));
                }
                return Some((dst, Ipv6PeerApiParse::Fragment));
            }
            _ => return Some((dst, Ipv6PeerApiParse::NotTcp)),
        }
    }
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
const PEERAPI_FLOW_TABLE_MAX: usize = 2048;
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
const PEERAPI_FLOW_IDLE: std::time::Duration = std::time::Duration::from_secs(120);
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
pub(super) const PEERAPI_FLOWS_PER_SOURCE: usize = 64;
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
const PEERAPI_FRAGMENT_TABLE_MAX: usize = 256;
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
const PEERAPI_FRAGMENTS_PER_SOURCE: usize = 16;
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
const PEERAPI_FRAGMENT_IDLE: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
const PEERAPI_OUTBOUND_FLOW_MAX: usize = 1024;
/// FreeBSD's default ephemeral-port range starts here; inbound TCP to a local port at or above
/// it is protected by the outbound five-tuple table ([3B-3], [RT3-4]).
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
const PEERAPI_EPHEMERAL_PORT_MIN: u16 = 10000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PeerApiFlowKey {
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PeerApiFragmentKey {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    /// Layer-4 protocol, so a TCP fragment's tracking can never absorb a UDP/ICMP fragment
    /// sharing the same (src, dst, ip_id) ([3B-6]).
    proto: u8,
}

/// What the TUN down pump must do with an inbound packet when PeerAPI runs in the datapath.
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PeerApiDatapathAction {
    Pass,
    Divert,
    Drop,
}

/// Lifecycle of an inbound PeerAPI flow tracked by [`PeerApiDatapathTable`].
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerApiFlowState {
    /// Created by a pure SYN; no further segment has validated the five-tuple yet. Unvalidated
    /// entries are evicted first under pressure ([3A-6], [RT3-4]).
    SynSeen,
    /// At least one non-SYN segment has flowed on the five-tuple.
    Established,
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
struct PeerApiFlowEntry {
    state: PeerApiFlowState,
    created: std::time::Instant,
    last: std::time::Instant,
    /// A FIN has been seen: the flow is closing but kept for half-close retransmits; it still
    /// expires via the idle sweep. RST removes immediately ([3B-3], [RT3-4]).
    closing: bool,
}

/// Outbound five-tuple table shared with `up_pump`: every outbound TCP flow whose local port is
/// in the ephemeral range is recorded so a spoofed stale SYN (or any segment from the wrong
/// source) targeting that local port is dropped instead of reaching the host kernel ([3B-3],
/// [RT3-4]).
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
pub(super) struct PeerApiOutboundTable {
    flows: std::collections::HashMap<PeerApiFlowKey, std::time::Instant>,
    last_sweep: std::time::Instant,
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
impl PeerApiOutboundTable {
    pub(super) fn new() -> Self {
        Self {
            flows: std::collections::HashMap::new(),
            last_sweep: std::time::Instant::now(),
        }
    }

    /// Record/refresh an outbound TCP five-tuple on its way to the dataplane. Only flows whose
    /// local source port is in the ephemeral range are tracked, and only a SYN creates an entry
    /// (subsequent segments refresh it).
    pub(super) fn record(&mut self, pkt: &[u8], now: std::time::Instant) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return;
        }
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return;
        }
        let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (frag_field & 0x1fff) != 0 {
            // Non-first fragment: no TCP header to inspect.
            return;
        }
        let tcp = &pkt[ihl..];
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        if src_port < PEERAPI_EPHEMERAL_PORT_MIN {
            return;
        }
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let key = PeerApiFlowKey {
            src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            src_port,
            dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            dst_port,
        };
        self.sweep(now);
        if let Some(ts) = self.flows.get_mut(&key) {
            *ts = now;
            return;
        }
        if (tcp[13] & 0x02) != 0 {
            if self.flows.len() >= PEERAPI_OUTBOUND_FLOW_MAX
                && let Some(oldest) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(key, _)| *key)
            {
                self.flows.remove(&oldest);
            }
            self.flows.insert(key, now);
        }
    }

    fn sweep(&mut self, now: std::time::Instant) {
        if now.saturating_duration_since(self.last_sweep) < std::time::Duration::from_secs(1) {
            return;
        }
        self.last_sweep = now;
        self.flows
            .retain(|_, ts| now.saturating_duration_since(*ts) <= PEERAPI_FLOW_IDLE);
    }
}

/// Bounded PeerAPI datapath state: only an inbound pure SYN to a self address/peerapi port opens a
/// flow; later segments on that five-tuple may enter the netstack. IPv6 PeerAPI traffic and IPv4
/// fragments targeting PeerAPI are absorbed so they never reach the host TUN kernel.
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
pub(super) struct PeerApiDatapathTable {
    flows: std::collections::HashMap<PeerApiFlowKey, PeerApiFlowEntry>,
    /// Number of flow entries per source address, so the per-source cap is O(1) per SYN
    /// ([3A-6]).
    src_flow_counts: std::collections::HashMap<Ipv4Addr, u32>,
    fragments: std::collections::HashMap<PeerApiFragmentKey, std::time::Instant>,
    outbound: std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>,
    /// Five-tuples accepted by the in-datapath PeerAPI netstack, with the accept timestamp.
    /// Only a validated flow may become a protected `Established` entry; arbitrary ACK bytes
    /// from the wire must never pin a table slot ([3B-1]).
    validated_flows: std::sync::Arc<
        std::sync::Mutex<std::collections::HashMap<PeerApiFlowKey, std::time::Instant>>,
    >,
    last_sweep: std::time::Instant,
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
impl PeerApiDatapathTable {
    pub(super) fn new(outbound: std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>) -> Self {
        Self {
            flows: std::collections::HashMap::new(),
            src_flow_counts: std::collections::HashMap::new(),
            fragments: std::collections::HashMap::new(),
            outbound,
            validated_flows: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            last_sweep: std::time::Instant::now(),
        }
    }

    #[cfg(test)]
    pub(super) fn validated_flows_strong_count(&self) -> usize {
        std::sync::Arc::strong_count(&self.validated_flows)
    }

    /// A callback the PeerAPI netstack invokes when it accepts a validated TCP connection.
    /// The flow table uses it to distinguish real handshakes from forged ACK segments ([3B-1]).
    pub(super) fn established_marker(&self) -> EstablishedMarker {
        let validated = self.validated_flows.clone();
        EstablishedMarker(std::sync::Arc::new(
            move |src: std::net::IpAddr, src_port: u16, dst: std::net::IpAddr, dst_port: u16| {
                let (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) = (src, dst) else {
                    return;
                };
                if let Ok(mut map) = validated.lock() {
                    if map.len() >= PEERAPI_FLOW_TABLE_MAX
                        && let Some(oldest) =
                            map.iter().min_by_key(|(_, ts)| **ts).map(|(key, _)| *key)
                    {
                        map.remove(&oldest);
                    }
                    map.insert(
                        PeerApiFlowKey {
                            src,
                            src_port,
                            dst,
                            dst_port,
                        },
                        std::time::Instant::now(),
                    );
                }
            },
        ))
    }

    pub(super) fn classify(
        &mut self,
        pkt: &[u8],
        allowed_self_v4: &[Ipv4Addr],
        self_v6: Option<std::net::Ipv6Addr>,
        port: u16,
        now: std::time::Instant,
    ) -> PeerApiDatapathAction {
        self.sweep(now);
        let Some(version) = pkt.first().map(|b| b >> 4) else {
            return PeerApiDatapathAction::Pass;
        };
        match version {
            4 => self.classify_v4(pkt, allowed_self_v4, port, now),
            6 => {
                let Some(self_v6) = self_v6 else {
                    return PeerApiDatapathAction::Pass;
                };
                self.classify_v6(pkt, self_v6, port)
            }
            _ => PeerApiDatapathAction::Pass,
        }
    }

    /// IPv6 PeerAPI classification: unlike IPv4 there is no in-datapath IPv6 netstack, so the
    /// only absorbable traffic is a pure SYN to `self_v6:peerapi_port` — dropped so no flow can
    /// be set up in the first place. Non-SYN segments on that five-tuple pass: they can be a
    /// reply to a host-originated outbound flow whose ephemeral source port collides with the
    /// PeerAPI port ([3A-5]). Fragments and truncated chains to the self v6 address are dropped
    /// fail-closed ([RT3-3], [3B-6]).
    fn classify_v6(
        &mut self,
        pkt: &[u8],
        self_v6: std::net::Ipv6Addr,
        port: u16,
    ) -> PeerApiDatapathAction {
        let Some((dst, parsed)) = parse_ipv6_tcp_peerapi(pkt) else {
            return PeerApiDatapathAction::Pass;
        };
        if dst != self_v6 {
            return PeerApiDatapathAction::Pass;
        }
        match parsed {
            Ipv6PeerApiParse::NotTcp => PeerApiDatapathAction::Pass,
            Ipv6PeerApiParse::Fragment | Ipv6PeerApiParse::Truncated => PeerApiDatapathAction::Drop,
            Ipv6PeerApiParse::Tcp { dst_port, flags } => {
                if dst_port != port {
                    return PeerApiDatapathAction::Pass;
                }
                if (flags & 0x17) == 0x02 {
                    PeerApiDatapathAction::Drop
                } else {
                    PeerApiDatapathAction::Pass
                }
            }
        }
    }

    fn classify_v4(
        &mut self,
        pkt: &[u8],
        allowed_self_v4: &[Ipv4Addr],
        port: u16,
        now: std::time::Instant,
    ) -> PeerApiDatapathAction {
        // A sub-header-sized IPv4 packet is malformed (total_len < ihl is illegal), and a tiny
        // first fragment arrives truncated on the wire: neither the protocol nor the destination
        // address can be read from it, and passing it lets the host kernel re-assemble around
        // the datapath ([RT3-3]). Fail closed.
        if pkt.len() < 20 {
            return PeerApiDatapathAction::Drop;
        }
        let Some(parsed) = parse_ipv4_peerapi(pkt) else {
            return PeerApiDatapathAction::Drop;
        };
        // ANY IPv4 TCP fragment addressed to a self v4 address is dropped fail-closed: a short
        // first fragment carries no TCP header (so the PeerAPI port cannot be checked), an
        // out-of-order later fragment cannot be referenced against tracking, and passing either
        // lets the host kernel re-assemble around the datapath ([RT3-3]). First fragments are
        // recorded (with their protocol) so the fragment table stays bounded per source
        // ([3B-6]).
        if parsed.more_frags || parsed.frag_offset != 0 {
            if parsed.proto == 6 && allowed_self_v4.contains(&parsed.dst) {
                if parsed.frag_offset == 0 {
                    let key = PeerApiFragmentKey {
                        src: parsed.src,
                        dst: parsed.dst,
                        id: parsed.ip_id,
                        proto: parsed.proto,
                    };
                    self.record_fragment(key, now);
                }
                return PeerApiDatapathAction::Drop;
            }
            return PeerApiDatapathAction::Pass;
        }
        if parsed.proto != 6 || !allowed_self_v4.contains(&parsed.dst) {
            return PeerApiDatapathAction::Pass;
        }
        let Some((src_port, dst_port, flags)) = parsed.tcp else {
            return PeerApiDatapathAction::Pass;
        };
        if dst_port != port {
            return self
                .classify_local_port(parsed.src, src_port, parsed.dst, dst_port, flags, now);
        }
        let key = PeerApiFlowKey {
            src: parsed.src,
            src_port,
            dst: parsed.dst,
            dst_port,
        };
        if (flags & 0x17) == 0x02 {
            // Strict pure SYN: FIN/RST/ACK set anywhere means this is not a fresh connection
            // attempt ([3A-6], [RT3-4]).
            return self.insert_flow(key, now);
        }
        let validated_at = self
            .validated_flows
            .lock()
            .ok()
            .and_then(|map| map.get(&key).copied());
        if let Some(entry) = self.flows.get_mut(&key) {
            entry.last = now;
            if (flags & 0x04) != 0 {
                // RST tears the flow down immediately ([3B-3], [RT3-4]).
                self.remove_flow(key);
                return PeerApiDatapathAction::Divert;
            }
            if (flags & 0x01) != 0 {
                // FIN marks the flow closing; it is kept so half-close retransmits still reach
                // the netstack, and the idle sweep reclaims it ([3B-3], [RT3-4]).
                entry.closing = true;
            }
            if validated_at.is_some_and(|at| at >= entry.created) {
                entry.state = PeerApiFlowState::Established;
            }
            return PeerApiDatapathAction::Divert;
        }
        PeerApiDatapathAction::Pass
    }

    /// Inbound TCP to a local port other than the PeerAPI port. Local ports in the ephemeral
    /// range are protected by the outbound five-tuple table: a segment matching a tracked
    /// outbound flow passes; a segment from the wrong source targeting a local port a tracked
    /// outbound flow currently uses is dropped. Untracked ports pass so inbound services on
    /// non-Linux/macOS hosts (where the datapath owns all local-port traffic) are not denied;
    /// the kernel rejects unsolicited SYNs to closed host ports itself.
    fn classify_local_port(
        &self,
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        _flags: u8,
        now: std::time::Instant,
    ) -> PeerApiDatapathAction {
        if dst_port < PEERAPI_EPHEMERAL_PORT_MIN {
            return PeerApiDatapathAction::Pass;
        }
        let Ok(mut outbound) = self.outbound.lock() else {
            // Poisoned by a panicking pump task: fail closed.
            return PeerApiDatapathAction::Drop;
        };
        outbound.sweep(now);
        // An inbound segment corresponds to the outbound flow with the five-tuple reversed: a
        // reply to (dst:port <- src:port) matches the recorded outbound (dst:port -> src:port).
        let reply_key = PeerApiFlowKey {
            src: dst,
            src_port: dst_port,
            dst: src,
            dst_port: src_port,
        };
        if let Some(ts) = outbound.flows.get_mut(&reply_key) {
            *ts = now;
            return PeerApiDatapathAction::Pass;
        }
        if outbound
            .flows
            .keys()
            .any(|k| k.src == dst && k.src_port == dst_port)
        {
            // A tracked outbound flow owns this local port but the peer doesn't match:
            // spoofed segment targeting it ([3B-3]).
            return PeerApiDatapathAction::Drop;
        }
        // Untracked local port: pass through to the host stack. This datapath is only installed
        // on non-Linux/macOS targets, where `classify_local_port` handles every inbound segment
        // aimed at the TUN address; dropping untracked SYNs would block inbound services on
        // high ports. Tracked outbound-port hijacks remain dropped above.
        PeerApiDatapathAction::Pass
    }

    /// Try to open a flow for a strict pure SYN. Returns `Drop` when the per-source or global
    /// cap is hit and no expendable (unvalidated SYN, then closing) entry is left to evict —
    /// established flows are never evicted by a SYN flood ([3A-6], [RT3-4]).
    fn insert_flow(
        &mut self,
        key: PeerApiFlowKey,
        now: std::time::Instant,
    ) -> PeerApiDatapathAction {
        if let Some(entry) = self.flows.get_mut(&key) {
            // A fresh SYN on an existing five-tuple (including a previously Established flow
            // after FIN/RST) restarts handshake tracking: clear the validation marker and
            // return to unvalidated SynSeen so a forged FIN->SYN cannot pin an unevictable
            // Established slot (H3/3A P1).
            entry.state = PeerApiFlowState::SynSeen;
            entry.created = now;
            entry.last = now;
            entry.closing = false;
            if let Ok(mut validated) = self.validated_flows.lock() {
                validated.remove(&key);
            }
            return PeerApiDatapathAction::Divert;
        }
        if self.src_flow_counts.get(&key.src).copied().unwrap_or(0)
            >= PEERAPI_FLOWS_PER_SOURCE as u32
            && !self.evict_expendable(Some(key.src))
        {
            return PeerApiDatapathAction::Drop;
        }
        if self.flows.len() >= PEERAPI_FLOW_TABLE_MAX && !self.evict_expendable(None) {
            return PeerApiDatapathAction::Drop;
        }
        self.flows.insert(
            key,
            PeerApiFlowEntry {
                state: PeerApiFlowState::SynSeen,
                created: now,
                last: now,
                closing: false,
            },
        );
        *self.src_flow_counts.entry(key.src).or_insert(0) += 1;
        PeerApiDatapathAction::Divert
    }

    /// Evict the oldest expendable flow — unvalidated SYN first, then a closing flow —
    /// optionally restricted to one source. Returns `false` when no such entry exists.
    fn evict_expendable(&mut self, source: Option<Ipv4Addr>) -> bool {
        let pick = |(key, entry): (&PeerApiFlowKey, &PeerApiFlowEntry)| -> Option<(u8, std::time::Instant, PeerApiFlowKey)> {
            if source.is_none_or(|src| key.src == src) {
                let priority = match entry.state {
                    PeerApiFlowState::SynSeen => 0,
                    PeerApiFlowState::Established if entry.closing => 1,
                    PeerApiFlowState::Established => return None,
                };
                Some((priority, entry.last, *key))
            } else {
                None
            }
        };
        let oldest = self
            .flows
            .iter()
            .filter_map(pick)
            .min_by_key(|(priority, ts, _)| (*priority, *ts))
            .map(|(_, _, key)| key);
        if let Some(key) = oldest {
            self.remove_flow(key);
            return true;
        }
        false
    }

    fn remove_flow(&mut self, key: PeerApiFlowKey) {
        if let Ok(mut validated) = self.validated_flows.lock() {
            validated.remove(&key);
        }
        if self.flows.remove(&key).is_some()
            && let Some(count) = self.src_flow_counts.get_mut(&key.src)
        {
            *count -= 1;
            if *count == 0 {
                self.src_flow_counts.remove(&key.src);
            }
        }
    }

    fn record_fragment(&mut self, key: PeerApiFragmentKey, now: std::time::Instant) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) = self.fragments.entry(key) {
            entry.insert(now);
            return;
        }
        if self.fragments.len() >= PEERAPI_FRAGMENT_TABLE_MAX {
            let oldest = self
                .fragments
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.fragments.remove(&oldest);
            }
        }
        // Per-source cap ([3B-6]): shed this source's oldest fragment first.
        let source_count = self.fragments.keys().filter(|k| k.src == key.src).count();
        if source_count >= PEERAPI_FRAGMENTS_PER_SOURCE {
            let oldest = self
                .fragments
                .iter()
                .filter(|(k, _)| k.src == key.src)
                .min_by_key(|(_, ts)| **ts)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.fragments.remove(&oldest);
            }
        }
        self.fragments.insert(key, now);
    }

    fn sweep(&mut self, now: std::time::Instant) {
        if now.saturating_duration_since(self.last_sweep) < std::time::Duration::from_secs(1) {
            return;
        }
        self.last_sweep = now;
        let expired: Vec<PeerApiFlowKey> = self
            .flows
            .iter()
            .filter(|(_, entry)| now.saturating_duration_since(entry.last) > PEERAPI_FLOW_IDLE)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.remove_flow(key);
        }
        self.fragments
            .retain(|_, ts| now.saturating_duration_since(*ts) <= PEERAPI_FRAGMENT_IDLE);
    }
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
pub(super) struct EstablishedMarker(
    std::sync::Arc<dyn Fn(std::net::IpAddr, u16, std::net::IpAddr, u16) + Send + Sync + 'static>,
);

impl core::ops::Deref for EstablishedMarker {
    type Target = dyn Fn(std::net::IpAddr, u16, std::net::IpAddr, u16) + Send + Sync + 'static;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

/// Lazily build an in-datapath `smoltcp` service netstack for PeerAPI on platforms without OS TUN
/// interface pinning (`SO_BINDTODEVICE` / `IP_BOUND_IF`). Only packets decrypted by WireGuard and
/// passing the dataplane packet filter ever enter `up_tx`, and replies exit via `down_rx` into the
/// overlay uplink.
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) async fn spawn_tun_peerapi_netstack(
    joinset: &mut JoinSet<()>,
    mtu: u16,
    port: u16,
    mut self_v4_rx: watch::Receiver<Vec<Ipv4Addr>>,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: crate::packetfilter::LiveFilterRx,
    forward_channel: LazyForwarderChannel,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
    exit_proxy: Option<ts_forwarder::ProxyConfig>,
    established_marker: Option<EstablishedMarker>,
) -> (netstack::WakingPipeSender, netstack::WakingPipeReceiver) {
    let config = netstack::netcore::Config {
        mtu: usize::from(mtu),
        tcp_buffer_size: DNS_TCP_BUFFER,
        tcp_listen_backlog: DNS_TCP_BACKLOG,
        ..Default::default()
    };
    let (
        mut netstack,
        netstack::WakingPipe {
            rx: down_rx,
            tx: up_tx,
        },
    ) = netstack::piped_ingress_bounded(config, 256, 256 * 1024);
    let channel = netstack.command_channel();

    joinset.spawn(async move {
        netstack.run_tokio().await;
        tracing::warn!("tun peerapi netstack stopped!");
    });

    let initial_ips: Vec<core::net::IpAddr> = self_v4_rx
        .borrow_and_update()
        .iter()
        .copied()
        .filter(|ip| !ip.is_unspecified())
        .map(core::net::IpAddr::V4)
        .collect();
    if let Err(e) = channel.set_ips(initial_ips).await {
        tracing::error!(error = %e, "tun peerapi netstack initial IP assignment failed");
    }

    let ip_sync_ch = channel.clone();
    joinset.spawn(async move {
        while self_v4_rx.changed().await.is_ok() {
            let ips: Vec<core::net::IpAddr> = self_v4_rx
                .borrow_and_update()
                .iter()
                .copied()
                .filter(|ip| !ip.is_unspecified())
                .map(core::net::IpAddr::V4)
                .collect();
            if let Err(e) = ip_sync_ch.set_ips(ips).await {
                tracing::warn!(error = %e, "tun peerapi netstack IP sync failed");
                break;
            }
        }
    });

    // Bind before returning `(up_tx, down_rx)` so the first SYN pushed by the lazy divert path
    // never races ahead of `tcp_listen` and gets RSTed.
    use netstack::CreateSocket;
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    match channel.tcp_listen(addr).await {
        Ok(listener) => {
            joinset.spawn(crate::peerapi::serve_tun_netstack(
                listener,
                forward_channel,
                port,
                dns_view_rx,
                filter_rx,
                forward_exit_egress,
                host_resolver,
                exit_proxy,
                established_marker.map(|m| m.0),
            ));
        }
        Err(e) => {
            tracing::error!(error = %e, %addr, "tun peerapi netstack listen failed; server inert");
        }
    }

    (up_tx, down_rx)
}

/// Classify a downlink batch through [`PeerApiDatapathTable`], lazily initializing the in-datapath
/// PeerAPI service netstack via `init_tx` on first `Divert` while keeping every packet (`to_tun`,
/// the active `Divert` packet, and unconsumed tail packets) zeroization-guarded across `.await`.
#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
#[allow(clippy::too_many_arguments)]
pub(super) async fn filter_and_divert_peerapi_down_batch<F>(
    peerapi_datapath: &mut PeerApiDatapathTable,
    peerapi_tx: &mut Option<netstack::WakingPipeSender>,
    mut bufs: Vec<ts_packet::PacketMut>,
    allowed: &[Ipv4Addr],
    self_v6: Option<core::net::Ipv6Addr>,
    port: u16,
    now: std::time::Instant,
    mut init_tx: Option<F>,
) -> Vec<ts_packet::PacketMut>
where
    F: core::ops::AsyncFnOnce(EstablishedMarker) -> netstack::WakingPipeSender,
{
    let mut to_tun =
        ts_packet::pool::PlaintextBatch::new(ts_packet::pool::acquire_packet_vec(bufs.len()));
    let mut z_in = ZeroizingIter::new(bufs.drain(..));
    for raw_pkt in z_in.by_ref() {
        let pkt = ts_packet::pool::PlaintextPacket::new(raw_pkt);
        match peerapi_datapath.classify(&pkt, allowed, self_v6, port, now) {
            PeerApiDatapathAction::Pass => to_tun.push(pkt.into_inner()),
            PeerApiDatapathAction::Drop => {
                drop(pkt);
            }
            PeerApiDatapathAction::Divert => {
                // `to_tun` (`PlaintextBatch`), `pkt` (`PlaintextPacket`), and unconsumed `z_in`
                // (`ZeroizingIter`) all stay armed on the stack across `init(marker).await`
                // (`[I-R5-1]`), while `established_marker()` allocates its `Arc` closure strictly
                // once on lazy first initialization (`0` steady-state allocations).
                if peerapi_tx.is_none()
                    && let Some(init) = init_tx.take()
                {
                    let marker = peerapi_datapath.established_marker();
                    *peerapi_tx = Some(init(marker).await);
                }
                if let Some(tx) = peerapi_tx.as_ref() {
                    let _ = tx.try_send(&pkt);
                }
                drop(pkt);
            }
        }
    }
    drop(z_in);
    ts_packet::pool::recycle_packet_vec(bufs);
    to_tun.into_vec()
}
