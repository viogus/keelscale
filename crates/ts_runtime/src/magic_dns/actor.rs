//! MagicDNS responder actor, UDP answer loop, and programmatic [`Query`] message handlers.

use std::{net::SocketAddr, sync::Arc};

use netstack::{CreateSocket, netcore::Channel};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
};

#[cfg(doc)]
use crate::peerapi_doh::forward_doh;
use crate::{
    Error,
    actor::{Actor, ActorRef, Context, DelegatedReply, Message, Reply},
    env::Env,
    peer_tracker::PeerState,
};

use super::{
    ClientTransport, Decision, DnsView, MAGIC_DNS_IP, MAGIC_DNS_PORT, MAX_INFLIGHT_FORWARDS,
    RecursivePlan, UpstreamTarget, check_response_size_and_set_tc, decide, forward::response_rcode,
    forward_plan, forward_query, maybe_inject_ecs_query, peer_satisfies_exit_v4,
    record_forwarded_dns_response,
};

/// Run the receive/answer loop for the bound socket until it (or the netstack) goes away.
///
/// Authoritative answers are sent inline. Forwarded queries are handled on spawned tasks (each
/// cloning the overlay `channel`) so a slow upstream never blocks other queries.
async fn serve(
    socket: netstack::netsock::UdpSocket,
    rx: watch::Receiver<Arc<DnsView>>,
    channel: Channel,
    inflight: Arc<Semaphore>,
) {
    let socket = Arc::new(socket);
    let mut forwards = JoinSet::new();
    loop {
        let (src, buf) = match socket.recv_from_bytes().await {
            Ok(pkt) => pkt,
            Err(e) => {
                tracing::warn!(error = %e, "magic dns socket recv failed, stopping responder");
                return;
            }
        };

        // Read the freshest view per packet.
        let view = rx.borrow().clone();

        match decide(&view, &buf) {
            // Malformed query: drop silently.
            None => continue,
            Some(Decision::Reply(resp)) => {
                // Upstream runs the same size check on a locally-composed answer as on a forwarded
                // one (Go `Resolver.Query` calls `checkResponseSizeAndSetTC` right after `respond`).
                // An authoritative answer is capped at 512 bytes, but a client that advertised less
                // than that is still owed the `TC` bit.
                let resp = check_response_size_and_set_tc(&buf, resp, ClientTransport::Udp);
                if let Err(e) = socket.send_to(src, &resp).await {
                    tracing::warn!(error = %e, %src, "magic dns response send failed");
                }
            }
            Some(Decision::Forward {
                upstreams,
                query,
                servfail,
                recursive,
            }) => {
                // A recursive forward is eligible for exit-node DoH delegation; a split-DNS route
                // always stays on its configured upstreams. Decide the plan against the current
                // view so a query routed while an exit node is active egresses from that exit node.
                let plan = forward_plan(&view, upstreams, recursive);
                // Fail closed at the in-flight cap: drop the query (the stub resolver retries or
                // times out) rather than spawn an unbounded task that pins an overlay socket for up
                // to UPSTREAM_TIMEOUT. The permit is moved into the task as a named `_permit` binding
                // (NOT `let _ =`, which would drop it immediately) so it is released only when the
                // task body completes.
                let Ok(permit) = inflight.clone().try_acquire_owned() else {
                    tracing::warn!(
                        %src,
                        max = MAX_INFLIGHT_FORWARDS,
                        "magic dns drop: at max in-flight forwarded queries"
                    );
                    continue;
                };
                let socket = socket.clone();
                let channel = channel.clone();
                // Read the retry switch and optional split-route runtime off the same view this
                // query was decided against, before the spawn takes the query away from it.
                let retry = view.upstream_tcp_retry();
                let split_route = view.split_route.clone();
                forwards.spawn(async move {
                    let _permit = permit;
                    let resp = match plan {
                        RecursivePlan::Upstreams(upstreams) => {
                            // Never inject ECS on split-DNS or plain-UDP local/upstream paths.
                            forward_query(
                                &channel,
                                &upstreams,
                                &query,
                                servfail,
                                ClientTransport::Udp,
                                retry,
                            )
                            .await
                        }
                        RecursivePlan::Doh(doh_addr) => {
                            let wire_query = if recursive {
                                maybe_inject_ecs_query(split_route.as_deref(), &query)
                            } else {
                                std::borrow::Cow::Borrowed(query.as_slice())
                            };
                            crate::peerapi_doh::forward_doh_with_wire_query(
                                &channel,
                                doh_addr,
                                &query,
                                &wire_query,
                                servfail,
                                ClientTransport::Udp,
                            )
                            .await
                        }
                    };
                    record_forwarded_dns_response(split_route.as_deref(), &query, &resp);
                    if let Err(e) = socket.send_to(src, &resp).await {
                        tracing::warn!(error = %e, %src, "magic dns forwarded response send failed");
                    }
                });
            }
        }

        // Reap finished forward tasks without blocking. The unreaped completed-handle backlog is
        // bounded by MAX_INFLIGHT_FORWARDS (a task spawns only after acquiring a permit, and there
        // are at most that many), so this bounds JoinSet memory too — not just the reap cadence.
        while forwards.try_join_next().is_some() {}
    }
}

/// The MagicDNS responder actor.
///
/// Subscribes to control state (for the DNS config + self node) and peer state (for the peer
/// database), keeping a [`DnsView`] that the spawned answer loop reads for every query.
///
/// The peerAPI server task it owns also needs the live packet filter for its DoH source gate. That
/// one does **not** arrive on the bus: the `Args` carry a
/// [`LiveFilterRx`](crate::packetfilter::LiveFilterRx) written by the packet-filter updater itself,
/// because a fail-closed gate cannot use a lossy transport — see that alias for the two ways the bus
/// loses a filter, and what each one costs the gate.
pub struct MagicDnsActor {
    /// Keeps the socket-serving task alive for the lifetime of the actor.
    _joinset: JoinSet<()>,
    /// The latest view, shared with the answer loop.
    view_tx: watch::Sender<Arc<DnsView>>,
    /// The runtime [`Env`], retained so each view rebuild (the `StateUpdate` / `PeerState` handlers)
    /// can re-read the live [`Env::accept_dns`] cell. Unlike `enable_ipv6` (snapshotted once at
    /// spawn), `accept_dns` is runtime-settable via `Device::set_accept_dns`, so it must be read at
    /// rebuild time — not captured once — for a toggle to reach the served view.
    env: Env,
    /// The overlay channel, retained so the [`Query`] handler can run a query through the same
    /// forward path the serve loop uses ([`forward_query`] / [`forward_doh`], both binding
    /// `0.0.0.0:0` on this channel — never a host socket).
    channel: Channel,
    /// Shared concurrency budget with the UDP responder [`serve`] loop so programmatic [`Query`]
    /// requests never bypass [`MAX_INFLIGHT_FORWARDS`].
    inflight: Arc<Semaphore>,
}

/// A programmatic DNS query routed through the live MagicDNS responder (the `100.100.100.100` path),
/// for [`Device::query_dns`](crate::Device::query_dns). The handler synthesizes a query packet and
/// drives it through the exact same [`decide`]/forward logic as an on-the-wire query, so the result
/// (and its anti-leak posture) matches what a tailnet client would observe.
pub struct Query {
    /// The canonical name to resolve (e.g. `example.com`, no trailing dot).
    pub name: String,
    /// The DNS query type (`1`=A, `28`=AAAA, `12`=PTR, or any other RFC 1035 TYPE).
    pub qtype: u16,
}

/// The outcome of a `Query`: the raw DNS response bytes, the RCODE, and which upstream resolvers
/// (if any) were consulted. The response is returned as raw bytes (matching Go `LocalClient.QueryDNS`)
/// rather than parsed records — this fork's wire codec has no answer-record decoder.
///
/// (`Query` is the crate-internal actor message; not linked here as it is a private item — a
/// `pub` doc cannot intra-doc-link to it without erroring under the doc-lint gate.)
#[derive(Debug, Clone)]
pub struct DnsQueryResult {
    /// The raw DNS response datagram (header + question + any answer records).
    pub response: Vec<u8>,
    /// The RCODE from the response header's low 4 bits (`0`=NoError, `2`=SERVFAIL, `3`=NXDOMAIN,
    /// `5`=Refused, …).
    pub rcode: u8,
    /// The upstream resolver(s) the query was forwarded to. For a UDP forward this is the candidate
    /// list tried in order (the forwarder returns on the first that answers); for an exit-node DoH
    /// forward it is the single DoH endpoint. Empty for a locally-answered query (an authoritative
    /// tailnet name, a NODATA, or a fail-closed NXDOMAIN — nothing egressed).
    pub resolvers_consulted: Vec<SocketAddr>,
}

impl Reply for DnsQueryResult {
    type Ok = Self;
    type Error = core::convert::Infallible;

    fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
        Some(Ok(self))
    }
}

impl Actor for MagicDnsActor {
    type Args = (Env, Channel, crate::packetfilter::LiveFilterRx);
    type Error = Error;

    /// `filter_rx` is the live compiled packet filter for the peerAPI DoH source gate
    /// (`peerapi_doh::dns_source_allowed`, Go `isPeerAPIDNSAllowed`), handed in from
    /// `Runtime::spawn` rather than subscribed to here. It is deliberately not part of [`DnsView`]:
    /// it is not DNS data and it updates on its own cadence (a netmap can carry a new filter without
    /// a new DNS config, and the other way round).
    async fn on_start(
        (env, channel, filter_rx): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<crate::route_updater::ActiveExitNode>(&slf)
            .await?;

        // Seed the view with the runtime's IPv6 gate (default off) and the current accept-dns value.
        // Subsequent control/peer updates clone-and-modify this view: `enable_ipv6` (set once here)
        // is preserved, while `accept_dns` is re-read live from `Env` on every rebuild (it is
        // runtime-settable). The seed value is moot — no query is served before the first
        // StateUpdate — but seeding it keeps the pre-update view internally consistent.
        let mut seed_view = DnsView {
            enable_ipv6: env.enable_ipv6,
            accept_dns: env.accept_dns(),
            ..DnsView::default()
        };
        refresh_routing_fields(&env, &mut seed_view, None);
        let (view_tx, view_rx) = watch::channel(Arc::new(seed_view));

        let mut joinset = JoinSet::new();
        let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_FORWARDS));

        // Bind the MagicDNS socket. If the bind fails we still start (fail closed: the actor just
        // never answers anything) so a transient bind error doesn't take down the runtime.
        let addr = SocketAddr::from((MAGIC_DNS_IP, MAGIC_DNS_PORT));
        match channel.udp_bind(addr).await {
            Ok(socket) => {
                tracing::debug!(%addr, "magic dns responder bound");
                joinset.spawn(serve(
                    socket,
                    view_rx.clone(),
                    channel.clone(),
                    inflight.clone(),
                ));
            }
            Err(e) => {
                tracing::error!(error = %e, %addr, "magic dns udp bind failed; responder inert");
            }
        }

        // When this node advertises a peerAPI port, run the single peerAPI server on the same shared
        // view. It routes `/dns-query` to the exit-node DoH handler (recursive resolution gated by
        // `forward_exit_egress`, see `peerapi_doh`) and `/v0/put/<name>` to the Taildrop receive
        // handler when a store is configured (access-gated, fail-closed, see `peerapi`).
        if let Some(port) = env.peerapi_port {
            let channel = channel.clone();
            let view_rx = view_rx.clone();
            let forward_exit_egress = env.forward_exit_egress;
            joinset.spawn(crate::peerapi::serve(
                channel,
                port,
                view_rx,
                filter_rx,
                forward_exit_egress,
                env.exit_host_resolver(),
                env.exit_proxy.clone(),
            ));
        }

        Ok(Self {
            _joinset: joinset,
            view_tx,
            env,
            channel,
            inflight,
        })
    }
}

/// A bare SERVFAIL response header for a [`Query`] whose name could not be encoded into a
/// well-formed query (a non-ASCII label or an over-255-byte name). A 12-byte header with QR=1 (this
/// is a response) and RCODE=2 (server failure); no question or answer section (we never produced a
/// parseable question). Lets `query_dns` return a definite, honest RCODE instead of an empty buffer
/// that would read back as a fabricated NoError.
pub(super) fn servfail_response() -> Vec<u8> {
    let mut resp = vec![0u8; 12];
    // Flags: QR=1 (byte 2, 0x80) + RCODE=2 (low nibble of byte 3). All other bits clear.
    resp[2] = 0x80;
    resp[3] = 0x02;
    resp
}

impl Message<Query> for MagicDnsActor {
    type Reply = DelegatedReply<DnsQueryResult>;

    async fn handle(&mut self, query: Query, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        let (deleg, replier) = ctx.reply_sender();
        let Some(replier) = replier else {
            return deleg;
        };

        // Synthesize a query packet and drive it through the SAME decide/forward path the serve loop
        // uses, against the freshest view — so the result and its anti-leak posture exactly match an
        // on-the-wire query. The id is fixed (0): a programmatic query has no concurrent-demux need,
        // and `response_matches_query` validates the echoed id against this same buffer.
        //
        // Normalize the name into labels: strip a single trailing dot (an FQDN's root marker — Go's
        // `dnsname.ToFQDN` does the same) and drop empty labels. An empty label would otherwise encode
        // as a lone `0x00`, identical to the QNAME root terminator, truncating the wire query and
        // corrupting the QTYPE/QCLASS that follow.
        let trimmed = query.name.strip_suffix('.').unwrap_or(&query.name);
        let labels: Vec<String> = trimmed
            .split('.')
            .filter(|label| !label.is_empty())
            .map(str::to_owned)
            .collect();
        let qtype = match query.qtype {
            1 => crate::dns_wire::QType::A,
            28 => crate::dns_wire::QType::Aaaa,
            12 => crate::dns_wire::QType::Ptr,
            other => crate::dns_wire::QType::Other(other),
        };
        // Class IN (1) — the only class the responder serves authoritatively (a non-IN class still
        // forwards via `forward_or_nodata`, matching the on-the-wire path).
        let buf = crate::dns_wire::encode_query(0, &crate::dns_wire::Name(labels), &qtype, 1);

        let view = self.view_tx.borrow().clone();

        let immediate = match decide(&view, &buf) {
            None => Some((servfail_response(), Vec::new())),
            Some(Decision::Reply(resp)) => Some((
                check_response_size_and_set_tc(&buf, resp, ClientTransport::Udp),
                Vec::new(),
            )),
            Some(Decision::Forward {
                upstreams,
                query,
                servfail,
                recursive,
            }) => {
                let plan = forward_plan(&view, upstreams, recursive);
                if let Ok(permit) = self.inflight.clone().try_acquire_owned() {
                    while self._joinset.try_join_next().is_some() {}
                    let channel = self.channel.clone();
                    let retry = view.upstream_tcp_retry();
                    let split_route = view.split_route.clone();
                    self._joinset.spawn(async move {
                        let _permit = permit;
                        let (response, resolvers_consulted) = match plan {
                            RecursivePlan::Upstreams(upstreams) => {
                                let consulted = upstreams
                                    .iter()
                                    .flat_map(UpstreamTarget::consulted_addrs)
                                    .collect();
                                let resp = forward_query(
                                    &channel,
                                    &upstreams,
                                    &query,
                                    servfail,
                                    ClientTransport::Udp,
                                    retry,
                                )
                                .await;
                                (resp, consulted)
                            }
                            RecursivePlan::Doh(doh_addr) => {
                                let wire_query = if recursive {
                                    maybe_inject_ecs_query(split_route.as_deref(), &query)
                                } else {
                                    std::borrow::Cow::Borrowed(query.as_slice())
                                };
                                let resp = crate::peerapi_doh::forward_doh_with_wire_query(
                                    &channel,
                                    doh_addr,
                                    &query,
                                    &wire_query,
                                    servfail,
                                    ClientTransport::Udp,
                                )
                                .await;
                                (resp, vec![doh_addr])
                            }
                        };
                        record_forwarded_dns_response(split_route.as_deref(), &query, &response);
                        let rcode = response_rcode(&response).unwrap_or(0);
                        replier.send(DnsQueryResult {
                            response,
                            rcode,
                            resolvers_consulted,
                        });
                    });
                    return deleg;
                }
                tracing::warn!(
                    max = MAX_INFLIGHT_FORWARDS,
                    "magic dns query_dns drop: at max in-flight forwarded queries"
                );
                Some((servfail, Vec::new()))
            }
        };

        if let Some((response, resolvers_consulted)) = immediate {
            let rcode = response_rcode(&response).unwrap_or(0);
            replier.send(DnsQueryResult {
                response,
                rcode,
                resolvers_consulted,
            });
        }
        deleg
    }
}

fn local_private_subnets_v4(locally_advertised: &[ipnet::IpNet]) -> Vec<ipnet::Ipv4Net> {
    let mut out = Vec::new();
    for route in locally_advertised {
        let route = route.trunc();
        if ts_control::is_forbidden_non_exit_prefix(&route) {
            continue;
        }
        if let ipnet::IpNet::V4(v4) = route
            && v4.prefix_len() >= 8
            && v4.network().is_private()
            && v4.broadcast().is_private()
            && !out.contains(&v4)
        {
            out.push(v4);
        }
    }
    out
}

fn refresh_routing_fields(env: &Env, next: &mut DnsView, active_node_known: Option<bool>) {
    next.accept_routes = env.accept_routes();
    next.exit_node_configured = env.exit_node().is_some();
    next.local_subnets_v4 = local_private_subnets_v4(&env.advertised_routes());
    let self_expired_or_unsigned = next
        .self_node
        .as_ref()
        .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
    next.exit_node_unsatisfied = if !next.exit_node_configured {
        false
    } else if self_expired_or_unsigned {
        true
    } else if let Some(has_active) = active_node_known {
        !has_active
    } else {
        !next.peers.as_ref().is_some_and(|peers| {
            let owned = || {
                peers
                    .peers()
                    .iter()
                    .filter(|(pid, p)| {
                        !p.expired && !p.unsigned_peer_api_only && peers.is_tunnel_peer_owner(**pid)
                    })
                    .map(|(_, p)| p.as_ref())
            };
            let Some(id) = env.resolve_exit_node_in_tailnet(owned(), peers.local_tailnet()) else {
                return false;
            };
            owned().any(|peer| {
                peer.stable_id == id && peer_satisfies_exit_v4(peer, next.accept_routes, &id)
            })
        })
    };
    if !next.exit_node_configured || next.exit_node_unsatisfied {
        next.exit_doh = None;
    }
}

impl Message<Arc<ts_control::StateUpdate>> for MagicDnsActor {
    type Reply = ();

    async fn handle(
        &mut self,
        update: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Re-read the live accept-dns cell on every rebuild (it is runtime-settable via
        // `Device::set_accept_dns`); `enable_ipv6` is preserved from the seed (set once at spawn).
        let accept_dns = self.env.accept_dns();
        let env = self.env.clone();
        self.view_tx.send_modify(|view| {
            let mut next = (**view).clone();
            // Most responses are deltas that carry neither the DNS config nor the self node; keep
            // the last ones seen rather than resetting them (Go keeps both in its netmap until a
            // response replaces them). Resetting dropped this node's own address, which the peerAPI
            // Host check needs, and its MagicDNS config on every delta.
            if let Some(cfg) = &update.dns_config {
                next.cfg = cfg.clone();
            }
            if let Some(node) = &update.node {
                next.self_node = Some(node.clone());
            }
            next.accept_dns = accept_dns;
            refresh_routing_fields(&env, &mut next, None);
            *view = Arc::new(next);
        });
    }
}

impl Message<Arc<PeerState>> for MagicDnsActor {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        // Re-read the live accept-dns cell on every rebuild: `Device::set_accept_dns` triggers a
        // `RepublishState` that lands here, so this is the path that re-applies the gate after a
        // runtime toggle (covers the netstack responder AND the peerAPI DoH server sharing the view).
        let accept_dns = self.env.accept_dns();
        let env = self.env.clone();
        self.view_tx.send_modify(|view| {
            let had_peers = view.peers.is_some();
            let mut next = (**view).clone();
            next.peers = Some(state.peers.clone());
            next.accept_dns = accept_dns;
            if !(state.liveness_only && had_peers) {
                refresh_routing_fields(&env, &mut next, None);
            }
            *view = Arc::new(next);
        });
    }
}

impl Message<crate::route_updater::ActiveExitNode> for MagicDnsActor {
    type Reply = ();

    async fn handle(
        &mut self,
        active: crate::route_updater::ActiveExitNode,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Cache the active exit node's DoH endpoint so the serve loop delegates recursive queries
        // to it. `None` (no exit node, or one that can't proxy DNS) keeps recursion local. Resolving
        // the address here — once, from the route updater's authoritative selection — means the
        // serve loop never re-resolves the selector.
        let exit_doh = active.node.as_ref().and_then(|n| n.peerapi_doh_addr());
        let has_active = active.node.is_some();
        let env = self.env.clone();
        self.view_tx.send_modify(|view| {
            let mut next = (**view).clone();
            next.exit_doh = exit_doh;
            refresh_routing_fields(&env, &mut next, Some(has_active));
            *view = Arc::new(next);
        });
    }
}

/// Attach, replace, or detach the optional [`ts_split_route::SplitRouteRuntime`]
/// used by MagicDNS for tunnel-ECS query injection and CN CIDR answer classification.
pub struct SetSplitRouteRuntime(pub Option<Arc<ts_split_route::SplitRouteRuntime>>);

impl Message<SetSplitRouteRuntime> for MagicDnsActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: SetSplitRouteRuntime,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.view_tx.send_modify(|view| {
            let mut next = (**view).clone();
            next.split_route = msg.0;
            *view = Arc::new(next);
        });
    }
}
