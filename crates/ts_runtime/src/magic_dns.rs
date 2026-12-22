//! MagicDNS responder with a split-DNS / recursive forwarder.
//!
//! An in-netstack DNS server bound to `100.100.100.100:53`. It is authoritative for in-tailnet
//! peer names and control-pushed [`ExtraRecord`][ts_control::ExtraRecord]s, answering `A`/`AAAA`/
//! `PTR` for those directly — plus, for a peer control has marked with the `dns-subdomain-resolve`
//! node attribute ([`Node::resolves_subdomains`]), every name *under* that peer's name
//! ([`DnsView::subdomain_host_for`]). For names it is *not* authoritative for, it brings tsnet-style
//! split-DNS and recursive resolution:
//!
//! - **Split DNS** ([`DnsConfig::routes`]): the longest matching suffix route forwards the query
//!   to one of that route's upstream resolvers. A route with an **empty** upstream list is a
//!   negative route — names under it are `NXDOMAIN` (Go keeps them on the built-in resolver; for
//!   us that means fail-closed unless an overlay/extra record matched first).
//! - **Recursive** ([`DnsConfig::fallback_resolvers`] / [`DnsConfig::resolvers`]): names matching
//!   no route are forwarded to the fallback resolvers, else the global resolvers.
//! - **Fail closed**: if no route and no resolver is configured, an unknown name is `NXDOMAIN`.
//! - **A refusing upstream does not end a forward**: a `REFUSED` or `SERVFAIL` from one upstream is
//!   a *soft* error — the next upstream on the route (or in the fallback list) is tried. A refusal
//!   is relayed to the client only when every upstream refused; a mix of failures is a SERVFAIL
//!   (see [`forward_query`]).
//!
//! Anti-leak / IPv6-off posture: upstream forwarding binds `0.0.0.0:0` on the overlay netstack —
//! UDP for the query, TCP for the hop raced against it, IPv4 only either way — and never opens an
//! IPv6 socket, nor a host socket. AAAA handling is gated on [`DnsView::enable_ipv6`] (default
//! off): with the gate OFF an AAAA query for a tailnet/overlay/self name returns NoError with an
//! empty answer (NODATA) rather than the overlay v6 address — answering a v6 the IPv4-only client
//! can't route would only create dead connections and a fingerprint. With the gate ON, AAAA is
//! answered from overlay data (the v6 overlay addr), as historically. AAAA for tailnet names is
//! never forwarded to a recursive upstream regardless of the gate.
//!
//! - MagicDNS disabled (`dns_config == None` or `magic_dns == false`), OR the node does not accept
//!   the tailnet DNS config ([`DnsView::accept_dns`] is `false`, i.e. `--accept-dns` / `CorpDNS`
//!   off) => `REFUSED` for every query (the responder serves nothing, mirroring Go applying an empty
//!   `dns.Config` when `CorpDNS` is off).
//! - A qtype/class we don't serve authoritatively (anything but IN-class A/AAAA/PTR — TXT, SRV, MX,
//!   HTTPS/SVCB, a CHAOS-class query, …) => NODATA (empty NOERROR) for a tailnet-authoritative name,
//!   forwarded verbatim to upstream for an off-tailnet name — exactly like Go's resolver, NOT
//!   `REFUSED` (a stub reads REFUSED as "won't serve me" and abandons the resolver). Tailnet reverse
//!   zones (CGNAT `in-addr.arpa` / any `ip6.arpa`) still fail closed to NXDOMAIN for every qtype
//!   (never forwarded — anti-leak).
//! - A **negative** answer this node is authoritative for — an NXDOMAIN for a name inside a zone we
//!   serve (a tailnet search domain, a negative split-DNS route, or the CGNAT reverse zone), or a
//!   NODATA for such a name — carries that zone's `SOA` in the authority section, advertising a
//!   10-second negative-caching bound (RFC 2308). Without one, macOS `mDNSResponder` keeps an
//!   SOA-less negative answer on its own schedule, so a name queried shortly *before* a node was
//!   renamed to it stays unresolvable until something flushes the cache. Positive answers carry a
//!   5-second TTL for the same reason in the other direction. `SERVFAIL`, `REFUSED` and the blanket
//!   `ip6.arpa` refusal claim no zone and carry no SOA.
//! - Malformed query => dropped (no response).
//! - A reply larger than the UDP payload size the query advertised — its EDNS(0) OPT record, or 512
//!   bytes when it carried none or carried one this node will not act on (RFC 1035) — comes back
//!   with the `TC` (truncated) bit set and its body intact, so the stub resolver knows to retry over
//!   TCP ([`check_response_size_and_set_tc`]). This applies to forwarded replies, where the query is
//!   relayed verbatim and so this is what catches an upstream that ignores the size its requestor
//!   asked for, and equally to answers this node composes itself. The retry that bit asks for is served
//!   by the `dns_over_tcp` server (TUN mode), which reaches the same [`decide`] through
//!   the same view — and which is never handed a `TC` bit for size, since a TCP client has no
//!   datagram to overflow (see [`ClientTransport`]).
//! - The hop to the **upstream** resolver makes the same retry on the client's behalf: a forwarded
//!   answer that comes back with `TC` set is re-asked of the same resolver over TCP, over the same
//!   overlay netstack channel the UDP hop uses and never a host socket ([`ask_upstream`]). Without
//!   it the client's own TCP retry lands back on a UDP hop and is answered with the same truncated
//!   message, and a name whose answer does not fit a datagram simply does not resolve through this
//!   node. The TCP hop is also **raced** against a slow or failed UDP hop, as Go's forwarder races
//!   them: it joins after [`UDP_RACE_TIMEOUT`] (at once for a TCP client, or when the UDP hop has
//!   already failed), so a resolver whose UDP path drops but whose TCP path answers still resolves.
//!   Control's `dns-forwarder-disable-tcp-retries` node attribute is the *off* switch for all of it
//!   ([`DnsView::upstream_tcp_retry`]); the TCP hop is on by default.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use crate::dns_wire::{Name, QType, RData, Rcode, SoaZone, decode_query, encode_response};
use netstack::{CreateSocket, netcore::Channel};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
};
use ts_control::{DnsConfig, DnsResolver, Node};

mod forward;

#[cfg(feature = "tun")]
pub(crate) use forward::forward_query_tun;
#[cfg(test)]
use forward::{
    NO_EDNS_UDP_LIMIT, RCODE_REFUSED, UDP_RACE_TIMEOUT, UpstreamAnswer, client_udp_limit,
    forward_walk, race_udp_and_tcp, relay_soft_error, tcp_exchange,
};
use forward::{RCODE_SERVFAIL, is_valid_upstream_v4, response_rcode};
#[cfg(doc)]
use forward::{UDP_RACE_TIMEOUT, ask_upstream};
pub(crate) use forward::{
    UpstreamTransport, cap_response, check_response_size_and_set_tc, forward_query,
    response_matches_query,
};

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, DelegatedReply, Message, Reply},
    env::Env,
    peer_tracker::{PeerDb, PeerState},
};

/// How long to wait for an upstream resolver to answer a forwarded query before giving up.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Cap on concurrent in-flight forwarded queries on the local `100.100.100.100:53` responder.
///
/// Each forward is spawned onto a task that holds an overlay UDP socket until the upstream answers
/// or [`UPSTREAM_TIMEOUT`] elapses. Without a cap, a local/tailnet client spraying distinct
/// forwardable names opens unbounded concurrent overlay sockets + tasks (a resource-exhaustion DoS
/// on a slow/black-holed upstream, since each lingers for the full timeout). Bound it the same way
/// the peerAPI DoH server bounds its request handlers ([`crate::peerapi`]'s `MAX_INFLIGHT`): acquire
/// a permit before spawning and drop the query fail-closed when saturated. A dropped DNS query is a
/// benign outcome — the stub resolver simply retries or times out — and Go's resolver likewise
/// bounds outstanding forwards rather than spawning without limit.
const MAX_INFLIGHT_FORWARDS: usize = 512;
/// Cap on how much of a forwarded upstream response we relay back to the stub resolver (a single
/// UDP datagram).
///
/// This is Go's `maxResponseBytes` — `const maxResponseBytes = 4095`, defined in
/// net/dns/resolver/tsdns.go @ 9ea7cba44591e0cd840c6c94d23274dd222059bf and used by the forwarder.
/// The odd-looking 4095 is deliberate upstream: `sendUDP` reads into a `maxResponseBytes+1` buffer
/// precisely so that a 4096-byte read is *detectable* as "the answer did not fit", and then cuts the
/// reply back to 4095 and sets `TC`. A 4096-byte answer is a truncated answer everywhere else in a
/// tailnet, so it has to be one here too: relaying it whole with `TC` clear is a message a Go peer
/// would have handed its stub resolver as truncated.
///
/// *Where the bound applies differs from Go*: here it is not a read bound and it does not bound
/// memory. [`forward_query`] reads with `recv_from_bytes`, which issues `Recv { max_len: None }`, so
/// the netstack has already copied the whole queued datagram out before [`cap_response`] sees it.
/// What bounds the read is the netstack UDP socket's receive ring —
/// `netcore::Config::udp_buffer_size`, 4 KiB by default and not overridden by `ts_runtime` — and
/// smoltcp drops a datagram larger than that ring at enqueue rather than delivering a chopped one.
/// That ring is 4096 and this cap is 4095, so the ring plays exactly the part Go's `+1` byte plays:
/// the one datagram size it can deliver and this cap cannot pass is the full-ring 4096-byte answer,
/// which [`cap_response`] then chops to 4095 and marks `TC` (pinned by
/// `full_ring_datagram_is_chopped_and_marked_truncated`).
///
/// The client's query is forwarded verbatim, so a client advertising a large EDNS UDP size can
/// elicit a legitimately large (1300–4095 byte) UDP answer (big TXT sets, DNSSEC, many-record
/// round-robins). Capping at the old 1232 truncated those and set TC, forcing a TCP retry — which
/// nothing served at the time, so the large answer became unreachable. 4095 relays them intact.
///
/// It is a **datagram** bound, and since [`ask_upstream`] gained its TCP retry it is applied as one:
/// an answer that came over the TCP hop and is going back to a TCP client never crossed a datagram
/// and is not cut here (see [`cap_response`]). Every other combination is, because a UDP hop could
/// not have delivered more than the receive ring anyway and a UDP client cannot be answered with
/// more than one datagram. So an answer over 4095 bytes still reaches a UDP stub resolver as a
/// `TC`-marked 4095 bytes — which is the retry RFC 1035 §4.2.1 asks it to make, and `dns_over_tcp`
/// answers that retry whole.
pub(crate) const MAX_UPSTREAM_RESPONSE: usize = 4095;

/// The MagicDNS service IP. The netstack interface owns this address, so a `udp_bind` here
/// receives the tailnet's DNS traffic.
pub(super) const MAGIC_DNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
/// The DNS service port.
const MAGIC_DNS_PORT: u16 = 53;

/// The latest view the answer loop resolves queries against.
///
/// Updated by the actor's message handlers (from control `StateUpdate` and peer `PeerState`
/// updates) and read fresh by the answer loop for every packet.
#[derive(Clone, Default)]
pub(crate) struct DnsView {
    /// The DNS configuration. `magic_dns == false` (the default) means serve nothing.
    pub(crate) cfg: DnsConfig,
    /// The current peer database, if we've seen a peer update.
    pub(crate) peers: Option<Arc<PeerDb>>,
    /// This node, if we've seen a self-node update.
    pub(crate) self_node: Option<Node>,
    /// The peerAPI DoH socket address of the currently-selected exit node, if one is active and can
    /// proxy DNS ([`Node::peerapi_doh_addr`]). When set, the MagicDNS *client* serve loop delegates
    /// recursive resolution to this address over the overlay instead of forwarding to the locally
    /// configured upstream resolvers — so recursive DNS egresses from the exit node, not this host.
    ///
    /// Only consumed by the local MagicDNS responder's serve loop (the client side). The peerAPI
    /// DoH *server* shares this same view but ignores this field: an exit-node DNS proxy resolves
    /// recursively itself (gated by `forward_exit_egress`), it never re-delegates to its own exit
    /// node. `None` means no active exit node / no DoH delegation — recursion stays local.
    pub(crate) exit_doh: Option<SocketAddr>,
    /// Whether IPv6 is enabled on the tailnet overlay (from [`Env::enable_ipv6`], default `false`).
    ///
    /// Governs the AAAA answer path only: with the gate OFF (default) an AAAA query for a
    /// tailnet/overlay/self name is answered NoError-with-empty-answer (NODATA) instead of the
    /// overlay v6 address; with it ON, AAAA is answered from overlay data as historically. Set once
    /// from the runtime `Env` when the actor starts; never changes for the life of the runtime.
    pub(crate) enable_ipv6: bool,
    /// Whether the tailnet's DNS configuration is accepted (`--accept-dns` / `CorpDNS`, from
    /// [`Env::accept_dns`]). When `false`, [`decide`] refuses every query (the responder serves
    /// nothing), mirroring Go applying an empty `dns.Config` when `CorpDNS` is off — so a node can
    /// join for connectivity without taking over DNS.
    ///
    /// Unlike [`enable_ipv6`](DnsView::enable_ipv6) (snapshotted once at actor spawn), this is
    /// runtime-settable via `Device::set_accept_dns`, so it is re-read from the live
    /// [`Env::accept_dns`] cell on **every** view rebuild (the `StateUpdate` and `PeerState`
    /// handlers), not just at spawn — otherwise a runtime toggle would never reach the served view.
    pub(crate) accept_dns: bool,
    /// When `true` (set in TUN mode), `100.100.100.100:53` still answers authoritative tailnet
    /// `A`/`AAAA`/`PTR` queries even when `accept_dns == false` (while refusing off-tailnet forwarding
    /// and never modifying OS resolvers).
    pub(crate) serve_tailnet_when_unaccepted: bool,
    /// Host IPv4 recursive resolvers captured before Keelscale takes over `/etc/resolv.conf`,
    /// consulted only in TUN client lookups when control pushes no route and no catch-all
    /// resolvers.
    pub(crate) host_fallback_resolvers: Vec<DnsResolver>,
    /// Whether peer-advertised subnet routes are accepted on this node (`Env::accept_routes`).
    pub(crate) accept_routes: bool,
    /// Whether an exit node is currently configured (`Env::exit_node().is_some()`), independent of
    /// whether that peer is online or exposes peerAPI DoH. Used to keep DNS fail-closed inside
    /// the overlay/kill-switch whenever an exit node is selected.
    pub(crate) exit_node_configured: bool,
    /// `true` when `exit_node_configured` is `true` yet no peer currently advertises an approved
    /// IPv4 default route (`/0`). Forces recursive DNS queries to fail closed (`SERVFAIL`) rather
    /// than emitting unmarked host traffic into the main routing table or a non-exit peer.
    pub(crate) exit_node_unsatisfied: bool,
    /// Active tailnet IPv4 bound on the OS TUN interface (`keel0`), used as the explicit local bind
    /// address for unmarked overlay/exit-node DNS & DoH host sockets.
    #[cfg(feature = "tun")]
    pub(crate) tun_overlay_bind_v4: Option<Ipv4Addr>,
    /// Locally advertised private LAN IPv4 subnets excluded from overlay routing (mirrors Linux
    /// `table 5280` `RTN_THROW` exceptions).
    pub(crate) local_subnets_v4: Vec<ipnet::Ipv4Net>,
}

impl DnsView {
    #[inline]
    fn is_exit_node_configured(&self) -> bool {
        self.exit_node_configured
    }

    /// Find the node (peer or self) that answers to `name`, case/dot-insensitively.
    /// Check `self_node` first so an external or colliding peer can never shadow self.
    fn node_by_name(&self, name: &str) -> Option<Node> {
        if let Some(me) = self.self_node.as_ref().filter(|n| n.matches_name(name)) {
            return (!me.expired && !me.unsigned_peer_api_only).then(|| me.clone());
        }

        self.peers
            .as_ref()
            .and_then(|p| {
                let (id, n) = p.get(&name)?;
                p.is_tunnel_peer_owner(id).then(|| n.clone())
            })
            .filter(|n| !n.expired && !n.unsigned_peer_api_only)
    }

    /// Find the node a **parent** of `canon` names, when that node is a *subdomain host* — a node
    /// control has set the `dns-subdomain-resolve` attribute on
    /// ([`Node::resolves_subdomains`]), meaning every name under it resolves to its addresses.
    ///
    /// Mirrors the miss path of Go's resolver (`net/dns/resolver/tsdns.go`): a name that matches no
    /// host walks its parents (`util/dnsname`'s `Parent`) and answers from the first parent that is
    /// a subdomain host. The walk is over *every* parent, not one level: for a node `machine`, both
    /// `my.machine` and `be.my.machine` resolve to it.
    ///
    /// Two bounds keep the walk from becoming a wildcard:
    ///
    /// - It stops at a **tailnet search domain**. `user.ts.net` is the zone apex, not a host under
    ///   it, so the walk never climbs past it into names this node is not authoritative for.
    /// - A candidate parent must be **fully qualified** (at least two labels) and is matched
    ///   *exactly*, with no search-domain qualification. Unlike [`DnsView::resolve_addr`]'s exact
    ///   lookup, the walk must not expand a short name against the search list: the peer-name index
    ///   also holds bare hostnames, so a peer named after a public suffix (`com`, `dev`) carrying
    ///   the attribute would otherwise swallow every name under that suffix — a hijack Go cannot
    ///   perform, because its resolver does no search-list expansion at all (the client stub does).
    ///   A stub resolver qualifies a short name against the search list before asking, so the
    ///   fully-qualified form is what arrives here anyway.
    fn subdomain_host_for(&self, canon: &str) -> Option<Node> {
        let mut parent = canon;
        while let Some((_, rest)) = parent.split_once('.') {
            parent = rest;
            // A bare label is never a candidate (see the doc comment): nothing is left to walk.
            if !parent.contains('.') {
                return None;
            }
            // The tailnet zone apex itself: stop rather than climb out of the zone we serve.
            if self.cfg.search_domains.iter().any(|zone| zone == parent) {
                return None;
            }
            if let Some(node) = self.node_by_name(parent)
                && node.resolves_subdomains()
            {
                return Some(node);
            }
        }
        None
    }

    /// Resolve `canon` to an answer address of the requested family. A tailnet peer/self match
    /// wins first — tried as written and then qualified by each tailnet search domain (so a
    /// short/partially-qualified name like `host` or `host.user` still resolves to
    /// `host.user.ts.net`). Failing that, a control-pushed [`ExtraRecord`] of the matching family
    /// answers, matched as a fully-qualified name only (no search-domain expansion — like Go tsnet,
    /// ExtraRecords are authoritative FQDN entries, not subject to client search-list qualification).
    /// Only when nothing matched the name *exactly* does the subdomain-host parent walk run
    /// ([`DnsView::subdomain_host_for`]) — so an exact name always beats a parent match, as it does
    /// upstream, where the parent walk is the lookup-miss path.
    /// Still fail-closed: only ever resolves to a known tailnet peer/self or an explicitly
    /// control-pushed static record — never anything else.
    fn resolve_addr(&self, canon: &str, want_v4: bool) -> Option<IpAddr> {
        let addr_of = |node: Node| -> IpAddr {
            if want_v4 {
                IpAddr::from(node.tailnet_address.ipv4.addr())
            } else {
                IpAddr::from(node.tailnet_address.ipv6.addr())
            }
        };

        if !canon.contains('.')
            && let Some(me) = self.self_node.as_ref()
            && me
                .hostname
                .strip_suffix('.')
                .unwrap_or(&me.hostname)
                .to_ascii_lowercase()
                == canon
        {
            return (!me.expired && !me.unsigned_peer_api_only).then(|| addr_of(me.clone()));
        }
        if let Some(node) = self.node_by_name(canon) {
            return Some(addr_of(node));
        }
        for suffix in &self.cfg.search_domains {
            if let Some(node) = self.node_by_name(&format!("{canon}.{suffix}")) {
                return Some(addr_of(node));
            }
        }

        // Control-pushed static records match the fully-qualified query name only.
        let mut named_by_extra_record = false;
        for rec in &self.cfg.extra_records {
            if rec.name != canon {
                continue;
            }
            named_by_extra_record = true;
            if matches!(
                (rec.addr, want_v4),
                (IpAddr::V4(_), true) | (IpAddr::V6(_), false)
            ) {
                return Some(rec.addr);
            }
        }
        // An extra record for this exact name but of the other family means the name *exists* and
        // simply holds no address of the queried type — Go's lookup found it, so the parent walk
        // (its miss path) does not run and the answer stays NODATA.
        if named_by_extra_record {
            return None;
        }

        // Nothing answers this name exactly: fall back to a parent that resolves its subdomains.
        self.subdomain_host_for(canon).map(addr_of)
    }

    /// Find the node (peer or self) that owns the tailnet IP `ip`.
    fn node_by_ip(&self, ip: IpAddr) -> Option<Node> {
        if ip.is_unspecified() {
            return None;
        }
        if let Some(me) = self.self_node.as_ref().filter(|n| {
            IpAddr::from(n.tailnet_address.ipv4.addr()) == ip
                || IpAddr::from(n.tailnet_address.ipv6.addr()) == ip
                || n.service_addresses().contains(&ip)
        }) {
            return (!me.expired && !me.unsigned_peer_api_only).then(|| me.clone());
        }
        self.peers
            .as_ref()
            .and_then(|p| {
                let (id, n) = p.get(&ip)?;
                p.is_tunnel_peer_owner(id).then(|| n.clone())
            })
            .filter(|n| !n.expired && !n.unsigned_peer_api_only)
    }

    /// Decide how to resolve a non-overlay `name` against the split-DNS routes and recursive
    /// resolvers, returning the upstreams to forward to.
    ///
    /// Longest-suffix wins among [`DnsConfig::routes`]: a route's suffix matches `name` if `name`
    /// equals it or ends with `.suffix`. A matched route with a non-empty upstream list forwards
    /// there; a matched route with an **empty** list is a negative route ([`Upstreams::Block`] =>
    /// NXDOMAIN). With no route match, [`DnsConfig::fallback_resolvers`] (preferred) or
    /// [`DnsConfig::resolvers`] resolve recursively; if neither is configured we stay fail-closed
    /// ([`Upstreams::None`] => NXDOMAIN).
    fn route_for(&self, name: &str, use_host_fallbacks: bool) -> Upstreams<'_> {
        let mut best: Option<(&str, &Vec<DnsResolver>)> = None;
        for (suffix, upstreams) in &self.cfg.routes {
            if suffix_matches(name, suffix) && best.is_none_or(|(b, _)| suffix.len() > b.len()) {
                best = Some((suffix.as_str(), upstreams));
            }
        }

        if let Some((_, upstreams)) = best {
            return if upstreams.is_empty() {
                Upstreams::Block
            } else {
                // A deliberately-configured split-DNS route: not eligible for exit-node DoH
                // delegation — these upstreams (e.g. an internal resolver reachable over a subnet
                // route) must keep receiving the query directly.
                Upstreams::Route(upstreams)
            };
        }

        if !self.cfg.fallback_resolvers.is_empty() {
            return Upstreams::Recursive(&self.cfg.fallback_resolvers);
        }
        if !self.cfg.resolvers.is_empty() {
            return Upstreams::Recursive(&self.cfg.resolvers);
        }
        if use_host_fallbacks
            && !self.exit_node_configured
            && !self.host_fallback_resolvers.is_empty()
        {
            return Upstreams::Recursive(&self.host_fallback_resolvers);
        }
        Upstreams::None
    }

    pub(crate) fn is_overlay_routed_v4(&self, ip: Ipv4Addr, recursive: bool) -> bool {
        // Explicit split-DNS routes targeting our own local LAN subnets stay on host underlay even
        // when an exit node is configured (an exit node rejects RFC1918 LAN IPs anyway). Recursive
        // resolvers stay fail-closed inside the overlay whenever an exit node is configured.
        if !recursive && self.local_subnets_v4.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if self.exit_node_configured {
            return true;
        }
        if self.local_subnets_v4.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if self
            .self_node
            .as_ref()
            .is_some_and(|n| n.expired || n.unsigned_peer_api_only)
        {
            return false;
        }
        let Some(peers) = self.peers.as_ref() else {
            return false;
        };
        live_overlay_routed_by_peers_v4(peers, self.accept_routes, self.self_node.as_ref(), ip)
    }

    pub(crate) fn is_blocked_unrouted_overlay_v4(&self, ip: Ipv4Addr, recursive: bool) -> bool {
        let self_expired_or_unsigned = self
            .self_node
            .as_ref()
            .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
        is_blocked_unrouted_overlay_v4(
            self.peers.as_deref(),
            self.accept_routes,
            &self.local_subnets_v4,
            recursive,
            self_expired_or_unsigned,
            self.self_node.as_ref(),
            ip,
        )
    }

    /// Whether the forwarder may use TCP to an upstream resolver — to re-ask a truncated answer, or
    /// to race a slow or failed UDP hop ([`ask_upstream`]).
    ///
    /// On unless control's `dns-forwarder-disable-tcp-retries` node attribute is set on the **self**
    /// node ([`Node::disable_dns_forwarder_tcp_retries`]) — the attribute is the retry's *off*
    /// switch, not its on switch, so a node with no self-node update yet (and every tailnet that
    /// never set it) retries. Go reads the same knob at the same point:
    /// `skipTCP := skipTCPRetry() || (f.controlKnobs != nil &&
    /// f.controlKnobs.DisableDNSForwarderTCPRetries.Load())`, net/dns/resolver/forwarder.go:677 @
    /// `023255e8a27ec9f6a21d24e3eda21c052ff72af3`.
    ///
    /// Go's other disjunct, `skipTCPRetry()`, is a process-level environment knob and has no
    /// counterpart here: this tree carries no `envknob` equivalent, and the deployment switch a
    /// tailnet operator actually reaches for is the node attribute.
    pub(crate) fn upstream_tcp_retry(&self) -> TcpRetry {
        match &self.self_node {
            Some(node) if node.disable_dns_forwarder_tcp_retries() => TcpRetry::Disabled,
            _ => TcpRetry::Enabled,
        }
    }
}

fn is_valid_peer_host_v4(net: &ipnet::IpNet, ip: Ipv4Addr) -> bool {
    matches!(net, ipnet::IpNet::V4(v4) if v4.addr() == ip && ts_control::is_valid_self_v4_prefix(*v4))
}

fn live_overlay_routed_by_peers_v4(
    peers: &PeerDb,
    accept_routes: bool,
    self_node: Option<&ts_control::Node>,
    ip: Ipv4Addr,
) -> bool {
    if self_node.is_some_and(|me| crate::node_owns_single_ip(me, IpAddr::V4(ip))) {
        return false;
    }
    let vip_owners = peers.vip_owners();
    peers
        .peers()
        .iter()
        .filter(|(id, peer)| {
            !peer.expired && !peer.unsigned_peer_api_only && peers.is_tunnel_peer_owner(**id)
        })
        .any(|(id, peer)| {
            let primary = ipnet::IpNet::V4(peer.tailnet_address.ipv4);
            if (is_valid_peer_host_v4(&primary, ip)
                || peer
                    .addresses
                    .iter()
                    .any(|net| is_valid_peer_host_v4(net, ip)))
                && peers
                    .has(&IpAddr::V4(ip))
                    .filter(|o| peers.is_tunnel_peer_owner(*o))
                    == Some(*id)
            {
                return true;
            }
            peer.routes_to_install(accept_routes, None)
                .filter(|route| !ts_control::is_forbidden_non_exit_prefix(route))
                .any(|route| {
                    matches!(
                        route,
                        ipnet::IpNet::V4(v4)
                            if v4.prefix_len() >= 2
                                && v4.contains(&ip)
                                && crate::route_updater::peer_route_allowed(
                                    peers, vip_owners, *id, peer, *route,
                                )
                    )
                })
        })
}

/// Fail-closed gate preventing DNS upstreams aimed at expired/`unsigned_peer_api_only` peers,
/// any peer while self is expired/unsigned, or unverified CGNAT/non-local split-DNS targets from
/// falling through to host underlay (`[H-10]`, `Dual 3A H-2`, `RT3 #2`).
fn is_blocked_unrouted_overlay_v4(
    peers: Option<&PeerDb>,
    accept_routes: bool,
    local_subnets_v4: &[ipnet::Ipv4Net],
    recursive: bool,
    self_expired_or_unsigned: bool,
    self_node: Option<&ts_control::Node>,
    ip: Ipv4Addr,
) -> bool {
    if !recursive && local_subnets_v4.iter().any(|net| net.contains(&ip)) {
        return false;
    }
    let Some(peers) = peers else {
        if is_tailnet_cgnat(ip) && !ts_control::is_reserved_infra_ip(ip.into()) {
            return true;
        }
        if accept_routes
            && (ip.is_private() || (ip.is_link_local() && ip != Ipv4Addr::new(169, 254, 169, 253)))
            && !local_subnets_v4.iter().any(|net| net.contains(&ip))
        {
            return true;
        }
        return !recursive && !local_subnets_v4.iter().any(|net| net.contains(&ip));
    };
    if !self_expired_or_unsigned
        && live_overlay_routed_by_peers_v4(peers, accept_routes, self_node, ip)
    {
        return false;
    }
    if is_tailnet_cgnat(ip) && !ts_control::is_reserved_infra_ip(ip.into()) {
        return true;
    }
    let in_local_lan = local_subnets_v4.iter().any(|net| net.contains(&ip));
    peers
        .peers()
        .iter()
        .filter(|(id, peer)| {
            self_expired_or_unsigned
                || peer.expired
                || peer.unsigned_peer_api_only
                || !peers.is_tunnel_peer_owner(**id)
        })
        .any(|(_, peer)| {
            let primary = ipnet::IpNet::V4(peer.tailnet_address.ipv4);
            if is_valid_peer_host_v4(&primary, ip)
                || peer
                    .addresses
                    .iter()
                    .any(|net| is_valid_peer_host_v4(net, ip))
            {
                return true;
            }
            if accept_routes && !in_local_lan {
                return peer
                    .accepted_routes
                    .iter()
                    .filter(|route| !ts_control::is_forbidden_non_exit_prefix(route))
                    .any(|route| {
                        matches!(
                            route,
                            ipnet::IpNet::V4(v4) if v4.prefix_len() >= 2 && v4.contains(&ip)
                        )
                    });
            }
            false
        })
}

#[cfg(feature = "tun")]
pub(crate) const AWS_VPC_DNS_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 253);

/// Owned snapshot of overlay IPv4 routing policy for deferred TUN-mode DoH runtime bootstrap.
#[cfg(feature = "tun")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OverlayRouteSnapshot {
    pub(crate) recursive: bool,
    pub(crate) accept_routes: bool,
    pub(crate) exit_node_configured: bool,
    pub(crate) peers_loaded: bool,
    pub(crate) local_subnets_v4: Vec<ipnet::Ipv4Net>,
    pub(crate) overlay_prefixes_v4: Vec<ipnet::Ipv4Net>,
    pub(crate) blocked_prefixes_v4: Vec<ipnet::Ipv4Net>,
}

#[cfg(feature = "tun")]
impl OverlayRouteSnapshot {
    fn from_view(view: &DnsView, recursive: bool) -> Self {
        let mut overlay_prefixes_v4 = Vec::new();
        let mut blocked_prefixes_v4 = Vec::new();
        let self_expired_or_unsigned = view
            .self_node
            .as_ref()
            .is_some_and(|n| n.expired || n.unsigned_peer_api_only);
        let peers_loaded = view.peers.is_some();
        let self_owns_v4 = |v4: Ipv4Addr| -> bool {
            view.self_node
                .as_ref()
                .is_some_and(|me| crate::node_owns_single_ip(me, IpAddr::V4(v4)))
        };
        if let Some(peers) = view.peers.as_ref() {
            let vip_owners = peers.vip_owners();
            for (&pid, peer) in peers.peers() {
                let is_owner = peers.is_tunnel_peer_owner(pid);
                let to_blocked = self_expired_or_unsigned
                    || peer.expired
                    || peer.unsigned_peer_api_only
                    || !is_owner;
                let target_list = if to_blocked {
                    &mut blocked_prefixes_v4
                } else {
                    &mut overlay_prefixes_v4
                };
                let primary = ipnet::IpNet::V4(peer.tailnet_address.ipv4);
                let mut push_host = |net: &ipnet::IpNet| {
                    if let ipnet::IpNet::V4(v4) = net
                        && ts_control::is_valid_self_v4_prefix(*v4)
                        && !self_owns_v4(v4.addr())
                        && (to_blocked
                            || peers
                                .has(&IpAddr::V4(v4.addr()))
                                .filter(|o| peers.is_tunnel_peer_owner(*o))
                                == Some(pid))
                        && !target_list.contains(v4)
                    {
                        target_list.push(*v4);
                    }
                };
                push_host(&primary);
                for addr in &peer.addresses {
                    push_host(addr);
                }
                if !to_blocked {
                    for route in peer
                        .routes_to_install(view.accept_routes, None)
                        .filter(|r| !ts_control::is_forbidden_non_exit_prefix(r))
                    {
                        if let ipnet::IpNet::V4(v4) = route
                            && v4.prefix_len() >= 2
                            && (v4.prefix_len() < 32 || !self_owns_v4(v4.addr()))
                            && crate::route_updater::peer_route_allowed(
                                peers, vip_owners, pid, peer, *route,
                            )
                            && !overlay_prefixes_v4.contains(v4)
                        {
                            overlay_prefixes_v4.push(*v4);
                        }
                    }
                } else if view.accept_routes {
                    for route in peer
                        .accepted_routes
                        .iter()
                        .filter(|r| !ts_control::is_forbidden_non_exit_prefix(r))
                    {
                        if let ipnet::IpNet::V4(v4) = route
                            && v4.prefix_len() >= 2
                            && !blocked_prefixes_v4.contains(v4)
                        {
                            blocked_prefixes_v4.push(*v4);
                        }
                    }
                }
            }
        }
        Self {
            recursive,
            accept_routes: view.accept_routes,
            exit_node_configured: view.exit_node_configured,
            peers_loaded,
            local_subnets_v4: view.local_subnets_v4.clone(),
            overlay_prefixes_v4,
            blocked_prefixes_v4,
        }
    }

    pub(crate) fn is_overlay_routed_v4(&self, ip: Ipv4Addr) -> bool {
        if !self.recursive && self.local_subnets_v4.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if self.exit_node_configured {
            return true;
        }
        if self.local_subnets_v4.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        self.overlay_prefixes_v4.iter().any(|net| net.contains(&ip))
    }

    pub(crate) fn is_blocked_v4(&self, ip: Ipv4Addr) -> bool {
        if ip == AWS_VPC_DNS_V4 {
            return false;
        }
        if !self.recursive && self.local_subnets_v4.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if !self.peers_loaded {
            if is_tailnet_cgnat(ip) && !ts_control::is_reserved_infra_ip(ip.into()) {
                return true;
            }
            if self.accept_routes
                && (ip.is_private() || ip.is_link_local())
                && !self.local_subnets_v4.iter().any(|net| net.contains(&ip))
            {
                return true;
            }
            return !self.recursive && !self.local_subnets_v4.iter().any(|net| net.contains(&ip));
        }
        if self.overlay_prefixes_v4.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if is_tailnet_cgnat(ip) && !ts_control::is_reserved_infra_ip(ip.into()) {
            return true;
        }
        let in_local_lan = self.local_subnets_v4.iter().any(|net| net.contains(&ip));
        self.blocked_prefixes_v4.iter().any(|net| {
            net.contains(&ip)
                && (net.prefix_len() == 32 && ts_control::is_valid_self_v4_prefix(*net)
                    || !in_local_lan)
        })
    }

    pub(crate) fn classify_v4(&self, ip: Ipv4Addr, port: u16) -> Option<TunIpHop> {
        if self.is_blocked_v4(ip) {
            return None;
        }
        let addr = SocketAddr::from((ip, port));
        if self.is_overlay_routed_v4(ip) {
            Some(TunIpHop::Overlay(addr))
        } else {
            Some(TunIpHop::UnderlayHost(addr))
        }
    }
}

/// Resolved upstream target after IPv4/IMDS/self-loop validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DohUpstream {
    pub(crate) url: Arc<str>,
    pub(crate) host: Arc<str>,
    pub(crate) host_header: Arc<str>,
    pub(crate) port: u16,
    pub(crate) path_and_query: Arc<str>,
    pub(crate) bootstrap_v4: Vec<Ipv4Addr>,
}

/// Validated upstream DNS resolver target (`Udp` or encrypted `Doh`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UpstreamTarget {
    Udp(SocketAddr),
    Doh(DohUpstream),
}

impl UpstreamTarget {
    pub(crate) fn from_resolver(r: &DnsResolver, self_v4: Option<Ipv4Addr>) -> Option<Self> {
        match &r.transport {
            ts_control::ResolverTransport::Udp(addr) => {
                is_valid_upstream_v4(*addr, self_v4).then_some(Self::Udp(*addr))
            }
            ts_control::ResolverTransport::Doh(ep) => {
                if ep.port == 0 || ep.host.parse::<std::net::Ipv6Addr>().is_ok() {
                    return None;
                }
                if let Ok(v4) = ep.host.parse::<Ipv4Addr>() {
                    if !is_valid_upstream_v4(SocketAddr::from((v4, ep.port)), self_v4) {
                        return None;
                    }
                    return Some(Self::Doh(DohUpstream {
                        url: Arc::from(ep.url.as_str()),
                        host: Arc::from(ep.host.as_str()),
                        host_header: Arc::from(ep.host_header.as_str()),
                        port: ep.port,
                        path_and_query: Arc::from(ep.path_and_query.as_str()),
                        bootstrap_v4: vec![v4],
                    }));
                }
                let mut bootstrap_v4 = Vec::new();
                for &ip in &ep.bootstrap_ips {
                    if let IpAddr::V4(v4) = ip
                        && is_valid_upstream_v4(SocketAddr::from((v4, ep.port)), self_v4)
                        && !bootstrap_v4.contains(&v4)
                    {
                        bootstrap_v4.push(v4);
                    }
                }
                if !ep.bootstrap_ips.is_empty() && bootstrap_v4.is_empty() {
                    return None;
                }
                Some(Self::Doh(DohUpstream {
                    url: Arc::from(ep.url.as_str()),
                    host: Arc::from(ep.host.as_str()),
                    host_header: Arc::from(ep.host_header.as_str()),
                    port: ep.port,
                    path_and_query: Arc::from(ep.path_and_query.as_str()),
                    bootstrap_v4,
                }))
            }
        }
    }

    pub(crate) fn consulted_addrs(&self) -> Vec<SocketAddr> {
        match self {
            Self::Udp(addr) => vec![*addr],
            Self::Doh(doh) => doh
                .bootstrap_v4
                .iter()
                .map(|&ip| SocketAddr::from((ip, doh.port)))
                .collect(),
        }
    }
}

pub(crate) fn peer_satisfies_exit_v4(
    peer: &Node,
    accept_routes: bool,
    exit_id: &ts_control::StableNodeId,
) -> bool {
    peer.routes_to_install(accept_routes, Some(exit_id))
        .any(|r| {
            !ts_control::is_forbidden_non_exit_prefix(r)
                && matches!(r, ipnet::IpNet::V4(_))
                && r.prefix_len() <= 1
        })
}

/// Whether the forwarder may ask an upstream over **TCP** at all — to re-ask a truncated answer, or
/// to race a slow or failed UDP hop. Decided per query from the current view
/// ([`DnsView::upstream_tcp_retry`]) and carried to [`ask_upstream`], which is the only thing that
/// reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpRetry {
    /// Race the TCP hop against the UDP hop, and retry a `TC`-marked UDP answer over TCP, to the
    /// same resolver. The default.
    Enabled,
    /// UDP only, on every arm: relay whatever the UDP hop brings back, truncated or not, and never
    /// open a TCP connection. Control's `dns-forwarder-disable-tcp-retries` attribute.
    Disabled,
}

/// The upstreams a non-overlay query should be forwarded to (or why it should not be forwarded).
enum Upstreams<'a> {
    /// A split-DNS route matched: forward to these route-specific upstreams (never DoH-delegated).
    Route(&'a [DnsResolver]),
    /// No route matched: forward to these recursive (fallback/global) resolvers. Eligible for
    /// exit-node DoH delegation in the client serve loop.
    Recursive(&'a [DnsResolver]),
    /// A negative split-DNS route matched: do not resolve (NXDOMAIN). The route's suffix is a zone
    /// this node is authoritative for — Go's `localDomains` is exactly the set of routes configured
    /// with no resolvers — so [`authoritative_zone_for`] finds it again when naming the negative
    /// answer's SOA zone.
    Block,
    /// No route and no resolver configured: fail closed (NXDOMAIN).
    None,
}

/// What the (sync) decision step concluded for a query: either a complete response to send back,
/// or a request to forward the original query to an upstream resolver.
#[derive(Debug)]
pub(crate) enum Decision {
    /// A fully-formed response is ready to send.
    Reply(Vec<u8>),
    /// Forward the original query datagram to one of these upstream resolvers (`Udp` or `Doh`);
    /// on success relay the upstream answer, on failure/timeout answer with the prebuilt `servfail`
    /// buffer (an off-tailnet name we failed to forward is a soft failure, not a cacheable
    /// non-existence — Go forwarder.go:1297-1307).
    Forward {
        /// Upstreams to try, in order.
        upstreams: Vec<UpstreamTarget>,
        /// The original query bytes to forward verbatim.
        query: Vec<u8>,
        /// Fallback SERVFAIL response if every upstream fails or times out.
        servfail: Vec<u8>,
        /// Whether this is a *recursive* (catch-all fallback/global resolver) forward, as opposed
        /// to a deliberately-configured split-DNS route. Only recursive forwards are eligible for
        /// exit-node DoH delegation in the client serve loop (see [`DnsView::exit_doh`]); split-DNS
        /// routes always stay on their configured upstreams (typically subnet-reachable internal
        /// resolvers). The peerAPI DoH *server* ignores this flag entirely.
        recursive: bool,
    },
}

/// Whether `name` is `suffix` or sits under it at a label boundary: `"a.corp"` matches `"corp"`,
/// `"acorp"` does not. An **empty** suffix never matches (defense-in-depth: an empty suffix would
/// otherwise make `ends_with("")` match every name and either over-route or treat everything as a
/// tailnet name — both leak-prone).
fn suffix_matches(name: &str, suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    name == suffix
        || (name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
}

/// Returns `true` if `name` falls under one of the tailnet search domains. Such names are
/// authoritative MagicDNS names and are NEVER forwarded to an upstream resolver — anti-leak: a
/// tailnet name (and the fact that it was queried) must not escape to a third-party resolver.
fn is_tailnet_name(view: &DnsView, name: &str) -> bool {
    view.cfg
        .search_domains
        .iter()
        .any(|suffix| suffix_matches(name, suffix))
}

/// Whether `name` is an IPv6 reverse-DNS (`PTR`) name (ends in `ip6.arpa`). This fork is IPv4-only
/// on the tailnet; an IPv6 reverse lookup must NEVER be forwarded to a third-party resolver
/// (anti-leak: it would reveal that a tailnet v6 address — e.g. a ULA `fd7a:…` — was probed). All
/// such queries fail closed to NXDOMAIN.
fn is_ip6_arpa(name: &str) -> bool {
    suffix_matches(name, "ip6.arpa")
}

/// Whether `ip` is in the Tailscale CGNAT range `100.64.0.0/10` (RFC 6598, the tailnet IPv4 space).
/// Reverse (`PTR`) queries for these addresses are authoritative to MagicDNS: if no peer owns the
/// IP we fail closed to NXDOMAIN rather than forwarding the probe to a third-party resolver.
fn is_tailnet_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// If `canon` falls inside one of the 64 Tailscale CGNAT `/16` reverse zones
/// (`<64..=127>.100.in-addr.arpa`), return that authoritative `/16` zone name (`[M-18]`).
fn cgnat_reverse_chunk_zone(canon: &str) -> Option<String> {
    let prefix = canon.strip_suffix(".100.in-addr.arpa")?;
    let second_octet_label = prefix.rsplit('.').next()?;
    let second_octet: u8 = second_octet_label.parse().ok()?;
    (64..=127)
        .contains(&second_octet)
        .then(|| format!("{second_octet}.100.in-addr.arpa"))
}

/// Whether `canon` is `100.in-addr.arpa` itself or inside `<64..=127>.100.in-addr.arpa`, including
/// partial / delegation / malformed reverse names that `Name::ptr_to_ipv4` does not parse (`[M-18]`).
fn is_cgnat_reverse_name(canon: &str) -> bool {
    canon == "100.in-addr.arpa" || cgnat_reverse_chunk_zone(canon).is_some()
}

/// The zone this node is authoritative for that contains `canon`, or `None` when it is not
/// authoritative for the name.
///
/// Mirrors Go `net/dns/resolver/tsdns.go` `authoritativeZoneFor`, which scans `Resolver.localDomains`.
/// Go's `localDomains` is exactly the set of control-pushed routes with **no** resolvers
/// (`net/dns/manager.go` `compileConfig`), so the equivalent set here is the union of:
///
/// - the tailnet search domains — what [`is_tailnet_name`] tests, and the zone a tailnet-suffix
///   NXDOMAIN belongs to;
/// - the negative split-DNS routes (a route with an empty upstream list), the literal shape of
///   Go's `localDomains`;
/// - the CGNAT reverse zone `<b>.100.in-addr.arpa` covering a `100.64.0.0/10` reverse name.
///   Synthesized rather than read from the routes: this fork's reverse guard is structural
///   ([`is_tailnet_cgnat`]) and holds whether or not control pushed the matching route, and the
///   zone it names is the same per-/16 chunk real tailscaled advertises.
///
/// `ip6.arpa` is deliberately absent. This fork NXDOMAINs *every* `ip6.arpa` name as an anti-leak
/// measure ([`is_ip6_arpa`]) rather than because it serves that zone, and an SOA naming `ip6.arpa`
/// would claim authority over the whole IPv6 reverse tree — a claim we do not have and one that
/// would have a client negative-cache far more than this node answers for.
///
/// The longest match wins. Go returns the first match from an unordered slice; longest gives the
/// same answer whenever the zones nest (the usual case) and is a defensible tie-break when they
/// do not.
fn authoritative_zone_for(view: &DnsView, name: &Name, canon: &str) -> Option<String> {
    if let Some(octets) = name.ptr_to_ipv4() {
        let v4: Ipv4Addr = octets.into();
        if is_tailnet_cgnat(v4) {
            return Some(format!("{}.100.in-addr.arpa", v4.octets()[1]));
        }
    }
    if let Some(zone) = cgnat_reverse_chunk_zone(canon) {
        return Some(zone);
    }

    view.cfg
        .search_domains
        .iter()
        .map(String::as_str)
        .chain(
            view.cfg
                .routes
                .iter()
                .filter(|(_, upstreams)| upstreams.is_empty())
                .map(|(suffix, _)| suffix.as_str()),
        )
        .filter(|zone| suffix_matches(canon, zone))
        .max_by_key(|zone| zone.len())
        .map(str::to_owned)
}

/// The SOA record to attach to an authoritative **negative** answer (NXDOMAIN, or NODATA for a
/// name we serve), or `None` when this node is not authoritative for a zone containing the name.
///
/// Without it, a downstream cache decides for itself how long to remember the nonexistence: macOS
/// `mDNSResponder` holds an SOA-less negative answer for a long time, so a name queried shortly
/// *before* a node was renamed to it keeps failing until something flushes the cache. The SOA
/// bounds that at 10 seconds (RFC 2308), which is what Go's resolver advertises.
fn soa_for(view: &DnsView, name: &Name, canon: &str) -> Option<SoaZone> {
    let zone = authoritative_zone_for(view, name, canon)?;
    Some(SoaZone {
        zone: Name(zone.split('.').map(str::to_owned).collect()),
        serial: soa_serial(),
    })
}

/// The SOA SERIAL to publish: the response time in unix seconds.
///
/// A serial is meant to change only when the zone data does, but nothing consumes ours — this node
/// has no secondaries and serves no zone transfers — so Go uses the current time and so do we. It
/// is monotonic, cheap, and fits in a `u32` until 2106. A clock before the epoch yields 0 rather
/// than panicking; the value carries no meaning either way.
fn soa_serial() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as u32)
}

/// Decide what to do with a single DNS query against `view`: either a complete response is ready
/// ([`Decision::Reply`]), the query should be forwarded to upstream resolvers
/// ([`Decision::Forward`]), or the packet should be dropped without answering (`None`).
///
/// Factored out of the socket loop so it can be unit-tested without a netstack: it does no I/O and
/// reads no state but `view` and the wall clock (the SOA SERIAL of a negative answer, which nothing
/// consumes — see [`soa_serial`]). It never panics and fails closed: an unknown, unroutable, or
/// tailnet-suffix name resolves to NXDOMAIN rather than leaking to an upstream resolver.
pub(crate) fn decide(view: &DnsView, buf: &[u8]) -> Option<Decision> {
    decide_inner(view, buf, false, true, true)
}

#[cfg(feature = "tun")]
pub(crate) fn decide_for_tun(view: &DnsView, buf: &[u8]) -> Option<Decision> {
    decide_inner(view, buf, true, true, true)
}

/// Variant of [`decide`] for the exit-node peerAPI DoH server (`/dns-query`).
///
/// Ignores the exit host's own local [`DnsView::accept_dns`] gate because exit nodes normally keep
/// `--accept-dns=false` locally while still serving routed clients via DoH, and disables local
/// overlay lookups (`PeerDb`, `dns-subdomain-resolve`, `self_node`, and `ExtraRecords`) so routed
/// peers cannot enumerate ACL-hidden peers or static records across the exit boundary. Still
/// enforces `view.cfg.magic_dns` and all authoritative anti-leak guards (`is_tailnet_name`,
/// `100.64.0.0/10` CGNAT reverse PTR, and `ip6.arpa` reverse PTR).
pub(crate) fn decide_for_peerapi(view: &DnsView, buf: &[u8]) -> Option<Decision> {
    decide_inner(view, buf, false, false, false)
}

fn decide_inner(
    view: &DnsView,
    buf: &[u8],
    use_host_fallbacks: bool,
    honor_local_accept_dns: bool,
    serve_local_overlay: bool,
) -> Option<Decision> {
    // Malformed / non-query input is dropped: we never answer something we can't parse.
    let query = decode_query(buf).ok()?;
    let q = &query.question;
    let id = query.id;
    // Echo the query's RD bit (and set RA when set) on the response — Go derives the response header
    // from the query header.
    let rd = query.recursion_desired;

    let reply = |rcode, answers: &[RData]| {
        Decision::Reply(encode_response(id, q, rd, rcode, answers, None))
    };
    // A negative answer (NXDOMAIN, or NODATA) for a name inside a zone we serve carries that zone's
    // SOA in the authority section, which bounds how long a downstream resolver may cache the
    // nonexistence (RFC 2308). `soa_for` returns `None` when we are not authoritative for the name,
    // in which case this is exactly `reply`.
    let reply_negative = |rcode, canon: &str| {
        Decision::Reply(encode_response(
            id,
            q,
            rd,
            rcode,
            &[],
            soa_for(view, &q.name, canon).as_ref(),
        ))
    };

    // Fail closed: MagicDNS off (except TUN exit-node global DNS capture and the exit-node
    // peerAPI DoH server, both of which must still forward recursive queries even when control
    // disabled `magic_dns`, `[H-12]`), or `accept_dns` is false without TUN tailnet-only exception.
    let is_peerapi = !honor_local_accept_dns && !serve_local_overlay;
    let exit_global_dns = use_host_fallbacks && view.accept_dns && view.is_exit_node_configured();
    if (!view.cfg.magic_dns && !exit_global_dns && !is_peerapi)
        || (honor_local_accept_dns && !view.accept_dns && !view.serve_tailnet_when_unaccepted)
    {
        return Some(reply(Rcode::Refused, &[]));
    }
    let serve_local_overlay = serve_local_overlay && view.cfg.magic_dns;

    let canon = q.name.to_canon();

    // We only serve the internet (IN) class authoritatively. A non-IN class (CHAOS, HESIOD, the
    // ANY/255 class, ...) is NOT refused outright: Go's local resolver does no class check and
    // forwards such a query like any other name. Treat it as an unsupported authoritative type —
    // NODATA for a tailnet name, forward for an off-tailnet name — so a `CH TXT version.bind`
    // diagnostic or a `qclass=ANY` probe reaches upstream instead of getting REFUSED.
    const CLASS_IN: u16 = 1;
    if q.qclass != CLASS_IN {
        return Some(forward_or_nodata(
            view,
            &canon,
            buf,
            id,
            q,
            rd,
            use_host_fallbacks,
            honor_local_accept_dns,
            is_peerapi,
        ));
    }

    Some(match &q.qtype {
        QType::A => match serve_local_overlay
            .then(|| view.resolve_addr(&canon, true))
            .flatten()
        {
            Some(IpAddr::V4(v4)) if !v4.is_unspecified() => {
                reply(Rcode::NoError, &[RData::A(v4.octets())])
            }
            Some(IpAddr::V4(_)) => reply_negative(Rcode::NoError, &canon),
            // No overlay/extra-record answer: try split-DNS / recursive upstreams.
            _ => forward_or_nxdomain(
                view,
                &canon,
                buf,
                id,
                q,
                rd,
                use_host_fallbacks,
                honor_local_accept_dns,
                is_peerapi,
            ),
        },
        QType::Aaaa => match serve_local_overlay
            .then(|| view.resolve_addr(&canon, false))
            .flatten()
        {
            // A tailnet/overlay/self (or extra-record) AAAA match. Gate on IPv6: with IPv6 OFF
            // (default) the client is IPv4-only, so answering with the overlay v6 address would
            // only hand out an unroutable address — dead connections plus a fingerprint. Return
            // NoError with an empty answer (NODATA) instead. With the gate ON, answer from overlay
            // data as historically. We never forward this name to a recursive upstream either way:
            // a positive overlay match is authoritative.
            Some(IpAddr::V6(v6)) if view.enable_ipv6 && !v6.is_unspecified() => {
                reply(Rcode::NoError, &[RData::Aaaa(v6.octets())])
            }
            // NODATA: the name exists but we hold no address of the queried family for it, so it
            // takes the SOA — Go sets `SOAZone` on exactly this case (`rcode == RCodeSuccess &&
            // !ip.IsValid()` for an A/AAAA/ALL question).
            Some(IpAddr::V6(_)) => reply_negative(Rcode::NoError, &canon),
            // No overlay/extra-record answer: split-DNS / recursive upstreams (off-tailnet names);
            // tailnet names fail closed to NXDOMAIN inside `forward_or_nxdomain`.
            _ => forward_or_nxdomain(
                view,
                &canon,
                buf,
                id,
                q,
                rd,
                use_host_fallbacks,
                honor_local_accept_dns,
                is_peerapi,
            ),
        },
        QType::Ptr => match q.name.ptr_to_ipv4() {
            Some(octets) => {
                let v4: Ipv4Addr = octets.into();
                let ip = IpAddr::V4(v4);
                match serve_local_overlay.then(|| view.node_by_ip(ip)).flatten() {
                    Some(node) => {
                        let fqdn = node.fqdn(false);
                        let labels: Vec<String> = fqdn.split('.').map(str::to_owned).collect();
                        reply(Rcode::NoError, &[RData::Ptr(Name(labels))])
                    }
                    // Anti-leak: a reverse query for an IP in the tailnet CGNAT range
                    // (100.64.0.0/10) that misses the peer set is authoritative-but-unknown; fail
                    // closed to NXDOMAIN rather than leaking the probed tailnet IP upstream. Only
                    // genuinely off-tailnet reverse queries are forwarded.
                    None if is_tailnet_cgnat(v4) => reply_negative(Rcode::NxDomain, &canon),
                    None => forward_or_nxdomain(
                        view,
                        &canon,
                        buf,
                        id,
                        q,
                        rd,
                        use_host_fallbacks,
                        honor_local_accept_dns,
                        is_peerapi,
                    ),
                }
            }
            // Anti-leak / IPv4-only-tailnet: an IPv6 reverse (`ip6.arpa`) PTR must never be
            // forwarded — relaying it would reveal that a tailnet v6 address (e.g. a ULA `fd7a:…`)
            // was probed. Fail closed to NXDOMAIN, exactly like the IPv4 CGNAT guard above. No SOA:
            // this blanket refusal is anti-leak, not a claim to serve `ip6.arpa` (see
            // [`authoritative_zone_for`]).
            None if is_ip6_arpa(&canon) => reply(Rcode::NxDomain, &[]),
            None if is_cgnat_reverse_name(&canon) => reply_negative(Rcode::NxDomain, &canon),
            None => forward_or_nxdomain(
                view,
                &canon,
                buf,
                id,
                q,
                rd,
                use_host_fallbacks,
                honor_local_accept_dns,
                is_peerapi,
            ),
        },
        // Anything else (TXT, SRV, MX, HTTPS/SVCB, CNAME, ...): we hold no authoritative record of
        // that type, so — like Go's resolver — forward it to upstream for an off-tailnet name and
        // return NODATA (empty NOERROR) for a tailnet-authoritative name. NOT REFUSED: a stub reads
        // REFUSED as "this server won't serve me" and abandons the resolver, which would break
        // ordinary client lookups (notably HTTPS/SVCB type 65, issued routinely by browsers for
        // HTTP/3 + ECH) for the same off-tailnet names whose A/AAAA already forward.
        QType::Other(_) => forward_or_nodata(
            view,
            &canon,
            buf,
            id,
            q,
            rd,
            use_host_fallbacks,
            honor_local_accept_dns,
            is_peerapi,
        ),
    })
}

/// For a name with no overlay answer, consult the split-DNS routes + recursive resolvers and
/// either forward (to UDP upstreams), answer authoritatively absent (NXDOMAIN), or fail soft
/// (SERVFAIL) when an off-tailnet name simply can't be forwarded.
///
/// Rcode parity with Go's resolver (`net/dns/resolver/tsdns.go` resolution order + `forwarder.go`):
/// - A **tailnet-authoritative** name (search-domain suffix) or a **negative split-DNS route**
///   (`Upstreams::Block` — a route configured with no resolvers, which Go answers authoritatively
///   from Hosts, so an unmatched name under it is authoritatively absent) → **NXDOMAIN**.
/// - An **off-tailnet** name we cannot forward — no route and no resolver configured
///   (`Upstreams::None`), or a route whose resolvers are all filtered out (IPv6-only under the
///   IPv4-only egress) → **SERVFAIL**, matching Go forwarder.go:1207 ("no upstream resolvers set,
///   returning SERVFAIL"). A cacheable NXDOMAIN on a transient/structural inability to forward would
///   make a downstream stub cache the *non-existence* of a real name; SERVFAIL is a soft failure the
///   stub retries.
///
/// Anti-leak: a tailnet-suffix name is authoritative and is never forwarded — neither the name nor
/// the query leaks to a third-party resolver. (The CGNAT `in-addr.arpa` / `ip6.arpa` reverse-zone
/// NXDOMAIN guards live in the PTR arm of [`decide`] and are likewise unaffected.)
#[allow(clippy::too_many_arguments)]
fn forward_or_nxdomain(
    view: &DnsView,
    canon: &str,
    buf: &[u8],
    id: u16,
    q: &crate::dns_wire::Question,
    rd: bool,
    use_host_fallbacks: bool,
    honor_local_accept_dns: bool,
    is_peerapi: bool,
) -> Decision {
    // NXDOMAIN for authoritative-absent names; SERVFAIL for an off-tailnet name we can't forward.
    // An authoritative NXDOMAIN carries the zone's SOA so a downstream cache bounds how long it
    // remembers the nonexistence (RFC 2308); a SERVFAIL never does — it asserts nothing to cache,
    // and we are not authoritative for the name we failed to forward.
    let nxdomain = |canon: &str| {
        encode_response(
            id,
            q,
            rd,
            Rcode::NxDomain,
            &[],
            soa_for(view, &q.name, canon).as_ref(),
        )
    };
    let servfail = servfail_for_query(buf, id, q);

    if is_tailnet_name(view, canon) || is_cgnat_reverse_name(canon) {
        return Decision::Reply(nxdomain(canon));
    }
    if is_ip6_arpa(canon) {
        return Decision::Reply(encode_response(id, q, rd, Rcode::NxDomain, &[], None));
    }

    if honor_local_accept_dns && !view.accept_dns {
        return Decision::Reply(encode_response(id, q, rd, Rcode::Refused, &[], None));
    }

    let can_delegate_to_exit_doh =
        honor_local_accept_dns && matches!(recursive_plan(view, Vec::new()), RecursivePlan::Doh(_));

    let (resolvers, recursive) = if is_peerapi {
        // PeerAPI DoH serves off-tailnet exit recursion only; never route through internal
        // split-DNS `view.cfg.routes`, while honoring Global Nameservers (`resolvers`) when
        // `fallback_resolvers` is empty (`RT3 #4/#5`, `S3A M-1`, `S3B M-1`).
        let upstream = if !view.cfg.fallback_resolvers.is_empty() {
            view.cfg.fallback_resolvers.as_slice()
        } else if !view.cfg.resolvers.is_empty() {
            view.cfg.resolvers.as_slice()
        } else {
            return Decision::Reply(servfail);
        };
        (upstream, true)
    } else {
        match view.route_for(canon, use_host_fallbacks) {
            Upstreams::Route(resolvers) => (resolvers, false),
            Upstreams::Recursive(resolvers) => (resolvers, true),
            // A negative split-DNS route is authoritative-absent (Go answers it from Hosts): NXDOMAIN.
            // Go's `localDomains` *is* this route set, so the route's own suffix names the zone.
            Upstreams::Block => return Decision::Reply(nxdomain(canon)),
            // When an exit node exposes peerAPI DoH, recursive queries delegate over the overlay even
            // when control pushed no tailnet resolvers and no local IPv4 fallback exists (`[H-12]`).
            Upstreams::None if can_delegate_to_exit_doh => {
                return Decision::Forward {
                    upstreams: Vec::new(),
                    query: buf.to_vec(),
                    servfail,
                    recursive: true,
                };
            }
            // No route and no resolver: an off-tailnet name we have nowhere to forward — SERVFAIL, not
            // a cacheable non-existence (Go forwarder.go:1207).
            Upstreams::None => return Decision::Reply(servfail),
        }
    };

    let self_v4 = view
        .self_node
        .as_ref()
        .map(|me| me.tailnet_address.ipv4.addr());
    let upstreams: Vec<UpstreamTarget> = resolvers
        .iter()
        .filter_map(|r| UpstreamTarget::from_resolver(r, self_v4))
        .collect();
    if upstreams.is_empty() && !(recursive && can_delegate_to_exit_doh) {
        // We had a route but every resolver was filtered out (IPv6-only): we cannot forward this
        // off-tailnet name, so soft-fail rather than assert non-existence.
        Decision::Reply(servfail)
    } else {
        Decision::Forward {
            upstreams,
            query: buf.to_vec(),
            // All upstreams failing at runtime is also an inability to forward, not a non-existence
            // (Go forwarder.go:1297-1307): hand the forwarder a SERVFAIL fallback, not NXDOMAIN.
            servfail,
            recursive,
        }
    }
}

/// The SERVFAIL this node synthesizes for an off-tailnet name it could not forward: no upstream to
/// ask, or — as [`Decision::Forward`]'s fallback — every upstream failed without leaving a response
/// [`forward_walk`] relays.
///
/// Go's `servfailResponse` (net/dns/resolver/forwarder.go @
/// `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`) builds it from the *query's* parsed header: ID,
/// opcode, TC, RD, RA, AD and CD stay as the client sent them, and only QR, AA and RCODE are set.
/// That is not [`encode_response`]'s header, which sets RA whenever RD is and clears the opcode and
/// CD, so the flags words are copied here instead. For the RD=1, RA=0 query every stub resolver
/// sends, the visible difference is RA: Go's SERVFAIL leaves it clear. Z is not copied, because
/// `dnsmessage.Header` has no field to carry it. The question is echoed and nothing else is added
/// — no OPT record, as in Go.
fn servfail_for_query(buf: &[u8], id: u16, q: &crate::dns_wire::Question) -> Vec<u8> {
    let mut resp = encode_response(id, q, false, Rcode::ServFail, &[], None);
    if let ([_, _, hi, lo, ..], [_, _, query_hi, query_lo, ..]) = (resp.as_mut_slice(), buf) {
        // QR | opcode (0x78) | AA | TC and RD (0x03) as sent.
        *hi = 0x80 | (query_hi & 0x78) | 0x04 | (query_hi & 0x03);
        // RA (0x80), AD (0x20) and CD (0x10) as sent; Z (0x40) dropped; RCODE = SERVFAIL.
        *lo = (query_lo & 0xB0) | RCODE_SERVFAIL;
    }
    resp
}

/// The DNS query types Go's resolver explicitly leaves unimplemented for a tailnet-authoritative
/// name, answering `RCodeNotImplemented` (NOTIMP) rather than NODATA (`net/dns/resolver/tsdns.go`
/// `resolveLocal`: `case dns.TypeNS, dns.TypeSOA, dns.TypeAXFR, dns.TypeHINFO`). The numeric type
/// codes: NS=2, SOA=6, HINFO=13, AXFR=252.
fn is_unimplemented_tailnet_qtype(qtype: &crate::dns_wire::QType) -> bool {
    matches!(qtype, crate::dns_wire::QType::Other(2 | 6 | 13 | 252))
}

/// For a query whose *qtype/qclass* we don't serve authoritatively (anything other than an IN-class
/// A/AAAA/PTR — e.g. TXT, SRV, MX, HTTPS/SVCB, or a CHAOS-class query): forward it to upstream like
/// any other name, but for a tailnet-authoritative name return an empty NOERROR (NODATA) instead of
/// NXDOMAIN — except the NS/SOA/HINFO/AXFR types Go answers NOTIMP for
/// ([`is_unimplemented_tailnet_qtype`]).
///
/// This mirrors Go's resolver: an authoritative name with no record of the requested type returns
/// `RCodeSuccess` with no answers ("the name exists, but no records of that type"), NOT NXDOMAIN and
/// NOT REFUSED; a non-authoritative name is forwarded verbatim regardless of qtype. The fork
/// previously REFUSED every non-A/AAAA/PTR qtype (and every non-IN class) for *all* names, which a
/// stub resolver reads as "this server won't serve me" — so it would abandon the resolver, breaking
/// ordinary client lookups (HTTPS/SVCB type 65 issued routinely by browsers for HTTP/3 + ECH, plus
/// MX/TXT/SRV) for off-tailnet names that A/AAAA queries already forward. Refusing these was never an
/// anti-leak measure (the same name's A/AAAA already egresses); it was just broken interop.
///
/// Anti-leak is preserved: a tailnet-suffix name still never leaves this node (NODATA, not forward),
/// exactly as the A/AAAA path keeps a positive overlay match authoritative.
#[allow(clippy::too_many_arguments)]
fn forward_or_nodata(
    view: &DnsView,
    canon: &str,
    buf: &[u8],
    id: u16,
    q: &crate::dns_wire::Question,
    rd: bool,
    use_host_fallbacks: bool,
    honor_local_accept_dns: bool,
    is_peerapi: bool,
) -> Decision {
    // Authoritative tailnet name. For most unsupported types we answer NODATA (empty NOERROR) — the
    // name exists, we just hold no record of that type. But a small set of types Go's resolver
    // *explicitly* leaves unimplemented (`net/dns/resolver/tsdns.go` `resolveLocal`:
    // `case dns.TypeNS, dns.TypeSOA, dns.TypeAXFR, dns.TypeHINFO: return RCodeNotImplemented`) must
    // answer NOTIMP, not NODATA — a `dig NS`/`SOA`/`HINFO` against the tailnet zone is otherwise a
    // clean fingerprint distinguishing this fork from real tailscaled. Off-tailnet names are
    // unaffected (they forward below regardless of type); this NOTIMP applies only to a name we are
    // authoritative for.
    if is_tailnet_name(view, canon) {
        let rcode = if is_unimplemented_tailnet_qtype(&q.qtype) {
            Rcode::NotImpl
        } else {
            Rcode::NoError
        };
        // No SOA. Go sets `SOAZone` on a no-data answer only for an A/AAAA/ALL question; a TXT or
        // SRV miss on a name we serve — and the NOTIMP types — go back bare, as they do upstream.
        return Decision::Reply(encode_response(id, q, rd, rcode, &[], None));
    }
    // Anti-leak parity with the `QType::Ptr` arm: a reverse query for a tailnet CGNAT IPv4
    // (100.64.0.0/10) or ANY `ip6.arpa` name must NEVER egress to an upstream resolver, regardless
    // of qtype/class — forwarding it would reveal that a specific tailnet IP was probed. The PTR arm
    // enforces this (NXDOMAIN) but its guards live only inside that arm; without re-checking here, an
    // exotic-qtype (TXT/ANY/…) or non-IN-class query for a tailnet reverse name would slip through to
    // the forward path below. Fail closed to NXDOMAIN, matching the PTR arm's disposition.
    if is_ip6_arpa(canon) {
        // No SOA: see the matching guard in [`decide`]'s PTR arm.
        return Decision::Reply(encode_response(id, q, rd, Rcode::NxDomain, &[], None));
    }
    if is_cgnat_reverse_name(canon) {
        // Authoritative for `<64..=127>.100.in-addr.arpa` (or anti-leak bare NXDOMAIN for
        // `100.in-addr.arpa` apex), blocking partial/delegation reverse probes from leaking upstream.
        return Decision::Reply(encode_response(
            id,
            q,
            rd,
            Rcode::NxDomain,
            &[],
            soa_for(view, &q.name, canon).as_ref(),
        ));
    }
    // Off-tailnet, non-reverse-zone: forward verbatim. `forward_or_nxdomain` already forwards
    // non-tailnet names and soft-fails (SERVFAIL) when no upstream is configured/routable; reuse it
    // (the tailnet branch above is already handled, so its tailnet→NXDOMAIN and negative-route paths
    // are unreachable here — this only exercises its off-tailnet forward / SERVFAIL dispositions).
    forward_or_nxdomain(
        view,
        canon,
        buf,
        id,
        q,
        rd,
        use_host_fallbacks,
        honor_local_accept_dns,
        is_peerapi,
    )
}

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

fn is_safe_exit_recursive_ip_v4(view: &DnsView, ip: Ipv4Addr) -> bool {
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

fn filter_exit_recursive_targets(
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
                // Read the retry switch off the same view this query was decided against, before
                // the spawn takes the query away from it.
                let retry = view.upstream_tcp_retry();
                forwards.spawn(async move {
                    let _permit = permit;
                    let resp = match plan {
                        RecursivePlan::Upstreams(upstreams) => {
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
                            crate::peerapi_doh::forward_doh(
                                &channel,
                                doh_addr,
                                &query,
                                servfail,
                                ClientTransport::Udp,
                            )
                            .await
                        }
                    };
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
fn servfail_response() -> Vec<u8> {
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
                                let resp = crate::peerapi_doh::forward_doh(
                                    &channel,
                                    doh_addr,
                                    &query,
                                    servfail,
                                    ClientTransport::Udp,
                                )
                                .await;
                                (resp, vec![doh_addr])
                            }
                        };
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
                    .map(|(_, p)| p)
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
            let mut next = (**view).clone();
            next.peers = Some(state.peers.clone());
            next.accept_dns = accept_dns;
            refresh_routing_fields(&env, &mut next, None);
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

#[cfg(test)]
mod tests;
