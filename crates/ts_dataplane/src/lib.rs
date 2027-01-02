#![doc = include_str!("../README.md")]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use ts_bart::RoutingTable;
use ts_packet::PacketMut;
use ts_packetfilter::{FilterExt, IpProto};
use ts_router::{overlay as or, underlay as ur};
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::{
    Endpoint, NodeKeyPair,
    scheduler::{Handle, Scheduler},
};

mod acl_drops;
#[cfg(feature = "async_tokio")]
pub mod async_tokio;
#[cfg(feature = "async_tokio")]
pub use async_tokio::express_lane_promoted_packets;
mod flowtrack;

pub use acl_drops::{ACL_DROP_RING_CAP, AclDropLog, AclDropRecord};

mod packet_filter;

use packet_filter::*;
pub use packet_filter::PeerCapsMap;

/// Where this node sends a TSMP disco-key advertisement, and what it puts in one.
///
/// The send half of Go's capability version 144 (`packet.TSMPDiscoKeyAdvertisement`): when a
/// WireGuard session with a peer is established, this node announces its own disco public key to
/// that peer over TSMP, so the peer can learn (or re-learn) the key without waiting for a netmap
/// update from control. It is the mirror image of the receive half in
/// `filter_inbound_from_peer`, and both are unconditional — a real Go peer sends us one whether
/// or not we send one back.
///
/// This is the netmap state Go's [`magicsock.Conn.PriorityMessageForPeer`] reads, snapshotted into
/// the dataplane so building the message stays a cheap, synchronous, allocation-only step on the
/// datapath. wireguard-go requires the same of its callback: "must be cheap and must not call back
/// into the [`Device`]". The runtime refreshes the snapshot whenever the netmap changes.
///
/// [`magicsock.Conn.PriorityMessageForPeer`]: https://github.com/tailscale/tailscale/blob/main/wgengine/magicsock/magicsock.go
/// [`Device`]: https://github.com/tailscale/wireguard-go/blob/main/device/device.go
#[derive(Debug, Clone, Default)]
pub struct DiscoAdvertisementState {
    /// This node's own disco public key, raw (Go `Conn.DiscoPublicKey()`). The all-zero key means
    /// "no disco key", and nothing is ever advertised — Go's first refusal.
    pub disco_key: [u8; ts_packet::tsmp::DISCO_KEY_LEN],
    /// This node's own tailnet addresses, in the order control sent them (Go `self.Addresses()`,
    /// already narrowed to the single-IP prefixes `selfIPMatchingFamily` accepts). The
    /// advertisement's source is the first entry matching the destination's family.
    pub self_addrs: Vec<std::net::IpAddr>,
    /// Where to send an advertisement, per peer. A peer absent from this map is never advertised
    /// to — Go's `endpointForNodeKey` miss.
    pub peers: HashMap<PeerId, AdvertisementTarget>,
}

/// One peer's advertisement destination, as [`DiscoAdvertisementState`] holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvertisementTarget {
    /// The peer's first tailnet address (Go `endpoint.nodeAddr`), which is the advertisement's
    /// destination address.
    pub node_addr: std::net::IpAddr,
    /// Whether this is a plain WireGuard peer rather than a Tailscale node (Go
    /// `endpoint.isWireguardOnly`). Such a peer speaks no TSMP, so Go never sends it one — and a
    /// kernel-WireGuard or `wireguard-go` peer would hand the advertisement straight to its host
    /// network stack as an unknown-protocol packet.
    pub wireguard_only: bool,
}

impl DiscoAdvertisementState {
    /// The marshalled TSMP disco-key advertisement to send `peer` on session establishment, or
    /// `None` if this node must not advertise to it.
    ///
    /// Go [`magicsock.Conn.PriorityMessageForPeer`], refusal for refusal — every one of these is a
    /// silent "send nothing", never a fallback to some other message:
    ///
    /// 1. **No disco key of our own** (`disco.IsZero()`): there is nothing to advertise.
    /// 2. **Unknown peer** (`endpointForNodeKey` miss, or `!self.Valid()`): the netmap snapshot has
    ///    no destination address for this WireGuard peer, so any address we invented would be a
    ///    guess.
    /// 3. **A WireGuard-only peer** (`ep.isWireguardOnly`): "Do not send TSMP messages to peers
    ///    that only speaks wireguard."
    /// 4. **No source address in the destination's family** (`selfIPMatchingFamily` returning the
    ///    zero `Addr`): an IPv4-only node has nothing to put in the source field of a packet to a
    ///    peer's IPv6 address.
    /// 5. A marshal refusal, which by construction of (4) cannot happen — see
    ///    [`ts_packet::tsmp::DiscoKeyAdvertisement::marshal`].
    ///
    /// [`magicsock.Conn.PriorityMessageForPeer`]: https://github.com/tailscale/tailscale/blob/main/wgengine/magicsock/magicsock.go
    pub fn advertisement_for(&self, peer: PeerId) -> Option<Vec<u8>> {
        if self.disco_key == [0u8; ts_packet::tsmp::DISCO_KEY_LEN] {
            tracing::debug!(?peer, "no disco key of our own; not advertising");
            return None;
        }

        let target = self.peers.get(&peer)?;

        if target.wireguard_only {
            return None;
        }

        let src = self_ip_matching_family(&self.self_addrs, target.node_addr)?;

        ts_packet::tsmp::DiscoKeyAdvertisement {
            src,
            dst: target.node_addr,
            key: self.disco_key,
        }
        .marshal()
        .inspect_err(|e| tracing::debug!(?peer, error = %e, "not advertising our disco key"))
        .ok()
    }
}

/// This node's first tailnet address whose family matches `want`, or `None`.
///
/// Go `magicsock.selfIPMatchingFamily`, which walks `self.Addresses()` and returns the first
/// single-IP prefix with `Addr().BitLen() == want.BitLen()`. `addrs` is already narrowed to
/// single IPs by the caller that builds the snapshot, so only the family test remains.
fn self_ip_matching_family(
    addrs: &[std::net::IpAddr],
    want: std::net::IpAddr,
) -> Option<std::net::IpAddr> {
    addrs
        .iter()
        .copied()
        .find(|addr| addr.is_ipv4() == want.is_ipv4())
}

/// The `tstun_out_to_wg_drop_tsmp` counter (Go `metricPacketOutDropTSMP`), registered into the
/// process-global registry on first use and exported by `ts_metrics::write_prometheus`. This is the
/// durable signal for [`outbound_packet_carries_tsmp`] firing: the datapath log below it is
/// `debug!`, because a local process can write these as fast as it likes and this tree has no
/// rate-limited logger to put behind Go's `limitedLogf`.
fn metric_out_to_wg_drop_tsmp() -> &'static ts_metrics::Metric {
    static M: std::sync::OnceLock<&'static ts_metrics::Metric> = std::sync::OnceLock::new();
    M.get_or_init(|| ts_metrics::Metric::new_counter("tstun_out_to_wg_drop_tsmp"))
}

/// Ensure dataplane Prometheus counters (such as `tstun_out_to_wg_drop_tsmp`) are registered in
/// `ts_metrics` before an exposition snapshot runs.
#[inline]
pub fn ensure_metrics_registered() {
    let _ = metric_out_to_wg_drop_tsmp();
}

/// Whether the IP packet `b`, written into the TUN by a local host process, carries TSMP and must
/// therefore be dropped before it reaches WireGuard.
///
/// Go `tstun.filterPacketOutboundToWireGuard`: "TSMP traffic should only originate from tailscaled,
/// not from the host itself." TSMP is the inter-node control channel — capability version 144's
/// disco-key advertisement rides it — so a TSMP packet the host writes is either a confused
/// networking stack or a local process forging a control message in this node's name. A peer cannot
/// tell a forged advertisement from one this node meant to send: both arrive inside this node's
/// WireGuard session, from this node's tailnet address. It would bind whatever disco key the forger
/// chose.
///
/// The advertisements this node legitimately sends never pass through here. They are built in
/// [`DiscoAdvertisementState::advertisement_for`] and injected straight into the WireGuard session
/// by [`DataPlane::process_inbound`] (the priority-message path), which is *below* this check —
/// the same relationship Go has, where `injectedRead` bypasses the outbound filter entirely.
///
/// # Where this is a superset of Go's classification, and why
///
/// Go tests the decoded `p.IPProto`, so a *malformed* proto-99 packet decodes to `ipproto.Unknown`
/// rather than TSMP and slips past this particular check — only to be dropped one step later by the
/// outbound ACL, whose `pre()` refuses `ipproto.Unknown` outright. This tree has no outbound ACL at
/// all, so there is no second refusal to fall through to; testing the header's protocol byte
/// reaches Go's *net* verdict (nothing carrying proto 99 leaves the host) in one step instead of
/// two. Concretely, three shapes are dropped here that Go's TSMP arm alone would not:
///
/// - an IPv4 TSMP packet that is fragmented, truncated, or shorter than `minTSMPSize`;
/// - an IPv6 packet whose Fragment extension header names TSMP but whose first fragment is too
///   short to hold a TSMP body;
/// - a *later* IPv6 fragment of a TSMP datagram (Go classifies it `ipproto.Fragment` and does put
///   it on the wire). This is the one shape Go sends and we do not, and it is unreachable in
///   practice: its head fragment is dropped by Go and by us alike, so no peer could ever reassemble
///   the datagram, and nothing in a Tailscale node ever emits a fragmented TSMP message in the
///   first place. No real peer can be relying on one arriving.
///
/// A Fragment header reached through a *chained* extension header (hop-by-hop, routing, destination
/// options) is deliberately not chased: Go's `decode6` only steps over a Fragment header that is the
/// base header's immediate Next Header, so such a packet decodes to `ipproto.Unknown` at every
/// Tailscale receiver — including [`ts_packet::tsmp::DiscoKeyAdvertisement::parse`] here — and is
/// discarded rather than read as a control message. It is not a forgery vector.
fn outbound_packet_carries_tsmp(b: &[u8]) -> bool {
    match b.first().map(|first| first >> 4) {
        // Go `decode4`: `q.IPProto = ipproto.Proto(b[9])`.
        Some(4) => b.len() >= IP4_HEADER_LEN && b[9] == ts_packet::tsmp::IP_PROTO_TSMP,
        Some(6) => {
            if b.len() < IP6_HEADER_LEN {
                return false;
            }
            // Go `decode6`: `q.IPProto = ipproto.Proto(b[6])`, then step over a leading Fragment
            // extension header and take its Next Header instead. Every fragment of one datagram
            // repeats that Next Header, so this catches the head fragment (which is what Go's TSMP
            // arm catches) and its followers alike.
            match b[6] {
                ts_packet::tsmp::IP_PROTO_TSMP => true,
                IP6_FRAG_HEADER => b
                    .get(IP6_HEADER_LEN)
                    .is_some_and(|next| *next == ts_packet::tsmp::IP_PROTO_TSMP),
                _ => false,
            }
        }
        // Not an IP packet at all: `or_out.route` drops it a moment later for want of a
        // destination address. Nothing to classify.
        _ => false,
    }
}

/// The UDP or SCTP flow an outbound packet belongs to — `(proto, src, dst)` with the packet's own
/// source and destination — or `None` for anything Go's `UpdateOutboundFlowState` switch would not
/// record. The caller hands it to [`flowtrack::FlowCache::record_outbound`], which stores the
/// reverse.
///
/// This is Go's `net/packet.Parsed.decode4`/`decode6` narrowed to the two protocols that switch has
/// arms for, and it keeps that decoder's refusals rather than guessing:
///
/// - **The protocol comes from the base header only** — `decode4`'s `b[9]`, `decode6`'s `b[6]` —
///   so an IPv6 packet behind a chained extension header is not recorded even though etherparse can
///   walk to its UDP header. Go never reaches that header either, so recording it would be this
///   tree inventing a flow upstream does not track.
/// - **A non-first IPv4 fragment is not a flow.** `decode4` classifies it `ipproto.Fragment`, which
///   matches neither arm of Go's switch; it also has no transport header, so its ports would be
///   invented.
/// - **A leading IPv6 Fragment header is stepped over**, exactly as `decode6` does, so the *first*
///   fragment of an outbound datagram records the same tuple an unfragmented one would.
/// - **A truncated SCTP common header records nothing** (Go's `q.IPProto = unknown`), rather than
///   recording a flow on ports read as 0 — an entry keyed on port 0 would admit inbound SCTP that
///   no outbound packet ever justified.
fn outbound_udp_or_sctp_flow(
    b: &[u8],
) -> Option<(IpProto, std::net::SocketAddr, std::net::SocketAddr)> {
    // Fast-path rejection: only UDP (17), SCTP (132), and IPv6 Fragment (44, which may carry a
    // leading UDP/SCTP fragment) can ever produce a tracked flow. Skipping `etherparse` here
    // avoids full header parsing on every outbound TCP/ICMP packet.
    const IPPROTO_UDP_BYTE: u8 = 17;
    const IPPROTO_SCTP_BYTE: u8 = 132;
    match b.first().map(|first| first >> 4) {
        Some(4) => {
            if b.len() < IP4_HEADER_LEN || !matches!(b[9], IPPROTO_UDP_BYTE | IPPROTO_SCTP_BYTE) {
                return None;
            }
            // Fast path for standard unfragmented IPv4 UDP (`IHL = 5`, `MF = 0`, `offset = 0`).
            if b.len() >= 28
                && b[0] == 0x45
                && b[9] == IPPROTO_UDP_BYTE
                && (b[6] & 0x3f) == 0
                && b[7] == 0
            {
                let total_len = usize::from(u16::from_be_bytes([b[2], b[3]]));
                let udp_len = usize::from(u16::from_be_bytes([b[24], b[25]]));
                if total_len >= 28
                    && total_len <= b.len()
                    && udp_len >= 8
                    && udp_len <= total_len - IP4_HEADER_LEN
                {
                    let src_ip =
                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[12], b[13], b[14], b[15]));
                    let dst_ip =
                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[16], b[17], b[18], b[19]));
                    let sport = u16::from_be_bytes([b[20], b[21]]);
                    let dport = u16::from_be_bytes([b[22], b[23]]);
                    return Some((
                        IpProto::UDP,
                        std::net::SocketAddr::new(src_ip, sport),
                        std::net::SocketAddr::new(dst_ip, dport),
                    ));
                }
            }
        }
        Some(6) => {
            if b.len() < IP6_HEADER_LEN
                || !matches!(b[6], IPPROTO_UDP_BYTE | IPPROTO_SCTP_BYTE | IP6_FRAG_HEADER)
            {
                return None;
            }
            // Fast path for unfragmented base-header IPv6 UDP (`Next Header = 17`).
            if b.len() >= 48 && b[6] == IPPROTO_UDP_BYTE {
                let payload_len = usize::from(u16::from_be_bytes([b[4], b[5]]));
                let udp_len = usize::from(u16::from_be_bytes([b[44], b[45]]));
                if payload_len >= 8
                    && IP6_HEADER_LEN + payload_len <= b.len()
                    && udp_len >= 8
                    && udp_len <= payload_len
                    && let (Some(src_b), Some(dst_b)) = (
                        b.get(8..24).and_then(|s| s.first_chunk::<16>()),
                        b.get(24..40).and_then(|s| s.first_chunk::<16>()),
                    )
                {
                    let src_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*src_b));
                    let dst_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*dst_b));
                    let sport = u16::from_be_bytes([b[40], b[41]]);
                    let dport = u16::from_be_bytes([b[42], b[43]]);
                    return Some((
                        IpProto::UDP,
                        std::net::SocketAddr::new(src_ip, sport),
                        std::net::SocketAddr::new(dst_ip, dport),
                    ));
                }
            }
        }
        _ => return None,
    }

    let pkt = etherparse::SlicedPacket::from_ip(b).ok()?;

    // Go's `sub`: the bytes from the sub-protocol header onwards. Only the SCTP arm reads it,
    // because etherparse's `TransportSlice` has no SCTP variant.
    let sub = match &pkt.net {
        Some(etherparse::NetSlice::Ipv4(ipv4)) => ipv4.payload().payload,
        Some(etherparse::NetSlice::Ipv6(ipv6)) => ipv6.payload().payload,
        _ => &[][..],
    };

    let (proto, src_ip, dst_ip, v6_first_fragment_ports) = match &pkt.net {
        Some(etherparse::NetSlice::Ipv4(ipv4)) => {
            let hdr = ipv4.header();
            if hdr.fragments_offset().value() > 0 {
                return None;
            }
            (
                IpProto::new(i64::from(ipv4.payload().ip_number.0)),
                std::net::IpAddr::from(hdr.source_addr()),
                std::net::IpAddr::from(hdr.destination_addr()),
                None,
            )
        }
        Some(etherparse::NetSlice::Ipv6(ipv6)) => {
            let hdr = ipv6.header();
            let src_ip = std::net::IpAddr::from(hdr.source_addr());
            let dst_ip = std::net::IpAddr::from(hdr.destination_addr());
            if hdr.next_header().0 == IP6_FRAG_HEADER {
                // Go `decode6Fragment`: a first fragment yields the real sub-protocol and its
                // ports; a later or malformed one yields no flow at all.
                let Ipv6Fragment::First {
                    proto,
                    src_port,
                    dst_port,
                    // The flow cache keys on Go's `flowtrack.Tuple` — proto and both address/port
                    // pairs — and nothing else, so the L4 header is not part of an outbound flow.
                    l4: _,
                } = decode6_fragment(b)
                else {
                    return None;
                };
                (proto, src_ip, dst_ip, Some((src_port, dst_port)))
            } else {
                (
                    IpProto::new(i64::from(hdr.next_header().0)),
                    src_ip,
                    dst_ip,
                    None,
                )
            }
        }
        // Not an IP packet at all; `or_out.route` drops it a moment later for want of a
        // destination address.
        _ => return None,
    };

    /// Go `net/packet.udpHeaderLength`.
    const UDP_HEADER_LEN: usize = 8;

    // Go's `decode4`/`decode6` read both ports straight out of `sub` — `sub[0:2]` and `sub[2:4]` —
    // after a bounds check, for exactly the protocols below. Reading them here rather than from
    // etherparse's `TransportSlice` is not a shortcut: etherparse deliberately refuses to descend
    // into a fragmenting payload, so a *first* IPv4 fragment would otherwise surface no ports at
    // all, where Go reads them and records the flow like an unfragmented datagram's.
    let (src_port, dst_port) = match (proto, v6_first_fragment_ports) {
        (IpProto::UDP | IpProto::SCTP, Some(ports)) => ports,
        (IpProto::UDP, None) => {
            if sub.len() < UDP_HEADER_LEN {
                return None;
            }
            (
                u16::from_be_bytes([sub[0], sub[1]]),
                u16::from_be_bytes([sub[2], sub[3]]),
            )
        }
        (IpProto::SCTP, None) => sctp_ports(sub)?,
        // Every other protocol: Go's switch has no arm for it, so nothing is recorded.
        _ => return None,
    };

    Some((
        proto,
        std::net::SocketAddr::new(src_ip, src_port),
        std::net::SocketAddr::new(dst_ip, dst_port),
    ))
}

/// A data plane subsystem that can be the subject of timer events.
pub enum Subsystem {
    /// The wireguard component.
    Wireguard,
}

/// The direction/path of a captured packet, mirroring Go Tailscale's `capture.Path`. The numeric
/// values are the on-wire path codes written into each pcap record's Tailscale preamble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturePath {
    /// A packet from the local device, heading out to a peer (pre-encrypt).
    FromLocal = 0,
    /// A packet received from a peer, decrypted, heading to the local device.
    FromPeer = 1,
    /// A packet synthesized by us toward the local device. Retained for Go `capture.Path` on-wire
    /// code parity (so captured pcap path codes match Go's, and a future synthesized-packet tee
    /// point can emit it); not currently emitted — the tee only produces `FromLocal`/`FromPeer`.
    SynthesizedToLocal = 2,
    /// A packet synthesized by us toward a peer. Retained for Go `capture.Path` on-wire code parity
    /// (see [`Self::SynthesizedToLocal`]); not currently emitted.
    SynthesizedToPeer = 3,
}

impl CapturePath {
    /// The on-wire path code (the `uint16` written into the pcap record preamble).
    pub fn code(self) -> u16 {
        self as u16
    }
}

/// A debug packet-capture hook. When installed on a [`DataPlane`], it is invoked with the path and
/// the raw IP packet bytes for every plaintext packet crossing the datapath. It must be cheap and
/// non-blocking — it runs inline on the single-threaded dataplane step, so a slow hook backs up the
/// datapath. Wrapped in `Arc` so it is cheap to clone and `Send + Sync` for the actor that installs
/// it.
pub type CaptureHook = std::sync::Arc<dyn Fn(CapturePath, &[u8]) + Send + Sync>;

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    /// Wireguard encryption/decryption.
    pub wireguard: Endpoint,

    /// Outbound overlay router.
    pub or_out: or::outbound::Router,
    /// Outbound underlay router.
    pub ur_out: ur::outbound::Router,
    /// Fallback underlay transport per peer (e.g. DERP) used to duplicate timer-retried WireGuard
    /// handshake initiations when direct UDP is stalled/flooded (`post-44e71b3`).
    pub fallback_ur_out: HashMap<PeerId, UnderlayTransportId>,

    /// Inbound source filter (`None` marks notched-out CGNAT/ULA/forbidden/self prefixes).
    pub src_filter_in: Arc<ts_bart::Table<Option<PeerId>>>,
    /// Outbound source filter (when `Some`, drops packets leaving local TUN/netstack
    /// whose source IP is not owned by this node, before `FlowCache` or `or_out`).
    pub src_filter_out: Option<Arc<ts_bart::Table<()>>>,
    /// Inbound overlay router.
    pub or_in: or::inbound::Router,

    /// The packet filter.
    pub packet_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,

    /// Events queued for future processing.
    pub events: Scheduler<Subsystem>,

    /// Next event for the wireguard subsystem.
    pub wg_next: Option<Handle<Subsystem>>,
    /// Scheduled range for `wg_next`, avoiding per-batch `Scheduler::add` + `Handle::cancel`
    /// churn when WireGuard's next-event deadline has not changed.
    wg_next_range: Option<ts_tunnel::scheduler::TimeRange>,
    /// Last observed `self.wireguard.scheduler_tag()`, skipping `endpoint.scheduler`
    /// mutex acquisition when neither the `Endpoint` instance nor any WireGuard timer changed.
    wg_sched_tag: Option<(u64, u64)>,
    /// Monotonic generation bumped whenever `self.events` (`wg_next` or `events.dispatch`) mutates
    /// so `async_tokio::DataPlane::update_next_event_locked` never skips updating
    /// `cached_next_event_ns` after internal `sync_wg_next_event()` calls.
    pub(crate) timer_cache_gen: u64,
    /// Last `(wireguard.scheduler_tag(), timer_cache_gen)` recorded into `cached_next_event_ns`.
    pub(crate) async_cached_timer_tags: Option<((u64, u64), u64)>,

    /// Optional debug packet-capture hook (Go `tstun.Wrapper` capture hook). `None` (the default)
    /// means no capture and zero datapath overhead. Installed/cleared at runtime by the dataplane
    /// actor; see [`DataPlane::process_outbound`]/[`DataPlane::process_inbound`] for the tee points.
    pub capture: Option<CaptureHook>,

    /// Reverse-flow connection tracking for outbound UDP and SCTP, so a peer's reply to a
    /// datagram this node sent is admitted without an ACL rule naming our ephemeral source port
    /// (Go `filter.Filter.state`). Filled by [`DataPlane::process_outbound`] and consulted by the
    /// inbound filter; bounded at Go's `lruMax`. Private because it is derived datapath state, not
    /// configuration — nothing outside this crate has anything to set it to.
    flows: flowtrack::FlowCache,

    /// Netmap snapshot for the TSMP disco-key advertisement this node sends on session
    /// establishment (Go capability version 144). `None` (the default) advertises nothing at all,
    /// which is what an embedder that never populates it gets — the same position this fork was in
    /// before the send side existed, and still fully interoperable, since a peer's own
    /// advertisement is unsolicited. Refreshed from the netmap by the runtime's dataplane actor.
    pub disco_advertisement: Option<Arc<DiscoAdvertisementState>>,

    /// The TCP port this node's peerAPI listens on, if it runs one (Go `tstun.Wrapper.PeerAPIPort`).
    /// Read only when a dropped packet is about to be answered with a TSMP rejected-connection
    /// message: a SYN to the peerAPI port never produces one, because upstream's peerAPI carve-out
    /// has already flipped it back to `Accept` by that point. See `tsmp_reject_for_drop`.
    ///
    /// `None` (the default) means no peerAPI, and is also what an embedder that never sets it gets
    /// — the same position this fork was in before the message existed. Refreshed by the runtime's
    /// dataplane actor.
    pub peerapi_port: Option<u16>,

    /// Go `tstun.Wrapper.disableTSMPRejected`: when `true`, an ACL drop tells the peer nothing.
    /// `false` (the default) is upstream's default and the interoperable one — a Go peer expects
    /// to be told.
    pub disable_tsmp_rejected: bool,

    /// Total inbound packets dropped by the ACL packet filter.
    pub acl_drops: Arc<AtomicU64>,
    last_acl_drop_log_ms: Arc<AtomicU64>,
    /// Bounded recent inbound ACL drop ring buffer.
    pub acl_drop_log: Arc<AclDropLog>,
    /// Per-`(PeerId, src_ip)` `Node::cap_map` capability names for `SrcIp::NodeCap` ACL rules (`[M-11]`).
    pub peer_caps: Arc<PeerCapsMap>,
    /// Local host addresses (self IPs + `100.100.100.100` + `service_vips`) for `FlowCache`
    /// self-origin classification without altering wire TSMP advertisements (`[M-12]`).
    pub local_flow_self_addrs: Vec<std::net::IpAddr>,
    /// `Weak` handle to the `packet_filter` active at the last `FlowCache` flush, pinning the
    /// prior `ArcInner` allocation against heap-address ABA while still dropping the old `Filter`
    /// immediately when `strong_count` reaches 0 (`[M-19]`).
    last_flushed_filter: std::sync::Weak<dyn ts_packetfilter::Filter + Send + Sync>,
    /// Reusable multi-peer WireGuard send scratch buffer avoiding intermediate `SendResult`
    /// `HashMap` allocations while parallelizing multi-peer encryption across `CryptoPool`.
    wg_send_scratch: Vec<(ts_tunnel::PeerId, Vec<PacketMut>)>,
}

/// Whether `packet` is a WireGuard handshake response: message type 2, a little-endian `u32`
/// whose three high bytes are reserved zero, in a message of exactly 92 bytes (WireGuard §5.4.3).
#[inline]
fn is_wireguard_handshake_response(packet: &[u8]) -> bool {
    packet.len() == 92 && packet[..4] == [2, 0, 0, 0]
}

impl DataPlane {
    /// Creates a new data plane for a wireguard node key.
    pub fn new(my_key: NodeKeyPair) -> Self {
        let packet_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync> =
            Arc::new(ts_packetfilter::DropAllFilter);
        let last_flushed_filter = Arc::downgrade(&packet_filter);
        DataPlane {
            wireguard: Endpoint::new(my_key),
            or_out: Default::default(),
            ur_out: Default::default(),
            fallback_ur_out: HashMap::new(),
            src_filter_in: Default::default(),
            src_filter_out: None,
            or_in: Default::default(),
            events: Default::default(),
            packet_filter,
            wg_next: None,
            wg_next_range: None,
            wg_sched_tag: None,
            timer_cache_gen: 0,
            async_cached_timer_tags: None,
            capture: None,
            flows: flowtrack::FlowCache::default(),
            disco_advertisement: None,
            peerapi_port: None,
            disable_tsmp_rejected: false,
            acl_drops: Arc::new(AtomicU64::new(0)),
            last_acl_drop_log_ms: Arc::new(AtomicU64::new(0)),
            acl_drop_log: Arc::new(AclDropLog::new()),
            peer_caps: Arc::new(HashMap::new()),
            local_flow_self_addrs: Vec::new(),
            last_flushed_filter,
            wg_send_scratch: Vec::new(),
        }
    }

    /// Install a freshly compiled inbound [`ts_packetfilter::Filter`] and flush cached outbound
    /// UDP/SCTP reverse-flow state so revoked ACL flows cannot linger (`[M-19]`).
    pub fn set_packet_filter(&mut self, filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>) {
        self.last_flushed_filter = Arc::downgrade(&filter);
        self.packet_filter = filter;
        self.flows.clear();
    }

    /// Install (`Some`) or clear (`None`) the multi-exit [`ts_split_route::SplitRouteRuntime`]
    /// on the outbound overlay router.
    ///
    /// Preserved across subsequent `or_out.replace(...)` / `or_out.swap(...)` route table updates.
    pub fn set_split_route(&mut self, rt: Option<Arc<ts_split_route::SplitRouteRuntime>>) {
        self.or_out.set_split_route(rt);
    }

    /// Return the currently installed [`ts_split_route::SplitRouteRuntime`], if any.
    #[inline]
    pub fn split_route(&self) -> Option<&Arc<ts_split_route::SplitRouteRuntime>> {
        self.or_out.split_route()
    }

    /// Replace the local WireGuard static keypair in-place and synchronize scheduled timers.
    pub fn set_node_key(&mut self, my_key: NodeKeyPair) -> bool {
        let changed = self.wireguard.set_node_key(my_key);
        if changed {
            self.wg_sched_tag = None;
            self.timer_cache_gen = self.timer_cache_gen.wrapping_add(1);
            self.sync_wg_next_event();
        }
        changed
    }

    /// Synchronize the outer [`DataPlane::events`] scheduler with `self.wireguard.next_event()`
    /// after direct mutations to [`DataPlane::wireguard`].
    #[inline]
    pub fn sync_wireguard_timers(&mut self) {
        self.sync_wg_next_event();
    }

    #[inline]
    pub(crate) fn wg_timer_unchanged(&self) -> bool {
        let cur_tag = self.wireguard.scheduler_tag();
        self.wg_sched_tag == Some(cur_tag) && self.wg_next.as_ref().is_none_or(Handle::is_pending)
    }

    #[inline]
    pub(crate) fn sync_wg_next_event_and_get(&mut self) -> Option<Instant> {
        self.sync_wg_next_event();
        self.next_event()
    }

    pub(crate) fn build_snap(&mut self) -> DataplaneSnap {
        let cur_weak = Arc::downgrade(&self.packet_filter);
        if !std::sync::Weak::ptr_eq(&self.last_flushed_filter, &cur_weak) {
            self.last_flushed_filter = cur_weak;
            self.flows.clear();
        }
        let filter_gen = self.flows.current_generation();
        let filter_is_lockdown = self.packet_filter.is_lockdown();
        let filter_has_transit_dst = self.packet_filter.has_transit_dst_filter();
        DataplaneSnap {
            or_out: self.or_out.clone(),
            ur_out: Arc::new(self.ur_out.clone()),
            fallback_ur_out: Arc::new(self.fallback_ur_out.clone()),
            src_filter_in: Arc::clone(&self.src_filter_in),
            src_filter_out: self.src_filter_out.clone(),
            or_in: self.or_in.clone(),
            packet_filter: Arc::clone(&self.packet_filter),
            filter_is_lockdown,
            filter_has_transit_dst,
            filter_gen,
            capture: self.capture.clone(),
            flows: self.flows.clone(),
            disco_advertisement: self.disco_advertisement.clone(),
            peerapi_port: self.peerapi_port,
            disable_tsmp_rejected: self.disable_tsmp_rejected,
            acl_drops: Arc::clone(&self.acl_drops),
            last_acl_drop_log_ms: Arc::clone(&self.last_acl_drop_log_ms),
            acl_drop_log: Arc::clone(&self.acl_drop_log),
            peer_caps: Arc::clone(&self.peer_caps),
            local_flow_self_addrs: Arc::from(self.local_flow_self_addrs.as_slice()),
            mac_receiver: self.wireguard.mac_receiver(),
        }
    }

    fn filter_and_track_outbound(&mut self, packets: &mut Vec<PacketMut>) {
        // The capture tee runs first, and so still sees the packets dropped just below — Go tees to
        // its capture hook in `Wrapper.Read` before calling the outbound filter, so a pcap taken on
        // either implementation shows the refused packet.
        if let Some(hook) = &self.capture {
            for p in packets.iter() {
                hook(CapturePath::FromLocal, p.as_ref());
            }
        }

        let mut cached_src_out: Option<(std::net::IpAddr, bool)> = None;
        let mut write = 0usize;
        for read in 0..packets.len() {
            let allow = if outbound_packet_carries_tsmp(packets[read].as_ref()) {
                tracing::debug!("[unexpected] TSMP packet written into the tun; dropping");
                metric_out_to_wg_drop_tsmp().inc();
                false
            } else if let Some(ref src_filter_out) = self.src_filter_out {
                if let Some(src) = packets[read].get_src_addr() {
                    if let Some((last_ip, last_ok)) = cached_src_out
                        && last_ip == src
                    {
                        last_ok
                    } else {
                        let allowed = src_filter_out.lookup(src).is_some();
                        cached_src_out = Some((src, allowed));
                        if !allowed {
                            tracing::trace!(%src, "dropping outbound packet with unauthorized source IP");
                        }
                        allowed
                    }
                } else {
                    tracing::trace!("dropping outbound packet without parseable source IP");
                    false
                }
            } else {
                true
            };
            if allow {
                if write != read {
                    packets.swap(write, read);
                }
                write += 1;
            }
        }
        if write < packets.len() {
            ts_packet::pool::zeroize_and_recycle_tail(packets, write);
        }

        // Lazily sample `Instant::now()` and lock `FlowCache` at most once per batch when an
        // outbound UDP/SCTP packet actually needs reverse-flow tracking; deduplicate consecutive
        // identical 5-tuples within the batch.
        let mut flow_now: Option<Instant> = None;
        let mut flow_guard: Option<flowtrack::FlowGenGuard<'_>> = None;
        let mut last_tuple: Option<(IpProto, std::net::SocketAddr, std::net::SocketAddr)> = None;
        for p in packets.iter() {
            if let Some((proto, src, dst)) = outbound_udp_or_sctp_flow(p.as_ref()) {
                if last_tuple == Some((proto, src, dst)) {
                    continue;
                }
                last_tuple = Some((proto, src, dst));
                let ts = *flow_now.get_or_insert_with(Instant::now);
                let is_self_origin = if !self.local_flow_self_addrs.is_empty() {
                    self.local_flow_self_addrs.contains(&src.ip())
                } else {
                    self.disco_advertisement
                        .as_ref()
                        .is_some_and(|adv| adv.self_addrs.contains(&src.ip()))
                };
                flow_guard
                    .get_or_insert_with(|| self.flows.lock_unconditional())
                    .record_outbound_classified_at(proto, src, dst, is_self_origin, ts);
            }
        }
    }

    /// Processes packets originating from the local device.
    ///
    /// Packets carrying TSMP are refused here (Go `tstun.filterPacketOutboundToWireGuard`): the
    /// inter-node control channel must only ever carry messages this node built, never bytes a host
    /// process handed us. See `outbound_packet_carries_tsmp` for why, and for the one shape Go
    /// forwards that this refuses.
    #[tracing::instrument(skip_all, fields(n_packets = packets.len()))]
    pub fn process_outbound(&mut self, mut packets: Vec<PacketMut>) -> OutboundResult {
        self.filter_and_track_outbound(&mut packets);

        let or::outbound::Result {
            to_wireguard,
            loopback,
        } = self.or_out.route_vec(packets);

        let active_peers = to_wireguard
            .iter()
            .filter(|(_, pkts)| !pkts.is_empty())
            .map(|(peer, _)| *peer)
            .collect();

        self.wg_send_scratch.clear();
        self.wg_send_scratch.extend(
            to_wireguard
                .into_iter()
                .map(|(k, v)| (ts_tunnel::PeerId(k.0), v)),
        );
        self.wireguard.send_batch(&mut self.wg_send_scratch);

        let to_peers = self
            .ur_out
            .route(self.wg_send_scratch.drain(..).filter_map(|(k, v)| {
                if v.is_empty() {
                    ts_packet::pool::recycle_packet_vec(v);
                    None
                } else {
                    Some((PeerId(k.0), v))
                }
            }));
        if self.wg_send_scratch.capacity() > 256 {
            self.wg_send_scratch = Vec::new();
        }

        self.sync_wg_next_event();

        OutboundResult {
            to_peers,
            loopback,
            active_peers,
        }
    }

    /// Synchronize the scheduler's WireGuard timer handle with `self.wireguard.next_event()`,
    /// skipping both the inner scheduler mutex and outer `Scheduler::add` + `Handle::cancel`
    /// churn when no WireGuard timer has mutated.
    #[inline]
    fn sync_wg_next_event(&mut self) {
        let cur_tag = self.wireguard.scheduler_tag();
        if self.wg_sched_tag == Some(cur_tag)
            && self.wg_next.as_ref().is_none_or(Handle::is_pending)
        {
            return;
        }
        self.wg_sched_tag = Some(cur_tag);
        if let Some(next) = self.wireguard.next_event() {
            if self.wg_next.as_ref().is_some_and(Handle::is_pending)
                && self.wg_next_range == Some(next)
            {
                return;
            }
            if let Some(prev) = self
                .wg_next
                .replace(self.events.add(next, Subsystem::Wireguard))
            {
                prev.cancel();
            }
            self.wg_next_range = Some(next);
            self.timer_cache_gen = self.timer_cache_gen.wrapping_add(1);
        } else if let Some(prev) = self.wg_next.take() {
            prev.cancel();
            self.wg_next_range = None;
            self.timer_cache_gen = self.timer_cache_gen.wrapping_add(1);
        } else {
            self.wg_next_range = None;
        }
    }

    /// Processes packets received from elsewhere, with no information about which peer sent them.
    ///
    /// Equivalent to [`DataPlane::process_inbound_from`] with no attribution; see there for what
    /// the attribution buys.
    pub fn process_inbound(
        &mut self,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        self.process_inbound_from(None, packets)
    }

    /// Processes packets an underlay transport received and attributed to peer `from`.
    ///
    /// The attribution is what lets the WireGuard layer answer a handshake initiation with a
    /// cookie while it is under load: the reply has to go back where the initiation came from, and
    /// in this stack that origin is a peer, not a source address. See
    /// [`ts_tunnel::Endpoint::recv_from`].
    pub fn process_inbound_from(
        &mut self,
        from: Option<PeerId>,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        self.process_inbound_from_origin(from, false, packets)
    }

    /// Processes inbound packets attributed to `from`, passing `authenticated_origin` to
    /// [`ts_tunnel::Endpoint::recv_from_origin`] so authenticated relay/DERP traffic keeps its
    /// own pre-DH and `CookieReply` budgets isolated from unauthenticated UDP (`[H-06]`).
    pub fn process_inbound_from_origin(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        let recv_res = self.wireguard.recv_from_origin(
            from.map(|p| ts_tunnel::PeerId(p.0)),
            authenticated_origin,
            packets,
        );
        self.finish_inbound_recv(authenticated_origin, recv_res)
    }

    /// Vector-recycling variant of [`DataPlane::process_inbound_from_origin`] used by the async
    /// dataplane task to reuse inbound batch containers end to end.
    pub fn process_inbound_from_origin_vec(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: Vec<PacketMut>,
    ) -> InboundResult {
        let fast = self.process_inbound_fast(from, authenticated_origin, packets);
        let to_local = match fast.to_local {
            FastOverlayIn::Empty => HashMap::new(),
            FastOverlayIn::Single(id, pkts) => HashMap::from([(id, pkts)]),
            FastOverlayIn::BatchVec(batches) => batches.into_iter().collect(),
            FastOverlayIn::Many(map) => map,
        };
        let to_peers = match fast.to_peers {
            FastUnderlayOut::Empty => HashMap::new(),
            FastUnderlayOut::Single(key, pkts) => HashMap::from([(key, pkts)]),
            FastUnderlayOut::BatchVec(batches) => batches.into_iter().collect(),
            FastUnderlayOut::Many(map) => map,
        };
        InboundResult {
            to_local,
            to_peers,
            learned_disco_keys: fast.learned_disco_keys,
            rejected_flows: fast.rejected_flows,
            handshake_responded_peers: fast.handshake_responded_peers,
            authenticated_udp_peers: fast.authenticated_udp_peers.into_vec(),
        }
    }

    /// Zero-`HashMap` single-peer inbound fast path used by the async dataplane loop.
    pub(crate) fn process_inbound_fast(
        &mut self,
        from: Option<PeerId>,
        authenticated_origin: bool,
        packets: Vec<PacketMut>,
    ) -> FastInboundResult {
        let recv_res = self.wireguard.recv_from_origin_fast(
            from.map(|p| ts_tunnel::PeerId(p.0)),
            authenticated_origin,
            packets,
        );
        self.finish_inbound_recv_fast(authenticated_origin, recv_res)
    }

    fn finish_inbound_recv(
        &mut self,
        authenticated_origin: bool,
        rest: ts_tunnel::RecvResult,
    ) -> InboundResult {
        let fast = self.finish_inbound_recv_fast(
            authenticated_origin,
            ts_tunnel::FastRecvResult {
                single_local: None,
                single_auth_peer: None,
                rest,
            },
        );
        let to_local = match fast.to_local {
            FastOverlayIn::Empty => HashMap::new(),
            FastOverlayIn::Single(id, pkts) => HashMap::from([(id, pkts)]),
            FastOverlayIn::BatchVec(batches) => batches.into_iter().collect(),
            FastOverlayIn::Many(map) => map,
        };
        let to_peers = match fast.to_peers {
            FastUnderlayOut::Empty => HashMap::new(),
            FastUnderlayOut::Single(key, pkts) => HashMap::from([(key, pkts)]),
            FastUnderlayOut::BatchVec(batches) => batches.into_iter().collect(),
            FastUnderlayOut::Many(map) => map,
        };
        InboundResult {
            to_local,
            to_peers,
            learned_disco_keys: fast.learned_disco_keys,
            rejected_flows: fast.rejected_flows,
            handshake_responded_peers: fast.handshake_responded_peers,
            authenticated_udp_peers: fast.authenticated_udp_peers.into_vec(),
        }
    }

    fn finish_inbound_recv_fast(
        &mut self,
        authenticated_origin: bool,
        ts_tunnel::FastRecvResult {
            single_local: fast_single_local,
            single_auth_peer,
            rest:
                ts_tunnel::RecvResult {
                    to_local,
                    to_peers,
                    sessions_established,
                    authenticated_peers,
                },
        }: ts_tunnel::FastRecvResult,
    ) -> FastInboundResult {
        let authenticated_udp_peers = if authenticated_origin {
            InlineAuthUdpPeers::Empty
        } else if !authenticated_peers.is_empty() {
            InlineAuthUdpPeers::Many(
                authenticated_peers
                    .into_iter()
                    .map(|(p, src, lip, is_relay)| (PeerId(p.0), src, lip, is_relay))
                    .collect(),
            )
        } else if let Some((p, src, lip, is_relay)) = single_auth_peer {
            InlineAuthUdpPeers::One((PeerId(p.0), src, lip, is_relay))
        } else {
            InlineAuthUdpPeers::Empty
        };

        let handshake_responded_peers = if to_peers.is_empty() {
            Vec::new()
        } else {
            to_peers
                .iter()
                .filter(|(_, pkts)| {
                    pkts.iter()
                        .any(|p| is_wireguard_handshake_response(p.as_ref()))
                })
                .map(|(peer, _)| PeerId(peer.0))
                .collect()
        };

        if let Some(hook) = &self.capture {
            if let Some((_, ref pkts)) = fast_single_local {
                for p in pkts {
                    hook(CapturePath::FromPeer, p.as_ref());
                }
            }
            for packets in to_local.values() {
                for p in packets {
                    hook(CapturePath::FromPeer, p.as_ref());
                }
            }
        }

        let mut harvest = InboundHarvest::default();
        let reject_cfg = RejectConfig {
            disabled: self.disable_tsmp_rejected,
            peerapi_port: self.peerapi_port,
        };
        let filter_now = Instant::now();

        let mut filter_peer_packets =
            |peer_id: ts_tunnel::PeerId, mut packets: Vec<PacketMut>| -> Vec<PacketMut> {
                {
                    let _span = tracing::trace_span!(
                        "src_filter_inbound",
                        peer_id = ?peer_id,
                        n_packet = packets.len(),
                    )
                    .entered();

                    let split_route = self.or_out.split_route();
                    let mut cached_src: Option<(std::net::IpAddr, bool)> = None;
                    zeroize_retain_packets(&mut packets, |packet| {
                        let Some(src) = packet.get_src_addr() else {
                            tracing::trace!("does not look like ip packet");
                            return false;
                        };
                        if split_route.is_none()
                            && let Some((last_ip, last_ok)) = cached_src
                            && last_ip == src
                        {
                            return last_ok;
                        }
                        let verdict = match self.src_filter_in.lookup_with_prefix_len(src) {
                            Some((Some(expected), _)) if *expected == PeerId(peer_id.0) => true,
                            // Only allow pinned secondary-exit return packets on default
                            // (`prefix_len == 0`) routes — never override `None` (empty/expired
                            // table or disabled IPv6), `Some((None, _))` (explicit notch-outs),
                            // or `prefix_len >= 1` (specific peer/subnet routes).
                            Some((Some(_), 0)) => {
                                if let Some(sr) = split_route
                                    && let Some(key) =
                                        or::outbound::parse_flow_key(packet.as_ref())
                                {
                                    let reverse_key = ts_split_route::FlowKey {
                                        src_ip: key.dst_ip,
                                        dst_ip: key.src_ip,
                                        src_port: key.dst_port,
                                        dst_port: key.src_port,
                                        proto: key.proto,
                                    };
                                    sr.is_flow_pinned_to_exit(
                                        &reverse_key,
                                        PeerId(peer_id.0),
                                        filter_now,
                                    )
                                } else {
                                    false
                                }
                            }
                            _ => false,
                        };
                        if !verdict {
                            tracing::trace!(remote_ip = %src, "source IP rejected by src_filter_in");
                        }
                        if split_route.is_none() {
                            cached_src = Some((src, verdict));
                        }
                        tracing::trace!(?src, verdict);
                        verdict
                    });
                }

                let peer_id = PeerId(peer_id.0);
                {
                    let _span = tracing::trace_span!(
                        "packet_filter_inbound",
                        peer_id = ?peer_id,
                        n_packet = packets.len()
                    )
                    .entered();

                    filter_inbound_from_peer_with_caps(
                        self.packet_filter.as_ref(),
                        &self.flows,
                        Some(&self.peer_caps),
                        peer_id,
                        &mut packets,
                        reject_cfg,
                        &mut harvest,
                        Some(&self.acl_drops),
                        Some(&self.last_acl_drop_log_ms),
                        Some(&self.acl_drop_log),
                        filter_now,
                    );
                }

                packets
            };

        let mut single_local: Option<Vec<PacketMut>> = None;
        let mut multi_local: Vec<Vec<PacketMut>> = Vec::new();
        if let Some((peer_id, packets)) = fast_single_local {
            debug_assert!(to_local.is_empty());
            single_local = Some(filter_peer_packets(peer_id, packets));
        } else if to_local.len() <= 1 {
            if let Some((peer_id, packets)) = to_local.into_iter().next() {
                single_local = Some(filter_peer_packets(peer_id, packets));
            }
        } else {
            multi_local = to_local
                .into_iter()
                .map(|(peer_id, packets)| filter_peer_packets(peer_id, packets))
                .collect();
        }

        let mut to_peers = to_peers;

        if !harvest.rejects_to_send.is_empty() {
            let mut by_peer: HashMap<ts_tunnel::PeerId, Vec<PacketMut>> = HashMap::new();
            for (peer, packet) in std::mem::take(&mut harvest.rejects_to_send) {
                by_peer
                    .entry(ts_tunnel::PeerId(peer.0))
                    .or_default()
                    .push(packet);
            }
            let ts_tunnel::SendResult { to_peers: sealed } = self.wireguard.send(by_peer);
            for (peer, packets) in sealed {
                to_peers.entry(peer).or_default().extend(packets);
            }
        }

        if !sessions_established.is_empty()
            && !self.packet_filter.is_lockdown()
            && let Some(advert) = self.disco_advertisement.clone()
        {
            let mut priority: HashMap<ts_tunnel::PeerId, Vec<PacketMut>> = HashMap::new();
            for peer in sessions_established {
                let Some(msg) = advert.advertisement_for(PeerId(peer.0)) else {
                    continue;
                };
                tracing::debug!(peer_id = ?peer, "advertising our disco key over TSMP");
                for (peer, packets) in self.wireguard.send_priority_message(peer, &msg).to_peers {
                    priority.entry(peer).or_default().extend(packets);
                }
            }
            for (peer, mut packets) in priority {
                let queued = to_peers.entry(peer).or_default();
                packets.append(queued);
                *queued = packets;
            }
        }

        let to_local = if let Some(packets) = single_local {
            match self.or_in.route_vec_fast(packets) {
                or::inbound::FastResult::Empty => FastOverlayIn::Empty,
                or::inbound::FastResult::Single(id, pkts) => FastOverlayIn::Single(id, pkts),
                or::inbound::FastResult::Many(map) => FastOverlayIn::Many(map),
            }
        } else if !multi_local.is_empty() {
            let routed = self.or_in.route(multi_local.into_iter().flatten());
            if routed.is_empty() {
                FastOverlayIn::Empty
            } else {
                FastOverlayIn::Many(routed)
            }
        } else {
            FastOverlayIn::Empty
        };

        let to_peers = if to_peers.is_empty() {
            FastUnderlayOut::Empty
        } else {
            let mut fb_responses: Vec<((UnderlayTransportId, PeerId), PacketMut)> = Vec::new();
            if !self.fallback_ur_out.is_empty() {
                for (&peer_id, pkts) in &to_peers {
                    let tp = ts_transport::PeerId(peer_id.0);
                    if let Some(&fb_tid) = self.fallback_ur_out.get(&tp)
                        && self.ur_out.table.get(&tp) != Some(&fb_tid)
                    {
                        for pkt in pkts {
                            let is_resp = pkt.len() == 92 && pkt[..4] == [2, 0, 0, 0];
                            let is_cookie = pkt.len() == 64 && pkt[..4] == [3, 0, 0, 0];
                            if is_resp || is_cookie {
                                fb_responses.push(((fb_tid, tp), pkt.clone()));
                            }
                        }
                    }
                }
            }
            let mut routed = self.ur_out.route(
                to_peers
                    .into_iter()
                    .map(|(k, v)| (ts_transport::PeerId(k.0), v)),
            );
            for (key, pkt) in fb_responses {
                routed.entry(key).or_default().push(pkt);
            }
            FastUnderlayOut::Many(routed)
        };

        self.sync_wg_next_event();

        FastInboundResult {
            to_local,
            to_peers,
            learned_disco_keys: harvest.learned_disco_keys,
            rejected_flows: harvest.rejected_flows,
            handshake_responded_peers,
            authenticated_udp_peers,
        }
    }

    /// Return the next time at which [`DataPlane::process_events`] must be called.
    ///
    /// [`DataPlane::process_outbound`], [`DataPlane::process_inbound`] and
    /// [`DataPlane::process_events`] may all update the next event time. Callers should prefer
    /// calling `next_event` as needed to get a correct result, rather than store the returned
    /// value.
    pub fn next_event(&self) -> Option<Instant> {
        self.events.next_dispatch()
    }

    /// Process all queued events that are due for processing.
    ///
    /// Must be called at least as often as dictated by [`DataPlane::next_event`] for the
    /// data plane to function correctly. It is harmless to call it more frequently.
    pub fn process_events(&mut self) -> EventResult {
        let mut to_peers = HashMap::new();
        let now = Instant::now();
        for event in self.events.dispatch(now) {
            self.timer_cache_gen = self.timer_cache_gen.wrapping_add(1);
            match event {
                Subsystem::Wireguard => {
                    self.wg_next = None;
                    self.wg_next_range = None;
                    self.wg_sched_tag = None;
                    let res = self.wireguard.dispatch_events(now);
                    to_peers.extend(
                        res.to_peers
                            .into_iter()
                            .map(|(id, pkts)| (ts_transport::PeerId(id.0), pkts)),
                    );
                }
            }
        }
        let mut fb_handshakes: Vec<((UnderlayTransportId, PeerId), PacketMut)> = Vec::new();
        if !self.fallback_ur_out.is_empty() {
            for (&peer_id, pkts) in &to_peers {
                if let Some(&fb_tid) = self.fallback_ur_out.get(&peer_id)
                    && self.ur_out.table.get(&peer_id) != Some(&fb_tid)
                {
                    for pkt in pkts {
                        if pkt.len() == 148 && pkt[..4] == [1, 0, 0, 0] {
                            fb_handshakes.push(((fb_tid, peer_id), pkt.clone()));
                        }
                    }
                }
            }
        }
        let mut to_peers = self.ur_out.route(to_peers);
        for (key, pkt) in fb_handshakes {
            to_peers.entry(key).or_default().push(pkt);
        }

        self.sync_wg_next_event();

        EventResult { to_peers }
    }

    /// Re-emit pending WireGuard handshake initiations for `peers` over the current `ur_out`
    /// underlay table (typically right after an underlay route upgrade/change).
    pub fn retry_pending_handshakes(
        &mut self,
        peers: impl IntoIterator<Item = PeerId>,
    ) -> HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>> {
        let ts_tunnel::SendResult {
            to_peers: encrypted,
        } = self
            .wireguard
            .retry_pending_handshakes(peers.into_iter().map(|id| ts_tunnel::PeerId(id.0)));
        let to_peers = self
            .ur_out
            .route(encrypted.into_iter().map(|(k, v)| (PeerId(k.0), v)));

        self.sync_wg_next_event();

        to_peers
    }
}

/// The result of processing outbound packets.
pub struct OutboundResult {
    /// Packets to be sent into underlay transports for transmission.
    pub to_peers: HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>>,
    /// Packets to be looped back and delivered to overlay transports.
    pub loopback: HashMap<OverlayTransportId, Vec<PacketMut>>,
    /// Peers for which at least one outbound overlay packet was routed toward WireGuard.
    pub active_peers: Vec<PeerId>,
}

/// The result of processing inbound packets.
pub struct InboundResult {
    /// Decrypted packets to be delivered to overlay transports.
    pub to_local: HashMap<OverlayTransportId, Vec<PacketMut>>,
    /// Encrypted packets to be sent to wireguard peers by the underlay.
    pub to_peers: HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>>,
    /// Disco keys peers advertised over TSMP in this batch, each paired with the WireGuard peer
    /// whose session carried it (Go `tstun.Wrapper` publishing `events.PeerDiscoKeyUpdate`, which
    /// `wgengine` turns into a `magicsock.Conn.HandleDiscoKeyAdvertisement` call).
    ///
    /// The advertisement packets themselves are dropped: they are inter-node control messages, not
    /// traffic for the local stack. Zero keys are already filtered out. Empty for a batch that
    /// carried none, which is the overwhelmingly common case.
    pub learned_disco_keys: Vec<(PeerId, ts_packet::tsmp::DiscoKeyAdvertisement)>,
    /// Connections peers refused, as they told us over TSMP (Go `packet.TailscaleRejectedHeader`,
    /// which `wgengine.userspaceEngine.trackOpenPreFilterIn` matches against its pending-open
    /// flows), each paired with the WireGuard peer whose session carried it.
    ///
    /// This engine is always the dialing client, so this is the answer to a connection *this node*
    /// opened: without it a dial into a peer's ACL drop waits out a TCP timeout with no reason
    /// available anywhere. `src` is this node's own address and ephemeral port and `dst` is the
    /// peer's, so an embedder can match the message against the flow it opened;
    /// [`maybe_broken`](ts_packet::tsmp::TailscaleRejectedHeader::maybe_broken) says whether the
    /// refusal is terminal.
    ///
    /// The messages themselves are dropped rather than delivered — they are inter-node control
    /// messages, and the local stack has no handler for IP protocol 99. Empty for a batch that
    /// carried none, which is the overwhelmingly common case.
    pub rejected_flows: Vec<(PeerId, ts_packet::tsmp::TailscaleRejectedHeader)>,
    /// Peers this batch generated a WireGuard handshake response for, captured before `ur_out`
    /// routing drops unroutable peers (so cold-start discovery can probe the initiator even with no
    /// reachable DERP, mirroring [`OutboundResult::active_peers`]). Empty on transport data.
    pub handshake_responded_peers: Vec<PeerId>,
    /// Peers and verified UDP `(src, local_ip, is_relay)` tuples for which at least one
    /// unauthenticated-underlay (UDP) WireGuard packet verified AEAD in this batch.
    pub authenticated_udp_peers:
        Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>, bool)>,
}

/// The result of processing an event.
#[derive(Default)]
pub struct EventResult {
    /// Encrypted packets to be sent to wireguard peers by the underlay.
    pub to_peers: HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>>,
}

pub(crate) enum FastUnderlayOut {
    Empty,
    Single((UnderlayTransportId, PeerId), Vec<PacketMut>),
    BatchVec(Vec<((UnderlayTransportId, PeerId), Vec<PacketMut>)>),
    Many(HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>>),
}

pub(crate) enum FastOverlayIn {
    Empty,
    Single(OverlayTransportId, Vec<PacketMut>),
    BatchVec(Vec<(OverlayTransportId, Vec<PacketMut>)>),
    Many(HashMap<OverlayTransportId, Vec<PacketMut>>),
}

pub(crate) const INLINE_PEERS_CAP: usize = 16;

pub(crate) enum InlinePeers {
    Empty,
    One(PeerId),
    Inline {
        len: u8,
        ids: [PeerId; INLINE_PEERS_CAP],
    },
    Many(Vec<PeerId>),
}

impl InlinePeers {
    #[inline]
    pub(crate) fn from_wg_batches(batches: &[(PeerId, Vec<PacketMut>)]) -> Self {
        let mut ids = [PeerId(0); INLINE_PEERS_CAP];
        let mut count = 0usize;
        for (idx, (peer, pkts)) in batches.iter().enumerate() {
            if pkts.is_empty() {
                continue;
            }
            if count < INLINE_PEERS_CAP {
                ids[count] = *peer;
                count += 1;
            } else {
                let mut vec = Vec::with_capacity(batches.len());
                vec.extend_from_slice(&ids);
                vec.push(*peer);
                for (rem_peer, rem_pkts) in &batches[(idx + 1)..] {
                    if !rem_pkts.is_empty() {
                        vec.push(*rem_peer);
                    }
                }
                return Self::Many(vec);
            }
        }
        match count {
            0 => Self::Empty,
            1 => Self::One(ids[0]),
            n => Self::Inline {
                len: n as u8,
                ids,
            },
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[PeerId] {
        match self {
            Self::Empty => &[],
            Self::One(p) => core::slice::from_ref(p),
            Self::Inline { len, ids } => &ids[..usize::from(*len)],
            Self::Many(v) => v.as_slice(),
        }
    }
}

pub(crate) enum InlineAuthUdpPeers {
    Empty,
    One((PeerId, core::net::SocketAddr, Option<core::net::IpAddr>, bool)),
    Many(Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>, bool)>),
}

impl InlineAuthUdpPeers {
    #[inline]
    pub(crate) fn as_slice(
        &self,
    ) -> &[(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>, bool)] {
        match self {
            Self::Empty => &[],
            Self::One(item) => core::slice::from_ref(item),
            Self::Many(v) => v.as_slice(),
        }
    }

    fn into_vec(self) -> Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>, bool)> {
        match self {
            Self::Empty => Vec::new(),
            Self::One(item) => vec![item],
            Self::Many(v) => v,
        }
    }
}

pub(crate) struct FastOutboundResult {
    pub(crate) to_peers: FastUnderlayOut,
    pub(crate) loopback: FastOverlayIn,
    pub(crate) active_peers: InlinePeers,
}

pub(crate) struct FastInboundResult {
    pub(crate) to_local: FastOverlayIn,
    pub(crate) to_peers: FastUnderlayOut,
    pub(crate) learned_disco_keys: Vec<(PeerId, ts_packet::tsmp::DiscoKeyAdvertisement)>,
    #[allow(dead_code)]
    pub(crate) rejected_flows: Vec<(PeerId, ts_packet::tsmp::TailscaleRejectedHeader)>,
    pub(crate) handshake_responded_peers: Vec<PeerId>,
    pub(crate) authenticated_udp_peers: InlineAuthUdpPeers,
}

#[derive(Clone)]
pub(crate) struct DataplaneSnap {
    pub(crate) or_out: or::outbound::Router,
    pub(crate) ur_out: Arc<ur::outbound::Router>,
    pub(crate) fallback_ur_out: Arc<HashMap<PeerId, UnderlayTransportId>>,
    pub(crate) src_filter_in: Arc<ts_bart::Table<Option<PeerId>>>,
    pub(crate) src_filter_out: Option<Arc<ts_bart::Table<()>>>,
    pub(crate) or_in: or::inbound::Router,
    pub(crate) packet_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,
    pub(crate) filter_is_lockdown: bool,
    pub(crate) filter_has_transit_dst: bool,
    pub(crate) filter_gen: u64,
    pub(crate) capture: Option<CaptureHook>,
    pub(crate) flows: flowtrack::FlowCache,
    pub(crate) disco_advertisement: Option<Arc<DiscoAdvertisementState>>,
    pub(crate) peerapi_port: Option<u16>,
    pub(crate) disable_tsmp_rejected: bool,
    pub(crate) acl_drops: Arc<AtomicU64>,
    pub(crate) last_acl_drop_log_ms: Arc<AtomicU64>,
    pub(crate) acl_drop_log: Arc<AclDropLog>,
    pub(crate) peer_caps: Arc<PeerCapsMap>,
    pub(crate) local_flow_self_addrs: Arc<[std::net::IpAddr]>,
    pub(crate) mac_receiver: ts_tunnel::MACReceiver,
}

pub(crate) type PendingOutboundFlow = (
    Option<ts_tunnel::PeerId>,
    ts_packetfilter::IpProto,
    std::net::SocketAddr,
    std::net::SocketAddr,
    bool,
);

pub(crate) type RawPeerPackets = smallvec::SmallVec<[(ts_tunnel::PeerId, Vec<PacketMut>); 2]>;

pub(crate) struct DeferredInboundTsmp {
    pub(crate) shields_up: bool,
    pub(crate) peerapi_port: Option<u16>,
    pub(crate) rejects_to_send: Vec<(PeerId, PacketMut)>,
    pub(crate) sessions_established: Vec<ts_tunnel::PeerId>,
}

impl DataplaneSnap {
    #[inline]
    pub(crate) fn clear_pending_flows_bounded(pending_flows: &mut Vec<PendingOutboundFlow>) {
        pending_flows.clear();
        if pending_flows.capacity() > 256 {
            *pending_flows = Vec::new();
        }
    }

    pub(crate) fn filter_outbound_src(&self, packets: &mut Vec<PacketMut>) {
        if let Some(hook) = &self.capture {
            for p in packets.iter() {
                hook(CapturePath::FromLocal, p.as_ref());
            }
        }

        let mut cached_src_out: Option<(std::net::IpAddr, bool)> = None;
        let mut write = 0usize;
        for read in 0..packets.len() {
            let allow = if outbound_packet_carries_tsmp(packets[read].as_ref()) {
                tracing::debug!("[unexpected] TSMP packet written into the tun; dropping");
                metric_out_to_wg_drop_tsmp().inc();
                false
            } else if let Some(ref src_filter_out) = self.src_filter_out {
                if let Some(src) = packets[read].get_src_addr() {
                    if let Some((last_ip, last_ok)) = cached_src_out
                        && last_ip == src
                    {
                        last_ok
                    } else {
                        let allowed = src_filter_out.lookup(src).is_some();
                        cached_src_out = Some((src, allowed));
                        if !allowed {
                            tracing::trace!(%src, "dropping outbound packet with unauthorized source IP");
                        }
                        allowed
                    }
                } else {
                    tracing::trace!("dropping outbound packet without parseable source IP");
                    false
                }
            } else {
                true
            };
            if allow {
                if write != read {
                    packets.swap(write, read);
                }
                write += 1;
            }
        }
        if write < packets.len() {
            ts_packet::pool::zeroize_and_recycle_tail(packets, write);
        }
    }

    pub(crate) fn collect_outbound_flows(
        &self,
        target_peer: Option<ts_tunnel::PeerId>,
        packets: &[PacketMut],
        pending_flows: &mut Vec<PendingOutboundFlow>,
    ) {
        let mut last_tuple: Option<(IpProto, std::net::SocketAddr, std::net::SocketAddr)> = None;
        for p in packets.iter() {
            if let Some((proto, src, dst)) = outbound_udp_or_sctp_flow(p.as_ref()) {
                if last_tuple == Some((proto, src, dst)) {
                    continue;
                }
                last_tuple = Some((proto, src, dst));
                let is_self_origin = if !self.local_flow_self_addrs.is_empty() {
                    self.local_flow_self_addrs.contains(&src.ip())
                } else {
                    self.disco_advertisement
                        .as_ref()
                        .is_some_and(|adv| adv.self_addrs.contains(&src.ip()))
                };
                pending_flows.push((target_peer, proto, src, dst, is_self_origin));
            }
        }
    }

    pub(crate) fn commit_outbound_flows(
        &self,
        pending_flows: &mut Vec<PendingOutboundFlow>,
        accepted_peers: Option<&[ts_tunnel::PeerId]>,
    ) {
        if pending_flows.is_empty() {
            return;
        }
        // Sample `Instant::now()` outside `FlowCache`'s internal mutex (`[RevA-M-New-3]`).
        let ts = Instant::now();
        if let Some(mut g) = self.flows.lock_for_gen(self.filter_gen) {
            for &(target_peer, proto, src, dst, is_self_origin) in pending_flows.iter() {
                let peer_ok = match (target_peer, accepted_peers) {
                    (None, _) | (Some(_), None) => true,
                    (Some(pid), Some(accepted)) => accepted.contains(&pid),
                };
                if peer_ok {
                    g.record_outbound_classified_at(proto, src, dst, is_self_origin, ts);
                }
            }
        }
        Self::clear_pending_flows_bounded(pending_flows);
    }

    pub(crate) fn filter_and_route_inbound(
        &self,
        authenticated_origin: bool,
        ts_tunnel::FastRecvResult {
            single_local: fast_single_local,
            single_auth_peer,
            rest:
                ts_tunnel::RecvResult {
                    to_local,
                    to_peers,
                    sessions_established,
                    authenticated_peers,
                },
        }: ts_tunnel::FastRecvResult,
    ) -> (
        FastInboundResult,
        RawPeerPackets,
        Option<DeferredInboundTsmp>,
    ) {
        let authenticated_udp_peers = if authenticated_origin {
            InlineAuthUdpPeers::Empty
        } else if !authenticated_peers.is_empty() {
            InlineAuthUdpPeers::Many(
                authenticated_peers
                    .into_iter()
                    .map(|(p, src, lip, is_relay)| (PeerId(p.0), src, lip, is_relay))
                    .collect(),
            )
        } else if let Some((p, src, lip, is_relay)) = single_auth_peer {
            InlineAuthUdpPeers::One((PeerId(p.0), src, lip, is_relay))
        } else {
            InlineAuthUdpPeers::Empty
        };

        let handshake_responded_peers = if to_peers.is_empty() {
            Vec::new()
        } else {
            to_peers
                .iter()
                .filter(|(_, pkts)| {
                    pkts.iter()
                        .any(|p| is_wireguard_handshake_response(p.as_ref()))
                })
                .map(|(peer, _)| PeerId(peer.0))
                .collect()
        };

        if let Some(hook) = &self.capture {
            if let Some((_, ref pkts)) = fast_single_local {
                for p in pkts {
                    hook(CapturePath::FromPeer, p.as_ref());
                }
            }
            for packets in to_local.values() {
                for p in packets {
                    hook(CapturePath::FromPeer, p.as_ref());
                }
            }
        }

        let mut harvest = InboundHarvest::default();
        let reject_cfg = RejectConfig {
            disabled: self.disable_tsmp_rejected,
            peerapi_port: self.peerapi_port,
        };
        let filter_now = Instant::now();

        let mut filter_peer_packets =
            |peer_id: ts_tunnel::PeerId, mut packets: Vec<PacketMut>| -> Vec<PacketMut> {
                let split_route = self.or_out.split_route();
                let mut cached_src: Option<(std::net::IpAddr, bool)> = None;
                zeroize_retain_packets(&mut packets, |packet| {
                    let Some(src) = packet.get_src_addr() else {
                        return false;
                    };
                    if split_route.is_none()
                        && let Some((last_ip, last_ok)) = cached_src
                        && last_ip == src
                    {
                        return last_ok;
                    }
                    let verdict = match self.src_filter_in.lookup_with_prefix_len(src) {
                        Some((Some(expected), _)) if *expected == PeerId(peer_id.0) => true,
                        // Only allow pinned secondary-exit return packets on default
                        // (`prefix_len == 0`) routes — never override `None` (empty/expired
                        // table or disabled IPv6), `Some((None, _))` (explicit notch-outs),
                        // or `prefix_len >= 1` (specific peer/subnet routes).
                        Some((Some(_), 0)) => {
                            if let Some(sr) = split_route
                                && let Some(key) = or::outbound::parse_flow_key(packet.as_ref())
                            {
                                let reverse_key = ts_split_route::FlowKey {
                                    src_ip: key.dst_ip,
                                    dst_ip: key.src_ip,
                                    src_port: key.dst_port,
                                    dst_port: key.src_port,
                                    proto: key.proto,
                                };
                                sr.is_flow_pinned_to_exit(
                                    &reverse_key,
                                    PeerId(peer_id.0),
                                    filter_now,
                                )
                            } else {
                                false
                            }
                        }
                        _ => false,
                    };
                    if split_route.is_none() {
                        cached_src = Some((src, verdict));
                    }
                    verdict
                });

                let peer_id = PeerId(peer_id.0);
                filter_inbound_from_peer_with_caps_at_gen_flags(
                    self.packet_filter.as_ref(),
                    self.filter_is_lockdown,
                    self.filter_has_transit_dst,
                    &self.flows,
                    Some(self.filter_gen),
                    Some(&self.peer_caps),
                    peer_id,
                    &mut packets,
                    reject_cfg,
                    &mut harvest,
                    Some(&self.acl_drops),
                    Some(&self.last_acl_drop_log_ms),
                    Some(&self.acl_drop_log),
                    filter_now,
                );
                packets
            };

        let mut single_local: Option<Vec<PacketMut>> = None;
        let mut multi_local: Vec<Vec<PacketMut>> = Vec::new();
        if let Some((peer_id, packets)) = fast_single_local {
            debug_assert!(to_local.is_empty());
            single_local = Some(filter_peer_packets(peer_id, packets));
        } else if to_local.len() <= 1 {
            if let Some((peer_id, packets)) = to_local.into_iter().next() {
                single_local = Some(filter_peer_packets(peer_id, packets));
            }
        } else {
            multi_local = to_local
                .into_iter()
                .map(|(peer_id, packets)| filter_peer_packets(peer_id, packets))
                .collect();
        }

        let want_disco_advert = !sessions_established.is_empty()
            && !self.filter_is_lockdown
            && self.disco_advertisement.is_some();

        let deferred = if harvest.rejects_to_send.is_empty() && !want_disco_advert {
            None
        } else {
            Some(DeferredInboundTsmp {
                shields_up: self.packet_filter.shields_up(),
                peerapi_port: self.peerapi_port,
                rejects_to_send: std::mem::take(&mut harvest.rejects_to_send),
                sessions_established: if want_disco_advert {
                    sessions_established
                } else {
                    Vec::new()
                },
            })
        };

        let to_local = if let Some(packets) = single_local {
            match self.or_in.route_vec_fast(packets) {
                or::inbound::FastResult::Empty => FastOverlayIn::Empty,
                or::inbound::FastResult::Single(id, pkts) => FastOverlayIn::Single(id, pkts),
                or::inbound::FastResult::Many(map) => FastOverlayIn::Many(map),
            }
        } else if !multi_local.is_empty() {
            let routed = self.or_in.route(multi_local.into_iter().flatten());
            if routed.is_empty() {
                FastOverlayIn::Empty
            } else {
                FastOverlayIn::Many(routed)
            }
        } else {
            FastOverlayIn::Empty
        };

        let raw_to_peers: RawPeerPackets = if to_peers.is_empty() {
            RawPeerPackets::new()
        } else {
            to_peers.into_iter().collect()
        };

        (
            FastInboundResult {
                to_local,
                to_peers: FastUnderlayOut::Empty,
                learned_disco_keys: harvest.learned_disco_keys,
                rejected_flows: harvest.rejected_flows,
                handshake_responded_peers,
                authenticated_udp_peers,
            },
            raw_to_peers,
            deferred,
        )
    }

    pub(crate) fn route_inbound_underlay_replies(
        &self,
        to_peers: RawPeerPackets,
    ) -> FastUnderlayOut {
        if to_peers.is_empty() {
            return FastUnderlayOut::Empty;
        }
        let mut fb_responses: Vec<((UnderlayTransportId, PeerId), PacketMut)> = Vec::new();
        if !self.fallback_ur_out.is_empty() {
            for (peer_id, pkts) in &to_peers {
                let tp = ts_transport::PeerId(peer_id.0);
                if let Some(&fb_tid) = self.fallback_ur_out.get(&tp)
                    && self.ur_out.table.get(&tp) != Some(&fb_tid)
                {
                    for pkt in pkts {
                        let is_resp = pkt.len() == 92 && pkt[..4] == [2, 0, 0, 0];
                        let is_cookie = pkt.len() == 64 && pkt[..4] == [3, 0, 0, 0];
                        if is_resp || is_cookie {
                            fb_responses.push(((fb_tid, tp), pkt.clone()));
                        }
                    }
                }
            }
        }
        let mut routed = self.ur_out.route(
            to_peers
                .into_iter()
                .map(|(k, v)| (ts_transport::PeerId(k.0), v)),
        );
        for (key, pkt) in fb_responses {
            routed.entry(key).or_default().push(pkt);
        }
        FastUnderlayOut::Many(routed)
    }
}

impl DataPlane {
    pub(crate) fn seal_deferred_inbound_tsmp(
        &mut self,
        deferred: DeferredInboundTsmp,
        to_peers: &mut RawPeerPackets,
    ) {
        if self.packet_filter.is_lockdown() {
            for (_, pkt) in deferred.rejects_to_send {
                ts_packet::pool::zeroize_and_recycle_packet(pkt);
            }
            return;
        }
        if !deferred.rejects_to_send.is_empty() {
            if !self.disable_tsmp_rejected
                && self.packet_filter.shields_up() == deferred.shields_up
                && self.peerapi_port == deferred.peerapi_port
            {
                let mut by_peer: HashMap<ts_tunnel::PeerId, Vec<PacketMut>> = HashMap::new();
                for (peer, packet) in deferred.rejects_to_send {
                    by_peer
                        .entry(ts_tunnel::PeerId(peer.0))
                        .or_default()
                        .push(packet);
                }
                let ts_tunnel::SendResult { to_peers: sealed } = self.wireguard.send(by_peer);
                for (peer, mut packets) in sealed {
                    if let Some((_, existing)) = to_peers.iter_mut().find(|(p, _)| *p == peer) {
                        existing.append(&mut packets);
                        ts_packet::pool::recycle_packet_vec(packets);
                    } else {
                        to_peers.push((peer, packets));
                    }
                }
            } else {
                for (_, pkt) in deferred.rejects_to_send {
                    ts_packet::pool::zeroize_and_recycle_packet(pkt);
                }
            }
        }
        if !deferred.sessions_established.is_empty()
            && let Some(advert) = self.disco_advertisement.clone()
        {
            let mut priority: HashMap<ts_tunnel::PeerId, Vec<PacketMut>> = HashMap::new();
            for peer in deferred.sessions_established {
                let Some(msg) = advert.advertisement_for(PeerId(peer.0)) else {
                    continue;
                };
                tracing::debug!(peer_id = ?peer, "advertising our disco key over TSMP");
                for (peer, packets) in self.wireguard.send_priority_message(peer, &msg).to_peers {
                    priority.entry(peer).or_default().extend(packets);
                }
            }
            for (peer, mut packets) in priority {
                if let Some((_, queued)) = to_peers.iter_mut().find(|(p, _)| *p == peer) {
                    packets.append(queued);
                    *queued = packets;
                } else {
                    to_peers.push((peer, packets));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
