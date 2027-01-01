//! The parsed domain [`Node`] model: a tailnet node decoded from the wire (`tailcfg.Node`).
//!
//! [`Node`] is the owned, validated form the rest of the fork reasons about (addresses, keys, caps,
//! accepted routes, peerAPI/VIP services), built from the borrow-bound `ts_control_serde::Node` via
//! the [`From`] impl. It also carries the route/exit-node predicates ([`Node::is_subnet_route`],
//! [`Node::routes_to_install`]) and the [`ExitNodeSelector`] resolution.
//!
//! Fail-closed: route and service-host gates all deny on a missing/malformed input.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ts_capability::CapabilityVersion;
use ts_keys::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

use crate::dns::Resolver;

/// An owned node-capability map (`Node.CapMap` in Go: `map[NodeCapability][]RawMessage`).
///
/// Keys are capability names or URLs (e.g. `"funnel"`, `"https"`, or
/// `"https://tailscale.com/cap/funnel-ports?ports=443,8443"`); values are the raw JSON-encoded
/// argument blobs for that capability (often empty). Stored *owned* because the wire form
/// ([`ts_control_serde::Node::cap_map`]) borrows from the decode buffer, whereas the domain
/// [`Node`] outlives it; the values are retained for capabilities that carry argument data.
pub type NodeCapMap = BTreeMap<String, Vec<String>>;

/// Whether `addr` falls in a range Tailscale assigns to nodes: the CGNAT range for IPv4
/// (`100.64.0.0/10`, excluding the ChromeOS VM carve-out `100.115.92.0/23`) and the Tailscale
/// ULA for IPv6 (`fd7a:115c:a1e0::/48`).
///
/// Mirrors `tsaddr.IsTailscaleIP` in the Go client. Used to tell a peer's own node addresses
/// (always single Tailscale IPs) apart from the larger subnet routes it advertises.
pub fn is_tailscale_ip(addr: IpAddr) -> bool {
    const CGNAT: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);
    const CHROMEOS: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 115, 92, 0), 23);
    const ULA: ipnet::Ipv6Net =
        ipnet::Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

    match addr {
        IpAddr::V4(v4) => CGNAT.contains(&v4) && !CHROMEOS.contains(&v4),
        IpAddr::V6(v6) => ULA.contains(&v6),
    }
}

/// Well-known in-CGNAT infrastructure addresses that are never valid node, VIP or peer routes even
/// though they fall inside `100.64.0.0/10`: the MagicDNS service IP, Aliyun ECS metadata
/// (`100.100.100.200`) and Aliyun VPC DNS (`100.100.2.136`, `100.100.2.138`).
pub const RESERVED_INFRA_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(100, 100, 100, 100),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(100, 100, 2, 136),
    Ipv4Addr::new(100, 100, 2, 138),
];

/// Reserved IPv6 MagicDNS address (`fd7a:115c:a1e0::53`) that must never be claimed as a VIP or peer route.
pub const RESERVED_INFRA_V6: [Ipv6Addr; 1] =
    [Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53)];

/// Whether `addr` is one of [`RESERVED_INFRA_V4`] or [`RESERVED_INFRA_V6`] (`fd7a:115c:a1e0::53`).
pub fn is_reserved_infra_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => RESERVED_INFRA_V4.contains(&v4),
        IpAddr::V6(v6) => RESERVED_INFRA_V6.contains(&v6),
    }
}

/// Whether a non-exit (`prefix_len > 1`) route overlaps host-local, link-local, multicast,
/// reserved or cloud-infrastructure address space and must never be steered into the overlay.
///
/// Overlap is checked in both directions, so both a `/32` *inside* a forbidden range and a short
/// supernet (e.g. `64.0.0.0/2` or `100.64.0.0/10`) *covering* a forbidden address are rejected.
/// Exit-style routes (`prefix_len <= 1`) are out of scope here and return `false`; they are gated
/// separately by explicit exit-node selection / local opt-in.
pub fn is_forbidden_non_exit_prefix(net: &ipnet::IpNet) -> bool {
    const CGNAT: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);
    const CHROMEOS: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 115, 92, 0), 23);
    const ULA: ipnet::Ipv6Net =
        ipnet::Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);
    fn overlap4(a: ipnet::Ipv4Net, b: ipnet::Ipv4Net) -> bool {
        a.contains(&b) || b.contains(&a)
    }
    fn overlap6(a: ipnet::Ipv6Net, b: ipnet::Ipv6Net) -> bool {
        a.contains(&b) || b.contains(&a)
    }
    match net.trunc() {
        ipnet::IpNet::V4(v4) => {
            if v4.prefix_len() <= 1 {
                return false;
            }
            const RANGES: [(Ipv4Addr, u8); 6] = [
                (Ipv4Addr::new(0, 0, 0, 0), 8),
                (Ipv4Addr::new(127, 0, 0, 0), 8),
                (Ipv4Addr::new(168, 63, 129, 16), 32),
                (Ipv4Addr::new(169, 254, 0, 0), 16),
                (Ipv4Addr::new(224, 0, 0, 0), 4),
                (Ipv4Addr::new(240, 0, 0, 0), 4),
            ];
            RANGES
                .iter()
                .any(|(a, l)| overlap4(v4, ipnet::Ipv4Net::new(*a, *l).expect("static prefix")))
                || RESERVED_INFRA_V4.iter().any(|ip| v4.contains(ip))
                || (v4.prefix_len() < 32 && overlap4(v4, CGNAT) && !CHROMEOS.contains(&v4))
        }
        ipnet::IpNet::V6(v6) => {
            if v6.prefix_len() <= 1 {
                return false;
            }
            const RANGES: [(Ipv6Addr, u8); 14] = [
                // Covers `::/128` AND IPv4-compatible `::/96`.
                (Ipv6Addr::UNSPECIFIED, 96),
                (Ipv6Addr::LOCALHOST, 128),
                // RFC 6052 well-known NAT64 (`64:ff9b::/96`) and RFC 8215 local-use NAT64 (`64:ff9b:1::/48`).
                (Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
                (Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48),
                // RFC 6666 Discard-Only (`100::/64`).
                (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
                // RFC 4380 Teredo (`2001::/32`; distinct from documentation `2001:db8::/32`).
                (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
                // Deprecated 6to4 (`2002::/16`, RFC 7526).
                (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
                // AWS IMDSv6 (`fd00:ec2::254/128`).
                (Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128),
                // MagicDNS IPv6 service address (`fd7a:115c:a1e0::53/128`).
                (
                    Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x0053),
                    128,
                ),
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                // Deprecated site-local unicast (`fec0::/10`, RFC 3879).
                (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
                (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
                // IPv4-mapped IPv6 (`::ffff:0:0/96`), so peers cannot tunnel `::ffff:169.254.169.254` etc.
                (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
                // RFC 2765 SIIT (`::ffff:0:0:0/96`).
                (Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
            ];
            RANGES
                .iter()
                .any(|(a, l)| overlap6(v6, ipnet::Ipv6Net::new(*a, *l).expect("static prefix")))
                || (v6.prefix_len() < 128 && overlap6(v6, ULA))
        }
    }
}

/// Prefixes that must be notched out (`Drop` / `None`) before peer routes are installed in
/// outbound and inbound LPM tables so an exit node's `/0` or `/1` cannot capture or spoof tailnet
/// CGNAT/ULA space or host-local/cloud-infrastructure ranges (`Red-Team 3 #1`).
pub fn overlay_notch_out_prefixes(enable_ipv6: bool) -> Vec<ipnet::IpNet> {
    let mut out = vec![
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10)),
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8)),
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8)),
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(
            Ipv4Addr::new(168, 63, 129, 16),
            32,
        )),
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(
            Ipv4Addr::new(169, 254, 0, 0),
            16,
        )),
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4)),
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4)),
    ];
    if enable_ipv6 {
        out.extend([
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0),
                48,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 96)),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(Ipv6Addr::LOCALHOST, 128)),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0),
                96,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0),
                48,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0),
                64,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
                32,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
                16,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
                128,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                10,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0),
                10,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
                8,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),
                96,
            )),
            ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0),
                96,
            )),
        ]);
    }
    out
}

/// Whether `net` is a valid control-assigned self IPv4 host prefix (`/32` Tailscale IP,
/// excluding reserved in-CGNAT infrastructure addresses).
pub fn is_valid_self_v4_prefix(net: ipnet::Ipv4Net) -> bool {
    net.prefix_len() == 32
        && is_tailscale_ip(net.addr().into())
        && !is_reserved_infra_ip(net.addr().into())
}

/// Whether `net` is a valid control-assigned self IPv6 host prefix (`/128` Tailscale ULA,
/// excluding forbidden host-local/link-local/multicast/IPv4-mapped ranges).
pub fn is_valid_self_v6_prefix(net: ipnet::Ipv6Net) -> bool {
    net.prefix_len() == 128
        && is_tailscale_ip(net.addr().into())
        && !is_forbidden_non_exit_prefix(&ipnet::IpNet::V6(net))
}

/// The unique id of a node.
pub type Id = i64;

/// The stable ID of a node.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct StableId(pub String);

/// How this node selects which peer to use as its exit node (`--exit-node` in the Go client).
///
/// Mirrors the Go client's `--exit-node`, which accepts a tailnet IP, a MagicDNS name, or a stable
/// node ID, and resolves it to a `StableNodeID` (`resolveExitNodeIPLocked`). We keep the selector
/// *unresolved* and re-run [`ExitNodeSelector::resolve`] against the live peer set on every route
/// rebuild, so an IP- or name-based selection follows the peer as the netmap changes (e.g. the
/// exit node re-registers under a new stable id).
///
/// A selector can be parsed from a string with [`str::parse`]/[`FromStr`](core::str::FromStr),
/// auto-detecting the variant the way the Go CLI's `--exit-node` does: a value that parses as an IP
/// address becomes [`ExitNodeSelector::Ip`], anything else becomes [`ExitNodeSelector::Name`].
/// Stable-id selection is available only by constructing [`ExitNodeSelector::StableId`] directly
/// (it is not auto-detected, since a stable id is otherwise indistinguishable from a hostname).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExitNodeSelector {
    /// Automatically select and fail over across healthy online exit-node peers ranked by live
    /// UDP path quality/cost and DERP latency (`--exit-node=auto`).
    Auto,
    /// Select the peer with this exact stable node id.
    StableId(StableId),
    /// Select the peer whose tailnet address is this IP.
    Ip(IpAddr),
    /// Select the peer matching this bare hostname or MagicDNS name (case-insensitive, optional
    /// trailing dot), as per [`Node::matches_name`].
    Name(String),
}

impl core::str::FromStr for ExitNodeSelector {
    type Err = core::convert::Infallible;

    /// Parse a selector from a string, auto-detecting `"auto"`, IP, or name (matching the CLI's
    /// `--exit-node`). Parsing never fails: any other non-IP string is taken as a MagicDNS name.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().eq_ignore_ascii_case("auto") {
            return Ok(ExitNodeSelector::Auto);
        }
        Ok(match s.parse::<IpAddr>() {
            Ok(ip) => ExitNodeSelector::Ip(ip),
            Err(_) => ExitNodeSelector::Name(s.to_owned()),
        })
    }
}

impl ExitNodeSelector {
    /// Resolve this selector to the stable id of the matching peer, if any, given the current set
    /// of peers.
    ///
    /// Resolution is **deterministic**: if a selector somehow matches more than one peer (e.g. two
    /// peers sharing a MagicDNS name during a transient netmap state), the peer with the smallest
    /// [`StableId`] is chosen. This matters because both the outbound route table and the inbound
    /// source filter resolve independently; a deterministic tiebreak guarantees they pick the
    /// *same* peer, preserving the cryptokey-routing coupling that prevents source-spoofing.
    ///
    /// For [`ExitNodeSelector::Auto`], runtime actors normally consult `Env::resolve_exit_node`
    /// (which uses `RouteUpdater`'s live quality/cost-scored pick); this fallback deterministically
    /// selects among online, non-expired exit-route peers before the first live score is published.
    ///
    /// Returns `None` when no peer matches (a stale/typo'd selector, or no online exit node under
    /// `Auto`). Callers treat `None` as fail-closed: no peer is granted a default route, so
    /// internet-bound traffic is dropped.
    pub fn resolve<'a>(&self, peers: impl Iterator<Item = &'a Node>) -> Option<StableId> {
        self.resolve_in_tailnet(peers, None)
    }

    /// Resolve this selector against `peers`, restricting [`ExitNodeSelector::Auto`] and bare
    /// [`ExitNodeSelector::Name`] matches to peers in `local_tailnet` (failing closed when
    /// `local_tailnet` is known and a peer's tailnet is `None` or mismatches) so an external
    /// shared-in peer cannot hijack exit-node selection.
    pub fn resolve_in_tailnet<'a>(
        &self,
        peers: impl Iterator<Item = &'a Node>,
        local_tailnet: Option<&str>,
    ) -> Option<StableId> {
        if matches!(self, ExitNodeSelector::Auto) {
            let eligible: Vec<&'a Node> = peers
                .filter(|node| {
                    !node.expired
                        && !node.unsigned_peer_api_only
                        && node.online != Some(false)
                        && node.advertises_exit_v4()
                        && node.in_local_tailnet(local_tailnet)
                })
                .collect();
            let any_explicit_online = eligible.iter().any(|n| n.online == Some(true));
            let any_suggest_attr = eligible
                .iter()
                .filter(|n| !any_explicit_online || n.online == Some(true))
                .any(|n| n.has_node_attr(crate::NODE_ATTR_SUGGEST_EXIT_NODE));
            return eligible
                .into_iter()
                .filter(|n| !any_explicit_online || n.online == Some(true))
                .filter(|n| {
                    !any_suggest_attr || n.has_node_attr(crate::NODE_ATTR_SUGGEST_EXIT_NODE)
                })
                .map(|n| &n.stable_id)
                .min()
                .cloned();
        }
        if matches!(self, ExitNodeSelector::Ip(ip) if ip.is_unspecified()) {
            return None;
        }
        let has_local_tailnet = local_tailnet
            .map(|s| s.trim().trim_end_matches('.').trim())
            .is_some_and(|s| !s.is_empty());
        let bare_name_query = match self {
            ExitNodeSelector::Name(name) => !name.trim().trim_end_matches('.').contains('.'),
            _ => false,
        };
        peers
            .filter(|node| !node.expired && !node.unsigned_peer_api_only)
            .filter(|node| match self {
                ExitNodeSelector::Auto => false,
                ExitNodeSelector::StableId(id) => &node.stable_id == id,
                ExitNodeSelector::Ip(ip) => node.tailnet_address.contains(*ip),
                ExitNodeSelector::Name(name) => {
                    if bare_name_query {
                        if !node.in_local_tailnet(local_tailnet) {
                            return false;
                        }
                    } else if has_local_tailnet && node.tailnet.is_none() {
                        return false;
                    }
                    node.matches_name(name)
                }
            })
            .min_by_key(|node| {
                (
                    !node.advertises_exit_node(),
                    !node.in_local_tailnet(local_tailnet),
                    &node.stable_id,
                )
            })
            .map(|node| node.stable_id.clone())
    }
}

/// A node in a tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Node {
    /// The node's id.
    pub id: Id,
    /// The node's stable id.
    pub stable_id: StableId,

    /// This node's hostname.
    pub hostname: String,

    /// The integer id of the user that owns this node (`Node.User` in Go). `0` when control sends
    /// no owner (e.g. tagged/ACL nodes have no human owner). Join against the netmap's
    /// `UserProfiles` table (accumulated by the runtime's peer tracker) to resolve a login/display
    /// name — see the runtime `WhoIs` lookup.
    pub user_id: ts_control_serde::UserId,

    /// The tailnet this node belongs to.
    pub tailnet: Option<String>,

    /// The tags assigned to this node.
    pub tags: Vec<String>,

    /// Every prefix control assigned this node (`tailcfg.Node.Addresses`), in wire order.
    ///
    /// Normally one IPv4 `/32` and one IPv6 `/128`, but the wire field is a variable-length list:
    /// an IPv6-off tailnet assigns only the v4 prefix, and nothing in the protocol stops control
    /// assigning more than one prefix of a family.
    ///
    /// [`tailnet_address`](Self::tailnet_address) is the *identity* projection of this list — the
    /// first prefix of each family — and is what the overlay, MagicDNS and exit-node selection
    /// reason about. The whole list is retained because [`is_router`](Self::is_router) has to ask
    /// "is this prefix one of my own?" of **all** of them, exactly as Go's `tailcfg.Node.IsRouter`
    /// does. Keep the two consistent when building a `Node` by hand.
    pub addresses: Vec<ipnet::IpNet>,

    /// The address of the node in the tailnet: the first prefix of each family in
    /// [`addresses`](Self::addresses), with an unspecified placeholder for a family the tailnet
    /// does not assign.
    pub tailnet_address: TailnetAddress,

    /// The node's [`NodePublicKey`].
    pub node_key: NodePublicKey,
    /// The node key's expiration.
    pub node_key_expiry: Option<DateTime<Utc>>,

    /// Whether this node's key is expired (`tailcfg.Node.Expired`).
    ///
    /// Two writers, exactly as upstream. Control may send it on the wire, and the client sets it
    /// itself — only ever `false` → `true` — when
    /// [`node_key_expiry`](Self::node_key_expiry) has passed, so the decision is made against a
    /// clock corrected for control skew rather than the raw local one. See
    /// [`ExpiryManager::flag_expired_peer`](crate::ExpiryManager::flag_expired_peer), which is what
    /// sets it and which also clears this node's endpoints and home DERP and breaks its
    /// [`node_key`](Self::node_key).
    ///
    /// An expired peer is **kept** in the netmap, not dropped: that is what lets a caller answer
    /// [`PEER_KEY_EXPIRED`](crate::PEER_KEY_EXPIRED) rather than "no such peer". Distinct from
    /// [`key_expired`](Self::key_expired), which recomputes the answer from the raw local clock and
    /// is what the **self**-node re-auth decision reads.
    pub expired: bool,

    /// Whether control reports this node currently connected to the coordination server
    /// (`tailcfg.Node.Online`, a tri-state `*bool`). `None` = unknown / no permission to know /
    /// never been online — **do not collapse to `false`** (that would fabricate an offline status
    /// control never asserted). Updated by full nodes AND by the delta channels (a
    /// [`PeerChange::online`], or the `MapResponse.online_change` map).
    pub online: Option<bool>,
    /// When control last saw this node online (`tailcfg.Node.LastSeen`). Per Go, only meaningful
    /// while `online` is not `Some(true)` ("not updated when Online is true"). `None` = unknown /
    /// never online.
    pub last_seen: Option<DateTime<Utc>>,

    /// The node's [`MachinePublicKey`], if known.
    pub machine_key: Option<MachinePublicKey>,
    /// The node's [`DiscoPublicKey`], if known.
    pub disco_key: Option<DiscoPublicKey>,

    /// Whether control marked this node as peerAPI-only (`tailcfg.Node.UnsignedPeerAPIOnly`).
    ///
    /// Its [`accepted_routes`](Self::accepted_routes) are clamped unconditionally to its own
    /// [`addresses`](Self::addresses), and [`ts_packetfilter::permits_unlocked_nodes`] refuses a
    /// filter that grants it broader network access.
    pub unsigned_peer_api_only: bool,

    /// Audit-only list of capability keys control placed in `Node.CapMap` on an
    /// `UnsignedPeerAPIOnly` peer (`[C-03]`): `Node::cap_map` itself stays empty so the peer never
    /// gains capabilities, while `PacketfilterUpdater` still sees the attempted claim and raises
    /// `LockdownFilter`.
    pub unsigned_wire_caps: Vec<String>,

    /// The routes this node accepts traffic for.
    ///
    /// Clamped to [`addresses`](Self::addresses) when
    /// [`unsigned_peer_api_only`](Self::unsigned_peer_api_only) is set.
    pub accepted_routes: Vec<ipnet::IpNet>,
    /// The underlay addresses this node is reachable on (`Endpoints` in Go).
    pub underlay_addresses: Vec<SocketAddr>,

    /// The node's advertised SSH host public keys, in known_hosts format (Go
    /// `tailcfg.Hostinfo.SSHHostKeys`, surfaced by tsnet as `ipnstate.PeerStatus.SSH_HostKeys`).
    /// Used by `tailscale ssh` to pin a peer's host key (TOFU). Empty when control advertised none
    /// (the wire `Hostinfo.sshHostKeys` was absent), never fabricated. Projected from
    /// [`ts_control_serde::HostInfo::ssh_host_keys`].
    pub ssh_host_keys: Vec<String>,

    /// The DERP region for this node, if known.
    pub derp_region: Option<ts_derp::RegionId>,

    /// This node's advertised capability version (`Node.Cap` in Go). Old control servers may not
    /// send it, in which case it defaults to [`CapabilityVersion::default`]. Used to gate features
    /// that require a minimum peer capability, e.g. exit-node DNS proxying (`peerCanProxyDNS`).
    pub cap: CapabilityVersion,

    /// This node's capability map (`Node.CapMap` in Go). Keys are capability names/URLs; values are
    /// the raw JSON argument blobs (often empty). Threaded from the wire
    /// ([`ts_control_serde::Node::cap_map`]) as an owned copy.
    pub cap_map: NodeCapMap,

    /// The peerAPI port this node advertises over IPv4 (`peerapi4` service), if any.
    ///
    /// Derived from `HostInfo.Services`. `None` means the peer advertises no IPv4 peerAPI, so it
    /// cannot be reached for peerAPI DoH (DNS-over-HTTPS) exit-node delegation.
    pub peerapi_port: Option<u16>,

    /// Whether this peer advertises the `peerapi-dns-proxy` service (Go `PeerAPIDNSProxy`),
    /// indicating it will proxy DNS lookups for other nodes when used as an exit node.
    pub peerapi_dns_proxy: bool,

    /// Whether this is a non-Tailscale WireGuard-only peer (`IsWireGuardOnly` in Go). Such peers
    /// cannot run a peerAPI DoH server, so exit-node DNS for them comes from
    /// [`Node::exit_node_dns_resolvers`] instead.
    pub is_wireguard_only: bool,

    /// DNS resolvers to use when this WireGuard-only peer is selected as an exit node
    /// (`ExitNodeDNSResolvers` in Go). Only meaningful when [`Node::is_wireguard_only`] is set.
    /// Unsupported/invalid transports are dropped (see `Resolver::from_serde`).
    pub exit_node_dns_resolvers: Vec<Resolver>,

    /// Whether this node advertises itself as a **peer relay** (Go `Hostinfo.PeerRelay`): it runs a
    /// UDP relay server other peers can allocate relay endpoints on. This fork is a relay client
    /// only and never sets this for itself; it is parsed off peers so a relay candidate can be
    /// recognized. Actually *using* a relay path (the Geneve data path + allocation handshake) is
    /// not yet implemented — see the crate docs.
    pub peer_relay: bool,

    /// Per-service virtual IP addresses of the Tailscale VIP services this node *hosts*, keyed by
    /// `svc:<label>` service name. Parsed from the `service-host`
    /// ([`ts_control_serde::NODE_ATTR_SERVICE_HOST`]) node-capability value
    /// (`tailcfg.ServiceIPMappings`). These VIPs are control-assigned and also injected into the
    /// node's `AllowedIPs`; the application netstack must accept packets for them so a
    /// `Device::listen_service`-bound listener can answer. Empty when the
    /// node hosts no VIP services (the common case). Per-service IP lists are deduplicated, source
    /// order otherwise preserved. Use [`Node::service_addresses`] for the flattened set (netstack
    /// accept list) and [`Node::service_addresses_for`] for a specific service's VIPs.
    pub service_vips: alloc::collections::BTreeMap<String, Vec<IpAddr>>,
}

impl Node {
    /// Return `true` iff this node belongs to `local_tailnet` (case-insensitive, ignoring trailing
    /// dots and surrounding ASCII whitespace). Returns `true` when `local_tailnet` is `None` or
    /// empty, and fails closed (`false`) when `local_tailnet` is known and `self.tailnet` is
    /// `None` or mismatches.
    pub fn in_local_tailnet(&self, local_tailnet: Option<&str>) -> bool {
        let Some(tn) = local_tailnet
            .map(|s| s.trim().trim_end_matches('.').trim())
            .filter(|s| !s.is_empty())
        else {
            return true;
        };
        self.tailnet
            .as_deref()
            .map(|s| s.trim().trim_end_matches('.').trim())
            .is_some_and(|pt| pt.eq_ignore_ascii_case(tn))
    }

    /// The fully-qualified domain name of the node.
    ///
    /// This is a string of the form `$HOST.$TAILNET_DOMAIN.`. For tailnets controlled by
    /// Tailscale's control plane, this usually means `$HOST.tail1234.ts.net.`
    ///
    /// The `trailing_dot` parameter specifies whether to include the trailing dot in the
    /// fqdn. This is included by the definition of FQDN, and is the way the Go codebase
    /// formats this field, but the parameter is included to allow turning it off for use
    /// in contexts that expect it to be absent.
    pub fn fqdn(&self, trailing_dot: bool) -> String {
        let dot = if trailing_dot { "." } else { "" };
        match &self.tailnet {
            Some(tailnet) => format!("{}.{tailnet}{dot}", self.hostname),
            None => format!("{}{dot}", self.hostname),
        }
    }

    /// Whether this node's key has expired as of `now`, mirroring Go's
    /// `netmap.NetworkMap.SelfKeyExpiry` + the `!expiry.IsZero() && expiry.Before(now)` check in
    /// `ipnlocal`. A node with no expiry ([`Node::node_key_expiry`] is `None`, the Go "zero value =
    /// does not expire") is never expired.
    ///
    /// Like Go, this fork is **reactive**: it reports expiry rather than auto-rotating in the
    /// background (Go transitions to `NeedsLogin` on expiry and re-registers via stored auth-key or
    /// interactive login). A caller observing `true` should re-register
    /// (`crate::tokio::register`) — supplying `RegisterRequest::old_node_key` (the prior key) and
    /// a fresh `node_key` when rotating the key, or the same key to merely refresh.
    pub fn key_expired(&self, now: DateTime<Utc>) -> bool {
        match self.node_key_expiry {
            None => false,
            Some(expiry) => expiry < now,
        }
    }

    /// The instant this node's key expires (`Node.KeyExpiry` in Go), or `None` if it never expires.
    /// A caller can schedule a re-evaluation/re-auth at this time.
    pub fn key_expiry(&self) -> Option<DateTime<Utc>> {
        self.node_key_expiry
    }

    /// Whether this node advertises itself as a peer relay (Go `Hostinfo.PeerRelay`): it runs a UDP
    /// relay server other peers may allocate relay endpoints on. Recognizing a relay candidate;
    /// actually traversing a relay path is not yet implemented in this fork.
    pub fn is_peer_relay(&self) -> bool {
        self.peer_relay
    }

    /// Whether this node advertises `keelscale.io/cap/udp-header-mask`.
    pub fn supports_udp_header_mask(&self) -> bool {
        self.cap_map
            .contains_key(ts_capability::node::CAP_UDP_HEADER_MASK)
    }

    /// Whether this node advertises `keelscale.io/cap/udp-header-mask-v2`.
    pub fn supports_udp_header_mask_v2(&self) -> bool {
        self.cap_map
            .contains_key(ts_capability::node::CAP_UDP_HEADER_MASK_V2)
    }

    /// Whether this node advertises `keelscale.io/cap/udp-fec`.
    pub fn supports_udp_fec(&self) -> bool {
        self.cap_map.contains_key(ts_capability::node::CAP_UDP_FEC)
    }

    /// The key-expiry instant as **Unix seconds**, or `None` if the key never expires. Provided for
    /// callers (e.g. the root crate) that don't depend on `chrono`.
    pub fn key_expiry_unix(&self) -> Option<i64> {
        self.node_key_expiry.map(|t| t.timestamp())
    }

    /// Whether the key has expired as of `now_unix_secs` (Unix seconds). Equivalent to
    /// [`key_expired`](Self::key_expired) for `chrono`-free callers. A key with no expiry is never
    /// expired.
    pub fn key_expired_at_unix(&self, now_unix_secs: i64) -> bool {
        match self.key_expiry_unix() {
            None => false,
            Some(expiry) => expiry < now_unix_secs,
        }
    }

    /// The fully-qualified domain name of the node, only returning `Some` if the tailnet
    /// component is present.
    ///
    /// See [`Node::fqdn`].
    pub fn fqdn_opt(&self, trailing_dot: bool) -> Option<String> {
        let dot = if trailing_dot { "." } else { "" };
        let tailnet = self.tailnet.as_deref()?;

        Some(format!("{}.{tailnet}{dot}", self.hostname))
    }

    /// Report whether this node matches the given `name`.
    ///
    /// `name` is checked for equality with both this node's bare hostname and its fqdn. A
    /// trailing `.` may be present. Matching is case-insensitive (DNS names are
    /// case-insensitive), so this agrees with the canonicalized MagicDNS-name index used for
    /// peer lookups.
    pub fn matches_name(&self, name: &str) -> bool {
        // Strip an optional trailing root dot, then chop our `.tailnet` suffix off the end (if it
        // matches, case-insensitively) and compare the remainder to our hostname. If the tailnet
        // suffix doesn't match, the final case-insensitive compare against our bare hostname fails
        // naturally; if `name` was just the hostname, nothing is chopped and we compare directly.

        let name = name.strip_suffix('.').unwrap_or(name);

        let name = if let Some(tailnet) = &self.tailnet {
            name.get(name.len().saturating_sub(tailnet.len())..)
                .filter(|suffix| suffix.eq_ignore_ascii_case(tailnet))
                .and_then(|_| name.get(..name.len() - tailnet.len()))
                .and_then(|name| name.strip_suffix('.'))
                .unwrap_or(name)
        } else {
            name
        };

        name.eq_ignore_ascii_case(&self.hostname)
    }

    /// Report whether this node is a **router**: it routes addresses besides its own. An exit
    /// node, a subnet router and an app connector are all routers.
    ///
    /// Mirrors Go's `tailcfg.Node.IsRouter` (`tailcfg/tailcfg.go`, added upstream in `8d830599b`),
    /// which is `true` when any prefix in `AllowedIPs` is not also one of the node's own
    /// `Addresses`. It is a *derived predicate*, not a wire field: control sends nothing new for
    /// it, so there is no interop surface here and no capability version to gate on.
    ///
    /// Deliberately **not** [`Node::is_subnet_route`] folded over [`Node::accepted_routes`]. That
    /// predicate also excuses any single Tailscale-range IP (`100.64.0.0/10` /
    /// `fd7a:115c:a1e0::/48`) so route installation never mistakes another peer's address for an
    /// advertised subnet; Go's `IsRouter` makes no such exception — a `/32` that is not *this*
    /// node's own address still makes it a router. The two must stay separate.
    ///
    /// The comparison is against [`Node::addresses`] — *every* prefix control assigned this node,
    /// as Go's `slices.Contains(n.Addresses, r)` is — and not against the first-prefix-per-family
    /// pair in [`Node::tailnet_address`]. A node control handed two prefixes of one family would
    /// otherwise have the second read as a routed address and be misreported as a router.
    pub fn is_router(&self) -> bool {
        self.accepted_routes
            .iter()
            .any(|route| !self.addresses.contains(route))
    }

    /// Report whether `route` is one of this node's own control-assigned host addresses
    /// (`addresses` or hosted `service_vips`), never arbitrary CGNAT/ULA `/32`s in `accepted_routes`
    /// and never non-Tailscale IPs.
    pub fn is_self_address(&self, route: &ipnet::IpNet) -> bool {
        let r = route.trunc();
        let host_prefix = match r {
            ipnet::IpNet::V4(v4) if !v4.addr().is_unspecified() => 32,
            ipnet::IpNet::V6(v6) if !v6.addr().is_unspecified() => 128,
            _ => return false,
        };
        if r.prefix_len() != host_prefix
            || !is_tailscale_ip(r.addr())
            || is_reserved_infra_ip(r.addr())
            || is_forbidden_non_exit_prefix(&r)
        {
            return false;
        }
        self.addresses.iter().any(|a| a.trunc() == r)
            || self
                .service_vips
                .values()
                .flatten()
                .any(|vip| *vip == r.addr())
    }

    /// Report whether `route` is an advertised *subnet* route (as opposed to one of this node's
    /// own tailnet addresses).
    ///
    /// Mirrors `cidrIsSubnet` in the Go client (`wgengine/wgcfg/nmcfg/nmcfg.go`). A route is *not*
    /// a subnet route (i.e. it's a self-address) when it is a single host IP inside the Tailscale
    /// ranges (excluding reserved in-CGNAT infrastructure IPs). Non-Tailscale IPs and multi-IP
    /// CIDRs are always subnet routes so `--accept-routes=false` blocks them cleanly.
    ///
    /// The default route (`0.0.0.0/0` / `::/0`) is treated as a subnet route here; exit-node
    /// handling is a separate concern.
    pub fn is_subnet_route(&self, route: &ipnet::IpNet) -> bool {
        let host_prefix = match route {
            ipnet::IpNet::V4(_) => 32,
            ipnet::IpNet::V6(_) => 128,
        };

        if route.prefix_len() != host_prefix {
            // Any multi-IP CIDR (including the default route) is a subnet route.
            return true;
        }

        let addr = route.addr();
        // In-CGNAT infrastructure IPs (MagicDNS, cloud metadata / VPC DNS) are never a peer's own
        // address: treat them as subnet routes so they require `--accept-routes` at minimum (and
        // the runtime's forbidden-prefix filter then drops them entirely).
        if is_reserved_infra_ip(addr) {
            return true;
        }
        !is_tailscale_ip(addr)
    }

    /// The routes that should be installed for this peer, given whether this node accepts
    /// advertised subnet routes (`--accept-routes` / `RouteAll` in the Go client) and which peer
    /// (if any) is the selected exit node (`--exit-node` / `ExitNodeID` in the Go client).
    ///
    /// Expired peers have no installed routes. A live node's own addresses (`/32` and `/128`) are
    /// always installed so the peer itself stays reachable. Larger advertised subnet routes are
    /// only installed when `accept_routes` is set; otherwise they are dropped (fail-closed). The same filtered set
    /// governs both outbound routing to the peer and inbound source validation, exactly as
    /// WireGuard cryptokey routing couples them in the Go client.
    ///
    /// The default route (`0.0.0.0/0` / `::/0`) is installed *only* for the peer whose
    /// [`StableId`] equals `exit_node`, mirroring `nmcfg.go`'s `if allowedIP.Bits()==0 &&
    /// peer.StableID()!=exitNode { skip }`. Exit-node use is gated behind this separate, explicit
    /// preference (`ExitNodeID`, not `RouteAll`): conflating the two would let enabling
    /// subnet-route acceptance silently route every packet through any peer advertising a default
    /// route — unacceptable for a fail-closed privacy posture. When `exit_node` is `None` (the
    /// default) no peer ever receives a `/0`, so internet-bound traffic has no overlay route and is
    /// dropped by the userspace netstack (fail-closed, no leak). Longest-prefix-match means a peer
    /// selected as the exit node still loses more-specific destinations to other peers; only
    /// residual default-route traffic egresses through it.
    /// Report whether this node advertises a full IPv4 exit default (`0.0.0.0/0` or both
    /// `0.0.0.0/1` and `128.0.0.0/1`).
    pub fn advertises_exit_v4(&self) -> bool {
        let mut has_full = false;
        let mut has_low = false;
        let mut has_high = false;
        for net in &self.accepted_routes {
            if let ipnet::IpNet::V4(raw) = net {
                let v4 = raw.trunc();
                if v4.prefix_len() == 0 {
                    has_full = true;
                } else if v4.prefix_len() == 1 {
                    if v4.addr().octets()[0] == 0 {
                        has_low = true;
                    } else {
                        has_high = true;
                    }
                }
            }
        }
        has_full || (has_low && has_high)
    }

    /// Report whether this node advertises a full IPv6 exit default (`::/0` or both `::/1` and
    /// `8000::/1`).
    pub fn advertises_exit_v6(&self) -> bool {
        let mut has_full = false;
        let mut has_low = false;
        let mut has_high = false;
        for net in &self.accepted_routes {
            if let ipnet::IpNet::V6(raw) = net {
                let v6 = raw.trunc();
                if v6.prefix_len() == 0 {
                    has_full = true;
                } else if v6.prefix_len() == 1 {
                    if v6.addr().segments()[0] == 0 {
                        has_low = true;
                    } else {
                        has_high = true;
                    }
                }
            }
        }
        has_full || (has_low && has_high)
    }

    /// Report whether this node advertises a complete exit route for at least one address family.
    pub fn advertises_exit_node(&self) -> bool {
        self.advertises_exit_v4() || self.advertises_exit_v6()
    }

    pub fn routes_to_install<'a>(
        &'a self,
        accept_routes: bool,
        exit_node: Option<&StableId>,
    ) -> impl Iterator<Item = &'a ipnet::IpNet> + 'a {
        // Computed eagerly so the returned iterator doesn't borrow `exit_node`.
        let is_selected_exit = exit_node == Some(&self.stable_id);
        let has_full_exit_v4 = is_selected_exit && self.advertises_exit_v4();
        let has_full_exit_v6 = is_selected_exit && self.advertises_exit_v6();
        self.accepted_routes.iter().filter(move |route| {
            if self.expired {
                return false;
            }
            if self.unsigned_peer_api_only {
                return route.prefix_len() > 1 && self.is_self_address(route);
            }
            if route.prefix_len() <= 1 {
                // Default route (and split-default `/1` halves `0.0.0.0/1` + `128.0.0.0/1` or
                // `::/1` + `8000::/1`): installed only when this peer is the selected exit node
                // AND advertises full coverage for that family.
                return match route {
                    ipnet::IpNet::V4(_) => has_full_exit_v4,
                    ipnet::IpNet::V6(_) => has_full_exit_v6,
                };
            }
            accept_routes || self.is_self_address(route)
        })
    }

    /// The capability version at and above which a peer can proxy DNS for nodes using it as an exit
    /// node (Go `tailcfg.CapabilityVersion` `peerCanProxyDNS`, introduced 2022-01-12 at V26).
    const PEER_CAN_PROXY_DNS: CapabilityVersion = CapabilityVersion::V26;

    /// The base URL of this peer's IPv4 peerAPI DoH endpoint for exit-node DNS proxying, if it can
    /// proxy DNS. Returns e.g. `http://100.64.0.5:8080/dns-query`.
    ///
    /// Mirrors Go `peerAPIBase(...)+"/dns-query"` gated by `exitNodeCanProxyDNS`: a peer can proxy
    /// DNS when it advertises an IPv4 peerAPI port **and** either advertises the explicit
    /// `peerapi-dns-proxy` service or is new enough ([`Node::cap`] ≥ `PEER_CAN_PROXY_DNS`). A
    /// WireGuard-only peer never runs a peerAPI, so it returns `None` here (its exit-node DNS comes
    /// from [`Node::exit_node_dns_resolvers`] instead).
    ///
    /// IPv4-only by deliberate design: the tailnet dataplane in this fork binds IPv4 only, so we
    /// never form a peerAPI URL on the peer's IPv6 address.
    ///
    /// `None` for an [`expired`](Self::expired) peer — see [`Node::peerapi_addr`].
    pub fn peerapi_doh_url(&self) -> Option<String> {
        self.peerapi_doh_addr()
            .map(|addr| format!("http://{addr}/dns-query"))
    }

    /// The IPv4 socket address (`<tailnet-ipv4>:<peerapi-port>`) of this peer's peerAPI DoH endpoint
    /// for exit-node DNS proxying, if it can proxy DNS. Same gate as [`Node::peerapi_doh_url`]; this
    /// is the form the DoH *client* dials (over the overlay netstack) when delegating recursive
    /// resolution to a selected exit node. `SocketAddr`'s `Display` is `ip:port`, so
    /// `peerapi_doh_url` formats to `http://<ip>:<port>/dns-query` over this.
    pub fn peerapi_doh_addr(&self) -> Option<SocketAddr> {
        if self.is_wireguard_only || self.expired || self.unsigned_peer_api_only {
            return None;
        }
        if !is_valid_self_v4_prefix(self.tailnet_address.ipv4) {
            return None;
        }
        let ipv4 = self.tailnet_address.ipv4.addr();
        let port = self.peerapi_port.filter(|&p| p > 0)?;
        if !(self.peerapi_dns_proxy || self.cap >= Self::PEER_CAN_PROXY_DNS) {
            return None;
        }
        Some(SocketAddr::new(IpAddr::V4(ipv4), port))
    }

    /// The IPv4 peerAPI socket address (`<tailnet-ipv4>:<peerapi4-port>`) of this node, if it
    /// advertises an IPv4 peerAPI. Unlike [`Node::peerapi_doh_addr`], this is **not** gated on the
    /// DNS-proxy capability: it is the general base for any peerAPI request to this node (e.g. a
    /// Taildrop `PUT /v0/put/<name>` upload), mirroring Go's `peerAPIBase`/`peerAPIPorts`.
    ///
    /// IPv4-only by this fork's deliberate design (the tailnet dataplane binds IPv4 only, so we never
    /// form a peerAPI URL on the peer's IPv6 address). Returns `None` for a WireGuard-only peer (which
    /// runs no peerAPI) or a peer advertising no IPv4 peerAPI port.
    ///
    /// Also `None` for an [`expired`](Self::expired) peer: Go refuses a peerAPI dial to one with
    /// [`PEER_KEY_EXPIRED`](crate::PEER_KEY_EXPIRED) (`LocalBackend.pingPeerAPI`), and this is the
    /// chokepoint every peerAPI dial in this fork resolves its destination through. Callers that
    /// want to *report* the refusal rather than silently skip the peer should test
    /// [`expired`](Self::expired) first.
    pub fn peerapi_addr(&self) -> Option<SocketAddr> {
        if self.is_wireguard_only || self.expired || self.unsigned_peer_api_only {
            return None;
        }
        if !is_valid_self_v4_prefix(self.tailnet_address.ipv4) {
            return None;
        }
        let ipv4 = self.tailnet_address.ipv4.addr();
        let port = self.peerapi_port.filter(|&p| p > 0)?;
        Some(SocketAddr::new(IpAddr::V4(ipv4), port))
    }

    /// Recompute hosted VIP mappings (`service_vips`) from the current `cap_map` (e.g. after a
    /// `PeersChangedPatch` updates capabilities).
    pub fn refresh_service_vips(&mut self) {
        if self.unsigned_peer_api_only {
            self.service_vips.clear();
            return;
        }
        self.service_vips = service_vips_from_cap_map(&self.cap_map);
    }

    /// Report whether the cap map contains `cap` as a key (Go `NodeCapMap.Contains` / `HasCap`).
    pub fn has_node_attr(&self, cap: &str) -> bool {
        self.cap_map.contains_key(cap)
    }

    /// The node attribute control sets on a node whose **subdomains** all resolve to the node
    /// itself (Go `tailcfg/nodecap`'s `NodeAttrDNSSubdomainResolve`). Read by
    /// [`Node::resolves_subdomains`].
    const NODE_ATTR_DNS_SUBDOMAIN_RESOLVE: &'static str = "dns-subdomain-resolve";

    /// Report whether every subdomain of this node's MagicDNS name resolves to this node's
    /// addresses — `foo.<node>` and `bar.foo.<node>` alike.
    ///
    /// Go's resolver (`net/dns/resolver/tsdns.go`) learns the same thing two ways — a
    /// `Config.SubdomainHosts` set of FQDNs beside its `Hosts` map, and a `SubdomainHost` predicate
    /// on its MagicDNS host index — and on a lookup miss walks the queried name's parents,
    /// answering from the first parent either one accepts. Here the attribute on the node *is* that
    /// predicate, read where the parent walk finds the node.
    ///
    /// Being a plain per-node attribute, it needs no capability version: a node control has not set
    /// it on is unaffected, and its subdomains stay `NXDOMAIN`.
    pub fn resolves_subdomains(&self) -> bool {
        self.has_node_attr(Self::NODE_ATTR_DNS_SUBDOMAIN_RESOLVE)
    }

    /// The node attribute control sets to stop the DNS forwarder re-asking a truncated upstream
    /// answer over TCP (Go `tailcfg/nodecap`'s `NodeAttrDNSForwarderDisableTCPRetries`, surfaced in
    /// `control/controlknobs` as `Knobs.DisableDNSForwarderTCPRetries`). Read by
    /// [`Node::disable_dns_forwarder_tcp_retries`].
    const NODE_ATTR_DNS_FORWARDER_DISABLE_TCP_RETRIES: &'static str =
        "dns-forwarder-disable-tcp-retries";

    /// Report whether control has told this node **not** to retry a truncated forwarded DNS answer
    /// over TCP.
    ///
    /// The retry is on by default and this attribute is its *off* switch — so, unlike every other
    /// attribute here, the fail-closed reading is the one that ignores it: a node control has not
    /// set it on keeps retrying, which is what a stub resolver on this node needs for a name whose
    /// answer does not fit a datagram. Go reads it the same way round
    /// (`skipTCP := skipTCPRetry() || (f.controlKnobs != nil &&
    /// f.controlKnobs.DisableDNSForwarderTCPRetries.Load())`, net/dns/resolver/forwarder.go).
    ///
    /// Upstream dates a client's understanding of the attribute to capability version 75
    /// ([`ts_capability::CapabilityVersion::V75`]), which this tree's `CURRENT` is well
    /// above, so control will send it to this node when the tailnet sets it.
    pub fn disable_dns_forwarder_tcp_retries(&self) -> bool {
        self.has_node_attr(Self::NODE_ATTR_DNS_FORWARDER_DISABLE_TCP_RETRIES)
    }

    /// The node attribute by which control asks this node to keep its periodic STUN sweep running
    /// even while the datapath is idle (Go `tailcfg/nodecap`'s `NodeAttrDebugForceBackgroundSTUN`,
    /// surfaced in `control/controlknobs` as `Knobs.ForceBackgroundSTUN`). Read by
    /// [`force_background_stun`](Self::force_background_stun).
    const NODE_ATTR_DEBUG_FORCE_BACKGROUND_STUN: &'static str = "debug-always-stun";

    /// Report whether control has asked this node to keep STUNning in the background regardless of
    /// datapath activity.
    ///
    /// This is the single override on the idle stop condition in Go magicsock's
    /// `shouldDoPeriodicReSTUNLocked`: once the datapath has been idle longer than the session-active
    /// timeout the periodic sweep stops, *unless* `c.controlKnobs.ForceBackgroundSTUN` is set, in
    /// which case it keeps running. It overrides nothing else — a node with no peers still does not
    /// STUN, with or without the attribute, because that arm returns before the idle arm is reached.
    ///
    /// Read off the **self** node's cap map, like every other control knob. Absent (the normal case)
    /// means "let the idle stop apply", which is the quiet default; the attribute is a debugging
    /// escape hatch control sets deliberately, so there is nothing to fail closed to here.
    pub fn force_background_stun(&self) -> bool {
        self.has_node_attr(Self::NODE_ATTR_DEBUG_FORCE_BACKGROUND_STUN)
    }

    /// The node attribute by which control asks this node to collapse its per-peer CGNAT host
    /// routes into the single `100.64.0.0/10` (Go `tailcfg/nodecap`'s `OneCGNATEnable`).
    ///
    /// Note the query string: the key is the literal `one-cgnat?v=true`, not `one-cgnat`. The
    /// attribute is a tri-state carried as two mutually exclusive keys rather than as a key with a
    /// value, so the lookup is on the whole literal.
    const NODE_ATTR_ONE_CGNAT_ENABLE: &'static str = "one-cgnat?v=true";

    /// The node attribute by which control asks this node NOT to force the collapsed route (Go
    /// `tailcfg/nodecap`'s `OneCGNATDisable`): one host route per peer until the consumer's own
    /// peer-count ceiling, which still applies. The other half of
    /// [`NODE_ATTR_ONE_CGNAT_ENABLE`](Self::NODE_ATTR_ONE_CGNAT_ENABLE)'s tri-state.
    ///
    /// It declines the **forced** collapse only. It is not a licence for an unbounded host route
    /// table: the consumer's own peer-count ceiling still applies above it — see
    /// [`Node::one_cgnat`](Self::one_cgnat).
    const NODE_ATTR_ONE_CGNAT_DISABLE: &'static str = "one-cgnat?v=false";

    /// Control's tri-state instruction about collapsing this node's per-peer CGNAT host routes
    /// into the single `100.64.0.0/10`, read off the **self** node's cap map.
    ///
    /// Mirrors Go `ipn/ipnlocal`'s read of `nodecap.OneCGNATEnable` / `nodecap.OneCGNATDisable`
    /// into `controlknobs.Knobs.OneCGNAT`, which is an `opt.Bool` and not a `bool` precisely so the
    /// third state exists:
    ///
    /// * `Some(true)` — `one-cgnat?v=true`: collapse as soon as there is more than one peer route.
    /// * `Some(false)` — `one-cgnat?v=false`: do not force the collapse, whatever the platform
    ///   would default to. It is NOT "never collapse": the consumer's peer-count ceiling (Go
    ///   `net/routemanager`'s `cgnatThreshold`) still collapses a large enough tailnet.
    /// * `None` — neither attribute present: control has no opinion, and the consumer's platform
    ///   default decides (Go `ipn/ipnlocal`'s `shouldUseOneCGNATRoute`), under the same ceiling.
    ///
    /// What the third state does NOT do is switch the consumer's peer-count ceiling off. Upstream
    /// resolves this `opt.Bool` down to a plain `bool` before the route manager sees it, and
    /// `RouteManager.cgnatThreshold()` then picks between `1` and `cgnatThreshold` (`10_000`) —
    /// so a node holding `one-cgnat?v=false` still collapses once it has more CGNAT peer routes
    /// than the ceiling. The tri-state chooses whether to collapse *early*, not whether a host
    /// route table may grow without bound.
    ///
    /// A node holding BOTH attributes reads as `Some(true)`: the enabling attribute is checked
    /// first and wins. Control setting both is a policy conflict rather than a state upstream
    /// specifies, and collapsing is the safe way to break the tie — the `/10` is a superset of the
    /// `/32`s it replaces, so no peer becomes unreachable, whereas honouring the disabling
    /// attribute on a tailnet large enough for control to have set the enabling one would keep a
    /// per-peer route table far past the point where it is worth programming.
    pub fn one_cgnat(&self) -> Option<bool> {
        if self.has_node_attr(Self::NODE_ATTR_ONE_CGNAT_ENABLE) {
            Some(true)
        } else if self.has_node_attr(Self::NODE_ATTR_ONE_CGNAT_DISABLE) {
            Some(false)
        } else {
            None
        }
    }

    /// The node attribute by which control asks this node to stop processing netmap updates through
    /// the delta (incremental) path (Go `tailcfg/nodecap`'s `DisableDeltaUpdates`, read into
    /// `controlknobs.Knobs.DisableDeltaUpdates`). Read off the **self** node's cap map by
    /// [`delta_updates_disabled`](Self::delta_updates_disabled).
    ///
    /// Upstream documents the intent on the knob itself: the client "should not process updates via
    /// the delta update mechanism and should instead treat all netmap changes as 'full' ones as
    /// tailscaled did in 1.48.x and earlier". It is control's escape hatch for a delta-encoding bug
    /// on *either* side of the map protocol — control emitting bad patches, or a client applying
    /// them wrongly — without waiting for a client release to ship.
    const NODE_ATTR_DISABLE_DELTA_UPDATES: &'static str = "disable-delta-updates";

    /// Report whether control has asked this node to decline the incremental netmap path and treat
    /// every netmap change as a full one.
    ///
    /// Mirrors the first statement of Go `control/controlclient/map.go`'s `tryHandleIncrementally`:
    /// `if ms.controlKnobs != nil && ms.controlKnobs.DisableDeltaUpdates.Load() { return false }`.
    /// Returning `false` there does **not** reject the response and does not drop the mutations it
    /// carries — it declines the incremental arm so the full netmap rebuild handles the very same
    /// response. A consumer of this method owes the same shape: fall back, never drop.
    ///
    /// Absent attribute ⇒ `false` ⇒ the delta path, which is the default and the overwhelmingly
    /// common case. Being a plain per-node attribute it needs no capability version: a node control
    /// has not set it on is unaffected.
    pub fn delta_updates_disabled(&self) -> bool {
        self.has_node_attr(Self::NODE_ATTR_DISABLE_DELTA_UPDATES)
    }

    /// The node attribute by which control tells this node to stop sending disco heartbeats to its
    /// peers (Go `tailcfg/nodecap`'s `SilentDisco`, read into `controlknobs.Knobs.SilentDisco` and
    /// handed to magicsock by `ipn/ipnlocal`'s `b.MagicConn().SetSilentDisco(...)`). Read off the
    /// **self** node's cap map by [`silent_disco`](Self::silent_disco).
    ///
    /// Upstream's own summary of the attribute is one sentence — it "makes the client suppress
    /// disco heartbeats to its peers" — and the node it is set on is the node that goes quiet, so
    /// it is the *self* node's cap map that decides, never the peer's.
    const NODE_ATTR_SILENT_DISCO: &'static str = "silent-disco";

    /// Report whether control has asked this node to stop heartbeating its peers' confirmed direct
    /// paths.
    ///
    /// Mirrors Go magicsock `Conn.debugFlagsLocked`'s `heartbeatDisabled`, which the netmap push
    /// (`endpoint.updateFromNode`) stamps onto every endpoint. With it set, the periodic
    /// keep-the-best-path-alive ping is not sent — and, as the compensating half, an inbound packet
    /// from the current best address extends that path's trust directly, because with no heartbeat
    /// there is nothing else keeping it trusted.
    ///
    /// Absent attribute ⇒ `false` ⇒ the existing heartbeat cadence, which is the default and the
    /// overwhelmingly common case. Being a plain per-node attribute it needs no capability version:
    /// a node control has not set it on is unaffected.
    ///
    /// Go additionally ORs in a `TS_DEBUG_ENABLE_SILENT_DISCO` envknob at the same place. This tree
    /// has no envknob layer at all, so the control attribute is the whole input here.
    pub fn silent_disco(&self) -> bool {
        self.has_node_attr(Self::NODE_ATTR_SILENT_DISCO)
    }

    /// The node attribute by which control tells this node that the network it sits on tolerates
    /// nothing but TCP on port 443 (Go `tailcfg/nodecap`'s `OnlyTCP443`, read off `nm.SelfNode` in
    /// `ipn/ipnlocal` and handed to magicsock by `b.MagicConn().SetOnlyTCP443(...)`). Read off the
    /// **self** node's cap map by [`only_tcp_443`](Self::only_tcp_443).
    ///
    /// Upstream's own words: the client "should not attempt to generate any outbound traffic that
    /// isn't TCP on port 443", which "thus implies all traffic is over DERP". The node it is set on
    /// is the node that goes quiet, so it is the *self* node's cap map that decides, never the
    /// peer's.
    const NODE_ATTR_ONLY_TCP_443: &'static str = "only-tcp-443";

    /// Report whether control has told this node to emit nothing but TCP/443 — no UDP at all, so
    /// every tailnet packet rides DERP.
    ///
    /// This is the single predicate behind all of upstream's TCP-443-only behaviour: magicsock's
    /// UDP send chokepoint refuses silently, netcheck's UDP (STUN) probes refuse with
    /// `errors.ErrUnsupported`, the portmapper is disabled and the peer-relay client is switched
    /// off. Consumers in this tree read it here rather than each re-deriving it from the cap map.
    ///
    /// Absent attribute ⇒ `false` ⇒ UDP as before, which is the default and the overwhelmingly
    /// common case. Being a plain per-node attribute it needs no capability version: a node control
    /// has not set it on is unaffected. It is read live off each netmap, never latched at start-up,
    /// because upstream's setter (`Conn.SetOnlyTCP443`) is live — control withdrawing the attribute
    /// has to restore UDP without a restart.
    pub fn only_tcp_443(&self) -> bool {
        self.has_node_attr(Self::NODE_ATTR_ONLY_TCP_443)
    }

    /// Report whether this node is permitted to host Tailscale VIP services.
    ///
    /// Mirrors the Go grant model: possession of the `service-host`
    /// ([`ts_control_serde::NODE_ATTR_SERVICE_HOST`]) node-capability **and** at least one assigned
    /// VIP address. Go additionally requires the host to be tagged
    /// (`ErrUntaggedServiceHost`); that tag gate is enforced at
    /// `Device::listen_service` using [`Node::tags`]. Fail-closed: no cap
    /// or no assigned VIP denies.
    pub fn is_service_host(&self) -> bool {
        self.has_node_attr(ts_control_serde::NODE_ATTR_SERVICE_HOST)
            && !self.service_vips.is_empty()
    }

    /// The control-assigned VIP addresses for one named service (`svc:<label>`), or an empty slice
    /// if this node does not host that service. This is the exact per-service mapping (so a
    /// multi-service co-host binds the right VIP for each service).
    pub fn service_addresses_for(&self, service: &str) -> &[IpAddr] {
        self.service_vips
            .get(service)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// The flattened, deduplicated set of every VIP address this node hosts across all services.
    /// Used to widen the netstack's accepted-address set so any hosted-service listener is
    /// reachable. Per-service binding uses [`Node::service_addresses_for`] instead.
    pub fn service_addresses(&self) -> Vec<IpAddr> {
        let mut seen = alloc::collections::BTreeSet::new();
        let mut out = Vec::new();
        for addr in self.service_vips.values().flatten() {
            if seen.insert(*addr) {
                out.push(*addr);
            }
        }
        out
    }

    /// The VIP services control has told this node it can *reach* (`tailcfg.ServiceDetails`),
    /// parsed from every `services/<id>`
    /// ([`ts_control_serde::NODE_ATTR_PREFIX_SERVICES`]) node-capability value, in capability-key
    /// order.
    ///
    /// This is the consuming half of the VIP services model, and the counterpart to
    /// [`Node::service_vips`], which is what this node *hosts*. Each entry carries the service's
    /// canonical name, its VIP addresses, the ports it accepts and the client application actions
    /// available on those ports. The capability key's suffix is an opaque server-chosen id, so the
    /// name comes from `ServiceDetails::name` and never from the key.
    ///
    /// Fail-closed per value, never per netmap: a capability value that does not parse as a
    /// `ServiceDetails` is skipped and the remaining services are still returned — the same
    /// treatment the `service-host` parser gives a malformed `tailcfg.ServiceIPMappings` value. An
    /// carrying a *type* this build does not know is not a parse failure: it decodes and is
    /// returned, matching Go's rule that clients ignore actions they do not recognize. Use
    /// `ts_control_serde::ServiceDetails::known_actions` to walk only the recognized ones.
    pub fn visible_services(&self) -> Vec<ts_control_serde::ServiceDetails<'_>> {
        self.cap_map
            .iter()
            .filter(|(key, _)| key.starts_with(ts_control_serde::NODE_ATTR_PREFIX_SERVICES))
            .flat_map(|(_, values)| values.iter())
            .filter_map(|raw| serde_json::from_str(raw).ok())
            .collect()
    }
}

/// Validate a Tailscale VIP service name (`tailcfg.ServiceName.Validate`): it must carry the
/// `svc:` prefix ([`ts_control_serde::SERVICE_NAME_PREFIX`]) followed by a valid DNS label
/// (1–63 chars, ASCII alphanumeric or `-`, not starting/ending with `-`). Returns the bare label on
/// success. Fail-closed: anything malformed is rejected so a listener can never bind for a bogus
/// service name.
pub fn validate_service_name(name: &str) -> Option<&str> {
    let label = name.strip_prefix(ts_control_serde::SERVICE_NAME_PREFIX)?;
    if label.is_empty() || label.len() > 63 {
        return None;
    }
    if label.starts_with('-') || label.ends_with('-') {
        return None;
    }
    if label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        Some(label)
    } else {
        None
    }
}

/// Parse the per-service VIP map this node hosts from the `service-host` node-capability value(s).
/// Each value is the raw JSON text of a [`ts_control_serde::ServiceIpMappings`] object (svc-name ->
/// VIP IPs); unparseable values are skipped (fail-closed: a malformed mapping contributes no VIPs).
/// Per-service IP lists are deduplicated, source order otherwise preserved.
fn service_vips_from_cap_map(
    cap_map: &NodeCapMap,
) -> alloc::collections::BTreeMap<String, Vec<IpAddr>> {
    let mut out: alloc::collections::BTreeMap<String, Vec<IpAddr>> =
        alloc::collections::BTreeMap::new();
    let mut seen_by_svc: alloc::collections::BTreeMap<String, std::collections::HashSet<IpAddr>> =
        alloc::collections::BTreeMap::new();
    let Some(values) = cap_map.get(ts_control_serde::NODE_ATTR_SERVICE_HOST) else {
        return out;
    };

    for raw in values {
        let Ok(mappings) = serde_json::from_str::<ts_control_serde::ServiceIpMappings>(raw) else {
            continue;
        };
        for (name, addrs) in &mappings.0 {
            if validate_service_name(name).is_none() {
                continue;
            }
            let key = (*name).to_string();
            let seen = seen_by_svc.entry(key.clone()).or_default();
            let entry = out.entry(key).or_default();
            for addr in addrs {
                // Hosted VIPs must be genuine Tailscale-range addresses; never accept loopback,
                // link-local, LAN/public or in-CGNAT infrastructure IPs from control.
                if !is_tailscale_ip(*addr) || is_reserved_infra_ip(*addr) {
                    continue;
                }
                if seen.insert(*addr) {
                    entry.push(*addr);
                }
            }
        }
    }
    out.retain(|_, v| !v.is_empty());
    out
}

/// Collect a wire ([`ts_control_serde`]) node cap map into an owned [`NodeCapMap`].
///
/// Keys are copied as owned strings; each value's raw JSON text is preserved verbatim. The wire map
/// borrows from the decode buffer, so an owned copy is required to outlive it on the domain
/// [`Node`].
fn cap_map_from_serde(wire: &ts_capability::node::Map<'_>) -> NodeCapMap {
    wire.iter()
        .map(|(&key, values)| {
            let owned_values = values.0.iter().map(|v| v.get().to_owned()).collect();
            (key.to_owned(), owned_values)
        })
        .collect()
}

/// Extract the advertised IPv4 peerAPI port and whether the explicit `peerapi-dns-proxy` service is
/// advertised, from a peer's `HostInfo.Services` list.
fn peerapi_from_services(
    services: Option<&[ts_control_serde::Service<'_>]>,
) -> (Option<u16>, bool) {
    use ts_control_serde::ServiceProto;

    let Some(services) = services else {
        return (None, false);
    };
    let mut port = None;
    let mut dns_proxy = false;
    for svc in services {
        match svc.proto {
            ServiceProto::PeerApi4 if svc.port > 0 => port = Some(svc.port),
            ServiceProto::PeerApiDnsProxy => dns_proxy = true,
            _ => {}
        }
    }
    (port, dns_proxy)
}

/// Addresses for a node within a tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TailnetAddress {
    /// The IPv4 address of the node in the tailnet.
    pub ipv4: ipnet::Ipv4Net,
    /// The IPv6 address of the node in the tailnet.
    pub ipv6: ipnet::Ipv6Net,
}

impl TailnetAddress {
    /// Report whether `addr` matches either address in this [`TailnetAddress`].
    pub fn contains(&self, addr: IpAddr) -> bool {
        if addr.is_unspecified() {
            return false;
        }
        match addr {
            IpAddr::V4(a) => self.ipv4.addr() == a,
            IpAddr::V6(a) => self.ipv6.addr() == a,
        }
    }
}

fn sanitize_tailnet_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed == "~." || !trimmed.contains('.') {
        return None;
    }
    let valid = trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    valid.then(|| trimmed.to_owned())
}

#[inline]
fn split_node_fqdn(name: &str) -> (String, Option<String>) {
    // Fast path: printable ASCII (`0x20..=0x7E`) never contains Unicode control chars, so split
    // directly on the borrowed `&str` without allocating an intermediate `clean_name: String`.
    let parse_clean = |clean: &str| -> (String, Option<String>) {
        let fqdn = clean.strip_suffix('.').unwrap_or(clean);
        match fqdn.split_once('.') {
            Some((hostname, raw_tailnet)) => match sanitize_tailnet_domain(raw_tailnet) {
                Some(clean_tn) => (hostname.to_owned(), Some(clean_tn)),
                None if !raw_tailnet.trim().is_empty() => (fqdn.to_owned(), None),
                None => (hostname.to_owned(), None),
            },
            None => (fqdn.to_owned(), None),
        }
    };
    if name.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        parse_clean(name)
    } else {
        let clean_name: String = name.chars().filter(|c| !c.is_control()).collect();
        parse_clean(&clean_name)
    }
}

#[inline]
fn dedup_accepted_routes(
    addresses: &[ipnet::IpNet],
    mut raw_routes: Vec<ipnet::IpNet>,
) -> Vec<ipnet::IpNet> {
    // 99.99% of peers advertise <= 4 routes (2 host addresses + 0..2 subnet routes): normalize and
    // deduplicate in-place on `raw_routes` with zero `HashSet` or `RandomState` allocations.
    if raw_routes.len() <= 16 {
        let mut write = 0usize;
        for read in 0..raw_routes.len() {
            let r = raw_routes[read];
            let norm = if addresses.contains(&r) { r } else { r.trunc() };
            if !raw_routes[..write].contains(&norm) {
                raw_routes[write] = norm;
                write += 1;
            }
        }
        raw_routes.truncate(write);
        return raw_routes;
    }

    let address_set: std::collections::HashSet<ipnet::IpNet> = addresses.iter().copied().collect();
    let mut seen = std::collections::HashSet::with_capacity(raw_routes.len());
    let mut write = 0usize;
    for read in 0..raw_routes.len() {
        let r = raw_routes[read];
        let norm = if address_set.contains(&r) {
            r
        } else {
            r.trunc()
        };
        if seen.insert(norm) {
            raw_routes[write] = norm;
            write += 1;
        }
    }
    raw_routes.truncate(write);
    raw_routes
}

impl From<ts_control_serde::Node<'_>> for Node {
    fn from(value: ts_control_serde::Node<'_>) -> Self {
        let (hostname, tailnet) = split_node_fqdn(&value.name);
        let (peerapi_port, peerapi_dns_proxy) =
            peerapi_from_services(value.host_info.services.as_deref());

        let (cap_map, service_vips, unsigned_wire_caps) = if value.unsigned_peer_api_only {
            let raw_caps: Vec<String> = value
                .cap_map
                .keys()
                .take(256)
                .map(|k| (*k).to_owned())
                .collect();
            (NodeCapMap::new(), BTreeMap::new(), raw_caps)
        } else {
            let mut cm = cap_map_from_serde(&value.cap_map);
            if value.host_info.udp_header_mask {
                cm.entry(ts_capability::node::CAP_UDP_HEADER_MASK.to_string())
                    .or_default();
            }
            if value.host_info.udp_header_mask_v2 {
                cm.entry(ts_capability::node::CAP_UDP_HEADER_MASK_V2.to_string())
                    .or_default();
            }
            if value.host_info.udp_fec {
                cm.entry(ts_capability::node::CAP_UDP_FEC.to_string())
                    .or_default();
            }
            let sv = service_vips_from_cap_map(&cm);
            (cm, sv, Vec::new())
        };

        const UNSPEC_V4: ipnet::Ipv4Net =
            ipnet::Ipv4Net::new_assert(core::net::Ipv4Addr::UNSPECIFIED, 32);
        const UNSPEC_V6: ipnet::Ipv6Net =
            ipnet::Ipv6Net::new_assert(core::net::Ipv6Addr::UNSPECIFIED, 128);

        let safe_v4 = value
            .addresses
            .iter()
            .find_map(|p| match p {
                ipnet::IpNet::V4(n) if is_valid_self_v4_prefix(*n) => Some(*n),
                _ => None,
            })
            .unwrap_or(UNSPEC_V4);
        let safe_v6 = value
            .addresses
            .iter()
            .find_map(|p| match p {
                ipnet::IpNet::V6(n) if is_valid_self_v6_prefix(*n) => Some(*n),
                _ => None,
            })
            .unwrap_or(UNSPEC_V6);

        let (ipv4, ipv6, unsigned_clamped_addrs) = if value.unsigned_peer_api_only {
            let mut clamped = Vec::with_capacity(2);
            if safe_v4 != UNSPEC_V4 {
                clamped.push(ipnet::IpNet::V4(safe_v4));
            }
            if safe_v6 != UNSPEC_V6 {
                clamped.push(ipnet::IpNet::V6(safe_v6));
            }
            (safe_v4, safe_v6, Some(clamped))
        } else {
            (safe_v4, safe_v6, None)
        };

        let wire_addresses = value.addresses;
        let wire_allowed_ips = value.allowed_ips;
        let (addresses, accepted_routes) = if let Some(clamped) = unsigned_clamped_addrs {
            (clamped.clone(), clamped)
        } else {
            let raw_routes = wire_allowed_ips.unwrap_or_else(|| wire_addresses.clone());
            let deduped = dedup_accepted_routes(&wire_addresses, raw_routes);
            (wire_addresses, deduped)
        };

        #[allow(deprecated)]
        let derp_region = value
            .home_derp
            .or(value.legacy_derp_string)
            .or_else(|| value.host_info.net_info.as_ref()?.preferred_derp)
            .map(|x| ts_derp::RegionId(x.into()));

        Self {
            id: value.id,
            stable_id: StableId(value.stable_id.0.to_owned()),
            hostname,
            user_id: value.user,
            tailnet,
            tags: if value.unsigned_peer_api_only {
                Vec::new()
            } else {
                value
                    .tags
                    .map(|x| x.into_iter().map(str::to_owned).collect())
                    .unwrap_or_default()
            },
            addresses,
            tailnet_address: TailnetAddress { ipv4, ipv6 },
            node_key: value.key,
            node_key_expiry: value.key_expiry,
            expired: value.expired,
            online: value.online,
            last_seen: value.last_seen,
            machine_key: value.machine,
            disco_key: value.disco_key,
            unsigned_peer_api_only: value.unsigned_peer_api_only,
            unsigned_wire_caps,
            accepted_routes,
            underlay_addresses: value.endpoints,
            derp_region,
            cap: value.cap,
            cap_map,
            peerapi_port,
            peerapi_dns_proxy: if value.unsigned_peer_api_only {
                false
            } else {
                peerapi_dns_proxy
            },
            is_wireguard_only: value.is_wireguard_only,
            exit_node_dns_resolvers: if value.unsigned_peer_api_only {
                Vec::new()
            } else {
                value
                    .exit_node_dns_resolvers
                    .iter()
                    .filter_map(Resolver::from_serde)
                    .collect()
            },
            peer_relay: if value.unsigned_peer_api_only {
                false
            } else {
                value.host_info.peer_relay
            },
            ssh_host_keys: if value.unsigned_peer_api_only {
                Vec::new()
            } else {
                value
                    .host_info
                    .ssh_host_keys
                    .map(|keys| keys.into_iter().map(str::to_owned).collect())
                    .unwrap_or_default()
            },
            service_vips,
        }
    }
}

impl From<&ts_control_serde::Node<'_>> for Node {
    fn from(value: &ts_control_serde::Node) -> Self {
        let (hostname, tailnet) = split_node_fqdn(&value.name);

        let (peerapi_port, peerapi_dns_proxy) =
            peerapi_from_services(value.host_info.services.as_deref());

        let (cap_map, service_vips, unsigned_wire_caps) = if value.unsigned_peer_api_only {
            // Defense-in-depth (`[H-03]`): an unsigned Tailnet Lock node is outside TKA coverage
            // and restricted strictly to PeerAPI key-signing exchange; strip all control-supplied
            // node capabilities and `service-host` VIP claims so a compromised control plane
            // cannot smuggle ACL/PeerAPI capability grants or hijack MagicDNS service domains.
            let raw_caps: Vec<String> = value
                .cap_map
                .keys()
                .take(256)
                .map(|k| k.to_string())
                .collect();
            (NodeCapMap::new(), BTreeMap::new(), raw_caps)
        } else {
            let mut cm = cap_map_from_serde(&value.cap_map);
            if value.host_info.udp_header_mask {
                cm.entry(ts_capability::node::CAP_UDP_HEADER_MASK.to_string())
                    .or_default();
            }
            if value.host_info.udp_header_mask_v2 {
                cm.entry(ts_capability::node::CAP_UDP_HEADER_MASK_V2.to_string())
                    .or_default();
            }
            if value.host_info.udp_fec {
                cm.entry(ts_capability::node::CAP_UDP_FEC.to_string())
                    .or_default();
            }
            let sv = service_vips_from_cap_map(&cm);
            (cm, sv, Vec::new())
        };

        // `addresses` is a variable-length `Vec<IpNet>` on the wire (Go `[]netip.Prefix`), not a
        // fixed (v4, v6) pair: an IPv6-off tailnet assigns only a v4 prefix. The whole list is kept
        // verbatim on `Node::addresses` (Go's `Node.Addresses`, which `IsRouter` tests routes
        // against); `tailnet_address` is the identity projection. Pick the first of each
        // family. The v4 prefix is the node's tailnet identity (always present on a normal node);
        // if somehow absent we fall back to the unspecified `0.0.0.0/32` rather than panicking.
        // The v6 prefix is optional — when the tailnet is IPv4-only there is none, and the overlay
        // never reads `ipv6` in that mode (gated on `enable_ipv6`); we synthesize the unspecified
        // `::/128` placeholder so the domain `TailnetAddress` stays infallible.
        const UNSPEC_V4: ipnet::Ipv4Net =
            ipnet::Ipv4Net::new_assert(core::net::Ipv4Addr::UNSPECIFIED, 32);
        const UNSPEC_V6: ipnet::Ipv6Net =
            ipnet::Ipv6Net::new_assert(core::net::Ipv6Addr::UNSPECIFIED, 128);

        // Select the first valid host prefix of each family so invalid leading entries (loopback,
        // IMDS, MagicDNS, unspecified, or non-host CIDRs) never poison `tailnet_address` or shadow
        // a valid subsequent `/32`/`/128` (`[H-09]`, `[M-02]`).
        let safe_v4 = value
            .addresses
            .iter()
            .find_map(|p| match p {
                ipnet::IpNet::V4(n) if is_valid_self_v4_prefix(*n) => Some(*n),
                _ => None,
            })
            .unwrap_or(UNSPEC_V4);
        let safe_v6 = value
            .addresses
            .iter()
            .find_map(|p| match p {
                ipnet::IpNet::V6(n) if is_valid_self_v6_prefix(*n) => Some(*n),
                _ => None,
            })
            .unwrap_or(UNSPEC_V6);

        let (ipv4, ipv6, unsigned_clamped_addrs) = if value.unsigned_peer_api_only {
            let mut clamped = Vec::with_capacity(2);
            if safe_v4 != UNSPEC_V4 {
                clamped.push(ipnet::IpNet::V4(safe_v4));
            }
            if safe_v6 != UNSPEC_V6 {
                clamped.push(ipnet::IpNet::V6(safe_v6));
            }
            (safe_v4, safe_v6, Some(clamped))
        } else {
            (safe_v4, safe_v6, None)
        };

        let (addresses, accepted_routes) = if let Some(clamped) = unsigned_clamped_addrs {
            // Clamp BOTH `addresses` and `accepted_routes` on `UnsignedPeerAPIOnly` nodes (`[H-03]`
            // / `[H-12]`): prevents a compromised control server from stuffing another signed
            // peer's IP into `Node.Addresses` (which would pollute `peer_caps` or `IsRouter`) or
            // granting exit/subnet routes.
            (clamped.clone(), clamped)
        } else {
            let raw_routes = value
                .allowed_ips
                .clone()
                .unwrap_or_else(|| value.addresses.clone());
            let deduped = dedup_accepted_routes(&value.addresses, raw_routes);
            (value.addresses.clone(), deduped)
        };

        Self {
            id: value.id,
            stable_id: StableId(value.stable_id.0.to_string()),

            hostname,
            user_id: value.user,
            tailnet,

            tags: if value.unsigned_peer_api_only {
                Vec::new()
            } else {
                value
                    .tags
                    .as_ref()
                    .map(|x| x.iter().map(|x| x.to_string()).collect())
                    .unwrap_or_default()
            },

            addresses,
            tailnet_address: TailnetAddress { ipv4, ipv6 },
            node_key: value.key,
            node_key_expiry: value.key_expiry,
            // Control's own verdict, carried verbatim; `ExpiryManager` only ever raises it.
            expired: value.expired,
            online: value.online,
            last_seen: value.last_seen,
            machine_key: value.machine,
            disco_key: value.disco_key,

            unsigned_peer_api_only: value.unsigned_peer_api_only,
            unsigned_wire_caps,

            accepted_routes,
            underlay_addresses: value.endpoints.clone(),

            // legacy_derp_string is still in practical use as of 3/2026
            #[allow(deprecated)]
            derp_region: value
                .home_derp
                .or(value.legacy_derp_string)
                .or_else(|| value.host_info.net_info.as_ref()?.preferred_derp)
                .map(|x| ts_derp::RegionId(x.into())),

            cap: value.cap,
            cap_map,
            peerapi_port,
            peerapi_dns_proxy: if value.unsigned_peer_api_only {
                false
            } else {
                peerapi_dns_proxy
            },
            is_wireguard_only: value.is_wireguard_only,
            exit_node_dns_resolvers: if value.unsigned_peer_api_only {
                Vec::new()
            } else {
                value
                    .exit_node_dns_resolvers
                    .iter()
                    .filter_map(Resolver::from_serde)
                    .collect()
            },
            peer_relay: if value.unsigned_peer_api_only {
                false
            } else {
                value.host_info.peer_relay
            },
            // Project the advertised SSH host keys (Go `Hostinfo.SSHHostKeys`), mapping the
            // borrowed `Option<Vec<&str>>` to owned `Vec<String>`; absent ⇒ empty (never
            // fabricated), matching how `services`/`peer_relay` above are projected from host_info.
            ssh_host_keys: if value.unsigned_peer_api_only {
                Vec::new()
            } else {
                value
                    .host_info
                    .ssh_host_keys
                    .as_ref()
                    .map(|keys| keys.iter().map(|k| k.to_string()).collect())
                    .unwrap_or_default()
            },
            service_vips,
        }
    }
}

/// An incremental update to a single already-known peer [`Node`], carried in
/// [`MapResponse::peers_changed_patch`][ts_control_serde::MapResponse::peers_changed_patch].
///
/// Control sends a patch (rather than a full node in `peers_changed`) when only a peer's
/// reachability changes mid-session — most importantly its UDP `endpoints`
/// and home [`derp_region`][PeerChange::derp_region] when an idle peer re-establishes connectivity.
/// Every field is `Option`: a patch sets only the fields it carries and leaves the rest of the
/// target node unchanged (see `PeerTracker::apply_peer_update` for the merge). Owned counterpart
/// of the borrow-bound [`ts_control_serde::PeerChange`]; the fields that map onto a domain
/// [`Node`] field are retained, including control's `online`/`last_seen` liveness deltas — the
/// dominant channel by which peer online transitions are delivered (see [`Node::online`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerChange {
    /// The [`Node::id`] of the peer being mutated. If no peer with this id is in the current
    /// netmap, the patch is ignored (the wire contract — a patch never creates a node).
    pub id: Id,
    /// If `Some`, the peer's new home DERP region.
    pub derp_region: Option<ts_derp::RegionId>,
    /// If `Some`, the peer's new advertised capability version.
    pub cap: Option<CapabilityVersion>,
    /// If `Some`, the peer's new capability map (replaces the prior map wholesale).
    pub cap_map: Option<NodeCapMap>,
    /// If `Some`, the peer's new UDP underlay endpoints (`Endpoints` in Go; replaces the prior
    /// set). This is the field that lets magicsock re-handshake a peer that moved.
    pub underlay_addresses: Option<Vec<SocketAddr>>,
    /// If `Some`, the peer's new WireGuard public key (key rotation).
    pub node_key: Option<NodePublicKey>,
    /// If `Some`, the peer's new disco public key.
    pub disco_key: Option<DiscoPublicKey>,
    /// If `Some`, the peer's new node-key expiry (`KeyExpiry` in Go). Maps to
    /// [`Node::node_key_expiry`]; carried so an expiry-only patch isn't lost until the next full
    /// resync.
    pub node_key_expiry: Option<DateTime<Utc>>,
    /// If `Some`, the peer's new online status (`PeerChange.Online`). `None` here means "this patch
    /// did not touch online", **not** "offline" — the merge sets [`Node::online`] only when present.
    pub online: Option<bool>,
    /// If `Some`, the peer's new last-seen time (`PeerChange.LastSeen`). Maps to [`Node::last_seen`].
    pub last_seen: Option<DateTime<Utc>>,
}

impl From<ts_control_serde::PeerChange<'_>> for PeerChange {
    fn from(value: ts_control_serde::PeerChange<'_>) -> Self {
        Self {
            id: value.node_id,
            derp_region: value.derp_region.map(|x| ts_derp::RegionId(x.into())),
            cap: value.cap,
            cap_map: value.cap_map.as_ref().map(cap_map_from_serde),
            underlay_addresses: value.endpoints,
            node_key: value.key,
            disco_key: value.disco_key,
            node_key_expiry: value.key_expiry,
            online: value.online,
            last_seen: value.last_seen,
        }
    }
}

impl From<&ts_control_serde::PeerChange<'_>> for PeerChange {
    fn from(value: &ts_control_serde::PeerChange) -> Self {
        Self {
            id: value.node_id,
            derp_region: value.derp_region.map(|x| ts_derp::RegionId(x.into())),
            cap: value.cap,
            cap_map: value.cap_map.as_ref().map(cap_map_from_serde),
            underlay_addresses: value.endpoints.clone(),
            node_key: value.key,
            disco_key: value.disco_key,
            node_key_expiry: value.key_expiry,
            online: value.online,
            last_seen: value.last_seen,
        }
    }
}

/// Identity of the user that owns a [`Node`], resolved from the netmap's `UserProfiles` table
/// (Go `tailcfg.UserProfile`). Owned counterpart of the borrow-bound
/// [`ts_control_serde::UserProfile`]. Keyed by [`UserProfile::id`] (== [`Node::user_id`]).
///
/// Mostly display-friendly text ([`login_name`](Self::login_name),
/// [`display_name`](Self::display_name)), plus [`groups`](Self::groups) — the one attribute here an
/// embedder can *authorise* on, because it is the one a node cannot re-derive from anything else
/// control sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfile {
    /// The integer id of the Tailscale user this profile describes (matches [`Node::user_id`]).
    pub id: ts_control_serde::UserId,
    /// An email-ish login name for display (e.g. `alice@example.com` / `alice@github`). May be
    /// empty if control sent none.
    pub login_name: String,
    /// The user's display name (e.g. `Alice Smith`), if the IdP provided one.
    pub display_name: Option<String>,
    /// The groups that contain this user and that the coordination server was configured to report
    /// to this node (Go `tailcfg.UserProfile.Groups`): SCIM groups (e.g.
    /// `engineering@example.com`) or tailnet-policy group names (e.g. `group:eng`).
    ///
    /// Carried in the order control sent it (control sorts it when it loads the profile from
    /// storage). **Empty** when control reported no groups — including every control server older
    /// than the field, which omits it entirely. An empty list therefore means "control told this
    /// node nothing", not "this user is in no group": treat it as no grant, never as a denial you
    /// can act on.
    pub groups: Vec<String>,
}

impl From<ts_control_serde::UserProfile<'_>> for UserProfile {
    fn from(value: ts_control_serde::UserProfile<'_>) -> Self {
        Self {
            id: value.id,
            login_name: value.login_name.into_owned(),
            display_name: value.display_name.map(alloc::borrow::Cow::into_owned),
            groups: value
                .groups
                .into_iter()
                .map(alloc::borrow::Cow::into_owned)
                .collect(),
        }
    }
}

impl From<&ts_control_serde::UserProfile<'_>> for UserProfile {
    fn from(value: &ts_control_serde::UserProfile) -> Self {
        Self {
            id: value.id,
            login_name: value.login_name.to_string(),
            display_name: value.display_name.as_deref().map(str::to_string),
            groups: value.groups.iter().map(|g| g.to_string()).collect(),
        }
    }
}

impl UserProfile {
    /// The best human-facing label for this user: the login name when present, else the display
    /// name, else `None`. This is what a `WhoIs` surfaces as the owning user.
    pub fn best_label(&self) -> Option<String> {
        if !self.login_name.is_empty() {
            Some(self.login_name.clone())
        } else {
            self.display_name.clone()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
