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
pub mod async_tokio;
mod flowtrack;

pub use acl_drops::{ACL_DROP_RING_CAP, AclDropLog, AclDropRecord};

/// The single link-local destination Go's filter `pre()` exempts from the link-local drop: the
/// cloud-metadata address `169.254.169.254` (Go `isAllowedLinkLocal`).
const ALLOWED_LINK_LOCAL_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(169, 254, 169, 254);

/// Returns `true` if `dst` must be dropped before consulting ACL rules (Go `filter.pre()`):
/// drops multicast and link-local unicast except `169.254.169.254` (no v4-in-v6 unmapping).
fn drop_before_rules(dst: std::net::IpAddr) -> bool {
    if dst.is_multicast() {
        return true;
    }
    match dst {
        std::net::IpAddr::V4(v4) => v4.is_link_local() && v4 != ALLOWED_LINK_LOCAL_V4,
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// IPv4 fragment state read from the base header (Go `net/packet.decode4` reads `b[6:8]`): the
/// fragment offset in 8-byte blocks and the more-fragments flag. A non-first fragment carries no L4
/// header, so it needs its own verdict path rather than the (always-port-0) ACL match.
#[derive(Debug, Clone, Copy)]
struct Ipv4Fragment {
    /// Fragment offset in 8-byte blocks (the 13-bit IPv4 field), 0 for the first/only fragment.
    offset_blocks: u16,
    /// The "more fragments" (MF) flag.
    more_fragments: bool,
}

/// Minimum fragment offset (in 8-byte blocks) Go permits for a non-first fragment — Go
/// `net/packet.minFragBlks = (60 + 20) / 8 = 10` (max IPv4 header + a basic TCP header). A later
/// fragment starting before this could overlap a transport header (the RFC 1858 overlapping-fragment
/// evasion), so Go demotes it to `unknown` and drops it; only fragments at or beyond this offset are
/// allowed to "slide through".
///
/// Upstream reuses this one bound for IPv6 too (Go `net/packet` `26b2ed0a6` documents the reuse):
/// it is sized for IPv4 and is therefore *conservative* for IPv6, whose fragments carry no
/// per-fragment IP header — so on the v6 side it only ever rejects more later fragments as
/// `unknown`, never fewer. Keep the single constant for both, exactly as Go does.
const MIN_FRAG_BLKS: u16 = (60 + 20) / 8;

/// Minimum IPv4 base header length (Go `net/packet.ip4HeaderLength`). A buffer shorter than this
/// is not a decodable IPv4 packet at all (Go `decode4` returns `unknown`).
const IP4_HEADER_LEN: usize = 20;

/// Fixed IPv6 base header length (Go `net/packet.ip6HeaderLength`).
const IP6_HEADER_LEN: usize = 40;

/// IANA protocol number of the IPv6 Fragment extension header, "IPv6-Frag" (Go
/// `net/packet.ip6FragHeader`). It appears as the **base** header's Next Header on a
/// source-fragmented IPv6 packet, and is distinct from Go's internal `ipproto.Fragment` sentinel
/// (0xff), which marks a non-first fragment whose sub-protocol header is not present.
const IP6_FRAG_HEADER: u8 = 44;

/// Go's `ipproto.Unknown` (0). Go's decoders assign it to every packet they refuse to classify, and
/// filter `pre()` drops it — `if q.IPProto == ipproto.Unknown { return Drop }` — before the ACL can
/// see the packet. It is also the real IANA number of the IPv6 Hop-by-Hop Options extension header,
/// which is why an IPv6 packet that leads with Hop-by-Hop is dropped by upstream: `decode6` reads
/// the base header's Next Header byte straight into `q.IPProto`, and 0 *is* "unknown".
const IPPROTO_UNKNOWN: IpProto = IpProto::new(0);

/// TCP's IP protocol number as a single byte, for the one place it is written onto the wire rather
/// than matched against: the `Proto` field of a TSMP rejected-connection message, which is a byte
/// (Go `ipproto.Proto`) where this fork's [`IpProto`] is `i64`-wide.
const IPPROTO_TCP_BYTE: u8 = 6;

/// Go's internal `ipproto.Fragment` sentinel (0xff), which `decode6Fragment` assigns to a later
/// fragment. Seeing it as a real Next Header on the wire is suspicious, so Go's `decode6` switch
/// maps it back to [`IPPROTO_UNKNOWN`] (`case ipproto.Fragment: q.IPProto = unknown`) — whether it
/// arrived as the base header's Next Header or as a Fragment header's.
const IPPROTO_FRAGMENT_SENTINEL: IpProto = IpProto::new(0xff);

/// Length of the IPv6 Fragment extension header (Go `net/packet.ip6FragHeaderLength`): Next Header,
/// Reserved, a 13-bit Fragment Offset in 8-byte blocks plus two reserved bits and the
/// More-Fragments flag, then a 32-bit Identification.
const IP6_FRAG_HEADER_LEN: usize = 8;

/// Length of the SCTP common header (Go `net/packet.sctpHeaderLength`): source port, destination
/// port, verification tag, checksum. Go's `decode4`/`decode6` refuse an SCTP packet shorter than
/// this rather than guess at its ports.
const SCTP_HEADER_LEN: usize = 12;

/// How an IPv6 packet whose base header's Next Header is the Fragment extension header classifies —
/// the port of Go `net/packet.Parsed.decode6Fragment` plus the sub-protocol switch `decode6` runs
/// when it reports `continueDecode` (upstream `4c4ec3d46`, clarified by `26b2ed0a6`).
///
/// This is the IPv6 half of the RFC 1858 fragment rules [`Ipv4Fragment`] already carries. It only
/// matters on the opt-in `Config::enable_ipv6` path — the tailnet is IPv4-only by default — but
/// without it a source-fragmented IPv6 datagram reaches the ACL with no sub-protocol and port 0,
/// so an allow-all rule admits the very low-offset fragments upstream drops, and a port-scoped rule
/// blackholes the later fragments upstream passes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv6Fragment {
    /// Go's `unknown`, which filter `pre()` drops outright: a Fragment header truncated by the
    /// packet, a *first* fragment too short to hold its own transport header, a later fragment at
    /// an offset small enough to overlap that transport header on reassembly (RFC 1858), the
    /// on-the-wire use of Go's internal `ipproto.Fragment` sentinel, or a Fragment header reached
    /// through a chained extension header rather than as the base header's immediate Next Header
    /// ([`fragment_header_is_chained`]).
    Unknown,
    /// Go's `ipproto.Fragment`: a later fragment at a safe offset. It carries no sub-protocol
    /// header, so there is nothing for a rule to match on and filter `pre()` passes it through
    /// ahead of the ACL — statelessly, exactly as for IPv4. RFC 8200 §4.5 requires the receiver to
    /// reassemble, and its kernel drops the pieces if the head fragment never arrives.
    Later,
    /// Go's `continueDecode == true`: the first fragment. `decode6` steps over the 8-byte Fragment
    /// header and parses the real sub-protocol's header, so the ACL matches this datagram on the
    /// same rule it would match unfragmented.
    First {
        /// The Fragment header's Next Header — the real sub-protocol (Go `q.IPProto = nextHdr`).
        proto: IpProto,
        /// The source port read from that sub-protocol's header, 0 for a protocol Go does not
        /// port-match (Go `withPort(q.Src, ...)`). Only the reverse-flow cache
        /// ([`flowtrack::FlowCache`]) reads it — the ACL matches on the destination port alone —
        /// but Go's `flowtrack.Tuple` keys on both, so both have to be carried.
        src_port: u16,
        /// The destination port read from that sub-protocol's header, 0 for a protocol Go does not
        /// port-match (Go `withPort(q.Dst, ...)`).
        dst_port: u16,
        /// The rest of what Go's `decode6` reads out of that same sub-protocol header: the TCP
        /// flags byte (`q.TCPFlags = TCPFlag(sub[13])`) or the ICMPv6 type/code. The inbound
        /// filter's reply carve-outs consult it, so a first fragment carrying the SYN-ACK for this
        /// node's own connection is admitted on exactly the terms an unfragmented one is.
        l4: ts_packetfilter::L4Header,
    },
}

/// Classify a whole IPv6 packet `b` whose base header's Next Header is [`IP6_FRAG_HEADER`], as Go
/// `net/packet.Parsed.decode6` does when it dispatches to `decode6Fragment`.
///
/// Callers must have already checked that immediate Next Header byte: Go parses the Fragment header
/// **only** as the base header's immediate next header (upstream `26b2ed0a6` added a test locking
/// that scoping in). No other extension header, and no IPSec AH/ESP header, is parsed here either —
/// same as Go. A Fragment header reached through a chained extension header is *not* this
/// function's business; it is [`fragment_header_is_chained`]'s, which classifies it
/// [`Ipv6Fragment::Unknown`] so it is dropped.
fn decode6_fragment(b: &[u8]) -> Ipv6Fragment {
    // Go `q.length = BE16(b[4:6]) + ip6HeaderLength; if len(b) < q.length` — a packet cut off before
    // its declared payload is `unknown`.
    if b.len() < IP6_HEADER_LEN {
        return Ipv6Fragment::Unknown;
    }
    let length = usize::from(u16::from_be_bytes([b[4], b[5]])) + IP6_HEADER_LEN;
    if b.len() < length {
        return Ipv6Fragment::Unknown;
    }

    // Bound `frag` strictly to the IPv6 header's declared `length`, NOT `b.len()`, so trailing
    // WireGuard AEAD padding past `Payload Length` can never be misread as L4 header bytes (`[H-05]`).
    let Some(frag) = b.get(IP6_HEADER_LEN..length) else {
        return Ipv6Fragment::Unknown;
    };
    if frag.len() < IP6_FRAG_HEADER_LEN {
        return Ipv6Fragment::Unknown;
    }

    let next_header = frag[0];
    // Go `fragOfs := binary.BigEndian.Uint16(frag[2:4]) >> 3`: the top 13 bits are the offset in
    // 8-byte blocks; the low 3 are two reserved bits and the More-Fragments flag. Go reads no MF
    // flag here at all — unlike `decode4`, `decode6` has no more-fragments guard on the first
    // fragment, so a first IPv6 fragment is decoded exactly like an unfragmented packet (TSMP
    // included, where `decode4` instead demotes a fragmented first packet to `unknown`).
    let frag_ofs = u16::from_be_bytes([frag[2], frag[3]]) >> 3;

    // Go steps `q.subofs += ip6FragHeaderLength` before branching; `sub` is what follows.
    let sub = &frag[IP6_FRAG_HEADER_LEN..];

    if frag_ofs == 0 {
        return decode6_first_fragment(IpProto::new(i64::from(next_header)), sub);
    }
    if frag_ofs < MIN_FRAG_BLKS {
        // RFC 1858: this fragment's bytes could land on top of the transport header the ACL matched
        // the head fragment on. Go `q.IPProto = unknown`, same guard as `decode4`.
        return Ipv6Fragment::Unknown;
    }
    Ipv6Fragment::Later
}

/// The sub-protocol switch Go `decode6` runs on a first fragment once `decode6Fragment` has stepped
/// over the Fragment header. `sub` is the buffer from the sub-protocol's header onwards (Go's
/// `sub := b[q.subofs:]`, measured against the buffer, not the IPv6 length field).
///
/// Each arm's bounds check is Go's, and each failure is Go's `unknown`: a first fragment too short
/// to hold the transport header must be **dropped**, never guessed at, or a follow-up fragment
/// supplying the rest of that header would carry the flow past a rule the filter never really
/// matched (RFC 1858, the same reason `decode4` rejects a short first fragment).
fn decode6_first_fragment(proto: IpProto, sub: &[u8]) -> Ipv6Fragment {
    /// Go `net/packet.icmp6HeaderLength`.
    const ICMP6_HEADER_LEN: usize = 4;
    /// Go `net/packet.tcpHeaderLength`.
    const TCP_HEADER_LEN: usize = 20;
    /// Go `net/packet.udpHeaderLength`.
    const UDP_HEADER_LEN: usize = 8;
    /// Go `net/packet.minTSMPSize` — the shortest TSMP body (a 7-byte rejected-connection message).
    const MIN_TSMP_SIZE: usize = 7;

    // Go's port-ful arms: bounds-check, then read the source port from `sub[0:2]` and the
    // destination port from `sub[2:4]`. `l4` is whatever else Go reads out of that same header —
    // only the TCP arm reads anything (`q.TCPFlags = TCPFlag(sub[13])`).
    let ported = |min_len: usize, l4: ts_packetfilter::L4Header| {
        if sub.len() < min_len {
            return Ipv6Fragment::Unknown;
        }
        Ipv6Fragment::First {
            proto,
            src_port: u16::from_be_bytes([sub[0], sub[1]]),
            dst_port: u16::from_be_bytes([sub[2], sub[3]]),
            l4,
        }
    };
    // Go's portless arms: bounds-check only, both ports left at 0.
    let portless = |min_len: usize, l4: ts_packetfilter::L4Header| {
        if sub.len() < min_len {
            return Ipv6Fragment::Unknown;
        }
        Ipv6Fragment::First {
            proto,
            src_port: 0,
            dst_port: 0,
            l4,
        }
    };
    // Go's `IsEchoResponse`/`IsError` read `q.b[q.subofs]` and `q.b[q.subofs+1]` behind
    // `len(q.b) >= q.subofs+8` — eight bytes, not the four `decode6`'s ICMPv6 arm bounds-checks.
    // A shorter first fragment is decoded (and matched IPs-only) but is no "response" to upstream
    // either, so it carries no ICMP header here.
    let icmp6 = || match (sub.first(), sub.get(1)) {
        (Some(&icmp_type), Some(&icmp_code)) if sub.len() >= 8 => ts_packetfilter::L4Header::Icmp {
            icmp_type,
            icmp_code,
        },
        _ => ts_packetfilter::L4Header::Unknown,
    };
    // Go `q.TCPFlags = TCPFlag(sub[13])`, guarded by the same 20-byte bounds check `ported` runs.
    let tcp_flags = || match sub.get(13) {
        Some(&flags) => ts_packetfilter::L4Header::Tcp { flags },
        None => ts_packetfilter::L4Header::Unknown,
    };

    match proto {
        IpProto::ICMPV6 => portless(ICMP6_HEADER_LEN, icmp6()),
        IpProto::TCP => ported(TCP_HEADER_LEN, tcp_flags()),
        IpProto::UDP => ported(UDP_HEADER_LEN, ts_packetfilter::L4Header::Unknown),
        IpProto::SCTP => ported(SCTP_HEADER_LEN, ts_packetfilter::L4Header::Unknown),
        IpProto::TSMP => portless(MIN_TSMP_SIZE, ts_packetfilter::L4Header::Unknown),
        IPPROTO_FRAGMENT_SENTINEL => Ipv6Fragment::Unknown,
        p if p == IpProto::new(i64::from(IP6_FRAG_HEADER)) => Ipv6Fragment::Unknown,
        // Go's switch has no default arm: any other protocol keeps its number and port 0, and the
        // ACL matches it IPs-only (`IpProto::is_port_ful`).
        //
        // Protocol 0 is carried here like any other, which is Go's `q.IPProto = nextHdr` followed
        // by a switch with no case for it. It is not an admission: 0 is `ipproto.Unknown`, so the
        // packet dies on `inbound_filter_verdict`'s [`IPPROTO_UNKNOWN`] arm before a rule sees it,
        // exactly where Go's `pre()` kills it. Pinned by
        // `first_ipv6_fragment_with_unknown_next_header_is_dropped_before_the_acl`.
        _ => Ipv6Fragment::First {
            proto,
            src_port: 0,
            dst_port: 0,
            l4: ts_packetfilter::L4Header::Unknown,
        },
    }
}

/// The transport-header fields Go's `decode4` reads out of a **first** IPv4 fragment — the
/// `(source port, destination port, L4 header)` of the sub-protocol switch it runs under
/// `if fragOfs == 0`, from the same bytes Go calls `sub`.
///
/// `None` is Go's `q.IPProto = unknown` for a fragment too short to hold the whole transport header
/// it claims to carry, which filter `pre()` drops before any rule is consulted. Upstream spells out
/// why every arm bounds-checks:
///
/// ```text
/// // This is the first fragment
/// // Every protocol below MUST check that it has at least one entire
/// // transport header in order to protect against fragment confusion.
/// ```
///
/// Falling back to port 0 instead would be the fragment-confusion bug itself: a first fragment cut
/// off before its ports would be matched (and possibly admitted) on a port it never carried, with
/// the follow-up fragments supplying the real header after the verdict was taken.
///
/// This exists for the same reason [`sctp_ports`] does — etherparse cannot supply the header. It
/// deliberately refuses to descend into a *fragmenting* payload, so `SlicedPacket::transport` is
/// empty for a first fragment even though the fragment does carry the full header, where Go's
/// `decode4` parses it exactly as it parses an unfragmented packet's.
///
/// Only the protocols whose header `decode4` reads are listed. Everything else keeps its protocol
/// number and both ports 0 — Go's switch has no `default` arm — which is what
/// [`IpProto::is_port_ful`] already gives such a packet on the unfragmented path. Go's `ipproto.IGMP`
/// arm is the one omission: it bounds-checks the IGMP header and reads nothing out of it, and IGMP is
/// addressed to a multicast group, so [`drop_before_rules`] has already refused any packet that arm
/// could speak about. `ipproto.TSMP`'s `if moreFrags` refusal lives in [`inbound_filter_verdict`],
/// which is where this fork already carried it.
fn decode4_first_fragment(
    proto: IpProto,
    sub: &[u8],
) -> Option<(u16, u16, ts_packetfilter::L4Header)> {
    /// Go `net/packet.icmp4HeaderLength`.
    const ICMP4_HEADER_LEN: usize = 4;
    /// Go `net/packet.tcpHeaderLength`.
    const TCP_HEADER_LEN: usize = 20;
    /// Go `net/packet.udpHeaderLength`.
    const UDP_HEADER_LEN: usize = 8;

    // Go's port-ful arms: bounds-check the whole header, then `sub[0:2]` and `sub[2:4]`.
    let ported = |min_len: usize, l4: ts_packetfilter::L4Header| {
        if sub.len() < min_len {
            return None;
        }
        Some((
            u16::from_be_bytes([sub[0], sub[1]]),
            u16::from_be_bytes([sub[2], sub[3]]),
            l4,
        ))
    };

    match proto {
        // Go `q.TCPFlags = TCPFlag(sub[13])`, behind the same 20-byte bounds check.
        IpProto::TCP => ported(
            TCP_HEADER_LEN,
            match sub.get(13) {
                Some(&flags) => ts_packetfilter::L4Header::Tcp { flags },
                None => ts_packetfilter::L4Header::Unknown,
            },
        ),
        IpProto::UDP => ported(UDP_HEADER_LEN, ts_packetfilter::L4Header::Unknown),
        IpProto::SCTP => sctp_ports(sub).map(|(s, d)| (s, d, ts_packetfilter::L4Header::Unknown)),
        // Go `case ipproto.ICMPv4`: bounds-check four bytes, then `withPort(…, 0)` on both. The
        // type/code pair its `IsEchoResponse`/`IsError` read is guarded by a *wider* bound —
        // `len(q.b) >= q.subofs+8` — so a first fragment between 4 and 7 bytes long is decoded and
        // matched IPs-only, but is no "response" to upstream and carries no header here either.
        IpProto::ICMP => {
            if sub.len() < ICMP4_HEADER_LEN {
                return None;
            }
            let l4 = match (sub.first(), sub.get(1)) {
                (Some(&icmp_type), Some(&icmp_code)) if sub.len() >= 8 => {
                    ts_packetfilter::L4Header::Icmp {
                        icmp_type,
                        icmp_code,
                    }
                }
                _ => ts_packetfilter::L4Header::Unknown,
            };
            Some((0, 0, l4))
        }
        // Go's internal later-fragment sentinel, seen as a real protocol number on the wire: Go
        // `case ipproto.Fragment: q.IPProto = unknown`, so this is a drop, not a port-0 pass.
        IPPROTO_FRAGMENT_SENTINEL => None,
        _ => Some((0, 0, ts_packetfilter::L4Header::Unknown)),
    }
}

/// The `(source, destination)` ports of the SCTP packet whose common header starts at `sub` — Go's
/// `case ipproto.SCTP` arm, which both `decode4` and `decode6` carry verbatim: bounds-check the
/// 12-byte common header, then read `sub[0:2]` and `sub[2:4]`.
///
/// `None` is Go's refusal in that same arm (`q.IPProto = unknown`), which filter `pre()` turns into
/// a drop. It must never be read as "port 0": a truncated SCTP header carries no port for a rule to
/// match, and admitting it as port 0 would let an all-ports rule pass the packet Go throws away.
///
/// This exists because etherparse's `TransportSlice` has arms for ICMPv4/ICMPv6/TCP/UDP and nothing
/// else, so an SCTP packet leaves `SlicedPacket::transport` empty and its ports have to be read the
/// way Go reads them.
fn sctp_ports(sub: &[u8]) -> Option<(u16, u16)> {
    if sub.len() < SCTP_HEADER_LEN {
        return None;
    }
    Some((
        u16::from_be_bytes([sub[0], sub[1]]),
        u16::from_be_bytes([sub[2], sub[3]]),
    ))
}

/// Returns `true` when `ipv6` carries a chained Fragment extension header behind another extension
/// header (Go `decode6` steps over only a leading Fragment header, so chained ones fail closed).
fn fragment_header_is_chained(ipv6: &etherparse::Ipv6Slice<'_>) -> bool {
    ipv6.extensions()
        .clone()
        .into_iter()
        .any(|ext| matches!(ext, etherparse::Ipv6ExtensionSlice::Fragment(_)))
}

/// Returns `true` when an offset-0 IPv6 Fragment chains into another Fragment or exceeds 8 ext
/// headers (or truncates a recognized ext header inside payload length) — fail closed (`[L-07]`).
fn has_nested_frag_after_leading(b: &[u8]) -> bool {
    if b.len() < 48 {
        return false;
    }
    let end = (40 + usize::from(u16::from_be_bytes([b[4], b[5]]))).min(b.len());
    let b = &b[..end];
    let Some(frag) = b.get(40..48) else {
        return true;
    };
    if u16::from_be_bytes([frag[2], frag[3]]) >> 3 != 0 {
        return false;
    }
    let (mut next, mut off) = (frag[0], 48usize);
    for _ in 0..8 {
        if next == IP6_FRAG_HEADER {
            return true;
        }
        let step = match next {
            0 | 43 | 60 => b.get(off + 1).copied().map(|l| (l as usize + 1) * 8),
            51 => b.get(off + 1).copied().map(|l| (l as usize + 2) * 4),
            _ => return false,
        };
        let (Some(&n), Some(step)) = (b.get(off), step) else {
            return true;
        };
        let Some(next_off) = off.checked_add(step).filter(|&x| x <= b.len()) else {
            return true;
        };
        next = n;
        off = next_off;
    }
    true
}

/// Which address family's fragment rules apply to a packet, so [`inbound_filter_verdict`] can run
/// Go's `decode4` and `decode6` fragment classifications on the packets each actually governs.
#[derive(Debug, Clone, Copy)]
enum Fragment {
    /// IPv4: the offset and MF flag straight out of the base header (Go `decode4`).
    V4(Ipv4Fragment),
    /// IPv6: the already-resolved classification of a Fragment extension header (Go `decode6`).
    V6(Ipv6Fragment),
}

/// The inbound packet-filter verdict for an already-parsed packet (`true` = admit). This is the
/// proto-switch of Go's filter `runIn4`/`runIn6`, applied after `pre()` and after this fork's
/// source-attribution and local-destination routing (the analogues of Go's `local4`/`local6`
/// precondition) have run:
///
/// 1. `drop_before_rules` — Go `pre()`'s unconditional multicast / link-local-unicast drops.
/// 2. **Fragment classification** (Go `net/packet.decode4`/`decode6` + filter `pre()`): a non-first
///    fragment carries no L4 header, so it cannot be port-matched. Go classifies it by offset — a
///    fragment at offset `>= MIN_FRAG_BLKS` is mapped to `ipproto.Fragment` and `pre()` **accepts**
///    it (stateless pass-through; the receiver's kernel discards it if the head fragment was
///    dropped), while a fragment at a smaller offset is dropped (RFC 1858). On IPv4 a *fragmented*
///    TSMP is additionally disallowed (`moreFrags` on a first TSMP fragment → drop). Without this,
///    etherparse leaves the transport `None` and the port reads as 0, so a normal ACL rule would
///    silently drop every valid later fragment — breaking large/fragmented inbound traffic on the
///    1280-MTU overlay. The IPv6 half ([`Ipv6Fragment`], Go `decode6Fragment`) additionally folds in
///    the sub-protocol decode of a *first* fragment, so `proto`/`dst_port` here are already the ones
///    read past the Fragment extension header, and `Ipv6Fragment::Unknown` — a truncated or
///    short-first fragment, or one whose Fragment header sits behind a chained extension header
///    ([`fragment_header_is_chained`]) — is dropped where Go's `pre()` drops `ipproto.Unknown`.
///    A *first* IPv4 fragment is decoded the same way ([`decode4_first_fragment`], Go `decode4`'s
///    `fragOfs == 0` switch), so `dst_port` and `l4` here are the fragmented datagram's own and it
///    faces the rules — and the reply carve-outs below — on the terms an unfragmented one does.
/// 3. **Unknown protocol** ([`IPPROTO_UNKNOWN`]) — Go `pre()`'s `if q.IPProto == ipproto.Unknown`
///    drop. `proto` is whatever the *base* header declared (Go `decode4`'s `b[9]`, `decode6`'s
///    `b[6]`), so this is the arm that refuses an IPv6 packet leading with Hop-by-Hop Options,
///    which is literally protocol 0.
/// 4. TSMP (proto 99) is always admitted, bypassing the ACL — Go `case ipproto.TSMP: return Accept`.
///    TSMP carries in-band control messages between nodes, so it must reach the local stack
///    regardless of the ACL rules. The two TSMP messages this fork understands never get here:
///    [`filter_inbound_from_peer`] consumes them ahead of this call, as Go does.
/// 5. **A UDP or SCTP reply to a flow this node started** is admitted from `flows` — Go's
///    `case ipproto.UDP, ipproto.SCTP` arm, which consults the `flowtrack` LRU and returns
///    `Accept, "cached"` *before* the rule match. See [`flowtrack`].
/// 6. **A TCP segment that is not a SYN**, and **an ICMP echo response or ICMP error**, are
///    admitted with no rule consulted — Go's `return Accept, "tcp non-syn"` and
///    `return Accept, "icmp response ok"`, the other two thirds of the reply admission step 5
///    starts. All three exist for the same reason: the answer to a connection *this node* opened
///    arrives at an ephemeral port, so no ACL control can write will ever name it. Without them a
///    policy that grants this node outbound access to a peer without granting that peer inbound
///    access back hangs every TCP connection on its SYN-ACK and silently eats every ping reply.
///    The predicates are [`ts_packetfilter::PacketInfo`]'s, and each fails closed when the L4
///    header was not decoded, so a **SYN** — or any packet whose flags this fork never read —
///    still faces the rules.
/// 7. Everything else consults the control-derived ACL via `can_access` — Go's `matches4.match`.
///    A protocol Go's `runIn4`/`runIn6` switch has no arm for (an IPv6 Routing or
///    Destination-Options header, say) lands in its `default`, which admits IPs-only and only
///    under an all-ports rule naming that protocol (`matchProtoAndIPsOnlyIfAllPorts`); that
///    per-protocol port semantics lives in [`ts_packetfilter::Rule`]. ICMP that is *not* a
///    response reaches the same call and is matched IPs-only there, which is Go's
///    `else if f.matches4.matchIPsOnly(q, …)`.
///
/// `src` and `dst` carry ports because Go's `packet.Parsed` does (`q.Src`/`q.Dst` are
/// `netip.AddrPort`) and because the flow cache in step 5 keys on all four fields. The ACL itself
/// still sees only the destination port, which is all Go's `matches4.match` reads. `l4` is the rest
/// of what Go's `packet.Parsed` holds — `TCPFlags` and the ICMP type/code — and only step 6 reads
/// it.
#[cfg(test)]
fn inbound_filter_verdict(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    flows: &mut flowtrack::FlowCache,
    proto: IpProto,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    l4: ts_packetfilter::L4Header,
    frag: Option<Fragment>,
) -> bool {
    inbound_filter_verdict_with_caps(
        filter,
        flows,
        None,
        PeerId(0),
        proto,
        src,
        dst,
        l4,
        frag,
        Instant::now(),
    )
}

/// Map of `(PeerId, src_ip)` to the peer's advertised `Node::cap_map` capability names (`[M-11]`).
pub type PeerCapsMap = HashMap<(PeerId, std::net::IpAddr), Arc<[String]>>;

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn inbound_filter_verdict_with_caps(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    flows: &flowtrack::FlowCache,
    peer_caps: Option<&PeerCapsMap>,
    peer_id: PeerId,
    proto: IpProto,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    l4: ts_packetfilter::L4Header,
    frag: Option<Fragment>,
    now: Instant,
) -> bool {
    let mut stale = false;
    inbound_filter_verdict_with_flow_guard(
        filter,
        flows,
        None,
        &mut stale,
        peer_caps,
        peer_id,
        proto,
        src,
        dst,
        l4,
        frag,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn inbound_filter_verdict_with_flow_guard(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    flows: &flowtrack::FlowCache,
    flow_gen: Option<u64>,
    flow_gen_stale: &mut bool,
    peer_caps: Option<&PeerCapsMap>,
    peer_id: PeerId,
    proto: IpProto,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    l4: ts_packetfilter::L4Header,
    frag: Option<Fragment>,
    now: Instant,
) -> bool {
    if drop_before_rules(dst.ip()) {
        tracing::trace!(?dst, "dropping multicast/link-local dst (pre-rule)");
        return false;
    }
    if filter.is_lockdown() {
        tracing::trace!(?dst, "dropping packet under Tailnet-Lock lockdown filter");
        return false;
    }

    match frag {
        Some(Fragment::V4(frag)) => {
            if frag.offset_blocks > 0 {
                // A non-first fragment (Go `decode4`'s `fragOfs != 0` branch). It has no transport
                // header to match, so the verdict is decided purely by offset:
                if frag.offset_blocks < MIN_FRAG_BLKS {
                    // Potentially overlaps a transport header (RFC 1858); Go demotes to `unknown` → drop.
                    tracing::trace!(?dst, "dropping low-offset IPv4 fragment (RFC 1858)");
                    return false;
                }
                // A valid later fragment — Go maps it to `ipproto.Fragment`, which `pre()` accepts
                // ahead of the ACL. Stateless: if the head fragment was filtered the receiver's kernel
                // drops this on reassembly timeout. Accepting here is what large fragmented inbound
                // traffic relies on.
                tracing::trace!(
                    ?dst,
                    "accepting later IPv4 fragment (Go pre() pass-through)"
                );
                return true;
            }
            // `frag.offset_blocks == 0`: the first fragment (or an unfragmented packet). Go disallows a
            // *fragmented* TSMP (a first fragment with MF set) — without the whole message it can't be a
            // valid inter-node control packet. Fall through to the normal proto-switch for everything
            // else; the first fragment of TCP/UDP carries its L4 header, so `dst_port` was parsed above.
            if proto == IpProto::TSMP && frag.more_fragments {
                tracing::trace!(?dst, "dropping fragmented TSMP (Go parity)");
                return false;
            }
        }
        // The IPv6 Fragment extension header (Go `decode6Fragment`, upstream `4c4ec3d46`). Only
        // reachable on the opt-in `Config::enable_ipv6` path; the classification itself already ran
        // Go's offset and bounds checks, so all that is left is Go's `pre()` disposition of the
        // three protocol values `decode6` can end up with.
        Some(Fragment::V6(Ipv6Fragment::Unknown)) => {
            // Go `pre()`: `if q.IPProto == ipproto.Unknown { return Drop }`. This is the
            // security-relevant arm — a short first fragment, an RFC 1858 low-offset later
            // fragment, or a Fragment header hidden behind a chained extension header must never
            // reach the ACL, where an allow-all rule would admit it.
            tracing::trace!(
                ?dst,
                "dropping IPv6 fragment classified unknown (Go pre() drop)"
            );
            return false;
        }
        Some(Fragment::V6(Ipv6Fragment::Later)) => {
            // Go `pre()`: `case ipproto.Fragment: return Accept`, same stateless pass-through as
            // IPv4 — and required by RFC 8200 §4.5, which puts reassembly on the receiver.
            tracing::trace!(
                ?dst,
                "accepting later IPv6 fragment (Go pre() pass-through)"
            );
            return true;
        }
        // A first IPv6 fragment: `proto` and `dst_port` were read past the Fragment header, so it
        // takes the ordinary proto switch below and matches the rule an unfragmented datagram would.
        // Note the deliberate asymmetry with IPv4: `decode6` has no more-fragments guard at all, so
        // — unlike `decode4` — upstream does not demote a fragmented first TSMP packet to `unknown`.
        // Falling through is also what refuses a first fragment whose Fragment header names
        // protocol 0: it arrives here as `proto == IPPROTO_UNKNOWN` and the shared arm below drops
        // it pre-rules, which is the same fall-through Go gets from a switch with no case for 0.
        Some(Fragment::V6(Ipv6Fragment::First { .. })) | None => {}
    }

    // Go filter `pre()`: `if q.IPProto == ipproto.Unknown { return Drop }`. A protocol number
    // upstream's decoder refused to classify never reaches the ACL, so no rule — however
    // permissive — can admit it. The check sits after the fragment arms above rather than at the
    // top of the function only because those arms use `IPPROTO_UNKNOWN` as their own "no
    // sub-protocol here" placeholder; in Go the two are distinct values (`ipproto.Fragment` is
    // 0xff) and `pre()` tests them in either order to the same effect.
    //
    // The common way to land here is an IPv6 packet whose base Next Header is Hop-by-Hop Options,
    // which *is* protocol 0: `decode6` copies it into `q.IPProto` and never looks past it.
    if proto == IPPROTO_UNKNOWN {
        tracing::trace!(?dst, "dropping unknown-proto packet (Go pre() drop)");
        return false;
    }

    if proto == IpProto::TSMP {
        tracing::trace!(?dst, "accepting TSMP inbound (bypasses ACL, Go parity)");
        return true;
    }

    // Go `runIn4`/`runIn6`, at the top of the UDP/SCTP arm and ahead of the rule match:
    //
    //     case ipproto.UDP, ipproto.SCTP:
    //         t := flowtrack.MakeTuple(q.IPProto, q.Src, q.Dst)
    //         f.state.mu.Lock()
    //         _, ok := f.state.lru.Get(t)
    //         f.state.mu.Unlock()
    //         if ok {
    //             return Accept, "cached"
    //         }
    //
    // This is the reply to a datagram `process_outbound` sent, so no ACL rule can be expected to
    // name it: our source port was ephemeral. A miss falls straight through to the rule match
    // below, which is exactly what Go does — the cache only ever admits, it never denies.
    let cached_hit = if flowtrack::is_tracked(proto) && !*flow_gen_stale {
        // Leaf-lock discipline: release `FlowGenGuard` immediately before rule matching,
        // `AclDropLog`, `SystemTime::now()`, or `tracing::info!`.
        let mut guard_opt = match flow_gen {
            Some(g) => match flows.lock_for_gen(g) {
                Some(guard) => Some(guard),
                None => {
                    *flow_gen_stale = true;
                    None
                }
            },
            None => Some(flows.lock_unconditional()),
        };
        guard_opt
            .as_mut()
            .is_some_and(|g| g.admits_inbound_at(proto, src, dst, now))
    } else {
        false
    };
    if cached_hit {
        tracing::trace!(
            ?src,
            ?dst,
            "accepting reply to a tracked outbound flow (cached)"
        );
        return true;
    }

    let info = ts_packetfilter::PacketInfo {
        ip_proto: proto,
        port: dst.port(),
        src: src.ip(),
        dst: dst.ip(),
        l4,
    };

    // Go `runIn4`/`runIn6`, `case ipproto.TCP`, ahead of the rule match:
    //
    //     // For TCP, we want to allow *outgoing* connections, which means we want to allow
    //     // return packets on those connections. To make this restriction work, we need to
    //     // allow non-SYN packets (continuation of an existing session) to arrive. This
    //     // should be okay since a new incoming session can't be initiated without first
    //     // sending a SYN.
    //     if !q.IsTCPSyn() {
    //         return Accept, "tcp non-syn"
    //     }
    //
    // The SYN-ACK answering a connection `process_outbound` opened is a non-SYN, and it lands on
    // our ephemeral source port, so no rule from control can name it. A SYN is the one segment this
    // must never admit: it is the only way to *start* an inbound session, and admitting it would
    // turn the carve-out into an open door. See `PacketInfo::is_tcp_non_syn`, which demands a
    // decoded flags byte rather than treating "no flags" as "not a SYN".
    if info.is_tcp_non_syn() {
        tracing::trace!(
            ?src,
            ?dst,
            "accepting inbound TCP non-SYN (Go 'tcp non-syn')"
        );
        return true;
    }

    // Go `runIn4`'s `case ipproto.ICMPv4` and `runIn6`'s `case ipproto.ICMPv6`, ahead of the same
    // rule match:
    //
    //     if q.IsEchoResponse() || q.IsError() {
    //         // ICMP responses are allowed.
    //         return Accept, "icmp response ok"
    //     } else if f.matches4.matchIPsOnly(q, f.srcIPHasCap) {
    //         // If any port is open to an IP, allow ICMP to it.
    //         return Accept, "icmp ok"
    //     }
    //
    // The `else if` is already in place: `ts_packetfilter::Rule` matches ICMP IPs-only, so an echo
    // *request* — and anything else that is not a response — falls through to `can_access` below
    // and is admitted only if a rule opens some port to this destination. Only the unconditional
    // arm is added here.
    if info.is_icmp_echo_response() || info.is_icmp_error() {
        tracing::trace!(
            ?src,
            ?dst,
            "accepting inbound ICMP response (Go 'icmp response ok')"
        );
        return true;
    }

    let cap_slice: &[String] = peer_caps
        .and_then(|m| m.get(&(peer_id, info.src)))
        .map_or(&[], |c| c.as_ref());
    let verdict = filter.can_access(&info, cap_slice.iter().map(String::as_str));
    tracing::trace!(?info, caps = ?cap_slice, verdict);
    verdict
}

/// The knobs [`filter_inbound_from_peer`] reads that come from this node's configuration rather
/// than from the packet in front of it — everything Go's `tstun.Wrapper` holds on itself for the
/// TSMP rejected-connection reply.
#[derive(Debug, Clone, Copy, Default)]
struct RejectConfig {
    /// Go `tstun.Wrapper.disableTSMPRejected`: when set, this node tells a peer nothing about an
    /// ACL drop, exactly as before this existed.
    disabled: bool,
    /// Go `tstun.Wrapper.PeerAPIPort`: the TCP port this node's peerAPI listens on, if it runs one.
    /// A SYN to it never produces a reject — see [`tsmp_reject_for_drop`].
    peerapi_port: Option<u16>,
}

/// Everything a filtered inbound batch produces besides the packets it keeps.
///
/// Grouped into one out-parameter because all three are appended to across a whole
/// [`DataPlane::process_inbound_from`] call, never per packet, and because every one of them is a
/// TSMP message either consumed or synthesized by the filter step.
#[derive(Debug, Default)]
struct InboundHarvest {
    /// Disco keys peers advertised (Go `packet.TSMPDiscoKeyAdvertisement`). See
    /// [`InboundResult::learned_disco_keys`].
    learned_disco_keys: Vec<(PeerId, ts_packet::tsmp::DiscoKeyAdvertisement)>,
    /// Rejected-connection messages peers sent us. See [`InboundResult::rejected_flows`].
    rejected_flows: Vec<(PeerId, ts_packet::tsmp::TailscaleRejectedHeader)>,
    /// Rejected-connection messages *this* node is sending back, already marshalled into complete
    /// IP packets, each addressed to the peer whose packet was dropped. The caller encrypts and
    /// queues them (Go `tstun.Wrapper.InjectOutbound`).
    rejects_to_send: Vec<(PeerId, PacketMut)>,
}

/// The TSMP rejected-connection message to send back for an inbound packet the filter just
/// dropped, marshalled into a complete IP packet — or `None` when this drop must stay silent.
///
/// Go `tstun.Wrapper.filterPacketInboundFromWireGuard`, the block that runs on `outcome !=
/// filter.Accept`:
///
/// ```text
/// // Tell them, via TSMP, we're dropping them due to the ACL.
/// // Their host networking stack can translate this into ICMP
/// // or whatnot as required. But notably, their GUI or tailscale CLI
/// // can show them a rejection history with reasons.
/// if p.IPVersion == 4 && p.IPProto == ipproto.TCP && p.TCPFlags&packet.TCPSyn != 0 && !t.disableTSMPRejected {
/// ```
///
/// Every clause of that guard is a refusal that has to come with the message, because each one is a
/// packet upstream stays **silent** about:
///
/// 1. **`disableTSMPRejected`** ([`RejectConfig::disabled`]) — the node-wide off switch.
/// 2. **IPv4 only.** An IPv6 packet dropped by the ACL produces nothing. Upstream's guard is
///    `p.IPVersion == 4` and the message itself is family-agnostic, so this is a deliberate
///    upstream scoping and not a limitation of the encoding.
/// 3. **TCP only, and only a segment with the SYN bit set.** A dropped UDP datagram, a dropped
///    non-SYN segment and a dropped ICMP packet are all silent: the message names a *connection*
///    being refused, and only a SYN is a connection being opened. See
///    [`ts_packetfilter::L4Header::tcp_syn_flag_set`] for why this is not `is_tcp_non_syn`'s
///    negation.
/// 4. **Never for the peerAPI port.** Go's carve-out immediately above — "Let peerapi through the
///    filter; its ACLs are handled at L7, not at the packet level" — flips an ACL-refused peerAPI
///    SYN back to `Accept` *before* this block runs, so upstream never emits a reject for one. This
///    fork has no such carve-out (its peerAPI is reachable only through the ordinary rules), so the
///    same outcome is reached by suppressing the message here rather than by admitting the packet:
///    the verdict on the packet is untouched, and, as upstream, the peer is told nothing.
///
/// The reason is [`RejectReason::SHIELDS_UP`] when the live filter has shields up (Go
/// `if t.filter.ShieldsUp() { rj.Reason = packet.RejectedDueToShieldsUp }`) and
/// [`RejectReason::ACLS`] otherwise. `maybe_broken` stays false: both reasons are terminal
/// verdicts about this node's own policy, and Go sets neither of the non-terminal reasons here.
///
/// [`RejectReason::SHIELDS_UP`]: ts_packet::tsmp::RejectReason::SHIELDS_UP
/// [`RejectReason::ACLS`]: ts_packet::tsmp::RejectReason::ACLS
fn tsmp_reject_for_drop(
    proto: IpProto,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    l4: ts_packetfilter::L4Header,
    shields_up: bool,
    cfg: RejectConfig,
) -> Option<Vec<u8>> {
    if cfg.disabled {
        return None;
    }
    // Go `p.IPVersion == 4`. `src` and `dst` come from one IP header, so testing either is testing
    // the header; both are spelled out because the marshal below refuses a mixed pair anyway.
    if !src.is_ipv4() || !dst.is_ipv4() {
        return None;
    }
    if proto != IpProto::TCP || !l4.tcp_syn_flag_set() {
        return None;
    }
    if cfg.peerapi_port == Some(dst.port()) {
        tracing::trace!(?dst, "not rejecting a peerAPI SYN (Go's peerapi carve-out)");
        return None;
    }

    let reason = if shields_up {
        ts_packet::tsmp::RejectReason::SHIELDS_UP
    } else {
        ts_packet::tsmp::RejectReason::ACLS
    };

    // Go: `IPSrc: p.Dst.Addr(), IPDst: p.Src.Addr(), Src: p.Src, Dst: p.Dst`. The IP pair is
    // reversed — the reject travels back the way the packet came — while the four-tuple keeps the
    // *rejected connection's* own direction, so the dialer can match it against the flow it opened.
    ts_packet::tsmp::TailscaleRejectedHeader {
        ip_src: dst.ip(),
        ip_dst: src.ip(),
        src,
        dst,
        // Go `Proto: p.IPProto`, which the guard above has already pinned to TCP.
        proto: IPPROTO_TCP_BYTE,
        reason,
        maybe_broken: false,
    }
    .marshal()
    .inspect_err(|e| tracing::debug!(?dst, error = %e, "not sending a TSMP reject"))
    .ok()
}

/// Apply the inbound packet filter to one peer's already-source-attributed batch of decrypted
/// packets, in place, and harvest any TSMP disco-key advertisements it carried.
///
/// This is the body of Go's `tstun.Wrapper.filterPacketInboundFromWireGuard`, in Go's order:
///
/// 1. **TSMP consumption.** Go inspects TSMP *before* running the ACL filter and returns
///    `filter.DropSilently` for the messages it consumes itself. The one consumed here is the
///    disco-key advertisement (Go `packet.TSMPDiscoKeyAdvertisement`, upstream capability version
///    144): a peer announces its disco public key right after an eligible WireGuard session comes
///    up, so the receiver learns it without waiting for a netmap update or restarting WireGuard.
///    A real Go peer sends this unprompted. The other message consumed here is the
///    **rejected-connection** message (Go `packet.TailscaleRejectedHeader`), which Go consumes in
///    `wgengine.userspaceEngine.trackOpenPreFilterIn` — also ahead of the ACL, also with
///    `filter.DropSilently`. Every *remaining* TSMP message (ping, pong, a type this fork does not
///    know) is left in the batch and falls through to step 2, which admits it — exactly as Go's
///    filter does for the TSMP types it does not consume.
/// 2. **The ACL verdict**, [`inbound_filter_verdict`] (Go `runIn4`/`runIn6`).
/// 3. **The rejected-connection reply**, on a drop: Go answers a dropped IPv4 TCP SYN by injecting
///    a `packet.TailscaleRejectedHeader` back to the peer, so the far side learns *why* its dial
///    failed instead of waiting out a TCP timeout. See [`tsmp_reject_for_drop`], which carries the
///    whole of upstream's guard — including the drops that must stay silent.
///
/// `harvest` is appended to, never cleared, so one batch can carry messages from several peers. A
/// learned key is attributed to `peer_id` — the WireGuard peer whose session
/// decrypted the packet, and whose source addresses the caller's source filter has already bound.
/// Go reaches the same peer the long way round, looking the advertisement's source IP up in the
/// netmap (`wgengine.userspaceEngine.peerForIP`). Either way a peer can only advertise a key for
/// *itself*: it cannot speak for another peer.
#[cfg(test)]
fn filter_inbound_from_peer(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    flows: &mut flowtrack::FlowCache,
    peer_id: PeerId,
    packets: &mut Vec<PacketMut>,
    reject_cfg: RejectConfig,
    harvest: &mut InboundHarvest,
) {
    filter_inbound_from_peer_with_counters(
        filter, flows, peer_id, packets, reject_cfg, harvest, None, None, None,
    );
}

/// Fast-path acceptance predicate for unfragmented IPv4/IPv6 TCP non-SYN packets.
///
/// Provably equivalent to `etherparse::SlicedPacket::from_ip` + `inbound_filter_verdict` for the
/// overwhelmingly common established TCP data/ACK case, avoiding full `etherparse` header parsing
/// on every inbound TCP segment while falling back to the full parser for SYN, fragments,
/// multicast/link-local destinations, non-TCP, or malformed frames.
#[inline]
fn fast_accept_inbound_tcp_non_syn(bytes: &[u8]) -> bool {
    const TCP_MIN_HDR_LEN: usize = 20;
    const TCP_SYN_MASK: u8 = 0x02;
    const TCP_SYN_ACK_MASK: u8 = 0x12;

    match bytes.first().map(|b| b >> 4) {
        Some(4) => {
            if bytes.len() < IP4_HEADER_LEN + TCP_MIN_HDR_LEN || bytes[9] != IPPROTO_TCP_BYTE {
                return false;
            }
            // Must be unfragmented (MF == 0 and fragment offset == 0).
            if (bytes[6] & 0x3f) != 0 || bytes[7] != 0 {
                return false;
            }
            let ihl = usize::from(bytes[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            if ihl < IP4_HEADER_LEN || total_len < ihl + TCP_MIN_HDR_LEN || total_len > bytes.len()
            {
                return false;
            }
            let tcp = &bytes[ihl..total_len];
            let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
            if tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > tcp.len() {
                return false;
            }
            // Reject SYN (SYN=1, ACK=0) to force full ACL evaluation.
            if (tcp[13] & TCP_SYN_ACK_MASK) == TCP_SYN_MASK {
                return false;
            }
            let dst = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                bytes[16], bytes[17], bytes[18], bytes[19],
            ));
            !drop_before_rules(dst)
        }
        Some(6) => {
            if bytes.len() < IP6_HEADER_LEN + TCP_MIN_HDR_LEN || bytes[6] != IPPROTO_TCP_BYTE {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
            if payload_len < TCP_MIN_HDR_LEN || IP6_HEADER_LEN + payload_len > bytes.len() {
                return false;
            }
            let tcp = &bytes[IP6_HEADER_LEN..IP6_HEADER_LEN + payload_len];
            let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
            if tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > tcp.len() {
                return false;
            }
            if (tcp[13] & TCP_SYN_ACK_MASK) == TCP_SYN_MASK {
                return false;
            }
            let Some(dst_bytes) = bytes.get(24..40).and_then(|s| s.first_chunk::<16>()) else {
                return false;
            };
            let dst = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*dst_bytes));
            !drop_before_rules(dst)
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn filter_inbound_from_peer_with_counters(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    flows: &mut flowtrack::FlowCache,
    peer_id: PeerId,
    packets: &mut Vec<PacketMut>,
    reject_cfg: RejectConfig,
    harvest: &mut InboundHarvest,
    acl_drops: Option<&AtomicU64>,
    last_acl_drop_log_ms: Option<&AtomicU64>,
    acl_drop_log: Option<&AclDropLog>,
) {
    filter_inbound_from_peer_with_caps(
        filter,
        flows,
        None,
        peer_id,
        packets,
        reject_cfg,
        harvest,
        acl_drops,
        last_acl_drop_log_ms,
        acl_drop_log,
        Instant::now(),
    );
}

#[allow(clippy::too_many_arguments)]
fn filter_inbound_from_peer_with_caps(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    flows: &flowtrack::FlowCache,
    peer_caps: Option<&PeerCapsMap>,
    peer_id: PeerId,
    packets: &mut Vec<PacketMut>,
    reject_cfg: RejectConfig,
    harvest: &mut InboundHarvest,
    acl_drops: Option<&AtomicU64>,
    last_acl_drop_log_ms: Option<&AtomicU64>,
    acl_drop_log: Option<&AclDropLog>,
    now: Instant,
) {
    filter_inbound_from_peer_with_caps_at_gen(
        filter,
        flows,
        None,
        peer_caps,
        peer_id,
        packets,
        reject_cfg,
        harvest,
        acl_drops,
        last_acl_drop_log_ms,
        acl_drop_log,
        now,
    );
}

#[inline]
fn zeroize_retain_packets(
    packets: &mut Vec<PacketMut>,
    mut keep: impl FnMut(&PacketMut) -> bool,
) {
    let mut write = 0usize;
    for read in 0..packets.len() {
        if keep(&packets[read]) {
            if write != read {
                packets.swap(write, read);
            }
            write += 1;
        }
    }
    ts_packet::pool::zeroize_and_recycle_tail(packets, write);
}

#[allow(clippy::too_many_arguments)]
fn filter_inbound_from_peer_with_caps_at_gen(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    flows: &flowtrack::FlowCache,
    flow_gen: Option<u64>,
    peer_caps: Option<&PeerCapsMap>,
    peer_id: PeerId,
    packets: &mut Vec<PacketMut>,
    reject_cfg: RejectConfig,
    harvest: &mut InboundHarvest,
    acl_drops: Option<&AtomicU64>,
    last_acl_drop_log_ms: Option<&AtomicU64>,
    acl_drop_log: Option<&AclDropLog>,
    now: Instant,
) {
    let mut flow_gen_stale = false;
    zeroize_retain_packets(packets, |packet| {
        let bytes = packet.as_ref();
        if !filter.is_lockdown() && fast_accept_inbound_tcp_non_syn(bytes) {
            return true;
        }
        let Ok(pkt) = etherparse::SlicedPacket::from_ip(bytes) else {
            tracing::trace!("does not look like ip packet");
            return false;
        };

        // Go's `sub` in `decode4`/`decode6`: the packet from the sub-protocol's header onwards
        // (`b[q.subofs:]`, the bytes after the IPv4 header or after the IPv6 base header and any
        // extension headers). Taken here because the classification below consumes `pkt.net`; only
        // the SCTP arm of `dst_port` reads it, for the ports etherparse does not parse itself.
        let sub = match &pkt.net {
            Some(etherparse::NetSlice::Ipv4(ipv4)) => ipv4.payload().payload,
            Some(etherparse::NetSlice::Ipv6(ipv6)) => ipv6.payload().payload,
            _ => &[][..],
        };

        let (proto, src, dst, frag) = match pkt.net {
            Some(etherparse::NetSlice::Ipv4(ipv4)) => {
                // IPv4 fragment state (Go `net/packet.decode4` reads `b[6:8]`): a
                // non-first fragment carries no L4 header, so etherparse leaves
                // `transport == None` and the port would read as 0 below — which a normal
                // ACL rule never admits. Without classifying the fragment that silently
                // drops valid later fragments Go *accepts* (breaking large/fragmented
                // inbound traffic on the 1280-MTU overlay). Capture the offset (in 8-byte
                // blocks) + the more-fragments bit so the verdict can mirror Go's
                // `decode4`/`pre()` fragment handling.
                let hdr = ipv4.header();
                (
                    IpProto::new(ipv4.payload().ip_number.0 as _),
                    hdr.source_addr().into(),
                    hdr.destination_addr().into(),
                    Some(Fragment::V4(Ipv4Fragment {
                        offset_blocks: hdr.fragments_offset().value(),
                        more_fragments: hdr.more_fragments(),
                    })),
                )
            }
            Some(etherparse::NetSlice::Ipv6(ipv6)) => {
                let hdr = ipv6.header();
                // Go `decode6` reads the protocol out of the base header and only the base
                // header (`q.IPProto = ipproto.Proto(b[6])`). `next_header()` is that byte.
                // Its one remapping is `decode6`'s switch arm `case ipproto.Fragment:
                // q.IPProto = unknown` — Go's internal later-fragment sentinel has no business
                // being on the wire, and `decode6_first_fragment` already refuses it in the
                // other place it can appear.
                let base_proto = match IpProto::new(i64::from(hdr.next_header().0)) {
                    IPPROTO_FRAGMENT_SENTINEL => IPPROTO_UNKNOWN,
                    other => other,
                };
                // IPv6 fragmentation is carried in a Fragment extension header, not the
                // base header. Go `decode6` parses that header — and *only* when it is the
                // base header's immediate Next Header. `next_header()` is exactly that
                // immediate byte, so testing it here reproduces upstream's scoping. Only
                // reachable under the opt-in `Config::enable_ipv6`; the tailnet is IPv4-only
                // by default.
                //
                // A Fragment header reached through a *chained* hop-by-hop / routing /
                // destination-options / AH header is outside that scope, and fails closed
                // rather than falling through to the ACL as a fragment Go never classified.
                // See `fragment_header_is_chained`.
                let frag = if hdr.next_header().0 == IP6_FRAG_HEADER {
                    if has_nested_frag_after_leading(bytes) {
                        Some(Ipv6Fragment::Unknown)
                    } else {
                        Some(decode6_fragment(bytes))
                    }
                } else if fragment_header_is_chained(&ipv6) {
                    Some(Ipv6Fragment::Unknown)
                } else {
                    None
                };
                let proto = match frag {
                    // Go `q.IPProto = nextHdr`: the first fragment's real sub-protocol, read
                    // past the 8-byte Fragment header.
                    Some(Ipv6Fragment::First { proto, .. }) => proto,
                    // A later or malformed fragment has no sub-protocol at all (Go's
                    // `ipproto.Fragment` / `unknown`); the verdict decides on the
                    // classification alone and never consults this.
                    Some(Ipv6Fragment::Later | Ipv6Fragment::Unknown) => IPPROTO_UNKNOWN,
                    // Go `decode6`: `q.IPProto = ipproto.Proto(b[6])` — the **base** header's
                    // Next Header byte, and nothing after that line resolves it any further.
                    // `decode6` steps over exactly one header, the leading Fragment header
                    // handled above; every other extension header is left unparsed, so the
                    // protocol Go matches on is the extension header's own number. Reading
                    // `ipv6.payload().ip_number` instead would take etherparse's walk *through*
                    // the whole chain to the real transport number, which is a different packet
                    // than the one upstream filters: a chain that leads with Hop-by-Hop (0) is
                    // `ipproto.Unknown` and `pre()` drops it, and one that leads with Routing
                    // (43) or Destination Options (60) reaches the ACL as protocol 43/60 —
                    // never matched against a TCP or UDP rule, and admitted only by an
                    // all-ports rule naming that protocol (Go `matchProtoAndIPsOnlyIfAllPorts`).
                    None => base_proto,
                };
                (
                    proto,
                    hdr.source_addr().into(),
                    hdr.destination_addr().into(),
                    frag.map(Fragment::V6),
                )
            }
            _ => {
                // A packet that parsed as IP but is neither IPv4 nor IPv6 (e.g. a
                // future/odd `NetSlice` shape). These bytes are attacker-controlled
                // post-decrypt, so fail closed — drop it — rather than `unreachable!`,
                // which would panic the single-threaded dataplane on a crafted packet.
                // Go's filter `pre()` likewise returns Drop/"not-ip" here, never panics.
                tracing::trace!("parsed packet is neither IPv4 nor IPv6; dropping");
                return false;
            }
        };

        // Go `decode4`, `if fragOfs == 0`: a *first* IPv4 fragment carries the whole transport
        // header, and Go parses it exactly as it parses an unfragmented packet's — ports, TCP flags
        // and all. etherparse refuses to descend into a fragmenting payload and leaves
        // `pkt.transport` empty, so those bytes have to be read out of `sub` the way Go reads them.
        //
        // Without this a fragmented inbound datagram reaches the ACL as port 0 and misses the
        // reverse-flow cache, while its *later* fragments — accepted on their offset alone, as Go
        // accepts them — arrive and can never be reassembled. `process_outbound` already reads a
        // first fragment's ports this way (see `outbound_udp_or_sctp_flow`), so the flow this node
        // opened was recorded and only the reply's head fragment was thrown away.
        //
        // Scoped to a fragmented first fragment (MF set, offset 0), which is exactly the shape
        // etherparse withholds the transport header for; an unfragmented packet keeps the
        // etherparse-parsed header it has always had.
        let v4_first_frag = match frag {
            Some(Fragment::V4(v4)) if v4.more_fragments && v4.offset_blocks == 0 => {
                let Some(decoded) = decode4_first_fragment(proto, sub) else {
                    // Go's `q.IPProto = unknown`, dropped by `pre()` before any rule is consulted:
                    // a first fragment too short to hold the transport header it claims, or one
                    // carrying Go's internal later-fragment sentinel as its protocol number.
                    tracing::trace!(
                        ?dst,
                        "dropping first IPv4 fragment Go decodes as unknown (fragment confusion)"
                    );
                    return false;
                };
                Some(decoded)
            }
            _ => None,
        };

        // The rest of what Go's `packet.Parsed` holds about the L4 header — `q.TCPFlags`, and the
        // ICMP type/code its `IsEchoResponse`/`IsError` read — for the reply carve-outs
        // `inbound_filter_verdict` applies ahead of the rules. Taken before the port match below,
        // which consumes `pkt.transport`.
        //
        // Every arm is guarded on `proto`, the number the *base* IP header declared. That is what
        // Go's `runIn4`/`runIn6` switch on, and it is load-bearing here: etherparse walks an IPv6
        // extension-header chain through to the real transport, so a packet leading with a Routing
        // (43) or Destination Options (60) header can hand us a `TransportSlice::Tcp` for a
        // protocol upstream never treats as TCP. Without the guard, burying a non-SYN segment under
        // an extension header would be enough to skip the rules entirely.
        let l4 = match frag {
            // Go `decode6` parses a first fragment's real sub-protocol header past the Fragment
            // extension header, TCP flags and ICMPv6 type included.
            Some(Fragment::V6(Ipv6Fragment::First { l4, .. })) => l4,
            // A later or malformed fragment has no L4 header to read at all, and the verdict
            // decides on the classification alone.
            Some(Fragment::V6(Ipv6Fragment::Later | Ipv6Fragment::Unknown)) => {
                ts_packetfilter::L4Header::Unknown
            }
            // Any IPv4 packet, and any IPv6 packet with no Fragment header.
            //
            // A *first* IPv4 fragment has no transport slice — etherparse will not descend into a
            // fragmenting payload — so its header comes from the Go-shaped decode above instead,
            // and the reply carve-outs see the same TCP flags or ICMP type they would see on the
            // unfragmented datagram.
            Some(Fragment::V4(_)) | None => match v4_first_frag {
                Some((_, _, l4)) => l4,
                None => match &pkt.transport {
                    // Go `decode4`/`decode6`: `q.TCPFlags = TCPFlag(sub[13])`. `TcpSlice::from_slice`
                    // has already bounds-checked a 20-byte header, so the `None` is unreachable — but
                    // it is spelled out rather than indexed, because these bytes are attacker
                    // controlled post-decrypt and `L4Header::Unknown` fails closed where a panic would
                    // take down the dataplane.
                    Some(etherparse::TransportSlice::Tcp(tcp)) if proto == IpProto::TCP => {
                        match tcp.header_slice().get(13) {
                            Some(&flags) => ts_packetfilter::L4Header::Tcp { flags },
                            None => ts_packetfilter::L4Header::Unknown,
                        }
                    }
                    // Go's `IsEchoResponse`/`IsError` read `q.b[q.subofs]` and `q.b[q.subofs+1]` behind
                    // `len(q.b) >= q.subofs+8`; etherparse's ICMP slices refuse anything shorter than
                    // those same 8 bytes, so reaching this arm at all satisfies upstream's guard.
                    Some(etherparse::TransportSlice::Icmpv4(icmp)) if proto == IpProto::ICMP => {
                        ts_packetfilter::L4Header::Icmp {
                            icmp_type: icmp.type_u8(),
                            icmp_code: icmp.code_u8(),
                        }
                    }
                    Some(etherparse::TransportSlice::Icmpv6(icmp)) if proto == IpProto::ICMPV6 => {
                        ts_packetfilter::L4Header::Icmp {
                            icmp_type: icmp.type_u8(),
                            icmp_code: icmp.code_u8(),
                        }
                    }
                    _ => ts_packetfilter::L4Header::Unknown,
                },
            },
        };

        // Go `decode6` reads a *first* IPv6 fragment's transport ports past the Fragment
        // extension header, so a fragmented datagram matches the same rule as an
        // unfragmented one. etherparse deliberately refuses to descend into a fragmenting
        // payload and leaves `transport == None`, so that port comes from the
        // classification above instead.
        let (src_port, dst_port) = match frag {
            Some(Fragment::V6(Ipv6Fragment::First {
                src_port, dst_port, ..
            })) => (src_port, dst_port),
            // Go reads a destination port in exactly three arms of `decode4`/`decode6` — TCP,
            // UDP and SCTP — and which arm runs is decided by the protocol number the *base*
            // header declared, not by what a header walk can reach. So an IPv6 packet that
            // leads with an extension header takes the switch's `default` (in `decode6`, no
            // arm at all) and keeps port 0 even though a transport header does sit further
            // down its chain. Reading that buried port here is what let a chained packet be
            // matched against a port-scoped TCP/UDP rule it is not upstream's to match.
            _ if !proto.is_port_ful() => (0, 0),
            // A later IPv4 fragment carries no transport header at all: Go `decode4` leaves both
            // ports 0 and classifies it `ipproto.Fragment`, and the verdict below decides on the
            // offset alone. `sub` is continued payload here, not a header, so the SCTP arm must
            // not read it — that would invent a port, and would drop a short later fragment Go
            // passes through.
            Some(Fragment::V4(v4)) if v4.offset_blocks > 0 => (0, 0),
            // SCTP. etherparse's `TransportSlice` parses ICMPv4, ICMPv6, TCP and UDP and nothing
            // else, so `pkt.transport` is `None` for SCTP and the arm below would report port 0
            // for every SCTP packet on the wire — a match Go never makes. Go has an SCTP arm in
            // both `decode4` and `decode6` that reads `sub[2:4]`, so read it there too, from the
            // same bytes Go calls `sub`. (An IPv6 *first fragment* carrying SCTP is already
            // handled by the first arm, out of `decode6_first_fragment`'s own SCTP arm.)
            _ if proto == IpProto::SCTP => {
                let Some(ports) = sctp_ports(sub) else {
                    // Go's `q.IPProto = unknown` for a header too short to hold the ports, which
                    // `pre()` drops before any rule is consulted. Falling back to port 0 instead
                    // would hand the packet to an all-ports SCTP rule.
                    tracing::trace!(?dst, "dropping SCTP packet shorter than its own header");
                    return false;
                };
                ports
            }
            // A *first* IPv4 fragment carrying TCP or UDP: Go's `fragOfs == 0` arms read its ports
            // like any other packet's, and etherparse cannot, because it hands over no transport
            // slice for a fragmenting payload. Without this the ACL sees port 0 and the
            // reverse-flow cache is asked about a flow nobody opened.
            _ => match (v4_first_frag, pkt.transport) {
                (Some((src_port, dst_port, _)), _) => (src_port, dst_port),
                (None, Some(etherparse::TransportSlice::Udp(udp))) => {
                    (udp.source_port(), udp.destination_port())
                }
                (None, Some(etherparse::TransportSlice::Tcp(tcp))) => {
                    (tcp.source_port(), tcp.destination_port())
                }
                _ => (0, 0),
            },
        };

        // TSMP disco-key advertisement (Go `packet.TSMPDiscoKeyAdvertisement`,
        // upstream capability version 144). Go handles TSMP in
        // `tstun.filterPacketInboundFromWireGuard` *before* the ACL filter runs, and
        // returns `filter.DropSilently` for an advertisement: it is an inter-node
        // control message consumed here, never delivered to the local stack. Mirror
        // both the position (after source attribution, before the ACL) and the drop.
        //
        if proto == IpProto::TSMP
            && let Some(advert) = ts_packet::tsmp::DiscoKeyAdvertisement::parse(bytes)
        {
            if filter.is_lockdown() {
                return false;
            }
            if advert.key_is_zero() {
                // Go publishes only `if !discoKeyAdvert.Key.IsZero()`. Still a
                // well-formed advertisement, so it is still dropped.
                tracing::debug!(
                    ?peer_id,
                    "TSMP disco-key advertisement carried the zero key; ignoring"
                );
            } else {
                tracing::debug!(?peer_id, %src, "learned peer disco key over TSMP");
                harvest.learned_disco_keys.push((peer_id, advert));
            }
            return false;
        }

        // TSMP rejected-connection message (Go `packet.TailscaleRejectedHeader`): a peer telling us
        // it refused a connection *we* opened, and why. Go consumes it in
        // `wgengine.userspaceEngine.trackOpenPreFilterIn`, a pre-filter hook that runs ahead of the
        // ACL and returns `filter.DropSilently` for all but one reason — the message is an
        // inter-node control message addressed to the engine, never traffic for the local stack.
        // Consumed in the same position and dropped the same way here; without this it reaches
        // `smoltcp` as an IP-proto-99 datagram it has no handler for.
        //
        // Narrower than Go's hook, which drops *every* TSMP packet it sees: only a well-formed
        // rejected-connection message is consumed here, so the TSMP types this fork does not
        // implement keep the unconditional accept `inbound_filter_verdict` has always given them.
        if proto == IpProto::TSMP
            && let Some(reject) = ts_packet::tsmp::TailscaleRejectedHeader::parse(bytes)
        {
            if filter.is_lockdown() {
                return false;
            }
            // Go `wgengine/pendopen.go`:
            //     e.logf("open-conn-track: flow %v %v > %v rejected due to %v", ...)
            // Go looks the flow up in its pending-open table first and logs only for a flow it was
            // actually waiting on (or, on `MaybeBroken`, marks that flow problematic instead of
            // removing it). This fork keeps no pending-open table, so the message is logged
            // unconditionally and handed to the caller with `MaybeBroken` intact, for the embedder
            // to match against whatever it has open.
            //
            // `debug!`, not the `info!` Go's `logf` amounts to, precisely *because* the
            // pending-open lookup is missing: Go's log volume is bounded by the flows this node
            // opened, and an unconditional log's is bounded only by what a peer chooses to send.
            // Every field below is peer-supplied, and reaching here needs nothing but a WireGuard
            // session and a well-formed TSMP body — no pending-flow match, no rate limit — so at
            // `info!` any authenticated peer can drive an operator's default-level log as fast as
            // the link allows and bury real events under it. The same reasoning already puts the
            // sibling TSMP branches (the disco-key advertisement above, the reject *send* below)
            // at `debug!`. Nothing is lost: `rejected_flows` still carries the whole record, and
            // the embedder is the layer that *can* do Go's match, so it is the layer that gets to
            // decide a rejection is worth an `info!`.
            tracing::debug!(
                ?peer_id,
                maybe_broken = reject.maybe_broken,
                "open-conn-track: flow {} {} > {} rejected due to {}",
                reject.proto,
                reject.src,
                reject.dst,
                reject.reason,
            );
            harvest.rejected_flows.push((peer_id, reject));

            // Go, after the log and the notify, and the reason this branch is a `switch` upstream
            // rather than a bare `res = filter.DropSilently`:
            //
            //     switch rh.Reason {
            //     case packet.RejectedDueToUnknownAppConnectorTransitIP:
            //         // Keep res = filter.Accept, don't drop this packet because it will
            //         // be used later for further communication between app connector
            //         // and client.
            //     default:
            //         res = filter.DropSilently
            //     }
            //
            // `'T'` is the one reason that is not a post-mortem. Every other reason reports a
            // verdict already reached — the flow is over and the message exists only so the dialer
            // can say why — but an app connector sends `'T'` when it has no real-IP mapping for the
            // transit IP the client used, and the exchange that re-establishes that binding
            // continues *through this packet*. Eating it here would be eating one side of a live
            // conversation, so it falls through to the ordinary proto-switch below, whose
            // unconditional TSMP accept (Go filter `runIn4`/`runIn6`: `case ipproto.TSMP: return
            // Accept, "tsmp ok"`) is what upstream's `filter.Accept` runs into next.
            //
            // This fork implements no app connector and so never *sends* `'T'`; what matters is
            // that it is always the dialing client, so a real Go app connector on the tailnet can
            // send it one, and swallowing it is a divergence a peer can observe. The record still
            // reaches the embedder on `rejected_flows` either way — the fall-through only adds the
            // packet itself, which is what a future consumer would need.
            if reject.reason != ts_packet::tsmp::RejectReason::UNKNOWN_APP_CONNECTOR_TRANSIT_IP {
                return false;
            }
        }

        // The inbound proto-switch (Go `runIn4`/`runIn6`): Go `pre()` multicast/link-local
        // drops, then the fragment classification (Go `decode4` + `pre()`), then
        // unconditional TSMP accept, then the control-derived ACL. The caller's source
        // attribution and `or_in.route` bound this to attributable peers and local
        // destinations (Go's `local4`/`local6` precondition).
        let src = std::net::SocketAddr::new(src, src_port);
        let dst = std::net::SocketAddr::new(dst, dst_port);

        let verdict = inbound_filter_verdict_with_flow_guard(
            filter,
            flows,
            flow_gen,
            &mut flow_gen_stale,
            peer_caps,
            peer_id,
            proto,
            src,
            dst,
            l4,
            frag,
            now,
        );

        // Go, on any non-`Accept` outcome: "Tell them, via TSMP, we're dropping them due to the
        // ACL. Their host networking stack can translate this into ICMP or whatnot as required. But
        // notably, their GUI or tailscale CLI can show them a rejection history with reasons."
        // Almost every drop stays silent — see `tsmp_reject_for_drop` for the guard, and for the
        // one shape (a peerAPI SYN) upstream silences by admitting rather than by suppressing.
        if !verdict {
            let total = acl_drops.map_or(0, |counter| counter.fetch_add(1, Ordering::Relaxed) + 1);
            let now_ms = (acl_drop_log.is_some() || last_acl_drop_log_ms.is_some()).then(|| {
                u64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis()),
                )
                .unwrap_or(u64::MAX)
            });
            if let (Some(log), Some(ts_ms)) = (acl_drop_log, now_ms) {
                let proto_u8 = u8::try_from(i64::from(proto)).unwrap_or(255);
                log.record(ts_ms, peer_id, src, dst, proto_u8, filter.shields_up());
            }
            if let (Some(last_log), Some(ts_ms)) = (last_acl_drop_log_ms, now_ms) {
                let prev = last_log.load(Ordering::Relaxed);
                if ts_ms.saturating_sub(prev) >= 1000
                    && last_log
                        .compare_exchange(prev, ts_ms, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    tracing::info!(
                        ?peer_id,
                        %src,
                        %dst,
                        ?proto,
                        total_acl_drops = total,
                        "acl_drop: inbound packet blocked by ACL"
                    );
                }
            }
            if !filter.is_lockdown()
                && let Some(reject) =
                    tsmp_reject_for_drop(proto, src, dst, l4, filter.shields_up(), reject_cfg)
            {
                tracing::debug!(
                    ?peer_id,
                    ?src,
                    ?dst,
                    "sending a TSMP reject for a dropped SYN"
                );
                harvest.rejects_to_send.push((peer_id, reject.into()));
            }
        }

        verdict
    });
}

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
        }
        Some(6) => {
            if b.len() < IP6_HEADER_LEN
                || !matches!(b[6], IPPROTO_UDP_BYTE | IPPROTO_SCTP_BYTE | IP6_FRAG_HEADER)
            {
                return None;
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
        DataplaneSnap {
            or_out: self.or_out.clone(),
            ur_out: Arc::new(self.ur_out.clone()),
            fallback_ur_out: Arc::new(self.fallback_ur_out.clone()),
            src_filter_in: Arc::clone(&self.src_filter_in),
            src_filter_out: self.src_filter_out.clone(),
            or_in: self.or_in.clone(),
            packet_filter: Arc::clone(&self.packet_filter),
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

        // Lazily sample `Instant::now()` only when an outbound UDP/SCTP packet actually needs
        // reverse-flow tracking; pure TCP/ICMP batches skip the clock call completely.
        let mut flow_now: Option<Instant> = None;
        for p in packets.iter() {
            if let Some((proto, src, dst)) = outbound_udp_or_sctp_flow(p.as_ref()) {
                let ts = *flow_now.get_or_insert_with(Instant::now);
                let is_self_origin = if !self.local_flow_self_addrs.is_empty() {
                    self.local_flow_self_addrs.contains(&src.ip())
                } else {
                    self.disco_advertisement
                        .as_ref()
                        .is_some_and(|adv| adv.self_addrs.contains(&src.ip()))
                };
                self.flows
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
                    .map(|(p, src, lip)| (PeerId(p.0), src, lip))
                    .collect(),
            )
        } else if let Some((p, src, lip)) = single_auth_peer {
            InlineAuthUdpPeers::One((PeerId(p.0), src, lip))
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

                    let mut cached_src: Option<(std::net::IpAddr, bool)> = None;
                    zeroize_retain_packets(&mut packets, |packet| {
                    let Some(src) = packet.get_src_addr() else {
                        tracing::trace!("does not look like ip packet");
                        return false;
                    };
                    if let Some((last_ip, last_ok)) = cached_src
                        && last_ip == src
                    {
                        return last_ok;
                    }
                    let verdict = self.src_filter_in.lookup(src) == Some(&Some(PeerId(peer_id.0)));
                    if !verdict {
                        tracing::trace!(remote_ip = %src, "source IP rejected by src_filter_in");
                    }
                    cached_src = Some((src, verdict));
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
    /// Peers and verified direct-UDP source addresses for which at least one
    /// unauthenticated-underlay (UDP) WireGuard packet verified AEAD in this batch (used to
    /// confirm silent-disco path trust post-AEAD).
    pub authenticated_udp_peers: Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>)>,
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
    One((PeerId, core::net::SocketAddr, Option<core::net::IpAddr>)),
    Many(Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>)>),
}

impl InlineAuthUdpPeers {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>)] {
        match self {
            Self::Empty => &[],
            Self::One(item) => core::slice::from_ref(item),
            Self::Many(v) => v.as_slice(),
        }
    }

    fn into_vec(self) -> Vec<(PeerId, core::net::SocketAddr, Option<core::net::IpAddr>)> {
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
        for p in packets.iter() {
            if let Some((proto, src, dst)) = outbound_udp_or_sctp_flow(p.as_ref()) {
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
        HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
        Option<DeferredInboundTsmp>,
    ) {
        let authenticated_udp_peers = if authenticated_origin {
            InlineAuthUdpPeers::Empty
        } else if !authenticated_peers.is_empty() {
            InlineAuthUdpPeers::Many(
                authenticated_peers
                    .into_iter()
                    .map(|(p, src, lip)| (PeerId(p.0), src, lip))
                    .collect(),
            )
        } else if let Some((p, src, lip)) = single_auth_peer {
            InlineAuthUdpPeers::One((PeerId(p.0), src, lip))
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
                let mut cached_src: Option<(std::net::IpAddr, bool)> = None;
                zeroize_retain_packets(&mut packets, |packet| {
                    let Some(src) = packet.get_src_addr() else {
                        return false;
                    };
                    if let Some((last_ip, last_ok)) = cached_src
                        && last_ip == src
                    {
                        return last_ok;
                    }
                    let verdict = self.src_filter_in.lookup(src) == Some(&Some(PeerId(peer_id.0)));
                    cached_src = Some((src, verdict));
                    verdict
                });

                let peer_id = PeerId(peer_id.0);
                filter_inbound_from_peer_with_caps_at_gen(
                    self.packet_filter.as_ref(),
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
            && !self.packet_filter.is_lockdown()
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

        (
            FastInboundResult {
                to_local,
                to_peers: FastUnderlayOut::Empty,
                learned_disco_keys: harvest.learned_disco_keys,
                rejected_flows: harvest.rejected_flows,
                handshake_responded_peers,
                authenticated_udp_peers,
            },
            to_peers,
            deferred,
        )
    }

    pub(crate) fn route_inbound_underlay_replies(
        &self,
        to_peers: HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
    ) -> FastUnderlayOut {
        if to_peers.is_empty() {
            return FastUnderlayOut::Empty;
        }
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
    }
}

impl DataPlane {
    pub(crate) fn seal_deferred_inbound_tsmp(
        &mut self,
        deferred: DeferredInboundTsmp,
        to_peers: &mut HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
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
                for (peer, packets) in sealed {
                    to_peers.entry(peer).or_default().extend(packets);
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
                let queued = to_peers.entry(peer).or_default();
                packets.append(queued);
                *queued = packets;
            }
        }
    }
}

#[cfg(test)]
mod tests;
