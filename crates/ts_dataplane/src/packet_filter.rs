//! Inbound/outbound packet classification, IPv4/IPv6 RFC 1858 fragment rules, and ACL filter execution.

use super::*;

/// The single link-local destination Go's filter `pre()` exempts from the link-local drop: the
/// cloud-metadata address `169.254.169.254` (Go `isAllowedLinkLocal`).
pub(super) const ALLOWED_LINK_LOCAL_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(169, 254, 169, 254);

/// Returns `true` if `dst` must be dropped before consulting ACL rules (Go `filter.pre()`):
/// drops multicast and link-local unicast except `169.254.169.254` (no v4-in-v6 unmapping).
pub(super) fn drop_before_rules(dst: std::net::IpAddr) -> bool {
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
pub(super) struct Ipv4Fragment {
    /// Fragment offset in 8-byte blocks (the 13-bit IPv4 field), 0 for the first/only fragment.
    pub(super) offset_blocks: u16,
    /// The "more fragments" (MF) flag.
    pub(super) more_fragments: bool,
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
pub(super) const MIN_FRAG_BLKS: u16 = (60 + 20) / 8;

/// Minimum IPv4 base header length (Go `net/packet.ip4HeaderLength`). A buffer shorter than this
/// is not a decodable IPv4 packet at all (Go `decode4` returns `unknown`).
pub(super) const IP4_HEADER_LEN: usize = 20;

/// Fixed IPv6 base header length (Go `net/packet.ip6HeaderLength`).
pub(super) const IP6_HEADER_LEN: usize = 40;

/// IANA protocol number of the IPv6 Fragment extension header, "IPv6-Frag" (Go
/// `net/packet.ip6FragHeader`). It appears as the **base** header's Next Header on a
/// source-fragmented IPv6 packet, and is distinct from Go's internal `ipproto.Fragment` sentinel
/// (0xff), which marks a non-first fragment whose sub-protocol header is not present.
pub(super) const IP6_FRAG_HEADER: u8 = 44;

/// Go's `ipproto.Unknown` (0). Go's decoders assign it to every packet they refuse to classify, and
/// filter `pre()` drops it — `if q.IPProto == ipproto.Unknown { return Drop }` — before the ACL can
/// see the packet. It is also the real IANA number of the IPv6 Hop-by-Hop Options extension header,
/// which is why an IPv6 packet that leads with Hop-by-Hop is dropped by upstream: `decode6` reads
/// the base header's Next Header byte straight into `q.IPProto`, and 0 *is* "unknown".
pub(super) const IPPROTO_UNKNOWN: IpProto = IpProto::new(0);

/// TCP's IP protocol number as a single byte, for the one place it is written onto the wire rather
/// than matched against: the `Proto` field of a TSMP rejected-connection message, which is a byte
/// (Go `ipproto.Proto`) where this fork's [`IpProto`] is `i64`-wide.
pub(super) const IPPROTO_TCP_BYTE: u8 = 6;

/// Go's internal `ipproto.Fragment` sentinel (0xff), which `decode6Fragment` assigns to a later
/// fragment. Seeing it as a real Next Header on the wire is suspicious, so Go's `decode6` switch
/// maps it back to [`IPPROTO_UNKNOWN`] (`case ipproto.Fragment: q.IPProto = unknown`) — whether it
/// arrived as the base header's Next Header or as a Fragment header's.
pub(super) const IPPROTO_FRAGMENT_SENTINEL: IpProto = IpProto::new(0xff);

/// Length of the IPv6 Fragment extension header (Go `net/packet.ip6FragHeaderLength`): Next Header,
/// Reserved, a 13-bit Fragment Offset in 8-byte blocks plus two reserved bits and the
/// More-Fragments flag, then a 32-bit Identification.
pub(super) const IP6_FRAG_HEADER_LEN: usize = 8;

/// Length of the SCTP common header (Go `net/packet.sctpHeaderLength`): source port, destination
/// port, verification tag, checksum. Go's `decode4`/`decode6` refuse an SCTP packet shorter than
/// this rather than guess at its ports.
pub(super) const SCTP_HEADER_LEN: usize = 12;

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
pub(super) enum Ipv6Fragment {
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
pub(super) fn decode6_fragment(b: &[u8]) -> Ipv6Fragment {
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
pub(super) fn decode6_first_fragment(proto: IpProto, sub: &[u8]) -> Ipv6Fragment {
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
pub(super) fn decode4_first_fragment(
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
pub(super) fn sctp_ports(sub: &[u8]) -> Option<(u16, u16)> {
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
pub(super) fn fragment_header_is_chained(ipv6: &etherparse::Ipv6Slice<'_>) -> bool {
    ipv6.extensions()
        .clone()
        .into_iter()
        .any(|ext| matches!(ext, etherparse::Ipv6ExtensionSlice::Fragment(_)))
}

/// Returns `true` when an offset-0 IPv6 Fragment chains into another Fragment or exceeds 8 ext
/// headers (or truncates a recognized ext header inside payload length) — fail closed (`[L-07]`).
pub(super) fn has_nested_frag_after_leading(b: &[u8]) -> bool {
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
pub(super) enum Fragment {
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
pub(super) fn inbound_filter_verdict(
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
pub(super) fn inbound_filter_verdict_with_caps(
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
pub(super) fn inbound_filter_verdict_with_flow_guard(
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
    if filter.blocks_transit_dst(dst.ip()) {
        tracing::trace!(
            ?dst,
            "dropping inbound transit packet blocked by exit-node host-LAN filter"
        );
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
pub(super) struct RejectConfig {
    /// Go `tstun.Wrapper.disableTSMPRejected`: when set, this node tells a peer nothing about an
    /// ACL drop, exactly as before this existed.
    pub(super) disabled: bool,
    /// Go `tstun.Wrapper.PeerAPIPort`: the TCP port this node's peerAPI listens on, if it runs one.
    /// A SYN to it never produces a reject — see [`tsmp_reject_for_drop`].
    pub(super) peerapi_port: Option<u16>,
}

/// Everything a filtered inbound batch produces besides the packets it keeps.
///
/// Grouped into one out-parameter because all three are appended to across a whole
/// [`DataPlane::process_inbound_from`] call, never per packet, and because every one of them is a
/// TSMP message either consumed or synthesized by the filter step.
#[derive(Debug, Default)]
pub(super) struct InboundHarvest {
    /// Disco keys peers advertised (Go `packet.TSMPDiscoKeyAdvertisement`). See
    /// [`InboundResult::learned_disco_keys`].
    pub(super) learned_disco_keys: Vec<(PeerId, ts_packet::tsmp::DiscoKeyAdvertisement)>,
    /// Rejected-connection messages peers sent us. See [`InboundResult::rejected_flows`].
    pub(super) rejected_flows: Vec<(PeerId, ts_packet::tsmp::TailscaleRejectedHeader)>,
    /// Rejected-connection messages *this* node is sending back, already marshalled into complete
    /// IP packets, each addressed to the peer whose packet was dropped. The caller encrypts and
    /// queues them (Go `tstun.Wrapper.InjectOutbound`).
    pub(super) rejects_to_send: Vec<(PeerId, PacketMut)>,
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
pub(super) fn tsmp_reject_for_drop(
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
pub(super) fn filter_inbound_from_peer(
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

/// Fast-path destination extraction for unfragmented IPv4/IPv6 TCP non-SYN packets.
///
/// Returns `Some(dst)` when the packet qualifies for the pre-rule TCP non-SYN carve-out (modulo
/// `filter.blocks_transit_dst(dst)`), avoiding full `etherparse` header parsing on every inbound
/// established TCP segment while falling back to the full parser for SYN, fragments,
/// multicast/link-local destinations, non-TCP, or malformed frames.
#[inline]
pub(super) fn fast_inbound_tcp_non_syn_dst(bytes: &[u8]) -> Option<std::net::IpAddr> {
    const TCP_MIN_HDR_LEN: usize = 20;
    const TCP_SYN_MASK: u8 = 0x02;
    const TCP_SYN_ACK_MASK: u8 = 0x12;

    match bytes.first().map(|b| b >> 4) {
        Some(4) => {
            if bytes.len() < IP4_HEADER_LEN + TCP_MIN_HDR_LEN || bytes[9] != IPPROTO_TCP_BYTE {
                return None;
            }
            // Must be unfragmented (MF == 0 and fragment offset == 0).
            if (bytes[6] & 0x3f) != 0 || bytes[7] != 0 {
                return None;
            }
            let ihl = usize::from(bytes[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            if ihl < IP4_HEADER_LEN || total_len < ihl + TCP_MIN_HDR_LEN || total_len > bytes.len()
            {
                return None;
            }
            let tcp = &bytes[ihl..total_len];
            let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
            if tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > tcp.len() {
                return None;
            }
            // Reject SYN (SYN=1, ACK=0) to force full ACL evaluation.
            if (tcp[13] & TCP_SYN_ACK_MASK) == TCP_SYN_MASK {
                return None;
            }
            let dst = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                bytes[16], bytes[17], bytes[18], bytes[19],
            ));
            (!drop_before_rules(dst)).then_some(dst)
        }
        Some(6) => {
            if bytes.len() < IP6_HEADER_LEN + TCP_MIN_HDR_LEN || bytes[6] != IPPROTO_TCP_BYTE {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
            if payload_len < TCP_MIN_HDR_LEN || IP6_HEADER_LEN + payload_len > bytes.len() {
                return None;
            }
            let tcp = &bytes[IP6_HEADER_LEN..IP6_HEADER_LEN + payload_len];
            let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
            if tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > tcp.len() {
                return None;
            }
            if (tcp[13] & TCP_SYN_ACK_MASK) == TCP_SYN_MASK {
                return None;
            }
            let dst_bytes = bytes.get(24..40).and_then(|s| s.first_chunk::<16>())?;
            let dst = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*dst_bytes));
            (!drop_before_rules(dst)).then_some(dst)
        }
        _ => None,
    }
}

/// Fast-path acceptance predicate for unfragmented IPv4/IPv6 TCP non-SYN packets.
#[cfg(test)]
#[inline]
pub(super) fn fast_accept_inbound_tcp_non_syn(bytes: &[u8]) -> bool {
    fast_inbound_tcp_non_syn_dst(bytes).is_some()
}

/// Fixed-offset source/destination `(src, dst)` extraction for standard unfragmented IPv4 (`IHL=5`)
/// and base-header IPv6 UDP datagrams (`PERF-02`).
///
/// Enforces:
/// - IPv4: `bytes.len() >= 28`, `bytes[0] == 0x45`, `bytes[9] == 17`, `(bytes[6] & 0x3f) == 0 && bytes[7] == 0`
///   (full `0x3fff` mask including `MF = 0x2000`), and `total_len >= 28 && total_len <= bytes.len()`
///   (rejecting WireGuard trailing AEAD zero-padding past `total_len`, `[H-05]`).
/// - IPv6: `bytes.len() >= 48`, `(bytes[0] >> 4) == 6`, `bytes[6] == 17`, and
///   `payload_len >= 8 && IP6_HEADER_LEN + payload_len <= bytes.len()`.
/// - Pre-rule multicast / link-local drop check (`!drop_before_rules(dst)`).
#[inline]
pub(super) fn fast_inbound_udp_endpoints(
    bytes: &[u8],
) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
    const IPPROTO_UDP_BYTE: u8 = 17;
    const UDP_MIN_HDR_LEN: usize = 8;

    match bytes.first().map(|b| b >> 4) {
        Some(4) => {
            if bytes.len() < IP4_HEADER_LEN + UDP_MIN_HDR_LEN
                || bytes[0] != 0x45
                || bytes[9] != IPPROTO_UDP_BYTE
            {
                return None;
            }
            if (bytes[6] & 0x3f) != 0 || bytes[7] != 0 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            if total_len < IP4_HEADER_LEN + UDP_MIN_HDR_LEN || total_len > bytes.len() {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([bytes[24], bytes[25]]));
            if udp_len < UDP_MIN_HDR_LEN || udp_len > total_len - IP4_HEADER_LEN {
                return None;
            }
            let dst_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                bytes[16], bytes[17], bytes[18], bytes[19],
            ));
            if drop_before_rules(dst_ip) {
                return None;
            }
            let src_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                bytes[12], bytes[13], bytes[14], bytes[15],
            ));
            let sport = u16::from_be_bytes([bytes[20], bytes[21]]);
            let dport = u16::from_be_bytes([bytes[22], bytes[23]]);
            Some((
                std::net::SocketAddr::new(src_ip, sport),
                std::net::SocketAddr::new(dst_ip, dport),
            ))
        }
        Some(6) => {
            if bytes.len() < IP6_HEADER_LEN + UDP_MIN_HDR_LEN || bytes[6] != IPPROTO_UDP_BYTE {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
            if payload_len < UDP_MIN_HDR_LEN || IP6_HEADER_LEN + payload_len > bytes.len() {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([bytes[44], bytes[45]]));
            if udp_len < UDP_MIN_HDR_LEN || udp_len > payload_len {
                return None;
            }
            let dst_bytes = bytes.get(24..40).and_then(|s| s.first_chunk::<16>())?;
            let dst_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*dst_bytes));
            if drop_before_rules(dst_ip) {
                return None;
            }
            let src_bytes = bytes.get(8..24).and_then(|s| s.first_chunk::<16>())?;
            let src_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*src_bytes));
            let sport = u16::from_be_bytes([bytes[40], bytes[41]]);
            let dport = u16::from_be_bytes([bytes[42], bytes[43]]);
            Some((
                std::net::SocketAddr::new(src_ip, sport),
                std::net::SocketAddr::new(dst_ip, dport),
            ))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn record_inbound_acl_drop(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    peer_id: PeerId,
    proto: IpProto,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    l4: ts_packetfilter::L4Header,
    reject_cfg: RejectConfig,
    harvest: &mut InboundHarvest,
    acl_drops: Option<&AtomicU64>,
    last_acl_drop_log_ms: Option<&AtomicU64>,
    acl_drop_log: Option<&AclDropLog>,
    snap_is_lockdown: bool,
) {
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
    if !snap_is_lockdown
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

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn filter_inbound_from_peer_with_counters(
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
pub(super) fn filter_inbound_from_peer_with_caps(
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
pub(super) fn zeroize_retain_packets(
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
pub(super) fn filter_inbound_from_peer_with_caps_at_gen(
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
    filter_inbound_from_peer_with_caps_at_gen_flags(
        filter,
        filter.is_lockdown(),
        filter.has_transit_dst_filter(),
        flows,
        flow_gen,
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

#[allow(clippy::too_many_arguments)]
pub(super) fn filter_inbound_from_peer_with_caps_at_gen_flags(
    filter: &(dyn ts_packetfilter::Filter + Send + Sync),
    snap_is_lockdown: bool,
    snap_has_transit_dst: bool,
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
    let mut batch_flow_guard: Option<flowtrack::FlowGenGuard<'_>> = None;
    let mut last_admitted_udp: Option<(std::net::SocketAddr, std::net::SocketAddr)> = None;
    zeroize_retain_packets(packets, |packet| {
        let bytes = packet.as_ref();
        if !snap_is_lockdown {
            if let Some(dst) = fast_inbound_tcp_non_syn_dst(bytes) {
                if snap_has_transit_dst {
                    batch_flow_guard = None;
                    if filter.blocks_transit_dst(dst) {
                        if let Some(c) = acl_drops {
                            c.fetch_add(1, Ordering::Relaxed);
                        }
                        return false;
                    }
                }
                return true;
            }
            if let Some((src_ep, dst_ep)) = fast_inbound_udp_endpoints(bytes) {
                if last_admitted_udp == Some((src_ep, dst_ep)) {
                    return true;
                }
                if snap_has_transit_dst {
                    batch_flow_guard = None;
                    if filter.blocks_transit_dst(dst_ep.ip()) {
                        record_inbound_acl_drop(
                            filter,
                            peer_id,
                            IpProto::UDP,
                            src_ep,
                            dst_ep,
                            ts_packetfilter::L4Header::Unknown,
                            reject_cfg,
                            harvest,
                            acl_drops,
                            last_acl_drop_log_ms,
                            acl_drop_log,
                            snap_is_lockdown,
                        );
                        return false;
                    }
                }
                if !flow_gen_stale {
                    if batch_flow_guard.is_none() {
                        batch_flow_guard = match flow_gen {
                            Some(g) => match flows.lock_for_gen(g) {
                                Some(guard) => Some(guard),
                                None => {
                                    flow_gen_stale = true;
                                    None
                                }
                            },
                            None => Some(flows.lock_unconditional()),
                        };
                    }
                    if batch_flow_guard
                        .as_mut()
                        .is_some_and(|g| g.admits_inbound_at(IpProto::UDP, src_ep, dst_ep, now))
                    {
                        last_admitted_udp = Some((src_ep, dst_ep));
                        return true;
                    }
                }
                // Leaf-lock discipline: release `FlowCache` lock before ACL evaluation or drop logging.
                batch_flow_guard = None;
                let info = ts_packetfilter::PacketInfo {
                    ip_proto: IpProto::UDP,
                    port: dst_ep.port(),
                    src: src_ep.ip(),
                    dst: dst_ep.ip(),
                    l4: ts_packetfilter::L4Header::Unknown,
                };
                let cap_slice: &[String] = peer_caps
                    .and_then(|m| m.get(&(peer_id, info.src)))
                    .map_or(&[], |c| c.as_ref());
                let verdict = filter.can_access(&info, cap_slice.iter().map(String::as_str));
                if verdict {
                    last_admitted_udp = Some((src_ep, dst_ep));
                    return true;
                }
                record_inbound_acl_drop(
                    filter,
                    peer_id,
                    IpProto::UDP,
                    src_ep,
                    dst_ep,
                    ts_packetfilter::L4Header::Unknown,
                    reject_cfg,
                    harvest,
                    acl_drops,
                    last_acl_drop_log_ms,
                    acl_drop_log,
                    snap_is_lockdown,
                );
                return false;
            }
        }
        batch_flow_guard = None;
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
                    record_inbound_acl_drop(
                        filter,
                        peer_id,
                        IPPROTO_UNKNOWN,
                        std::net::SocketAddr::new(src, 0),
                        std::net::SocketAddr::new(dst, 0),
                        ts_packetfilter::L4Header::Unknown,
                        reject_cfg,
                        harvest,
                        acl_drops,
                        last_acl_drop_log_ms,
                        acl_drop_log,
                        snap_is_lockdown,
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
            record_inbound_acl_drop(
                filter,
                peer_id,
                proto,
                src,
                dst,
                l4,
                reject_cfg,
                harvest,
                acl_drops,
                last_acl_drop_log_ms,
                acl_drop_log,
                snap_is_lockdown,
            );
        }

        verdict
    });
}

#[cfg(test)]
mod fast_udp_tests {
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::net::SocketAddr;

    use ts_packetfilter::{DropAllFilter, ExitNodeLanFilter, LockdownFilter};

    use super::*;

    fn build_ipv4_udp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
        flags_frag_word: u16,
        override_total_len: Option<u16>,
        wg_trailing_pad: usize,
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = override_total_len.unwrap_or(20 + udp_len);
        let mut buf = Vec::with_capacity(20 + 8 + payload.len() + wg_trailing_pad);
        buf.push(0x45);
        buf.push(0x00);
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&0x1234u16.to_be_bytes());
        buf.extend_from_slice(&flags_frag_word.to_be_bytes());
        buf.push(64);
        buf.push(17); // UDP
        buf.extend_from_slice(&[0, 0]); // checksum ignored by ACL parser
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&dst);
        buf.extend_from_slice(&sport.to_be_bytes());
        buf.extend_from_slice(&dport.to_be_bytes());
        buf.extend_from_slice(&udp_len.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(payload);
        buf.resize(buf.len() + wg_trailing_pad, 0);
        buf
    }

    #[test]
    fn udp_fast_path_rejects_ipv4_fragment0_with_wg_padding_and_enforces_exit_lan() {
        // 1. Review Focus #1 ([H-05]): IPv4 first fragment with `total_len = 20, MF = 1 (0x2000),
        //    offset = 0, proto = 17` + 12 B WireGuard trailing zero padding (`bytes.len() == 32`).
        let mut frag0_padded = vec![0u8; 20 + 12];
        frag0_padded[0] = 0x45;
        frag0_padded[2..4].copy_from_slice(&20u16.to_be_bytes()); // total_len = 20 (0 B L4!)
        frag0_padded[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF = 1, offset = 0
        frag0_padded[8] = 64;
        frag0_padded[9] = 17; // UDP
        frag0_padded[12..16].copy_from_slice(&[100, 64, 0, 2]);
        frag0_padded[16..20].copy_from_slice(&[100, 64, 0, 1]);

        assert_eq!(
            fast_inbound_udp_endpoints(&frag0_padded),
            None,
            "MF=1, offset=0, total_len=20 + 12B WG zero padding must NEVER enter UDP fast path"
        );

        let mut flows = flowtrack::FlowCache::default();
        // Seed reverse flow for `(0, 0)` ports so if the fast path wrongly read WG zero-padding as
        // `sport = 0, dport = 0`, it would falsely admit the fragment!
        flows.record_outbound(
            IpProto::UDP,
            "100.64.0.1:0".parse().unwrap(),
            "100.64.0.2:0".parse().unwrap(),
        );
        let drops = AtomicU64::new(0);
        let mut harvest = InboundHarvest::default();
        let mut batch = vec![PacketMut::from(frag0_padded.as_slice())];
        filter_inbound_from_peer_with_counters(
            &DropAllFilter,
            &mut flows,
            PeerId(1),
            &mut batch,
            RejectConfig::default(),
            &mut harvest,
            Some(&drops),
            None,
            None,
        );
        assert!(
            batch.is_empty(),
            "truncated first IPv4 UDP fragment with WG padding must be dropped"
        );
        assert_eq!(
            drops.load(Ordering::Relaxed),
            1,
            "dropped truncated first IPv4 fragment must increment acl_drops"
        );

        // 2. Tracked reverse UDP flow admits normal unfragmented reply, but MUST be blocked when
        //    switched to `LockdownFilter` or targeting `ExitNodeLanFilter` forbidden destination
        //    (`169.254.169.254:53`).
        let self_ep: SocketAddr = "100.64.0.1:51234".parse().unwrap();
        let meta_ep: SocketAddr = "169.254.169.254:53".parse().unwrap();
        let pub_ep: SocketAddr = "1.1.1.1:443".parse().unwrap();
        flows.record_outbound(IpProto::UDP, self_ep, pub_ep);
        flows.record_outbound(IpProto::UDP, pub_ep, meta_ep);

        // Valid reply `1.1.1.1:443 -> 100.64.0.1:51234` passes under `DropAllFilter` via FlowCache,
        // wait: `DropAllFilter.is_lockdown() == true`, so use an empty `BTreeFilter` (non-lockdown,
        // 0 rules) to prove FlowCache admits, while `LockdownFilter` blocks!
        let empty_acl = ts_packetfilter::BTreeFilter::new();
        let valid_reply = build_ipv4_udp(
            [1, 1, 1, 1],
            [100, 64, 0, 1],
            443,
            51234,
            b"quic",
            0,
            None,
            12,
        );
        assert_eq!(
            fast_inbound_udp_endpoints(&valid_reply),
            Some((pub_ep, self_ep))
        );
        let mut ok_batch = vec![PacketMut::from(valid_reply.as_slice())];
        filter_inbound_from_peer_with_counters(
            &empty_acl,
            &mut flows,
            PeerId(1),
            &mut ok_batch,
            RejectConfig::default(),
            &mut harvest,
            Some(&drops),
            None,
            None,
        );
        assert_eq!(ok_batch.len(), 1, "tracked UDP reply must be admitted under non-lockdown filter");

        // Under `LockdownFilter`, the exact same tracked UDP reply MUST be dropped!
        let mut lockdown_batch = vec![PacketMut::from(valid_reply.as_slice())];
        let drops_lockdown = AtomicU64::new(0);
        filter_inbound_from_peer_with_counters(
            &LockdownFilter,
            &mut flows,
            PeerId(1),
            &mut lockdown_batch,
            RejectConfig::default(),
            &mut harvest,
            Some(&drops_lockdown),
            None,
            None,
        );
        assert!(lockdown_batch.is_empty(), "LockdownFilter must block tracked UDP flows");
        assert_eq!(drops_lockdown.load(Ordering::Relaxed), 1);

        // Under `ExitNodeLanFilter`, transit packet to `169.254.169.254:53` MUST be dropped even
        // when present in `flows`!
        let exit_filter = ExitNodeLanFilter {
            inner: empty_acl,
            self_addrs: vec!["100.64.0.1".parse().unwrap()],
            exempt_prefixes: vec![],
        };
        let transit_to_meta = build_ipv4_udp(
            [1, 1, 1, 1],
            [169, 254, 169, 254],
            443,
            53,
            b"meta",
            0,
            None,
            0,
        );
        flows.record_outbound(IpProto::UDP, meta_ep, pub_ep);
        let mut exit_batch = vec![PacketMut::from(transit_to_meta.as_slice())];
        let drops_exit = AtomicU64::new(0);
        filter_inbound_from_peer_with_counters(
            &exit_filter,
            &mut flows,
            PeerId(1),
            &mut exit_batch,
            RejectConfig::default(),
            &mut harvest,
            Some(&drops_exit),
            None,
            None,
        );
        assert!(
            exit_batch.is_empty(),
            "ExitNodeLanFilter must block transit UDP to 169.254.169.254 even on FlowCache hit"
        );
        assert_eq!(drops_exit.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn udp_fast_paths_reject_malformed_udp_header_lengths() {
        for bad_udp_len in [4u16, 100u16] {
            let mut v4 = build_ipv4_udp([100, 64, 0, 1], [100, 64, 0, 2], 12345, 80, b"abcd", 0, None, 0);
            v4[24..26].copy_from_slice(&bad_udp_len.to_be_bytes());
            assert!(
                fast_inbound_udp_endpoints(&v4).is_none(),
                "IPv4 fast_inbound_udp_endpoints must reject bogus udp_len={bad_udp_len}"
            );
            assert!(
                crate::outbound_udp_or_sctp_flow(&v4).is_none(),
                "IPv4 outbound_udp_or_sctp_flow must reject bogus udp_len={bad_udp_len}"
            );

            let mut v6 = vec![0u8; 40 + 12];
            v6[0] = 0x60;
            v6[4..6].copy_from_slice(&12u16.to_be_bytes());
            v6[6] = 17;
            v6[7] = 64;
            v6[8..24].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            v6[24..40].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            v6[40..42].copy_from_slice(&12345u16.to_be_bytes());
            v6[42..44].copy_from_slice(&80u16.to_be_bytes());
            v6[44..46].copy_from_slice(&bad_udp_len.to_be_bytes());
            assert!(
                fast_inbound_udp_endpoints(&v6).is_none(),
                "IPv6 fast_inbound_udp_endpoints must reject bogus udp_len={bad_udp_len}"
            );
            assert!(
                crate::outbound_udp_or_sctp_flow(&v6).is_none(),
                "IPv6 outbound_udp_or_sctp_flow must reject bogus udp_len={bad_udp_len}"
            );
        }
    }

    #[test]
    fn inbound_fast_paths_release_batch_flow_guard_before_blocks_transit_dst() {
        use std::sync::atomic::AtomicBool;

        struct LeafLockCheckingTransitFilter {
            flows: flowtrack::FlowCache,
            saw_locked_during_transit_check: AtomicBool,
        }

        impl ts_packetfilter::Filter for LeafLockCheckingTransitFilter {
            fn match_for(
                &self,
                _info: &ts_packetfilter::PacketInfo,
                _caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                Some("allow-all")
            }

            fn is_lockdown(&self) -> bool {
                false
            }

            fn has_transit_dst_filter(&self) -> bool {
                true
            }

            fn blocks_transit_dst(&self, dst: std::net::IpAddr) -> bool {
                if !self.flows.is_unlocked_for_test() {
                    self.saw_locked_during_transit_check
                        .store(true, Ordering::Relaxed);
                }
                dst == std::net::IpAddr::V4(std::net::Ipv4Addr::new(169, 254, 169, 254))
            }
        }

        let mut flows = flowtrack::FlowCache::default();
        let src1: std::net::SocketAddr = "100.64.0.1:443".parse().unwrap();
        let dst1: std::net::SocketAddr = "100.64.0.2:53000".parse().unwrap();
        let dst3: std::net::SocketAddr = "100.64.0.2:53002".parse().unwrap();
        flows.record_outbound(IpProto::UDP, dst1, src1);
        flows.record_outbound(IpProto::UDP, dst3, src1);

        // Packet 1: tracked UDP flow (acquires `batch_flow_guard`).
        let udp1 = build_ipv4_udp([100, 64, 0, 1], [100, 64, 0, 2], 443, 53000, b"one", 0, None, 0);
        // Packet 2: TCP non-SYN ACK (`flags = ACK = 0x10`) checking `blocks_transit_dst`.
        let mut tcp_ack = vec![0u8; 40];
        tcp_ack[0] = 0x45;
        tcp_ack[2..4].copy_from_slice(&40u16.to_be_bytes());
        tcp_ack[8] = 64;
        tcp_ack[9] = 6; // TCP
        tcp_ack[12..16].copy_from_slice(&[100, 64, 0, 1]);
        tcp_ack[16..20].copy_from_slice(&[8, 8, 8, 8]);
        tcp_ack[20..22].copy_from_slice(&443u16.to_be_bytes());
        tcp_ack[22..24].copy_from_slice(&50000u16.to_be_bytes());
        tcp_ack[32] = 0x50; // data offset = 20B
        tcp_ack[33] = 0x10; // ACK (non-SYN)
        // Packet 3: distinct tracked UDP flow (`acquires batch_flow_guard` again), followed by
        // Packet 4: different UDP tuple triggering `blocks_transit_dst`.
        let udp3 = build_ipv4_udp([100, 64, 0, 1], [100, 64, 0, 2], 443, 53002, b"three", 0, None, 0);
        let udp4 = build_ipv4_udp([100, 64, 0, 1], [1, 1, 1, 1], 443, 53001, b"four", 0, None, 0);

        let filter = LeafLockCheckingTransitFilter {
            flows: flows.clone(),
            saw_locked_during_transit_check: AtomicBool::new(false),
        };
        let mut batch = vec![
            PacketMut::from(udp1.as_slice()),
            PacketMut::from(tcp_ack.as_slice()),
            PacketMut::from(udp3.as_slice()),
            PacketMut::from(udp4.as_slice()),
        ];
        let mut harvest = InboundHarvest::default();
        filter_inbound_from_peer_with_caps_at_gen_flags(
            &filter,
            false,
            true,
            &flows,
            Some(flows.current_generation()),
            None,
            PeerId(1),
            &mut batch,
            RejectConfig::default(),
            &mut harvest,
            None,
            None,
            None,
            Instant::now(),
        );
        assert_eq!(batch.len(), 4);
        assert!(
            !filter.saw_locked_during_transit_check.load(Ordering::Relaxed),
            "FlowCache lock must be released before calling filter.blocks_transit_dst"
        );
    }
}
