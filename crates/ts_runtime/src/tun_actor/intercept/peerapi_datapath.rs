use super::*;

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
pub(in super::super) fn is_ipv4_tun_peerapi_tcp(
    pkt: &[u8],
    allowed_dst_v4: &[Ipv4Addr],
    port: u16,
) -> bool {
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
pub(in super::super) const PEERAPI_FLOWS_PER_SOURCE: usize = 64;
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
pub(in super::super) enum PeerApiDatapathAction {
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
pub(in super::super) struct PeerApiOutboundTable {
    flows: std::collections::HashMap<PeerApiFlowKey, std::time::Instant>,
    last_sweep: std::time::Instant,
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
impl PeerApiOutboundTable {
    pub(in super::super) fn new() -> Self {
        Self {
            flows: std::collections::HashMap::new(),
            last_sweep: std::time::Instant::now(),
        }
    }

    /// Record/refresh an outbound TCP five-tuple on its way to the dataplane. Only flows whose
    /// local source port is in the ephemeral range are tracked, and only a SYN creates an entry
    /// (subsequent segments refresh it).
    pub(in super::super) fn record(&mut self, pkt: &[u8], now: std::time::Instant) {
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
pub(in super::super) struct PeerApiDatapathTable {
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
    pub(in super::super) fn new(
        outbound: std::sync::Arc<std::sync::Mutex<PeerApiOutboundTable>>,
    ) -> Self {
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
    pub(in super::super) fn validated_flows_strong_count(&self) -> usize {
        std::sync::Arc::strong_count(&self.validated_flows)
    }

    /// A callback the PeerAPI netstack invokes when it accepts a validated TCP connection.
    /// The flow table uses it to distinguish real handshakes from forged ACK segments ([3B-1]).
    pub(in super::super) fn established_marker(&self) -> EstablishedMarker {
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

    pub(in super::super) fn classify(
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
pub(in super::super) struct EstablishedMarker(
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
pub(in super::super) async fn spawn_tun_peerapi_netstack(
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
pub(in super::super) async fn filter_and_divert_peerapi_down_batch<F>(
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
