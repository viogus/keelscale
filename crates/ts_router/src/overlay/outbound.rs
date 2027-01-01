//! Outbound overlay routing, for originating from the local device.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Instant,
};

use ts_bart::{RoutingTable, Table};
use ts_packet::{
    PacketMut,
    pool::{acquire_packet_vec, recycle_packet_vec},
};
use ts_split_route::{FlowKey, SplitDecision, SplitRouteRuntime};
use ts_transport::{OverlayTransportId, PeerId};

/// An outbound routing action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    /// Drop the packet.
    ///
    /// This is semantically equivalent to having no route, and can be used
    /// to notch out a set of addresses from a larger route.
    Drop,

    /// Send to a wireguard peer.
    Wireguard(PeerId),

    /// Loop the packet back to a local overlay transport.
    ///
    /// Used for things like DNS serving.
    Loopback(OverlayTransportId),
}

/// Routes packets that originate from the local device.
#[derive(Clone, Default)]
pub struct Router {
    table: Arc<Table<RouteAction>>,
    split_route: Option<Arc<SplitRouteRuntime>>,
}

/// The result of routing a batch of packets.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Result {
    /// Packets to send through wireguard.
    pub to_wireguard: HashMap<PeerId, Vec<PacketMut>>,
    /// Packets to return to a local transport.
    pub loopback: HashMap<OverlayTransportId, Vec<PacketMut>>,
}

/// Allocation-free fast outcome when a batch routes to at most one WireGuard peer and no loopback.
#[derive(Debug)]
pub enum FastResult {
    /// Every packet in the batch was dropped.
    Empty,
    /// Every surviving packet routes to a single WireGuard peer (kept in place in the input `Vec`).
    SingleWireguard(PeerId, Vec<PacketMut>),
    /// Multi-peer or loopback fallback.
    General(Result),
}

/// Allocation-free outcome of [`Router::route_vec_into`], populating caller-owned scratch vectors
/// on multi-peer or loopback batches instead of allocating intermediate `HashMap`s.
#[derive(Debug, PartialEq, Eq)]
pub enum FastVecResult {
    /// Every packet in the batch was dropped.
    Empty,
    /// Every surviving packet routes to a single WireGuard peer (kept in place in the input `Vec`).
    SingleWireguard(PeerId, Vec<PacketMut>),
    /// Multi-peer or loopback batches written into `wg_out` and `loopback_out`.
    General,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CachedHop {
    Drop,
    Wireguard(PeerId),
    Loopback(OverlayTransportId),
}

/// Maximum number of IPv6 extension headers traversed when extracting L4 ports.
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Safely extract a 5-tuple [`FlowKey`] from a raw IPv4 or IPv6 packet without panicking.
///
/// Returns `None` on malformed/truncated headers, non-initial IPv4/IPv6 fragments
/// (`frag_offset > 0`), IPv6 extension header chains deeper than [`MAX_IPV6_EXT_HEADERS`] (8),
/// or truncated TCP/UDP L4 port headers so callers can fail closed.
pub fn parse_flow_key(bytes: &[u8]) -> Option<FlowKey> {
    let first = *bytes.first()?;
    match first >> 4 {
        4 => {
            let ihl = (first & 0x0f) as usize;
            let hdr_len = ihl.checked_mul(4)?;
            if ihl < 5 || bytes.len() < hdr_len {
                return None;
            }
            let proto = *bytes.get(9)?;
            let src_ip = IpAddr::V4(Ipv4Addr::new(
                *bytes.get(12)?,
                *bytes.get(13)?,
                *bytes.get(14)?,
                *bytes.get(15)?,
            ));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(
                *bytes.get(16)?,
                *bytes.get(17)?,
                *bytes.get(18)?,
                *bytes.get(19)?,
            ));
            let frag_offset = u16::from_be_bytes([*bytes.get(6)?, *bytes.get(7)?]) & 0x1fff;
            if frag_offset > 0 {
                return None;
            }
            let (src_port, dst_port) = if proto == 6 || proto == 17 {
                let l4 = bytes.get(hdr_len..hdr_len.checked_add(4)?)?;
                (
                    u16::from_be_bytes([l4[0], l4[1]]),
                    u16::from_be_bytes([l4[2], l4[3]]),
                )
            } else {
                (0, 0)
            };
            Some(FlowKey {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto,
            })
        }
        6 => {
            if bytes.len() < 40 {
                return None;
            }
            let src_octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            let dst_octets: [u8; 16] = bytes.get(24..40)?.try_into().ok()?;
            let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));

            let mut next_hdr = *bytes.get(6)?;
            let mut offset = 40usize;
            let mut ext_count = 0usize;

            loop {
                match next_hdr {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
                    0 | 43 | 60 => {
                        if ext_count >= MAX_IPV6_EXT_HEADERS {
                            return None;
                        }
                        ext_count += 1;
                        let ext = bytes.get(offset..offset.checked_add(2)?)?;
                        let hdr_len = (ext[1] as usize + 1).checked_mul(8)?;
                        let next_off = offset.checked_add(hdr_len)?;
                        if next_off > bytes.len() {
                            return None;
                        }
                        next_hdr = ext[0];
                        offset = next_off;
                    }
                    // Fragment Header (44): fixed 8 bytes
                    44 => {
                        if ext_count >= MAX_IPV6_EXT_HEADERS {
                            return None;
                        }
                        ext_count += 1;
                        let frag = bytes.get(offset..offset.checked_add(8)?)?;
                        let frag_offset = u16::from_be_bytes([frag[2], frag[3]]) >> 3;
                        if frag_offset != 0 {
                            return None;
                        }
                        next_hdr = frag[0];
                        offset = offset.checked_add(8)?;
                    }
                    // Authentication Header (51)
                    51 => {
                        if ext_count >= MAX_IPV6_EXT_HEADERS {
                            return None;
                        }
                        ext_count += 1;
                        let ah = bytes.get(offset..offset.checked_add(2)?)?;
                        let hdr_len = (ah[1] as usize + 2).checked_mul(4)?;
                        let next_off = offset.checked_add(hdr_len)?;
                        if next_off > bytes.len() {
                            return None;
                        }
                        next_hdr = ah[0];
                        offset = next_off;
                    }
                    _ => break,
                }
            }

            let (src_port, dst_port) = if next_hdr == 6 || next_hdr == 17 {
                let l4 = bytes.get(offset..offset.checked_add(4)?)?;
                (
                    u16::from_be_bytes([l4[0], l4[1]]),
                    u16::from_be_bytes([l4[2], l4[3]]),
                )
            } else {
                (0, 0)
            };
            Some(FlowKey {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto: next_hdr,
            })
        }
        _ => None,
    }
}

impl Router {
    /// Attach (`Some`) or detach (`None`) a multi-exit [`SplitRouteRuntime`] on this router.
    pub fn with_split_route(mut self, rt: Option<Arc<SplitRouteRuntime>>) -> Self {
        self.split_route = rt;
        self
    }

    /// Install (`Some`) or clear (`None`) the multi-exit [`SplitRouteRuntime`] in place.
    ///
    /// Preserved across subsequent [`Self::replace`] and [`Self::swap`] table updates.
    pub fn set_split_route(&mut self, rt: Option<Arc<SplitRouteRuntime>>) {
        self.split_route = rt;
    }

    /// Return the currently attached [`SplitRouteRuntime`], if any.
    #[inline]
    pub fn split_route(&self) -> Option<&Arc<SplitRouteRuntime>> {
        self.split_route.as_ref()
    }

    #[inline]
    fn resolve_hop(&self, addr: IpAddr) -> CachedHop {
        match self.table.lookup(addr) {
            Some(RouteAction::Wireguard(peer)) => {
                tracing::trace!(%addr, %peer, "route_outbound: wireguard");
                CachedHop::Wireguard(*peer)
            }
            Some(RouteAction::Loopback(id)) => {
                tracing::trace!(%addr, overlay_id = ?id, "route_outbound: loopback");
                CachedHop::Loopback(*id)
            }
            Some(RouteAction::Drop) => {
                tracing::trace!(%addr, "route_outbound: explicit drop");
                CachedHop::Drop
            }
            None => {
                tracing::trace!(%addr, "route_outbound: no route");
                CachedHop::Drop
            }
        }
    }

    #[inline]
    fn resolve_hop_with_split(
        &self,
        sr: &SplitRouteRuntime,
        packet: &PacketMut,
        addr: IpAddr,
        now: Instant,
    ) -> CachedHop {
        match self.table.lookup_with_prefix_len(addr) {
            None => {
                tracing::trace!(%addr, "route_outbound: no route");
                CachedHop::Drop
            }
            Some((RouteAction::Drop, _)) => {
                tracing::trace!(%addr, "route_outbound: explicit drop");
                CachedHop::Drop
            }
            Some((RouteAction::Loopback(id), _)) => {
                tracing::trace!(%addr, overlay_id = ?id, "route_outbound: loopback");
                CachedHop::Loopback(*id)
            }
            Some((RouteAction::Wireguard(peer), prefix_len @ 1..=u8::MAX)) => {
                tracing::trace!(%addr, %peer, prefix_len, "route_outbound: specific wireguard route");
                CachedHop::Wireguard(*peer)
            }
            Some((RouteAction::Wireguard(default_peer), 0)) => {
                let Some(key) = parse_flow_key(packet.as_ref()) else {
                    tracing::trace!(%addr, "route_outbound: split_route fail-closed on unparseable packet");
                    return CachedHop::Drop;
                };
                match sr.decide_flow(key, now) {
                    SplitDecision::Exit(peer) => {
                        tracing::trace!(%addr, %peer, "route_outbound: split_route exit");
                        CachedHop::Wireguard(peer)
                    }
                    SplitDecision::Block => {
                        tracing::trace!(%addr, "route_outbound: split_route fail-closed block");
                        CachedHop::Drop
                    }
                    SplitDecision::Direct | SplitDecision::DefaultRoute => {
                        tracing::trace!(%addr, peer = %default_peer, "route_outbound: wireguard default");
                        CachedHop::Wireguard(*default_peer)
                    }
                }
            }
        }
    }

    /// Assigns a batch of packets to their next hop.
    ///
    /// Packets that don't match any routes are dropped.
    pub fn route(&self, packets: impl IntoIterator<Item = PacketMut>) -> Result {
        let iter = packets.into_iter();
        let (lower, _) = iter.size_hint();
        self.route_iter(iter, lower)
    }

    /// Route a packet vector, reusing both the input and output vector allocations.
    pub fn route_vec(&self, packets: Vec<PacketMut>) -> Result {
        match self.route_vec_fast(packets) {
            FastResult::Empty => Result::default(),
            FastResult::SingleWireguard(peer, vec) => {
                let mut ret = Result::default();
                ret.to_wireguard.insert(peer, vec);
                ret
            }
            FastResult::General(ret) => ret,
        }
    }

    /// Zero-`HashMap` fast path: keeps single-peer WireGuard batches in place inside `packets`
    /// without allocating a `HashMap` or moving `PacketMut` headers to a second `Vec`.
    pub fn route_vec_fast(&self, mut packets: Vec<PacketMut>) -> FastResult {
        if packets.is_empty() {
            recycle_packet_vec(packets);
            return FastResult::Empty;
        }
        if let Some(sr) = &self.split_route {
            return self.route_vec_fast_split(packets, sr);
        }

        let mut cached_addr: Option<IpAddr> = None;
        let mut cached_hop = CachedHop::Drop;
        let mut single_peer: Option<PeerId> = None;
        let mut write = 0usize;
        let len = packets.len();
        let mut idx = 0usize;

        while idx < len {
            let Some(addr) = packets[idx].get_dst_addr() else {
                idx += 1;
                continue;
            };
            let hop = if cached_addr == Some(addr) {
                cached_hop
            } else {
                let h = self.resolve_hop(addr);
                cached_addr = Some(addr);
                cached_hop = h;
                h
            };
            match hop {
                CachedHop::Drop => {
                    idx += 1;
                }
                CachedHop::Wireguard(peer)
                    if single_peer.is_none() || single_peer == Some(peer) =>
                {
                    single_peer = Some(peer);
                    if write != idx {
                        packets.swap(write, idx);
                    }
                    write += 1;
                    idx += 1;
                }
                _ => {
                    // Diverged to a second WireGuard peer or a loopback transport: spill the
                    // single-peer prefix `0..write` and route the remaining `idx..len` items.
                    let mut ret = Result::default();
                    let mut tail = packets.split_off(idx);
                    if write < packets.len() {
                        ts_packet::pool::recycle_batch(packets.drain(write..));
                    }
                    let mut active_wg = match single_peer {
                        Some(peer) => Some((peer, packets)),
                        None => {
                            recycle_packet_vec(packets);
                            None
                        }
                    };
                    self.route_into(
                        tail.drain(..),
                        0,
                        &mut cached_addr,
                        &mut cached_hop,
                        &mut active_wg,
                        &mut ret,
                    );
                    recycle_packet_vec(tail);
                    Self::flush_active_wg(active_wg, &mut ret);
                    return FastResult::General(ret);
                }
            }
        }

        if write < packets.len() {
            ts_packet::pool::recycle_batch(packets.drain(write..));
        }
        match single_peer {
            Some(peer) if !packets.is_empty() => FastResult::SingleWireguard(peer, packets),
            _ => {
                recycle_packet_vec(packets);
                FastResult::Empty
            }
        }
    }

    /// Zero-`HashMap` routing path for both single-peer and multi-peer/loopback batches.
    ///
    /// Keeps single-peer WireGuard batches in place inside `packets`, and on multi-peer or
    /// loopback divergence populates `wg_out` and `loopback_out` directly using pooled
    /// `Vec<PacketMut>` containers without `HashMap` or `Vec::split_off` heap allocations.
    pub fn route_vec_into(
        &self,
        mut packets: Vec<PacketMut>,
        wg_out: &mut Vec<(PeerId, Vec<PacketMut>)>,
        loopback_out: &mut Vec<(OverlayTransportId, Vec<PacketMut>)>,
    ) -> FastVecResult {
        for (_, v) in wg_out.drain(..) {
            recycle_packet_vec(v);
        }
        for (_, v) in loopback_out.drain(..) {
            recycle_packet_vec(v);
        }
        if packets.is_empty() {
            recycle_packet_vec(packets);
            return FastVecResult::Empty;
        }
        if let Some(sr) = &self.split_route {
            return self.route_vec_into_split(packets, wg_out, loopback_out, sr);
        }

        let mut cached_addr: Option<IpAddr> = None;
        let mut cached_hop = CachedHop::Drop;
        let mut single_peer: Option<PeerId> = None;
        let mut write = 0usize;
        let len = packets.len();
        let mut idx = 0usize;

        while idx < len {
            let Some(addr) = packets[idx].get_dst_addr() else {
                idx += 1;
                continue;
            };
            let hop = if cached_addr == Some(addr) {
                cached_hop
            } else {
                let h = self.resolve_hop(addr);
                cached_addr = Some(addr);
                cached_hop = h;
                h
            };
            match hop {
                CachedHop::Drop => {
                    idx += 1;
                }
                CachedHop::Wireguard(peer)
                    if single_peer.is_none() || single_peer == Some(peer) =>
                {
                    single_peer = Some(peer);
                    if write != idx {
                        packets.swap(write, idx);
                    }
                    write += 1;
                    idx += 1;
                }
                _ => {
                    let mut tail = acquire_packet_vec(len - idx);
                    tail.extend(packets.drain(idx..));
                    ts_packet::pool::zeroize_and_recycle_tail(&mut packets, write);
                    let mut last_wg_idx: Option<(PeerId, usize)> = if let Some(peer) = single_peer {
                        wg_out.push((peer, packets));
                        Some((peer, 0))
                    } else {
                        ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
                        None
                    };

                    for packet in tail.drain(..) {
                        let Some(addr) = packet.get_dst_addr() else {
                            ts_packet::pool::zeroize_and_recycle_packet(packet);
                            continue;
                        };
                        let hop = if cached_addr == Some(addr) {
                            cached_hop
                        } else {
                            let resolved = self.resolve_hop(addr);
                            cached_addr = Some(addr);
                            cached_hop = resolved;
                            resolved
                        };
                        match hop {
                            CachedHop::Wireguard(peer) => {
                                if let Some((lp, li)) = last_wg_idx
                                    && lp == peer
                                {
                                    wg_out[li].1.push(packet);
                                } else if let Some(pos) =
                                    wg_out.iter().position(|(p, _)| *p == peer)
                                {
                                    wg_out[pos].1.push(packet);
                                    last_wg_idx = Some((peer, pos));
                                } else {
                                    let mut v = acquire_packet_vec(4);
                                    v.push(packet);
                                    let pos = wg_out.len();
                                    wg_out.push((peer, v));
                                    last_wg_idx = Some((peer, pos));
                                }
                            }
                            CachedHop::Loopback(id) => {
                                if let Some((_, v)) =
                                    loopback_out.iter_mut().find(|(oid, _)| *oid == id)
                                {
                                    v.push(packet);
                                } else {
                                    let mut v = acquire_packet_vec(4);
                                    v.push(packet);
                                    loopback_out.push((id, v));
                                }
                            }
                            CachedHop::Drop => {
                                ts_packet::pool::zeroize_and_recycle_packet(packet);
                            }
                        }
                    }
                    recycle_packet_vec(tail);
                    return if wg_out.is_empty() && loopback_out.is_empty() {
                        FastVecResult::Empty
                    } else {
                        FastVecResult::General
                    };
                }
            }
        }

        ts_packet::pool::zeroize_and_recycle_tail(&mut packets, write);
        match single_peer {
            Some(peer) if !packets.is_empty() => FastVecResult::SingleWireguard(peer, packets),
            _ => {
                ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
                FastVecResult::Empty
            }
        }
    }

    fn route_vec_fast_split(
        &self,
        mut packets: Vec<PacketMut>,
        sr: &SplitRouteRuntime,
    ) -> FastResult {
        let now = Instant::now();
        let mut single_peer: Option<PeerId> = None;
        let mut write = 0usize;
        let len = packets.len();
        let mut idx = 0usize;

        while idx < len {
            let Some(addr) = packets[idx].get_dst_addr() else {
                idx += 1;
                continue;
            };
            let hop = self.resolve_hop_with_split(sr, &packets[idx], addr, now);
            match hop {
                CachedHop::Drop => {
                    idx += 1;
                }
                CachedHop::Wireguard(peer)
                    if single_peer.is_none() || single_peer == Some(peer) =>
                {
                    single_peer = Some(peer);
                    if write != idx {
                        packets.swap(write, idx);
                    }
                    write += 1;
                    idx += 1;
                }
                _ => {
                    let mut ret = Result::default();
                    let mut tail = packets.split_off(idx);
                    if write < packets.len() {
                        ts_packet::pool::recycle_batch(packets.drain(write..));
                    }
                    let mut active_wg = match single_peer {
                        Some(peer) => Some((peer, packets)),
                        None => {
                            recycle_packet_vec(packets);
                            None
                        }
                    };
                    self.route_into_split(tail.drain(..), 0, sr, now, &mut active_wg, &mut ret);
                    recycle_packet_vec(tail);
                    Self::flush_active_wg(active_wg, &mut ret);
                    return FastResult::General(ret);
                }
            }
        }

        if write < packets.len() {
            ts_packet::pool::recycle_batch(packets.drain(write..));
        }
        match single_peer {
            Some(peer) if !packets.is_empty() => FastResult::SingleWireguard(peer, packets),
            _ => {
                recycle_packet_vec(packets);
                FastResult::Empty
            }
        }
    }

    fn route_vec_into_split(
        &self,
        mut packets: Vec<PacketMut>,
        wg_out: &mut Vec<(PeerId, Vec<PacketMut>)>,
        loopback_out: &mut Vec<(OverlayTransportId, Vec<PacketMut>)>,
        sr: &SplitRouteRuntime,
    ) -> FastVecResult {
        let now = Instant::now();
        let mut single_peer: Option<PeerId> = None;
        let mut write = 0usize;
        let len = packets.len();
        let mut idx = 0usize;

        while idx < len {
            let Some(addr) = packets[idx].get_dst_addr() else {
                idx += 1;
                continue;
            };
            let hop = self.resolve_hop_with_split(sr, &packets[idx], addr, now);
            match hop {
                CachedHop::Drop => {
                    idx += 1;
                }
                CachedHop::Wireguard(peer)
                    if single_peer.is_none() || single_peer == Some(peer) =>
                {
                    single_peer = Some(peer);
                    if write != idx {
                        packets.swap(write, idx);
                    }
                    write += 1;
                    idx += 1;
                }
                _ => {
                    let mut tail = acquire_packet_vec(len - idx);
                    tail.extend(packets.drain(idx..));
                    ts_packet::pool::zeroize_and_recycle_tail(&mut packets, write);
                    let mut last_wg_idx: Option<(PeerId, usize)> = if let Some(peer) = single_peer {
                        wg_out.push((peer, packets));
                        Some((peer, 0))
                    } else {
                        ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
                        None
                    };

                    for packet in tail.drain(..) {
                        let Some(addr) = packet.get_dst_addr() else {
                            ts_packet::pool::zeroize_and_recycle_packet(packet);
                            continue;
                        };
                        let hop = self.resolve_hop_with_split(sr, &packet, addr, now);
                        match hop {
                            CachedHop::Wireguard(peer) => {
                                if let Some((lp, li)) = last_wg_idx
                                    && lp == peer
                                {
                                    wg_out[li].1.push(packet);
                                } else if let Some(pos) =
                                    wg_out.iter().position(|(p, _)| *p == peer)
                                {
                                    wg_out[pos].1.push(packet);
                                    last_wg_idx = Some((peer, pos));
                                } else {
                                    let mut v = acquire_packet_vec(4);
                                    v.push(packet);
                                    let pos = wg_out.len();
                                    wg_out.push((peer, v));
                                    last_wg_idx = Some((peer, pos));
                                }
                            }
                            CachedHop::Loopback(id) => {
                                if let Some((_, v)) =
                                    loopback_out.iter_mut().find(|(oid, _)| *oid == id)
                                {
                                    v.push(packet);
                                } else {
                                    let mut v = acquire_packet_vec(4);
                                    v.push(packet);
                                    loopback_out.push((id, v));
                                }
                            }
                            CachedHop::Drop => {
                                ts_packet::pool::zeroize_and_recycle_packet(packet);
                            }
                        }
                    }
                    recycle_packet_vec(tail);
                    return if wg_out.is_empty() && loopback_out.is_empty() {
                        FastVecResult::Empty
                    } else {
                        FastVecResult::General
                    };
                }
            }
        }

        ts_packet::pool::zeroize_and_recycle_tail(&mut packets, write);
        match single_peer {
            Some(peer) if !packets.is_empty() => FastVecResult::SingleWireguard(peer, packets),
            _ => {
                ts_packet::pool::zeroize_and_recycle_packet_vec(packets);
                FastVecResult::Empty
            }
        }
    }

    fn route_into_split(
        &self,
        iter: impl Iterator<Item = PacketMut>,
        lower: usize,
        sr: &SplitRouteRuntime,
        now: Instant,
        active_wg: &mut Option<(PeerId, Vec<PacketMut>)>,
        ret: &mut Result,
    ) {
        for packet in iter {
            let Some(addr) = packet.get_dst_addr() else {
                ts_packet::pool::zeroize_and_recycle_packet(packet);
                continue;
            };
            let hop = self.resolve_hop_with_split(sr, &packet, addr, now);
            match hop {
                CachedHop::Wireguard(peer) => match active_wg {
                    Some((cur_peer, vec)) if *cur_peer == peer => vec.push(packet),
                    Some((cur_peer, vec)) => {
                        let mut next_vec = ret
                            .to_wireguard
                            .remove(&peer)
                            .unwrap_or_else(|| acquire_packet_vec(0));
                        next_vec.push(packet);
                        let prev_peer = std::mem::replace(cur_peer, peer);
                        let prev_vec = std::mem::replace(vec, next_vec);
                        match ret.to_wireguard.entry(prev_peer) {
                            std::collections::hash_map::Entry::Vacant(e) => {
                                e.insert(prev_vec);
                            }
                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                let mut prev_vec = prev_vec;
                                e.get_mut().append(&mut prev_vec);
                                recycle_packet_vec(prev_vec);
                            }
                        }
                    }
                    None => {
                        let mut next_vec = ret
                            .to_wireguard
                            .remove(&peer)
                            .unwrap_or_else(|| acquire_packet_vec(lower));
                        next_vec.push(packet);
                        *active_wg = Some((peer, next_vec));
                    }
                },
                CachedHop::Loopback(id) => {
                    ret.loopback
                        .entry(id)
                        .or_insert_with(|| acquire_packet_vec(0))
                        .push(packet);
                }
                CachedHop::Drop => {
                    ts_packet::pool::zeroize_and_recycle_packet(packet);
                }
            }
        }
    }

    fn flush_active_wg(active_wg: Option<(PeerId, Vec<PacketMut>)>, ret: &mut Result) {
        if let Some((peer, mut vec)) = active_wg {
            if let Some(existing) = ret.to_wireguard.get_mut(&peer) {
                existing.append(&mut vec);
                recycle_packet_vec(vec);
            } else {
                ret.to_wireguard.insert(peer, vec);
            }
        }
    }

    fn route_iter(&self, iter: impl Iterator<Item = PacketMut>, lower: usize) -> Result {
        let mut ret = Result::default();
        let mut active_wg: Option<(PeerId, Vec<PacketMut>)> = None;
        if let Some(sr) = &self.split_route {
            self.route_into_split(iter, lower, sr, Instant::now(), &mut active_wg, &mut ret);
        } else {
            let mut cached_addr: Option<IpAddr> = None;
            let mut cached_hop = CachedHop::Drop;
            self.route_into(
                iter,
                lower,
                &mut cached_addr,
                &mut cached_hop,
                &mut active_wg,
                &mut ret,
            );
        }
        Self::flush_active_wg(active_wg, &mut ret);
        ret
    }

    fn route_into(
        &self,
        iter: impl Iterator<Item = PacketMut>,
        lower: usize,
        cached_addr: &mut Option<IpAddr>,
        cached_hop: &mut CachedHop,
        active_wg: &mut Option<(PeerId, Vec<PacketMut>)>,
        ret: &mut Result,
    ) {
        for packet in iter {
            let Some(addr) = packet.get_dst_addr() else {
                ts_packet::pool::zeroize_and_recycle_packet(packet);
                continue;
            };
            let hop = if *cached_addr == Some(addr) {
                *cached_hop
            } else {
                let resolved = self.resolve_hop(addr);
                *cached_addr = Some(addr);
                *cached_hop = resolved;
                resolved
            };
            match hop {
                CachedHop::Wireguard(peer) => match active_wg {
                    Some((cur_peer, vec)) if *cur_peer == peer => vec.push(packet),
                    Some((cur_peer, vec)) => {
                        let mut next_vec = ret
                            .to_wireguard
                            .remove(&peer)
                            .unwrap_or_else(|| acquire_packet_vec(0));
                        next_vec.push(packet);
                        let prev_peer = std::mem::replace(cur_peer, peer);
                        let prev_vec = std::mem::replace(vec, next_vec);
                        match ret.to_wireguard.entry(prev_peer) {
                            std::collections::hash_map::Entry::Vacant(e) => {
                                e.insert(prev_vec);
                            }
                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                let mut prev_vec = prev_vec;
                                e.get_mut().append(&mut prev_vec);
                                recycle_packet_vec(prev_vec);
                            }
                        }
                    }
                    None => {
                        let mut next_vec = ret
                            .to_wireguard
                            .remove(&peer)
                            .unwrap_or_else(|| acquire_packet_vec(lower));
                        next_vec.push(packet);
                        *active_wg = Some((peer, next_vec));
                    }
                },
                CachedHop::Loopback(id) => {
                    ret.loopback
                        .entry(id)
                        .or_insert_with(|| acquire_packet_vec(0))
                        .push(packet);
                }
                CachedHop::Drop => {
                    ts_packet::pool::zeroize_and_recycle_packet(packet);
                }
            }
        }
    }

    /// Replaces the router's current routes with the provided ones without cloning any shared
    /// snapshot table.
    #[inline]
    pub fn replace(&mut self, routes: Table<RouteAction>) {
        self.table = Arc::new(routes);
    }

    /// Replaces the router's current routes with the provided ones.
    ///
    /// Returns the previous set of routes.
    pub fn swap(&mut self, routes: Table<RouteAction>) -> Table<RouteAction> {
        let prev = std::mem::replace(&mut self.table, Arc::new(routes));
        Arc::try_unwrap(prev).unwrap_or_else(|shared| (*shared).clone())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    /// Build a minimal IPv4 packet with the given destination.
    fn v4_packet(dst: Ipv4Addr, payload: &[u8]) -> PacketMut {
        let mut packet = PacketMut::new(20);
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(dst.octets().as_ref());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn test_outbound_overlay() {
        let peer_a = PeerId(0);
        let peer_b = PeerId(1);
        let magicdns = 42.into();

        let mut routes = Table::default();
        routes.insert(
            "1.2.3.4/32".parse().unwrap(),
            RouteAction::Wireguard(peer_a),
        );
        routes.insert(
            "2.3.4.0/24".parse().unwrap(),
            RouteAction::Wireguard(peer_b),
        );
        routes.insert(
            "100.100.100.100/32".parse().unwrap(),
            RouteAction::Loopback(magicdns),
        );

        let mut router = Router::default();
        let prev = router.swap(routes);
        assert_eq!(prev.size4(), 0);
        assert_eq!(prev.size6(), 0);

        let pkt_a = v4_packet("1.2.3.4".parse().unwrap(), b"for peer A");
        let pkt_b = v4_packet("2.3.4.15".parse().unwrap(), b"for peer B");
        let pkt_magicdns = v4_packet("100.100.100.100".parse().unwrap(), b"for magicdns");
        let pkt_drop = v4_packet("8.8.8.8".parse().unwrap(), b"dropped");
        let packets = vec![pkt_a.clone(), pkt_b.clone(), pkt_magicdns.clone(), pkt_drop];
        let got = router.route(packets);
        let want = Result {
            to_wireguard: HashMap::from([(peer_a, vec![pkt_a]), (peer_b, vec![pkt_b])]),
            loopback: HashMap::from([(magicdns, vec![pkt_magicdns])]),
        };
        assert_eq!(got, want);
    }

    #[test]
    fn route_vec_fast_preserves_single_peer_and_diverged_batches() {
        let peer_a = PeerId(0);
        let peer_b = PeerId(1);
        let magicdns = 42.into();

        let mut routes = Table::default();
        routes.insert(
            "1.2.3.4/32".parse().unwrap(),
            RouteAction::Wireguard(peer_a),
        );
        routes.insert(
            "2.3.4.0/24".parse().unwrap(),
            RouteAction::Wireguard(peer_b),
        );
        routes.insert(
            "100.100.100.100/32".parse().unwrap(),
            RouteAction::Loopback(magicdns),
        );
        let mut router = Router::default();
        router.swap(routes);

        let a1 = v4_packet("1.2.3.4".parse().unwrap(), b"a1");
        let drop1 = v4_packet("8.8.8.8".parse().unwrap(), b"drop");
        let a2 = v4_packet("1.2.3.4".parse().unwrap(), b"a2");
        match router.route_vec_fast(vec![drop1.clone(), a1.clone(), drop1, a2.clone()]) {
            FastResult::SingleWireguard(peer, pkts) => {
                assert_eq!(peer, peer_a);
                assert_eq!(pkts, vec![a1.clone(), a2.clone()]);
            }
            other => panic!("expected SingleWireguard, got {other:?}"),
        }

        let b1 = v4_packet("2.3.4.9".parse().unwrap(), b"b1");
        let dns = v4_packet("100.100.100.100".parse().unwrap(), b"dns");
        match router.route_vec_fast(vec![a1.clone(), b1.clone(), a2.clone(), dns.clone()]) {
            FastResult::General(res) => {
                assert_eq!(
                    res,
                    Result {
                        to_wireguard: HashMap::from([(peer_a, vec![a1, a2]), (peer_b, vec![b1]),]),
                        loopback: HashMap::from([(magicdns, vec![dns])]),
                    }
                );
            }
            other => panic!("expected General fallback, got {other:?}"),
        }
    }

    #[test]
    fn route_vec_into_matches_route_vec_across_multipeer_loopback_and_drops() {
        let peer_a = PeerId(10);
        let peer_b = PeerId(20);
        let peer_c = PeerId(30);
        let magicdns: OverlayTransportId = 42.into();
        let peerapi: OverlayTransportId = 99.into();

        let mut routes = Table::default();
        routes.insert(
            "100.64.0.1/32".parse().unwrap(),
            RouteAction::Wireguard(peer_a),
        );
        routes.insert(
            "100.64.0.2/32".parse().unwrap(),
            RouteAction::Wireguard(peer_b),
        );
        routes.insert(
            "100.64.0.3/32".parse().unwrap(),
            RouteAction::Wireguard(peer_c),
        );
        routes.insert(
            "100.100.100.100/32".parse().unwrap(),
            RouteAction::Loopback(magicdns),
        );
        routes.insert(
            "100.64.255.1/32".parse().unwrap(),
            RouteAction::Loopback(peerapi),
        );

        let mut router = Router::default();
        router.swap(routes);

        let mut wg_out = Vec::new();
        let mut loopback_out = Vec::new();

        // Empty and all-drop inputs return `FastVecResult::Empty`.
        assert_eq!(
            router.route_vec_into(Vec::new(), &mut wg_out, &mut loopback_out),
            FastVecResult::Empty
        );
        let drop1 = v4_packet("8.8.8.8".parse().unwrap(), b"drop1");
        assert_eq!(
            router.route_vec_into(vec![drop1.clone()], &mut wg_out, &mut loopback_out),
            FastVecResult::Empty
        );

        // Single-peer batch stays in-place without touching scratch vectors.
        let a1 = v4_packet("100.64.0.1".parse().unwrap(), b"a1");
        let a2 = v4_packet("100.64.0.1".parse().unwrap(), b"a2");
        assert_eq!(
            router.route_vec_into(
                vec![drop1.clone(), a1.clone(), drop1.clone(), a2.clone()],
                &mut wg_out,
                &mut loopback_out,
            ),
            FastVecResult::SingleWireguard(peer_a, vec![a1.clone(), a2.clone()])
        );
        assert!(wg_out.is_empty());
        assert!(loopback_out.is_empty());

        // Interleaved multi-peer + multi-loopback + drops populates scratch vectors matching `route_vec`.
        let b1 = v4_packet("100.64.0.2".parse().unwrap(), b"b1");
        let b2 = v4_packet("100.64.0.2".parse().unwrap(), b"b2");
        let c1 = v4_packet("100.64.0.3".parse().unwrap(), b"c1");
        let a3 = v4_packet("100.64.0.1".parse().unwrap(), b"a3");
        let dns1 = v4_packet("100.100.100.100".parse().unwrap(), b"dns1");
        let dns2 = v4_packet("100.100.100.100".parse().unwrap(), b"dns2");
        let api1 = v4_packet("100.64.255.1".parse().unwrap(), b"api1");

        let mixed = vec![
            a1.clone(),
            b1.clone(),
            dns1.clone(),
            drop1,
            c1.clone(),
            a2.clone(),
            api1.clone(),
            b2.clone(),
            dns2.clone(),
            a3.clone(),
        ];
        let expected = router.route_vec(mixed.clone());

        // Seed dirty scratch entries to verify `route_vec_into` clears prior contents cleanly.
        wg_out.push((PeerId(999), vec![a1.clone()]));
        loopback_out.push((777.into(), vec![dns1.clone()]));

        assert_eq!(
            router.route_vec_into(mixed, &mut wg_out, &mut loopback_out),
            FastVecResult::General
        );

        let got_wg: HashMap<PeerId, Vec<PacketMut>> = wg_out.drain(..).collect();
        let got_loopback: HashMap<OverlayTransportId, Vec<PacketMut>> =
            loopback_out.drain(..).collect();
        assert_eq!(got_wg.len(), 3);
        assert_eq!(got_loopback.len(), 2);
        assert_eq!(got_wg, expected.to_wireguard);
        assert_eq!(got_loopback, expected.loopback);
    }

    #[test]
    fn cloned_router_snapshot_is_isolated_from_subsequent_swap() {
        let mut initial = Table::default();
        initial.insert(
            "100.64.0.1/32".parse().unwrap(),
            RouteAction::Wireguard(PeerId(1)),
        );
        let mut router = Router::default();
        router.swap(initial);

        let snap = router.clone();

        let mut updated = Table::default();
        updated.insert(
            "100.64.0.1/32".parse().unwrap(),
            RouteAction::Wireguard(PeerId(2)),
        );
        let prev = router.swap(updated);
        assert_eq!(prev.size4(), 1);

        let pkt = v4_packet("100.64.0.1".parse().unwrap(), b"x");
        match snap.route_vec_fast(vec![pkt.clone()]) {
            FastResult::SingleWireguard(peer, _) => assert_eq!(peer, PeerId(1)),
            other => panic!("expected snapshot to route to PeerId(1), got {other:?}"),
        }
        match router.route_vec_fast(vec![pkt]) {
            FastResult::SingleWireguard(peer, _) => assert_eq!(peer, PeerId(2)),
            other => panic!("expected live router to route to PeerId(2), got {other:?}"),
        }
    }

    fn v4_tcp_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> PacketMut {
        let mut packet = PacketMut::new(40);
        packet[0] = 0x45;
        packet[9] = 6; // TCP
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn v6_tcp_packet_with_ext_headers(
        src: std::net::Ipv6Addr,
        dst: std::net::Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> PacketMut {
        // 40-byte IPv6 header + 8-byte Hop-by-Hop (0) + 8-byte Routing (43) + 20-byte TCP
        let mut packet = PacketMut::new(76);
        packet[0] = 0x60;
        packet[6] = 0; // Next Header = Hop-by-Hop
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        // Hop-by-Hop extension header (8 bytes, hdr_ext_len = 0)
        packet[40] = 43; // Next Header = Routing
        packet[41] = 0;
        // Routing extension header (8 bytes, hdr_ext_len = 0)
        packet[48] = 6; // Next Header = TCP
        packet[49] = 0;
        // TCP ports at offset 56
        packet[56..58].copy_from_slice(&src_port.to_be_bytes());
        packet[58..60].copy_from_slice(&dst_port.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn split_route_routes_different_flows_to_different_exits_and_pins_established_tcp() {
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": {
                    "fast-asia": {
                        "strategy": "lowest-rtt",
                        "members": ["tokyo", "osaka"]
                    }
                },
                "rules": [
                    {
                        "name": "alt-port",
                        "when": "port == 8443",
                        "target": "exit:osaka"
                    }
                ],
                "default": "group:fast-asia"
            }"#,
        )
        .unwrap();
        let rt = Arc::new(ts_split_route::SplitRouteRuntime::new(policy));
        rt.update_peer_health("tokyo", PeerId(1), true, Some(40));
        rt.update_peer_health("osaka", PeerId(2), true, Some(55));

        let mut routes = Table::default();
        routes.insert(
            "0.0.0.0/0".parse().unwrap(),
            RouteAction::Wireguard(PeerId(99)),
        );
        let mut router = Router::default().with_split_route(Some(Arc::clone(&rt)));
        router.replace(routes);

        let src = Ipv4Addr::new(100, 64, 0, 2);
        let dst = Ipv4Addr::new(93, 184, 216, 34);
        let flow_a_pkt1 = v4_tcp_packet(src, dst, 50000, 443, b"a1");
        let flow_b_pkt1 = v4_tcp_packet(src, dst, 50001, 8443, b"b1");

        let mut wg_out = Vec::new();
        let mut loopback_out = Vec::new();
        let res = router.route_vec_into(
            vec![flow_a_pkt1.clone(), flow_b_pkt1.clone()],
            &mut wg_out,
            &mut loopback_out,
        );
        assert_eq!(res, FastVecResult::General);
        assert!(loopback_out.is_empty());
        let routed: HashMap<PeerId, Vec<PacketMut>> = wg_out.drain(..).collect();
        assert_eq!(routed.get(&PeerId(1)), Some(&vec![flow_a_pkt1]));
        assert_eq!(routed.get(&PeerId(2)), Some(&vec![flow_b_pkt1]));

        // Flip fast-asia winner from tokyo (40ms) to osaka (20ms, >= 12ms better).
        rt.update_peer_health("osaka", PeerId(2), true, Some(20));

        // Existing flow A MUST stay pinned to PeerId(1), while new flow C goes to PeerId(2).
        let flow_a_pkt2 = v4_tcp_packet(src, dst, 50000, 443, b"a2");
        let flow_c_pkt1 = v4_tcp_packet(src, dst, 50002, 443, b"c1");
        let res2 = router.route_vec_into(
            vec![flow_a_pkt2.clone(), flow_c_pkt1.clone()],
            &mut wg_out,
            &mut loopback_out,
        );
        assert_eq!(res2, FastVecResult::General);
        let routed2: HashMap<PeerId, Vec<PacketMut>> = wg_out.drain(..).collect();
        assert_eq!(routed2.get(&PeerId(1)), Some(&vec![flow_a_pkt2]));
        assert_eq!(routed2.get(&PeerId(2)), Some(&vec![flow_c_pkt1]));
    }

    #[test]
    fn split_route_fail_closed_drops_packets_instead_of_default_exit() {
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": {
                    "clean-home": ["home-isp", "block"]
                },
                "rules": [
                    {
                        "name": "openai",
                        "when": "suffix('openai.com')",
                        "target": "group:clean-home"
                    }
                ],
                "default": "direct"
            }"#,
        )
        .unwrap();
        let rt = Arc::new(ts_split_route::SplitRouteRuntime::new(policy));
        // home-isp is OFFLINE.
        rt.update_peer_health("home-isp", PeerId(10), false, None);
        let dst_openai = Ipv4Addr::new(104, 18, 7, 192);
        rt.record_domain_ip(IpAddr::V4(dst_openai), Some("api.openai.com".into()), false);

        // Default route in routing table points to PeerId(99) — MUST NOT leak!
        let mut routes = Table::default();
        routes.insert(
            "0.0.0.0/0".parse().unwrap(),
            RouteAction::Wireguard(PeerId(99)),
        );
        let mut router = Router::default().with_split_route(Some(rt));
        router.replace(routes);

        let pkt = v4_tcp_packet(Ipv4Addr::new(100, 64, 0, 2), dst_openai, 51000, 443, b"x");
        let mut wg_out = Vec::new();
        let mut loopback_out = Vec::new();
        assert_eq!(
            router.route_vec_into(vec![pkt.clone()], &mut wg_out, &mut loopback_out),
            FastVecResult::Empty
        );
        assert!(wg_out.is_empty());
        assert!(loopback_out.is_empty());
        // Also verify route_vec_fast and route() enforce fail-closed.
        assert!(matches!(
            router.route_vec_fast(vec![pkt.clone()]),
            FastResult::Empty
        ));
        assert_eq!(router.route(vec![pkt]), Result::default());
    }

    #[test]
    fn split_route_never_hijacks_loopback_transports() {
        // Policy blocks everything by default — MagicDNS & PeerAPI loopback MUST still win.
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": {},
                "rules": [],
                "default": "block"
            }"#,
        )
        .unwrap();
        let rt = Arc::new(ts_split_route::SplitRouteRuntime::new(policy));

        let magicdns: OverlayTransportId = 42.into();
        let peerapi: OverlayTransportId = 99.into();
        let mut routes = Table::default();
        routes.insert(
            "100.100.100.100/32".parse().unwrap(),
            RouteAction::Loopback(magicdns),
        );
        routes.insert(
            "100.64.255.1/32".parse().unwrap(),
            RouteAction::Loopback(peerapi),
        );
        routes.insert(
            "0.0.0.0/0".parse().unwrap(),
            RouteAction::Wireguard(PeerId(1)),
        );

        let mut router = Router::default().with_split_route(Some(rt));
        router.replace(routes);

        let dns_pkt = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(100, 100, 100, 100),
            53000,
            53,
            b"dns",
        );
        let api_pkt = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(100, 64, 255, 1),
            53001,
            8080,
            b"api",
        );
        let blocked_pkt = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            53002,
            443,
            b"drop",
        );

        let mut wg_out = Vec::new();
        let mut loopback_out = Vec::new();
        assert_eq!(
            router.route_vec_into(
                vec![dns_pkt.clone(), api_pkt.clone(), blocked_pkt],
                &mut wg_out,
                &mut loopback_out,
            ),
            FastVecResult::General
        );
        assert!(wg_out.is_empty());
        let got_lb: HashMap<OverlayTransportId, Vec<PacketMut>> = loopback_out.drain(..).collect();
        assert_eq!(got_lb.get(&magicdns), Some(&vec![dns_pkt]));
        assert_eq!(got_lb.get(&peerapi), Some(&vec![api_pkt]));
    }

    #[test]
    fn split_route_ipv6_extension_headers_and_swap_preservation() {
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": {},
                "rules": [
                    {
                        "name": "https-v6",
                        "when": "port == 443",
                        "target": "exit:tokyo"
                    }
                ],
                "default": "direct"
            }"#,
        )
        .unwrap();
        let rt = Arc::new(ts_split_route::SplitRouteRuntime::new(policy));
        rt.update_peer_health("tokyo", PeerId(7), true, Some(25));

        let mut router = Router::default().with_split_route(Some(rt));
        // Replace table with a new one and verify split_route is preserved.
        let mut routes = Table::default();
        routes.insert(
            "::/0".parse().unwrap(),
            RouteAction::Wireguard(PeerId(99)),
        );
        router.replace(routes);

        let pkt = v6_tcp_packet_with_ext_headers(
            "fd7a:115c:a1e0::1".parse().unwrap(),
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
            54321,
            443,
            b"v6",
        );
        let mut wg_out = Vec::new();
        let mut loopback_out = Vec::new();
        assert_eq!(
            router.route_vec_into(vec![pkt.clone()], &mut wg_out, &mut loopback_out),
            FastVecResult::SingleWireguard(PeerId(7), vec![pkt])
        );
    }

    #[test]
    fn split_route_never_hijacks_drop_none_loopback_or_specific_mesh_routes() {
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": {},
                "rules": [],
                "default": "exit:catchall"
            }"#,
        )
        .unwrap();
        let rt = Arc::new(ts_split_route::SplitRouteRuntime::new(policy));
        rt.update_peer_health("catchall", PeerId(77), true, Some(10));

        // 1. Empty table (expired/unsigned node) MUST stay fail-closed (never hijacked).
        let empty_router = Router::default().with_split_route(Some(Arc::clone(&rt)));
        let internet_pkt = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            55000,
            443,
            b"hi",
        );
        let mut wg_out = Vec::new();
        let mut lb_out = Vec::new();
        assert_eq!(
            empty_router.route_vec_into(vec![internet_pkt.clone()], &mut wg_out, &mut lb_out),
            FastVecResult::Empty
        );

        // 2. Populated table with Drop notch-out, Loopback, /32 mesh peer, and 0.0.0.0/0 default.
        let magicdns: OverlayTransportId = 10.into();
        let mut routes = Table::default();
        routes.insert("0.0.0.0/0".parse().unwrap(), RouteAction::Wireguard(PeerId(1)));
        routes.insert("169.254.0.0/16".parse().unwrap(), RouteAction::Drop);
        routes.insert(
            "100.100.100.100/32".parse().unwrap(),
            RouteAction::Loopback(magicdns),
        );
        routes.insert(
            "100.64.0.5/32".parse().unwrap(),
            RouteAction::Wireguard(PeerId(5)),
        );
        let mut router = Router::default().with_split_route(Some(rt));
        router.replace(routes);

        let drop_pkt = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(169, 254, 169, 254),
            55001,
            80,
            b"meta",
        );
        let lb_pkt = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(100, 100, 100, 100),
            55002,
            53,
            b"dns",
        );
        let mesh_pkt = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(100, 64, 0, 5),
            55003,
            22,
            b"ssh",
        );

        assert_eq!(
            router.route_vec_into(
                vec![drop_pkt, lb_pkt.clone(), mesh_pkt.clone(), internet_pkt.clone()],
                &mut wg_out,
                &mut lb_out,
            ),
            FastVecResult::General
        );
        let wg_map: HashMap<PeerId, Vec<PacketMut>> = wg_out.drain(..).collect();
        let lb_map: HashMap<OverlayTransportId, Vec<PacketMut>> = lb_out.drain(..).collect();
        // Drop notch-out dropped, Loopback preserved, /32 mesh peer -> PeerId(5), 0.0.0.0/0 -> PeerId(77).
        assert_eq!(lb_map.get(&magicdns), Some(&vec![lb_pkt]));
        assert_eq!(wg_map.get(&PeerId(5)), Some(&vec![mesh_pkt]));
        assert_eq!(wg_map.get(&PeerId(77)), Some(&vec![internet_pkt]));
        assert_eq!(wg_map.len(), 2);
    }

    #[test]
    fn split_route_fails_closed_on_malformed_fragments_and_deep_ipv6_ext_headers() {
        let policy = ts_split_route::SplitPolicy::from_jsonc(
            r#"{
                "groups": {},
                "rules": [],
                "default": "exit:tokyo"
            }"#,
        )
        .unwrap();
        let rt = Arc::new(ts_split_route::SplitRouteRuntime::new(policy));
        rt.update_peer_health("tokyo", PeerId(7), true, Some(20));

        let mut routes = Table::default();
        routes.insert("0.0.0.0/0".parse().unwrap(), RouteAction::Wireguard(PeerId(99)));
        routes.insert("::/0".parse().unwrap(), RouteAction::Wireguard(PeerId(99)));
        let mut router = Router::default().with_split_route(Some(rt));
        router.replace(routes);

        // Case 1: IPv4 bad IHL (< 5) -> parse_flow_key == None -> Dropped (never falls back to PeerId(99)).
        let mut bad_ihl = PacketMut::new(40);
        bad_ihl[0] = 0x44; // version=4, ihl=4 (< 5)
        bad_ihl[9] = 6;
        bad_ihl[12..16].copy_from_slice(&[100, 64, 0, 2]);
        bad_ihl[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert!(parse_flow_key(bad_ihl.as_ref()).is_none());

        // Case 2: Non-initial IPv4 fragment (frag_offset > 0) -> parse_flow_key == None -> Dropped.
        let mut v4_frag = v4_tcp_packet(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            50000,
            443,
            b"frag",
        );
        v4_frag[6] = 0x00;
        v4_frag[7] = 0x08; // frag_offset = 8
        assert!(parse_flow_key(v4_frag.as_ref()).is_none());

        // Case 3: > 8 IPv6 extension headers (9 Hop-by-Hop headers) -> parse_flow_key == None -> Dropped.
        let mut v6_deep = Vec::with_capacity(40 + 9 * 8 + 20);
        v6_deep.extend_from_slice(&[0x60, 0, 0, 0]);
        let payload_len = (9 * 8 + 20) as u16;
        v6_deep.extend_from_slice(&payload_len.to_be_bytes());
        v6_deep.push(0); // Hop-by-Hop
        v6_deep.push(64);
        v6_deep.extend_from_slice(&"fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap().octets());
        v6_deep.extend_from_slice(
            &"2606:2800:220:1:248:1893:25c8:1946"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        for i in 0..9 {
            let next = if i == 8 { 6 } else { 0 };
            v6_deep.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
        }
        v6_deep.extend_from_slice(&[0x12, 0x34, 0x01, 0xBB]);
        v6_deep.extend_from_slice(&[0u8; 16]);
        let v6_deep_pkt = PacketMut::from(v6_deep);
        assert!(parse_flow_key(v6_deep_pkt.as_ref()).is_none());

        // Case 4: Non-initial IPv6 fragment -> parse_flow_key == None -> Dropped.
        let mut v6_frag = Vec::with_capacity(40 + 8 + 20);
        v6_frag.extend_from_slice(&[0x60, 0, 0, 0]);
        v6_frag.extend_from_slice(&28u16.to_be_bytes());
        v6_frag.push(44); // Fragment header
        v6_frag.push(64);
        v6_frag.extend_from_slice(&"fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap().octets());
        v6_frag.extend_from_slice(
            &"2606:2800:220:1:248:1893:25c8:1946"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6_frag.extend_from_slice(&[6, 0, 0x00, 0x08, 0, 0, 0, 1]); // frag_offset = 1
        v6_frag.extend_from_slice(&[0u8; 20]);
        let v6_frag_pkt = PacketMut::from(v6_frag);
        assert!(parse_flow_key(v6_frag_pkt.as_ref()).is_none());

        let mut wg_out = Vec::new();
        let mut lb_out = Vec::new();
        assert_eq!(
            router.route_vec_into(
                vec![bad_ihl, v4_frag, v6_deep_pkt, v6_frag_pkt],
                &mut wg_out,
                &mut lb_out,
            ),
            FastVecResult::Empty
        );
    }
}
