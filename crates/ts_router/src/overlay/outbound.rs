//! Outbound overlay routing, for originating from the local device.

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use ts_bart::{RoutingTable, Table};
use ts_packet::{
    PacketMut,
    pool::{acquire_packet_vec, recycle_packet_vec},
};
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

impl Router {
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
        let mut cached_addr: Option<IpAddr> = None;
        let mut cached_hop = CachedHop::Drop;
        let mut active_wg: Option<(PeerId, Vec<PacketMut>)> = None;
        self.route_into(
            iter,
            lower,
            &mut cached_addr,
            &mut cached_hop,
            &mut active_wg,
            &mut ret,
        );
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
}
