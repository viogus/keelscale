//! Outbound overlay routing, for originating from the local device.

use std::{collections::HashMap, net::IpAddr};

use ts_bart::{RoutingTable, Table};
use ts_packet::{
    PacketMut,
    pool::{acquire_packet_vec, recycle_packet, recycle_packet_vec},
};
use ts_transport::{OverlayTransportId, PeerId};

/// An outbound routing action.
#[derive(Debug, Clone)]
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
#[derive(Default)]
pub struct Router {
    table: Table<RouteAction>,
}

/// The result of routing a batch of packets.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Result {
    /// Packets to send through wireguard.
    pub to_wireguard: HashMap<PeerId, Vec<PacketMut>>,
    /// Packets to return to a local transport.
    pub loopback: HashMap<OverlayTransportId, Vec<PacketMut>>,
}

impl Router {
    /// Assigns a batch of packets to their next hop.
    ///
    /// Packets that don't match any routes are dropped.
    pub fn route(&self, packets: impl IntoIterator<Item = PacketMut>) -> Result {
        let iter = packets.into_iter();
        let (lower, _) = iter.size_hint();
        self.route_iter(iter, lower)
    }

    /// Route a packet vector, reusing both the input and output vector allocations.
    pub fn route_vec(&self, mut packets: Vec<PacketMut>) -> Result {
        let lower = packets.len();
        let out = self.route_iter(packets.drain(..), lower);
        recycle_packet_vec(packets);
        out
    }

    fn route_iter(&self, iter: impl Iterator<Item = PacketMut>, lower: usize) -> Result {
        #[derive(Clone, Copy)]
        enum CachedHop {
            Drop,
            Wireguard(PeerId),
            Loopback(OverlayTransportId),
        }

        let mut ret = Result::default();
        let mut cached_addr: Option<IpAddr> = None;
        let mut cached_hop = CachedHop::Drop;
        let mut active_wg: Option<(PeerId, Vec<PacketMut>)> = None;

        for packet in iter {
            let Some(addr) = packet.get_dst_addr() else {
                recycle_packet(packet);
                continue;
            };
            let hop = if cached_addr == Some(addr) {
                cached_hop
            } else {
                let resolved = match self.table.lookup(addr) {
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
                };
                cached_addr = Some(addr);
                cached_hop = resolved;
                resolved
            };
            match hop {
                CachedHop::Wireguard(peer) => match &mut active_wg {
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
                        active_wg = Some((peer, next_vec));
                    }
                },
                CachedHop::Loopback(id) => {
                    ret.loopback
                        .entry(id)
                        .or_insert_with(|| acquire_packet_vec(0))
                        .push(packet);
                }
                CachedHop::Drop => {
                    recycle_packet(packet);
                }
            }
        }
        if let Some((peer, mut vec)) = active_wg {
            if let Some(existing) = ret.to_wireguard.get_mut(&peer) {
                existing.append(&mut vec);
                recycle_packet_vec(vec);
            } else {
                ret.to_wireguard.insert(peer, vec);
            }
        }

        ret
    }

    /// Replaces the router's current routes with the provided ones.
    ///
    /// Returns the previous set of routes.
    pub fn swap(&mut self, routes: Table<RouteAction>) -> Table<RouteAction> {
        std::mem::replace(&mut self.table, routes)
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
}
