//! Inbound overlay routing, for packets originating from remote peers.

use std::{collections::HashMap, net::IpAddr};

use ts_bart::{RoutingTable, Table};
use ts_packet::{
    PacketMut,
    pool::{acquire_packet_vec, recycle_packet_vec},
};
use ts_transport::OverlayTransportId;

/// An inbound routing action.
#[derive(Debug, Clone)]
pub enum RouteAction {
    /// Drop the packet. This is semantically equivalent to having no route, and can be used
    /// to notch out a set of addresses from a larger route.
    Drop,
    /// Deliver the packet to the given overlay transport.
    ToOverlay(OverlayTransportId),
}

/// Routes packets that originate from remote peers.
#[derive(Default)]
pub struct Router {
    table: Table<RouteAction>,
}

/// The result of routing a batch of packets.
pub type Result = HashMap<OverlayTransportId, Vec<PacketMut>>;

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
        let mut out: Result = HashMap::new();
        let mut cached_addr: Option<IpAddr> = None;
        let mut cached_target: Option<OverlayTransportId> = None;
        // Fast path: keep the current target's Vec in a local variable so consecutive packets to
        // the same overlay transport (99.9% of batches) avoid repeated `HashMap` lookups.
        let mut active: Option<(OverlayTransportId, Vec<PacketMut>)> = None;

        for packet in iter {
            let Some(addr) = packet.get_dst_addr() else {
                continue;
            };
            let target = if cached_addr == Some(addr) {
                cached_target
            } else {
                let resolved = match self.table.lookup(addr) {
                    Some(&RouteAction::ToOverlay(key)) => Some(key),
                    Some(RouteAction::Drop) => {
                        tracing::trace!(%addr, "route_inbound: explicit drop");
                        None
                    }
                    None => {
                        tracing::trace!(%addr, "route_inbound: no route");
                        None
                    }
                };
                cached_addr = Some(addr);
                cached_target = resolved;
                resolved
            };
            let Some(key) = target else {
                continue;
            };
            match &mut active {
                Some((cur_key, vec)) if *cur_key == key => vec.push(packet),
                Some((cur_key, vec)) => {
                    let mut next_vec = out.remove(&key).unwrap_or_default();
                    next_vec.push(packet);
                    let prev_key = std::mem::replace(cur_key, key);
                    let prev_vec = std::mem::replace(vec, next_vec);
                    out.entry(prev_key)
                        .or_insert_with(|| acquire_packet_vec(0))
                        .extend(prev_vec);
                }
                None => {
                    let mut next_vec = out
                        .remove(&key)
                        .unwrap_or_else(|| acquire_packet_vec(lower));
                    next_vec.push(packet);
                    active = Some((key, next_vec));
                }
            }
        }
        if let Some((key, vec)) = active {
            if let Some(existing) = out.get_mut(&key) {
                existing.extend(vec);
            } else {
                out.insert(key, vec);
            }
        }
        out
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
    fn test_inbound_overlay() {
        let mut routes = Table::default();
        routes.insert(
            "1.2.3.4/32".parse().unwrap(),
            RouteAction::ToOverlay(1.into()),
        );
        routes.insert(
            "2.3.4.0/24".parse().unwrap(),
            RouteAction::ToOverlay(2.into()),
        );
        routes.insert("2.3.4.5/32".parse().unwrap(), RouteAction::Drop);

        let mut router = Router::default();
        let prev = router.swap(routes);
        assert_eq!(prev.size4(), 0);
        assert_eq!(prev.size6(), 0);

        let pkts = vec![
            v4_packet("1.2.3.4".parse().unwrap(), b"for transport 1"),
            v4_packet("2.3.4.1".parse().unwrap(), b"for transport 2"),
            v4_packet("2.3.4.5".parse().unwrap(), b"drop"),
            v4_packet("2.3.4.10".parse().unwrap(), b"for transport 2"),
        ];
        let mut got = router.route(pkts.clone());
        let mut want = HashMap::from([
            (1.into(), vec![pkts[0].clone()]),
            (2.into(), vec![pkts[1].clone(), pkts[3].clone()]),
        ]);

        // Hashmap traversal is non-deterministic, so packets from different peers may be reordered.
        // For the test, sort everything.
        for pkts in got.values_mut() {
            pkts.sort();
        }
        for pkts in want.values_mut() {
            pkts.sort();
        }

        assert_eq!(got, want);
    }

    /// A packet whose destination matches NO route is dropped (the `None => None` arm). This is the
    /// structural analogue of Go filter's `local4`/`local6` destination-local precondition: only a
    /// packet whose dst has a local overlay route is delivered. It is what bounds the dataplane's
    /// unconditional inbound TSMP accept to local destinations — a TSMP packet to an unrouted dst
    /// still gets dropped here, after the filter admitted it, exactly as Go's `local4` gate runs
    /// before the `case TSMP: Accept`. (AND is order-independent, so accept-then-route-drop matches
    /// Go's gate-then-accept.)
    #[test]
    fn unrouted_dst_is_dropped() {
        let mut routes = Table::default();
        routes.insert(
            "100.64.0.1/32".parse().unwrap(),
            RouteAction::ToOverlay(1.into()),
        );
        let mut router = Router::default();
        router.swap(routes);

        // A local dst (has a route) is delivered; an unrouted dst (no route at all) is dropped.
        let local = v4_packet("100.64.0.1".parse().unwrap(), b"local");
        let unrouted = v4_packet("8.8.8.8".parse().unwrap(), b"no route");
        let got = router.route(vec![local.clone(), unrouted]);

        assert_eq!(
            got,
            HashMap::from([(1.into(), vec![local])]),
            "only the routed-local dst is delivered; the unrouted dst is dropped"
        );
    }
}
