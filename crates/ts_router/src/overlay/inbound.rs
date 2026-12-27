//! Inbound overlay routing, for packets originating from remote peers.

use std::{collections::HashMap, net::IpAddr, sync::Arc};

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
#[derive(Clone, Default)]
pub struct Router {
    table: Arc<Table<RouteAction>>,
}

/// The result of routing a batch of packets.
pub type Result = HashMap<OverlayTransportId, Vec<PacketMut>>;

/// Allocation-free fast outcome when an inbound batch delivers to at most one overlay transport.
#[derive(Debug)]
pub enum FastResult {
    /// Every packet in the batch was dropped.
    Empty,
    /// Every surviving packet delivers to a single overlay transport (kept in place in `packets`).
    Single(OverlayTransportId, Vec<PacketMut>),
    /// Multi-overlay fallback.
    Many(Result),
}

impl Router {
    #[inline]
    fn resolve_target(&self, addr: IpAddr) -> Option<OverlayTransportId> {
        match self.table.lookup(addr) {
            Some(&RouteAction::ToOverlay(key)) => Some(key),
            Some(RouteAction::Drop) => {
                tracing::trace!(%addr, "route_inbound: explicit drop");
                None
            }
            None => {
                tracing::trace!(%addr, "route_inbound: no route");
                None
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
            FastResult::Empty => HashMap::new(),
            FastResult::Single(id, vec) => HashMap::from([(id, vec)]),
            FastResult::Many(map) => map,
        }
    }

    /// Zero-`HashMap` fast path: keeps single-overlay batches in place inside `packets` without
    /// allocating a `HashMap` or moving `PacketMut` headers to a second `Vec`.
    pub fn route_vec_fast(&self, mut packets: Vec<PacketMut>) -> FastResult {
        if packets.is_empty() {
            recycle_packet_vec(packets);
            return FastResult::Empty;
        }

        let mut cached_addr: Option<IpAddr> = None;
        let mut cached_target: Option<OverlayTransportId> = None;
        let mut single_target: Option<OverlayTransportId> = None;
        let mut write = 0usize;
        let len = packets.len();
        let mut idx = 0usize;

        while idx < len {
            let Some(addr) = packets[idx].get_dst_addr() else {
                idx += 1;
                continue;
            };
            let target = if cached_addr == Some(addr) {
                cached_target
            } else {
                let resolved = self.resolve_target(addr);
                cached_addr = Some(addr);
                cached_target = resolved;
                resolved
            };
            match target {
                None => {
                    idx += 1;
                }
                Some(key) if single_target.is_none() || single_target == Some(key) => {
                    single_target = Some(key);
                    if write != idx {
                        packets.swap(write, idx);
                    }
                    write += 1;
                    idx += 1;
                }
                Some(_) => {
                    let mut out: Result = HashMap::new();
                    let mut tail = packets.split_off(idx);
                    if write < packets.len() {
                        ts_packet::pool::recycle_batch(packets.drain(write..));
                    }
                    let mut active = match single_target {
                        Some(id) => Some((id, packets)),
                        None => {
                            recycle_packet_vec(packets);
                            None
                        }
                    };
                    self.route_into(
                        tail.drain(..),
                        0,
                        &mut cached_addr,
                        &mut cached_target,
                        &mut active,
                        &mut out,
                    );
                    recycle_packet_vec(tail);
                    Self::flush_active(active, &mut out);
                    return FastResult::Many(out);
                }
            }
        }

        if write < packets.len() {
            ts_packet::pool::recycle_batch(packets.drain(write..));
        }
        match single_target {
            Some(id) if !packets.is_empty() => FastResult::Single(id, packets),
            _ => {
                recycle_packet_vec(packets);
                FastResult::Empty
            }
        }
    }

    fn flush_active(active: Option<(OverlayTransportId, Vec<PacketMut>)>, out: &mut Result) {
        if let Some((key, mut vec)) = active {
            if let Some(existing) = out.get_mut(&key) {
                existing.append(&mut vec);
                recycle_packet_vec(vec);
            } else {
                out.insert(key, vec);
            }
        }
    }

    fn route_iter(&self, iter: impl Iterator<Item = PacketMut>, lower: usize) -> Result {
        let mut out: Result = HashMap::new();
        let mut cached_addr: Option<IpAddr> = None;
        let mut cached_target: Option<OverlayTransportId> = None;
        let mut active: Option<(OverlayTransportId, Vec<PacketMut>)> = None;
        self.route_into(
            iter,
            lower,
            &mut cached_addr,
            &mut cached_target,
            &mut active,
            &mut out,
        );
        Self::flush_active(active, &mut out);
        out
    }

    fn route_into(
        &self,
        iter: impl Iterator<Item = PacketMut>,
        lower: usize,
        cached_addr: &mut Option<IpAddr>,
        cached_target: &mut Option<OverlayTransportId>,
        active: &mut Option<(OverlayTransportId, Vec<PacketMut>)>,
        out: &mut Result,
    ) {
        for packet in iter {
            let Some(addr) = packet.get_dst_addr() else {
                ts_packet::pool::recycle_packet(packet);
                continue;
            };
            let target = if *cached_addr == Some(addr) {
                *cached_target
            } else {
                let resolved = self.resolve_target(addr);
                *cached_addr = Some(addr);
                *cached_target = resolved;
                resolved
            };
            let Some(key) = target else {
                ts_packet::pool::recycle_packet(packet);
                continue;
            };
            match active {
                Some((cur_key, vec)) if *cur_key == key => vec.push(packet),
                Some((cur_key, vec)) => {
                    let mut next_vec = out.remove(&key).unwrap_or_else(|| acquire_packet_vec(0));
                    next_vec.push(packet);
                    let prev_key = std::mem::replace(cur_key, key);
                    let prev_vec = std::mem::replace(vec, next_vec);
                    match out.entry(prev_key) {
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
                    let mut next_vec = out
                        .remove(&key)
                        .unwrap_or_else(|| acquire_packet_vec(lower));
                    next_vec.push(packet);
                    *active = Some((key, next_vec));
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

    #[test]
    fn route_vec_fast_preserves_single_overlay_and_multi_overlay_batches() {
        let mut routes = Table::default();
        routes.insert(
            "100.64.0.1/32".parse().unwrap(),
            RouteAction::ToOverlay(1.into()),
        );
        routes.insert(
            "100.64.0.2/32".parse().unwrap(),
            RouteAction::ToOverlay(2.into()),
        );
        let mut router = Router::default();
        router.swap(routes);

        let p1 = v4_packet("100.64.0.1".parse().unwrap(), b"p1");
        let drop1 = v4_packet("8.8.8.8".parse().unwrap(), b"drop");
        let p2 = v4_packet("100.64.0.1".parse().unwrap(), b"p2");
        match router.route_vec_fast(vec![drop1.clone(), p1.clone(), drop1, p2.clone()]) {
            FastResult::Single(id, pkts) => {
                assert_eq!(id, 1.into());
                assert_eq!(pkts, vec![p1.clone(), p2.clone()]);
            }
            other => panic!("expected Single, got {other:?}"),
        }

        let q1 = v4_packet("100.64.0.2".parse().unwrap(), b"q1");
        match router.route_vec_fast(vec![p1.clone(), q1.clone(), p2.clone()]) {
            FastResult::Many(map) => {
                assert_eq!(
                    map,
                    HashMap::from([(1.into(), vec![p1, p2]), (2.into(), vec![q1])])
                );
            }
            other => panic!("expected Many, got {other:?}"),
        }
    }

    #[test]
    fn cloned_router_snapshot_is_isolated_from_subsequent_swap() {
        let mut initial = Table::default();
        initial.insert(
            "100.64.0.1/32".parse().unwrap(),
            RouteAction::ToOverlay(1.into()),
        );
        let mut router = Router::default();
        router.swap(initial);

        let snap = router.clone();

        let mut updated = Table::default();
        updated.insert(
            "100.64.0.1/32".parse().unwrap(),
            RouteAction::ToOverlay(2.into()),
        );
        let prev = router.swap(updated);
        assert_eq!(prev.size4(), 1);

        let pkt = v4_packet("100.64.0.1".parse().unwrap(), b"x");
        match snap.route_vec_fast(vec![pkt.clone()]) {
            FastResult::Single(id, _) => assert_eq!(id, 1.into()),
            other => panic!("expected snapshot to route to overlay 1, got {other:?}"),
        }
        match router.route_vec_fast(vec![pkt]) {
            FastResult::Single(id, _) => assert_eq!(id, 2.into()),
            other => panic!("expected live router to route to overlay 2, got {other:?}"),
        }
    }
}
