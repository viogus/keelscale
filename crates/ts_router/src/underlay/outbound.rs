//! Outbound underlay routing, for originating from the local device.

use std::collections::HashMap;

use hashbrown::HashMap as FastHashMap;
use ts_packet::{PacketMut, pool::recycle_packet_vec};
use ts_transport::{PeerId, UnderlayTransportId};

/// Routes packets that originate from the local device.
#[derive(Clone, Default)]
pub struct Router {
    /// The transport to use for sending to each wireguard peer.
    pub table: FastHashMap<PeerId, UnderlayTransportId>,
}

/// The outcome of routing packets.
pub type Result = HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>>;

impl Router {
    /// Assigns a batch of packets to their next hop.
    ///
    /// Packets that don't match any routes are dropped.
    pub fn route(&self, batches: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>) -> Result {
        let mut ret = Result::default();

        for (peer_id, packets) in batches {
            if let Some(transport) = self.table.get(&peer_id) {
                match ret.entry((*transport, peer_id)) {
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(packets);
                    }
                    std::collections::hash_map::Entry::Occupied(mut e) => {
                        let mut packets = packets;
                        e.get_mut().append(&mut packets);
                        recycle_packet_vec(packets);
                    }
                }
            } else {
                recycle_packet_vec(packets);
            }
        }

        ret
    }

    /// Assigns peer packet batches to their underlay transport directly into `out` without
    /// allocating an intermediate `HashMap`.
    ///
    /// Duplicate `(UnderlayTransportId, PeerId)` batches are merged in FIFO order and empty or
    /// unroutable batches are recycled back to `ts_packet::pool`.
    pub fn route_into_vec(
        &self,
        batches: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
        out: &mut Vec<((UnderlayTransportId, PeerId), Vec<PacketMut>)>,
    ) {
        for (_, v) in out.drain(..) {
            recycle_packet_vec(v);
        }
        for (peer_id, mut packets) in batches {
            if packets.is_empty() {
                recycle_packet_vec(packets);
                continue;
            }
            if let Some(&transport) = self.table.get(&peer_id) {
                let key = (transport, peer_id);
                if let Some((_, existing)) = out.iter_mut().find(|(k, _)| *k == key) {
                    existing.append(&mut packets);
                    recycle_packet_vec(packets);
                } else {
                    out.push((key, packets));
                }
            } else {
                recycle_packet_vec(packets);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_outbound_underlay() {
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);
        let peer_c = PeerId(3);
        let peer_d = PeerId(4);
        let peer_e = PeerId(5);
        let transport_a = 5.into();
        let transport_b = 6.into();
        let transport_c = 7.into();

        let mut router = Router::default();
        router.table.insert(peer_a, transport_b);
        router.table.insert(peer_b, transport_a);
        router.table.insert(peer_c, transport_b);
        router.table.insert(peer_e, transport_c);

        let mut got = router.route([
            (peer_a, vec![b"foo".into(), b"bar".into()]),
            (peer_b, vec![b"qux".into(), b"xyzzy".into()]),
            (peer_c, vec![b"frobozz".into(), b"zork".into()]),
            (peer_d, vec![b"frotz".into(), b"get lamp".into()]),
        ]);

        let mut want = Result::from([
            ((transport_b, peer_a), vec![b"foo".into(), b"bar".into()]),
            ((transport_a, peer_b), vec![b"qux".into(), b"xyzzy".into()]),
            (
                (transport_b, peer_c),
                vec![b"frobozz".into(), b"zork".into()],
            ),
        ]);

        // Hashmap traversal is non-deterministic, so packets from different peers may be reordered.
        // For the test, sort everything.
        for pkts in got.values_mut() {
            pkts.sort();
        }
        for pkts in want.values_mut() {
            pkts.sort();
        }

        let mut got = got.into_iter().collect::<Vec<_>>();
        let mut want = want.into_iter().collect::<Vec<_>>();

        got.sort();
        want.sort();

        assert_eq!(got, want);
    }

    #[test]
    fn route_into_vec_merges_duplicate_peer_batches_and_drops_unroutable() {
        let peer_a = PeerId(1);
        let peer_b = PeerId(2);
        let peer_c = PeerId(3);
        let peer_unrouted = PeerId(4);
        let transport_x: UnderlayTransportId = 5.into();
        let transport_y: UnderlayTransportId = 6.into();

        let mut router = Router::default();
        router.table.insert(peer_a, transport_y);
        router.table.insert(peer_b, transport_x);
        router.table.insert(peer_c, transport_y);

        let mut out = vec![((99.into(), PeerId(99)), vec![PacketMut::from(&b"stale"[..])])];
        router.route_into_vec(
            [
                (peer_a, vec![b"a1".into()]),
                (peer_b, Vec::new()),
                (peer_c, vec![b"c1".into(), b"c2".into()]),
                (peer_unrouted, vec![b"drop".into()]),
                (peer_a, vec![b"a2".into()]),
                (peer_b, vec![b"b1".into()]),
            ],
            &mut out,
        );

        assert_eq!(
            out,
            vec![
                ((transport_y, peer_a), vec![b"a1".into(), b"a2".into()]),
                ((transport_y, peer_c), vec![b"c1".into(), b"c2".into()]),
                ((transport_x, peer_b), vec![b"b1".into()]),
            ]
        );
    }
}
