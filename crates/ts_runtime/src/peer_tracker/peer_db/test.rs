use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
};

use proptest::{
    collection::{hash_set, vec},
    prelude::any,
    strategy::Strategy,
};
use rand::{
    RngExt,
    distr::{Alphanumeric, SampleString},
};
use ts_control::TailnetAddress;

use super::*;

fn rand_string(rng: &mut dyn rand::Rng, max_len: usize) -> String {
    let len = rng.random_range(1..max_len);
    Alphanumeric.sample_string(rng, len)
}

fn rand_route(rng: &mut dyn rand::Rng) -> ipnet::IpNet {
    if rng.random::<bool>() {
        let ip = rand_ipv4(rng);
        ipnet::Ipv4Net::new(ip, rand::random_range(0..=32))
            .unwrap()
            .trunc()
            .into()
    } else {
        let ip = rand_ipv6(rng);
        ipnet::Ipv6Net::new(ip, rand::random_range(0..=128))
            .unwrap()
            .trunc()
            .into()
    }
}

fn rand_ipv4(rng: &mut dyn rand::Rng) -> Ipv4Addr {
    Ipv4Addr::from_octets(rng.random::<[u8; 4]>())
}

fn rand_ipv6(rng: &mut dyn rand::Rng) -> Ipv6Addr {
    Ipv6Addr::from_segments(rng.random::<[u16; 8]>())
}

fn rand_tailnet_ipv4(rng: &mut dyn rand::Rng) -> Ipv4Addr {
    loop {
        let ip = Ipv4Addr::new(
            100,
            rng.random_range(64..=127),
            rng.random::<u8>(),
            rng.random::<u8>(),
        );
        if ts_control::is_valid_self_v4_prefix(ip.into()) {
            return ip;
        }
    }
}

fn rand_tailnet_ipv6(rng: &mut dyn rand::Rng) -> Ipv6Addr {
    loop {
        let segs = rng.random::<[u16; 5]>();
        let ip = Ipv6Addr::new(
            0xfd7a, 0x115c, 0xa1e0, segs[0], segs[1], segs[2], segs[3], segs[4],
        );
        if ts_control::is_valid_self_v6_prefix(ip.into()) {
            return ip;
        }
    }
}

fn rand_node() -> Node {
    let mut rng = rand::rng();
    let tailnet_address = TailnetAddress {
        ipv4: rand_tailnet_ipv4(&mut rng).into(),
        ipv6: rand_tailnet_ipv6(&mut rng).into(),
    };

    Node {
        stable_id: StableNodeId(rand_string(&mut rng, 32)),
        addresses: vec![tailnet_address.ipv4.into(), tailnet_address.ipv6.into()],
        tailnet_address,
        node_key: ts_keys::NodePrivateKey::from(rng.random::<[u8; 32]>()).public_key(),
        disco_key: rng
            .random::<bool>()
            .then_some(rng.random::<[u8; 32]>().into()),
        machine_key: rng
            .random::<bool>()
            .then_some(rng.random::<[u8; 32]>().into()),
        id: rng.random(),
        accepted_routes: (0..rng.random_range(0..32))
            .map(|_| rand_route(&mut rng))
            .collect(),

        hostname: rand_string(&mut rng, 32),
        user_id: rng.random(),
        tailnet: rng.random::<bool>().then_some(rand_string(&mut rng, 32)),

        node_key_expiry: None,
        expired: false,
        online: None,
        last_seen: None,
        underlay_addresses: vec![],
        derp_region: rng
            .random::<bool>()
            .then_some(ts_derp::RegionId(rng.random())),

        tags: (0..rng.random_range(0..8))
            .map(|_| rand_string(&mut rng, 32))
            .collect(),

        cap: Default::default(),
        cap_map: Default::default(),
        peerapi_port: None,
        peerapi_dns_proxy: false,
        is_wireguard_only: false,
        exit_node_dns_resolvers: vec![],
        peer_relay: false,
        ssh_host_keys: vec![],
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
    }
}

fn validate_indices(db: &PeerDb, node: &Node, id: PeerId) {
    let ipv4 = IpAddr::from(node.tailnet_address.ipv4.addr());
    let ipv6 = IpAddr::from(node.tailnet_address.ipv6.addr());
    let fqdn = node.fqdn_opt(false);

    let mut keys: Vec<&dyn IndexedField> = vec![&id, &node.node_key, &node.stable_id, &node.id];

    if !ts_control::is_valid_self_v4_prefix(node.tailnet_address.ipv4) {
        assert_eq!(ipv4.lookup(db), None);
    } else {
        keys.push(&ipv4);
    }

    if !ts_control::is_valid_self_v6_prefix(node.tailnet_address.ipv6) {
        assert_eq!(ipv6.lookup(db), None);
    } else {
        keys.push(&ipv6);
    }

    if let Some(disco) = &node.disco_key {
        keys.push(disco);
    }

    if let Some(fqdn) = &fqdn {
        keys.push(fqdn);
    }

    for k in keys {
        let lookup_id = k.lookup(db).unwrap();
        assert_eq!(lookup_id, id, "wrong id for key {k:?}");

        let (lookup_id, lookup_node) = db.get(k).unwrap();
        assert_eq!(lookup_id, id, "wrong id for key {k:?}");
        assert_eq!(lookup_node, node, "wrong node for key {k:?}");
    }

    // We don't know if the hostname collides, but it should resolve to something
    node.hostname.lookup(db).unwrap();

    for &route in &node.accepted_routes {
        // Generically we don't actually know if this node has the most specific match for this
        // route, but there should at least be one match, and all matches should have at least
        // one route that (inclusively) subsets our route.

        let routes = db.get_route(route).collect::<Vec<_>>();
        assert!(!routes.is_empty());

        for (found_id, found_node) in routes {
            if found_id == id {
                assert_eq!(found_node, node);
                break;
            }

            let has_subset = found_node
                .accepted_routes
                .iter()
                .any(|found_route| route.contains(found_route));

            assert!(has_subset);
        }
    }
}

/// Assert that the node's routes are all present as the most specific routes in the
/// db.
fn assert_has_routes_exact(db: &PeerDb, node: &Node, id: PeerId) {
    for &route in &node.accepted_routes {
        let match_exists = db
            .get_route(route)
            .any(|(found_id, found_node)| found_id == id && found_node == node);

        assert!(match_exists);
    }
}

#[test]
fn test_indices() {
    let mut db = PeerDb::default();
    let node = rand_node();
    let id = db.upsert(&node);

    validate_indices(&db, &node, id);
    assert_has_routes_exact(&db, &node, id);
}

#[test]
fn test_names() {
    let mut db = PeerDb::default();

    let node1 = Node {
        hostname: "test".to_string(),
        tailnet: Some("ts.net".to_string()),
        ..rand_node()
    };
    let node2 = Node {
        hostname: "test".to_string(),
        tailnet: Some("ts2.net".to_string()),
        ..rand_node()
    };
    let node3 = Node {
        hostname: "test".to_string(),
        tailnet: None,
        ..rand_node()
    };

    let id1 = db.upsert(&node1);
    let id2 = db.upsert(&node2);
    let id3 = db.upsert(&node3);

    let nodes = [(id1, &node1), (id2, &node2), (id3, &node3)];

    for (id, node) in &nodes {
        validate_indices(&db, node, *id);
    }

    let (id, node) = db.get(&"test").unwrap();
    assert!(nodes.iter().any(|(x, _node)| *x == id));

    for &(x, curnode) in &nodes {
        if x == id {
            assert_eq!(node, curnode);
        } else {
            assert_ne!(node, curnode);
        }
    }

    let (id, node) = db.get(&"test.ts.net").unwrap();
    assert_eq!(id, id1);
    assert_eq!(node, &node1);

    let (id, node) = db.get(&"test.ts2.net").unwrap();
    assert_eq!(id, id2);
    assert_eq!(node, &node2);
}

#[test]
fn test_name_lookup_is_canonicalized() {
    // MagicDNS names are case-insensitive and may carry a trailing dot; lookups must match
    // regardless of the caller's casing or trailing dot (tsnet `canonMapKey` parity).
    let mut db = PeerDb::default();

    let node = Node {
        hostname: "MixedCase".to_string(),
        tailnet: Some("Tail-Scale.ts.net".to_string()),
        ..rand_node()
    };
    let id = db.upsert(&node);

    // bare hostname: any case, no tailnet component
    assert_eq!(db.get(&"mixedcase").unwrap().0, id);
    assert_eq!(db.get(&"MIXEDCASE").unwrap().0, id);

    // fqdn: any case, with and without trailing dot
    assert_eq!(db.get(&"mixedcase.tail-scale.ts.net").unwrap().0, id);
    assert_eq!(db.get(&"MixedCase.Tail-Scale.TS.NET").unwrap().0, id);
    assert_eq!(db.get(&"mixedcase.tail-scale.ts.net.").unwrap().0, id);

    // removal must also canonicalize, leaving no dangling index entries
    db.remove(&id);
    assert!(db.get(&"mixedcase").is_none());
    assert!(db.get(&"mixedcase.tail-scale.ts.net").is_none());
    assert!(db.index_state.is_empty());
}

#[test]
fn disco_key_reassigned_across_peers_no_panic() {
    // Under netmap churn, control can transiently move a disco_key from one peer to another
    // and then update the original peer. Before the fix, the old-value removal asserted the
    // disco entry still mapped back to the original peer and panicked the actor (tsr-gxq).
    let mut db = PeerDb::default();

    let disco: DiscoPublicKey = [7u8; 32].into();

    let node_a = Node {
        disco_key: Some(disco),
        ..rand_node()
    };
    let id_a = db.upsert(&node_a);

    // B claims the same disco_key (churn / transient reuse). The disco index now points at B.
    let node_b = Node {
        disco_key: Some(disco),
        ..rand_node()
    };
    let id_b = db.upsert(&node_b);
    assert_ne!(id_a, id_b);

    // Re-upsert A with no disco_key. The old-value removal must not panic even though the
    // disco entry now belongs to B.
    let node_a2 = Node {
        disco_key: None,
        ..node_a.clone()
    };
    let id_a2 = db.upsert(&node_a2);
    assert_eq!(id_a, id_a2);

    // The disco index should still resolve to the last writer (B), unharmed.
    assert_eq!(disco.lookup(&db), Some(id_b));
}

/// Ingress resolves either of a peer's two known disco keys, and refuses everything else.
///
/// This is the `PeerDb` half of Go `endpoint.checkAndUpdateDiscoKey`: a peer mid-rotation is
/// still sending under the key it has not switched away from, so that key has to attribute to
/// it — while a key nobody registered must not resolve to anything.
#[test]
fn either_known_disco_key_resolves_on_ingress() {
    let mut db = PeerDb::default();

    let active: DiscoPublicKey = [1u8; 32].into();
    let inactive: DiscoPublicKey = [2u8; 32].into();
    let stranger: DiscoPublicKey = [3u8; 32].into();

    let node = Node {
        disco_key: Some(active),
        ..rand_node()
    };
    let id = db.upsert(&node);

    assert!(
        db.peer_by_known_disco_key(&inactive).is_none(),
        "a peer with one key resolves only that key"
    );

    db.set_inactive_disco_key(id, Some(inactive));

    let (got, _, matched) = db
        .peer_by_known_disco_key(&active)
        .expect("active resolves");
    assert_eq!((got, matched), (id, DiscoKeyMatch::Active));

    let (got, _, matched) = db
        .peer_by_known_disco_key(&inactive)
        .expect("the other known key resolves too");
    assert_eq!((got, matched), (id, DiscoKeyMatch::Inactive));

    assert!(
        db.peer_by_known_disco_key(&stranger).is_none(),
        "a key in neither slot is refused — the whole security value of the check"
    );
    assert_eq!(
        inactive.lookup(&db),
        None,
        "and the send-side disco index still carries only the active key"
    );

    // Retracting it (the peer's two slots collapsed to one) removes it from ingress too.
    db.set_inactive_disco_key(id, None);
    assert!(db.peer_by_known_disco_key(&inactive).is_none());

    // Removing the peer leaves no dangling entry in either index.
    db.set_inactive_disco_key(id, Some(inactive));
    db.remove(&id);
    assert!(db.peer_by_known_disco_key(&inactive).is_none());
    assert!(db.index_state.is_empty());
}

/// Two peers transiently claiming the same key, the ingress case of
/// `disco_key_reassigned_across_peers_no_panic`.
///
/// A key that is one peer's ACTIVE key and another's stale inactive one resolves to the peer
/// actually using it — the active index is consulted first. Between two peers holding it
/// inactive, the answer is the last writer's, exactly like every other index here, and
/// retracting the loser's entry must not clobber the winner's.
#[test]
fn a_key_claimed_by_two_peers_resolves_to_the_one_using_it() {
    let mut db = PeerDb::default();

    let shared: DiscoPublicKey = [9u8; 32].into();

    let node_a = Node {
        disco_key: Some([1u8; 32].into()),
        ..rand_node()
    };
    let id_a = db.upsert(&node_a);
    db.set_inactive_disco_key(id_a, Some(shared));

    // B holds it inactive too — the later writer wins the inactive index.
    let node_b = Node {
        disco_key: Some([2u8; 32].into()),
        ..rand_node()
    };
    let id_b = db.upsert(&node_b);
    db.set_inactive_disco_key(id_b, Some(shared));
    assert_eq!(
        db.peer_by_known_disco_key(&shared)
            .map(|(id, _, m)| (id, m)),
        Some((id_b, DiscoKeyMatch::Inactive))
    );

    // A retracts its claim. The guarded remove must leave B's mapping alone.
    db.set_inactive_disco_key(id_a, None);
    assert_eq!(
        db.peer_by_known_disco_key(&shared)
            .map(|(id, _, m)| (id, m)),
        Some((id_b, DiscoKeyMatch::Inactive)),
        "retracting another peer's stale claim must not clobber the live one"
    );

    // C is actively using it. An active claim outranks any inactive one.
    let node_c = Node {
        disco_key: Some(shared),
        ..rand_node()
    };
    let id_c = db.upsert(&node_c);
    assert_eq!(
        db.peer_by_known_disco_key(&shared)
            .map(|(id, _, m)| (id, m)),
        Some((id_c, DiscoKeyMatch::Active)),
        "the peer sending under the key beats one that merely still knows it"
    );
}

#[test]
fn ip_reassigned_across_peers_no_panic() {
    // Two peers transiently share a tailnet IP during churn, then the original changes IPs.
    // Before the fix, the ip_idx old-value removal asserted ownership and panicked (tsr-gxq).
    let mut db = PeerDb::default();

    let shared = TailnetAddress {
        ipv4: Ipv4Addr::new(100, 64, 0, 1).into(),
        ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1).into(),
    };

    let node_a = Node {
        addresses: vec![shared.ipv4.into(), shared.ipv6.into()],
        tailnet_address: shared.clone(),
        ..rand_node()
    };
    let id_a = db.upsert(&node_a);

    // B claims the same tailnet IPs (churn). The ip index now points at B.
    let node_b = Node {
        addresses: vec![shared.ipv4.into(), shared.ipv6.into()],
        tailnet_address: shared.clone(),
        ..rand_node()
    };
    let id_b = db.upsert(&node_b);
    assert_ne!(id_a, id_b);

    // Re-upsert A with different IPs. The old-value removal must not panic even though the
    // shared IP entries now belong to B.
    let renumbered = TailnetAddress {
        ipv4: Ipv4Addr::new(100, 64, 0, 2).into(),
        ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2).into(),
    };
    let node_a2 = Node {
        addresses: vec![renumbered.ipv4.into(), renumbered.ipv6.into()],
        tailnet_address: renumbered,
        ..node_a.clone()
    };
    let id_a2 = db.upsert(&node_a2);
    assert_eq!(id_a, id_a2);

    // The shared IPs still resolve to the last writer (B), unharmed.
    assert_eq!(
        IpAddr::from(Ipv4Addr::new(100, 64, 0, 1)).lookup(&db),
        Some(id_b)
    );
    // A's new IP resolves to A.
    assert_eq!(
        IpAddr::from(Ipv4Addr::new(100, 64, 0, 2)).lookup(&db),
        Some(id_a)
    );
}

/// The removal path's half of the guard: a peer that LEAVES must not evict the entries a
/// successor already took over.
///
/// Control can hand a churning peer's tailnet IP, MagicDNS name, disco key or control node id
/// to a newer peer and deliver the newer peer's upsert first — which is what
/// `PeerTracker::apply_peer_update` does with every delta, since it applies upserts before
/// removals. An unconditional retraction in `IndexState::remove` then wipes the live owner's
/// rows, and a peer that is present and handshaking stops resolving by IP (whois, peerAPI
/// source checks) or by disco key until the next full netmap.
#[test]
fn a_departing_peer_does_not_evict_its_successors_index_rows() {
    let mut db = PeerDb::default();

    let shared_ips = TailnetAddress {
        ipv4: Ipv4Addr::new(100, 64, 0, 7).into(),
        ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 7).into(),
    };
    let shared_disco: DiscoPublicKey = [4u8; 32].into();
    let shared_node_key: NodePublicKey = [5u8; 32].into();
    let shared_control_id = 4242;

    let departing = Node {
        stable_id: StableNodeId("departing".to_string()),
        id: shared_control_id,
        hostname: "churny".to_string(),
        tailnet: Some("ts.net".to_string()),
        addresses: vec![shared_ips.ipv4.into(), shared_ips.ipv6.into()],
        tailnet_address: shared_ips.clone(),
        node_key: shared_node_key,
        disco_key: Some(shared_disco),
        accepted_routes: Vec::new(),
        ..rand_node()
    };
    let departing_id = db.upsert(&departing);

    // The successor inherits every one of those, and — the ordering that matters — is upserted
    // BEFORE the departing peer's removal arrives.
    let successor = Node {
        stable_id: StableNodeId("successor".to_string()),
        ..departing.clone()
    };
    let successor_id = db.upsert(&successor);
    assert_ne!(departing_id, successor_id);

    let (removed_id, _node) = db
        .remove(&departing.stable_id)
        .expect("the departing peer is still in the db under its own stable id");
    assert_eq!(removed_id, departing_id);

    assert_eq!(db.peers().len(), 1, "only the departing peer is gone");
    assert_eq!(
        departing.stable_id.lookup(&db),
        None,
        "and its own stable id no longer resolves"
    );

    for (what, got) in [
        (
            "tailnet ipv4",
            IpAddr::from(Ipv4Addr::new(100, 64, 0, 7)).lookup(&db),
        ),
        (
            "tailnet ipv6",
            IpAddr::from(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 7)).lookup(&db),
        ),
        ("hostname", "churny".lookup(&db)),
        ("fqdn", "churny.ts.net".lookup(&db)),
        ("disco key", shared_disco.lookup(&db)),
        ("node key", shared_node_key.lookup(&db)),
        ("control node id", shared_control_id.lookup(&db)),
        ("stable id", successor.stable_id.lookup(&db)),
    ] {
        assert_eq!(
            got,
            Some(successor_id),
            "the departing peer evicted the successor's {what}"
        );
    }
}

/// The successor's claim can also arrive in an EARLIER batch than the removal (Go's
/// `MapResponse` reordering); the removal still must not evict it. Same guard, the ordering
/// that reaches the db across two updates rather than inside one.
#[test]
fn a_departing_peers_inactive_disco_claim_does_not_evict_the_successors() {
    let mut db = PeerDb::default();

    let shared: DiscoPublicKey = [6u8; 32].into();

    let departing = Node {
        stable_id: StableNodeId("departing".to_string()),
        disco_key: Some([1u8; 32].into()),
        accepted_routes: Vec::new(),
        ..rand_node()
    };
    let departing_id = db.upsert(&departing);
    db.set_inactive_disco_key(departing_id, Some(shared));

    // The successor is now the one actually sending under that key.
    let successor = Node {
        stable_id: StableNodeId("successor".to_string()),
        disco_key: Some(shared),
        accepted_routes: Vec::new(),
        ..rand_node()
    };
    let successor_id = db.upsert(&successor);

    db.remove(&departing_id).expect("departing peer removed");

    assert_eq!(
        db.peer_by_known_disco_key(&shared)
            .map(|(id, _, m)| (id, m)),
        Some((successor_id, DiscoKeyMatch::Active)),
        "the departing peer's stale inactive claim must not take the live path with it"
    );
}

/// The other direction, so the guard cannot pass by simply never evicting anything: a peer
/// removed while it still OWNS its rows must leave the indexes empty.
#[test]
fn a_peer_removed_while_it_owns_its_rows_leaves_no_index_entries() {
    let mut db = PeerDb::default();

    let node = Node {
        hostname: "solo".to_string(),
        tailnet: Some("ts.net".to_string()),
        disco_key: Some([3u8; 32].into()),
        accepted_routes: vec!["192.0.2.0/24".parse().unwrap()],
        ..rand_node()
    };
    let id = db.upsert(&node);
    db.set_inactive_disco_key(id, Some([4u8; 32].into()));
    validate_indices(&db, &node, id);

    db.remove(&id).expect("the peer is in the db");

    assert!(db.peers().is_empty());
    assert_eq!(node.node_key.lookup(&db), None);
    assert_eq!(node.stable_id.lookup(&db), None);
    assert_eq!(node.id.lookup(&db), None);
    assert_eq!(
        IpAddr::from(node.tailnet_address.ipv4.addr()).lookup(&db),
        None
    );
    assert_eq!(
        IpAddr::from(node.tailnet_address.ipv6.addr()).lookup(&db),
        None
    );
    assert_eq!("solo".lookup(&db), None);
    assert_eq!("solo.ts.net".lookup(&db), None);
    assert_eq!(node.disco_key.unwrap().lookup(&db), None);
    assert!(db.peer_by_known_disco_key(&[4u8; 32].into()).is_none());
    assert_eq!(db.get_route("192.0.2.0/24".parse().unwrap()).count(), 0);
    assert!(
        db.index_state.is_empty(),
        "an owned row must still be retracted — the guard is conditional, not a no-op"
    );
}

#[test]
fn node_key_or_stableid_churn_no_panic() {
    // Exercises the generic `maybe_update_idx` path (node_key / stable_id / control_idx). A
    // peer re-registering with a node_key that another peer transiently claimed must not panic
    // the actor on the old-value removal (tsr-gxq).
    let mut db = PeerDb::default();

    let key: NodePublicKey = [9u8; 32].into();

    let node_a = Node {
        node_key: key,
        ..rand_node()
    };
    let id_a = db.upsert(&node_a);

    // B claims the same node_key (churn). The nk index now points at B.
    let node_b = Node {
        node_key: key,
        ..rand_node()
    };
    let id_b = db.upsert(&node_b);
    assert_ne!(id_a, id_b);

    // Re-upsert A with a fresh node_key. The old-value removal must not panic even though the
    // old node_key entry now belongs to B.
    let node_a2 = Node {
        node_key: [10u8; 32].into(),
        ..node_a.clone()
    };
    let id_a2 = db.upsert(&node_a2);
    assert_eq!(id_a, id_a2);

    // The churned node_key still resolves to B; A's fresh key resolves to A.
    assert_eq!(key.lookup(&db), Some(id_b));
    assert_eq!(NodePublicKey::from([10u8; 32]).lookup(&db), Some(id_a));
}

proptest::prop_compose! {
    fn ipv4net()(
        addr: Ipv4Addr,
        pfx in 0u8..=32,
    ) -> ipnet::Ipv4Net {
        ipnet::Ipv4Net::new(addr, pfx).unwrap().trunc()
    }
}

proptest::prop_compose! {
    fn ipv6net()(
        addr: Ipv6Addr,
        pfx in 0u8..=32,
    ) -> ipnet::Ipv6Net {
        ipnet::Ipv6Net::new(addr, pfx).unwrap().trunc()
    }
}

fn ipnet() -> impl Strategy<Value = ipnet::IpNet> {
    proptest::prop_oneof![
        ipv4net().prop_map(ipnet::IpNet::from),
        ipv6net().prop_map(ipnet::IpNet::from)
    ]
}

proptest::prop_compose! {
    // Lowercase only: names are canonicalized (case-insensitively) by `canon_name`, so the
    // `hash_set` uniqueness the node generators rely on must hold in canonical form too.
    // Mixed-case segments could collide after canonicalization and break index assertions.
    fn domain_segment()(
        seg in "[a-z][a-z0-9]*"
    ) -> String {
        seg
    }
}

proptest::prop_compose! {
    fn domain(max_count: usize)(
        segs in proptest::collection::vec(domain_segment(), 0..max_count)
    ) -> String {
        segs.join(".")
    }
}

type Key = [u8; 32];

proptest::prop_compose! {
    // This is set up this way to ensure uniqueness among all the required-unique keys in a
    // node. The `hash_set`s ensure that all ids AND stable ids AND node keys etc. are unique.
    fn nodes(n: usize)(
        id in hash_set(any::<i64>(), n),
        stable_id in hash_set(".+", n),
        tags in vec(hash_set(".+", 0..32), n),
        accepted_routes in vec(hash_set(ipnet(), 0..32), n),
        node_key in hash_set(
            any::<Key>()
                .prop_map(|k| ts_keys::NodePrivateKey::from(k).public_key().to_bytes())
                .prop_filter("contributory", |k| {
                    ts_keys::is_canonical_x25519_public(k)
                        && ts_keys::x25519_cofactor_id(k).is_some()
                }),
            n,
        ),
        machine_key in vec(any::<Option<Key>>(), n),
        disco_key in vec(any::<Option<Key>>(), n),
        ipv4 in hash_set(any::<Ipv4Addr>(), n),
        ipv6 in hash_set(any::<Ipv6Addr>(), n),
        name in hash_set(domain_segment(), n),
        tailnet in vec(domain(5), n),
        has_tailnet in vec(any::<bool>(), n),
        derp_region in vec(any::<Option<NonZeroU32>>(), n),
        underlay_addrs in vec(any::<HashSet<SocketAddr>>(), n),
    ) -> Vec<Node> {
        itertools::izip![
            id,
            stable_id,
            tags,
            accepted_routes,
            node_key,
            machine_key,
            disco_key,
            ipv4,
            ipv6,
            name,
            tailnet,
            has_tailnet,
            derp_region,
            underlay_addrs,
        ].map(|(
            id,
            stable_id,
            tags,
            mut accepted_routes,
            node_key,
            machine_key,
            disco_key,
            ipv4,
            ipv6,
            name,
            tailnet,
            has_tailnet,
            derp_region,
            underlay_addrs,
        )| {
            accepted_routes.insert(ipnet::Ipv4Net::from(ipv4).into());
            accepted_routes.insert(ipnet::Ipv6Net::from(ipv6).into());

            Node {
                id,
                stable_id: StableNodeId(stable_id),

                hostname: name,
                user_id: 0,
                tailnet: has_tailnet.then_some(tailnet),

                node_key: node_key.into(),
                disco_key: disco_key.map(Into::into),
                machine_key: machine_key.map(Into::into),

                node_key_expiry: None,
                expired: false,
        online: None,
        last_seen: None,

                addresses: vec![
                    ipnet::IpNet::V4(ipv4.into()),
                    ipnet::IpNet::V6(ipv6.into()),
                ],
                tailnet_address: TailnetAddress {
                    ipv4: ipv4.into(),
                    ipv6: ipv6.into(),
                },
                tags: tags.into_iter().collect(),

                derp_region: derp_region.map(ts_derp::RegionId),

                accepted_routes: accepted_routes.into_iter().collect(),
                underlay_addresses: underlay_addrs.into_iter().collect(),

                cap: Default::default(),
                cap_map: Default::default(),
                peerapi_port: None,
                peerapi_dns_proxy: false,
                is_wireguard_only: false,
                exit_node_dns_resolvers: vec![],
                peer_relay: false,
                ssh_host_keys: vec![],
                service_vips: Default::default(),
                unsigned_peer_api_only: false,
                unsigned_wire_caps: vec![],
            }
        })
        .collect()
    }
}

proptest::proptest! {
    #[test]
    fn prop_one_node_indices(mut nodes in nodes(1)) {
        let node = nodes.pop().unwrap();

        let mut db = PeerDb::default();
        let id = db.upsert(&node);

        validate_indices(&db, &node, id);
        assert_has_routes_exact(&db, &node, id);
    }

    #[test]
    fn prop_many_nodes_indexed(nodes in nodes(16)) {
        let mut db = PeerDb::default();

        let mut nodes_by_id = HashMap::new();

        for node in &nodes {
            let id = db.upsert(node);
            nodes_by_id.insert(id, node.clone());
        }

        for (id, node) in &nodes_by_id {
            validate_indices(&db, node, *id);
        }
    }

    #[test]
    fn prop_remove(nodes in nodes(16)) {
        let mut db = PeerDb::default();

        let mut ids = vec![];

        for node in &nodes {
            ids.push((db.upsert(node), node));
        }

        for (id, node) in ids {
            let (removed_id, removed_node) = db.remove(&id).unwrap();

            proptest::prop_assert_eq!(removed_id, id);
            proptest::prop_assert_eq!(&removed_node, node);
        }

        proptest::prop_assert!(db.peers.is_empty());
        proptest::prop_assert!(db.index_state.is_empty());
    }
}

#[test]
fn h07_duplicate_routes_with_overlapping_peer_remove_without_panic() {
    let mut db = PeerDb::default();
    let shared: ipnet::IpNet = "10.99.0.0/24".parse().unwrap();

    let mut peer_a = rand_node();
    peer_a.accepted_routes.clear();
    peer_a.accepted_routes.push(shared);
    peer_a.accepted_routes.push(shared); // duplicate route entry

    let mut peer_b = rand_node();
    peer_b.accepted_routes.clear();
    peer_b.accepted_routes.push(shared);

    let id_a = db.upsert(&peer_a);
    let id_b = db.upsert(&peer_b);

    // Updating and removing `peer_a` while `peer_b` still shares `10.99.0.0/24` must never panic.
    assert!(db.remove(&id_a).is_some());
    assert!(db.remove(&id_b).is_some());
    assert!(db.peers.is_empty());
    assert!(db.index_state.is_empty());
}

#[test]
fn post_644bda6_peer_db_control_idx_shadow_hijack_prevented() {
    let canonical_key = (0u8..=255)
        .map(|b| ts_keys::NodePrivateKey::from([b; 32]).public_key())
        .find(|k| ts_keys::is_canonical_x25519_public(&k.to_bytes()))
        .expect("a canonical X25519 node key");
    let ctl_id: ts_control::NodeId = 42;

    let mut db = PeerDb::default();
    let owner = Node {
        id: ctl_id,
        stable_id: StableNodeId("aaa".into()),
        node_key: canonical_key,
        ..rand_node()
    };
    let owner_id = db.upsert(&owner);
    assert_eq!(
        db.get(&ctl_id).map(|(id, _)| id),
        Some(owner_id),
        "canonical owner owns its control id"
    );

    // A lower-priority duplicate of the same node key must not shadow `control_idx`.
    let duplicate = Node {
        id: ctl_id,
        stable_id: StableNodeId("zzz".into()),
        node_key: canonical_key,
        ..rand_node()
    };
    let duplicate_id = db.upsert(&duplicate);
    assert_ne!(duplicate_id, owner_id);
    assert_eq!(
        db.get(&ctl_id).map(|(id, _)| id),
        Some(owner_id),
        "lower-priority duplicate must not hijack control_idx"
    );

    // A non-canonical key with an earlier stable id also loses to the canonical owner.
    let shadow = Node {
        id: ctl_id,
        stable_id: StableNodeId("000".into()),
        node_key: NodePublicKey::from([0u8; 32]),
        ..rand_node()
    };
    let shadow_id = db.upsert(&shadow);
    assert_ne!(shadow_id, owner_id);
    assert_eq!(
        db.get(&ctl_id).map(|(id, _)| id),
        Some(owner_id),
        "non-canonical shadow must not hijack control_idx"
    );

    db.rebuild_unique_indices();
    assert_eq!(
        db.get(&ctl_id).map(|(id, _)| id),
        Some(owner_id),
        "rebuild keeps the canonical owner ahead of shadow records"
    );

    // Removing the owner falls back to the canonical duplicate, never the non-canonical shadow.
    assert!(db.remove(&owner_id).is_some());
    assert_eq!(db.get(&ctl_id).map(|(id, _)| id), Some(duplicate_id));
}

/// Raw mod-p helpers to construct a genuine X25519 cofactor-collision key: adding the
/// Curve25519 order-2 point `(0, 0)` maps `u -> u^{-1} mod p`, yielding a torsion variant
/// `P + T_2` whose `x25519_cofactor_id` equals the canonical key's (`[RT3 #8]`).
fn cofactor_add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    (out, carry as u64)
}

fn cofactor_sub_p_if_ge(x: [u64; 4]) -> [u64; 4] {
    const P: [u64; 4] = [
        0xffff_ffff_ffff_ffed,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let d = i128::from(x[i]) - i128::from(P[i]) - borrow;
        if d < 0 {
            out[i] = (d + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = d as u64;
            borrow = 0;
        }
    }
    if borrow == 0 { out } else { x }
}

fn cofactor_mul_mod_p(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut wide = [0u64; 8];
    for i in 0..4 {
        let mut c = 0u128;
        for j in 0..4 {
            let cur = u128::from(wide[i + j]) + u128::from(a[i]) * u128::from(b[j]) + c;
            wide[i + j] = cur as u64;
            c = cur >> 64;
        }
        wide[i + 4] = c as u64;
    }
    // 2^256 ≡ 38 (mod 2^255 - 19).
    let mut acc = [0u128; 5];
    for i in 0..4 {
        acc[i] = u128::from(wide[i]) + u128::from(wide[i + 4]) * 38;
    }
    let mut lo = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = acc[i] + carry;
        lo[i] = s as u64;
        carry = s >> 64;
    }
    let (lo, ov) = cofactor_add_raw(&lo, &[carry as u64 * 38, 0, 0, 0]);
    let (lo, _) = cofactor_add_raw(&lo, &[ov * 38, 0, 0, 0]);
    cofactor_sub_p_if_ge(cofactor_sub_p_if_ge(lo))
}

fn cofactor_inv_mod_p(u: [u8; 32]) -> [u8; 32] {
    let mut base = [0u64; 4];
    for i in 0..4 {
        base[i] = u64::from_le_bytes(u[i * 8..i * 8 + 8].try_into().unwrap());
    }
    // p - 2 = 2^255 - 21
    let exp: [u64; 4] = [
        0xffff_ffff_ffff_ffeb,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];
    let mut res = [1u64, 0, 0, 0];
    for bit in (0..255).rev() {
        res = cofactor_mul_mod_p(res, res);
        if (exp[bit / 64] >> (bit % 64)) & 1 == 1 {
            res = cofactor_mul_mod_p(res, base);
        }
    }
    assert_eq!(cofactor_mul_mod_p(res, base), [1, 0, 0, 0]);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&res[i].to_le_bytes());
    }
    out
}

/// A pair of distinct canonical, contributory node keys sharing one X25519 cofactor id.
fn cofactor_collision_keypair() -> (NodePublicKey, NodePublicKey) {
    loop {
        let k1 = ts_keys::NodePrivateKey::random().public_key().to_bytes();
        let k2 = cofactor_inv_mod_p(k1);
        if ts_keys::is_canonical_x25519_public(&k1)
            && ts_keys::is_canonical_x25519_public(&k2)
            && ts_keys::x25519_cofactor_id(&k1) == ts_keys::x25519_cofactor_id(&k2)
        {
            return (k1.into(), k2.into());
        }
    }
}

#[test]
fn post_644bda6_peer_db_rehome_keeps_nk_cofactor_pairing_on_collision() {
    let (k1, k2) = cofactor_collision_keypair();
    assert_ne!(k1, k2);
    let cofactor = ts_keys::x25519_cofactor_id(&k1.to_bytes()).expect("contributory");

    let mut db = PeerDb::default();
    let owner = Node {
        id: 1,
        stable_id: StableNodeId("z".into()),
        node_key: k1,
        ..rand_node()
    };
    let twin = Node {
        id: 2,
        stable_id: StableNodeId("m".into()),
        node_key: k2,
        ..rand_node()
    };
    let shadow = Node {
        id: 3,
        stable_id: StableNodeId("p".into()),
        node_key: k1,
        ..rand_node()
    };

    let owner_id = db.upsert(&owner);
    assert_eq!(db.has(&owner.node_key), Some(owner_id));

    // The torsion twin outranks the owner and takes both slots; the owner's nk slot is vacated.
    let twin_id = db.upsert(&twin);
    assert_eq!(db.has(&twin.node_key), Some(twin_id));
    assert_eq!(
        db.index_state.nk_cofactor_idx.get(&cofactor),
        Some(&twin_id)
    );
    assert_eq!(
        db.index_state.nk_cofactor_by_key.get(&twin.node_key),
        Some(&cofactor)
    );
    assert_eq!(db.index_state.nk_cofactor_by_key.get(&owner.node_key), None);
    assert_eq!(db.has(&owner.node_key), None);

    // A lower-ranked shadow record of the owner's key must not claim either slot.
    let shadow_id = db.upsert(&shadow);
    assert_eq!(db.has(&owner.node_key), None);

    // Expiring the shadow must not half-insert `nk_idx[K1]` while the live twin holds the
    // cofactor slot: the nk/cofactor pair moves (or stays) together.
    let mut expired_shadow = shadow;
    expired_shadow.expired = true;
    let expired_id = db.upsert(&expired_shadow);
    assert_eq!(expired_id, shadow_id);
    assert_eq!(
        db.has(&owner.node_key),
        None,
        "expired shadow must not half-own nk_idx while a colliding live peer owns the cofactor"
    );
    assert_eq!(
        db.index_state.nk_cofactor_idx.get(&cofactor),
        Some(&twin_id)
    );
    assert_eq!(db.has(&twin.node_key), Some(twin_id));

    db.rebuild_unique_indices();
    assert_eq!(db.has(&owner.node_key), None);
    assert_eq!(
        db.index_state.nk_cofactor_idx.get(&cofactor),
        Some(&twin_id)
    );
    assert_eq!(
        db.index_state.nk_cofactor_by_key.get(&twin.node_key),
        Some(&cofactor)
    );
    assert_eq!(db.index_state.nk_cofactor_by_key.get(&owner.node_key), None);
    assert_eq!(db.has(&twin.node_key), Some(twin_id));
}

#[test]
fn post_644bda6_peer_db_control_idx_rehomes_on_unsigned_id_change() {
    let ctl_old: ts_control::NodeId = 100;
    let ctl_new: ts_control::NodeId = 101;

    let mut db = PeerDb::default();
    let mut p = rand_node();
    p.id = ctl_old;
    p.stable_id = StableNodeId("p".into());
    p.unsigned_peer_api_only = true;
    let mut b = rand_node();
    b.id = ctl_old;
    b.stable_id = StableNodeId("z".into());
    b.unsigned_peer_api_only = true;

    let p_id = db.upsert(&p);
    assert_eq!(db.get(&ctl_old).map(|(id, _)| id), Some(p_id));
    let b_id = db.upsert(&b);
    assert_eq!(db.get(&ctl_old).map(|(id, _)| id), Some(p_id));

    // The unsigned peer moves to a new control id: the old id's control_idx must be rehomed
    // to the remaining record instead of being left vacant.
    let mut moved = p;
    moved.id = ctl_new;
    let moved_id = db.upsert(&moved);
    assert_eq!(moved_id, p_id);
    assert_eq!(db.get(&ctl_old).map(|(id, _)| id), Some(b_id));
    assert_eq!(db.get(&ctl_new).map(|(id, _)| id), Some(p_id));
}

#[test]
fn post_644bda6_peer_db_control_idx_rehomes_on_unsigned_tailnet_downgrade() {
    let ctl_id: ts_control::NodeId = 200;

    let mut db = PeerDb::default();
    assert!(db.set_local_tailnet(Some("example.com".into())));
    let mut p = rand_node();
    p.id = ctl_id;
    p.stable_id = StableNodeId("p".into());
    p.unsigned_peer_api_only = true;
    p.tailnet = Some("example.com".into());
    let mut b = rand_node();
    b.id = ctl_id;
    b.stable_id = StableNodeId("z".into());
    b.unsigned_peer_api_only = true;
    b.tailnet = Some("example.com".into());

    let p_id = db.upsert(&p);
    let b_id = db.upsert(&b);
    assert_eq!(db.get(&ctl_id).map(|(id, _)| id), Some(p_id));

    // Leaving the local tailnet must rehome the control id to the remaining in-tailnet record.
    let mut downgraded = p;
    downgraded.tailnet = None;
    let downgraded_id = db.upsert(&downgraded);
    assert_eq!(downgraded_id, p_id);
    assert_eq!(db.get(&ctl_id).map(|(id, _)| id), Some(b_id));
}
