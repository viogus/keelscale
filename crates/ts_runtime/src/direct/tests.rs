use core::net::Ipv4Addr;

use ts_control::{Node, StableNodeId, TailnetAddress};
use ts_keys::{DiscoPrivateKey, NodePrivateKey};

use super::*;
use crate::peer_tracker::PeerDb;

#[tokio::test]
async fn receive_handoff_bounds_chunks_and_preserves_peer_fifo_and_tails() {
    for limit in [4, usize::MAX] {
        for count in [0, 1, 4, 5, 16, 64, 65] {
            let (tx, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
            let producer = tokio::spawn(async move {
                for peer in [PeerId(1), PeerId(2)] {
                    let packets = (0..count)
                        .map(|n| ts_packet::PacketMut::from(vec![n as u8]))
                        .collect();
                    assert!(handoff_received(&tx, peer, packets, limit).await);
                }
            });
            for peer in [PeerId(1), PeerId(2)] {
                let mut received = Vec::new();
                loop {
                    let (from, packets) = rx.recv().await.unwrap();
                    assert_eq!(from, peer);
                    assert!(packets.len() <= limit);
                    assert!(!packets.is_empty() || count == 0);
                    received.extend(packets.into_iter().map(|p| p.as_ref()[0]));
                    if received.len() == count {
                        break;
                    }
                }
                assert_eq!(received, (0..count as u8).collect::<Vec<_>>());
            }
            producer.await.unwrap();
            assert!(rx.recv().await.is_none());
        }
    }
}

#[tokio::test]
async fn receive_handoff_yields_between_chunks_and_stops_on_closed_channel() {
    let (tx, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
    let producer = tokio::spawn(async move {
        handoff_received(
            &tx,
            PeerId(1),
            (0..16)
                .map(|n| ts_packet::PacketMut::from(vec![n]))
                .collect(),
            4,
        )
        .await
    });
    let (_, first) = rx.recv().await.unwrap();
    assert_eq!(first.len(), 4);
    // The consumer runs before the whole kernel batch is published, even on one worker.
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    drop(rx);
    assert!(!producer.await.unwrap());
}

/// Build a minimal netmap peer with the given disco and node keys.
fn node_with_keys(disco: DiscoPublicKey, node_key: NodePublicKey, stable: &str) -> Node {
    Node {
        id: 1,
        stable_id: StableNodeId(stable.to_string()),
        hostname: "peer".to_string(),
        user_id: 0,
        tailnet: Some("ts.net".to_string()),
        tags: vec![],
        addresses: vec![
            "100.64.0.9/32".parse().unwrap(),
            "fd7a::9/128".parse().unwrap(),
        ],
        tailnet_address: TailnetAddress {
            ipv4: "100.64.0.9/32".parse().unwrap(),
            ipv6: "fd7a::9/128".parse().unwrap(),
        },
        node_key,
        node_key_expiry: None,
        expired: false,
        online: None,
        last_seen: None,
        machine_key: None,
        disco_key: Some(disco),
        accepted_routes: vec![],
        underlay_addresses: vec![],
        derp_region: None,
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

/// The capability lookup the magicsock's inbound `CallMeMaybeVia` gate runs on reports the
/// peer's netmap `Node.Cap`, and fails closed (`None`) for a node key that is not a current
/// peer or before any netmap is loaded — which is what makes that gate refuse.
///
/// Keyed on the node key, not the disco key: the gate runs on the node whose DERP connection
/// delivered the message, before its disco keys are consulted.
#[test]
fn peer_cap_version_is_read_off_the_netmap_by_node_key() {
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let stranger = NodePrivateKey::random().public_key();

    let mut node = node_with_keys(disco, node_key, "n1");
    node.cap = CapabilityVersion::V121;
    let db = db_with(node);

    assert_eq!(
        peer_cap_version_of(&db, &node_key),
        Some(CapabilityVersion::V121),
        "a peer's advertised capability version is reported as control sent it"
    );
    assert_eq!(
        peer_cap_version_of(&db, &stranger),
        None,
        "a node key that is not a current peer has no capability version"
    );

    let empty: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
    assert_eq!(
        peer_cap_version_of(&empty, &node_key),
        None,
        "with no netmap loaded the lookup fails closed"
    );
}

fn db_with(node: Node) -> Arc<RwLock<Option<Arc<PeerDb>>>> {
    let mut db = PeerDb::default();
    db.upsert(&node);
    Arc::new(RwLock::new(Some(Arc::new(db))))
}

/// A peer db holding `node` under its active disco key plus `inactive` as the peer's other
/// known key — the mid-rotation state the peer tracker publishes.
fn db_with_inactive_key(node: Node, inactive: DiscoPublicKey) -> Arc<RwLock<Option<Arc<PeerDb>>>> {
    let mut db = PeerDb::default();
    let id = db.upsert(&node);
    db.set_inactive_disco_key(id, Some(inactive));
    Arc::new(RwLock::new(Some(Arc::new(db))))
}

/// An observer channel plus its receiver, for driving [`verify_binding`] in tests.
fn observer() -> (DiscoKeyObserver, DiscoKeyObservedRx) {
    disco_key_observer_channel()
}

/// A Ping whose claimed node key matches the netmap binding is accepted; a mismatched node key
/// (or unknown disco key, or empty netmap) is rejected. This is the disco<->node-key binding
/// check that stops a peer opening a direct path under a node key control did not bind to it.
#[test]
fn verify_binding_ping_requires_exact_node_key() {
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let other_key = NodePrivateKey::random().public_key();

    let db = db_with(node_with_keys(disco, node_key, "n1"));
    let (tx, mut rx) = observer();

    assert!(
        verify_binding(&db, &tx, &disco, Some(&node_key)),
        "correct disco<->node-key binding must be accepted"
    );
    assert!(
        !verify_binding(&db, &tx, &disco, Some(&other_key)),
        "a claimed node key that is not the bound one must be rejected"
    );

    let unknown_disco = DiscoPrivateKey::random().public_key();
    assert!(
        !verify_binding(&db, &tx, &unknown_disco, Some(&node_key)),
        "a disco key not in the netmap must be rejected"
    );

    let empty: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
    assert!(
        !verify_binding(&empty, &tx, &disco, Some(&node_key)),
        "with no netmap loaded the verifier fails closed"
    );

    assert!(
        rx.try_recv().is_err(),
        "a frame under the peer's ACTIVE key reports no active-key switch"
    );
}

/// A Pong carries no node key and arrives with no DERP sender to bind it to (claimed=None):
/// membership is sufficient. A member disco key is accepted; a stranger disco key is rejected.
/// This stops a spoofed disco key from steering us into advertising a reflexive address of its
/// choosing.
#[test]
fn verify_binding_pong_is_membership_only() {
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();

    let db = db_with(node_with_keys(disco, node_key, "n1"));
    let (tx, _rx) = observer();

    assert!(
        verify_binding(&db, &tx, &disco, None),
        "a netmap-member disco key must be accepted for a Pong"
    );

    let stranger = DiscoPrivateKey::random().public_key();
    assert!(
        !verify_binding(&db, &tx, &stranger, None),
        "a non-member disco key must be rejected for a Pong"
    );
}

/// A peer mid-rotation sends disco under the key it has not switched away from. The frame must
/// be accepted — refusing it costs the peer its direct path until control catches up — and the
/// sighting must be reported so the peer tracker makes that key the one we send to (Go
/// `endpoint.checkAndUpdateDiscoKey`).
#[test]
fn verify_binding_accepts_the_peers_inactive_disco_key_and_reports_it() {
    let active = DiscoPrivateKey::random().public_key();
    let inactive = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();

    let db = db_with_inactive_key(node_with_keys(active, node_key, "n1"), inactive);
    let peer = db
        .read()
        .unwrap()
        .as_ref()
        .and_then(|db| db.has(&node_key))
        .expect("the peer is in the db");
    let (tx, mut rx) = observer();

    assert!(
        verify_binding(&db, &tx, &inactive, Some(&node_key)),
        "a ping under the peer's other known disco key must be accepted"
    );
    let seen = rx.try_recv().expect("the sighting is reported");
    assert_eq!(seen.peer, peer);
    assert_eq!(seen.key, inactive);

    // A Pong (no node key on the wire, no DERP sender) resolves the same way.
    assert!(
        verify_binding(&db, &tx, &inactive, None),
        "a Pong under the peer's other known disco key must be accepted"
    );
    assert_eq!(rx.try_recv().expect("reported too").key, inactive);
}

/// The refusals that give the two-key check its security value, all against the SAME db that
/// accepts the inactive key above.
///
/// A third key — one belonging to neither of the peer's two slots — is still refused, and so is
/// a frame that presents a real inactive key with somebody else's node key. Neither reports a
/// switch: a refused frame must not be able to move a peer's active key.
#[test]
fn verify_binding_refuses_a_key_in_neither_slot() {
    let active = DiscoPrivateKey::random().public_key();
    let inactive = DiscoPrivateKey::random().public_key();
    let third = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let other_node_key = NodePrivateKey::random().public_key();

    let db = db_with_inactive_key(node_with_keys(active, node_key, "n1"), inactive);
    let (tx, mut rx) = observer();

    assert!(
        !verify_binding(&db, &tx, &third, Some(&node_key)),
        "a disco key in neither slot must be refused even for a known node key"
    );
    assert!(
        !verify_binding(&db, &tx, &third, None),
        "and for a Pong, which has no node key to check at all"
    );
    assert!(
        !verify_binding(&db, &tx, &inactive, Some(&other_node_key)),
        "the inactive key is still bound to its own node key"
    );

    assert!(
        rx.try_recv().is_err(),
        "a refused frame must never report an active-key switch"
    );
}

/// One probe round to a v4 STUN server emits a well-formed STUN Binding Request from the one
/// bound underlay socket: 20 bytes, message type `0x0001`, magic cookie `0x2112A442`. This
/// pins the per-tick fan-out that `run_stun_prober` drives, independent of the interval/actor
/// machinery.
#[tokio::test]
async fn probe_stun_servers_once_sends_binding_request() {
    let sock = Arc::new(
        MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap(),
    );

    // A real local v4 sink so the request is actually delivered and observable.
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server: SocketAddr = sink.local_addr().unwrap();

    let cursor = Mutex::new(0);
    probe_stun_servers_once(&sock, &[server], &cursor).await;

    let mut buf = [0u8; 64];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
        .await
        .expect("a STUN binding request must arrive at the v4 server")
        .unwrap();

    // A STUN Binding Request is 40 bytes: the 20-byte header + SOFTWARE("tailnode") +
    // FINGERPRINT, matching Go net/stun.Request (a bare header is rejected by Tailscale's DERP
    // STUN servers as ErrWrongSoftware). See ts_magicsock::stun::encode_binding_request.
    assert_eq!(
        n, 40,
        "a STUN Binding Request is the 40-byte SOFTWARE+FINGERPRINT form"
    );
    assert_eq!(
        &buf[0..2],
        &0x0001u16.to_be_bytes(),
        "message type must be Binding Request (0x0001)"
    );
    assert_eq!(
        &buf[2..4],
        &0x0014u16.to_be_bytes(),
        "message length must be 0x0014 (the 20 trailing attribute bytes)"
    );
    assert_eq!(
        &buf[4..8],
        &0x2112_A442u32.to_be_bytes(),
        "the STUN magic cookie must be present at bytes[4..8]"
    );
    // SOFTWARE attribute: type 0x8022, len 8, value "tailnode".
    assert_eq!(
        &buf[20..22],
        &0x8022u16.to_be_bytes(),
        "SOFTWARE attribute type"
    );
    assert_eq!(&buf[24..32], b"tailnode", "SOFTWARE value must be tailnode");
    // FINGERPRINT attribute: type 0x8028, len 4.
    assert_eq!(
        &buf[32..34],
        &0x8028u16.to_be_bytes(),
        "FINGERPRINT attribute type"
    );
}

/// A server list longer than the socket's in-flight budget must not starve its tail forever.
///
/// This is the regression: `send_stun_request` drops silently once its in-flight set is full, a
/// real derp map lists far more FixedAddr-v4 STUN servers than that cap, and a round's sends all
/// land before any response can free a slot — so the old blind `for server in servers` fan-out
/// probed the same head every sweep and never reached the tail at all. A round must instead stop
/// at the budget and leave the cursor on the first server it could not reach, so the next round
/// starts there.
///
/// Asserted through the socket's own budget rather than by receiving the datagrams: the point
/// under test is where the round stops and resumes, and `stun_in_flight_remaining` is the same
/// number `send_stun_request` admits against. Which servers a window covers is pinned by
/// [`stun_probe_window_rotates_across_rounds`]; that a request reaches the wire is pinned by
/// [`probe_stun_servers_once_sends_binding_request`].
#[tokio::test]
async fn probe_stun_servers_once_stops_at_the_in_flight_budget() {
    let sock = Arc::new(
        MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap(),
    );

    // The budget the socket will actually admit this round, read from the production accessor
    // rather than hard-coded: the cap lives in ts_magicsock and is private there.
    let budget = sock.stun_in_flight_remaining();
    assert!(budget > 0, "a fresh socket must admit some requests");

    // A server list deliberately longer than that budget — the shape of a real derp map, and
    // the premise of the bug. Real bound sockets so every `send_to` has a live destination.
    let mut sinks = Vec::new();
    for _ in 0..(budget + 4) {
        sinks.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let servers: Vec<SocketAddr> = sinks.iter().map(|s| s.local_addr().unwrap()).collect();
    assert!(
        servers.len() > budget,
        "the test needs a server list longer than the in-flight budget"
    );

    let cursor = Mutex::new(0);
    probe_stun_servers_once(&sock, &servers, &cursor).await;

    // The round consumed exactly the budget — it neither stopped short nor ran on into the
    // silent-drop path for the remaining servers.
    assert_eq!(
        sock.stun_in_flight_remaining(),
        0,
        "the round must use the whole in-flight budget"
    );
    assert_eq!(
        *cursor.lock().await,
        budget,
        "the cursor must resume at the first server this round could not reach"
    );

    // A later sweep, whose in-flight set has drained (a real round is ~23s later and
    // STUN_TX_TTL is 5s), picks up at that cursor rather than back at the head — so the tail
    // this round starved is what the next round probes first.
    let (next_round, _) = stun_probe_window(&servers, *cursor.lock().await, budget);
    for starved in &servers[budget..] {
        assert!(
            next_round.contains(starved),
            "{starved} was starved this round and must be probed in the next"
        );
    }
}

/// Two sweeps that overlap must leave the rotation one round further on — never rewound.
///
/// The periodic `run_stun_prober` task and the actor's on-demand sweep (`re_stun`,
/// `rebind_and_reprobe`) are separate tasks sharing one cursor, so they can run at the same
/// time; the actor mailbox orders actor messages against each other, not against that task.
/// When a round read the cursor, sent, and wrote the cursor back as three separable steps, the
/// pair could interleave so that both sized a window off the same cursor and the same in-flight
/// budget — the second round's sends then hit `send_stun_request`'s silent drop — and so that
/// the round holding the stale cursor wrote its `next` *after* the other round's, rewinding the
/// rotation by however much the first round had already consumed (all the way to the head when
/// the first round had consumed the whole budget) and reinstating the tail starvation the
/// cursor exists to prevent.
///
/// The invariant is one round at a time: whichever sweep wins spends the whole budget and parks
/// the cursor past it, and the other finds the in-flight set full, sends nothing, and leaves
/// the cursor where it was. Two worker threads so the overlap is real parallelism, not two
/// tasks taking turns on one thread.
///
/// Repeated over fresh state because a single overlapping pair can run effectively
/// sequentially, and the unserialized shape happens to leave the right answer when it does.
/// Against that shape (cursor read and written back around the sends rather than held across
/// them) this catches the rewind on the first or second pair, and both flavours of it — the
/// full rewind to the head and the partial one. Over `ROUNDS` pairs missing it is very
/// unlikely, but it is still a probabilistic catch rather than a proof: the invariant itself is
/// held by construction, by the guard living for the whole of `probe_stun_servers_once`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_stun_sweeps_advance_one_rotation_and_never_rewind() {
    // Overlapping pairs to run. Each is a fresh socket and a fresh cursor; the sinks are
    // shared, so a pair costs one UDP bind and a handful of loopback sends.
    const ROUNDS: usize = 25;

    let budget = MagicSock::bind(
        BIND_ADDR.parse().unwrap(),
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .stun_in_flight_remaining();
    assert!(budget > 0, "a fresh socket must admit some requests");

    // A server list longer than one round's budget — the shape of a real derp map, and the only
    // shape where the rotation (and therefore a rewind of it) is observable. Real bound sockets
    // so every `send_to` has a live destination.
    let mut sinks = Vec::new();
    for _ in 0..(budget + 2) {
        sinks.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let servers: Arc<Vec<SocketAddr>> =
        Arc::new(sinks.iter().map(|s| s.local_addr().unwrap()).collect());

    for round in 0..ROUNDS {
        let sock = Arc::new(
            MagicSock::bind(
                BIND_ADDR.parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let cursor: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

        let sweeps: Vec<_> = (0..2)
            .map(|_| {
                let (sock, servers, cursor) = (sock.clone(), servers.clone(), cursor.clone());
                tokio::spawn(async move {
                    probe_stun_servers_once(&sock, &servers, &cursor).await;
                })
            })
            .collect();
        for sweep in sweeps {
            sweep.await.unwrap();
        }

        let parked = *cursor.lock().await;
        // The rewind, in both its shapes: back to the head when the late round read a spent
        // budget, and short by whatever the first round had already sent otherwise.
        assert!(
            parked >= budget,
            "round {round}: the rotation rewound by {} — the late sweep wrote a `next` sized \
             off the cursor the first sweep had already moved past",
            budget - parked
        );
        assert_eq!(
            parked, budget,
            "round {round}: the two sweeps must advance the rotation exactly one round; \
             anything past the budget is a window nobody actually probed"
        );
        assert_eq!(
            sock.stun_in_flight_remaining(),
            0,
            "round {round}: the pair must spend one round's budget between them, not size two \
             rounds off the same budget"
        );

        // The next round therefore picks up the tail this pair could not reach, rather than
        // re-probing the head a third time.
        let (next_round, _) = stun_probe_window(&servers, parked, budget);
        for starved in &servers[budget..] {
            assert!(
                next_round.contains(starved),
                "round {round}: {starved} was starved by the overlapping pair and must be \
                 probed next round"
            );
        }
    }
}

/// A sweep that arrives while another round owns the cursor waits for it, and while it waits it
/// spends none of the in-flight budget.
///
/// This is the ordering half of the serialization: a round takes the cursor *before* it queries
/// `stun_in_flight_remaining`, so a second sweep cannot even size a window — let alone send —
/// while another round holds the cursor. That the exclusion also spans the sends is not
/// something this test can observe (a narrow lock would park the spawned sweep at the same first
/// acquisition); it follows from the guard living for the whole of `probe_stun_servers_once`,
/// and it is what `MagicSock::stun_in_flight_remaining`'s "we are the only inserter" premise
/// needs. Held from the test itself rather than by a second sweep so the wait is unambiguous.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stun_sweep_waits_for_the_round_ahead_of_it() {
    let sock = Arc::new(
        MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap(),
    );
    let budget = sock.stun_in_flight_remaining();

    // A real bound destination so the send has somewhere to go.
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server: SocketAddr = sink.local_addr().unwrap();

    let cursor: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    // Stand in for a round already in flight (the periodic prober's, say).
    let round_in_flight = cursor.clone().lock_owned().await;

    let sweep = tokio::spawn({
        let (sock, cursor) = (sock.clone(), cursor.clone());
        async move {
            probe_stun_servers_once(&sock, &[server], &cursor).await;
        }
    });

    // Give the spawned sweep every chance to run past the lock, then check it did not: no
    // transaction recorded (so nothing was sent — `send_stun_request` records before it sends)
    // and the round still parked.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !sweep.is_finished(),
        "a sweep must wait for the round in front of it rather than run beside it"
    );
    assert_eq!(
        sock.stun_in_flight_remaining(),
        budget,
        "a waiting sweep must not have spent any of the budget the round ahead of it is sizing \
         against"
    );

    drop(round_in_flight);

    tokio::time::timeout(Duration::from_secs(2), sweep)
        .await
        .expect("the sweep must proceed once the cursor is released")
        .unwrap();
    assert_eq!(
        sock.stun_in_flight_remaining(),
        budget - 1,
        "the released sweep spends exactly its one request"
    );
}

/// The rotation itself: successive rounds over a list longer than one round's budget must cover
/// every server, with no server probed twice inside a round and no gap between rounds.
#[test]
fn stun_probe_window_rotates_across_rounds() {
    // RFC 5737 documentation addresses; 20 servers, 16 per round.
    let servers: Vec<SocketAddr> = (1..=20u8)
        .map(|i| SocketAddr::from((Ipv4Addr::new(192, 0, 2, i), 3478)))
        .collect();
    let budget = 16;

    let (round1, next) = stun_probe_window(&servers, 0, budget);
    assert_eq!(round1, servers[..16], "round 1 probes the head of the list");
    assert_eq!(
        next, 16,
        "round 2 resumes at the first server round 1 skipped"
    );

    let (round2, next) = stun_probe_window(&servers, next, budget);
    let expected2: Vec<SocketAddr> = servers[16..]
        .iter()
        .chain(servers[..12].iter())
        .copied()
        .collect();
    assert_eq!(round2, expected2, "round 2 wraps from the cursor");
    assert_eq!(next, 12);

    // The starved tail of round 1 is covered by round 2 — the whole point.
    for s in &servers[16..] {
        assert!(
            round2.contains(s),
            "{s} was starved in round 1 and must be probed in round 2"
        );
    }
    // Two rounds cover every server at least once.
    for s in &servers {
        assert!(
            round1.contains(s) || round2.contains(s),
            "{s} must be probed within two rounds"
        );
    }
}

/// Degenerate windows: no servers, and a budget wider than the list. A budget wider than the
/// list must not probe a server twice in one round (the cap makes the duplicate a silent drop,
/// which would starve a real server for its sake).
#[test]
fn stun_probe_window_handles_short_lists() {
    let (window, next) = stun_probe_window(&[], 7, 16);
    assert!(window.is_empty(), "an empty derp map probes nothing");
    assert_eq!(next, 0, "an empty list resets the cursor");

    let servers: Vec<SocketAddr> = (1..=3u8)
        .map(|i| SocketAddr::from((Ipv4Addr::new(192, 0, 2, i), 3478)))
        .collect();
    let (window, next) = stun_probe_window(&servers, 2, 16);
    assert_eq!(
        window.len(),
        servers.len(),
        "a budget wider than the list probes each server exactly once"
    );
    assert_eq!(window[0], servers[2], "the round starts at the cursor");
    for s in &servers {
        assert_eq!(
            window.iter().filter(|w| *w == s).count(),
            1,
            "{s} must be probed exactly once per round"
        );
    }
    assert_eq!(next, 2, "a full pass leaves the cursor where it started");

    // An out-of-range cursor (the derp map shrank between rounds) is taken modulo the length.
    let (window, _) = stun_probe_window(&servers, 99, 1);
    assert_eq!(window, vec![servers[99 % 3]]);
}

/// With `enable_ipv6 == false` (the default) the underlay socket binds the historical IPv4
/// path: its local address is in the v4 family (`0.0.0.0`). This pins the sacred default — the
/// privacy-proxy deployment must stay byte-for-byte IPv4-only when the gate is off.
#[tokio::test]
async fn bind_underlay_addr_v4_default_is_unchanged() {
    let sock = bind_underlay_addr(
        false,
        0,
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .expect("the IPv4 underlay bind must succeed");

    let local = sock.local_addr().expect("a bound socket has a local addr");
    assert!(
        local.is_ipv4(),
        "with enable_ipv6 == false the underlay must bind the v4 family, got {local}"
    );
    assert_eq!(
        local.ip(),
        "0.0.0.0".parse::<core::net::IpAddr>().unwrap(),
        "the v4 default binds the unspecified v4 address"
    );
}

/// A pinned `wireguard_listen_port` (Go `--port`) binds exactly that UDP port when it is free —
/// the stable-endpoint behavior an operator behind a fixed-pinhole firewall needs. Uses a port
/// the OS just handed out (then released) to avoid colliding with anything already bound.
#[tokio::test]
async fn bind_underlay_addr_pins_requested_port_when_free() {
    // Grab an OS-assigned port, then release it so we can pin it deterministically.
    let probe = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let want = probe.local_addr().unwrap().port();
    drop(probe);

    let sock = bind_underlay_addr(
        false,
        want,
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .expect("pinned-port underlay bind must succeed");

    let local = sock.local_addr().expect("a bound socket has a local addr");
    assert!(local.is_ipv4(), "still the v4 family, got {local}");
    assert_eq!(
        local.port(),
        want,
        "a free pinned port must be bound exactly (got {local})"
    );
}

/// A pinned port that is already taken must NOT fail bring-up: the bind falls back to an
/// OS-chosen ephemeral port (mirroring `rebind_socket`'s `Err(_) if prefer_port != 0 => bind(0)`
/// fallback), so a port collision can never take the node down. The bound port ends up different
/// from the (occupied) pinned one.
#[tokio::test]
async fn bind_underlay_addr_falls_back_to_ephemeral_when_port_taken() {
    // Occupy a port for the whole test so the pinned bind below must collide.
    let occupier = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let taken = occupier.local_addr().unwrap().port();

    let sock = bind_underlay_addr(
        false,
        taken,
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .expect("a taken pinned port must fall back to ephemeral, never error");

    let local = sock.local_addr().expect("a bound socket has a local addr");
    assert!(local.is_ipv4(), "still the v4 family, got {local}");
    assert_ne!(
        local.port(),
        taken,
        "the occupied port must not be bound; an ephemeral port is used instead"
    );
    assert_ne!(local.port(), 0, "a real ephemeral port must be assigned");
    drop(occupier);
}

/// With `enable_ipv6 == true` a dual-stack bind on `[::]:0` is attempted. On a normal dev host
/// that yields a v6-family socket; if this environment cannot bind v6 at all, the documented
/// inert fallback returns a v4 socket instead (never a panic, never an error). Either outcome is
/// acceptable here — the non-flaky guarantee is that a usable socket comes back. The positive
/// "is v6" assertion is gated on the v6 bind actually succeeding so CI without v6 loopback
/// doesn't flake.
#[tokio::test]
async fn bind_underlay_addr_v6_attempts_dual_stack_or_falls_back() {
    let sock = bind_underlay_addr(
        true,
        0,
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .expect("bind must succeed (dual-stack, else inert IPv4 fallback) and never error");

    let local = sock.local_addr().expect("a bound socket has a local addr");

    // Probe whether this host can bind `[::]:0` at all. If it can, the underlay must have taken
    // the dual-stack (v6-family) path; if it can't, the inert fallback must have produced a v4
    // socket. This keeps the assertion deterministic on both v6-capable and v6-disabled hosts.
    match tokio::net::UdpSocket::bind("[::]:0").await {
        Ok(_) => assert!(
            local.is_ipv6(),
            "on a v6-capable host enable_ipv6 == true must bind the v6 (dual-stack) family, \
             got {local}"
        ),
        Err(_) => assert!(
            local.is_ipv4(),
            "on a host that cannot bind v6 the inert fallback must yield a v4 socket, got \
             {local}"
        ),
    }
}

/// An empty server list (the derp map lists no FixedAddr-v4 STUN servers) is a no-op: nothing is
/// sent and we silently fall back to pong-harvest. Probing must not require a STUN server.
#[tokio::test]
async fn probe_stun_servers_once_empty_list_is_noop() {
    let sock = Arc::new(
        MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap(),
    );

    // No servers => no sends, no panic, returns promptly, and the cursor stays parked.
    let cursor = Mutex::new(0);
    probe_stun_servers_once(&sock, &[], &cursor).await;
    assert_eq!(*cursor.lock().await, 0);
}

/// Control's `only-tcp-443` stops the STUN sweep whole: no Binding Request leaves the socket and
/// the rotation does not move, so the round is *skipped* rather than spent. Go's netcheck does
/// the same at the same altitude — it skips `makeProbePlan` entirely under the knob (and the
/// ICMP probes with it), leaving a report built from its HTTPS measurements alone.
///
/// Asserted through the socket's in-flight budget, the same observable
/// `probe_stun_servers_once_stops_at_the_in_flight_budget` uses: a request that reached the wire
/// is one that recorded a transaction. Withdrawing the attribute resumes the sweep with no
/// restart, which is the live-setter half of the port.
#[tokio::test]
async fn only_tcp_443_skips_the_whole_stun_sweep() {
    let sock = Arc::new(
        MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap(),
    );

    // Real bound sinks so every `send_to` has a live destination — the only thing that can stop
    // a request here is the gate.
    let mut sinks = Vec::new();
    for _ in 0..3 {
        sinks.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let servers: Vec<SocketAddr> = sinks.iter().map(|s| s.local_addr().unwrap()).collect();

    // The budget of a socket with nothing outstanding, read from the production accessor (the
    // cap itself lives in ts_magicsock and is private there). Every recorded request spends one.
    let budget = sock.stun_in_flight_remaining();
    assert!(
        budget > servers.len(),
        "the test needs a budget the whole server list fits inside"
    );

    sock.set_only_tcp_443(true);
    let cursor = Mutex::new(0);
    probe_stun_servers_once(&sock, &servers, &cursor).await;

    assert_eq!(
        sock.stun_in_flight_remaining(),
        budget,
        "under only-tcp-443 no Binding Request may be sent, so no transaction is recorded"
    );
    assert_eq!(
        *cursor.lock().await,
        0,
        "a skipped round must not advance the rotation — the next real round starts here"
    );

    // Control withdraws it on a later netmap: the sweep resumes on the same socket.
    sock.set_only_tcp_443(false);
    probe_stun_servers_once(&sock, &servers, &cursor).await;
    assert_eq!(
        sock.stun_in_flight_remaining(),
        budget - servers.len(),
        "withdrawing the attribute restores STUN with no restart"
    );
    assert_eq!(
        *cursor.lock().await,
        0,
        "the resumed round wrapped the whole (short) list, parking the cursor back at the head"
    );
}

/// Control's `only-tcp-443` reaches the underlay socket the way control sends it: as a key on
/// the **self** node's cap map, read on every netmap by the handler's body
/// ([`apply_self_node_knobs`]) and pushed onto the [`MagicSock`]. This pins the whole wiring —
/// the wire key, the accessor and the push — and both directions of it, because Go's
/// `SetOnlyTCP443` is live: a netmap that restates the self node without the attribute is
/// control withdrawing it, and UDP must come back with no restart.
/// The advertiser publishes the priority-ordered list, republishes on a change in
/// the port-mapping facets alone, not on an unchanged state, and a port-mapper change wakes it
/// well before the 5 s tick.
#[tokio::test]
async fn advertiser_follows_port_map_changes_promptly() {
    let sock = Arc::new(
        MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap(),
    );
    let (pm_tx, pm_rx) = tokio::sync::watch::channel(None);
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(run_advertiser(
        sock.clone(),
        pm_rx,
        Arc::new(AtomicBool::new(true)),
        Arc::new(tokio::sync::Notify::new()),
        shutdown_rx,
        move |a| {
            let out = out_tx.clone();
            async move {
                out.send(a).ok();
            }
        },
    ));
    let first = out_rx.recv().await.unwrap();
    assert_eq!(first.endpoints.len(), 1);
    assert_eq!(first.port_map, None);
    assert!(!first.stun.working_udp);

    let wait = Duration::from_secs(1);
    let pm: SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let facets = ts_control::PortMapFacets {
        upnp: None,
        pmp: Some(true),
        pcp: Some(true),
        have_port_map: true,
    };
    sock.set_portmapped(Some((
        pm,
        std::time::Instant::now() + Duration::from_secs(60),
    )));
    pm_tx.send_replace(Some(facets));
    let adv = tokio::time::timeout(wait, out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(adv.endpoints[0].addr, pm);
    assert_eq!(
        adv.endpoints[0].ty,
        ts_magicsock::SelfEndpointType::PortMapped
    );
    assert_eq!(adv.port_map, Some(facets));
    // A port mapping alone is not evidence that UDP works.
    assert!(!adv.stun.working_udp);

    // Unchanged: no republish.
    pm_tx.send_replace(Some(facets));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err()
    );
    // Facets only: republished.
    pm_tx.send_replace(Some(ts_control::PortMapFacets {
        pcp: Some(false),
        ..facets
    }));
    let adv = tokio::time::timeout(wait, out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(adv.port_map.unwrap().pcp, Some(false));
    task.abort();
}

/// A port mapping alone opens the CallMeMaybe gate, like a STUN address; a local
/// address alone does not.
#[test]
fn call_me_maybe_gate_counts_a_port_mapping() {
    let ep = |ty| SelfEndpoint {
        addr: "203.0.113.7:41641".parse().unwrap(),
        ty,
    };
    use ts_magicsock::SelfEndpointType::{Local, PortMapped, Stun, Stun4LocalPort};
    assert!(has_reflexive_candidate(&[ep(PortMapped)]));
    assert!(has_reflexive_candidate(&[ep(Local), ep(Stun)]));
    assert!(!has_reflexive_candidate(&[ep(Local)]));
    assert!(!has_reflexive_candidate(&[ep(Stun4LocalPort)]));
    assert!(!has_reflexive_candidate(&[]));
}

#[tokio::test]
async fn only_tcp_443_rides_the_self_node_to_the_underlay_socket() {
    let sock = MagicSock::bind(
        BIND_ADDR.parse().unwrap(),
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    let force = AtomicBool::new(false);

    let mut self_node = node_with_keys(
        DiscoPrivateKey::random().public_key(),
        NodePrivateKey::random().public_key(),
        "self",
    );

    apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
    assert!(
        !sock.only_tcp_443(),
        "a self node without the attribute leaves UDP alone"
    );

    self_node
        .cap_map
        .insert("only-tcp-443".to_string(), Vec::new());
    apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
    assert!(
        sock.only_tcp_443(),
        "the only-tcp-443 cap-map key is what silences the underlay socket"
    );

    // A response that carries no self node at all is a field-level or peer-only update, not a
    // withdrawal: reading it as one would put UDP back on a network that alarms on it.
    apply_self_node_knobs(None, &force, Some(&sock));
    assert!(
        sock.only_tcp_443(),
        "a netmap with no self node must leave the flag exactly as it was"
    );

    self_node.cap_map.remove("only-tcp-443");
    apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
    assert!(
        !sock.only_tcp_443(),
        "control restating the self node without the attribute restores UDP, with no restart"
    );
}

/// The inert (bind-failed, DERP-only) manager has no socket to push the flag onto, and applying
/// the knobs must still be a harmless no-op rather than a panic — the same posture
/// [`DirectManager::rebind`] has. The background-STUN knob still lands, as it does not need one.
#[test]
fn applying_the_self_node_knobs_without_a_socket_is_a_noop() {
    let force = AtomicBool::new(false);
    let mut self_node = node_with_keys(
        DiscoPrivateKey::random().public_key(),
        NodePrivateKey::random().public_key(),
        "self",
    );
    self_node
        .cap_map
        .insert("only-tcp-443".to_string(), Vec::new());
    self_node
        .cap_map
        .insert("debug-always-stun".to_string(), Vec::new());

    apply_self_node_knobs(Some(&self_node), &force, None);
    assert!(
        force.load(Ordering::Relaxed),
        "the background-STUN knob needs no socket and must still be applied"
    );
}

/// The periodic STUN sweep is gated on having at least one peer — Go magicsock's
/// `shouldDoPeriodicReSTUNLocked` `len(c.peerSet) == 0` stop condition. With no netmap loaded,
/// or a netmap with zero peers, the gate is closed (no STUN, so no "peerless but steady STUN"
/// fingerprint); once a peer is present it opens.
#[test]
fn stun_probe_gated_on_peer_presence() {
    // No netmap loaded yet → fail-quiet (closed), like `verify_binding`'s empty case.
    let empty: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
    assert!(
        !stun_probe_should_run(&empty),
        "with no netmap loaded the prober must not STUN"
    );

    // A netmap with zero peers → still closed.
    let no_peers: Arc<RwLock<Option<Arc<PeerDb>>>> =
        Arc::new(RwLock::new(Some(Arc::new(PeerDb::default()))));
    assert!(
        !stun_probe_should_run(&no_peers),
        "an empty peer set must not STUN (Go's len(peerSet)==0 stop)"
    );

    // One peer present → open.
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
    assert!(
        stun_probe_should_run(&with_peer),
        "with a peer present the prober resumes STUN"
    );
}

/// `re_stun` (Go `Conn.ReSTUN`) is the STUN sweep WITHOUT a rebind: its body is exactly the
/// shared [`DirectManager::stun_sweep_once`] gate — skip while there are no peers (Go's
/// `len(peerSet)==0` stop), otherwise fetch the v4 STUN servers and probe each. This pins the two
/// gate decisions `re_stun` makes (the peer-presence gate it shares with the periodic prober, and
/// the empty-server-list no-op), independent of the actor machinery — the same way the periodic
/// prober's per-tick fan-out is pinned by [`probe_stun_servers_once_*`]. The inert (no-socket,
/// DERP-only) path is the `self.sock.is_none()` early-return, structurally identical to
/// [`DirectManager::rebind`]'s inert no-op.
#[tokio::test]
async fn re_stun_sweep_gate_matches_periodic_prober() {
    // No peers (and no netmap) → the sweep is gated closed, so re_stun probes nothing.
    let no_peers: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
    assert!(
        !stun_probe_should_run(&no_peers),
        "re_stun must skip the sweep with no peers, like the periodic prober"
    );

    // With a peer present the gate opens; an empty derp v4-STUN list is then a clean no-op
    // (probing must never require a STUN server — pong-harvest backstops it).
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
    assert!(
        stun_probe_should_run(&with_peer),
        "re_stun sweeps once a peer is present"
    );
    let sock = Arc::new(
        MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap(),
    );
    // Empty server list (what an unavailable/stale derp map yields) → no sends, returns promptly.
    probe_stun_servers_once(&sock, &[], &Mutex::new(0)).await;
}

/// The datapath idle stop condition — Go magicsock's `idleFor > sessionActiveTimeout` arm of
/// `shouldDoPeriodicReSTUNLocked`, whose `idleFunc` is the TUN device's `IdleDuration`.
///
/// A node with peers but no traffic must fall quiet 45s after the last datapath send instead of
/// STUNning the derp map's STUN servers every ~23s forever; that is the same "steady STUN with no
/// peer traffic" fingerprint the peer-count arm exists to avoid. The clock is backdated rather
/// than slept through, so this pins the threshold and not the scheduler.
#[test]
fn periodic_stun_stops_when_the_datapath_has_been_idle_past_the_session_timeout() {
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
    // Control has not set `debug-always-stun`: the idle stop applies.
    let no_override = AtomicBool::new(false);

    // A datapath that just sent → well inside the window, so the sweep runs.
    let busy = DatapathActivity::new();
    assert!(
        should_do_periodic_restun(&with_peer, &busy, &no_override),
        "an active datapath with a peer must keep STUNning"
    );

    // Idle for less than the timeout → still running (the arm is `>`, not `>=`, and 45s is
    // deliberately longer than the ~20-26s sweep cadence).
    let nearly_idle = DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT - Duration::from_secs(5));
    assert!(
        should_do_periodic_restun(&with_peer, &nearly_idle, &no_override),
        "idle for under sessionActiveTimeout must not stop the sweep"
    );

    // Idle past the timeout → stopped.
    let idle = DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT + Duration::from_secs(1));
    assert!(
        !should_do_periodic_restun(&with_peer, &idle, &no_override),
        "a datapath idle past sessionActiveTimeout must stop the periodic sweep"
    );

    // The on-demand sweeps (`re_stun`, `rebind_and_reprobe`) are NOT idle-gated: Go gates only
    // `periodicReSTUN`, so an explicit re-probe after a link change still runs on a quiet node.
    assert!(
        stun_probe_should_run(&with_peer),
        "the on-demand sweep gate must ignore idleness, as Go's Conn.ReSTUN does"
    );
}

/// The idle stop's one override — control's `debug-always-stun` node attribute (Go
/// `controlknobs.Knobs.ForceBackgroundSTUN`). It is what lets control ask for the pre-idle-stop
/// behaviour back, and it overrides the idle arm ONLY: a peerless node stays quiet with the
/// attribute set, because Go's peer-count arm returns before the idle arm is reached.
#[test]
fn debug_always_stun_overrides_the_idle_stop_and_nothing_else() {
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
    let idle = DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT + Duration::from_secs(1));

    let forced = AtomicBool::new(true);
    assert!(
        should_do_periodic_restun(&with_peer, &idle, &forced),
        "debug-always-stun must keep the sweep running on an idle datapath"
    );

    // Same attribute, no peers: still quiet. The override must not resurrect the peer-count arm.
    let no_peers: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
    assert!(
        !should_do_periodic_restun(&no_peers, &idle, &forced),
        "debug-always-stun must not make a peerless node STUN"
    );
}

/// The attribute reaches the gate the way control sends it: as a key on the **self** node's cap
/// map. This pins the wire key (`debug-always-stun`) end-to-end through the accessor the direct
/// manager reads, so a typo in the literal can't silently disable control's only override.
#[test]
fn the_override_is_read_off_the_self_nodes_cap_map() {
    let mut self_node = node_with_keys(
        DiscoPrivateKey::random().public_key(),
        NodePrivateKey::random().public_key(),
        "self",
    );
    assert!(
        !self_node.force_background_stun(),
        "a self node without the attribute leaves the idle stop in force"
    );
    self_node
        .cap_map
        .insert("debug-always-stun".to_string(), vec![]);
    assert!(
        self_node.force_background_stun(),
        "the debug-always-stun cap-map key is what turns the override on"
    );
}

/// Traffic resuming re-opens the gate immediately, with no netmap change and no waiting for
/// control — the property that keeps the idle stop from costing connectivity. The reset goes
/// through the production seam ([`OverlayToDataplane::send`], the one call every datapath send
/// from the netstack, the TUN pump and the forwarder makes), not through a test-only poke.
#[test]
fn traffic_resuming_restarts_the_sweep_without_a_netmap_change() {
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
    let no_override = AtomicBool::new(false);

    let activity = DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT + Duration::from_secs(1));
    assert!(
        !should_do_periodic_restun(&with_peer, &activity, &no_override),
        "precondition: the idle datapath has stopped the sweep"
    );

    // One packet out of the datapath, through the real overlay->dataplane send. `_down` is held
    // so the channel stays open and the send actually succeeds.
    let (up, _down) = crate::dataplane::OverlayToDataplane::for_test(activity.clone());
    up.send(vec![ts_packet::PacketMut::from(vec![0u8; 20])])
        .expect("the dataplane receiver is still alive");

    assert!(
        should_do_periodic_restun(&with_peer, &activity, &no_override),
        "the sweep must resume on the next tick after traffic returns, with the same netmap"
    );
}

/// The periodic STUN delay is a uniform random value in `[20s, 26s)`, matching Go magicsock's
/// `RandomDurationBetween(20s, 26s)` re-arm — never a fixed 30s beat, and always strictly under
/// the ~30s UDP-NAT-timeout ceiling. Sampling many draws pins both the bounds and that the value
/// actually varies (jitter), so a regression to a constant interval is caught.
#[test]
fn stun_probe_delay_is_jittered_within_go_bounds() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let d = stun_probe_delay();
        assert!(
            d >= STUN_PROBE_INTERVAL_MIN && d < STUN_PROBE_INTERVAL_MAX,
            "delay {d:?} out of [20s, 26s)"
        );
        assert!(
            d < Duration::from_secs(30),
            "delay {d:?} must stay under the 30s UDP-NAT-timeout ceiling"
        );
        seen.insert(d);
    }
    // 1000 draws across a 6s (≈6e9 ns) range must yield many distinct values — a fixed-interval
    // regression would collapse this to 1.
    assert!(
        seen.len() > 100,
        "expected jittered delays, got only {} distinct value(s)",
        seen.len()
    );
}

/// Build a peer db from nodes.
fn db_of(nodes: impl IntoIterator<Item = Node>) -> PeerDb {
    let mut db = PeerDb::default();
    for node in nodes {
        db.upsert(&node);
    }
    db
}

/// The signal the disco-path invalidation hangs off: a peer that kept its node key but is now
/// published under a different disco key has rotated, and its trusted direct path is no longer
/// backed by anything the peer signs today.
#[test]
fn disco_key_rotation_is_detected_across_snapshots() {
    let node_key = NodePrivateKey::random().public_key();
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();

    let before = db_of([node_with_keys(old, node_key, "n1")]);
    let after = db_of([node_with_keys(new, node_key, "n1")]);

    assert_eq!(
        disco_key_rotations(Some(&before), &after),
        vec![DiscoKeyRotation {
            node_key,
            previous: old,
            current: new,
        }],
    );

    // Republishing the same snapshot is not a rotation — the reconcile below it runs on every
    // peer state update, so a false positive would drop a healthy path's trust every time.
    assert!(disco_key_rotations(Some(&after), &after).is_empty());
}

/// The three non-rotations, each of which would cost a working path if it were treated as one:
/// a peer that has no previous snapshot, one acquiring its first disco key, and one that rotated
/// its NODE key (a fresh endpoint upstream, with no path state to carry across).
#[test]
fn disco_key_rotations_ignores_non_rotations() {
    let node_key = NodePrivateKey::random().public_key();
    let disco = DiscoPrivateKey::random().public_key();
    let with_key = node_with_keys(disco, node_key, "n1");
    let without_key = Node {
        disco_key: None,
        ..with_key.clone()
    };

    assert!(
        disco_key_rotations(None, &db_of([with_key.clone()])).is_empty(),
        "the first snapshot has nothing to diff against"
    );
    assert!(
        disco_key_rotations(
            Some(&db_of([without_key.clone()])),
            &db_of([with_key.clone()])
        )
        .is_empty(),
        "acquiring a first disco key is not a rotation"
    );
    assert!(
        disco_key_rotations(Some(&db_of([with_key.clone()])), &db_of([without_key])).is_empty(),
        "losing the disco key leaves nothing to carry over"
    );

    let rekeyed = Node {
        node_key: NodePrivateKey::random().public_key(),
        disco_key: Some(DiscoPrivateKey::random().public_key()),
        ..with_key.clone()
    };
    assert!(
        disco_key_rotations(Some(&db_of([with_key])), &db_of([rekeyed])).is_empty(),
        "a node-key rotation is a new endpoint, not a disco-key change on the old one"
    );
}

/// Only the peer that rotated is reported: an unrelated peer's confirmed path must not lose its
/// trust because someone else changed keys.
#[test]
fn disco_key_rotations_reports_only_the_peer_that_rotated() {
    let rotator = NodePrivateKey::random().public_key();
    let steady = NodePrivateKey::random().public_key();
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();
    let steady_disco = DiscoPrivateKey::random().public_key();

    let before = db_of([
        node_with_keys(old, rotator, "n1"),
        node_with_keys(steady_disco, steady, "n2"),
    ]);
    let after = db_of([
        node_with_keys(new, rotator, "n1"),
        node_with_keys(steady_disco, steady, "n2"),
    ]);

    assert_eq!(
        disco_key_rotations(Some(&before), &after),
        vec![DiscoKeyRotation {
            node_key: rotator,
            previous: old,
            current: new,
        }],
    );
}

#[test]
fn post_dc9425c_disco_key_rotations_ignores_different_peer_id() {
    let nk = NodePrivateKey::random().public_key();
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();
    let other_nk = NodePrivateKey::random().public_key();
    let other_disco = DiscoPrivateKey::random().public_key();

    // `before` assigns PeerId(0) to `nk`; `after` assigns PeerId(0) to `other_nk` and PeerId(1)
    // to `nk`, so `prev_id != *peer_id` must suppress reporting a cross-PeerId rotation.
    let before = db_of([node_with_keys(old, nk, "n1")]);
    let after = db_of([
        node_with_keys(other_disco, other_nk, "n0"),
        node_with_keys(new, nk, "n1"),
    ]);
    assert!(disco_key_rotations(Some(&before), &after).is_empty());
}

/// A rotated peer is re-probed the moment its path is invalidated, not on the next pinger tick.
///
/// `PeerPaths::invalidate_disco_path` keeps the best address but drops its trust, so the peer
/// relays over DERP until a fresh pong lands. Upstream covers that window by dual-sending to the
/// retained address and DERP (`addrForSendLocked`); this tree routes a peer through one underlay
/// transport at a time and cannot, so the window has to be short instead — which it only is if
/// the pings go out on the rotation rather than up to a `PING_INTERVAL` later.
///
/// The assertion is the count of datagrams that actually left the socket, one per candidate the
/// rotation carried onto the new key. The candidates are control-advertised (the netmap seam
/// takes an address as given); a peer-learned loopback address would be dropped by the
/// `is_learnable_candidate` sanitizer, which is not what this test is about.
#[tokio::test]
async fn a_rotated_peer_is_reprobed_immediately() {
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .expect("the test underlay socket must bind");

    // Two candidates on loopback so the pings have somewhere real to go.
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let advertised = sink.local_addr().unwrap();
    let second = SocketAddr::new(advertised.ip(), advertised.port().wrapping_add(1).max(1));

    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();
    sock.set_netmap_endpoints(old, [advertised, second]);

    assert!(
        sock.changed_active_disco(&old, &new),
        "precondition: the rotation carried the peer's path state onto the new key"
    );

    let pinged = reprobe_rotated_peers(&sock, &[new]).await;
    assert_eq!(
        pinged, 2,
        "every candidate the rotation carried over is re-probed straight away, so the peer \
         re-confirms a direct path in one round trip instead of waiting out a pinger tick"
    );
}

/// The empty and unknown cases are quiet no-ops: nothing to re-probe sends nothing, and a key
/// with no path state behind it (the peer left the netmap between the rotation and the sweep)
/// is not an error.
#[tokio::test]
async fn reprobing_nothing_sends_nothing() {
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        NodePrivateKey::random().public_key(),
    )
    .await
    .expect("the test underlay socket must bind");

    assert_eq!(reprobe_rotated_peers(&sock, &[]).await, 0);
    assert_eq!(
        reprobe_rotated_peers(&sock, &[DiscoPrivateKey::random().public_key()]).await,
        0,
        "a peer with no path state is skipped rather than failing the sweep"
    );
}

/// The relay a test's `CallMeMaybe`s go to: records who each one was for.
#[derive(Clone, Default)]
struct RecordingRelay(Arc<std::sync::Mutex<Vec<NodePublicKey>>>);

impl RecordingRelay {
    fn sent_to(&self, node: NodePublicKey) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|n| **n == node)
            .count()
    }
}

impl DiscoRelay for RecordingRelay {
    async fn region_for_node(&self, _node: NodePublicKey) -> Option<ts_derp::RegionId> {
        Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()))
    }

    async fn send_disco(
        &self,
        peer: NodePublicKey,
        _region: ts_derp::RegionId,
        _: Vec<u8>,
    ) -> bool {
        self.0.lock().unwrap().push(peer);
        true
    }
}

/// A loopback magicsock that has learned a reflexive address from a loopback STUN responder,
/// so it has something to offer in a `CallMeMaybe`. Its receive loop keeps running.
async fn sock_with_reflexive() -> Arc<MagicSock> {
    let allow_all: BindingVerifier = Arc::new(|_, _| true);
    let sock = Arc::new(
        MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all),
    );
    let recv = sock.clone();
    tokio::spawn(async move { while let Ok(Some(_)) = recv.recv_data().await {} });

    let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe_stun_servers_once(&sock, &[stun.local_addr().unwrap()], &Mutex::new(0)).await;
    let mut request = [0u8; 64];
    let (_, from) = tokio::time::timeout(Duration::from_secs(2), stun.recv_from(&mut request))
        .await
        .expect("a STUN binding request")
        .unwrap();

    // A Binding Success Response for that transaction with an IPv4 XOR-MAPPED-ADDRESS of
    // 192.0.2.10:41641 (RFC 5389 §15.2: port and address XORed with the magic cookie).
    const COOKIE: u32 = 0x2112_A442;
    let mut response = Vec::new();
    response.extend_from_slice(&0x0101u16.to_be_bytes());
    response.extend_from_slice(&12u16.to_be_bytes());
    response.extend_from_slice(&COOKIE.to_be_bytes());
    response.extend_from_slice(&request[8..20]);
    response.extend_from_slice(&0x0020u16.to_be_bytes());
    response.extend_from_slice(&8u16.to_be_bytes());
    response.extend_from_slice(&[0x00, 0x01]);
    response.extend_from_slice(&(41641u16 ^ (COOKIE >> 16) as u16).to_be_bytes());
    response.extend_from_slice(&(u32::from(Ipv4Addr::new(192, 0, 2, 10)) ^ COOKIE).to_be_bytes());
    stun.send_to(&response, from).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while !have_reflexive(&sock) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the STUN response taught us a reflexive address");
    sock
}

/// A loopback sink for one peer's pings, read without the tokio reactor so a paused clock
/// cannot hide a datagram that has already arrived.
fn ping_sink() -> std::net::UdpSocket {
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    sink
}

/// How many datagrams have reached `sink` since it was last drained.
fn drain(sink: &std::net::UdpSocket) -> usize {
    let mut buf = [0u8; 2048];
    let mut n = 0;
    while sink.recv_from(&mut buf).is_ok() {
        n += 1;
    }
    n
}

/// Go `endpoint.heartbeat` runs only while a session is active (`sessionActiveTimeout`, 45s),
/// and `CallMeMaybe` is only sent from the discovery it drives. A peer we exchange no traffic
/// with is never pinged and never sent a `CallMeMaybe`; one whose traffic stopped gets neither
/// once its 45s are up. Before this, both went on every few seconds for the life of the node.
#[tokio::test]
async fn an_idle_peer_gets_no_pings_and_no_call_me_maybe() {
    let sock = sock_with_reflexive().await;
    tokio::time::pause();

    let (idle_sink, quiet_sink) = (ping_sink(), ping_sink());
    let (idle_disco, quiet_disco) = (
        DiscoPrivateKey::random().public_key(),
        DiscoPrivateKey::random().public_key(),
    );
    let (idle_node, quiet_node) = (
        NodePrivateKey::random().public_key(),
        NodePrivateKey::random().public_key(),
    );
    sock.set_netmap_endpoints(idle_disco, [idle_sink.local_addr().unwrap()]);
    sock.set_netmap_endpoints(quiet_disco, [quiet_sink.local_addr().unwrap()]);
    let peer_db = Arc::new(RwLock::new(Some(Arc::new(db_of([
        node_with_keys(idle_disco, idle_node, "idle"),
        node_with_keys(quiet_disco, quiet_node, "quiet"),
    ])))));

    // The quiet peer had traffic just now; the idle one never has.
    sock.note_peer_activity(&quiet_disco, discovery_now());

    let relay = RecordingRelay::default();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let pinger = tokio::spawn(run_pinger(sock.clone(), stopped.clone()));
    let cmm = tokio::spawn(run_call_me_maybe(
        sock.clone(),
        peer_db,
        Arc::new(AtomicBool::new(true)),
        relay.clone(),
        stopped,
    ));

    // The quiet peer's session, and a little more.
    tokio::time::sleep(ts_magicsock::SESSION_ACTIVE_TIMEOUT + Duration::from_secs(5)).await;
    assert!(drain(&quiet_sink) > 0, "an active peer is pinged");
    let quiet_cmm = relay.sent_to(quiet_node);
    assert!(quiet_cmm > 0, "an active peer is sent a CallMeMaybe");

    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        drain(&quiet_sink),
        0,
        "no pings once the session has been idle for SESSION_ACTIVE_TIMEOUT"
    );
    assert_eq!(
        relay.sent_to(quiet_node),
        quiet_cmm,
        "no CallMeMaybe once the session has been idle for SESSION_ACTIVE_TIMEOUT"
    );
    assert_eq!(
        drain(&idle_sink),
        0,
        "a peer with no traffic is never pinged"
    );
    assert_eq!(
        relay.sent_to(idle_node),
        0,
        "a peer with no traffic is never sent a CallMeMaybe"
    );

    stop.send(true).unwrap();
    pinger.await.unwrap();
    cmm.await.unwrap();
}

/// The first packet to an idle peer starts discovery at once, as Go's `endpoint.send` does
/// (`sendDiscoPingsLocked(now, true)`): its candidates are pinged and it is sent a
/// `CallMeMaybe` without waiting for the periodic pinger or `CallMeMaybe` tick. Neither loop
/// runs here, so the packet is the only thing that can start it.
#[tokio::test]
async fn traffic_to_an_idle_peer_starts_discovery_at_once() {
    let sock = sock_with_reflexive().await;
    tokio::time::pause();

    let sink = ping_sink();
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    sock.set_netmap_endpoints(disco, [sink.local_addr().unwrap()]);
    let mut db = PeerDb::default();
    let peer = db.upsert(&node_with_keys(disco, node_key, "peer"));
    let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));

    let activity = PeerActivity::default();
    let relay = RecordingRelay::default();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let kicker = tokio::spawn(run_discovery_on_traffic(
        sock.clone(),
        peer_db,
        activity.clone(),
        Arc::new(AtomicBool::new(true)),
        relay.clone(),
        stopped,
    ));

    // The first data packet for the idle peer, taken by an underlay the way the dataplane hands
    // it over.
    let (mut from_dataplane, dataplane) = UnderlayFromDataplane::for_test(activity);
    let data = ts_packet::PacketMut::from([vec![4u8, 0, 0, 0], vec![0; 60]].concat());
    dataplane.try_send((peer, vec![data])).unwrap();
    assert_eq!(from_dataplane.recv().await.unwrap().0, peer);

    tokio::time::timeout(Duration::from_millis(100), async {
        while relay.sent_to(node_key) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("traffic to an idle peer must send it a CallMeMaybe at once");
    assert_eq!(relay.sent_to(node_key), 1);
    let mut pings = drain(&sink);
    for _ in 0..25 {
        if pings > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
        pings += drain(&sink);
    }
    assert_eq!(
        pings, 1,
        "traffic to an idle peer must ping its candidate at once"
    );

    stop.send(true).unwrap();
    kicker.await.unwrap();
}

/// A handshake response sent to a peer we hold no trusted direct path to pings its candidate
/// once, so this node can answer the initiator's next retry directly even with no DERP. It
/// must not mark the peer active and must not send a `CallMeMaybe`: an idle session that only
/// rekeys must not get a 45 s discovery window. Neither the pinger nor the `CallMeMaybe` loop
/// runs here, so the response is the only thing that can cause the ping.
#[tokio::test]
async fn handshake_response_without_a_trusted_path_probes_the_initiator_once() {
    let sock = sock_with_reflexive().await;
    tokio::time::pause();

    let sink = ping_sink();
    let disco = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();
    sock.set_netmap_endpoints(disco, [sink.local_addr().unwrap()]);
    let mut db = PeerDb::default();
    let peer = db.upsert(&node_with_keys(disco, node_key, "peer"));
    let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));

    let activity = PeerActivity::default();
    let relay = RecordingRelay::default();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let kicker = tokio::spawn(run_discovery_on_traffic(
        sock.clone(),
        peer_db,
        activity.clone(),
        Arc::new(AtomicBool::new(true)),
        relay.clone(),
        stopped,
    ));

    // The dataplane's handshake-response hook emits a one-shot probe even if `ur_out` dropped
    // the response for lack of a DERP or direct underlay.
    activity.note_probes(&[peer]);

    let mut pinged = 0;
    tokio::time::timeout(Duration::from_millis(100), async {
        while pinged == 0 {
            tokio::task::yield_now().await;
            pinged += drain(&sink);
            if pinged == 0 {
                std::thread::sleep(Duration::from_millis(2));
                pinged += drain(&sink);
            }
            if pinged == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    })
    .await
    .expect("a handshake response without a trusted path must ping the initiator");
    assert_eq!(pinged, 1, "exactly one ping per candidate");
    assert_eq!(
        relay.sent_to(node_key),
        0,
        "a handshake response must not send a CallMeMaybe"
    );
    assert!(
        !sock.is_peer_active(&disco, discovery_now()),
        "a handshake response must not mark the peer active"
    );

    // Past PeerActivity's 1 s debounce, MagicSock's 5 s discovery floor still prevents a
    // repeat ping for a second handshake response inside 5 s.
    tokio::time::advance(Duration::from_secs(2)).await;
    activity.note_probes(&[peer]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(drain(&sink), 0, "the 5 s discovery floor still applies");

    stop.send(true).unwrap();
    kicker.await.unwrap();
}

#[test]
fn cached_peer_lookups_invalidate_immediately_on_revocation_and_rotation() {
    let disco_old = DiscoPrivateKey::random().public_key();
    let disco_new = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();

    let mut db = PeerDb::default();
    let peer_id = db.upsert(&node_with_keys(disco_old, node_key, "peer"));
    let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
    let peer_db_gen = Arc::new(AtomicU64::new(0));

    let mut d2p = CachedDiscoToPeer::new(peer_db.clone(), peer_db_gen.clone());
    let mut p2d = CachedPeerToDisco::new(peer_db.clone(), peer_db_gen.clone());

    assert_eq!(d2p.resolve(disco_old), Some(peer_id));
    assert_eq!(p2d.resolve(peer_id), Some(disco_old));

    // Rotate disco key and bump generation under write lock.
    {
        let mut next_db = PeerDb::default();
        let rotated_id = next_db.upsert(&node_with_keys(disco_new, node_key, "peer"));
        let mut guard = poisoned_write(&peer_db);
        *guard = Some(Arc::new(next_db));
        peer_db_gen.fetch_add(1, Ordering::Release);
        assert_eq!(rotated_id, peer_id);
    }
    assert_eq!(d2p.resolve(disco_old), None);
    assert_eq!(d2p.resolve(disco_new), Some(peer_id));
    assert_eq!(p2d.resolve(peer_id), Some(disco_new));

    // Revoke peer completely and bump generation under write lock.
    {
        let mut guard = poisoned_write(&peer_db);
        *guard = Some(Arc::new(PeerDb::default()));
        peer_db_gen.fetch_add(1, Ordering::Release);
    }
    assert_eq!(d2p.resolve(disco_new), None);
    assert_eq!(p2d.resolve(peer_id), None);
}

/// S2-1: a peer-sync reconcile that rotates a peer's active disco key keeps the old key as
/// `inactive_disco`. A UDP disco Ping already answered under the old key must stay replayed after
/// the rotation; otherwise the rotation silently wipes the old key's nonce/txid replay filters.
#[tokio::test]
async fn post_644bda6_peer_sync_retains_rotated_inactive_disco_replay_sets() {
    let our_disco = DiscoPrivateKey::random();
    let our_disco_pub = our_disco.public_key();
    let our_node = NodePrivateKey::random().public_key();
    let allow_all: BindingVerifier = Arc::new(|_, _| true);
    let sock = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), our_disco, our_node)
            .await
            .expect("the test underlay socket must bind")
            .with_binding_verifier(allow_all)
            .with_member_verifier(Arc::new(|_| true)),
    );
    let sock_addr = sock.local_addr().expect("bound socket address");
    let pump_sock = sock.clone();
    let pump = tokio::spawn(async move { while pump_sock.recv_data().await.is_ok() {} });

    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old_priv = DiscoPrivateKey::random();
    let old = old_priv.public_key();
    let new = DiscoPrivateKey::random().public_key();
    let node_key = NodePrivateKey::random().public_key();

    // The first ping under the old key is answered and recorded in both replay filters.
    let replayed = ts_magicsock::seal_ping(
        &old_priv,
        node_key,
        &our_disco_pub,
        ts_magicsock::random_tx_id(),
    )
    .unwrap();
    sender.send_to(&replayed, sock_addr).await.unwrap();
    let mut buf = [0u8; 2048];
    tokio::time::timeout(Duration::from_secs(2), sender.recv_from(&mut buf))
        .await
        .expect("the first ping must be answered")
        .unwrap();

    // Control rotates the peer: new active key, old key retained as inactive.
    let mut previous = PeerDb::default();
    previous.upsert(&node_with_keys(old, node_key, "n1"));
    let mut current = PeerDb::default();
    let peer_id = current.upsert(&node_with_keys(new, node_key, "n1"));
    current.set_inactive_disco_key(peer_id, Some(old));
    reconcile_peer_db_to_sock(&sock, false, Some(&previous), &current).await;

    // Exact replay of the old-key ping must stay filtered after the rotation.
    sender.send_to(&replayed, sock_addr).await.unwrap();
    let mut replay_buf = [0u8; 2048];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            sender.recv_from(&mut replay_buf)
        )
        .await
        .is_err(),
        "a replayed old-key ping must not be answered after the key rotation"
    );

    // Sanity check: the inactive key itself still works for a fresh ping, so the silence above
    // is the replay filter and not a dropped inactive key.
    let fresh = ts_magicsock::seal_ping(
        &old_priv,
        node_key,
        &our_disco_pub,
        ts_magicsock::random_tx_id(),
    )
    .unwrap();
    sender.send_to(&fresh, sock_addr).await.unwrap();
    let mut fresh_buf = [0u8; 2048];
    tokio::time::timeout(Duration::from_secs(2), sender.recv_from(&mut fresh_buf))
        .await
        .expect("a fresh ping from the inactive key must still be answered")
        .unwrap();

    pump.abort();
}

/// `reconcile_peer_db_to_sock` must keep state for a live peer that is new in the current
/// netmap even when another peer's disco key was transferred in the same delta ([2B-1]).
#[tokio::test]
async fn post_8878c1c_reconcile_transfer_keeps_new_live_peer_state() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = NodePrivateKey::random().public_key();
    let allow_all: BindingVerifier = Arc::new(|_, _| true);
    let sock = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), our_disco, our_node)
            .await
            .expect("bind")
            .with_binding_verifier(allow_all)
            .with_member_verifier(Arc::new(|_| true)),
    );
    let transferred = DiscoPrivateKey::random().public_key();
    let fresh = DiscoPrivateKey::random().public_key();
    let fresh_addr: SocketAddr = "198.51.100.77:41641".parse().unwrap();
    sock.set_netmap_endpoints(fresh, [fresh_addr]);
    assert_eq!(sock.candidate_addrs(&fresh), vec![fresh_addr]);

    let mut previous = PeerDb::default();
    previous.upsert(&node_with_keys(
        transferred,
        NodePrivateKey::random().public_key(),
        "old-owner",
    ));
    let mut current = PeerDb::default();
    current.upsert(&node_with_keys(
        transferred,
        NodePrivateKey::random().public_key(),
        "new-owner",
    ));
    let mut fresh_node = node_with_keys(fresh, NodePrivateKey::random().public_key(), "fresh-peer");
    fresh_node.underlay_addresses = vec![fresh_addr];
    current.upsert(&fresh_node);
    reconcile_peer_db_to_sock(&sock, false, Some(&previous), &current).await;
    assert_eq!(
        sock.candidate_addrs(&fresh),
        vec![fresh_addr],
        "same-delta new live peer's path must survive the transferred-key prune"
    );
}

#[tokio::test]
async fn discover_on_traffic_wakes_dormant_relay_slot_and_notifies_allocator_when_needed() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let srv_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let b_pub = b_disco.public_key();
    let srv_pub = srv_disco.public_key();
    let a_node = NodePrivateKey::random().public_key();
    let b_node = NodePrivateKey::random().public_key();
    let srv_node = NodePrivateKey::random().public_key();

    let relay_srv = ts_magicsock::UdpRelayServer::bind(
        0,
        false,
        srv_disco.clone(),
        vec![],
        Arc::new(Vec::new),
    )
    .await
    .unwrap();
    relay_srv.allow_loopback_for_test();
    relay_srv.set_static_endpoints(vec![SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        relay_srv.port(),
    ))]);

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT)))
            .with_relay_server_verifier(Arc::new(move |k| *k == srv_pub)),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT)))
            .with_relay_server_verifier(Arc::new(move |k| *k == srv_pub)),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();

    let pump_a = {
        let s = sock_a.clone();
        tokio::spawn(async move { while s.recv_data().await.is_ok() {} })
    };
    let pump_b = {
        let s = sock_b.clone();
        tokio::spawn(async move { while s.recv_data().await.is_ok() {} })
    };

    // Allocate and bind a real PeerRelay VNI between `sock_a` and `sock_b` on `relay_srv`.
    let endpoint = relay_srv.allocate_endpoint([a_pub, b_pub]).unwrap();
    let mut via_for_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &endpoint).unwrap();
    let mut via_for_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &endpoint).unwrap();
    sock_a
        .handle_relayed_disco(
            &mut via_for_a,
            ts_magicsock::DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;
    sock_b
        .handle_relayed_disco(
            &mut via_for_b,
            ts_magicsock::DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;

    tokio::time::timeout(Duration::from_secs(2), async {
        while sock_a.relay_path(&b_pub).is_none() || sock_b.relay_path(&a_pub).is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("initial loopback PeerRelay VNI must confirm");
    assert!(matches!(
        sock_a.select_udp_leg(&b_pub, discovery_now()),
        Some(ts_magicsock::SelectedUdpLeg::PeerRelay { .. })
    ));

    let mut b_peer = node_with_keys(b_pub, b_node, "peer-b");
    b_peer.cap = ts_capability::CapabilityVersion::CURRENT;
    b_peer.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
    let mut srv_peer = node_with_keys(srv_pub, srv_node, "relay-srv");
    srv_peer.id = 2;
    srv_peer.cap = ts_capability::CapabilityVersion::CURRENT;
    let mut db = PeerDb::default();
    let peer_id_b = db.upsert(&b_peer);
    let _ = db.upsert(&srv_peer);
    let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));

    // Pause clock and idle for 90s (> 45s SESSION_ACTIVE_TIMEOUT, < 300s steady_state_lifetime),
    // switching to `RelayOnly` (where direct `send_discovery_pings` is skipped!).
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(90)).await;
    assert_eq!(sock_a.relay_path(&b_pub), None);
    sock_a.set_path_policy(ts_magicsock::PathPolicy::RelayOnly);
    let _ = tokio::time::timeout(Duration::ZERO, sock_a.relay_standby_notify().notified()).await;

    let standby_notify = sock_a.relay_standby_notify();
    let standby_waiter = tokio::spawn(async move {
        standby_notify.notified().await;
    });
    tokio::task::yield_now().await;

    let derp_relay = RecordingRelay::default();
    discover_on_traffic(&sock_a, &peer_db, &derp_relay, peer_id_b).await;

    tokio::time::timeout(Duration::from_millis(50), standby_waiter)
        .await
        .expect("discover_on_traffic must notify relay_standby_notify when waking dormant relay")
        .unwrap();

    // Real UDP loopback packets advance without waiting for the 2s periodic pinger!
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while sock_a.relay_path(&b_pub).is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "discover_on_traffic must wake dormant warm PeerRelay VNI in 1 RTT without periodic pinger"
        );
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        derp_relay.sent_to(b_node),
        0,
        "RelayOnly warm VNI resume must emit zero DERP CallMeMaybe churn"
    );

    pump_a.abort();
    pump_b.abort();
    relay_srv.shutdown().await;
}

#[tokio::test]
async fn relay_allocator_wakes_on_warm_wake_grace_expiry_to_reallocate_dead_vni() {
    use std::collections::BTreeMap;
    use ts_packetfilter::serde_state::CapGrant;

    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let srv1_disco = DiscoPrivateKey::random();
    let srv2_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let b_pub = b_disco.public_key();
    let srv1_pub = srv1_disco.public_key();
    let srv2_pub = srv2_disco.public_key();
    let a_node = NodePrivateKey::random().public_key();
    let b_node = NodePrivateKey::random().public_key();
    let srv2_node = NodePrivateKey::random().public_key();

    let relay_srv1 = ts_magicsock::UdpRelayServer::bind(
        0,
        false,
        srv1_disco.clone(),
        vec![],
        Arc::new(Vec::new),
    )
    .await
    .unwrap();
    relay_srv1.allow_loopback_for_test();
    relay_srv1.set_static_endpoints(vec![SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        relay_srv1.port(),
    ))]);

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT)))
            .with_relay_server_verifier(Arc::new(move |k| *k == srv1_pub || *k == srv2_pub)),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT)))
            .with_relay_server_verifier(Arc::new(move |k| *k == srv1_pub || *k == srv2_pub)),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();

    let pump_a = {
        let s = sock_a.clone();
        tokio::spawn(async move { while s.recv_data().await.is_ok() {} })
    };
    let pump_b = {
        let s = sock_b.clone();
        tokio::spawn(async move { while s.recv_data().await.is_ok() {} })
    };

    let endpoint = relay_srv1.allocate_endpoint([a_pub, b_pub]).unwrap();
    let mut via_for_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &endpoint).unwrap();
    let mut via_for_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &endpoint).unwrap();
    sock_a
        .handle_relayed_disco(
            &mut via_for_a,
            ts_magicsock::DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;
    sock_b
        .handle_relayed_disco(
            &mut via_for_b,
            ts_magicsock::DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;

    tokio::time::timeout(Duration::from_secs(2), async {
        while sock_a.relay_path(&b_pub).is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("initial srv1 VNI must confirm");
    assert!(matches!(
        sock_a.select_udp_leg(&b_pub, discovery_now()),
        Some(ts_magicsock::SelectedUdpLeg::PeerRelay { .. })
    ));

    // Add an unreachable direct candidate to `sock_a` for `b_pub` so we ALSO prove the dead warm
    // VNI fallback bypasses the 2500ms COLD_START_DIRECT_GRACE and 2000ms RELAY_ALLOC_TICK!
    let dead_direct_sink = ping_sink();
    sock_a.set_netmap_endpoints(b_pub, [dead_direct_sink.local_addr().unwrap()]);

    // Kill `relay_srv1` and `pump_b` so the warm VNI is completely dead when `sock_a` wakes up!
    pump_b.abort();
    relay_srv1.shutdown().await;

    let reg1 = ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap());
    let mut me_node = node_with_keys(a_pub, a_node, "me");
    me_node.id = 10;
    me_node.addresses = vec!["100.64.0.10/32".parse().unwrap()];
    me_node.tailnet_address.ipv4 = "100.64.0.10/32".parse().unwrap();
    me_node.derp_region = Some(reg1);

    let mut b_peer = node_with_keys(b_pub, b_node, "peer-b");
    b_peer.id = 11;
    b_peer.addresses = vec!["100.64.0.11/32".parse().unwrap()];
    b_peer.tailnet_address.ipv4 = "100.64.0.11/32".parse().unwrap();
    b_peer.cap = ts_capability::CapabilityVersion::CURRENT;
    b_peer.online = Some(true);
    b_peer.derp_region = Some(reg1);

    let mut srv2_peer = node_with_keys(srv2_pub, srv2_node, "relay-srv2");
    srv2_peer.id = 12;
    srv2_peer.addresses = vec!["100.64.0.12/32".parse().unwrap()];
    srv2_peer.tailnet_address.ipv4 = "100.64.0.12/32".parse().unwrap();
    srv2_peer.cap = ts_capability::CapabilityVersion::CURRENT;
    srv2_peer.online = Some(true);
    srv2_peer.peer_relay = true;
    srv2_peer.derp_region = Some(reg1);

    let mut db = PeerDb::default();
    db.set_local_tailnet(Some("ts.net".to_owned()));
    let peer_id_b = db.upsert(&b_peer);
    let _ = db.upsert(&srv2_peer);
    let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
    let self_node = Arc::new(RwLock::new(Some(me_node)));

    let mut caps = BTreeMap::new();
    caps.insert("tailscale.com/cap/relay".to_owned(), vec!["{}".to_owned()]);
    let (_grants_tx, grants_rx) = tokio::sync::watch::channel(Arc::new(vec![CapGrant {
        src_pfxs: vec!["100.64.0.10/32".parse().unwrap()],
        src_node_caps: vec![],
        dst_pfxs: vec!["100.64.0.12/32".parse().unwrap()],
        caps,
    }]));
    let (_exit_tx, exit_rx) = tokio::sync::watch::channel(None);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let derp_relay = RecordingRelay::default();

    tokio::time::pause();
    let allocator = tokio::spawn(relay_driver::run_relay_allocator(
        sock_a.clone(),
        peer_db.clone(),
        self_node,
        Arc::new(AtomicBool::new(true)),
        grants_rx,
        exit_rx,
        derp_relay.clone(),
        stop_rx,
    ));
    // Let the initial t=0 interval tick settle before going idle for 90s.
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(90)).await;
    tokio::task::yield_now().await;
    assert_eq!(derp_relay.sent_to(srv2_node), 0);

    // Wake `peer_id_b` on traffic: sends 1-RTT wake probe to dead `srv1` VNI.
    discover_on_traffic(&sock_a, &peer_db, &derp_relay, peer_id_b).await;
    tokio::task::yield_now().await;

    // Inside `warm_wake_grace` (+100ms < 400ms): zero DERP `0x08` allocation requests to `srv2`!
    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        derp_relay.sent_to(srv2_node),
        0,
        "must give warm VNI its 400ms wake grace before sending DERP 0x08"
    );

    // Advance past 400ms (`+320ms` = `420ms` total, well below 2000ms RELAY_ALLOC_TICK and
    // 2500ms COLD_START_DIRECT_GRACE!): `run_relay_allocator` MUST wake on `next_warm_relay_wake_wait`
    // and allocate `0x08` on `srv2` immediately!
    tokio::time::advance(Duration::from_millis(320)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        derp_relay.sent_to(srv2_node),
        1,
        "run_relay_allocator must wake at ~400ms warm_wake_grace expiry and allocate 0x08 immediately"
    );

    stop_tx.send(true).unwrap();
    allocator.await.unwrap();
    pump_a.abort();
}

#[cfg(feature = "tun")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiqueue_inline_rx_decrypts_in_parallel_into_flow_hashed_down_lanes_and_handles_lane_teardown()
 {
    use ts_bart::RoutingTable as _;
    use ts_dataplane::async_tokio::{DataPlane, DirectPeerBatches, SnapCache, TxInlineScratch};
    use ts_transport::tun::select_tun_tx_queue;
    use ts_tunnel::NodeKeyPair;

    fn allow_all_udp_filter() -> Arc<dyn ts_packetfilter::Filter + Send + Sync> {
        use ts_packetfilter::FilterStorageExt as _;
        let mut f = ts_packetfilter::bart::BartFilter::default();
        f.insert(
            ts_packetfilter::DEFAULT_RULESET_NAME,
            vec![ts_packetfilter::Rule {
                src: ts_packetfilter::SrcMatch {
                    pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                    caps: vec![],
                },
                protos: vec![ts_packetfilter::IpProto::UDP],
                dst: vec![ts_packetfilter::DstMatch {
                    ips: vec!["0.0.0.0/0".parse().unwrap()],
                    ports: 0..=65535,
                }],
            }],
        );
        Arc::new(f)
    }

    fn make_v4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u16,
    ) -> ts_packet::PacketMut {
        let mut buf = [0u8; 30];
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&30u16.to_be_bytes());
        buf[8] = 64;
        buf[9] = 17;
        buf[12..16].copy_from_slice(&src.octets());
        buf[16..20].copy_from_slice(&dst.octets());
        let mut sum = 0u32;
        for &[hi, lo] in buf[..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        buf[10..12].copy_from_slice(&csum.to_be_bytes());
        buf[20..22].copy_from_slice(&sport.to_be_bytes());
        buf[22..24].copy_from_slice(&dport.to_be_bytes());
        buf[24..26].copy_from_slice(&10u16.to_be_bytes());
        buf[28..30].copy_from_slice(&seq.to_be_bytes());
        ts_packet::PacketMut::from(&buf[..])
    }

    let key_a = NodeKeyPair::new();
    let key_b = NodeKeyPair::new();
    let key_c = NodeKeyPair::new();
    let dp_a = Arc::new(DataPlane::new(key_a.clone()));
    let dp_b = Arc::new(DataPlane::new(key_b.clone()));
    let dp_c = Arc::new(DataPlane::new(key_c.clone()));
    let (ov_a_id, _ov_a_tx, mut ov_a_rx) = dp_a.new_overlay_transport().await;
    let (ov_b_id, _ov_b_tx, _ov_b_rx) = dp_b.new_overlay_transport().await;
    let (ov_c_id, _ov_c_tx, _ov_c_rx) = dp_c.new_overlay_transport().await;
    let (ur_a_id, mut ur_a_rx, _ur_a_tx) = dp_a.new_underlay_transport().await;
    let (ur_b_id, mut ur_b_rx, _ur_b_tx) = dp_b.new_underlay_transport().await;
    let (ur_c_id, mut ur_c_rx, _ur_c_tx) = dp_c.new_underlay_transport().await;

    let peer_a = PeerId(1);
    let peer_b = PeerId(2);
    let peer_c = PeerId(3);
    let a_ip = Ipv4Addr::new(100, 64, 0, 1);
    let b_ip = Ipv4Addr::new(100, 64, 0, 2);
    let c_ip = Ipv4Addr::new(100, 64, 0, 3);

    {
        let mut ia = dp_a.inner().await;
        for (pid, pubkey) in [(peer_b, key_b.public), (peer_c, key_c.public)] {
            ia.wireguard.upsert_peer(
                ts_tunnel::PeerId(pid.0),
                ts_tunnel::PeerConfig {
                    key: pubkey,
                    psk: [0u8; 32].into(),
                    persistent_keepalive_interval: None,
                },
            );
        }
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            ts_router::overlay::inbound::RouteAction::ToOverlay(ov_a_id),
        );
        ia.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            Some(peer_b),
        );
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(c_ip, 32).unwrap()),
            Some(peer_c),
        );
        ia.src_filter_in = Arc::new(src_in);
        ia.set_packet_filter(allow_all_udp_filter());

        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            ts_router::overlay::outbound::RouteAction::Wireguard(peer_b),
        );
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(c_ip, 32).unwrap()),
            ts_router::overlay::outbound::RouteAction::Wireguard(peer_c),
        );
        drop(ia);
        dp_a.apply_peer_routes(
            or_out,
            HashMap::from([(peer_b, ur_a_id), (peer_c, ur_a_id)]),
        )
        .await;
    }

    for (dp_peer, peer_ov, peer_ur, peer_ip) in [
        (&dp_b, ov_b_id, ur_b_id, b_ip),
        (&dp_c, ov_c_id, ur_c_id, c_ip),
    ] {
        let mut ip = dp_peer.inner().await;
        ip.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_a.0),
            ts_tunnel::PeerConfig {
                key: key_a.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(peer_ip, 32).unwrap()),
            ts_router::overlay::inbound::RouteAction::ToOverlay(peer_ov),
        );
        ip.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            Some(peer_a),
        );
        ip.src_filter_in = Arc::new(src_in);
        ip.set_packet_filter(allow_all_udp_filter());
        drop(ip);

        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            ts_router::overlay::outbound::RouteAction::Wireguard(peer_a),
        );
        dp_peer
            .apply_peer_routes(or_out, HashMap::from([(peer_a, peer_ur)]))
            .await;
    }

    // Complete WireGuard handshakes `A <-> B` and `A <-> C`.
    let mut scratch_a = TxInlineScratch::default();
    let mut snap_a = SnapCache::default();
    let mut scratch_b = TxInlineScratch::default();
    let mut snap_b = SnapCache::default();
    let mut scratch_c = TxInlineScratch::default();
    let mut snap_c = SnapCache::default();
    for (target_ip, target_peer, dp_peer, snap_peer, peer_ov, peer_ur_rx) in [
        (b_ip, peer_b, &dp_b, &mut snap_b, ov_b_id, &mut ur_b_rx),
        (c_ip, peer_c, &dp_c, &mut snap_c, ov_c_id, &mut ur_c_rx),
    ] {
        drop(
            dp_a.process_outbound_inline(
                &mut scratch_a,
                &mut snap_a,
                vec![make_v4_udp(a_ip, target_ip, 1000, 2000, 1)],
                None,
            )
            .await
            .unwrap(),
        );
        let (_, init_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_peer
                .process_inbound_inline(snap_peer, peer_a, false, init_wire, Some(peer_ov))
                .await
                .unwrap(),
        );
        let (_, resp_wire) = peer_ur_rx.recv().await.unwrap();
        drop(
            dp_a.process_inbound_inline(&mut snap_a, target_peer, false, resp_wire, Some(ov_a_id))
                .await
                .unwrap(),
        );
        let (_, confirm_wire) = ur_a_rx.recv().await.unwrap();
        drop(
            dp_peer
                .process_inbound_inline(snap_peer, peer_a, false, confirm_wire, Some(peer_ov))
                .await
                .unwrap(),
        );
    }
    while ov_a_rx.try_recv().is_ok() {}

    // Wire `DirectDatapathBridge` hermetically in 4-queue multi-queue mode (`n_tun_queues = 4`)
    // so this behavioral test runs deterministically across Linux, macOS, FreeBSD, and any env.
    let bridge = Arc::new(crate::dataplane::DirectDatapathBridge::new_with_defaults(
        false, true,
    ));
    bridge.register_dataplane(&dp_a);
    let n_queues = 4usize;
    let mut down_txs = Vec::with_capacity(n_queues);
    let mut down_rxs = Vec::with_capacity(n_queues);
    for _ in 0..n_queues {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        down_txs.push(tx);
        down_rxs.push(rx);
    }
    let down_lanes = Arc::new(down_txs);
    bridge.register_multiqueue_overlay_for_test(ov_a_id, &down_lanes);
    bridge.configure_for_tun_queues(n_queues);
    assert!(!bridge.is_inline_enabled());
    assert!(bridge.is_rx_inline_enabled());

    let peer_activity = PeerActivity::default();
    let (to_dp, mut hop1_ur_rx) =
        UnderlayToDataplane::for_test_with_bridge(peer_activity.clone(), Arc::clone(&bridge));

    // Encrypt 4 batches across 2 peers (`peer_b` and `peer_c`) and 4 inner UDP 5-tuples, then
    // drive `handoff_received_inline` concurrently across 4 parallel RX workers!
    let mut worker_inputs = Vec::new();
    for (w_idx, (src_ip, src_peer, dp_src, scratch_src, snap_src, ur_src_id)) in [
        (b_ip, peer_b, &dp_b, &mut scratch_b, &mut snap_b, ur_b_id),
        (c_ip, peer_c, &dp_c, &mut scratch_c, &mut snap_c, ur_c_id),
    ]
    .into_iter()
    .enumerate()
    {
        for sub in 0..2u16 {
            let flow_dport = 30000 + (w_idx as u16) * 10 + sub;
            let plain: Vec<ts_packet::PacketMut> = (0..16u16)
                .map(|seq| make_v4_udp(src_ip, a_ip, 9000 + sub, flow_dport, seq))
                .collect();
            let DirectPeerBatches::Single(_, encrypted) = dp_src
                .process_outbound_inline(scratch_src, snap_src, plain, Some(ur_src_id))
                .await
                .unwrap()
            else {
                panic!("expected encrypted WireGuard batch");
            };
            worker_inputs.push((src_peer, flow_dport, encrypted));
        }
    }

    let (_sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let mut handles = Vec::new();
    for (src_peer, _dport, encrypted) in worker_inputs {
        let to_dp_w = to_dp.clone();
        let mut sd_w = sd_rx.clone();
        handles.push(tokio::spawn(async move {
            let mut inline_rx = peer_sync::InlineRxState::default();
            peer_sync::handoff_received_inline(
                &to_dp_w,
                &mut inline_rx,
                &mut sd_w,
                src_peer,
                encrypted,
                64,
            )
            .await
        }));
    }
    for h in handles {
        assert!(h.await.unwrap(), "handoff_received_inline must succeed");
    }

    // Zero packets traversed Hop-1 (`UnderlayToDataplane`) or Hop-2 (`OverlayFromDataplane`)!
    assert!(
        hop1_ur_rx.try_recv().is_err(),
        "multi-queue inline RX must bypass Hop-1 UnderlayToDataplane channel"
    );
    assert!(
        ov_a_rx.try_recv().is_err(),
        "multi-queue inline RX must bypass Hop-2 OverlayFromDataplane channel"
    );

    // Every decrypted packet must land on `down_rxs[select_tun_tx_queue(pkt, 4)]` in per-flow FIFO order!
    let mut per_flow_seqs: HashMap<u16, Vec<u16>> = HashMap::new();
    let mut total_delivered = 0usize;
    for (q, rx) in down_rxs.iter_mut().enumerate() {
        while let Ok(batch) = rx.try_recv() {
            for pkt in batch.into_vec() {
                let bytes = pkt.as_ref();
                assert_eq!(select_tun_tx_queue(bytes, n_queues), q);
                let dport = u16::from_be_bytes([bytes[22], bytes[23]]);
                let seq = u16::from_be_bytes([bytes[28], bytes[29]]);
                per_flow_seqs.entry(dport).or_default().push(seq);
                total_delivered += 1;
            }
        }
    }
    assert_eq!(total_delivered, 64);
    assert_eq!(per_flow_seqs.len(), 4);
    for seqs in per_flow_seqs.values() {
        assert_eq!(seqs, &(0..16u16).collect::<Vec<_>>());
    }

    // PeerActivity was recorded BEFORE in-place AEAD decryption.
    let active_batch = peer_activity.next_batch().await;
    assert!(active_batch.active.contains(&peer_b));
    assert!(active_batch.active.contains(&peer_c));

    // Multi-chunk (`160 > 128` packets with `limit = 64`) mixed-flow batch through
    // `handoff_received_inline` exercises `ChunkSource::Multi`, inter-chunk `yield_now()`, and
    // mixed-flow lane splitting across guaranteed-distinct queues while preserving FIFO order.
    let port_f0 = 31001u16;
    let q_f0 = select_tun_tx_queue(make_v4_udp(b_ip, a_ip, 9100, port_f0, 0).as_ref(), n_queues);
    let mut port_f1 = 31002u16;
    while select_tun_tx_queue(make_v4_udp(b_ip, a_ip, 9101, port_f1, 0).as_ref(), n_queues) == q_f0
    {
        port_f1 += 1;
    }
    let mut mixed_160 = Vec::with_capacity(160);
    for seq in 0..80u16 {
        mixed_160.push(make_v4_udp(b_ip, a_ip, 9100, port_f0, seq));
        mixed_160.push(make_v4_udp(b_ip, a_ip, 9101, port_f1, seq));
    }
    let DirectPeerBatches::Single(_, enc_160) = dp_b
        .process_outbound_inline(&mut scratch_b, &mut snap_b, mixed_160, Some(ur_b_id))
        .await
        .unwrap()
    else {
        panic!("expected encrypted 160-packet WireGuard batch");
    };
    let mut multi_chunk_rx = peer_sync::InlineRxState::default();
    let mut sd_multi = sd_rx.clone();
    assert!(
        peer_sync::handoff_received_inline(
            &to_dp,
            &mut multi_chunk_rx,
            &mut sd_multi,
            peer_b,
            enc_160,
            64,
        )
        .await
    );
    let mut multi_seqs: HashMap<u16, Vec<u16>> = HashMap::new();
    for (q, rx) in down_rxs.iter_mut().enumerate() {
        while let Ok(batch) = rx.try_recv() {
            for pkt in batch.into_vec() {
                let bytes = pkt.as_ref();
                assert_eq!(select_tun_tx_queue(bytes, n_queues), q);
                let dport = u16::from_be_bytes([bytes[22], bytes[23]]);
                let seq = u16::from_be_bytes([bytes[28], bytes[29]]);
                multi_seqs.entry(dport).or_default().push(seq);
            }
        }
    }
    assert_eq!(
        multi_seqs.get(&port_f0),
        Some(&(0..80u16).collect::<Vec<_>>())
    );
    assert_eq!(
        multi_seqs.get(&port_f1),
        Some(&(0..80u16).collect::<Vec<_>>())
    );

    // Teardown safety:
    // 1. If a single lane receiver closes while `down_lanes` strong `Arc` is still alive,
    //    `handoff_received_inline` must NOT return `false` (must keep `run_direct_rx_queue` alive)
    //    and must fall back subsequent batches to `OverlayFromDataplane` (`ov_a_rx`)!
    let closed_q = select_tun_tx_queue(make_v4_udp(b_ip, a_ip, 9099, 40001, 0).as_ref(), n_queues);
    drop(down_rxs.remove(closed_q));

    let DirectPeerBatches::Single(_, enc_closed) = dp_b
        .process_outbound_inline(
            &mut scratch_b,
            &mut snap_b,
            vec![make_v4_udp(b_ip, a_ip, 9099, 40001, 1)],
            Some(ur_b_id),
        )
        .await
        .unwrap()
    else {
        panic!("expected encrypted WireGuard batch");
    };
    let DirectPeerBatches::Single(_, enc_followup) = dp_b
        .process_outbound_inline(
            &mut scratch_b,
            &mut snap_b,
            vec![make_v4_udp(b_ip, a_ip, 9099, 40001, 2)],
            Some(ur_b_id),
        )
        .await
        .unwrap()
    else {
        panic!("expected encrypted WireGuard batch");
    };
    let mut inline_rx = peer_sync::InlineRxState::default();
    let mut sd_teardown = sd_rx.clone();
    assert!(
        peer_sync::handoff_received_inline(
            &to_dp,
            &mut inline_rx,
            &mut sd_teardown,
            peer_b,
            enc_closed,
            64,
        )
        .await,
        "closed TUN lane must not terminate run_direct_rx_queue"
    );
    // A separate sibling RX worker (`sibling_inline_rx`) must ALSO observe the shared
    // `bridge.is_overlay_gen_dead` immediately without dropping an extra batch of its own!
    let mut sibling_inline_rx = peer_sync::InlineRxState::default();
    assert!(
        peer_sync::handoff_received_inline(
            &to_dp,
            &mut sibling_inline_rx,
            &mut sd_teardown,
            peer_b,
            enc_followup,
            64,
        )
        .await
    );
    let fallback_batch = ov_a_rx
        .try_recv()
        .expect("follow-up batch after lane closure must fall back to OverlayFromDataplane");
    assert_eq!(fallback_batch.len(), 1);
    assert_eq!(
        u16::from_be_bytes([fallback_batch[0].as_ref()[28], fallback_batch[0].as_ref()[29]]),
        2,
        "enc_closed (seq 1) must be zeroized/dropped on closed lane while enc_followup (seq 2) lands on OverlayFromDataplane"
    );

    // 2. Dropping `down_lanes` strong `Arc` (`TunActor` teardown) immediately causes new inline
    //    workers to route via `OverlayFromDataplane` without touching single-queue TUN queue 0.
    drop(down_lanes);
    let DirectPeerBatches::Single(_, enc_after_drop) = dp_b
        .process_outbound_inline(
            &mut scratch_b,
            &mut snap_b,
            vec![make_v4_udp(b_ip, a_ip, 9099, 40002, 3)],
            Some(ur_b_id),
        )
        .await
        .unwrap()
    else {
        panic!("expected encrypted WireGuard batch");
    };
    let mut fresh_inline_rx = peer_sync::InlineRxState::default();
    assert!(
        peer_sync::handoff_received_inline(
            &to_dp,
            &mut fresh_inline_rx,
            &mut sd_teardown,
            peer_b,
            enc_after_drop,
            64,
        )
        .await
    );
    let after_drop_batch = ov_a_rx
        .try_recv()
        .expect("dropped down_lanes Arc must fall back cleanly to OverlayFromDataplane");
    assert_eq!(after_drop_batch.len(), 1);
    assert_eq!(
        u16::from_be_bytes([
            after_drop_batch[0].as_ref()[28],
            after_drop_batch[0].as_ref()[29]
        ]),
        3
    );
}

#[tokio::test]
async fn v099_degraded_lossy_direct_converges_to_peer_relay_sub_1300ms() {
    use ts_magicsock::{DerpSource, SelectedUdpLeg, relay_server::UdpRelayServer};

    tokio::time::pause();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();

    let a_disco = DiscoPrivateKey::random();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_node = NodePrivateKey::random().public_key();
    let b_pub = b_disco.public_key();

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();

    let a_addr = sock_a.local_addr().unwrap();
    let b_addr = sock_b.local_addr().unwrap();
    let srv_addr = srv.local_addr();

    // Direct proxy: forwards A -> B with 191 ms RTT, silently dropping packet #2 (verify probe #1:
    // 1/3 = 33% loss on verify burst!).
    let direct_proxy = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let direct_proxy_addr = direct_proxy.local_addr().unwrap();
    let direct_tx_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let direct_rx_cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let direct_proxy_task = tokio::spawn({
        let p = direct_proxy.clone();
        let tx_c = direct_tx_cnt.clone();
        let rx_c = direct_rx_cnt.clone();
        async move {
            let mut buf = [0u8; 2048];
            let mut a_to_b_count = 0usize;
            while let Ok((n, from)) = p.recv_from(&mut buf).await {
                let data = buf[..n].to_vec();
                let p2 = p.clone();
                if from == a_addr {
                    let idx = a_to_b_count;
                    a_to_b_count += 1;
                    tx_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx == 1 {
                        // Drop verify probe #1 (33% loss across the 3 verify probes).
                        continue;
                    }
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(191)).await;
                        drop(p2.send_to(&data, b_addr).await);
                    });
                } else {
                    rx_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::spawn(async move {
                        drop(p2.send_to(&data, a_addr).await);
                    });
                }
            }
        }
    });

    // Relay proxy: adds 155 ms RTT (0% loss) -> weighted score ceil(155 * 1.15) + 5 = 184 ms.
    let relay_proxy = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_proxy_addr = relay_proxy.local_addr().unwrap();
    let relay_proxy_task = tokio::spawn({
        let p = relay_proxy.clone();
        async move {
            let mut buf = [0u8; 2048];
            let mut fwd_idx = 0usize;
            while let Ok((n, from)) = p.recv_from(&mut buf).await {
                let data = buf[..n].to_vec();
                let p2 = p.clone();
                if from == a_addr {
                    // Delay relay ping/pong by 155 ms so PeerRelay measures 155 ms RTT (0% loss).
                    let delay = if fwd_idx < 2 {
                        Duration::ZERO
                    } else {
                        Duration::from_millis(155)
                    };
                    fwd_idx += 1;
                    tokio::spawn(async move {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        drop(p2.send_to(&data, srv_addr).await);
                    });
                } else {
                    tokio::spawn(async move {
                        drop(p2.send_to(&data, a_addr).await);
                    });
                }
            }
        }
    });

    let pump_a = tokio::spawn({
        let s = sock_a.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    // Start direct wakeup FIRST (no PeerRelay confirmed yet), with `run_pinger` running.
    // Once the first 191 ms direct Pong arrives, `relay_standby_notify` must fire immediately,
    // triggering the 155 ms 0%-loss PeerRelay (weighted score 184 ms) handshake in parallel.
    let standby = sock_a.relay_standby_notify();
    let _ = tokio::time::timeout(Duration::ZERO, standby.notified()).await;
    sock_a.set_netmap_endpoints(b_pub, [direct_proxy_addr]);
    sock_b.set_netmap_endpoints(a_disco.public_key(), [direct_proxy_addr]);
    let t_start = discovery_now();
    sock_a.note_peer_activity(&b_pub, t_start);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let pinger = tokio::spawn(run_pinger(sock_a.clone(), stopped));

    let relay_trigger = tokio::spawn({
        let s_a = sock_a.clone();
        let s_b = sock_b.clone();
        let a_disco = a_disco.clone();
        let b_disco = b_disco.clone();
        let standby = standby.clone();
        let srv = srv.clone();
        async move {
            standby.notified().await;
            let mut ep = srv
                .allocate_endpoint([a_disco.public_key(), b_pub])
                .expect("allocate relay endpoint");
            let mut via_for_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &ep)
                .expect("seal via for b");
            ep.addr_ports = vec![relay_proxy_addr];
            let mut via_for_a =
                ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_disco.public_key(), &ep)
                    .expect("seal via for a");
            s_b.handle_relayed_disco(
                &mut via_for_b,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                },
            )
            .await;
            s_a.handle_relayed_disco(
                &mut via_for_a,
                DerpSource {
                    node_key: b_node,
                    region_id: 1,
                },
            )
            .await;
        }
    });

    let mut saw_direct = false;
    let mut converged_at: Option<Duration> = None;
    let mut standby_woke_at: Option<Duration> = None;
    for ms in 1..=2000u64 {
        tokio::time::advance(Duration::from_millis(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        if standby_woke_at.is_none() && relay_trigger.is_finished() {
            standby_woke_at = Some(Duration::from_millis(ms));
        }
        match sock_a.select_udp_leg(&b_pub, discovery_now()) {
            Some(SelectedUdpLeg::Direct { .. }) => saw_direct = true,
            Some(SelectedUdpLeg::PeerRelay { .. }) if saw_direct => {
                converged_at = Some(Duration::from_millis(ms));
                break;
            }
            _ => {}
        }
    }
    let trigger_done = relay_trigger.is_finished();
    if !trigger_done {
        relay_trigger.abort();
    }
    stop.send(true).unwrap();
    pinger.await.unwrap();
    pump_a.abort();
    pump_b.abort();
    direct_proxy_task.abort();
    relay_proxy_task.abort();
    let diag = sock_a.peer_path_diagnostic(&b_pub);
    srv.shutdown().await;

    let dtx = direct_tx_cnt.load(std::sync::atomic::Ordering::Relaxed);
    let drx = direct_rx_cnt.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        trigger_done,
        "relay_standby_notify did not fire in 2000ms (dtx={dtx} drx={drx} saw_direct={saw_direct} diag={diag:?})"
    );
    let woke_at = standby_woke_at.expect("standby notifier must trigger immediately");
    assert!(
        woke_at <= Duration::from_millis(250),
        "expected relay_standby_notify immediately after 191 ms Pong, got {woke_at:?} (dtx={dtx} drx={drx})"
    );
    let elapsed = converged_at.unwrap_or_else(|| {
        panic!(
            "degraded 191 ms 33%-loss direct link must switch from Direct to PeerRelay within 2,000 ms (dtx={dtx} drx={drx} woke_at={woke_at:?} diag={diag:?})"
        )
    });
    assert!(
        elapsed <= Duration::from_millis(1300),
        "expected Direct -> PeerRelay convergence <= 1,300 ms, got {elapsed:?} (dtx={dtx} drx={drx} diag={diag:?})"
    );
}

#[tokio::test]
async fn v0910_ping_active_disco_resolves_relay_short_hostname_and_direct_only() {
    use crate::{
        ActiveDiscoPingResult,
        actor::Spawn as _,
        dataplane::DataplaneActor,
        multiderp::Multiderp,
        peer_tracker::PeerTracker,
        ping_active_disco_with,
    };
    use ts_magicsock::{DerpSource, PathPolicy, relay_server::UdpRelayServer};

    let srv_disco = DiscoPrivateKey::random();
    let srv_pub = srv_disco.public_key();
    let srv_node_key = NodePrivateKey::random().public_key();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco,
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let srv_addr = srv.local_addr();

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let keys_a = ts_keys::NodeState::generate();
    let a_disco = keys_a.disco_keys.private.clone();
    let a_pub = keys_a.disco_keys.public;
    let a_node = keys_a.node_keys.public;
    let env = crate::env::Env::new(
        keys_a,
        sd_rx,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );

    env.bus.wait_for_startup_result().await.unwrap();
    let dataplane = DataplaneActor::spawn(env.clone());
    dataplane.wait_for_startup_result().await.unwrap();
    let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
    let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
    multiderp.wait_for_startup_result().await.unwrap();
    let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
    direct.wait_for_startup_result().await.unwrap();
    let peer_tracker = PeerTracker::spawn(env.clone());
    peer_tracker.wait_for_startup_result().await.unwrap();

    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    sock_b.allow_loopback_relay();
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    let mut me = node_with_keys(a_pub, a_node, "self-a");
    me.id = 1;
    me.hostname = "router-a".into();
    me.addresses = vec!["100.64.0.1/32".parse().unwrap()];
    me.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();

    let mut peer_b = node_with_keys(b_pub, b_node, "node-b");
    peer_b.id = 2;
    peer_b.hostname = "peer-b".into();
    peer_b.addresses = vec!["100.64.0.2/32".parse().unwrap()];
    peer_b.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
    peer_b.cap = ts_capability::CapabilityVersion::CURRENT;

    let mut hub = node_with_keys(srv_pub, srv_node_key, "node-hub");
    hub.id = 3;
    hub.hostname = "hub-tw.ts.net.".into();
    hub.addresses = vec!["100.64.0.3/32".parse().unwrap()];
    hub.tailnet_address.ipv4 = "100.64.0.3/32".parse().unwrap();
    hub.cap = ts_capability::CapabilityVersion::CURRENT;
    hub.peer_relay = true;

    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me.clone()),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![
            peer_b.clone(),
            hub.clone(),
        ])),
        new_map_session: true,
        ..Default::default()
    }))
    .await
    .unwrap();

    // Wait until PeerTracker serves `100.64.0.2` and DirectManager applies netmap + RelayOnly.
    let b_ip: std::net::IpAddr = "100.64.0.2".parse().unwrap();
    drop(
        tokio::time::timeout(
            Duration::from_secs(3),
            peer_tracker.ask(crate::peer_tracker::PeerByTailnetIp { ip: b_ip }),
        )
        .await
        .expect("PeerTracker timed out on PeerByTailnetIp")
        .unwrap()
        .expect("peer-b must be indexed in PeerTracker"),
    );
    for _ in 0..40 {
        if direct
            .ask(super::InspectPeerPath {
                target: "100.64.0.2".into(),
                wake_probe: false,
            })
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    direct
        .ask(super::ConfigurePathPolicy {
            policy: PathPolicy::RelayOnly,
            relay_cost_permille: None,
            allow_private_relay_addrs: true,
        })
        .await
        .unwrap();
    let sock_a = direct
        .ask(super::SockHandle)
        .await
        .unwrap()
        .expect("bound MagicSock");
    sock_a.allow_loopback_relay();

    let mut ep = srv.allocate_endpoint([a_pub, b_pub]).unwrap();
    ep.addr_ports = vec![srv_addr];
    let vni = ep.vni;
    let mut via_for_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &ep).unwrap();
    let mut via_for_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &ep).unwrap();
    sock_b
        .handle_relayed_disco(
            &mut via_for_b,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;
    sock_a
        .handle_relayed_disco(
            &mut via_for_a,
            DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;

    for _ in 0..40 {
        if sock_a.relay_path(&b_pub) == Some((srv_addr, vni)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(sock_a.relay_path(&b_pub), Some((srv_addr, vni)));

    let pt_weak = peer_tracker.downgrade();
    let direct_weak = direct.downgrade();

    // 1. Default (`direct_only = false`) probes 2-hop PeerRelay and resolves bare short hostname `"hub-tw"`.
    let (res, rtt) = ping_active_disco_with(&pt_weak, &direct_weak, b_ip, Duration::from_secs(2), false)
        .await
        .unwrap()
        .expect("ping_active_disco must succeed over PeerRelay under RelayOnly");
    assert_eq!(
        res,
        ActiveDiscoPingResult::PeerRelay {
            relay_name: "hub-tw".to_owned(),
            addr: srv_addr,
            vni,
        }
    );
    assert!(rtt < Duration::from_secs(2));

    // 2. `direct_only = true` refuses PeerRelay and returns `Ok(None)` under RelayOnly.
    assert_eq!(
        ping_active_disco_with(
            &pt_weak,
            &direct_weak,
            b_ip,
            Duration::from_millis(250),
            true
        )
        .await
        .unwrap(),
        None
    );

    // 3. Fallback format `"<addr>#vni=<vni>"` when `server_disco` is unknown to `PeerTracker`.
    let mut hub_diff = hub;
    hub_diff.disco_key = Some(DiscoPrivateKey::random().public_key());
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![peer_b, hub_diff])),
        ..Default::default()
    }))
    .await
    .unwrap();
    drop(
        peer_tracker
            .ask(crate::peer_tracker::PeerByTailnetIp { ip: b_ip })
            .await
            .unwrap(),
    );
    let (fb_res, _) =
        ping_active_disco_with(&pt_weak, &direct_weak, b_ip, Duration::from_secs(2), false)
            .await
            .unwrap()
            .expect("ping_active_disco with unindexed relay key must use fallback label");
    assert_eq!(
        fb_res,
        ActiveDiscoPingResult::PeerRelay {
            relay_name: format!("{srv_addr}#vni={vni}"),
            addr: srv_addr,
            vni,
        }
    );

    let _ = sd_tx.send(true);
    pump_b.abort();
    srv.shutdown().await;
}

struct CountPolls<F> {
    inner: std::pin::Pin<Box<F>>,
    polls: Arc<std::sync::atomic::AtomicUsize>,
}

impl<F: std::future::Future> std::future::Future for CountPolls<F> {
    type Output = F::Output;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.as_mut().poll(cx)
    }
}

async fn spawn_delayed_direct_proxy(
    a_addr: SocketAddr,
    b_addr: SocketAddr,
    rtt_ms: Arc<std::sync::atomic::AtomicU64>,
    drop_a_to_b: Arc<std::sync::atomic::AtomicBool>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let proxy = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_addr = proxy.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = proxy.recv_from(&mut buf).await {
            let data = buf[..n].to_vec();
            let p2 = proxy.clone();
            if from == a_addr {
                if drop_a_to_b.load(std::sync::atomic::Ordering::Acquire) {
                    continue;
                }
                let delay = Duration::from_millis(rtt_ms.load(std::sync::atomic::Ordering::Acquire));
                tokio::spawn(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    drop(p2.send_to(&data, b_addr).await);
                });
            } else {
                tokio::spawn(async move {
                    drop(p2.send_to(&data, a_addr).await);
                });
            }
        }
    });
    (proxy_addr, task)
}

async fn run_stepping_paused<T>(fut: impl std::future::Future<Output = T>) -> T {
    tokio::pin!(fut);
    loop {
        tokio::select! {
            biased;
            out = &mut fut => return out,
            _ = async {
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
                std::thread::sleep(Duration::from_micros(150));
                tokio::time::advance(Duration::from_millis(1)).await;
            } => {}
        }
    }
}

async fn step_paused_ms(ms: u64) {
    for _ in 0..ms {
        for _ in 0..6 {
            tokio::task::yield_now().await;
        }
        std::thread::sleep(Duration::from_micros(100));
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn v0910_inbound_pong_draining_last_inflight_clears_probe_maintenance_and_cancels_fast_wait()
{
    let a_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco, a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco, b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );

    let rtt_ms = Arc::new(std::sync::atomic::AtomicU64::new(30));
    let drop_a_to_b = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (proxy_addr, proxy_task) = spawn_delayed_direct_proxy(
        sock_a.local_addr().unwrap(),
        sock_b.local_addr().unwrap(),
        rtt_ms.clone(),
        drop_a_to_b,
    )
    .await;

    sock_a.set_netmap_endpoints(b_pub, [proxy_addr]);
    sock_b.set_netmap_endpoints(a_pub, [proxy_addr]);

    let pump_a = tokio::spawn({
        let s = sock_a.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    // Confirm healthy ~30 ms peer with 4 samples before starting `run_pinger`.
    for _ in 0..4 {
        let (addr, rtt) = run_stepping_paused(sock_a.ping_now(&b_pub, Duration::from_secs(1)))
            .await
            .unwrap()
            .expect("initial 30 ms ping_now must succeed");
        assert_eq!(addr, proxy_addr);
        assert!(
            (Duration::from_millis(28)..=Duration::from_millis(60)).contains(&rtt),
            "expected ~30 ms RTT, got {rtt:?}"
        );
    }
    assert_eq!(sock_a.best_addr(&b_pub), Some(proxy_addr));

    // Advance into the refresh window (`>= 3,000 ms` after confirmation) so `run_pinger`'s first
    // tick immediately emits a periodic small probe (`600 ms` adaptive expiry) and arms `next_fast_wait`.
    tokio::time::advance(Duration::from_millis(3600)).await;
    rtt_ms.store(20, std::sync::atomic::Ordering::Release);
    sock_a.note_peer_activity(&b_pub, discovery_now());

    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let pinger = tokio::spawn(CountPolls {
        inner: Box::pin(run_pinger(sock_a.clone(), stopped)),
        polls: polls.clone(),
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        sock_a.has_probe_maintenance(),
        "periodic ping on healthy 30 ms peer must arm has_probe_maintenance = true"
    );

    // Deliver matching Pong ~20 ms later -> `has_probe_maintenance` drops to false and
    // `fast_idle_notify` cancels `next_fast_wait` immediately.
    step_paused_ms(45).await;
    let post_pong_rtt = sock_a
        .peer_path_diagnostic(&b_pub)
        .direct_candidates[0]
        .last_rtt
        .expect("confirmed last_rtt");
    assert!(
        post_pong_rtt <= Duration::from_millis(45),
        "matching periodic ~20 ms Pong must be processed before +45 ms, got {post_pong_rtt:?}"
    );
    assert!(
        !sock_a.has_probe_maintenance(),
        "Inbound::Pong draining last inflight probe must clear has_probe_maintenance immediately"
    );
    let polls_after_pong = polls.load(std::sync::atomic::Ordering::SeqCst);

    // Advance +1,400 ms across the +600 ms expiry window (staying strictly before the +1,600 ms
    // `[0.8 * PING_INTERVAL, 1.2 * PING_INTERVAL)` jittered periodic tick lower bound):
    // `run_pinger` must experience ZERO timer wakeups/polls at +600 ms!
    for _ in 0..28 {
        tokio::time::advance(Duration::from_millis(50)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        polls.load(std::sync::atomic::Ordering::SeqCst),
        polls_after_pong,
        "Inbound::Pong draining last inflight probe must cancel 600 ms next_fast_wait wakeup"
    );

    stop.send(true).unwrap();
    pinger.await.unwrap();
    pump_a.abort();
    pump_b.abort();
    proxy_task.abort();
}

#[tokio::test(start_paused = true)]
async fn v0910_multi_peer_partial_pong_preserves_other_peer_probe_maintenance() {
    let a_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();
    let c_disco = DiscoPrivateKey::random();
    let c_pub = c_disco.public_key();
    let c_node = NodePrivateKey::random().public_key();

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco, a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco, b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );
    let sock_c = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), c_disco, c_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );

    let rtt_b = Arc::new(std::sync::atomic::AtomicU64::new(30));
    let drop_b = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (proxy_b, proxy_b_task) = spawn_delayed_direct_proxy(
        sock_a.local_addr().unwrap(),
        sock_b.local_addr().unwrap(),
        rtt_b.clone(),
        drop_b,
    )
    .await;

    let rtt_c = Arc::new(std::sync::atomic::AtomicU64::new(190));
    let drop_c = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (proxy_c, proxy_c_task) = spawn_delayed_direct_proxy(
        sock_a.local_addr().unwrap(),
        sock_c.local_addr().unwrap(),
        rtt_c.clone(),
        drop_c.clone(),
    )
    .await;

    sock_a.set_netmap_endpoints(b_pub, [proxy_b]);
    sock_b.set_netmap_endpoints(a_pub, [proxy_b]);
    sock_a.set_netmap_endpoints(c_pub, [proxy_c]);
    sock_c.set_netmap_endpoints(a_pub, [proxy_c]);

    let pump_a = tokio::spawn({
        let s = sock_a.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    let pump_c = tokio::spawn({
        let s = sock_c.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    // Seed Peer A (`sock_b`, ~30 ms -> 600 ms timeout) and Peer B (`sock_c`, ~190 ms -> ~960 ms timeout)
    // with 4 confirmed samples each (`0%` loss).
    for _ in 0..4 {
        let (got_b, _) = run_stepping_paused(sock_a.ping_now(&b_pub, Duration::from_secs(1)))
            .await
            .unwrap()
            .expect("30 ms ping_now");
        assert_eq!(got_b, proxy_b);
        let (got_c, _) = run_stepping_paused(sock_a.ping_now(&c_pub, Duration::from_secs(1)))
            .await
            .unwrap()
            .expect("190 ms ping_now");
        assert_eq!(got_c, proxy_c);
    }

    // Phase 1: Both peers emit periodic pings at `t = T_ping`. Peer A (`~30 ms`) answers at `+20 ms`
    // while Peer B (`~190 ms`) blackholes (`drop_c = true`). `has_probe_maintenance` must remain active
    // so Peer B attributes its adaptive timeout loss right at `~960 ms` without waiting for `2,000 ms`.
    tokio::time::advance(Duration::from_millis(3600)).await;
    rtt_b.store(20, std::sync::atomic::Ordering::Release);
    drop_c.store(true, std::sync::atomic::Ordering::Release);
    sock_a.note_peer_activity(&b_pub, discovery_now());
    sock_a.note_peer_activity(&c_pub, discovery_now());

    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let pinger = tokio::spawn(CountPolls {
        inner: Box::pin(run_pinger(sock_a.clone(), stopped)),
        polls: polls.clone(),
    });

    step_paused_ms(45).await;
    assert!(
        sock_a.peer_path_diagnostic(&b_pub).direct_candidates[0]
            .last_rtt
            .unwrap()
            <= Duration::from_millis(45)
    );
    assert!(
        sock_a.has_probe_maintenance(),
        "Peer A's early Pong must preserve has_probe_maintenance = true while Peer B still has an unanswered probe"
    );

    // At +900 ms (< ~960 ms adaptive timeout for ~190 ms Peer B), loss must NOT be attributed yet.
    tokio::time::advance(Duration::from_millis(855)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        sock_a.peer_path_diagnostic(&c_pub).direct_candidates[0].loss_pct,
        0,
        "Peer B (~190 ms -> ~960 ms timeout) must not expire early at +600 ms or +900 ms"
    );

    // At +1,020 ms (> ~960 ms, still ~980 ms before the 2s periodic tick!), Peer B attributes loss.
    tokio::time::advance(Duration::from_millis(120)).await;
    for _ in 0..12 {
        tokio::task::yield_now().await;
    }
    assert!(
        sock_a.peer_path_diagnostic(&c_pub).direct_candidates[0].loss_pct > 0,
        "Peer A's early Pong must preserve probe maintenance so Peer B attributes loss at ~960 ms"
    );

    // Phase 2: Heal Peer B (`drop_c = false`, `80 ms` reply) and start a fresh periodic tick
    // where both Peer A (`+20 ms`) and Peer B (`+80 ms`) answer staggered Pongs. Once Peer B's `+80 ms`
    // Pong drains the LAST remaining in-flight probe, `next_fast_wait` must be cancelled (`0` wakeups
    // across `+110 ms .. +1,410 ms`, strictly before the `+1,600 ms` jittered periodic tick lower bound).
    stop.send(true).unwrap();
    pinger.await.unwrap();
    drop_c.store(false, std::sync::atomic::Ordering::Release);
    rtt_c.store(80, std::sync::atomic::Ordering::Release);
    assert!(
        run_stepping_paused(sock_a.ping_now(&c_pub, Duration::from_secs(1)))
            .await
            .unwrap()
            .is_some()
    );
    tokio::time::advance(Duration::from_millis(3600)).await;
    sock_a.note_peer_activity(&b_pub, discovery_now());
    sock_a.note_peer_activity(&c_pub, discovery_now());
    let polls2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (stop2, stopped2) = tokio::sync::watch::channel(false);
    let pinger2 = tokio::spawn(CountPolls {
        inner: Box::pin(run_pinger(sock_a.clone(), stopped2)),
        polls: polls2.clone(),
    });
    // Step `+110 ms` so both `+20 ms` and `+80 ms` Pongs arrive on the immediate periodic tick.
    step_paused_ms(110).await;
    assert!(
        sock_a.peer_path_diagnostic(&c_pub).direct_candidates[0]
            .last_rtt
            .unwrap()
            <= Duration::from_millis(90)
    );
    assert!(
        !sock_a.has_probe_maintenance(),
        "once final peer's Pong arrives, has_probe_maintenance must clear to false"
    );
    let polls_after_both = polls2.load(std::sync::atomic::Ordering::SeqCst);

    for _ in 0..26 {
        tokio::time::advance(Duration::from_millis(50)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        polls2.load(std::sync::atomic::Ordering::SeqCst),
        polls_after_both,
        "once final multi-peer Pong drains all probe maintenance, run_pinger must cancel next_fast_wait"
    );

    // Phase 3: When another active peer (`d_pub`) has an active `degraded_verify` episode
    // (`sample_count == 1 < 4` at ~195 ms, `0` probes currently in flight), Peer A's (`b_pub`)
    // healthy Pong must STILL preserve `has_probe_maintenance == true` without firing `fast_idle_notify`.
    stop2.send(true).unwrap();
    pinger2.await.unwrap();

    let d_disco = DiscoPrivateKey::random();
    let d_pub = d_disco.public_key();
    let d_node = NodePrivateKey::random().public_key();
    let sock_d = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), d_disco, d_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );
    let pump_d = tokio::spawn({
        let s = sock_d.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    let (proxy_d, proxy_d_task) = spawn_delayed_direct_proxy(
        sock_a.local_addr().unwrap(),
        sock_d.local_addr().unwrap(),
        Arc::new(std::sync::atomic::AtomicU64::new(195)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    )
    .await;
    sock_a.set_netmap_endpoints(d_pub, [proxy_d]);
    sock_d.set_netmap_endpoints(a_pub, [proxy_d]);

    assert!(
        run_stepping_paused(sock_a.ping_now(&d_pub, Duration::from_secs(1)))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        sock_a.has_probe_maintenance(),
        "1-sample 195 ms degraded peer must arm degraded_verify probe maintenance"
    );
    let idle_notify = sock_a.fast_idle_notify();
    let _ = tokio::time::timeout(Duration::ZERO, idle_notify.notified()).await;
    let idle_fut = idle_notify.notified();
    tokio::pin!(idle_fut);
    assert_eq!(
        std::future::Future::poll(
            idle_fut.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ),
        std::task::Poll::Pending
    );

    assert!(
        run_stepping_paused(sock_a.ping_now(&b_pub, Duration::from_secs(1)))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        sock_a.has_probe_maintenance(),
        "healthy Peer A Pong must preserve has_probe_maintenance while Peer D has degraded_verify work"
    );
    assert_eq!(
        std::future::Future::poll(
            idle_fut.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ),
        std::task::Poll::Pending,
        "fast_idle_notify must NOT fire while another peer still has degraded_verify work"
    );

    pump_a.abort();
    pump_b.abort();
    pump_c.abort();
    pump_d.abort();
    proxy_b_task.abort();
    proxy_c_task.abort();
    proxy_d_task.abort();
}

#[tokio::test]
async fn status_populates_peer_relay_name_while_preserving_raw_peer_relay_endpoint() {
    use super::path_diag::InspectPeerPath;
    use crate::{
        actor::Spawn as _, dataplane::DataplaneActor, multiderp::Multiderp,
        peer_tracker::PeerTracker,
    };
    use ts_magicsock::{DerpSource, PathPolicy, relay_server::UdpRelayServer};

    let srv_disco = DiscoPrivateKey::random();
    let srv_pub = srv_disco.public_key();
    let srv_node_key = NodePrivateKey::random().public_key();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco,
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let srv_addr = srv.local_addr();

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let keys_a = ts_keys::NodeState::generate();
    let a_disco = keys_a.disco_keys.private.clone();
    let a_pub = keys_a.disco_keys.public;
    let a_node = keys_a.node_keys.public;
    let env = crate::env::Env::new(
        keys_a,
        sd_rx,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );

    env.bus.wait_for_startup_result().await.unwrap();
    let dataplane = DataplaneActor::spawn(env.clone());
    dataplane.wait_for_startup_result().await.unwrap();
    let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
    let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
    multiderp.wait_for_startup_result().await.unwrap();
    let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
    direct.wait_for_startup_result().await.unwrap();
    let peer_tracker = PeerTracker::spawn(env.clone());
    peer_tracker.wait_for_startup_result().await.unwrap();

    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    sock_b.allow_loopback_relay();
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    let mut me = node_with_keys(a_pub, a_node, "self-a");
    me.id = 1;
    me.hostname = "router-a".into();
    me.tailnet = Some("tailnet.ts.net".into());
    me.addresses = vec!["100.64.0.1/32".parse().unwrap()];
    me.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();

    let mut peer_b = node_with_keys(b_pub, b_node, "node-b");
    peer_b.id = 2;
    peer_b.hostname = "peer-b".into();
    peer_b.tailnet = Some("tailnet.ts.net".into());
    peer_b.addresses = vec!["100.64.0.2/32".parse().unwrap()];
    peer_b.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
    peer_b.cap = ts_capability::CapabilityVersion::CURRENT;

    let mut hub = node_with_keys(srv_pub, srv_node_key, "node-hub");
    hub.id = 3;
    hub.hostname = "hub-tw.tailnet.ts.net".into();
    hub.tailnet = Some("tailnet.ts.net".into());
    hub.addresses = vec!["100.64.0.3/32".parse().unwrap()];
    hub.tailnet_address.ipv4 = "100.64.0.3/32".parse().unwrap();
    hub.cap = ts_capability::CapabilityVersion::CURRENT;
    hub.peer_relay = true;

    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![peer_b, hub])),
        new_map_session: true,
        ..Default::default()
    }))
    .await
    .unwrap();

    let b_ip: std::net::IpAddr = "100.64.0.2".parse().unwrap();
    drop(
        tokio::time::timeout(
            Duration::from_secs(3),
            peer_tracker.ask(crate::peer_tracker::PeerByTailnetIp { ip: b_ip }),
        )
        .await
        .unwrap()
        .unwrap()
        .expect("peer-b indexed"),
    );
    for _ in 0..40 {
        if direct
            .ask(InspectPeerPath {
                target: "100.64.0.2".into(),
                wake_probe: false,
            })
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    direct
        .ask(super::ConfigurePathPolicy {
            policy: PathPolicy::RelayOnly,
            relay_cost_permille: None,
            allow_private_relay_addrs: true,
        })
        .await
        .unwrap();
    let sock_a = direct.ask(super::SockHandle).await.unwrap().unwrap();
    sock_a.allow_loopback_relay();

    let mut ep = srv.allocate_endpoint([a_pub, b_pub]).unwrap();
    ep.addr_ports = vec![srv_addr];
    let vni = ep.vni;
    let mut via_for_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &ep).unwrap();
    let mut via_for_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &ep).unwrap();
    sock_b
        .handle_relayed_disco(
            &mut via_for_b,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;
    sock_a
        .handle_relayed_disco(
            &mut via_for_a,
            DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;

    for _ in 0..40 {
        if sock_a.relay_path(&b_pub) == Some((srv_addr, vni)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(sock_a.relay_path(&b_pub), Some((srv_addr, vni)));

    let pt_weak = peer_tracker.downgrade();
    let direct_weak = direct.downgrade();
    let multiderp_weak = multiderp.downgrade();
    let peers = crate::status_peers_with_paths(&pt_weak, &direct_weak, &multiderp_weak)
        .await
        .unwrap();
    let status_b = peers
        .iter()
        .find(|p| p.stable_id.0 == "node-b")
        .expect("node-b in status peers");
    assert_eq!(
        status_b.peer_relay,
        Some(format!("{srv_addr}:vni:{vni}")),
        "raw peer_relay endpoint format must remain backward-compatible"
    );
    assert_eq!(status_b.peer_relay_name.as_deref(), Some("hub-tw"));
    assert_eq!(status_b.cur_addr, None);
    assert_eq!(status_b.relay, None);

    let status_hub = peers
        .iter()
        .find(|p| p.stable_id.0 == "node-hub")
        .expect("node-hub in status peers");
    assert_eq!(status_hub.peer_relay, None);
    assert_eq!(status_hub.peer_relay_name, None);

    let _ = sd_tx.send(true);
    pump_b.abort();
    srv.shutdown().await;
}

#[tokio::test]
async fn relay_short_hostname_rejects_unsafe_or_expired_relay_nodes() {
    use super::path_diag::{
        ActiveDiscoPingResult, InspectPeerPath, ping_active_disco_with, relay_node_short_hostname,
    };
    use crate::{
        actor::Spawn as _, dataplane::DataplaneActor, multiderp::Multiderp,
        peer_tracker::PeerTracker,
    };
    use ts_magicsock::{DerpSource, PathPolicy, relay_server::UdpRelayServer};

    let base_hub = {
        let mut n = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "hub-1",
        );
        n.hostname = "hub-tw.tailnet.ts.net.".into();
        n.tailnet = Some("tailnet.ts.net".into());
        n
    };
    assert_eq!(
        relay_node_short_hostname(&base_hub).as_deref(),
        Some("hub-tw")
    );

    let mut expired_hub = base_hub.clone();
    expired_hub.expired = true;
    assert_eq!(relay_node_short_hostname(&expired_hub), None);

    let mut unsigned_hub = base_hub.clone();
    unsigned_hub.unsigned_peer_api_only = true;
    assert_eq!(relay_node_short_hostname(&unsigned_hub), None);

    for bad_host in [
        "\x1b[31mhub.tailnet.ts.net",
        "hub\x1b[0m.tailnet.ts.net",
        "\x1b[31mhub\tbad.example",
        "hub\u{202e}wt.tailnet.ts.net",
        "\thub.tailnet.ts.net",
        "hub\tbad.tailnet.ts.net",
        "hub bad.tailnet.ts.net",
        " hub.tailnet.ts.net",
        "",
        "...",
        ".tailnet.ts.net",
    ] {
        let mut bad = base_hub.clone();
        bad.hostname = bad_host.to_owned();
        assert_eq!(
            relay_node_short_hostname(&bad),
            None,
            "unsafe/empty hostname {bad_host:?} must return None"
        );
    }

    // End-to-end verification across `ping_active_disco_with` AND `status_peers_with_paths`:
    // unsafe, unsigned, or expired relay nodes must fall back to `"{addr}#vni={vni}"` on ping
    // and keep `peer_relay_name == None` on status.
    let srv_disco = DiscoPrivateKey::random();
    let srv_pub = srv_disco.public_key();
    let srv_node_key = NodePrivateKey::random().public_key();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco,
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let srv_addr = srv.local_addr();

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let keys_a = ts_keys::NodeState::generate();
    let a_disco = keys_a.disco_keys.private.clone();
    let a_pub = keys_a.disco_keys.public;
    let a_node = keys_a.node_keys.public;
    let env = crate::env::Env::new(
        keys_a,
        sd_rx,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );

    env.bus.wait_for_startup_result().await.unwrap();
    let dataplane = DataplaneActor::spawn(env.clone());
    dataplane.wait_for_startup_result().await.unwrap();
    let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
    let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
    multiderp.wait_for_startup_result().await.unwrap();
    let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
    direct.wait_for_startup_result().await.unwrap();
    let peer_tracker = PeerTracker::spawn(env.clone());
    peer_tracker.wait_for_startup_result().await.unwrap();

    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    sock_b.allow_loopback_relay();
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    let mut me = node_with_keys(a_pub, a_node, "self-a");
    me.id = 1;
    me.hostname = "router-a".into();
    me.addresses = vec!["100.64.0.1/32".parse().unwrap()];
    me.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();

    let mut peer_b = node_with_keys(b_pub, b_node, "node-b");
    peer_b.id = 2;
    peer_b.hostname = "peer-b".into();
    peer_b.addresses = vec!["100.64.0.2/32".parse().unwrap()];
    peer_b.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
    peer_b.cap = ts_capability::CapabilityVersion::CURRENT;

    let mut hub = node_with_keys(srv_pub, srv_node_key, "node-hub");
    hub.id = 3;
    hub.hostname = "\x1b[31mhub\tbad.example".into();
    hub.addresses = vec!["100.64.0.3/32".parse().unwrap()];
    hub.tailnet_address.ipv4 = "100.64.0.3/32".parse().unwrap();
    hub.cap = ts_capability::CapabilityVersion::CURRENT;
    hub.peer_relay = true;

    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me.clone()),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![
            peer_b.clone(),
            hub.clone(),
        ])),
        new_map_session: true,
        ..Default::default()
    }))
    .await
    .unwrap();

    let b_ip: std::net::IpAddr = "100.64.0.2".parse().unwrap();
    drop(
        tokio::time::timeout(
            Duration::from_secs(3),
            peer_tracker.ask(crate::peer_tracker::PeerByTailnetIp { ip: b_ip }),
        )
        .await
        .unwrap()
        .unwrap()
        .expect("peer-b indexed"),
    );
    for _ in 0..40 {
        if direct
            .ask(InspectPeerPath {
                target: "100.64.0.2".into(),
                wake_probe: false,
            })
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    direct
        .ask(super::ConfigurePathPolicy {
            policy: PathPolicy::RelayOnly,
            relay_cost_permille: None,
            allow_private_relay_addrs: true,
        })
        .await
        .unwrap();
    let sock_a = direct.ask(super::SockHandle).await.unwrap().unwrap();
    sock_a.allow_loopback_relay();

    let mut ep = srv.allocate_endpoint([a_pub, b_pub]).unwrap();
    ep.addr_ports = vec![srv_addr];
    let vni = ep.vni;
    let mut via_for_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &ep).unwrap();
    let mut via_for_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &ep).unwrap();
    sock_b
        .handle_relayed_disco(
            &mut via_for_b,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;
    sock_a
        .handle_relayed_disco(
            &mut via_for_a,
            DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;

    for _ in 0..40 {
        if sock_a.relay_path(&b_pub) == Some((srv_addr, vni)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(sock_a.relay_path(&b_pub), Some((srv_addr, vni)));

    let pt_weak = peer_tracker.downgrade();
    let direct_weak = direct.downgrade();
    let multiderp_weak = multiderp.downgrade();
    let expected_fb = format!("{srv_addr}#vni={vni}");
    let expected_raw = format!("{srv_addr}:vni:{vni}");

    // 1. Hostile control-supplied hostname (`"\x1b[31mhub\tbad.example"`) falls back cleanly.
    let (ping_res_unsafe, _) =
        ping_active_disco_with(&pt_weak, &direct_weak, b_ip, Duration::from_secs(2), false)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        ping_res_unsafe,
        ActiveDiscoPingResult::PeerRelay {
            relay_name: expected_fb.clone(),
            addr: srv_addr,
            vni,
        }
    );
    let peers_unsafe = crate::status_peers_with_paths(&pt_weak, &direct_weak, &multiderp_weak)
        .await
        .unwrap();
    let b_unsafe = peers_unsafe.iter().find(|p| p.stable_id.0 == "node-b").unwrap();
    assert_eq!(b_unsafe.peer_relay.as_deref(), Some(expected_raw.as_str()));
    assert_eq!(b_unsafe.peer_relay_name, None);

    // 2. `unsigned_peer_api_only == true` relay node must never resolve as `peer_relay_name`.
    let mut hub_unsigned = hub.clone();
    hub_unsigned.hostname = "hub-tw.tailnet.ts.net".into();
    hub_unsigned.unsigned_peer_api_only = true;
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me.clone()),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![
            peer_b.clone(),
            hub_unsigned,
        ])),
        ..Default::default()
    }))
    .await
    .unwrap();
    drop(
        peer_tracker
            .ask(crate::peer_tracker::PeerByTailnetIp { ip: b_ip })
            .await
            .unwrap(),
    );
    let (ping_res_unsigned, _) =
        ping_active_disco_with(&pt_weak, &direct_weak, b_ip, Duration::from_secs(2), false)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        ping_res_unsigned,
        ActiveDiscoPingResult::PeerRelay {
            relay_name: expected_fb.clone(),
            addr: srv_addr,
            vni,
        }
    );
    let peers_unsigned = crate::status_peers_with_paths(&pt_weak, &direct_weak, &multiderp_weak)
        .await
        .unwrap();
    let b_unsigned = peers_unsigned
        .iter()
        .find(|p| p.stable_id.0 == "node-b")
        .unwrap();
    assert_eq!(b_unsigned.peer_relay_name, None);

    // 3. `expired == true` relay node must never resolve as `peer_relay_name`.
    let mut hub_expired = hub;
    hub_expired.hostname = "hub-tw.tailnet.ts.net".into();
    hub_expired.expired = true;
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![peer_b, hub_expired])),
        ..Default::default()
    }))
    .await
    .unwrap();
    drop(
        peer_tracker
            .ask(crate::peer_tracker::PeerByTailnetIp { ip: b_ip })
            .await
            .unwrap(),
    );
    let (ping_res_expired, _) =
        ping_active_disco_with(&pt_weak, &direct_weak, b_ip, Duration::from_secs(2), false)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        ping_res_expired,
        ActiveDiscoPingResult::PeerRelay {
            relay_name: expected_fb,
            addr: srv_addr,
            vni,
        }
    );
    let peers_expired = crate::status_peers_with_paths(&pt_weak, &direct_weak, &multiderp_weak)
        .await
        .unwrap();
    let b_expired = peers_expired
        .iter()
        .find(|p| p.stable_id.0 == "node-b")
        .unwrap();
    assert_eq!(b_expired.peer_relay_name, None);

    let _ = sd_tx.send(true);
    pump_b.abort();
    srv.shutdown().await;
}

#[test]
fn keepalive_and_ping_intervals_apply_bounded_twenty_percent_jitter() {
    let mut ping_samples = Vec::with_capacity(256);
    let mut adv_samples = Vec::with_capacity(256);
    let mut hop_samples = Vec::with_capacity(256);
    for _ in 0..256 {
        let p = ping_interval_delay();
        assert!(
            p >= Duration::from_millis(1600) && p < Duration::from_millis(2400),
            "Disco ping delay {p:?} must lie strictly in [1600ms, 2400ms)"
        );
        ping_samples.push(p);

        let a = advertise_interval_delay();
        assert!(
            a >= Duration::from_millis(4000) && a < Duration::from_millis(6000),
            "Advertise delay {a:?} must lie strictly in [4000ms, 6000ms)"
        );
        adv_samples.push(a);

        let h = port_hop_interval_delay(300);
        assert!(
            h >= Duration::from_secs(240) && h < Duration::from_secs(360),
            "Port-hop delay {h:?} for T=300s must lie strictly in [240s, 360s)"
        );
        hop_samples.push(h);
    }
    let spread = |xs: &[Duration]| -> Duration {
        let min = *xs.iter().min().unwrap();
        let max = *xs.iter().max().unwrap();
        max.saturating_sub(min)
    };
    assert!(
        spread(&ping_samples) > Duration::from_millis(100),
        "Disco ping jitter must exhibit non-zero variance across draws"
    );
    assert!(
        spread(&adv_samples) > Duration::from_millis(250),
        "Advertise jitter must exhibit non-zero variance across draws"
    );
    assert!(
        spread(&hop_samples) > Duration::from_secs(10),
        "Port-hop interval jitter must exhibit non-zero variance across draws"
    );

    // WireGuard persistent keepalive deadlines (default 25s -> [20s, 30s)) must also lie strictly
    // inside [0.8 * k, 1.2 * k) with non-zero variance across draws.
    let mut wg_deadlines = Vec::with_capacity(128);
    for _ in 0..128 {
        let a_keys = ts_keys::NodeKeyPair::new();
        let b_keys = ts_keys::NodeKeyPair::new();
        let mut a_ep = ts_tunnel::Endpoint::new(a_keys.clone());
        let mut b_ep = ts_tunnel::Endpoint::new(b_keys.clone());
        let pid = ts_tunnel::PeerId(1);
        a_ep.upsert_peer(
            pid,
            ts_tunnel::PeerConfig {
                key: b_keys.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: Some(Duration::from_secs(25)),
            },
        );
        b_ep.upsert_peer(
            pid,
            ts_tunnel::PeerConfig {
                key: a_keys.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let init = a_ep.send_single(pid, vec![ts_packet::PacketMut::from(&b"hi"[..])]);
        let resp = b_ep
            .recv(init)
            .to_peers
            .remove(&pid)
            .expect("handshake resp");
        let before_arm = std::time::Instant::now();
        drop(a_ep.recv(resp));
        let after_arm = std::time::Instant::now();
        let range = a_ep.next_event().expect("persistent keepalive armed");
        let start_delay = range.start().saturating_duration_since(after_arm);
        let end_delay = range.end().saturating_duration_since(before_arm);
        assert!(
            range.start() >= before_arm + Duration::from_secs(20)
                && range.end() < after_arm + Duration::from_secs(30),
            "WireGuard persistent keepalive range ({start_delay:?}..={end_delay:?}) must lie in [20s, 30s)"
        );
        wg_deadlines.push(range.end().saturating_duration_since(before_arm));
    }
    assert!(
        spread(&wg_deadlines) > Duration::from_secs(1),
        "WireGuard persistent keepalive deadlines must exhibit non-zero variance across draws"
    );
}

#[tokio::test]
async fn t4_f1_direct_manager_allows_port_hop_when_listen_port_is_unpinned_default() {
    use crate::actor::Spawn;

    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let preferred_port = probe.local_addr().unwrap().port();
    drop(probe);

    // 1. Default `keelscaled` startup without `--port`: `wireguard_listen_port = Some(preferred_port)`,
    //    `wireguard_port_pinned = false` -> binds `preferred_port` AND allows `PortHopNow`!
    let (sd_tx1, sd_rx1) = tokio::sync::watch::channel(false);
    let env1 = crate::env::Env::new(
        ts_keys::NodeState::generate(),
        sd_rx1,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: Some(preferred_port),
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );
    env1.bus.wait_for_startup_result().await.unwrap();
    let dp1 = DataplaneActor::spawn(env1.clone());
    dp1.wait_for_startup_result().await.unwrap();
    let (_h1_tx, h1_rx) = tokio::sync::watch::channel(None);
    let md1 = Multiderp::spawn((env1.clone(), dp1.clone(), h1_rx));
    md1.wait_for_startup_result().await.unwrap();
    let dm1 = DirectManager::spawn((env1.clone(), dp1, md1));
    dm1.wait_for_startup_result().await.unwrap();

    let (cur1, allowed1, only_tcp1) = dm1.ask(super::PortHopState).await.unwrap();
    assert!(cur1.is_some());
    assert!(
        allowed1,
        "unpinned preferred WireGuard listen port (default 41641) MUST allow ephemeral port hopping"
    );
    assert!(!only_tcp1);
    let hopped1 = dm1.ask(super::PortHopNow).await.unwrap();
    let Some((old_p, new_p)) = hopped1 else {
        panic!("expected PortHopNow to succeed when wireguard_port_pinned == false");
    };
    assert_ne!(old_p, new_p);
    let _ = sd_tx1.send(true);

    // 2. Explicit `keelscaled --port <N>`: `wireguard_port_pinned = true` -> disables hopping!
    let probe2 = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let pinned_port = probe2.local_addr().unwrap().port();
    drop(probe2);

    let (sd_tx2, sd_rx2) = tokio::sync::watch::channel(false);
    let env2 = crate::env::Env::new(
        ts_keys::NodeState::generate(),
        sd_rx2,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: Some(pinned_port),
            wireguard_port_pinned: true,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );
    env2.bus.wait_for_startup_result().await.unwrap();
    let dp2 = DataplaneActor::spawn(env2.clone());
    dp2.wait_for_startup_result().await.unwrap();
    let (_h2_tx, h2_rx) = tokio::sync::watch::channel(None);
    let md2 = Multiderp::spawn((env2.clone(), dp2.clone(), h2_rx));
    md2.wait_for_startup_result().await.unwrap();
    let dm2 = DirectManager::spawn((env2.clone(), dp2, md2));
    dm2.wait_for_startup_result().await.unwrap();

    let (_, allowed2, _) = dm2.ask(super::PortHopState).await.unwrap();
    assert!(
        !allowed2,
        "explicit --port <N> (wireguard_port_pinned == true) must disable ephemeral port hopping"
    );
    assert_eq!(dm2.ask(super::PortHopNow).await.unwrap(), None);
    let _ = sd_tx2.send(true);
}

#[tokio::test]
async fn t4_f5_port_hop_waits_for_stun_before_advertising_and_bounds_stunless_fallback() {
    use crate::actor::Spawn;

    // Live localhost STUN responder that delays 40 ms (simulating WAN STUN RTT) before replying
    // with `XOR-MAPPED-ADDRESS = 198.51.100.77:<client_port>`, and can be silenced on demand.
    let stun_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let stun_addr = stun_sock.local_addr().unwrap();
    let stun_enabled = Arc::new(AtomicBool::new(true));
    let stun_task = {
        let sock = Arc::clone(&stun_sock);
        let enabled = Arc::clone(&stun_enabled);
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, client_addr)) = sock.recv_from(&mut buf).await {
                if !enabled.load(Ordering::Acquire) || n < 20 {
                    continue;
                }
                let mut tx_id = [0u8; 12];
                tx_id.copy_from_slice(&buf[8..20]);
                let mapped = SocketAddr::new(
                    core::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                    client_addr.port(),
                );
                let resp = ts_magicsock::stun::encode_binding_response(tx_id, mapped);
                let sock_reply = Arc::clone(&sock);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    drop(sock_reply.send_to(resp.as_ref(), client_addr).await);
                });
            }
        })
    };

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let keys_a = ts_keys::NodeState::generate();
    let a_node = keys_a.node_keys.public;
    let a_disco_priv = keys_a.disco_keys.private.clone();
    let env = crate::env::Env::new(
        keys_a,
        sd_rx.clone(),
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );
    env.bus.wait_for_startup_result().await.unwrap();
    let dataplane = DataplaneActor::spawn(env.clone());
    dataplane.wait_for_startup_result().await.unwrap();
    let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
    let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
    multiderp.wait_for_startup_result().await.unwrap();

    // Publish a DERP region pointing STUN at `127.0.0.1:<stun_port>` into `Multiderp`.
    let mut regions = std::collections::BTreeMap::new();
    regions.insert(
        ts_derp::RegionId(core::num::NonZeroU32::new(901).unwrap()),
        ts_control::DerpRegion {
            info: ts_derp::RegionInfo {
                name: "Test".to_string(),
                code: "tst".to_string(),
                no_measure_no_home: false,
            },
            servers: vec![ts_derp::ServerConnInfo {
                hostname: "127.0.0.1".to_string(),
                ipv4: ts_derp::IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                ipv6: ts_derp::IpUsage::Disable,
                tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
                    common_name: "derp.example".to_string(),
                },
                https_port: 443,
                stun_port: Some(stun_addr.port()),
                stun_only: true,
                supports_port_80: false,
                allow_loopback_host: true,
            }],
        },
    );
    env.publish(Arc::new(ts_control::StateUpdate {
        derp: Some(regions),
        ..Default::default()
    }))
    .await
    .unwrap();
    let wait_md = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let (servers,) = multiderp.ask(multiderp::StunServers).await.unwrap();
        if servers == vec![stun_addr] {
            break;
        }
        assert!(tokio::time::Instant::now() < wait_md, "Multiderp must index STUN server");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Bind `127.0.0.1:0` so `handle_stun_response` admits our localhost STUN responder cleanly.
    let sock = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco_priv, a_node)
            .await
            .unwrap(),
    );
    let rx_pump = {
        let s = Arc::clone(&sock);
        tokio::spawn(async move { while let Ok(Some(_)) = s.recv_data().await {} })
    };

    // Populate initial STUN reflexive mapping for `initial_port`.
    let initial_port = sock.local_addr().unwrap().port();
    let stun_cursor = Arc::new(Mutex::new(0usize));
    probe_stun_servers_once(&sock, &[stun_addr], &stun_cursor).await;
    let expected_initial_stun =
        SocketAddr::new("198.51.100.77".parse().unwrap(), initial_port);
    let wait_init = tokio::time::Instant::now() + Duration::from_secs(2);
    while !sock.reflexive_addrs().contains(&expected_initial_stun) {
        assert!(tokio::time::Instant::now() < wait_init, "initial STUN response");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Build a non-empty `PeerDb` so `stun_probe_should_run` returns `true`, then run the
    // production `run_advertiser` + `run_port_hopper` loops side-by-side!
    let mut peer_b = node_with_keys(
        DiscoPrivateKey::random().public_key(),
        NodePrivateKey::random().public_key(),
        "peer-b",
    );
    peer_b.online = Some(true);
    let peer_db = db_with(peer_b);
    let live_seen = Arc::new(AtomicBool::new(true));
    let adv_wake = Arc::new(tokio::sync::Notify::new());
    let (_pm_tx, pm_rx) = tokio::sync::watch::channel(None);
    let (_int_tx, int_rx) = tokio::sync::watch::channel(0u64);
    let (adv_tx, mut adv_rx) = tokio::sync::mpsc::unbounded_channel();

    let adv_task = tokio::spawn(run_advertiser(
        Arc::clone(&sock),
        pm_rx,
        Arc::clone(&live_seen),
        Arc::clone(&adv_wake),
        sd_rx.clone(),
        move |adv| {
            let tx = adv_tx.clone();
            async move {
                drop(tx.send(adv));
            }
        },
    ));
    let hopper_task = tokio::spawn(port_hop::run_port_hopper(
        Arc::clone(&sock),
        peer_db,
        multiderp,
        stun_cursor,
        crate::dataplane::DatapathActivity::new(),
        live_seen,
        adv_wake,
        int_rx,
        #[cfg(feature = "portmapper")]
        None,
        sd_rx,
    ));

    // Consume initial STUN-backed advertisement.
    let first_adv = tokio::time::timeout(Duration::from_secs(2), adv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(first_adv.stun.working_udp);
    assert!(first_adv.endpoints.iter().any(|e| e.addr == expected_initial_stun));

    // 1. Trigger `hop_ephemeral_port` while STUN responder takes 40 ms to reply:
    //    `run_port_hopper` + `run_advertiser` MUST NEVER publish a transient `working_udp == false`
    //    advertisement before STUN populates `198.51.100.77:<new_port>`!
    let (_, new_port) = sock.hop_ephemeral_port().unwrap().expect("hop 1");
    let expected_new_stun = SocketAddr::new("198.51.100.77".parse().unwrap(), new_port);
    let next_adv = tokio::time::timeout(Duration::from_secs(2), adv_rx.recv())
        .await
        .expect("post-hop STUN EndpointAdvertisement")
        .unwrap();
    assert!(
        next_adv.stun.working_udp,
        "post-hop EndpointAdvertisement MUST NOT publish transient working_udp=false before STUN responds: {next_adv:?}"
    );
    assert!(
        next_adv.endpoints.iter().any(|e| e.addr == expected_new_stun),
        "post-hop EndpointAdvertisement must carry new STUN endpoint {expected_new_stun}, got {next_adv:?}"
    );

    // 2. Silence STUN responder and trigger a second `hop_ephemeral_port`: after the ~250 ms
    //    bounded fallback grace window, `run_port_hopper` MUST still advertise `third_port`!
    stun_enabled.store(false, Ordering::Release);
    while adv_rx.try_recv().is_ok() {}
    let hop2_started = tokio::time::Instant::now();
    let (_, third_port) = sock.hop_ephemeral_port().unwrap().expect("hop 2 (STUN silent)");
    let fallback_adv = tokio::time::timeout(Duration::from_secs(2), adv_rx.recv())
        .await
        .expect("STUN-less fallback must still publish EndpointAdvertisement after ~250ms")
        .unwrap();
    assert!(
        hop2_started.elapsed() >= Duration::from_millis(200),
        "STUN-less fallback must wait out the ~250ms post-hop STUN grace window"
    );
    assert!(
        fallback_adv.endpoints.iter().any(|e| e.addr.port() == third_port),
        "STUN-less fallback advertisement must publish third_port={third_port}, got {fallback_adv:?}"
    );

    let _ = sd_tx.send(true);
    drop(adv_task.await);
    drop(hopper_task.await);
    rx_pump.abort();
    stun_task.abort();
}

#[tokio::test]
async fn inspect_peer_path_measures_split_first_hop_and_two_hop_relay_rtts() {
    use super::path_diag::InspectPeerPath;
    use crate::{
        actor::Spawn as _, dataplane::DataplaneActor, multiderp::Multiderp,
        peer_tracker::PeerTracker,
    };
    use ts_magicsock::{DerpSource, PathPolicy, relay_server::UdpRelayServer};

    let srv_disco = DiscoPrivateKey::random();
    let srv_pub = srv_disco.public_key();
    let srv_node_key = NodePrivateKey::random().public_key();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco.clone(),
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let srv_addr = srv.local_addr();

    // Bind a dedicated 1-hop Disco responder for the relay hub adding ~15 ms before Pong reply.
    let proxy_hub_client = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_hub_addr = proxy_hub_client.local_addr().unwrap();
    let hub_disco_clone = srv_disco.clone();
    let pump_hub = tokio::spawn({
        let s = Arc::clone(&proxy_hub_client);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = s.recv_from(&mut buf).await {
                if let Ok(ts_magicsock::Inbound::Ping { sender, tx_id, .. }) =
                    ts_magicsock::open(&hub_disco_clone, &mut buf[..len])
                {
                    let pong =
                        ts_magicsock::seal_pong(&hub_disco_clone, &sender, tx_id, from).unwrap();
                    let s2 = Arc::clone(&s);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        drop(s2.send_to(&pong, from).await);
                    });
                }
            }
        }
    });

    // Put a 55ms delay proxy in front of `srv_addr` for client A -> relay server 2-hop traffic!
    let proxy_relay_client = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_relay_upstream = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_relay_addr = proxy_relay_client.local_addr().unwrap();
    let last_relay_a = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
    let proxy_relay_c2u = tokio::spawn({
        let c = Arc::clone(&proxy_relay_client);
        let u = Arc::clone(&proxy_relay_upstream);
        let last = Arc::clone(&last_relay_a);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = c.recv_from(&mut buf).await {
                *last.lock().unwrap() = Some(from);
                let u2 = Arc::clone(&u);
                let pkt = buf[..len].to_vec();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(55)).await;
                    drop(u2.send_to(&pkt, srv_addr).await);
                });
            }
        }
    });
    let proxy_relay_u2c = tokio::spawn({
        let c = Arc::clone(&proxy_relay_client);
        let u = Arc::clone(&proxy_relay_upstream);
        let last = Arc::clone(&last_relay_a);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, _)) = u.recv_from(&mut buf).await {
                let dst = *last.lock().unwrap();
                if let Some(dst) = dst {
                    drop(c.send_to(&buf[..len], dst).await);
                }
            }
        }
    });

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let keys_a = ts_keys::NodeState::generate();
    let a_disco = keys_a.disco_keys.private.clone();
    let a_pub = keys_a.disco_keys.public;
    let a_node = keys_a.node_keys.public;
    let env = crate::env::Env::new(
        keys_a,
        sd_rx,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );
    env.set_tun_mtu(1360);

    env.bus.wait_for_startup_result().await.unwrap();
    let dataplane = DataplaneActor::spawn(env.clone());
    dataplane.wait_for_startup_result().await.unwrap();
    let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
    let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
    multiderp.wait_for_startup_result().await.unwrap();
    let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
    direct.wait_for_startup_result().await.unwrap();
    let peer_tracker = PeerTracker::spawn(env.clone());
    peer_tracker.wait_for_startup_result().await.unwrap();

    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    sock_b.allow_loopback_relay();
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    let mut me = node_with_keys(a_pub, a_node, "self-a");
    me.id = 1;
    me.hostname = "router-a".into();
    me.tailnet = Some("tailnet.ts.net".into());
    me.addresses = vec!["100.64.0.1/32".parse().unwrap()];
    me.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();

    let mut peer_b = node_with_keys(b_pub, b_node, "node-b");
    peer_b.id = 2;
    peer_b.hostname = "peer-b".into();
    peer_b.tailnet = Some("tailnet.ts.net".into());
    peer_b.addresses = vec!["100.64.0.2/32".parse().unwrap()];
    peer_b.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
    peer_b.cap = ts_capability::CapabilityVersion::CURRENT;

    let mut hub = node_with_keys(srv_pub, srv_node_key, "node-hub");
    hub.id = 3;
    hub.hostname = "hub-tw.tailnet.ts.net".into();
    hub.tailnet = Some("tailnet.ts.net".into());
    hub.addresses = vec!["100.64.0.3/32".parse().unwrap()];
    hub.tailnet_address.ipv4 = "100.64.0.3/32".parse().unwrap();
    hub.underlay_addresses = vec![proxy_hub_addr];
    hub.cap = ts_capability::CapabilityVersion::CURRENT;
    hub.peer_relay = true;

    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![peer_b, hub])),
        new_map_session: true,
        ..Default::default()
    }))
    .await
    .unwrap();

    for _ in 0..40 {
        if direct
            .ask(InspectPeerPath {
                target: "100.64.0.2".into(),
                wake_probe: false,
            })
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Use `RelayPreferred` so 1-hop direct Disco pings to `hub` are permitted while A<->B rides PeerRelay.
    direct
        .ask(super::ConfigurePathPolicy {
            policy: PathPolicy::RelayPreferred,
            relay_cost_permille: None,
            allow_private_relay_addrs: true,
        })
        .await
        .unwrap();
    let sock_a = direct.ask(super::SockHandle).await.unwrap().unwrap();
    sock_a.allow_loopback_relay();
    // Register loopback `proxy_hub_addr` on `sock_a` via the test-harness loopback waiver.
    sock_a.add_peer_endpoints_unfiltered(srv_pub, [proxy_hub_addr]);

    let ep_real = srv.allocate_endpoint([a_pub, b_pub]).unwrap();
    let vni = ep_real.vni;
    let mut ep_for_b = ep_real.clone();
    ep_for_b.addr_ports = vec![srv_addr];
    let mut ep_for_a = ep_real;
    ep_for_a.addr_ports = vec![proxy_relay_addr];

    let mut via_for_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &ep_for_b).unwrap();
    let mut via_for_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &ep_for_a).unwrap();
    sock_b
        .handle_relayed_disco(
            &mut via_for_b,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;
    sock_a
        .handle_relayed_disco(
            &mut via_for_a,
            DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;

    for _ in 0..60 {
        if sock_a.relay_path(&b_pub) == Some((proxy_relay_addr, vni)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(sock_a.relay_path(&b_pub), Some((proxy_relay_addr, vni)));

    let report = direct
        .ask(InspectPeerPath {
            target: "100.64.0.2".into(),
            wake_probe: true,
        })
        .await
        .expect("InspectPeerPath wake_probe report");

    assert_eq!(report.mtu_probe_payload_bytes, Some(1400));
    assert_eq!(report.local_underlay_port, sock_a.local_port());
    assert!(report.local_underlay_port.is_some_and(|p| p > 0));
    let hop1 = report
        .active_relay_first_hop_rtt_ms
        .expect("1-hop relay hub RTT must be measured");
    let hop2 = report
        .active_relay_two_hop_rtt_ms
        .expect("2-hop relay target RTT must be measured");
    assert!(
        (10..50).contains(&hop1),
        "expected ~15ms 1st-hop RTT, got {hop1}ms"
    );
    assert!(
        hop2 >= 45 && hop2 > hop1 + 20,
        "expected ~55ms 2-hop RTT (> 1st-hop {hop1}ms + 20ms), got {hop2}ms"
    );

    let _ = sd_tx.send(true);
    pump_b.abort();
    pump_hub.abort();
    proxy_relay_c2u.abort();
    proxy_relay_u2c.abort();
}

#[tokio::test]
async fn path_health_counts_distinguishes_idle_from_active_derp_and_clears_blackhole_on_roam() {
    use super::path_diag::{InspectPeerPath, MetricsSnapshotHandle};
    use crate::{
        actor::Spawn as _, dataplane::DataplaneActor, multiderp::Multiderp,
        peer_tracker::PeerTracker,
    };
    use ts_magicsock::{DerpSource, PathHealthCounts, PathPolicy, relay_server::UdpRelayServer};

    let srv_disco = DiscoPrivateKey::random();
    let srv_pub = srv_disco.public_key();
    let srv_node_key = NodePrivateKey::random().public_key();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco,
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let srv_addr = srv.local_addr();

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let keys_a = ts_keys::NodeState::generate();
    let a_disco = keys_a.disco_keys.private.clone();
    let a_pub = keys_a.disco_keys.public;
    let a_node = keys_a.node_keys.public;
    let env = crate::env::Env::new(
        keys_a,
        sd_rx,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );

    env.bus.wait_for_startup_result().await.unwrap();
    let dataplane = DataplaneActor::spawn(env.clone());
    dataplane.wait_for_startup_result().await.unwrap();
    let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
    let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
    multiderp.wait_for_startup_result().await.unwrap();
    let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
    direct.wait_for_startup_result().await.unwrap();
    let peer_tracker = PeerTracker::spawn(env.clone());
    peer_tracker.wait_for_startup_result().await.unwrap();

    // Peer 1: Direct UDP peer
    let p1_disco = DiscoPrivateKey::random();
    let p1_pub = p1_disco.public_key();
    let p1_node = NodePrivateKey::random().public_key();
    let sock_p1 = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), p1_disco.clone(), p1_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );
    let p1_addr = sock_p1.local_addr().unwrap();
    let pump_p1 = tokio::spawn({
        let s = sock_p1.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    // Peer 2: PeerRelay peer whose direct path experiences a 3-probe PMTU blackhole
    let p2_disco = DiscoPrivateKey::random();
    let p2_pub = p2_disco.public_key();
    let p2_node = NodePrivateKey::random().public_key();
    let sock_p2 = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), p2_disco.clone(), p2_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    sock_p2.allow_loopback_relay();
    let pump_p2 = tokio::spawn({
        let s = sock_p2.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    // Raw socket for Peer 2's direct endpoint: answers 124 B Pings always, and answers padded
    // `>= 1200 B` MTU probes only while `p2_allow_padded` is `true` (to test recovery pongs!).
    let p2_allow_padded = Arc::new(AtomicBool::new(false));
    let p2_direct_raw = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let p2_direct_ep = p2_direct_raw.local_addr().unwrap();
    let p2_disco_for_raw = p2_disco.clone();
    let p2_allow_cl = Arc::clone(&p2_allow_padded);
    let p2_raw_task = tokio::spawn({
        let s = Arc::clone(&p2_direct_raw);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = s.recv_from(&mut buf).await {
                let admit = len == 124 || p2_allow_cl.load(Ordering::Acquire);
                if admit
                    && let Ok(ts_magicsock::Inbound::Ping { sender, tx_id, .. }) =
                        ts_magicsock::open(&p2_disco_for_raw, &mut buf[..len])
                    && sender == a_pub
                {
                    let pong = ts_magicsock::seal_pong(&p2_disco_for_raw, &a_pub, tx_id, from).unwrap();
                    drop(s.send_to(&pong, from).await);
                }
            }
        }
    });

    // Peer 3: Active-traffic peer with NO UDP path (rides DERP fallback)
    let p3_pub = DiscoPrivateKey::random().public_key();
    let p3_node = NodePrivateKey::random().public_key();

    // Peers 4 & 5: Silent idle tailnet peers (must NOT inflate `derp_fallback_active`!)
    let p4_pub = DiscoPrivateKey::random().public_key();
    let p4_node = NodePrivateKey::random().public_key();
    let p5_pub = DiscoPrivateKey::random().public_key();
    let p5_node = NodePrivateKey::random().public_key();

    let mut me = node_with_keys(a_pub, a_node, "self-a");
    me.id = 1;
    me.addresses = vec!["100.64.0.1/32".parse().unwrap()];
    me.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();

    let mk_peer = |id: i64, name: &str, ip: &str, disco: DiscoPublicKey, nk: NodePublicKey| {
        let mut n = node_with_keys(disco, nk, name);
        n.id = id;
        n.hostname = name.into();
        n.addresses = vec![format!("{ip}/32").parse().unwrap()];
        n.tailnet_address.ipv4 = format!("{ip}/32").parse().unwrap();
        n.cap = ts_capability::CapabilityVersion::CURRENT;
        n
    };
    let n1 = mk_peer(10, "peer-1", "100.64.0.10", p1_pub, p1_node);
    let mut n2 = mk_peer(20, "peer-2", "100.64.0.20", p2_pub, p2_node);
    // Initial WAN netmap endpoint for Peer 2 while `p2_direct_ep` is confirmed as a `Learned` NAT endpoint.
    n2.underlay_addresses = vec!["203.0.113.20:41641".parse().unwrap()];
    let n3 = mk_peer(30, "peer-3", "100.64.0.30", p3_pub, p3_node);
    let n4 = mk_peer(40, "peer-4", "100.64.0.40", p4_pub, p4_node);
    let n5 = mk_peer(50, "peer-5", "100.64.0.50", p5_pub, p5_node);
    let mut hub = mk_peer(99, "hub-1", "100.64.0.99", srv_pub, srv_node_key);
    hub.peer_relay = true;

    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me.clone()),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![
            n1.clone(),
            n2.clone(),
            n3.clone(),
            n4.clone(),
            n5.clone(),
            hub.clone(),
        ])),
        new_map_session: true,
        ..Default::default()
    }))
    .await
    .unwrap();

    for _ in 0..40 {
        if direct
            .ask(InspectPeerPath {
                target: "100.64.0.10".into(),
                wake_probe: false,
            })
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    direct
        .ask(super::ConfigurePathPolicy {
            policy: PathPolicy::Auto,
            relay_cost_permille: None,
            allow_private_relay_addrs: true,
        })
        .await
        .unwrap();

    let (snap,) = direct.ask(MetricsSnapshotHandle).await.unwrap();
    // Initially all 6 peers are completely idle -> all 4 path-health gauges are 0!
    assert_eq!(snap.snapshot(), PathHealthCounts::default());

    let sock_a = direct.ask(super::SockHandle).await.unwrap().unwrap();
    sock_a.allow_loopback_relay();

    // 1. Confirm Peer 1 on Direct UDP.
    sock_a.add_peer_endpoints_unfiltered(p1_pub, [p1_addr]);
    assert!(
        sock_a
            .ping_now(&p1_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );

    let induce_blackhole = async |sock: Arc<MagicSock>, peer: DiscoPublicKey| {
        for _ in 0..3 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::time::resume();
            sock.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
            sock.send_pings().await.unwrap();
            assert!(
                sock.ping_now(&peer, Duration::from_secs(1))
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::resume();
        sock.send_pings().await.unwrap();
    };

    // 2. Confirm Peer 2 on Direct UDP first, induce 3-probe PMTU blackhole, and attach PeerRelay.
    sock_a.add_peer_endpoints_unfiltered(p2_pub, [p2_direct_ep]);
    assert!(
        sock_a
            .ping_now(&p2_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );
    induce_blackhole(sock_a.clone(), p2_pub).await;
    assert!(sock_a.has_active_mtu_blackhole(&p2_pub, super::discovery_now()));
    // Refresh Peer 1 direct trust after the simulated 8s time jump.
    assert!(
        sock_a
            .ping_now(&p1_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );

    let mut ep = srv.allocate_endpoint([a_pub, p2_pub]).unwrap();
    ep.addr_ports = vec![srv_addr];
    let vni = ep.vni;
    let mut via_for_p2 = ts_magicsock::seal_call_me_maybe_via(&a_disco, &p2_pub, &ep).unwrap();
    let mut via_for_a = ts_magicsock::seal_call_me_maybe_via(&p2_disco, &a_pub, &ep).unwrap();
    sock_p2
        .handle_relayed_disco(
            &mut via_for_p2,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;
    sock_a
        .handle_relayed_disco(
            &mut via_for_a,
            DerpSource {
                node_key: p2_node,
                region_id: 1,
            },
        )
        .await;
    for _ in 0..40 {
        if sock_a.relay_path(&p2_pub) == Some((srv_addr, vni)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Record active data traffic ONLY on Peer 3 (`p3_node`), leaving Peers 4, 5, and Hub idle!
    let pid3 = super::poisoned_read(&snap.peer_db.upgrade().unwrap())
        .as_ref()
        .unwrap()
        .get(&p3_node)
        .expect("peer 3 in PeerDb")
        .0;
    env.peer_activity.note_peers(&[pid3]);

    assert_eq!(
        snap.snapshot(),
        PathHealthCounts {
            udp_direct_active: 1,
            peer_relay_active: 1,
            derp_fallback_active: 1,
            mtu_blackhole_active: 1,
            header_mask_peers_active: 0,
        },
        "idle peers (4, 5, hub) must not inflate derp_fallback_active while active DERP peer 3 reports 1"
    );

    // 4a. Recovery padded Pongs (`2` consecutive padded Pongs) clear `mtu_blackhole_active` `1 -> 0`!
    p2_allow_padded.store(true, Ordering::Release);
    for _ in 0..20 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::resume();
        sock_a.send_wireguard(&p2_pub, &[4u8; 64]).await.unwrap();
        sock_a.confirm_authenticated_udp_rx_from(&p2_pub, srv_addr, None, true);
        sock_a.send_pings().await.unwrap();
        for _ in 0..10 {
            if !sock_a.has_active_mtu_blackhole(&p2_pub, super::discovery_now()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        if !sock_a.has_active_mtu_blackhole(&p2_pub, super::discovery_now()) {
            break;
        }
    }
    assert!(
        sock_a
            .ping_now(&p1_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );
    env.peer_activity.note_peers(&[pid3]);
    assert_eq!(
        snap.snapshot(),
        PathHealthCounts {
            udp_direct_active: 2,
            peer_relay_active: 0,
            derp_fallback_active: 1,
            mtu_blackhole_active: 0,
            header_mask_peers_active: 0,
        },
        "2 consecutive recovery padded Pongs must heal Peer 2 back to Direct and clear mtu_blackhole_active to 0"
    );

    // 4b. Re-induce PMTU blackhole on Peer 2's NAT-translated `Learned` `best` endpoint (`p2_direct_ep`),
    // then roam `n2.underlay_addresses` under the EXACT SAME `p2_pub` `disco_key` (`T5-F3`)!
    p2_allow_padded.store(false, Ordering::Release);
    induce_blackhole(sock_a.clone(), p2_pub).await;
    assert_eq!(snap.snapshot().mtu_blackhole_active, 1);

    let mut n2_same_disco_roam = n2.clone();
    n2_same_disco_roam.underlay_addresses = vec!["198.51.100.88:41641".parse().unwrap()];
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me.clone()),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![
            n1.clone(),
            n2_same_disco_roam.clone(),
            n3.clone(),
            n4.clone(),
            n5.clone(),
            hub.clone(),
        ])),
        new_map_session: false,
        ..Default::default()
    }))
    .await
    .unwrap();
    for _ in 0..40 {
        if snap.snapshot().mtu_blackhole_active == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        snap.snapshot().mtu_blackhole_active,
        0,
        "same-disco_key netmap underlay_addresses roam must immediately clear Learned mtu_blackhole_active"
    );

    // 4c. Re-induce blackhole on Peer 2 and verify `disco_key` rotation also clears `mtu_blackhole_active` to 0!
    assert!(
        sock_a
            .ping_now(&p2_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );
    induce_blackhole(sock_a.clone(), p2_pub).await;
    assert_eq!(snap.snapshot().mtu_blackhole_active, 1);

    let p2_roamed_pub = DiscoPrivateKey::random().public_key();
    let mut n2_roamed = n2_same_disco_roam;
    n2_roamed.disco_key = Some(p2_roamed_pub);
    n2_roamed.underlay_addresses = vec!["198.51.100.89:41641".parse().unwrap()];
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me.clone()),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![
            n1.clone(),
            n2_roamed,
            n3.clone(),
            n4.clone(),
            n5.clone(),
            hub.clone(),
        ])),
        new_map_session: false,
        ..Default::default()
    }))
    .await
    .unwrap();
    for _ in 0..40 {
        if snap.snapshot().mtu_blackhole_active == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        snap.snapshot().mtu_blackhole_active,
        0,
        "disco_key rotation must immediately clear stale mtu_blackhole_active"
    );

    // 5. Induce PMTU blackhole on Peer 1 via unanswered padded probes, then verify `rebind()` clears it!
    p2_raw_task.abort();
    // Re-point Peer 2 raw blackhole responder or test `rebind()` & `set_only_tcp_443(true)` on a fresh peer:
    let p6_disco = DiscoPrivateKey::random();
    let p6_pub = p6_disco.public_key();
    let p6_node = NodePrivateKey::random().public_key();
    let p6_raw = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let p6_ep = p6_raw.local_addr().unwrap();
    let p6_disco_cl = p6_disco.clone();
    let p6_task = tokio::spawn({
        let s = Arc::clone(&p6_raw);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = s.recv_from(&mut buf).await {
                if len == 124
                    && let Ok(ts_magicsock::Inbound::Ping { sender, tx_id, .. }) =
                        ts_magicsock::open(&p6_disco_cl, &mut buf[..len])
                    && sender == a_pub
                {
                    let pong = ts_magicsock::seal_pong(&p6_disco_cl, &a_pub, tx_id, from).unwrap();
                    drop(s.send_to(&pong, from).await);
                }
            }
        }
    });
    let n6 = mk_peer(60, "peer-6", "100.64.0.60", p6_pub, p6_node);
    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![n1, n3, n4, n5, n6, hub])),
        new_map_session: false,
        ..Default::default()
    }))
    .await
    .unwrap();
    for _ in 0..40 {
        if direct
            .ask(InspectPeerPath {
                target: "100.64.0.60".into(),
                wake_probe: false,
            })
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sock_a.add_peer_endpoints_unfiltered(p6_pub, [p6_ep]);
    assert!(
        sock_a
            .ping_now(&p6_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );
    induce_blackhole(sock_a.clone(), p6_pub).await;
    assert_eq!(snap.snapshot().mtu_blackhole_active, 1);

    // `rebind()` immediately clears `mtu_blackhole_active` to 0!
    sock_a.rebind().await.unwrap();
    assert_eq!(snap.snapshot().mtu_blackhole_active, 0);

    // Re-induce blackhole on `p6_pub` and verify `set_only_tcp_443(true)` clears it to 0!
    sock_a.add_peer_endpoints_unfiltered(p6_pub, [p6_ep]);
    assert!(
        sock_a
            .ping_now(&p6_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );
    induce_blackhole(sock_a.clone(), p6_pub).await;
    assert_eq!(snap.snapshot().mtu_blackhole_active, 1);

    sock_a.set_local_header_mask(true);
    sock_a.set_peer_header_mask(p1_pub, true);
    assert_eq!(snap.snapshot().header_mask_peers_active, 1);

    env.peer_activity.note_peers(&[pid3]);
    sock_a.set_only_tcp_443(true);
    assert_eq!(
        snap.snapshot(),
        PathHealthCounts {
            udp_direct_active: 0,
            peer_relay_active: 0,
            derp_fallback_active: 1,
            mtu_blackhole_active: 0,
            header_mask_peers_active: 0,
        },
        "only_tcp_443 must immediately report 0 active UDP/blackhole/header-mask peers while counting active DERP fallback"
    );

    // Advancing past `SESSION_ACTIVE_TIMEOUT` (45s) ages out idle DERP fallback to 0.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(46)).await;
    assert_eq!(snap.snapshot().derp_fallback_active, 0);
    tokio::time::resume();
    env.peer_activity.note_peers(&[pid3]);
    assert_eq!(snap.snapshot().derp_fallback_active, 1);

    // 6. Engine shutdown (`sd_tx.send(true)`) immediately reports `PathHealthCounts::default()`.
    let _ = sd_tx.send(true);
    assert_eq!(snap.snapshot(), PathHealthCounts::default());

    pump_p1.abort();
    pump_p2.abort();
    p6_task.abort();
}

#[tokio::test]
async fn t5_f1_f2_inspect_peer_path_delegates_off_mailbox_bounds_filtered_hub_and_guards_split_rtt()
{
    use super::path_diag::InspectPeerPath;
    use crate::{
        actor::Spawn as _, dataplane::DataplaneActor, multiderp::Multiderp,
        peer_tracker::PeerTracker,
    };
    use ts_magicsock::{DerpSource, PathPolicy, relay_server::UdpRelayServer};

    // Hub 1: direct `:41641` is FILTERED (drops all packets), while `:443` `UdpRelayServer` works (~15 ms).
    let srv1_disco = DiscoPrivateKey::random();
    let srv1_pub = srv1_disco.public_key();
    let srv1_node_key = NodePrivateKey::random().public_key();
    let srv1 = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv1_disco,
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv1.allow_loopback_for_test();
    let srv1_addr = srv1.local_addr();
    let hub1_filtered_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let hub1_filtered_addr = hub1_filtered_sock.local_addr().unwrap();
    let hub1_direct_pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hub1_sink = tokio::spawn({
        let s = Arc::clone(&hub1_filtered_sock);
        let cnt = Arc::clone(&hub1_direct_pings);
        async move {
            let mut buf = [0u8; 2048];
            while s.recv_from(&mut buf).await.is_ok() {
                cnt.fetch_add(1, Ordering::Relaxed);
                // Silently drop all 1-hop direct Pings to Hub 1 (`:41641` filtered)!
            }
        }
    });

    // Hub 2: faster 2nd relay server whose 1-hop direct AND 2-hop relay both respond quickly (~5 ms).
    let srv2_disco = DiscoPrivateKey::random();
    let srv2_pub = srv2_disco.public_key();
    let srv2_node_key = NodePrivateKey::random().public_key();
    let srv2 = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv2_disco.clone(),
        vec![],
        Arc::new(|| vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv2.allow_loopback_for_test();
    let srv2_addr = srv2.local_addr();
    let hub2_direct_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let hub2_direct_addr = hub2_direct_sock.local_addr().unwrap();
    let hub2_direct_pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hub2_task = tokio::spawn({
        let s = Arc::clone(&hub2_direct_sock);
        let cnt = Arc::clone(&hub2_direct_pings);
        let d = srv2_disco.clone();
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = s.recv_from(&mut buf).await {
                cnt.fetch_add(1, Ordering::Relaxed);
                if let Ok(ts_magicsock::Inbound::Ping { sender, tx_id, .. }) =
                    ts_magicsock::open(&d, &mut buf[..len])
                {
                    let pong = ts_magicsock::seal_pong(&d, &sender, tx_id, from).unwrap();
                    drop(s.send_to(&pong, from).await);
                }
            }
        }
    });

    // Delay proxy (60 ms) in front of `srv1_addr` so Hub 2 (`~5 ms`) beats Hub 1 (`~60 ms`) in a Top-2 race.
    let p1_client = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let p1_up = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let p1_proxy_addr = p1_client.local_addr().unwrap();
    let p1_last = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
    let p1_c2u = tokio::spawn({
        let c = Arc::clone(&p1_client);
        let u = Arc::clone(&p1_up);
        let last = Arc::clone(&p1_last);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = c.recv_from(&mut buf).await {
                *last.lock().unwrap() = Some(from);
                let u2 = Arc::clone(&u);
                let pkt = buf[..len].to_vec();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    drop(u2.send_to(&pkt, srv1_addr).await);
                });
            }
        }
    });
    let p1_u2c = tokio::spawn({
        let c = Arc::clone(&p1_client);
        let u = Arc::clone(&p1_up);
        let last = Arc::clone(&p1_last);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, _)) = u.recv_from(&mut buf).await {
                let dst = *last.lock().unwrap();
                if let Some(dst) = dst {
                    drop(c.send_to(&buf[..len], dst).await);
                }
            }
        }
    });

    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let keys_a = ts_keys::NodeState::generate();
    let a_disco = keys_a.disco_keys.private.clone();
    let a_pub = keys_a.disco_keys.public;
    let a_node = keys_a.node_keys.public;
    let env = crate::env::Env::new(
        keys_a,
        sd_rx,
        crate::env::ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: false,
            exit_node: None,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    );
    env.bus.wait_for_startup_result().await.unwrap();
    let dataplane = DataplaneActor::spawn(env.clone());
    dataplane.wait_for_startup_result().await.unwrap();
    let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
    let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
    multiderp.wait_for_startup_result().await.unwrap();
    let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
    direct.wait_for_startup_result().await.unwrap();
    let peer_tracker = PeerTracker::spawn(env.clone());
    peer_tracker.wait_for_startup_result().await.unwrap();

    // Peer B (live, supports both Direct and PeerRelay)
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(ts_capability::CapabilityVersion::CURRENT))),
    );
    sock_b.allow_loopback_relay();
    let b_direct_addr = sock_b.local_addr().unwrap();
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    // Offline Peer C (drops all direct UDP probes so `wake_probe: true` takes ~1.2s)
    let c_pub = DiscoPrivateKey::random().public_key();
    let c_node = NodePrivateKey::random().public_key();
    let c_blackhole_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let c_dead_addr = c_blackhole_sock.local_addr().unwrap();

    let mk_node = |id: i64, name: &str, ip: &str, disco: DiscoPublicKey, nk: NodePublicKey| {
        let mut n = node_with_keys(disco, nk, name);
        n.id = id;
        n.hostname = name.into();
        n.addresses = vec![format!("{ip}/32").parse().unwrap()];
        n.tailnet_address.ipv4 = format!("{ip}/32").parse().unwrap();
        n.cap = ts_capability::CapabilityVersion::CURRENT;
        n
    };
    let me = mk_node(1, "self-a", "100.64.0.1", a_pub, a_node);
    let peer_b = mk_node(2, "peer-b", "100.64.0.2", b_pub, b_node);
    let peer_c = mk_node(3, "peer-c", "100.64.0.3", c_pub, c_node);
    let mut hub1 = mk_node(4, "hub-1", "100.64.0.4", srv1_pub, srv1_node_key);
    hub1.peer_relay = true;
    let mut hub2 = mk_node(5, "hub-2", "100.64.0.5", srv2_pub, srv2_node_key);
    hub2.peer_relay = true;

    env.publish(Arc::new(ts_control::StateUpdate {
        node: Some(me),
        peer_update: Some(ts_control::PeerUpdate::Full(vec![
            peer_b, peer_c, hub1, hub2,
        ])),
        new_map_session: true,
        ..Default::default()
    }))
    .await
    .unwrap();
    drop(peer_tracker);

    for _ in 0..40 {
        if direct
            .ask(InspectPeerPath {
                target: "100.64.0.2".into(),
                wake_probe: false,
            })
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    direct
        .ask(super::ConfigurePathPolicy {
            policy: PathPolicy::Auto,
            relay_cost_permille: None,
            allow_private_relay_addrs: true,
        })
        .await
        .unwrap();
    let sock_a = direct.ask(super::SockHandle).await.unwrap().unwrap();
    sock_a.allow_loopback_relay();
    sock_a.add_peer_endpoints_unfiltered(srv1_pub, [hub1_filtered_addr]);
    sock_a.add_peer_endpoints_unfiltered(srv2_pub, [hub2_direct_addr]);
    sock_a.add_peer_endpoints_unfiltered(c_pub, [c_dead_addr]);

    // 1. T5-F1 (#1): Launch `InspectPeerPath(wake_probe: true)` on offline Peer C (~1.2s timeout),
    //    and prove `DirectManager`'s actor mailbox answers concurrent queries in < 100 ms!
    let direct_for_offline = direct.clone();
    let offline_probe_task = tokio::spawn(async move {
        direct_for_offline
            .ask(InspectPeerPath {
                target: "100.64.0.3".into(),
                wake_probe: true,
            })
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let t_concurrent = std::time::Instant::now();
    let fast_sock = direct.ask(super::SockHandle).await.unwrap();
    let fast_diag = direct
        .ask(InspectPeerPath {
            target: "100.64.0.2".into(),
            wake_probe: false,
        })
        .await
        .unwrap();
    assert!(fast_sock.is_some());
    assert_eq!(fast_diag.hostname, "peer-b");
    assert!(
        t_concurrent.elapsed() < Duration::from_millis(150),
        "InspectPeerPath(wake_probe: true) must delegate off DirectManager's mailbox without HOL blocking, took {:?}",
        t_concurrent.elapsed()
    );
    let offline_rep = offline_probe_task.await.unwrap();
    assert_eq!(offline_rep.active_relay_first_hop_rtt_ms, None);
    assert_eq!(offline_rep.active_relay_two_hop_rtt_ms, None);

    // 2. T5-F1 (#2): Confirm Hub 1 PeerRelay (~60 ms 2-hop) while Hub 1's direct `:41641` is filtered.
    //    `InspectPeerPath(wake_probe: true)` must bound the post-2-hop wait on `hop1` to <= 450 ms
    //    instead of stalling the full 1,200 ms `SPLIT_PROBE_TIMEOUT`!
    let ep1_real = srv1.allocate_endpoint([a_pub, b_pub]).unwrap();
    let vni1 = ep1_real.vni;
    let mut ep1_b = ep1_real.clone();
    ep1_b.addr_ports = vec![srv1_addr];
    let mut ep1_a = ep1_real;
    ep1_a.addr_ports = vec![p1_proxy_addr];
    let mut via1_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &ep1_b).unwrap();
    let mut via1_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &ep1_a).unwrap();
    sock_b
        .handle_relayed_disco(
            &mut via1_b,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;
    sock_a
        .handle_relayed_disco(
            &mut via1_a,
            DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;
    for _ in 0..60 {
        if sock_a.relay_path(&b_pub) == Some((p1_proxy_addr, vni1)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(sock_a.relay_path(&b_pub), Some((p1_proxy_addr, vni1)));

    let t_filtered = std::time::Instant::now();
    let rep_filtered = direct
        .ask(InspectPeerPath {
            target: "100.64.0.2".into(),
            wake_probe: true,
        })
        .await
        .unwrap();
    let filtered_elapsed = t_filtered.elapsed();
    assert!(
        filtered_elapsed < Duration::from_millis(850),
        "filtered 1-hop hub wait after 2-hop Pong must be bounded (<= ~450ms post-hop2, not 1200ms), took {filtered_elapsed:?}"
    );
    assert!(rep_filtered.active_relay_two_hop_rtt_ms.is_some());
    assert_eq!(rep_filtered.active_relay_first_hop_rtt_ms, None);
    assert!(sock_a.ping_waiters_is_empty());

    // 3. T5-F2 (#2 / #3b): Attach faster Hub 2 (`vni2`, ~5 ms 1-hop & 2-hop) so Top-2 relay race
    //    switches winner `vni1 -> vni2`; `InspectPeerPath(wake_probe: true)` must report `vni2`'s
    //    fast SplitRTT (with `active_relay_first_hop_rtt_ms == Some(...)`) rather than `vni1`'s!
    let mut ep2 = srv2.allocate_endpoint([a_pub, b_pub]).unwrap();
    ep2.addr_ports = vec![srv2_addr];
    let vni2 = ep2.vni;
    let mut via2_b = ts_magicsock::seal_call_me_maybe_via(&a_disco, &b_pub, &ep2).unwrap();
    let mut via2_a = ts_magicsock::seal_call_me_maybe_via(&b_disco, &a_pub, &ep2).unwrap();
    sock_b
        .handle_relayed_disco(
            &mut via2_b,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await;
    sock_a
        .handle_relayed_disco(
            &mut via2_a,
            DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await;
    for _ in 0..60 {
        if sock_a.relay_path(&b_pub) == Some((srv2_addr, vni2)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(sock_a.relay_path(&b_pub), Some((srv2_addr, vni2)));

    let rep_vni2 = direct
        .ask(InspectPeerPath {
            target: "100.64.0.2".into(),
            wake_probe: true,
        })
        .await
        .unwrap();
    assert!(
        matches!(
            rep_vni2.diag.as_ref().and_then(|d| d.selected_leg),
            Some(ts_magicsock::SelectedUdpLeg::PeerRelay { vni, .. }) if vni == vni2
        )
    );
    assert!(
        rep_vni2.active_relay_first_hop_rtt_ms.is_some(),
        "winning Hub 2 VNI must report its own live 1-hop RTT"
    );
    assert!(
        rep_vni2
            .active_relay_two_hop_rtt_ms
            .is_some_and(|ms| ms < 45),
        "winning Hub 2 VNI must report its fast <45ms 2-hop RTT rather than losing Hub 1's >=60ms RTT: {:?}",
        rep_vni2.active_relay_two_hop_rtt_ms
    );

    // 4. T5-F2 (#1 / #3a): Confirm healthy Direct leg to Peer B while both standby RelayPath slots
    //    remain active; `InspectPeerPath(wake_probe: true)` must NOT send speculative 1-hop pings
    //    to Hub 1 / Hub 2 and must report `(None, None)` for SplitRTT!
    sock_a.add_peer_endpoints_unfiltered(b_pub, [b_direct_addr]);
    assert!(
        sock_a
            .ping_now(&b_pub, Duration::from_secs(1))
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        sock_a.peek_udp_leg(&b_pub, super::discovery_now()),
        Some(ts_magicsock::SelectedUdpLeg::Direct { .. })
    ));
    let before_h1 = hub1_direct_pings.load(Ordering::Relaxed);
    let before_h2 = hub2_direct_pings.load(Ordering::Relaxed);
    let rep_direct = direct
        .ask(InspectPeerPath {
            target: "100.64.0.2".into(),
            wake_probe: true,
        })
        .await
        .unwrap();
    assert!(matches!(
        rep_direct.diag.as_ref().and_then(|d| d.selected_leg),
        Some(ts_magicsock::SelectedUdpLeg::Direct { .. })
    ));
    assert_eq!(rep_direct.active_relay_first_hop_rtt_ms, None);
    assert_eq!(rep_direct.active_relay_two_hop_rtt_ms, None);
    assert_eq!(
        hub1_direct_pings.load(Ordering::Relaxed),
        before_h1,
        "healthy Direct leg must not speculatively 1-hop probe standby Hub 1"
    );
    assert_eq!(
        hub2_direct_pings.load(Ordering::Relaxed),
        before_h2,
        "healthy Direct leg must not speculatively 1-hop probe standby Hub 2"
    );

    let _ = sd_tx.send(true);
    pump_b.abort();
    hub1_sink.abort();
    hub2_task.abort();
    p1_c2u.abort();
    p1_u2c.abort();
}

#[tokio::test]
async fn select_derp_region_prefers_rotated_tcp443_region_over_static_home() {
    let a_sk = DiscoPrivateKey::random();
    let b_sk = DiscoPrivateKey::random();
    let a_pub = a_sk.public_key();
    let b_pub = b_sk.public_key();
    let allow_all: BindingVerifier = Arc::new(|_, _| true);
    let sock_a = Arc::new(
        MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            a_sk,
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all.clone())
        .with_member_verifier(Arc::new(|_| true)),
    );
    let sock_b = Arc::new(
        MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            b_sk,
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all)
        .with_member_verifier(Arc::new(|_| true)),
    );
    let b_addr = sock_b.local_addr().unwrap();
    let a_addr = sock_a.local_addr().unwrap();
    sock_a.set_netmap_endpoints(b_pub, [b_addr]);
    sock_b.set_netmap_endpoints(a_pub, [a_addr]);

    // Pump sock_a and sock_b until a direct UDP path is confirmed via Disco ping/pong.
    let pump_a = tokio::spawn({
        let s = sock_a.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    let pump_b = tokio::spawn({
        let s = sock_b.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });
    let (addr, _rtt) = sock_a
        .ping_now(&b_pub, Duration::from_secs(2))
        .await
        .unwrap()
        .expect("loopback Disco ping_now must establish a trusted direct UDP leg");
    assert_eq!(addr, b_addr);
    assert_eq!(sock_a.best_addr(&b_pub), Some(b_addr));

    // Stop sock_b to simulate a total UDP blackhole and pause tokio time for instant advance.
    pump_b.abort();
    drop(sock_b);
    tokio::time::pause();

    let static_home = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
    let rotated = ts_derp::RegionId(core::num::NonZeroU32::new(202).unwrap());

    // Before latching TCP-TLS :443 fallback, static home region is chosen even if rotated.
    assert_eq!(select_derp_region(&sock_a, &b_pub, static_home), static_home);
    assert_eq!(
        sock_a.rotate_peer_tcp443_derp_region(&b_pub, &[202, 303]),
        Some(202)
    );
    assert_eq!(select_derp_region(&sock_a, &b_pub, static_home), static_home);

    // Send a non-keepalive WireGuard transport packet (type 4, len > 32) to arm unanswered UDP TX.
    let pkt = [4u8; 64];
    drop(sock_a.send_wireguard(&b_pub, &pkt).await);
    assert!(!sock_a.is_peer_in_tcp443_fallback(&b_pub));

    // Advance past TCP443_FALLBACK_MAX (2.5s) and send again to latch TCP-TLS :443 fallback.
    tokio::time::advance(Duration::from_millis(2600)).await;
    drop(sock_a.send_wireguard(&b_pub, &pkt).await);
    assert!(
        sock_a.is_peer_in_tcp443_fallback(&b_pub),
        "sustained all-UDP blackhole must latch TCP-TLS :443 fallback"
    );
    assert_eq!(sock_a.peer_tcp443_derp_region(&b_pub), Some(202));
    assert_eq!(
        select_derp_region(&sock_a, &b_pub, static_home),
        Some(rotated)
    );

    // Rotating again advances to the next available DERP region immediately.
    assert_eq!(
        sock_a.rotate_peer_tcp443_derp_region(&b_pub, &[202, 303]),
        Some(303)
    );
    assert_eq!(
        select_derp_region(&sock_a, &b_pub, static_home),
        Some(ts_derp::RegionId(core::num::NonZeroU32::new(303).unwrap()))
    );

    pump_a.abort();
}

