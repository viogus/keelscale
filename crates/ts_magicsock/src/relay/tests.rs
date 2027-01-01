use super::*;

fn key(b: u8) -> DiscoPublicKey {
    DiscoPublicKey::from([b; 32])
}

fn endpoint(lamport_id: u64, vni: u32, addr: &str) -> RelayServerEndpoint {
    RelayServerEndpoint {
        server_disco: key(9),
        client_disco: [key(1), key(2)],
        lamport_id,
        vni,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec![addr.parse().unwrap()],
    }
}

#[test]
fn pair_check_accepts_either_slot_order_and_rejects_a_third_party() {
    let ep = endpoint(1, 7, "192.0.2.10:41641");
    assert!(ep.is_for_pair(&key(1), &key(2)));
    assert!(ep.is_for_pair(&key(2), &key(1)));
    assert!(
        !ep.is_for_pair(&key(1), &key(3)),
        "an endpoint allocated for someone else must be refused"
    );
}

#[test]
fn a_newer_lamport_id_supersedes_and_an_older_one_is_ignored() {
    let mut paths = RelayPaths::default();
    assert!(paths.insert(key(2), endpoint(5, 7, "192.0.2.10:41641"), 1));
    assert!(
        !paths.insert(key(2), endpoint(5, 8, "192.0.2.11:41641"), 2),
        "an equal Lamport id does not supersede"
    );
    assert!(
        !paths.insert(key(2), endpoint(4, 9, "192.0.2.12:41641"), 3),
        "an older Lamport id does not supersede"
    );
    assert_eq!(paths.get(&key(2)).unwrap().endpoint.vni, 7);
    assert!(paths.insert(key(2), endpoint(6, 11, "192.0.2.13:41641"), 4));
    assert_eq!(paths.get(&key(2)).unwrap().endpoint.vni, 11);
}

#[test]
fn a_pong_confirms_the_relay_address_and_trust_expires() {
    let now = Instant::now();
    let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
    let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    assert_eq!(path.usable(now), None);

    assert!(path.note_ping_sent([1u8; 12], relay, now));
    assert!(
        path.note_pong([1u8; 12], now + Duration::from_millis(20))
            .is_some()
    );
    assert_eq!(
        path.usable(now + Duration::from_millis(20)),
        Some((relay, 7))
    );
    assert_eq!(
        path.usable(now + TRUST_DURATION + Duration::from_secs(1)),
        None,
        "an unrefreshed relay path must lapse back to DERP"
    );
}

#[test]
fn a_faster_rival_takes_over_and_a_slower_one_does_not_refresh_the_incumbent() {
    let now = Instant::now();
    let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
    let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();

    // `a` confirms with a 100ms round trip.
    assert!(path.note_ping_sent([1u8; 12], a, now));
    path.note_pong([1u8; 12], now + Duration::from_millis(100));
    assert_eq!(path.usable(now + Duration::from_millis(100)), Some((a, 7)));

    // A slower rival neither takes over nor extends `a`'s trust window.
    let held = now + Duration::from_millis(100) + TRUST_DURATION;
    assert!(path.note_ping_sent([2u8; 12], b, now));
    assert_eq!(
        path.note_pong([2u8; 12], now + Duration::from_millis(300)),
        Some((b, Duration::from_millis(300))),
        "a losing pong still reports the address it answered for, so the caller can tell it \
         apart from the confirmed one"
    );
    assert_eq!(path.usable(now + Duration::from_millis(300)), Some((a, 7)));
    assert_eq!(
        path.usable(held + Duration::from_millis(1)),
        None,
        "a rival pong must not keep the incumbent alive past its own trust"
    );

    // A faster rival does take over.
    let later = held + Duration::from_secs(1);
    assert!(path.note_ping_sent([3u8; 12], a, later));
    path.note_pong([3u8; 12], later + Duration::from_millis(100));
    assert!(path.note_ping_sent([4u8; 12], b, later));
    assert_eq!(
        path.note_pong([4u8; 12], later + Duration::from_millis(10)),
        Some((b, Duration::from_millis(10)))
    );
    assert_eq!(path.usable(later + Duration::from_millis(10)), Some((b, 7)));
}

#[test]
fn post_v093_expired_confirmed_addr_does_not_block_rival_or_new_target() {
    let now = Instant::now();
    let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
    let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();
    assert!(path.note_ping_sent([1u8; 12], a, now));
    assert!(
        path.note_pong([1u8; 12], now + Duration::from_millis(100))
            .is_some()
    );
    let expired = now + Duration::from_millis(100) + TRUST_DURATION + Duration::from_millis(1);
    assert_eq!(path.usable(expired), None);
    assert!(path.wants_ping(expired, Duration::from_secs(1)));

    // An expired incumbent must not suppress a slower rival pong: once `a`'s trust lapsed,
    // `b` is the only live answer and must be confirmed.
    assert!(path.note_ping_sent([2u8; 12], b, expired));
    assert!(
        path.note_pong([2u8; 12], expired + Duration::from_millis(300))
            .is_some()
    );
    assert_eq!(
        path.usable(expired + Duration::from_millis(300)),
        Some((b, 7))
    );

    // `wanting_ping` must always wake a lapsed confirmed winning address `c.addr` rather than
    // falling back to an older pre-rival `answered_addr`, while unconfirmed `AnswerSent` slots
    // probe `answered_addr`.
    let mut paths = RelayPaths::default();
    let peer = key(2);
    let t0 = now + TRUST_DURATION + Duration::from_secs(10);
    assert!(paths.insert_at(peer, endpoint(1, 7, "192.0.2.10:41641"), 1, t0));
    {
        let slot = paths.get_by_vni_mut(&peer, 7).unwrap();
        slot.confirmed = Some(ConfirmedRelay {
            addr: a,
            latency: Duration::from_millis(100),
            confirmed_at: now,
            trust_until: t0 - Duration::from_secs(1),
            gso_disabled: false,
        });
        slot.answered_addr = Some(b);
    }
    let wake: Vec<_> = paths
        .wanting_ping(t0, Duration::from_secs(1))
        .into_iter()
        .filter(|(p, _, _, _, _)| *p == peer)
        .collect();
    assert!(
        wake.iter()
            .any(|(_, _, addr, _, is_conf)| *addr == a && *is_conf),
        "wanting_ping must target confirmed winning c.addr over stale answered_addr: {wake:?}"
    );
    {
        let slot = paths.get_by_vni_mut(&peer, 7).unwrap();
        slot.confirmed = None;
        slot.note_answered(b);
    }
    let wake: Vec<_> = paths
        .wanting_ping(t0, Duration::from_secs(1))
        .into_iter()
        .filter(|(p, _, _, _, _)| *p == peer)
        .collect();
    assert!(
        wake.iter()
            .any(|(_, _, addr, _, is_conf)| *addr == b && !*is_conf),
        "unconfirmed AnswerSent slot must target answered_addr: {wake:?}"
    );
}

#[test]
fn an_unsolicited_pong_confirms_nothing() {
    let now = Instant::now();
    let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
    assert!(path.note_pong([9u8; 12], now).is_none());
    assert_eq!(path.usable(now), None);
}

#[test]
fn a_transaction_id_is_single_use() {
    let now = Instant::now();
    let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
    let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    assert!(path.note_ping_sent([3u8; 12], relay, now));
    assert!(path.note_pong([3u8; 12], now).is_some());
    assert!(
        path.note_pong([3u8; 12], now).is_none(),
        "a replayed pong must not re-confirm"
    );
}

#[test]
fn in_flight_pings_are_capped_and_pruned() {
    let now = Instant::now();
    let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
    let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    for i in 0..MAX_RELAY_PINGS_IN_FLIGHT {
        assert!(path.note_ping_sent([i as u8; 12], relay, now));
    }
    assert!(
        !path.note_ping_sent([200u8; 12], relay, now),
        "the cap must refuse the next ping"
    );
    // Once the outstanding ones time out they are pruned and room reappears.
    let later = now + RELAY_PING_TIMEOUT + Duration::from_secs(1);
    assert!(path.note_ping_sent([201u8; 12], relay, later));
}

#[test]
fn attribution_follows_the_peer_and_is_dropped_with_it() {
    let mut paths = RelayPaths::default();
    let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
    paths.set_confirmed_addrs(key(2), key(9), [relay], 7);
    assert_eq!(paths.peer_for_addr(relay, 7), Some(key(2)));
    assert_eq!(
        paths.peer_for_addr(relay, 8),
        None,
        "the VNI is part of the key"
    );
    paths.remove(&key(2));
    assert_eq!(paths.peer_for_addr(relay, 7), None);
}

#[test]
fn attribution_is_replaced_not_accumulated() {
    let mut paths = RelayPaths::default();
    let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);

    // A relay that answers from a fresh source port on every refresh pong. Without
    // replacement each round would leave another entry behind for this one peer.
    for port in 50_000u16..50_064 {
        let observed: SocketAddr = format!("192.0.2.10:{port}").parse().unwrap();
        paths.set_confirmed_addrs(key(2), key(9), [relay, observed], 7);
        assert_eq!(paths.peer_for_addr(observed, 7), Some(key(2)));
    }

    assert_eq!(
        paths.by_addr_vni.len(),
        2,
        "the map must hold only the addresses in use, not one per pong ever seen"
    );
    assert_eq!(paths.peer_for_addr(relay, 7), Some(key(2)));
    assert_eq!(
        paths.peer_for_addr("192.0.2.10:50000".parse().unwrap(), 7),
        None,
        "a source port the relay has stopped using must stop attributing"
    );
}

#[test]
fn replacing_attribution_leaves_another_peers_entries_alone() {
    let mut paths = RelayPaths::default();
    let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();
    paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
    paths.insert(key(3), endpoint(1, 8, "192.0.2.11:41641"), 1);
    paths.set_confirmed_addrs(key(2), key(9), [a], 7);
    paths.set_confirmed_addrs(key(3), key(9), [b], 8);

    paths.set_confirmed_addrs(key(2), key(9), [a], 7);
    assert_eq!(paths.peer_for_addr(b, 8), Some(key(3)));
}

#[test]
fn a_challenge_is_matched_by_server_key_and_vni() {
    let mut paths = RelayPaths::default();
    paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
    assert_eq!(paths.peer_for_server(&key(9), 7), Some(key(2)));
    assert_eq!(paths.peer_for_server(&key(9), 8), None);
    assert_eq!(paths.peer_for_server(&key(8), 7), None);
}

#[test]
fn dual_relay_slots_race_end_to_end_apply_hysteresis_and_quiet_losing_slot() {
    let t0 = Instant::now();
    let peer = key(2);
    let addr_slow: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    let addr_fast: SocketAddr = "192.0.2.20:40000".parse().unwrap();
    let mut ep_slow = endpoint(100, 10, "192.0.2.10:40000");
    ep_slow.server_disco = key(3);
    let mut ep_fast = endpoint(1, 20, "192.0.2.20:40000");
    ep_fast.server_disco = key(9);

    let mut paths = RelayPaths::default();
    assert!(paths.insert_at(peer, ep_slow, 1, t0));
    assert!(paths.insert_at(peer, ep_fast, 2, t0 + Duration::from_millis(50)));
    assert_eq!(
        paths.slots(&peer).len(),
        2,
        "both relay servers must coexist during 2-hop race"
    );

    // Slow relay confirms first at 190ms; fast relay confirms 20ms later at 72ms.
    {
        let p_slow = paths.get_by_vni_mut(&peer, 10).unwrap();
        assert!(p_slow.note_ping_sent([1u8; 12], addr_slow, t0));
        assert!(
            p_slow
                .note_pong([1u8; 12], t0 + Duration::from_millis(190))
                .is_some()
        );
    }
    paths.set_confirmed_addrs(peer, key(3), [addr_slow], 10);
    assert_eq!(
        paths
            .select_best_usable(&peer, t0 + Duration::from_millis(190))
            .unwrap()
            .endpoint
            .vni,
        10
    );

    {
        let p_fast = paths.get_by_vni_mut(&peer, 20).unwrap();
        assert!(p_fast.note_ping_sent([2u8; 12], addr_fast, t0 + Duration::from_millis(50)));
        assert!(
            p_fast
                .note_pong([2u8; 12], t0 + Duration::from_millis(122))
                .is_some()
        );
    }
    paths.set_confirmed_addrs(peer, key(9), [addr_fast], 20);

    // Both VNIs remain independently attributed for inbound WireGuard during handoff!
    assert_eq!(paths.peer_for_addr(addr_slow, 10), Some(peer));
    assert_eq!(paths.peer_for_addr(addr_fast, 20), Some(peer));

    // Fast 72ms 2-hop relay beats 190ms incumbent by >12ms hysteresis and takes over.
    let t_race = t0 + Duration::from_millis(200);
    assert_eq!(
        paths
            .select_best_usable(&peer, t_race)
            .unwrap()
            .endpoint
            .vni,
        20
    );

    // Deliver a 2nd pong on the fast winner (`sample_count >= 2`): refresh scheduler must now
    // keep pinging ONLY the winning VNI 20 and stop refreshing losing VNI 10.
    {
        let p_fast = paths.get_by_vni_mut(&peer, 20).unwrap();
        assert!(p_fast.note_ping_sent([3u8; 12], addr_fast, t0 + Duration::from_millis(500)));
        assert!(
            p_fast
                .note_pong([3u8; 12], t0 + Duration::from_millis(570))
                .is_some()
        );
    }
    let t_refresh = t0 + TRUST_DURATION - Duration::from_millis(500);
    let due = paths.wanting_ping(t_refresh, Duration::from_secs(2));
    let due_vnis: Vec<u32> = due.iter().map(|(_, _, _, vni, _)| *vni).collect();
    assert_eq!(
        due_vnis,
        vec![20],
        "settled 2-hop winner must quiet the losing relay slot so unused VNI expires cleanly"
    );

    // When a 3rd relay server arrives later, it evicts the weaker losing slot (VNI 10) while
    // keeping the winning slot (VNI 20) untouched.
    let mut ep_third = endpoint(1, 30, "192.0.2.30:40000");
    ep_third.server_disco = key(5);
    assert!(paths.insert_at(peer, ep_third, 3, t_refresh));
    assert!(paths.get_by_vni(&peer, 20).is_some());
    assert!(paths.get_by_vni(&peer, 30).is_some());
    assert!(paths.get_by_vni(&peer, 10).is_none());
    assert_eq!(paths.peer_for_addr(addr_slow, 10), None);
    assert_eq!(paths.peer_for_addr(addr_fast, 20), Some(peer));
}

#[test]
fn hysteresis_retained_incumbent_quiets_challenger_keeps_300s_warm_standby_and_wakes_on_degrade() {
    let t0 = Instant::now();
    let peer = key(2);
    let addr_inc: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    let addr_chal: SocketAddr = "192.0.2.20:40000".parse().unwrap();
    let mut ep_inc = endpoint(1, 10, "192.0.2.10:40000");
    ep_inc.server_disco = key(4);
    let mut ep_chal = endpoint(1, 20, "192.0.2.20:40000");
    ep_chal.server_disco = key(8);

    let mut paths = RelayPaths::default();
    assert!(paths.insert_at(peer, ep_inc, 1, t0));
    assert!(paths.insert_at(peer, ep_chal, 2, t0));

    // Incumbent settles with 2 pongs at 80ms (`incumbent_vni = 10`).
    for (tx, send_off) in [([1u8; 12], 0u64), ([2u8; 12], 200u64)] {
        let p = paths.get_by_vni_mut(&peer, 10).unwrap();
        let sent = t0 + Duration::from_millis(send_off);
        assert!(p.note_ping_sent(tx, addr_inc, sent));
        assert!(p.note_pong(tx, sent + Duration::from_millis(80)).is_some());
    }
    paths.set_confirmed_addrs(peer, key(4), [addr_inc], 10);
    assert_eq!(
        paths
            .select_best_usable(&peer, t0 + Duration::from_millis(300))
            .unwrap()
            .endpoint
            .vni,
        10
    );

    // Challenger reports 74ms (6ms faster, strictly within 12ms hysteresis): incumbent VNI 10
    // must remain winner, AND challenger VNI 20 must still quiet its refresh heartbeat!
    {
        let p = paths.get_by_vni_mut(&peer, 20).unwrap();
        let sent = t0 + Duration::from_millis(220);
        assert!(p.note_ping_sent([3u8; 12], addr_chal, sent));
        assert!(
            p.note_pong(tx_id_3(), sent + Duration::from_millis(74))
                .is_some()
        );
    }
    paths.set_confirmed_addrs(peer, key(8), [addr_chal], 20);
    assert_eq!(
        paths
            .select_best_usable(&peer, t0 + Duration::from_millis(350))
            .unwrap()
            .endpoint
            .vni,
        10
    );

    let t_due = t0 + Duration::from_millis(280) + TRUST_DURATION - Duration::from_secs(1);
    let due_vnis: Vec<u32> = paths
        .wanting_ping(t_due, Duration::from_secs(2))
        .into_iter()
        .map(|(_, _, _, vni, _)| vni)
        .collect();
    assert_eq!(
        due_vnis,
        vec![10],
        "challenger inside the 12ms hysteresis band must also stop refreshing once incumbent is settled"
    );

    // Keep incumbent refreshed past challenger's 6.5s trust expiry (+15s < 300s steady-state):
    // challenger VNI 20 must remain dormant in `slots` (zero refresh pings while VNI 10 is
    // healthy, and NOT marked degraded).
    {
        let p = paths.get_by_vni_mut(&peer, 10).unwrap();
        assert!(p.note_ping_sent([4u8; 12], addr_inc, t_due));
        assert!(
            p.note_pong([4u8; 12], t_due + Duration::from_millis(80))
                .is_some()
        );
    }
    let t_dormant = t_due + Duration::from_secs(5);
    paths.prune_stale_slots(t_dormant);
    assert!(paths.get_by_vni(&peer, 10).is_some());
    assert!(
        paths.get_by_vni(&peer, 20).is_some(),
        "quieted runner-up must stay retained as a dormant warm standby within 300s steady-state lifetime"
    );
    assert_eq!(
        paths
            .wanting_ping(t_dormant, Duration::from_secs(2))
            .into_iter()
            .map(|(_, _, _, vni, _)| vni)
            .collect::<Vec<_>>(),
        vec![10],
        "dormant runner-up must emit zero pings while settled winner remains healthy"
    );
    let (healthy, degraded) = paths.server_health_for_peer(&peer, t_dormant);
    assert_eq!(healthy, vec![key(4), key(8)]);
    assert!(
        degraded.is_empty(),
        "dormant runner-up server must be tracked as warm standby and not blacklisted as degraded"
    );

    // Now incumbent VNI 10 suddenly degrades (380ms RTT spikes pushing EWMA >= 320ms):
    // `wanting_ping` must immediately wake dormant runner-up VNI 20 so it re-confirms in 1 RTT!
    {
        let p = paths.get_by_vni_mut(&peer, 10).unwrap();
        for seq in 0..8u8 {
            let tx = [40 + seq; 12];
            assert!(p.note_ping_sent(tx, addr_inc, t_dormant));
            assert!(
                p.note_pong(tx, t_dormant + Duration::from_millis(390))
                    .is_some()
            );
        }
    }
    let t_degraded = t_dormant + Duration::from_millis(400);
    let woke_vnis: Vec<u32> = paths
        .wanting_ping(t_degraded, Duration::from_secs(2))
        .into_iter()
        .map(|(_, _, _, vni, _)| vni)
        .collect();
    assert!(
        woke_vnis.contains(&20),
        "degraded incumbent must immediately wake the dormant 300s runner-up VNI: got {woke_vnis:?}"
    );
    {
        let p_chal = paths.get_by_vni_mut(&peer, 20).unwrap();
        assert!(p_chal.note_ping_sent([99u8; 12], addr_chal, t_degraded));
        assert!(
            p_chal
                .note_pong([99u8; 12], t_degraded + Duration::from_millis(75))
                .is_some()
        );
    }
    assert_eq!(
        paths
            .select_best_usable(&peer, t_degraded + Duration::from_millis(80))
            .unwrap()
            .endpoint
            .vni,
        20,
        "woken runner-up must take over in 1 UDP RTT"
    );

    // Once both slots sit idle past `steady_state_lifetime` (300s), pruning reclaims them and
    // clears `by_addr_vni`.
    let t_expired = t_degraded + TRUST_DURATION + Duration::from_secs(301);
    paths.prune_stale_slots(t_expired);
    assert!(paths.slots(&peer).is_empty());
    assert_eq!(paths.peer_for_addr(addr_inc, 10), None);
    assert_eq!(paths.peer_for_addr(addr_chal, 20), None);
}

fn tx_id_3() -> TxId {
    [3u8; 12]
}

#[test]
fn equal_score_tiebreak_prefers_higher_server_disco_consistently_in_selection_and_eviction() {
    let t0 = Instant::now();
    let peer = key(2);
    let mut ep_lo = endpoint(1, 10, "192.0.2.10:40000");
    ep_lo.server_disco = key(3);
    let mut ep_hi = endpoint(1, 20, "192.0.2.20:40000");
    ep_hi.server_disco = key(9);
    let mut ep_mid = endpoint(1, 30, "192.0.2.30:40000");
    ep_mid.server_disco = key(6);

    let mut paths = RelayPaths::default();
    assert!(paths.insert_at(peer, ep_lo, 1, t0));
    assert!(paths.insert_at(peer, ep_hi, 2, t0));
    for (vni, addr, tx) in [
        (
            10u32,
            "192.0.2.10:40000".parse::<SocketAddr>().unwrap(),
            [1u8; 12],
        ),
        (
            20u32,
            "192.0.2.20:40000".parse::<SocketAddr>().unwrap(),
            [2u8; 12],
        ),
    ] {
        let p = paths.get_by_vni_mut(&peer, vni).unwrap();
        assert!(p.note_ping_sent(tx, addr, t0));
        assert!(p.note_pong(tx, t0 + Duration::from_millis(100)).is_some());
    }
    assert_eq!(
        paths
            .best_usable(&peer, t0 + Duration::from_millis(100))
            .unwrap()
            .endpoint
            .server_disco,
        key(9)
    );
    // Inserting a 3rd server must evict `key(3)` (smaller `server_disco`) and keep `key(9)`.
    assert!(paths.insert_at(peer, ep_mid, 3, t0 + Duration::from_millis(100)));
    assert!(paths.get_by_vni(&peer, 20).is_some());
    assert!(paths.get_by_vni(&peer, 30).is_some());
    assert!(paths.get_by_vni(&peer, 10).is_none());
}

#[test]
fn colliding_vni_across_two_relay_servers_and_stalled_refresh_classification_and_wire_clamping() {
    let t0 = Instant::now();
    let peer = key(2);
    let addr_a: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    let addr_b: SocketAddr = "192.0.2.20:40000".parse().unwrap();
    // Both Server A (`key(4)`) and Server B (`key(8)`) allocate the SAME VNI `77`!
    let mut ep_a = endpoint(1, 77, "192.0.2.10:40000");
    ep_a.server_disco = key(4);
    let mut ep_b = endpoint(1, 77, "192.0.2.20:40000");
    ep_b.server_disco = key(8);

    let mut paths = RelayPaths::default();
    assert!(paths.insert_at(peer, ep_a, 1, t0));
    assert!(paths.insert_at(peer, ep_b, 2, t0));
    assert_eq!(paths.slots(&peer).len(), 2);

    // Confirm Server A (`key(4)`) on VNI 77, while Server B (`key(8)`) stays unconfirmed past `bind_lifetime` (30s).
    {
        let pa = paths.get_slot_mut(&peer, &key(4), 77).unwrap();
        assert!(pa.note_ping_sent([1u8; 12], addr_a, t0));
        assert!(
            pa.note_pong([1u8; 12], t0 + Duration::from_millis(50))
                .is_some()
        );
    }
    paths.set_confirmed_addrs(peer, key(4), [addr_a], 77);
    paths.set_confirmed_addrs(peer, key(8), [addr_b], 77);
    assert_eq!(paths.peer_for_addr(addr_a, 77), Some(peer));
    assert_eq!(paths.peer_for_addr(addr_b, 77), Some(peer));

    // Keep Server A refreshed at t = 29s while Server B's 30s unconfirmed `bind_lifetime` expires at t = 31s.
    let t_refresh = t0 + Duration::from_secs(29);
    {
        let pa = paths.get_slot_mut(&peer, &key(4), 77).unwrap();
        assert!(pa.note_ping_sent([2u8; 12], addr_a, t_refresh));
        assert!(
            pa.note_pong([2u8; 12], t_refresh + Duration::from_millis(50))
                .is_some()
        );
    }
    let t_prune = t0 + Duration::from_secs(31);
    paths.prune_stale_slots(t_prune);
    assert!(
        paths.get_slot(&peer, &key(4), 77).is_some(),
        "pruning colliding-VNI expired slot on Server B must NOT delete healthy slot on Server A"
    );
    assert!(paths.get_slot(&peer, &key(8), 77).is_none());
    assert_eq!(
        paths.peer_for_addr(addr_a, 77),
        Some(peer),
        "Server A's inbound address attribution must survive Server B's colliding-VNI eviction"
    );
    assert_eq!(paths.peer_for_addr(addr_b, 77), None);

    // Next, simulate Server A actually stalling: a refresh ping is sent before `trust_until`
    // (`t_refresh + 3.5s`), receives NO pong, and `trust_until` lapses at `t_refresh + 7s`.
    {
        let pa = paths.get_slot_mut(&peer, &key(4), 77).unwrap();
        assert!(pa.note_ping_sent([3u8; 12], addr_a, t_refresh + Duration::from_millis(3500)));
    }
    let (healthy, degraded) =
        paths.server_health_for_peer(&peer, t_refresh + Duration::from_secs(7));
    assert!(healthy.is_empty());
    assert_eq!(
        degraded,
        vec![key(4)],
        "confirmed slot whose pre-expiry refresh ping went unanswered must be marked degraded immediately"
    );

    // Also verify `RelayServerEndpoint::from_wire` clamps huge peer-supplied wire lifetimes.
    let sender_sk = ts_keys::DiscoPrivateKey::random();
    let recv_sk = ts_keys::DiscoPrivateKey::random();
    let huge_ep = RelayServerEndpoint {
        server_disco: key(9),
        client_disco: [sender_sk.public_key(), recv_sk.public_key()],
        lamport_id: 1,
        vni: 99,
        bind_lifetime: Duration::from_nanos(u64::MAX),
        steady_state_lifetime: Duration::from_nanos(u64::MAX),
        addr_ports: vec![addr_a],
    };
    let mut sealed =
        crate::disco::seal_call_me_maybe_via(&sender_sk, &recv_sk.public_key(), &huge_ep).unwrap();
    let crate::disco::Inbound::CallMeMaybeVia {
        endpoint: clamped, ..
    } = crate::disco::open(&recv_sk, &mut sealed).unwrap()
    else {
        panic!("expected CallMeMaybeVia");
    };
    assert_eq!(clamped.bind_lifetime, MAX_RELAY_BIND_LIFETIME);
    assert_eq!(
        clamped.steady_state_lifetime,
        MAX_RELAY_STEADY_STATE_LIFETIME
    );
}

#[test]
fn h2_cross_peer_vni_collision_confirmed_addr_hijack_stalled_timeout_and_rebind_clear() {
    let t0 = Instant::now();
    let peer_a = key(2);
    let peer_b = key(3);
    let srv_1 = key(9);
    let srv_2 = key(8);
    let honest_addr: SocketAddr = "192.0.2.10:41641".parse().unwrap();
    let evil_addr: SocketAddr = "198.51.100.20:41641".parse().unwrap();

    let mut paths = RelayPaths::default();
    let ep_a = RelayServerEndpoint {
        server_disco: srv_1,
        client_disco: [key(1), peer_a],
        lamport_id: 1,
        vni: 555,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec![honest_addr],
    };
    assert!(paths.insert_at(peer_a, ep_a, 1, t0));

    // 1. P2-2 / H-2a: Distinct peer_b claiming the SAME `(srv_1, vni = 555)` MUST be rejected!
    let ep_b_collide_srv = RelayServerEndpoint {
        server_disco: srv_1,
        client_disco: [key(1), peer_b],
        lamport_id: 99,
        vni: 555,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec![evil_addr],
    };
    assert!(
        !paths.insert_at(peer_b, ep_b_collide_srv, 2, t0),
        "cross-peer duplicate (server_disco, vni) must be rejected while peer_a's slot is live"
    );

    // 2. Review 2 #3 / H-2b: peer_b uses a DIFFERENT `server_disco = srv_2` with the same
    // `vni = 555`, then attempts to overwrite `(honest_addr, 555)` in `set_confirmed_addrs`.
    let ep_b_other_srv = RelayServerEndpoint {
        server_disco: srv_2,
        client_disco: [key(1), peer_b],
        lamport_id: 1,
        vni: 555,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec![evil_addr],
    };
    assert!(paths.insert_at(peer_b, ep_b_other_srv, 3, t0));
    paths.set_confirmed_addrs(peer_a, srv_1, [honest_addr], 555);
    assert_eq!(paths.peer_for_addr(honest_addr, 555), Some(peer_a));

    // Evil peer tries to register `[evil_addr, honest_addr]` on `vni = 555`: `honest_addr` MUST
    // stay attributed to `peer_a`!
    paths.set_confirmed_addrs(peer_b, srv_2, [evil_addr, honest_addr], 555);
    assert_eq!(
        paths.peer_for_addr(honest_addr, 555),
        Some(peer_a),
        "another peer/server slot must never hijack an active (addr, vni) attribution"
    );
    assert_eq!(paths.peer_for_addr(evil_addr, 555), Some(peer_b));

    // 3. Review 2 #7: Confirm `peer_a`'s slot, let `trust_until` lapse, send a wake-up ping that
    // times out and gets pruned by a subsequent `note_ping_sent` to another address — slot must
    // still be reported in `degraded_or_stalled` via `last_probe_timed_out`.
    {
        let pa = paths.get_slot_mut(&peer_a, &srv_1, 555).unwrap();
        assert!(pa.note_ping_sent([1u8; 12], honest_addr, t0));
        assert!(
            pa.note_pong([1u8; 12], t0 + Duration::from_millis(20))
                .is_some()
        );
        // Post-expiry wake-up ping at t0 + 7s...
        assert!(pa.note_ping_sent([2u8; 12], honest_addr, t0 + Duration::from_secs(7)));
        // Prune `[2u8; 12]` by sending to an alternate addr after `RELAY_PING_TIMEOUT` (t0 + 13s).
        assert!(pa.note_ping_sent([3u8; 12], evil_addr, t0 + Duration::from_secs(13)));
    }
    let (healthy, degraded) = paths.server_health_for_peer(&peer_a, t0 + Duration::from_secs(13));
    assert!(healthy.is_empty());
    assert_eq!(degraded, vec![srv_1]);

    // 4. P2-4: `clear_on_rebind` clears all bound slots and `(addr, vni)` attributions.
    paths.clear_on_rebind();
    assert!(paths.slots(&peer_a).is_empty());
    assert_eq!(paths.peer_for_addr(honest_addr, 555), None);
    assert_eq!(paths.peer_for_addr(evil_addr, 555), None);
}

#[test]
fn post_7f7a06a_relay_paths_rejects_out_of_range_vni() {
    let mut paths = RelayPaths::default();
    let peer = key(7);
    let srv = key(8);
    let addr: SocketAddr = "198.51.100.5:41641".parse().unwrap();
    let ep_zero = RelayServerEndpoint {
        server_disco: srv,
        vni: 0,
        lamport_id: 1,
        addr_ports: vec![addr],
        client_disco: [key(1), peer],
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
    };
    let ep_big = RelayServerEndpoint {
        vni: 0x0100_0000,
        ..ep_zero.clone()
    };
    assert!(!paths.insert_at(peer, ep_zero, 1, Instant::now()));
    assert!(!paths.insert_at(peer, ep_big, 1, Instant::now()));
}

#[test]
fn relay_path_gso_disabled_tracks_confirmed_addr_and_resets_on_addr_change() {
    let mut paths = RelayPaths::default();
    let t0 = Instant::now();
    let peer = key(21);
    let srv = key(22);
    let addr_a: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let addr_b: SocketAddr = "198.51.100.11:40000".parse().unwrap();
    let ep = RelayServerEndpoint {
        server_disco: srv,
        vni: 777,
        lamport_id: 1,
        addr_ports: vec![addr_a, addr_b],
        client_disco: [key(1), peer],
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
    };
    assert!(paths.insert_at(peer, ep, 1, t0));
    {
        let slot = paths.get_slot_mut(&peer, &srv, 777).unwrap();
        slot.note_answered(addr_a);
        assert!(slot.note_ping_sent([1u8; 12], addr_a, t0));
        assert!(
            slot.note_pong([1u8; 12], t0 + Duration::from_millis(30))
                .is_some()
        );
    }
    assert!(!paths.is_relay_gso_disabled(&peer, 777, addr_a));

    // Disable GSO on addr_a and verify a periodic pong refresh on addr_a preserves the flag.
    paths.set_relay_gso_disabled(&peer, 777, addr_a, true);
    assert!(paths.is_relay_gso_disabled(&peer, 777, addr_a));
    {
        let slot = paths.get_slot_mut(&peer, &srv, 777).unwrap();
        assert!(slot.note_ping_sent([2u8; 12], addr_a, t0 + Duration::from_secs(1)));
        assert!(
            slot.note_pong(
                [2u8; 12],
                t0 + Duration::from_secs(1) + Duration::from_millis(25)
            )
            .is_some()
        );
    }
    assert!(
        paths.is_relay_gso_disabled(&peer, 777, addr_a),
        "same-address pong refresh must preserve gso_disabled"
    );

    // Switching to faster rival addr_b resets gso_disabled back to false.
    {
        let slot = paths.get_slot_mut(&peer, &srv, 777).unwrap();
        assert!(slot.note_ping_sent([3u8; 12], addr_b, t0 + Duration::from_secs(2)));
        assert!(
            slot.note_pong(
                [3u8; 12],
                t0 + Duration::from_secs(2) + Duration::from_millis(5)
            )
            .is_some()
        );
    }
    assert!(!paths.is_relay_gso_disabled(&peer, 777, addr_b));
}

#[test]
fn relay_path_switches_to_healthier_ecmp_port_within_same_vni() {
    let t0 = Instant::now();
    let peer = key(2);
    let srv = key(9);
    let port_1: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let port_2: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let ep = RelayServerEndpoint {
        server_disco: srv,
        client_disco: [key(1), peer],
        lamport_id: 1,
        vni: 88,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec![port_1, port_2],
    };

    let mut paths = RelayPaths::default();
    assert!(paths.insert_at(peer, ep, 1, t0));

    // Port 1 initially confirms, then degrades to 180 ms RTT with 25% loss (6 pongs + 2 timeouts).
    let mut now = t0;
    {
        let slot = paths.get_slot_mut(&peer, &srv, 88).unwrap();
        slot.note_answered(port_1);
        for i in 0..6u8 {
            let tx = [10 + i; 12];
            assert!(slot.note_ping_sent(tx, port_1, now));
            now += Duration::from_millis(180);
            assert!(slot.note_pong(tx, now).is_some());
        }
        // Two lost probes on port_1 pruned past RELAY_PING_TIMEOUT while keeping port_1 confirmed.
        now += Duration::from_millis(500);
        assert!(slot.note_ping_sent([30; 12], port_1, now));
        assert!(slot.note_ping_sent([31; 12], port_1, now + Duration::from_millis(500)));
        now += RELAY_PING_TIMEOUT + Duration::from_millis(600);
        // Refresh pong on port_1 at 180 ms so port_1 is still within trust_until (`usable`)
        // while carrying 2 losses out of 8 recent probes (`25%` loss, `180 ms` EWMA RTT).
        assert!(slot.note_ping_sent([32; 12], port_1, now));
        assert!(
            slot.note_pong([32; 12], now + Duration::from_millis(180))
                .is_some()
        );
        now += Duration::from_millis(180);
        assert_eq!(slot.usable(now), Some((port_1, 88)));
        let q1 = slot
            .addr_qualities
            .get(&port_1)
            .copied()
            .expect("per-addr_port ProbeQuality recorded for port_1");
        assert_eq!(q1.loss_pct(), 25);
    }

    // Because port_1 is degraded (`180 ms` / `25%` loss), `wanting_ping` must schedule an
    // alternate ECMP probe to `port_2` on the same VNI 88 without waiting for trust expiry.
    let due_addrs: Vec<SocketAddr> = paths
        .wanting_ping(now, Duration::from_millis(3500))
        .into_iter()
        .filter(|(p, s, _, vni, _)| *p == peer && *s == srv && *vni == 88)
        .map(|(_, _, addr, _, _)| addr)
        .collect();
    assert!(
        due_addrs.contains(&port_2),
        "degraded active port must schedule an ECMP probe to alternate addr_port port_2: {due_addrs:?}"
    );

    // Port 2 measures 40 ms / 0% loss -> seamlessly promoted as `usable()` on the same VNI 88!
    {
        let slot = paths.get_slot_mut(&peer, &srv, 88).unwrap();
        assert!(slot.note_ping_sent([40; 12], port_2, now));
        now += Duration::from_millis(40);
        assert_eq!(
            slot.note_pong([40; 12], now),
            Some((port_2, Duration::from_millis(40)))
        );
        assert_eq!(
            slot.usable(now),
            Some((port_2, 88)),
            "healthier 40ms/0%-loss ECMP port_2 must replace degraded port_1 without dropping VNI 88"
        );
        let q2 = slot
            .addr_qualities
            .get(&port_2)
            .copied()
            .expect("per-addr_port ProbeQuality recorded for port_2");
        assert_eq!(q2.loss_pct(), 0);
        assert_eq!(q2.ewma_rtt(), Some(Duration::from_millis(40)));
        assert_eq!(slot.usable_quality(now).unwrap().loss_pct(), 0);
    }
}

#[test]
fn dual_stack_single_port_accepts_nat_remapped_refresh_pong_while_multi_port_rejects_sibling_mirror()
{
    let t0 = Instant::now();
    let v4_single: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let v6_single: SocketAddr = "[2001:db8::10]:40000".parse().unwrap();
    let nat_remapped: SocketAddr = "198.51.100.10:55123".parse().unwrap();

    // 1. Dual-stack single-port `[v4:40000, v6:40000]` confirmed on `v4:40000`.
    let mut ds_path = RelayPath::new_at(
        RelayServerEndpoint {
            server_disco: key(31),
            client_disco: [key(1), key(2)],
            lamport_id: 1,
            vni: 901,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![v4_single, v6_single],
        },
        1,
        t0,
    );
    ds_path.note_answered(v4_single);
    assert!(ds_path.note_ping_sent([1; 12], v4_single, t0));
    assert!(
        ds_path
            .note_pong_from([1; 12], v4_single, t0 + Duration::from_millis(25))
            .is_some()
    );

    // Incumbent refresh ping to `v4:40000` answered from unadvertised NAT-remapped `198.51.100.10:55123`
    // MUST be accepted (`R2-2`).
    let t1 = t0 + Duration::from_secs(5);
    assert!(ds_path.note_ping_sent([2; 12], v4_single, t1));
    assert!(
        ds_path.accepts_pong_for_tx(&[2; 12], nat_remapped),
        "NAT-remapped incumbent refresh pong on dual-stack single-port relay must be accepted"
    );
    assert_eq!(
        ds_path.note_pong_from([2; 12], nat_remapped, t1 + Duration::from_millis(25)),
        Some((v4_single, Duration::from_millis(25)))
    );

    // Challenger probe to `v6:40000` answered from `v4:40000` MUST still be rejected.
    assert!(ds_path.note_ping_sent([3; 12], v6_single, t1));
    assert!(
        !ds_path.accepts_pong_for_tx(&[3; 12], v4_single),
        "challenger probe must reject pong arriving from incumbent address"
    );

    // 2. Multi-port `[v4:443, v4:40000]` confirmed on `v4:443`: sibling `recent_alt_disco` mirror
    //    pong arriving from `v4:40000` for an incumbent refresh ping to `v4:443` MUST be rejected!
    let p_443: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let p_40000: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let mut mp_path = RelayPath::new_at(
        RelayServerEndpoint {
            server_disco: key(32),
            client_disco: [key(1), key(2)],
            lamport_id: 1,
            vni: 902,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![p_443, p_40000],
        },
        1,
        t0,
    );
    mp_path.note_answered(p_443);
    assert!(mp_path.note_ping_sent([4; 12], p_443, t0));
    assert!(
        mp_path
            .note_pong_from([4; 12], p_443, t0 + Duration::from_millis(20))
            .is_some()
    );

    assert!(mp_path.note_ping_sent([5; 12], p_443, t1));
    assert!(
        !mp_path.accepts_pong_for_tx(&[5; 12], p_40000),
        "incumbent refresh ping must reject sibling advertised port mirror pong"
    );
    assert!(
        mp_path.accepts_pong_for_tx(&[5; 12], p_443),
        "real incumbent refresh pong on p_443 remains consumable after rejecting sibling mirror"
    );

    // 3. R3-2: Authenticated WireGuard RX arriving from NAT-remapped `198.51.100.10:55123` on a
    //    dual-stack single-port `[v4:40000, v6:40000]` slot confirmed on `v4:40000` MUST record
    //    canonical `server_bound_addr == Some(v4:40000)` (never overwriting with `v4:55123`) so
    //    subsequent NAT-remapped refresh `Pong`s continue disarming `unanswered_relay_tx_since`!
    let peer = key(2);
    let srv_ds = key(33);
    let mut paths = RelayPaths::default();
    assert!(paths.insert_at_for(
        peer,
        peer,
        RelayServerEndpoint {
            server_disco: srv_ds,
            client_disco: [key(1), peer],
            lamport_id: 1,
            vni: 903,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![v4_single, v6_single],
        },
        1,
        true,
        t0,
    ));
    paths.set_confirmed_addrs(peer, srv_ds, [v4_single, v6_single, nat_remapped], 903);
    {
        let slot = paths.get_slot_mut(&peer, &srv_ds, 903).unwrap();
        slot.note_answered(v4_single);
        assert!(slot.note_ping_sent([6; 12], v4_single, t0));
        assert!(
            slot.note_pong_from([6; 12], v4_single, t0 + Duration::from_millis(20))
                .is_some()
        );
        assert_eq!(slot.server_bound_addr, Some(v4_single));
        let t_tx1 = t0 + Duration::from_millis(300);
        assert!(slot.note_relay_tx(t_tx1, false));
    }
    let t_wg_rx = t0 + Duration::from_millis(330);
    assert_eq!(
        paths.note_authenticated_rx_from(&peer, nat_remapped, t_wg_rx),
        (true, true),
        "NAT-remapped WG RX on dual-stack single-port relay must match active target and disarm"
    );
    {
        let slot = paths.get_slot_mut(&peer, &srv_ds, 903).unwrap();
        assert_eq!(
            slot.server_bound_addr,
            Some(v4_single),
            "NAT-remapped WG RX must preserve canonical confirmed server_bound_addr"
        );
        assert!(slot.is_rebind_settled(v4_single));
        assert_eq!(slot.needs_port_rebind(), None);

        // Subsequent outbound TX + NAT-remapped refresh Pong must disarm `unanswered_relay_tx_since`.
        let t_tx2 = t_wg_rx + Duration::from_millis(300);
        assert!(slot.note_relay_tx(t_tx2, false));
        assert!(slot.has_unanswered_relay_tx());
        assert!(slot.note_ping_sent([7; 12], v4_single, t_tx2 + Duration::from_millis(10)));
        assert_eq!(
            slot.note_pong_from([7; 12], nat_remapped, t_tx2 + Duration::from_millis(30)),
            Some((v4_single, Duration::from_millis(20)))
        );
        assert!(
            !slot.has_unanswered_relay_tx(),
            "NAT-remapped refresh Pong must disarm unanswered_relay_tx_since when server_bound_addr stayed canonical"
        );
    }
}

#[test]
fn ecmp_fast_failover_handles_high_rtt_alt_3port_progression_crashed_pool_and_faster_local_port() {
    let peer = key(2);
    let srv = key(41);
    let p1: SocketAddr = "198.51.100.41:443".parse().unwrap();
    let p2: SocketAddr = "198.51.100.41:8443".parse().unwrap();
    let p3: SocketAddr = "198.51.100.41:40000".parse().unwrap();

    // --- (a) 2-port VNI: dead 20 ms `p1` + live 130 ms `p2` (` RTT(p2) > probe_spacing(120ms) `) ---
    {
        let t0 = Instant::now();
        let mut paths = RelayPaths::default();
        assert!(paths.insert_at_for(
            peer,
            peer,
            RelayServerEndpoint {
                server_disco: srv,
                client_disco: [key(1), peer],
                lamport_id: 1,
                vni: 910,
                bind_lifetime: Duration::from_secs(30),
                steady_state_lifetime: Duration::from_secs(300),
                addr_ports: vec![p1, p2],
            },
            1,
            true,
            t0,
        ));
        let slot = paths.get_slot_mut(&peer, &srv, 910).unwrap();
        slot.note_answered(p1);
        // Seed 7 steady-state 20 ms pongs on `p1` so 1 fast-probe loss (`1/8 = 12%` -> score `92 ms`)
        // still scores below `130 ms` `p2` at `t_p2_pong`, exercising Tick 3's `fresh_healthy_ecmp_alt`
        // promotion of `130 ms` `p2`!
        let mut t_seed = t0;
        for i in 0..7u8 {
            assert!(slot.note_ping_sent([100 + i; 12], p1, t_seed));
            t_seed += Duration::from_millis(20);
            assert!(slot.note_pong([100 + i; 12], t_seed).is_some());
        }

        let t_tx = t_seed + Duration::from_millis(200);
        assert!(slot.note_relay_tx(t_tx, false));

        // Tick 1 (`t_tx + 150 ms`): probes `[p1, p2]`.
        let t_tick1 = t_tx + Duration::from_millis(150);
        let b1 = paths.step_all_fast_failover(t_tick1);
        let addrs1: Vec<SocketAddr> = b1.fast_probes.iter().map(|p| p.addr).collect();
        assert_eq!(addrs1, vec![p1, p2]);
        {
            let s = paths.get_slot_mut(&peer, &srv, 910).unwrap();
            assert!(s.note_fast_probe_sent([11; 12], p1, t_tick1));
            assert!(s.note_ping_sent([12; 12], p2, t_tick1));
        }

        // Tick 2 (`t_tick1 + 120 ms` = `t_tx + 270 ms`): `p2`'s `130 ms` pong is STILL in flight
        // (arrives at `t_tx + 280 ms`). Must NOT send a redundant second probe to `p2`!
        let t_tick2 = t_tick1 + Duration::from_millis(120);
        let b2 = paths.step_all_fast_failover(t_tick2);
        let addrs2: Vec<SocketAddr> = b2.fast_probes.iter().map(|p| p.addr).collect();
        assert_eq!(
            addrs2,
            vec![p1],
            "Tick 2 must not emit redundant probe to in-flight challenger p2"
        );
        assert!(
            paths
                .get_slot_mut(&peer, &srv, 910)
                .unwrap()
                .note_fast_probe_sent([13; 12], p1, t_tick2)
        );

        // `p2` answers its Tick 1 probe at `t_tick1 + 130 ms` (`t_tx + 280 ms`).
        let t_p2_pong = t_tick1 + Duration::from_millis(130);
        assert!(
            paths
                .get_slot_mut(&peer, &srv, 910)
                .unwrap()
                .note_pong_from([12; 12], p2, t_p2_pong)
                .is_some()
        );

        // Tick 3 (`t_tick2 + 120 ms` = `t_tx + 390 ms`): `p2` promotes in-place without DERP expiry!
        let t_tick3 = t_tick2 + Duration::from_millis(120);
        let b3 = paths.step_all_fast_failover(t_tick3);
        assert!(b3.any_promoted_port);
        assert!(!b3.any_expired);
        assert_eq!(
            paths.best_usable(&peer, t_tick3).and_then(|s| s.usable(t_tick3)),
            Some((p2, 910))
        );
    }

    // --- (b) 3-port VNI `[dead p1, dead p2, live p3]` advances to `p3` on Tick 2 & promotes `p3` ---
    {
        let t0 = Instant::now();
        let mut paths = RelayPaths::default();
        assert!(paths.insert_at_for(
            peer,
            peer,
            RelayServerEndpoint {
                server_disco: srv,
                client_disco: [key(1), peer],
                lamport_id: 2,
                vni: 911,
                bind_lifetime: Duration::from_secs(30),
                steady_state_lifetime: Duration::from_secs(300),
                addr_ports: vec![p1, p2, p3],
            },
            1,
            true,
            t0,
        ));
        let slot = paths.get_slot_mut(&peer, &srv, 911).unwrap();
        slot.note_answered(p1);
        let mut t_seed = t0;
        for i in 0..7u8 {
            assert!(slot.note_ping_sent([120 + i; 12], p1, t_seed));
            t_seed += Duration::from_millis(25);
            assert!(slot.note_pong([120 + i; 12], t_seed).is_some());
        }

        let t_tx = t_seed + Duration::from_millis(200);
        assert!(slot.note_relay_tx(t_tx, false));

        let t_tick1 = t_tx + Duration::from_millis(150);
        let b1 = paths.step_all_fast_failover(t_tick1);
        let addrs1: Vec<SocketAddr> = b1.fast_probes.iter().map(|p| p.addr).collect();
        assert_eq!(addrs1, vec![p1, p2]);
        {
            let s = paths.get_slot_mut(&peer, &srv, 911).unwrap();
            assert!(s.note_fast_probe_sent([21; 12], p1, t_tick1));
            assert!(s.note_ping_sent([22; 12], p2, t_tick1));
        }

        // Tick 2 (`t_tick1 + 120 ms`): `p2` was already probed and is dead, so Tick 2 MUST advance to `p3`!
        let t_tick2 = t_tick1 + Duration::from_millis(120);
        let b2 = paths.step_all_fast_failover(t_tick2);
        let addrs2: Vec<SocketAddr> = b2.fast_probes.iter().map(|p| p.addr).collect();
        assert_eq!(addrs2, vec![p1, p3], "Tick 2 on 3-port VNI must advance from dead p2 to p3");
        {
            let s = paths.get_slot_mut(&peer, &srv, 911).unwrap();
            assert!(s.note_fast_probe_sent([23; 12], p1, t_tick2));
            assert!(s.note_ping_sent([24; 12], p3, t_tick2));
        }

        // `p3` answers in 90 ms (`90 + 12 > 97`, within hysteresis after 1 loss on `p1`) -> Tick 3 promotes `p3` in-place!
        assert!(
            paths
                .get_slot_mut(&peer, &srv, 911)
                .unwrap()
                .note_pong_from([24; 12], p3, t_tick2 + Duration::from_millis(90))
                .is_some()
        );
        let t_tick3 = t_tick2 + Duration::from_millis(120);
        let b3 = paths.step_all_fast_failover(t_tick3);
        assert!(b3.any_promoted_port);
        assert!(!b3.any_expired);
        assert_eq!(
            paths.best_usable(&peer, t_tick3).and_then(|s| s.usable(t_tick3)),
            Some((p3, 911))
        );
    }

    // --- (c) Crashed 3-port server `[dead p1, dead p2, dead p3]` with pre-crash healthy history ---
    {
        let t0 = Instant::now();
        let p4: SocketAddr = "198.51.100.41:40001".parse().unwrap();
        let mut paths = RelayPaths::default();
        assert!(paths.insert_at_for(
            peer,
            peer,
            RelayServerEndpoint {
                server_disco: srv,
                client_disco: [key(1), peer],
                lamport_id: 3,
                vni: 912,
                bind_lifetime: Duration::from_secs(30),
                steady_state_lifetime: Duration::from_secs(300),
                addr_ports: vec![p1, p2, p3, p4],
            },
            1,
            true,
            t0,
        ));
        let slot = paths.get_slot_mut(&peer, &srv, 912).unwrap();
        slot.note_answered(p1);
        assert!(slot.note_ping_sent([30; 12], p1, t0));
        assert!(slot.note_pong([30; 12], t0 + Duration::from_millis(20)).is_some());
        // Record pre-crash healthy samples on `p3` and unprobed `p4` BEFORE `t_tx` (`at < tx_since`)!
        assert!(slot.note_ping_sent([31; 12], p3, t0 + Duration::from_millis(50)));
        assert!(
            slot.note_pong_from([31; 12], p3, t0 + Duration::from_millis(75))
                .is_some()
        );
        assert!(slot.note_ping_sent([32; 12], p4, t0 + Duration::from_millis(80)));
        assert!(
            slot.note_pong_from([32; 12], p4, t0 + Duration::from_millis(105))
                .is_some()
        );

        let t_tx = t0 + Duration::from_millis(500);
        assert!(slot.note_relay_tx(t_tx, false));

        // Server crashes completely: all probes after `t_tx` go unanswered.
        let t_tick1 = t_tx + Duration::from_millis(150);
        drop(paths.step_all_fast_failover(t_tick1));
        {
            let s = paths.get_slot_mut(&peer, &srv, 912).unwrap();
            assert!(s.note_fast_probe_sent([33; 12], p1, t_tick1));
            assert!(s.note_ping_sent([34; 12], p2, t_tick1));
        }
        let t_tick2 = t_tick1 + Duration::from_millis(120);
        drop(paths.step_all_fast_failover(t_tick2));
        {
            let s = paths.get_slot_mut(&peer, &srv, 912).unwrap();
            assert!(s.note_fast_probe_sent([35; 12], p1, t_tick2));
            assert!(s.note_ping_sent([36; 12], p3, t_tick2));
        }
        let t_tick3 = t_tick2 + Duration::from_millis(120);
        let b3 = paths.step_all_fast_failover(t_tick3);
        assert!(
            !b3.any_promoted_port,
            "crashed server must NEVER promote unprobed p4 or dead p3 from pre-crash history (at < tx_since)"
        );
        assert!(b3.any_expired);
        assert!(paths.best_usable(&peer, t_tick3).is_none());
    }

    // --- (d) Local 30 ms VNI `[dead p1, live 35 ms p2]` beats 150 ms backup Hub B at `probes_sent == 1` ---
    {
        let t0 = Instant::now();
        let srv_backup = key(42);
        let backup_addr: SocketAddr = "198.51.100.42:443".parse().unwrap();
        let mut paths = RelayPaths::default();
        assert!(paths.insert_at_for(
            peer,
            peer,
            RelayServerEndpoint {
                server_disco: srv,
                client_disco: [key(1), peer],
                lamport_id: 4,
                vni: 913,
                bind_lifetime: Duration::from_secs(30),
                steady_state_lifetime: Duration::from_secs(300),
                addr_ports: vec![p1, p2],
            },
            1,
            true,
            t0,
        ));
        assert!(paths.insert_at_for(
            peer,
            peer,
            RelayServerEndpoint {
                server_disco: srv_backup,
                client_disco: [key(1), peer],
                lamport_id: 1,
                vni: 914,
                bind_lifetime: Duration::from_secs(30),
                steady_state_lifetime: Duration::from_secs(300),
                addr_ports: vec![backup_addr],
            },
            2,
            true,
            t0,
        ));
        {
            let s1 = paths.get_slot_mut(&peer, &srv, 913).unwrap();
            s1.note_answered(p1);
            assert!(s1.note_ping_sent([40; 12], p1, t0));
            assert!(s1.note_pong([40; 12], t0 + Duration::from_millis(30)).is_some());
        }
        {
            let s2 = paths.get_slot_mut(&peer, &srv_backup, 914).unwrap();
            s2.note_answered(backup_addr);
            assert!(s2.note_ping_sent([41; 12], backup_addr, t0));
            assert!(
                s2.note_pong([41; 12], t0 + Duration::from_millis(150))
                    .is_some()
            );
        }
        let _ = paths.select_best_usable(&peer, t0 + Duration::from_millis(200));

        let t_tx = t0 + Duration::from_millis(400);
        assert!(
            paths
                .get_slot_mut(&peer, &srv, 913)
                .unwrap()
                .note_relay_tx(t_tx, false)
        );
        let t_tick1 = t_tx + Duration::from_millis(150);
        drop(paths.step_all_fast_failover(t_tick1));
        {
            let s1 = paths.get_slot_mut(&peer, &srv, 913).unwrap();
            assert!(s1.note_fast_probe_sent([42; 12], p1, t_tick1));
            assert!(s1.note_ping_sent([43; 12], p2, t_tick1));
        }
        // `p2` answers at `35 ms` (`< 12 ms` hysteresis vs `30 ms` `p1`, while `150 ms` backup Hub B is usable).
        assert!(
            paths
                .get_slot_mut(&peer, &srv, 913)
                .unwrap()
                .note_pong_from([43; 12], p2, t_tick1 + Duration::from_millis(35))
                .is_some()
        );
        let t_tick2 = t_tick1 + Duration::from_millis(120);
        let b2 = paths.step_all_fast_failover(t_tick2);
        assert!(
            b2.any_promoted_port && !b2.any_expired,
            "local 35ms ECMP port p2 must promote at probes_sent==1 instead of expiring onto 150ms backup hub"
        );
        assert_eq!(
            paths.best_usable(&peer, t_tick2).and_then(|s| s.usable(t_tick2)),
            Some((p2, 913))
        );
    }
}

/// Insert a confirmed (settled) multi-port slot for `peer` on `srv`/`vni`, confirmed on
/// `addr_ports[0]` by a `20 ms` pong at `t0 + 20 ms`. Returns the confirmation instant.
fn insert_confirmed_ecmp_slot(
    paths: &mut RelayPaths,
    peer: DiscoPublicKey,
    srv: DiscoPublicKey,
    vni: u32,
    addr_ports: Vec<SocketAddr>,
    t0: Instant,
) -> Instant {
    let p1 = addr_ports[0];
    assert!(paths.insert_at_for(
        peer,
        peer,
        RelayServerEndpoint {
            server_disco: srv,
            client_disco: [key(1), peer],
            lamport_id: 1,
            vni,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports,
        },
        1,
        true,
        t0,
    ));
    let slot = paths.get_slot_mut(&peer, &srv, vni).unwrap();
    slot.note_answered(p1);
    assert!(slot.note_ping_sent([1u8; 12], p1, t0));
    let t1 = t0 + Duration::from_millis(20);
    assert!(slot.note_pong([1u8; 12], t1).is_some());
    assert!(slot.is_rebind_settled(p1));
    assert_eq!(slot.usable(t1), Some((p1, vni)));
    t1
}

#[test]
fn dm4_in_flight_cap_suppressed_fast_probe_does_not_advance_fast_probes_sent() {
    let peer = key(2);
    let srv = key(43);
    let p1: SocketAddr = "198.51.100.43:443".parse().unwrap();
    let t0 = Instant::now();
    let mut paths = RelayPaths::default();
    let t1 = insert_confirmed_ecmp_slot(&mut paths, peer, srv, 930, vec![p1], t0);

    let t_tx = t1 + Duration::from_millis(200);
    let (suspect_silence, _) = {
        let slot = paths.get_slot_mut(&peer, &srv, 930).unwrap();
        assert!(slot.note_relay_tx(t_tx, false));
        // Saturate the local in-flight table with live, unanswered pings.
        for i in 0..MAX_RELAY_PINGS_IN_FLIGHT {
            let b = u8::try_from(i).unwrap();
            assert!(slot.note_ping_sent([50 + b; 12], p1, t_tx));
        }
        assert!(
            !slot.note_fast_probe_sent([99u8; 12], p1, t_tx),
            "precondition: the in-flight cap must suppress a further probe"
        );
        slot.fast_failover_timings(t_tx)
    };

    // Suspect-silence elapsed: the step wants to emit rapid probe #1, but the sender would
    // suppress it at `MAX_RELAY_PINGS_IN_FLIGHT`, so it must not be counted as sent.
    let t_tick = t_tx + suspect_silence + Duration::from_millis(1);
    let batch = paths.step_all_fast_failover(t_tick);
    assert!(
        batch.any_armed,
        "fast-failover must stay armed while probes are suppressed"
    );
    let slot = paths.get_slot_mut(&peer, &srv, 930).unwrap();
    assert_eq!(
        slot.fast_probes_sent, 0,
        "a fast probe suppressed by the local in-flight cap must not advance fast_probes_sent"
    );
}

#[test]
fn dm7_stale_alt_probe_timeout_after_newer_pong_keeps_consecutive_losses_zero() {
    let peer = key(2);
    let srv = key(44);
    let p1: SocketAddr = "198.51.100.44:443".parse().unwrap();
    let p2: SocketAddr = "198.51.100.44:8443".parse().unwrap();
    let t0 = Instant::now();
    let mut paths = RelayPaths::default();
    let t1 = insert_confirmed_ecmp_slot(&mut paths, peer, srv, 931, vec![p1, p2], t0);
    let slot = paths.get_slot_mut(&peer, &srv, 931).unwrap();

    // Old alt probe A to `p2` is never answered; newer probe B to `p2` is answered.
    let t_a = t1 + Duration::from_millis(100);
    assert!(slot.note_ping_sent([2u8; 12], p2, t_a));
    let t_b = t_a + Duration::from_secs(1);
    assert!(slot.note_ping_sent([3u8; 12], p2, t_b));
    assert!(
        slot.note_pong_from([3u8; 12], p2, t_b + Duration::from_millis(100))
            .is_some()
    );
    assert_eq!(
        slot.usable(t_b + Duration::from_millis(100)),
        Some((p1, 931)),
        "a slower alt pong must not take over the incumbent"
    );
    assert_eq!(
        slot.addr_consecutive_losses.get(&p2).copied().unwrap_or(0),
        0
    );

    // The 5s timeout sweep for stale probe A (sent before `p2`'s latest pong) runs on the next
    // `note_ping_sent`; it must not bump `p2`'s consecutive-loss counter.
    let t_prune = t_a + RELAY_PING_TIMEOUT + Duration::from_millis(10);
    assert!(slot.note_ping_sent([4u8; 12], p1, t_prune));
    assert!(
        !slot.in_flight.contains_key(&[2u8; 12]),
        "stale probe A must have been swept"
    );
    assert_eq!(
        slot.addr_consecutive_losses.get(&p2).copied().unwrap_or(0),
        0,
        "timeout of a probe sent before the port's latest Pong must not count as a consecutive loss"
    );
}

#[test]
fn dm11_rebind_does_not_settle_on_local_send_failures_without_target_pong() {
    let peer = key(2);
    let srv = key(45);
    let p1: SocketAddr = "198.51.100.45:443".parse().unwrap();
    let p2: SocketAddr = "198.51.100.45:8443".parse().unwrap();
    let t0 = Instant::now();
    let mut paths = RelayPaths::default();
    let t1 = insert_confirmed_ecmp_slot(&mut paths, peer, srv, 932, vec![p1, p2], t0);
    let slot = paths.get_slot_mut(&peer, &srv, 932).unwrap();

    // `0x05` for an in-place re-bind onto `p1` arrives and we answer with `0x06`.
    slot.begin_rebind(77, p1);
    slot.note_answered_with_wire(p1, vec![0x06, 0xaa]);
    assert!(!slot.is_rebind_settled(p1));

    // Every local probe send fails (`cancel_ping_on_send_error`) while the spaced `0x06` retries
    // drain. Nothing ever answered from the re-bind target.
    let mut t = t1;
    for i in 0..8u8 {
        t += Duration::from_millis(50);
        if slot.note_fast_probe_sent([30 + i; 12], p1, t) {
            let _ = slot.cancel_ping_on_send_error(&[30 + i; 12], t);
        }
        drop(slot.take_due_rebind_retry(peer, t));
    }
    assert!(
        slot.rebind_cached_answer
            .as_ref()
            .is_none_or(|(_, _, left)| *left == 0),
        "precondition: all 0x06 retries drained"
    );
    assert!(
        !slot.is_rebind_settled(p1),
        "local send failures must not be counted as answers that settle the re-bind"
    );

    // A real Pong from the re-bind target after `0x05` settles it.
    t += Duration::from_millis(50);
    assert!(slot.note_ping_sent([60u8; 12], p1, t));
    assert!(
        slot.note_pong_from([60u8; 12], p1, t + Duration::from_millis(20))
            .is_some()
    );
    assert!(
        slot.is_rebind_settled(p1),
        "a Pong from the re-bind target must settle it"
    );
}

#[test]
fn dm6_timed_out_warm_wake_retries_alternate_ecmp_port_once() {
    let peer = key(2);
    let srv = key(46);
    let p1: SocketAddr = "198.51.100.46:443".parse().unwrap();
    let p2: SocketAddr = "198.51.100.46:8443".parse().unwrap();
    let t0 = Instant::now();
    let mut paths = RelayPaths::default();
    let t1 = insert_confirmed_ecmp_slot(&mut paths, peer, srv, 933, vec![p1, p2], t0);

    // Client trust lapses; the slot is a dormant warm standby. The first wake targets `c.addr`.
    let t_wake = t1 + TRUST_DURATION + Duration::from_secs(1);
    let (due, _) = paths.dormant_slots_for_wake(&peer, t_wake);
    let addrs: Vec<SocketAddr> = due.iter().map(|c| c.addr).collect();
    assert_eq!(addrs, vec![p1]);
    let grace = {
        let slot = paths.get_slot_mut(&peer, &srv, 933).unwrap();
        assert!(slot.note_ping_sent([5u8; 12], p1, t_wake));
        slot.warm_wake_grace()
    };

    // `c.addr` is blackholed: the wake probe exceeds `warm_wake_grace`. The next wake pass must
    // retry once on the sibling ECMP `addr_port` instead of waiting for re-allocation.
    let t_retry = t_wake + grace + Duration::from_millis(10);
    let (due2, _) = paths.dormant_slots_for_wake(&peer, t_retry);
    let addrs2: Vec<SocketAddr> = due2.iter().map(|c| c.addr).collect();
    assert_eq!(
        addrs2,
        vec![p2],
        "timed-out wake on c.addr must retry the alternate ECMP addr_port"
    );
    assert!(
        paths
            .get_slot_mut(&peer, &srv, 933)
            .unwrap()
            .note_ping_sent([6u8; 12], p2, t_retry)
    );

    // One-shot: no further alternate retry for the same timed-out wake.
    let (due3, _) = paths.dormant_slots_for_wake(&peer, t_retry + Duration::from_millis(10));
    assert!(
        due3.is_empty(),
        "alternate-port wake retry must be one-shot"
    );

    // The alternate port answers: the slot is usable again on `p2`.
    let t_pong = t_retry + Duration::from_millis(30);
    assert!(
        paths
            .get_slot_mut(&peer, &srv, 933)
            .unwrap()
            .note_pong_from([6u8; 12], p2, t_pong)
            .is_some()
    );
    assert_eq!(
        paths
            .get_slot_mut(&peer, &srv, 933)
            .unwrap()
            .usable(t_pong)
            .map(|(a, _)| a),
        Some(p2)
    );
}

#[test]
fn dm10_periodic_rebind_retries_skip_inactive_peer_without_consuming_budget() {
    let peer = key(2);
    let srv = key(47);
    let p1: SocketAddr = "198.51.100.47:443".parse().unwrap();
    let p2: SocketAddr = "198.51.100.47:8443".parse().unwrap();
    let t0 = Instant::now();
    let mut paths = RelayPaths::default();
    let t1 = insert_confirmed_ecmp_slot(&mut paths, peer, srv, 934, vec![p1, p2], t0);
    {
        let slot = paths.get_slot_mut(&peer, &srv, 934).unwrap();
        slot.begin_rebind(78, p1);
        slot.note_answered_with_wire(p1, vec![0x06, 0xbb]);
    }
    let left = |paths: &RelayPaths| {
        paths
            .get_slot(&peer, &srv, 934)
            .unwrap()
            .rebind_cached_answer
            .as_ref()
            .map(|(_, _, left)| *left)
    };
    let before = left(&paths);
    assert!(
        before.is_some_and(|l| l > 0),
        "precondition: 0x06 retry budget armed"
    );

    let t = t1 + Duration::from_millis(50);
    let out = paths.take_periodic_rebind_retries(t, |_| false);
    assert!(
        out.is_empty(),
        "inactive peer must not yield rebind retries"
    );
    assert_eq!(
        left(&paths),
        before,
        "inactive peer's periodic tick must not consume the 0x06 retry budget"
    );

    let out = paths.take_periodic_rebind_retries(t, |p| *p == peer);
    assert_eq!(out.len(), 1, "active peer still gets its due 0x06 resend");
    assert_eq!(left(&paths), before.map(|l| l - 1));
}

#[test]
fn rebind_retry_in_probes_sent_zero_respects_probe_spacing_when_pings_full() {
    let peer = key(2);
    let srv = key(48);
    let p1: SocketAddr = "198.51.100.48:443".parse().unwrap();
    let p2: SocketAddr = "198.51.100.48:8443".parse().unwrap();
    let t0 = Instant::now();
    let mut paths = RelayPaths::default();
    let t1 = insert_confirmed_ecmp_slot(&mut paths, peer, srv, 935, vec![p1, p2], t0);

    let t_tx = t1 + Duration::from_millis(200);
    let probe_spacing = {
        let slot = paths.get_slot_mut(&peer, &srv, 935).unwrap();
        slot.begin_rebind(79, p1);
        slot.note_answered_with_wire(p1, vec![0x06, 0xcc]);
        assert!(!slot.is_rebind_settled(p1));
        assert!(slot.note_relay_tx(t_tx, false));
        // Saturate the local in-flight ping table so `has_ping_capacity` is false and
        // `fast_probes_sent` stays 0 across ticks.
        for i in 0..MAX_RELAY_PINGS_IN_FLIGHT {
            let b = u8::try_from(i).unwrap();
            assert!(slot.note_ping_sent([80 + b; 12], p1, t_tx));
        }
        slot.fast_failover_timings(t_tx).1
    };

    let retries_left = |paths: &RelayPaths| {
        paths
            .get_slot(&peer, &srv, 935)
            .unwrap()
            .rebind_cached_answer
            .as_ref()
            .map(|(_, _, left)| *left)
    };
    let initial_left = retries_left(&paths).unwrap();
    assert_eq!(initial_left, failover::MAX_REBIND_ANSWER_RETRIES);

    // First tick once `probe_spacing` has elapsed: consumes 1 rebind retry while `fast_probes_sent`
    // remains 0 due to the full in-flight ping window.
    let t_tick1 = t_tx + probe_spacing + Duration::from_millis(1);
    let b1 = paths.step_all_fast_failover(t_tick1);
    assert!(b1.any_armed);
    assert_eq!(b1.rebind_actions.len(), 1);
    assert_eq!(
        paths.get_slot(&peer, &srv, 935).unwrap().fast_probes_sent,
        0
    );
    assert_eq!(retries_left(&paths), Some(initial_left - 1));

    // Repeated calls before `probe_spacing` elapses must not consume additional rebind retries.
    let t_early = t_tick1 + Duration::from_millis(10);
    let b_early = paths.step_all_fast_failover(t_early);
    assert!(b_early.any_armed);
    assert!(
        b_early.rebind_actions.is_empty(),
        "must not consume rebind retry before probe_spacing elapses"
    );
    assert!(
        b_early.fast_probes.is_empty(),
        "must not emit fast probe before probe_spacing elapses"
    );
    assert_eq!(
        b_early.next_wait,
        Some(probe_spacing - Duration::from_millis(10))
    );
    assert_eq!(
        retries_left(&paths),
        Some(initial_left - 1),
        "retry budget must remain unchanged before probe_spacing elapses"
    );

    // Once `probe_spacing` elapses after `t_tick1`, the next retry is allowed.
    let t_tick2 = t_tick1 + probe_spacing;
    let b2 = paths.step_all_fast_failover(t_tick2);
    assert!(b2.any_armed);
    assert_eq!(b2.rebind_actions.len(), 1);
    assert_eq!(retries_left(&paths), Some(initial_left - 2));
}
