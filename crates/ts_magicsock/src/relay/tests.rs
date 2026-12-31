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
