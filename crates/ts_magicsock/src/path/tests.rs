use super::*;

fn tx(n: u8) -> TxId {
    [n; 12]
}

#[test]
fn pong_confirms_and_trusts_path() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([addr]);

    let now = Instant::now();
    assert_eq!(p.best_addr(now), None, "no path before any pong");

    p.note_ping_sent(tx(1), addr, now);
    let lat = p.note_pong(tx(1), addr, now + Duration::from_millis(10));
    assert_eq!(lat, Some(Duration::from_millis(10)));

    let after = now + Duration::from_millis(11);
    assert_eq!(p.best_addr(after), Some(addr), "pong should confirm path");
}

/// `best_addr_and_latency` returns the confirmed best addr together with its measured RTT, and
/// `None` under exactly the same conditions as `best_addr` (no path yet / trust expired).
#[test]
fn best_addr_and_latency_reports_rtt() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([addr]);

    let now = Instant::now();
    assert_eq!(
        p.best_addr_and_latency(now),
        None,
        "no addr+latency before any pong"
    );

    p.note_ping_sent(tx(1), addr, now);
    p.note_pong(tx(1), addr, now + Duration::from_millis(10));

    let after = now + Duration::from_millis(11);
    assert_eq!(
        p.best_addr_and_latency(after),
        Some((addr, Duration::from_millis(10))),
        "a confirmed path reports its addr and measured RTT"
    );

    // Past the trust window it falls back to None, in lockstep with best_addr.
    let expired = now + TRUST_DURATION + Duration::from_secs(1);
    assert_eq!(p.best_addr(expired), None);
    assert_eq!(
        p.best_addr_and_latency(expired),
        None,
        "expired trust drops addr+latency just like best_addr"
    );
}

/// A port-dependent NAT advertises an unreachable endpoint but sends authenticated pings
/// from a different mapping. Only that source accepts our probes after the peer moves.
#[test]
fn network_move_recovers_via_learned_source_after_trust_expires() {
    let old = "203.0.113.1:41641".parse().unwrap();
    let advertised = "203.0.113.2:41641".parse().unwrap();
    let source = "203.0.113.2:53000".parse().unwrap();
    let mut paths = PeerPaths::default();
    let start = Instant::now();
    paths.add_netmap_candidates([old]);
    paths.note_ping_sent(tx(1), old, start);
    paths.note_pong(tx(1), old, start + Duration::from_millis(2));

    // The peer moves. Its ping reaches us (and our pong reaches it), but only a pong
    // to OUR probe grants outbound trust. Repeated netmaps must keep the learned source.
    paths.add_learned_candidates([source]);
    paths.reconcile_netmap_candidates([old, advertised]);
    let early = start + Duration::from_secs(1);
    assert!(paths.candidates_to_ping(early).contains(&source));
    paths.note_ping_sent(tx(2), source, early);
    paths.note_pong(tx(2), source, early + Duration::from_millis(60));
    assert_eq!(
        paths.best_addr(early + Duration::from_millis(60)),
        Some(old)
    );

    // Neither the dead old mapping nor the STUN mapping accepts packets. The simulated
    // NAT only answers probes addressed to its current ping source. Use virtual time.
    for round in 0..151u8 {
        let now = start + Duration::from_secs(8 + u64::from(round) * 6);
        paths.reconcile_netmap_candidates([old, advertised]);
        let mut answered = false;
        for (index, addr) in paths.candidates_to_ping(now).into_iter().enumerate() {
            let mut id = [round.wrapping_add(3); 12];
            id[11] = index as u8;
            paths.note_ping_sent(id, addr, now);
            if addr == source {
                paths.note_pong(id, source, now + Duration::from_millis(60));
                answered = true;
            }
        }
        assert!(answered, "the learned source must keep being probed");
        assert_eq!(
            paths.best_addr(now + Duration::from_millis(60)),
            Some(source),
            "a fresh slower pong must replace the expired fast path"
        );
    }
}

#[test]
fn fresh_pong_never_resurrects_a_dead_historical_rival() {
    let old = "203.0.113.1:41641".parse().unwrap();
    let current = "203.0.113.2:41641".parse().unwrap();
    let mut paths = PeerPaths::default();
    let start = Instant::now();
    paths.add_netmap_candidates([old, current]);
    paths.note_ping_sent(tx(1), old, start);
    paths.note_pong(tx(1), old, start + Duration::from_millis(10));
    paths.note_ping_sent(tx(2), current, start);
    paths.note_pong(tx(2), current, start + Duration::from_millis(2));
    let later = start + Duration::from_secs(3);
    paths.note_ping_sent(tx(3), current, later);
    paths.note_pong(tx(3), current, later + Duration::from_millis(60));
    assert_eq!(
        paths.best_addr(later + Duration::from_millis(60)),
        Some(current),
        "a pong must only promote the address it confirms"
    );
}

#[test]
fn lowest_latency_path_wins() {
    let mut p = PeerPaths::default();
    let slow: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let fast: SocketAddr = "203.0.113.2:2".parse().unwrap();
    p.add_netmap_candidates([slow, fast]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), slow, now);
    p.note_ping_sent(tx(2), fast, now);
    p.note_pong(tx(1), slow, now + Duration::from_millis(50));
    p.note_pong(tx(2), fast, now + Duration::from_millis(5));

    assert_eq!(p.best_addr(now + Duration::from_millis(51)), Some(fast));
}

#[test]
fn trust_expires_and_falls_back() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([addr]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), addr, now);
    p.note_pong(tx(1), addr, now);

    assert_eq!(p.best_addr(now + Duration::from_secs(1)), Some(addr));
    // Past the trust window the path is dropped — caller must use DERP, not host route.
    assert_eq!(
        p.best_addr(now + TRUST_DURATION + Duration::from_secs(1)),
        None
    );
    assert!(p.needs_refresh(now + TRUST_DURATION + Duration::from_secs(1)));
}

#[test]
fn reconcile_prunes_revoked_netmap_endpoint_and_clears_best() {
    let mut p = PeerPaths::default();
    let revoked: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let kept: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([revoked, kept]);

    let now = Instant::now();
    // Confirm the path that is about to be revoked.
    p.note_ping_sent(tx(1), revoked, now);
    p.note_pong(tx(1), revoked, now + Duration::from_millis(5));
    assert_eq!(
        p.best_addr(now + Duration::from_millis(6)),
        Some(revoked),
        "revoked path should be best before reconcile"
    );

    // Control stops advertising `revoked`.
    let removed = p.reconcile_netmap_candidates([kept]);
    assert_eq!(
        removed,
        vec![revoked],
        "revoked endpoint reported as removed"
    );
    assert_eq!(
        p.best_addr(now + Duration::from_millis(7)),
        None,
        "pruning the best path must fail closed to DERP"
    );
    assert_eq!(
        p.candidate_addrs(),
        vec![kept],
        "only kept endpoint remains"
    );
}

#[test]
fn reconcile_preserves_learned_candidates() {
    let mut p = PeerPaths::default();
    let netmap: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let learned: SocketAddr = "198.51.100.7:55000".parse().unwrap();
    p.add_netmap_candidates([netmap]);
    p.add_learned_candidates([learned]);

    // Control advertises a fresh, disjoint set; the learned path must survive.
    let removed = p.reconcile_netmap_candidates([]);
    assert_eq!(removed, vec![netmap], "only the netmap candidate is pruned");
    assert_eq!(
        p.candidate_addrs(),
        vec![learned],
        "learned candidate survives netmap reconciliation"
    );
}

#[test]
fn unsolicited_pong_is_ignored() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let now = Instant::now();
    // No ping was sent for tx(9): the pong must not confirm anything.
    assert_eq!(p.note_pong(tx(9), addr, now), None);
    assert_eq!(p.best_addr(now), None);
}

/// Regression for `tsr-73g`: an active best path is re-pinged *before* its trust lapses, while
/// `best_addr` is still trusted — so a fresh pong re-confirms it inside the current window and
/// the path never goes dark. The old code only set `needs_refresh` true *after* `trust_until`
/// had already passed, causing a direct↔DERP flap every trust window.
#[test]
fn refresh_fires_before_trust_lapses_while_still_trusted() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([addr]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), addr, now);
    p.note_pong(tx(1), addr, now); // confirmed at `now`, trusted until now + TRUST_DURATION

    // Just inside the refresh lead window (well before expiry): a re-ping is already warranted,
    // yet the path is STILL trusted (best_addr returns it) — the two conditions overlap, which
    // is exactly what prevents the flap.
    let refresh_at = now + TRUST_DURATION - REFRESH_BEFORE_EXPIRY + Duration::from_millis(1);
    assert!(
        p.needs_refresh(refresh_at),
        "re-ping must be warranted before trust lapses"
    );
    assert_eq!(
        p.best_addr(refresh_at),
        Some(addr),
        "path must remain trusted while the proactive re-ping is in flight"
    );

    // Early in the trust window (before the lead): no re-ping yet (don't ping every tick).
    let early = now + Duration::from_millis(100);
    assert!(
        !p.needs_refresh(early),
        "no re-ping early in the trust window"
    );
    assert_eq!(p.best_addr(early), Some(addr));
}

/// Regression for `tsr-v6t`: the `in_flight` map prunes probes older than `PING_TIMEOUT` on each
/// new ping, so it cannot grow unbounded for a peer whose candidates never pong.
#[test]
fn in_flight_prunes_presumed_lost_probes() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();

    let now = Instant::now();
    // A stale probe that will never pong.
    p.note_ping_sent(tx(1), addr, now);
    assert_eq!(p.in_flight_len(), 1);

    // A fresh probe sent past the timeout prunes the stale one (map stays bounded at 1, not 2).
    p.note_ping_sent(tx(2), addr, now + PING_TIMEOUT + Duration::from_millis(1));
    assert_eq!(
        p.in_flight_len(),
        1,
        "a probe older than PING_TIMEOUT must be pruned, not accumulated"
    );

    // The pruned tx_id can no longer confirm a path (treated as unsolicited) — correct, we gave up.
    assert_eq!(
        p.note_pong(tx(1), addr, now + PING_TIMEOUT + Duration::from_millis(2)),
        None,
        "a pong for a pruned probe is unsolicited"
    );
}

/// A pong that echoes a tx_id we have in flight but arrives from a *different* source address
/// than the one we pinged still confirms the **pinged** path — matching Go magicsock, which keys
/// on `sentPing.to`, not the pong source. The anti-spoof binding is the (authenticated) disco
/// seal + single-use tx_id, not a source match; and `best_addr` is the address *we* pinged, never
/// the source. This is exactly the cross-mapping case our hard-NAT `Stun4LocalPort` guess relies
/// on (the peer replies from its real mapped port, not the local port we targeted): the old
/// `to == from` drop forced those peers to DERP. (tsr-ugm)
#[test]
fn pong_from_different_source_confirms_pinged_path() {
    let mut p = PeerPaths::default();
    // We pinged the peer's hard-NAT local-port guess; the pong egresses its real mapped port —
    // same IP, different port (the common `Stun4LocalPort` traversal shape).
    let pinged: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let reply_source: SocketAddr = "203.0.113.1:51820".parse().unwrap();
    p.add_netmap_candidates([pinged]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), pinged, now);

    // A matched tx_id from a different source still measures latency and confirms the path.
    let lat = p.note_pong(tx(1), reply_source, now + Duration::from_millis(5));
    assert_eq!(
        lat,
        Some(Duration::from_millis(5)),
        "matched tx_id must confirm regardless of source"
    );
    assert_eq!(
        p.best_addr(now + Duration::from_millis(6)),
        Some(pinged),
        "best_addr must be the address we PINGED, never the pong's source"
    );
}

/// The tx_id is the single-use anti-replay token: it is consumed on the first matching pong, so a
/// second pong with the same tx_id (a replay) finds no in-flight entry and confirms nothing.
#[test]
fn pong_tx_id_is_single_use() {
    let mut p = PeerPaths::default();
    let pinged: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([pinged]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), pinged, now);

    // First pong confirms.
    assert!(
        p.note_pong(tx(1), pinged, now + Duration::from_millis(5))
            .is_some()
    );
    // Replaying the same tx_id finds no in-flight entry → None (no second confirmation).
    assert_eq!(
        p.note_pong(tx(1), pinged, now + Duration::from_millis(7)),
        None
    );
}

/// Anti-amplification: learned candidates per peer are bounded by
/// `MAX_LEARNED_CANDIDATES_PER_PEER`. Feeding more (as a peer drip-feeding CallMeMaybes over
/// time would) does not grow the set past the cap — each new one evicts a stale one.
#[test]
fn learned_candidates_capped_per_peer() {
    let mut p = PeerPaths::default();
    let over = MAX_LEARNED_CANDIDATES_PER_PEER + 40;
    // Feed in several batches (mimicking repeated CallMeMaybes), each with fresh addresses.
    for i in 0..over {
        let addr: SocketAddr = format!("203.0.113.7:{}", 40000 + i as u16).parse().unwrap();
        p.add_learned_candidates([addr]);
    }
    assert_eq!(
        p.candidate_addrs().len(),
        MAX_LEARNED_CANDIDATES_PER_PEER,
        "learned candidates must be bounded by MAX_LEARNED_CANDIDATES_PER_PEER"
    );
}

/// At the cap, a new learned address evicts the one the peer named least recently, never the
/// confirmed best path and never a netmap candidate, and the eviction is reported so the socket
/// can drop the address's attribution. A source the peer keeps naming is refreshed and kept.
#[test]
fn full_learned_set_evicts_the_least_recently_named() {
    let mut p = PeerPaths::default();
    let t0 = Instant::now();
    let addr = |i: usize| -> SocketAddr { format!("203.0.113.7:{}", 40000 + i).parse().unwrap() };
    for i in 0..MAX_LEARNED_CANDIDATES_PER_PEER {
        p.add_learned_candidates_at([addr(i)], t0 + Duration::from_secs(i as u64));
    }
    let netmap: SocketAddr = "198.51.100.9:3478".parse().unwrap();
    p.add_netmap_candidates([netmap]);

    // addr(0) is the oldest but is the confirmed best; addr(1) was named again just now.
    let now = t0 + Duration::from_secs(100);
    let tx = tx(9);
    p.note_ping_sent(tx, addr(0), now);
    p.note_pong(tx, addr(0), now);
    assert_eq!(p.best_addr(now), Some(addr(0)));
    p.add_learned_candidates_at([addr(1)], now);

    let moved: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    let out = p.add_learned_candidates_at([moved], now);
    assert_eq!(out.accepted, vec![moved]);
    assert_eq!(
        out.evicted,
        vec![addr(2)],
        "the least recently named, non-best learned"
    );

    let cands = p.candidate_addrs();
    assert!(cands.contains(&moved) && cands.contains(&addr(0)) && cands.contains(&addr(1)));
    assert!(
        cands.contains(&netmap),
        "netmap candidates are never evicted"
    );
    assert_eq!(p.learned_candidate_count(), MAX_LEARNED_CANDIDATES_PER_PEER);
    assert_eq!(p.best_addr(now), Some(addr(0)));
}

/// Neither a disco-key change nor the message being added decides eviction order wrongly: the
/// rotation keeps each learned candidate's stamp (Go keeps `lastGotPing`), so the source the
/// peer named just before it rotated outlives older ones, and a message that names more new
/// addresses than there is room for never evicts its own.
#[test]
fn learned_eviction_keeps_recency_across_a_disco_key_change() {
    let mut p = PeerPaths::default();
    let t0 = Instant::now();
    let addr = |i: usize| -> SocketAddr { format!("203.0.113.8:{}", 40000 + i).parse().unwrap() };
    // addr(0) is named last, so it is the freshest despite the lowest address.
    for i in (0..MAX_LEARNED_CANDIDATES_PER_PEER).rev() {
        let at = t0 + Duration::from_secs((MAX_LEARNED_CANDIDATES_PER_PEER - i) as u64);
        p.add_learned_candidates_at([addr(i)], at);
    }
    p.invalidate_disco_path();

    let now = t0 + Duration::from_secs(100);
    let moved: SocketAddr = "198.51.100.8:41641".parse().unwrap();
    let out = p.add_learned_candidates_at([moved], now);
    assert_eq!(
        out.evicted,
        vec![addr(MAX_LEARNED_CANDIDATES_PER_PEER - 1)],
        "the oldest pre-rotation source goes, not the one the peer named just before rotating"
    );
    assert!(p.candidate_addrs().contains(&addr(0)));

    // One message naming new addresses when every tracked one is just as fresh: each is
    // admitted, and none evicts another the same message named (they tie on the stamp and
    // sort lowest, so only the exclusion keeps them).
    p.add_learned_candidates_at(p.candidate_addrs(), now);
    let burst: Vec<SocketAddr> = (0..16)
        .map(|i| format!("198.51.100.9:{}", 50000 + i).parse().unwrap())
        .collect();
    let out = p.add_learned_candidates_at(burst.iter().copied(), now);
    assert_eq!(out.accepted, burst);
    assert_eq!(out.evicted.len(), burst.len());
    assert!(out.evicted.iter().all(|e| !burst.contains(e)));
    let cands = p.candidate_addrs();
    assert!(burst.iter().all(|b| cands.contains(b)));
    assert_eq!(p.learned_candidate_count(), MAX_LEARNED_CANDIDATES_PER_PEER);

    // Protection covers the whole message, not just the addresses before the one being added:
    // `[new, stalest]` must not evict `stalest` for `new` and then re-add it, which would drop
    // its in-flight probe and state.
    let later = now + Duration::from_secs(10);
    let stalest = p.stalest_evictable_learned(&[]).unwrap();
    p.note_ping_sent(tx(7), stalest, later);
    let fresh: SocketAddr = "198.51.100.10:41641".parse().unwrap();
    let out = p.add_learned_candidates_at([fresh, stalest], later);
    assert_eq!(out.accepted, vec![fresh, stalest]);
    assert_eq!(out.evicted.len(), 1);
    assert!(!out.evicted.contains(&stalest) && !out.evicted.contains(&fresh));
    assert_eq!(
        p.note_pong(tx(7), stalest, later + Duration::from_millis(5)),
        Some(Duration::from_millis(5)),
        "the named address kept its in-flight probe"
    );
}

/// The learned cap must NOT block netmap candidates (control-authoritative): even with the
/// learned set full, control's advertised endpoints are still installed. Nor does re-adding an
/// already-tracked learned address count as growth.
#[test]
fn learned_cap_does_not_block_netmap_or_dedup() {
    let mut p = PeerPaths::default();
    // Saturate the learned set.
    for i in 0..MAX_LEARNED_CANDIDATES_PER_PEER {
        let addr: SocketAddr = format!("203.0.113.7:{}", 40000 + i as u16).parse().unwrap();
        p.add_learned_candidates([addr]);
    }
    let learned = p.candidate_addrs().len();
    assert_eq!(learned, MAX_LEARNED_CANDIDATES_PER_PEER);

    // Re-adding an existing learned address is a no-op (no growth, not rejected as "new").
    let existing: SocketAddr = "203.0.113.7:40000".parse().unwrap();
    p.add_learned_candidates([existing]);
    assert_eq!(
        p.candidate_addrs().len(),
        learned,
        "re-add must not grow the set"
    );

    // A NEW netmap candidate is still installed despite the full learned set.
    let netmap_ep: SocketAddr = "198.51.100.9:3478".parse().unwrap();
    p.add_netmap_candidates([netmap_ep]);
    assert!(
        p.candidate_addrs().contains(&netmap_ep),
        "netmap (control-authoritative) candidates must not be capped by the learned limit"
    );
}

/// Hysteresis: once a best path is confirmed and trusted, a *second* confirmed candidate that is
/// only marginally faster (within `better_addr`'s 1-point band) must NOT steal `best` — otherwise
/// RTT jitter flaps the WireGuard send 5-tuple between two near-equal public endpoints. Mirrors
/// Go `betterAddr`.
#[test]
fn near_equal_challenger_does_not_steal_trusted_best() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);

    let now = Instant::now();
    // `a` confirms first at 10ms → becomes the trusted best.
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(10));
    assert_eq!(p.best_addr(now + Duration::from_millis(11)), Some(a));

    // `b` confirms at 9.95ms — faster, but by <1% → must NOT switch (best stays `a`).
    let t1 = now + Duration::from_millis(20);
    p.note_ping_sent(tx(2), b, t1);
    p.note_pong(tx(2), b, t1 + Duration::from_micros(9_950));
    assert_eq!(
        p.best_addr(t1 + Duration::from_millis(10)),
        Some(a),
        "a near-equal challenger must not steal the trusted best"
    );
}

/// The flip side: a challenger that IS decisively faster (clears the band) DOES become the new
/// best, so the hysteresis doesn't pin a genuinely worse path.
#[test]
fn decisively_faster_challenger_takes_best() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);

    let now = Instant::now();
    // `a` confirms first at 50ms → trusted best.
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(50));
    assert_eq!(p.best_addr(now + Duration::from_millis(51)), Some(a));

    // `b` confirms at 10ms — far below the 1% band of 50ms → must switch.
    let t1 = now + Duration::from_millis(60);
    p.note_ping_sent(tx(2), b, t1);
    p.note_pong(tx(2), b, t1 + Duration::from_millis(10));
    assert_eq!(
        p.best_addr(t1 + Duration::from_millis(11)),
        Some(b),
        "a decisively faster challenger must take the best path"
    );
}

/// A pong for the *current* best (no rival) still refreshes trust — the hysteresis branch must
/// not accidentally stop the held path from re-confirming and going dark.
#[test]
fn pong_for_current_best_refreshes_trust() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([a]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(10));

    // Re-ping/re-pong `a` later; trust must extend to the new `now + TRUST_DURATION`.
    let t1 = now + Duration::from_millis(20);
    p.note_ping_sent(tx(2), a, t1);
    p.note_pong(tx(2), a, t1 + Duration::from_millis(10));

    // Just before the SECOND confirmation's trust window closes, the path is still trusted —
    // proving the re-pong refreshed trust (the first window would have closed earlier).
    let near_second_expiry =
        t1 + Duration::from_millis(10) + TRUST_DURATION - Duration::from_millis(1);
    assert_eq!(
        p.best_addr(near_second_expiry),
        Some(a),
        "a re-pong for the current best must refresh its trust window"
    );
}

/// When the current best's trust has EXPIRED, the hysteresis hold does not apply: a faster
/// confirmed candidate is taken immediately (the `now < until` conjunct gates the hold, so an
/// untrusted best never blocks a switch). Selection is still strict-min over confirmed
/// candidates, so the faster `b` wins here regardless.
#[test]
fn expired_best_does_not_block_switch_to_faster_candidate() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(10)); // a best @10ms

    // Let a's trust fully lapse, then b confirms at 5ms (faster than a). Even though the
    // improvement is well past the 1% band, this asserts the EXPIRY path specifically: with a
    // untrusted, the hold branch is skipped entirely (not merely overridden by the band).
    let t1 = now + TRUST_DURATION + Duration::from_secs(1);
    p.note_ping_sent(tx(2), b, t1);
    p.note_pong(tx(2), b, t1 + Duration::from_millis(5));
    assert_eq!(
        p.best_addr(t1 + Duration::from_millis(6)),
        Some(b),
        "a faster candidate must win once the prior best's trust has expired"
    );
}

/// A near-equal *rival's* pong must NOT refresh the held best's trust window — only a pong for
/// the best itself does. This stops a silently-dead best from being kept trusted by a rival that
/// keeps answering within the 1% band. Here `a` is best, then only `b` (a near-equal rival)
/// keeps ponging; `a`'s trust must still expire on schedule.
#[test]
fn rival_pong_does_not_refresh_held_best_trust() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);

    let now = Instant::now();
    // a's pong arrives at `a_confirmed`, so a's trust runs until `a_confirmed + TRUST_DURATION`.
    let a_confirmed = now + Duration::from_millis(10);
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, a_confirmed);

    // A near-equal rival `b` pongs partway through a's window (9.95ms, within the 1% band → hold,
    // and confirmed != current so trust is NOT refreshed).
    let t1 = now + Duration::from_millis(20);
    p.note_ping_sent(tx(2), b, t1);
    p.note_pong(tx(2), b, t1 + Duration::from_micros(9_950));
    assert_eq!(
        p.best_addr(t1 + Duration::from_millis(10)),
        Some(a),
        "near-equal rival must not steal best"
    );

    // a's trust runs until `a_confirmed + TRUST_DURATION`; just AFTER that it must have lapsed —
    // the rival's later pong did not extend it. (If the rival had wrongly refreshed trust, a
    // would still be reported as best here.)
    let just_after_a_expiry = a_confirmed + TRUST_DURATION + Duration::from_millis(1);
    assert_eq!(
        p.best_addr(just_after_a_expiry),
        None,
        "a rival's pong must not extend the held best's trust window"
    );
}

/// Go `betterAddr`'s address-kind bonus: a private (LAN) path beats a public one of similar
/// latency, e.g. the same peer reached through a NAT hairpin; a public path only wins when it is
/// clearly faster (by more than the 20-point private bonus).
#[test]
fn better_addr_prefers_private_over_public_at_similar_latency() {
    let lan: SocketAddr = "192.168.50.76:41644".parse().unwrap();
    let public: SocketAddr = "203.0.113.34:41644".parse().unwrap();
    let ms = Duration::from_millis;
    assert!(better_addr((lan, ms(10)), (public, ms(9))));
    assert!(!better_addr((public, ms(9)), (lan, ms(10))));
    // 30% faster beats the 20-point bonus.
    assert!(better_addr((public, ms(7)), (lan, ms(10))));
    // Loopback beats link-local beats private.
    let lo: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let ll: SocketAddr = "169.254.1.1:1".parse().unwrap();
    assert!(better_addr((lo, ms(10)), (ll, ms(10))));
    assert!(better_addr((ll, ms(10)), (lan, ms(10))));
    // Hysteresis: <= 1% better and no bonus on the other side is not better.
    let p2: SocketAddr = "203.0.113.2:1".parse().unwrap();
    assert!(!better_addr(
        (p2, Duration::from_micros(9_950)),
        (public, ms(10))
    ));
    assert!(better_addr((p2, ms(9)), (public, ms(10))));
}

/// The path selection uses it: a confirmed public hairpin path that is marginally faster does
/// not take over from the LAN path.
#[test]
fn lan_path_stays_best_against_faster_public_hairpin() {
    let mut p = PeerPaths::default();
    let lan: SocketAddr = "192.168.50.76:41644".parse().unwrap();
    let public: SocketAddr = "203.0.113.34:41644".parse().unwrap();
    p.add_netmap_candidates([lan, public]);
    let now = Instant::now();
    p.note_ping_sent(tx(1), lan, now);
    p.note_pong(tx(1), lan, now + Duration::from_millis(2));
    p.note_ping_sent(tx(2), public, now);
    p.note_pong(tx(2), public, now + Duration::from_micros(1_800));
    assert_eq!(p.best_addr(now + Duration::from_millis(3)), Some(lan));
}

/// A LAN path that stops answering must not hold the peer on DERP while a live public path
/// keeps answering. The LAN path wins on its private-address bonus while both answer; once it
/// goes silent and its trust lapses, the public path's next pong takes over (Go promotes the
/// ponging address whenever the best is untrusted). A selection that re-elected the LAN path
/// from its remembered latency and bonus left the peer on DERP here, with the public path
/// answering every ping.
#[test]
fn live_public_path_takes_over_from_a_silent_lan_best() {
    let mut p = PeerPaths::default();
    let lan: SocketAddr = "192.168.50.76:41644".parse().unwrap();
    let public: SocketAddr = "203.0.113.34:41644".parse().unwrap();
    p.add_netmap_candidates([lan, public]);
    let now = Instant::now();
    p.note_ping_sent(tx(1), lan, now);
    p.note_pong(tx(1), lan, now + Duration::from_millis(2));
    p.note_ping_sent(tx(2), public, now);
    p.note_pong(tx(2), public, now + Duration::from_micros(1_800));
    // The LAN path is best here (`lan_path_stays_best_against_faster_public_hairpin`). Not
    // asserted, so the test also holds on a latency-only selection, which picks the public path.

    // The LAN path goes silent. Only the public path answers, past the LAN path's trust window.
    let t1 = now + TRUST_DURATION + Duration::from_secs(1);
    p.note_ping_sent(tx(3), lan, t1);
    p.note_ping_sent(tx(4), public, t1);
    p.note_pong(tx(4), public, t1 + Duration::from_micros(1_800));
    assert_eq!(
        p.best_addr(t1 + Duration::from_millis(3)),
        Some(public),
        "a live public path must take over once the silent LAN best's trust lapses"
    );
}

// ---- cadence gates (tsr-7s3, matching Go magicsock) ----

/// An unconfirmed candidate is pinged at most once per `DISCO_PING_INTERVAL` (5s), not every
/// pinger tick — the discovery floor. The first call pings it; a call < 5s later does not; a
/// call ≥ 5s later does again.
#[test]
fn discovery_floor_throttles_unconfirmed_candidate_to_5s() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([a]);
    let now = Instant::now();

    // First tick: pinged (never pinged before → no floor).
    assert_eq!(p.candidates_to_ping(now), vec![a]);
    p.note_ping_sent(tx(1), a, now);

    // 2s later (next pinger tick): still inside the 5s floor → not pinged.
    assert!(
        p.candidates_to_ping(now + Duration::from_secs(2))
            .is_empty(),
        "unconfirmed candidate must not be re-pinged within DISCO_PING_INTERVAL"
    );

    // 5s later: floor elapsed → pinged again.
    assert_eq!(p.candidates_to_ping(now + Duration::from_secs(5)), vec![a]);
}

/// The confirmed BEST path is EXEMPT from the discovery floor — it is re-pinged whenever a ping
/// cycle runs (the heartbeat refresh), even moments after its confirming ping. This is the
/// load-bearing regression guard: flooring the best would delay its re-ping past the trust
/// window and flap the path to DERP. Removing the best-exemption in `candidates_to_ping` makes
/// this assertion fail (the best would be floored for 5s like any other candidate).
#[test]
fn confirmed_best_is_exempt_from_the_discovery_floor() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([a]);
    let now = Instant::now();

    // Confirm `a` as the (sole, trusted) best at a non-good-enough latency (>5ms) so the
    // good-enough quiet-down does not also apply — we are isolating the floor exemption.
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(50)); // 50ms RTT → best, not good-enough
    assert_eq!(p.best_addr(now + Duration::from_millis(50)), Some(a));

    // Only ~1s after the confirming ping — well inside the 5s discovery floor — the best must
    // STILL be returned for a re-ping (heartbeat), because the best is exempt from the floor.
    let soon = now + Duration::from_secs(1);
    assert_eq!(
        p.candidates_to_ping(soon),
        vec![a],
        "the confirmed best must be re-pinged despite being inside the 5s discovery floor"
    );
}

/// A good-enough best (≤5ms) quiets discovery of the OTHER (already-probed) candidates: once the
/// first full sweep has probed every candidate, a subsequent quiet cycle refreshes only the best.
#[test]
fn good_enough_best_quiets_nonbest_candidates() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);
    let now = Instant::now();

    // Confirm `a` at 3ms (≤ GOOD_ENOUGH_LATENCY) → best + good-enough.
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(3));
    let t = now + Duration::from_millis(3);
    assert_eq!(p.best_addr(t), Some(a));

    // The FIRST cycle is always a full discovery sweep — Go `wantFullPingLocked` returns true
    // while `lastFullPing` is zero, regardless of a good-enough best. (In the live pinger this
    // has long since happened by the time a path is good-enough-confirmed.) It pings both and
    // stamps `last_full_ping`, arming the good-enough quiet-down. Stamp the sends, as the real
    // `send_pings` caller does, so `b` is no longer a never-pinged candidate.
    let t1 = t + Duration::from_millis(1);
    let first = p.candidates_to_ping(t1);
    assert!(
        first.contains(&a) && first.contains(&b),
        "first cycle (lastFullPing zero) is a full sweep, matching Go wantFullPingLocked"
    );
    p.note_ping_sent(tx(2), a, t1);
    p.note_ping_sent(tx(3), b, t1);

    // The NEXT cycle, still inside the upgrade interval, returns ONLY the best (a); the rival b
    // is now quieted by the good-enough best (and has been probed, so the never-pinged
    // exemption does not apply to it).
    let pinged = p.candidates_to_ping(t + Duration::from_secs(1));
    assert_eq!(
        pinged,
        vec![a],
        "good-enough best quiets non-best discovery; only the best is refreshed"
    );
}

/// A good-enough best (≤5ms) is quieted **indefinitely** — matching Go `wantFullPingLocked`,
/// whose good-enough rung returns `false` and short-circuits *before* the upgrade-interval rung.
/// So even long after `UPGRADE_UDP_DIRECT_INTERVAL`, an already-probed rival is NOT re-probed: Go
/// never upgrades away from a ≤5ms path (only a trust lapse or a latency rise re-opens
/// discovery). Asserting the opposite would encode non-Go behavior as if it were parity.
#[test]
fn good_enough_best_is_quieted_indefinitely() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);
    let now = Instant::now();

    // Confirm `a` good-enough (3ms); first cycle full-sweeps both and arms the quiet-down.
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(3));
    let t = now + Duration::from_millis(3);
    let first = p.candidates_to_ping(t);
    assert!(first.contains(&a) && first.contains(&b));
    p.note_ping_sent(tx(2), a, t);
    p.note_ping_sent(tx(3), b, t);

    // Keep `a` trusted across the upgrade interval by re-confirming it (the heartbeat the real
    // pinger performs every PING_INTERVAL). Without this `a`'s trust would lapse and rung 1
    // (no trusted best) would force a full sweep for the wrong reason.
    let late = t + Duration::from_secs(61);
    p.note_ping_sent(tx(4), a, late - Duration::from_millis(3));
    p.note_pong(tx(4), a, late); // still 3ms → good-enough, trust refreshed
    assert_eq!(p.best_addr(late), Some(a));

    // 61s after the only full sweep, with `a` still good-enough: the rival b is STILL quieted —
    // no upgrade re-probe (Go's good-enough rung short-circuited the upgrade rung).
    let pinged = p.candidates_to_ping(late);
    assert_eq!(
        pinged,
        vec![a],
        "a good-enough best is quieted indefinitely; the upgrade interval never fires for it"
    );
}

/// A working-but-MEDIOCRE best (latency > GOOD_ENOUGH_LATENCY) IS re-probed every
/// `UPGRADE_UDP_DIRECT_INTERVAL` — Go `wantFullPingLocked`'s final rung, reached only because the
/// good-enough rung does NOT short-circuit. This is where Go periodically hunts for a better path
/// away from a usable-but-slow direct path.
#[test]
fn mediocre_best_reprobes_candidates_on_upgrade_interval() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);
    let now = Instant::now();

    // Confirm `a` at 50ms (> GOOD_ENOUGH_LATENCY) → best, but NOT good-enough.
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(50));
    let t = now + Duration::from_millis(50);
    let first = p.candidates_to_ping(t);
    assert!(first.contains(&a) && first.contains(&b));
    p.note_ping_sent(tx(2), a, t);
    p.note_ping_sent(tx(3), b, t);

    // Keep `a` trusted (and still mediocre) across the interval via re-confirmation.
    let late = t + Duration::from_secs(61);
    p.note_ping_sent(tx(4), a, late - Duration::from_millis(50));
    p.note_pong(tx(4), a, late); // still 50ms → mediocre, trust refreshed
    assert_eq!(p.best_addr(late), Some(a));

    // 61s after the last full sweep, with a mediocre best: the upgrade is due → b is re-probed
    // alongside the best a.
    let mut pinged = p.candidates_to_ping(late);
    pinged.sort();
    let mut want = vec![a, b];
    want.sort();
    assert_eq!(
        pinged, want,
        "a mediocre best re-probes all candidates after UPGRADE_UDP_DIRECT_INTERVAL"
    );
}

/// A candidate learned DURING the good-enough quiet period (never yet pinged) still gets one
/// prompt probe — mirroring Go pinging a freshly-learned endpoint via the event-driven
/// `CallMeMaybe` `sendDiscoPingsLocked`, rather than starving it until trust lapses. An
/// already-probed rival stays quiet; only the never-pinged newcomer is exempt.
#[test]
fn never_pinged_candidate_probed_promptly_during_quiet() {
    let mut p = PeerPaths::default();
    let a: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let b: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    p.add_netmap_candidates([a, b]);
    let now = Instant::now();

    // Confirm `a` good-enough; first cycle full-sweeps a+b and arms the quiet-down; stamp sends.
    p.note_ping_sent(tx(1), a, now);
    p.note_pong(tx(1), a, now + Duration::from_millis(3));
    let t = now + Duration::from_millis(3);
    let first = p.candidates_to_ping(t);
    assert!(first.contains(&a) && first.contains(&b));
    p.note_ping_sent(tx(2), a, t);
    p.note_ping_sent(tx(3), b, t);

    // A brand-new candidate `c` arrives mid-quiet-period (e.g. a fresh CallMeMaybe address).
    let c: SocketAddr = "203.0.113.3:41641".parse().unwrap();
    p.add_learned_candidates([c]);

    // Next quiet cycle (good-enough a, within the upgrade interval): the already-probed rival b
    // stays quiet, but the never-pinged c is probed promptly alongside the best a.
    let pinged = p.candidates_to_ping(t + Duration::from_secs(1));
    assert!(pinged.contains(&a), "best still refreshed");
    assert!(
        pinged.contains(&c),
        "never-pinged newcomer probed promptly during the good-enough quiet period"
    );
    assert!(
        !pinged.contains(&b),
        "an already-probed rival stays quieted by the good-enough best"
    );
}

/// A disco-key change drops the trust window and resets path discovery, but KEEPS the best
/// address and the candidate set — Go `endpoint.changedActiveDiscoLocked`.
///
/// The positive half: `best_addr` reports no trusted path (so the caller falls back to DERP),
/// and the peer is immediately re-probed — the candidate is returned by `candidates_to_ping`
/// even though it was pinged well inside the `DISCO_PING_INTERVAL` floor, which without the
/// reset would have deferred re-discovery by up to 5s.
#[test]
fn disco_key_change_drops_trust_and_reprobes_now() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([addr]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), addr, now);
    p.note_pong(tx(1), addr, now + Duration::from_millis(10));
    // A second probe still awaiting its pong, to pin that in-flight state is dropped too.
    p.note_ping_sent(tx(2), addr, now + Duration::from_millis(20));
    let t = now + Duration::from_millis(30);
    assert_eq!(
        p.best_addr(t),
        Some(addr),
        "precondition: a trusted direct path"
    );
    assert_eq!(p.in_flight_len(), 1, "precondition: a probe is in flight");

    p.invalidate_disco_path();

    assert_eq!(
        p.best_addr(t),
        None,
        "a pong sealed under the peer's old disco key must no longer be trusted"
    );
    assert_eq!(
        p.best_addr_and_latency(t),
        None,
        "and the reported direct-path RTT goes with it"
    );
    assert_eq!(
        p.in_flight_len(),
        0,
        "a probe sent to the old key must not be able to confirm a path across the rotation"
    );
    assert!(
        p.needs_refresh(t),
        "an untrusted path always wants a re-ping"
    );
    assert_eq!(
        p.candidates_to_ping(t),
        vec![addr],
        "the candidate is re-probed now, not after the DISCO_PING_INTERVAL floor"
    );
}

/// The negative half, which is what gives the change its value: the disco-key change does NOT
/// clear `best` or the candidate set. Upstream keeps `bestAddr` "so that we can still send data
/// while we find a new path"; here the retained address is the one the immediate re-probe
/// targets, and a single fresh pong on it restores the trusted direct path.
#[test]
fn disco_key_change_keeps_the_best_address_and_candidates() {
    let mut p = PeerPaths::default();
    let best: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let other: SocketAddr = "198.51.100.4:41641".parse().unwrap();
    p.add_netmap_candidates([best]);
    p.add_learned_candidates([other]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), best, now);
    p.note_pong(tx(1), best, now + Duration::from_millis(5));
    let t = now + Duration::from_millis(6);
    assert_eq!(
        p.best_addr(t),
        Some(best),
        "precondition: `best` is confirmed"
    );

    p.invalidate_disco_path();

    assert_eq!(
        p.stored_best(),
        Some(best),
        "the best address is kept across a disco-key change (only its trust is dropped)"
    );
    let mut candidates = p.candidate_addrs();
    candidates.sort();
    let mut want = vec![best, other];
    want.sort();
    assert_eq!(
        candidates, want,
        "both control-advertised and learned candidates survive the rotation"
    );

    // One fresh pong under the new key re-confirms the same path: traffic returns to it after a
    // single round trip rather than after a full TRUST_DURATION.
    let reping = t + Duration::from_millis(1);
    p.note_ping_sent(tx(2), best, reping);
    assert_eq!(
        p.note_pong(tx(2), best, reping + Duration::from_millis(5)),
        Some(Duration::from_millis(5))
    );
    assert_eq!(
        p.best_addr(reping + Duration::from_millis(6)),
        Some(best),
        "a pong under the new disco key restores the trusted direct path"
    );
}

/// A pre-rotation latency must not be able to re-trust a path without a fresh pong for it: the
/// disco-key change clears every measurement (asserted directly), and a pong for a *slower*
/// rival then makes that rival the best rather than promoting the remembered (and possibly
/// dead) fast address.
///
/// The selection part is upstream's outcome by upstream's mechanism: `handlePongConnLocked`
/// compares only the address that just ponged with the best and promotes it whenever the best
/// is out of trust (`betterAddr(thisPong, de.bestAddr) || bestUntrusted`), and
/// `changedActiveDiscoLocked` is precisely what puts it out of trust; `recompute_best` does the
/// same, so a remembered latency can never take part. Go keeps its `recentPongs` across
/// `invalidateDiscoPathLocked` and this tree clears them, which only diagnostics can tell
/// apart. What must never happen in either tree is the thing this asserts against: a path
/// trusted again without having answered under the key the peer is using now.
#[test]
fn disco_key_change_forgets_pre_rotation_latencies() {
    let mut p = PeerPaths::default();
    let fast: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let slow: SocketAddr = "198.51.100.4:41641".parse().unwrap();
    p.add_netmap_candidates([fast, slow]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), fast, now);
    p.note_pong(tx(1), fast, now + Duration::from_millis(2));
    assert_eq!(p.best_addr(now + Duration::from_millis(3)), Some(fast));

    p.invalidate_disco_path();
    assert_eq!(
        p.stored_latency(fast),
        None,
        "a disco-key change must clear every pre-rotation latency"
    );
    assert!(
        p.candidate_addrs().contains(&fast),
        "...while the candidate itself stays, to be re-probed under the new key"
    );

    // Only `slow` answers under the new key.
    let t = now + Duration::from_millis(10);
    p.note_ping_sent(tx(2), slow, t);
    p.note_pong(tx(2), slow, t + Duration::from_millis(60));
    assert_eq!(
        p.best_addr(t + Duration::from_millis(61)),
        Some(slow),
        "only a path re-confirmed under the new key may be trusted, even if a stale \
         measurement for another candidate was faster"
    );
}

/// The rebind invalidation is the stricter sibling and must stay that way: a rebind changed the
/// *local* mapping, so the best address is stale as an address and is cleared outright, whereas
/// a disco-key change keeps it.
#[test]
fn rebind_clears_the_best_address_unlike_a_disco_key_change() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    p.add_netmap_candidates([addr]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), addr, now);
    p.note_pong(tx(1), addr, now + Duration::from_millis(5));
    assert_eq!(p.best_addr(now + Duration::from_millis(6)), Some(addr));

    p.invalidate_best();

    assert_eq!(
        p.stored_best(),
        None,
        "a rebind drops the best address itself, not just its trust"
    );
    assert_eq!(
        p.candidate_addrs(),
        vec![addr],
        "but the candidate set survives a rebind too"
    );
}

/// A peer with one confirmed, trusted, good-enough best path, plus the instant at which the
/// caller's `needs_refresh` gate first fires for it — i.e. the tick on which the best-path
/// heartbeat would go out. Shared by the silent-disco tests so each one differs only in the
/// flag and in what arrives.
fn confirmed_best(addr: SocketAddr, t0: Instant) -> (PeerPaths, Instant) {
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([addr]);
    p.note_ping_sent(tx(1), addr, t0);
    p.note_pong(tx(1), addr, t0 + Duration::from_millis(1));
    // `needs_refresh` fires REFRESH_BEFORE_EXPIRY ahead of `trust_until`; one ms past that is
    // the first tick on which the caller would ask for candidates.
    let refresh_at = t0 + TRUST_DURATION - REFRESH_BEFORE_EXPIRY + Duration::from_millis(1);
    (p, refresh_at)
}

/// The suppression half of silent disco, and its control: the *only* difference between the two
/// halves of this test is the flag. Without it the confirmed best is re-pinged on the refresh
/// tick, which is this fork's heartbeat; with it nothing is sent at all. Go
/// `endpoint.heartbeat`'s `if de.heartbeatDisabled { return }`, folded into the one place this
/// tree decides what to ping.
#[test]
fn silent_disco_suppresses_the_best_path_heartbeat() {
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let t0 = Instant::now();

    let (mut heartbeating, refresh_at) = confirmed_best(addr, t0);
    assert!(
        heartbeating.needs_refresh(refresh_at),
        "precondition: the caller's gate is open, so this tick really does reach \
         candidates_to_ping — otherwise the silent half below would be vacuous"
    );
    assert_eq!(
        heartbeating.candidates_to_ping(refresh_at),
        vec![addr],
        "without the attribute the best path is re-pinged on the refresh tick, unfloored"
    );

    let (mut silent, _) = confirmed_best(addr, t0);
    silent.set_heartbeat_disabled(true);
    assert!(
        !silent.needs_refresh(refresh_at),
        "control set silent-disco: the prober's gate stays shut while the path is trusted, \
         so the peer is not even considered on this tick"
    );
    assert!(
        silent.candidates_to_ping(refresh_at).is_empty(),
        "and were it considered anyway, no disco ping is emitted to this peer"
    );

    // Withdrawing the attribute restores the heartbeat on the very next tick — the attribute is
    // live, not start-time, and nothing had to be rediscovered.
    silent.set_heartbeat_disabled(false);
    assert_eq!(
        silent.candidates_to_ping(refresh_at),
        vec![addr],
        "withdrawing the attribute returns the peer to the heartbeat cadence"
    );
}

/// The compensating half, and the reason it is not optional: with the heartbeat suppressed and
/// data flowing, the best path stays trusted — it is NOT demoted to DERP — and still nothing is
/// pinged. Every tick here is past the point at which the unported flag alone would have let
/// `TRUST_DURATION` lapse on a path that is demonstrably alive.
#[test]
fn silent_disco_keeps_the_best_trusted_while_data_flows() {
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let t0 = Instant::now();
    let (mut p, _) = confirmed_best(addr, t0);
    p.set_heartbeat_disabled(true);

    // Data every 2s for 20s — four times the trust window, so a lapse anywhere would show.
    for secs in [2, 4, 6, 8, 10, 12, 14, 16, 18, 20] {
        let now = t0 + Duration::from_secs(secs);
        p.note_recv_activity(addr, now);
        assert_eq!(
            p.best_addr(now),
            Some(addr),
            "at {secs}s the path carrying data must still be the trusted best, not DERP"
        );
        assert!(
            !p.needs_refresh(now),
            "at {secs}s inbound data has refreshed trust, so the caller never even asks for \
             candidates"
        );
        assert!(
            p.candidates_to_ping(now).is_empty(),
            "at {secs}s no disco ping may be emitted to this peer"
        );
    }
}

/// What the compensating arm is compensating for. With the attribute set and NO inbound data
/// the path lapses exactly as it always did and discovery resumes — so the arm above is what
/// holds an active path up, not some incidental side effect of the flag.
#[test]
fn silent_disco_without_inbound_data_still_lets_trust_lapse() {
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let t0 = Instant::now();
    let (mut p, _) = confirmed_best(addr, t0);
    p.set_heartbeat_disabled(true);

    let lapsed = t0 + TRUST_DURATION + Duration::from_secs(1);
    assert_eq!(
        p.best_addr(lapsed),
        None,
        "no data arrived, so nothing refreshed trust and the peer falls back to DERP"
    );
    assert!(
        p.needs_refresh(lapsed),
        "with no trusted path left the prober's gate reopens even under the attribute"
    );
    assert_eq!(
        p.candidates_to_ping(lapsed),
        vec![addr],
        "and discovery still probes the candidate, as it does in Go when trust has lapsed"
    );
}

/// The arm is narrow in both directions, as upstream writes it. Without the attribute inbound
/// data does not extend trust at all (the heartbeat's pong is what does that), and with the
/// attribute only the *best* address counts — a packet from a rival candidate proves nothing
/// about the best.
#[test]
fn note_recv_activity_only_fires_for_the_best_under_the_attribute() {
    let best: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let rival: SocketAddr = "203.0.113.2:41641".parse().unwrap();
    let t0 = Instant::now();
    let lapsed = t0 + TRUST_DURATION + Duration::from_secs(1);
    let data_at = t0 + Duration::from_secs(5);

    // Heartbeat running: data on the best changes nothing.
    let (mut heartbeating, _) = confirmed_best(best, t0);
    heartbeating.note_recv_activity(best, data_at);
    assert_eq!(
        heartbeating.best_addr(lapsed),
        None,
        "with the heartbeat running, trust is extended by pongs and not by data"
    );

    // Attribute set, but the data came from a different candidate.
    let (mut silent, _) = confirmed_best(best, t0);
    silent.add_netmap_candidates([rival]);
    silent.set_heartbeat_disabled(true);
    silent.note_recv_activity(rival, data_at);
    assert_eq!(
        silent.best_addr(lapsed),
        None,
        "data from a non-best candidate must not extend the best path's trust"
    );
}

/// Ported verbatim, including the part that looks like an oversight and is not: Go compares
/// against `de.bestAddr` without consulting the trust window, so data arriving on a best whose
/// trust has *just* lapsed re-trusts it rather than forcing a DERP round trip to rediscover a
/// path that is plainly carrying traffic.
#[test]
fn note_recv_activity_re_trusts_a_best_whose_trust_lapsed() {
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let t0 = Instant::now();
    let (mut p, _) = confirmed_best(addr, t0);
    p.set_heartbeat_disabled(true);

    let lapsed = t0 + TRUST_DURATION + Duration::from_secs(1);
    assert_eq!(p.best_addr(lapsed), None, "precondition: trust has lapsed");

    p.note_recv_activity(addr, lapsed);
    assert_eq!(
        p.best_addr(lapsed),
        Some(addr),
        "a datagram on the stored best re-trusts it for a full TRUST_DURATION"
    );
}

/// Go `endpoint.heartbeat` (`endpoint.go`): while a peer has traffic its best path is re-pinged
/// and never loses trust; once the traffic has been gone for `SESSION_ACTIVE_TIMEOUT` the
/// heartbeat ends, nothing more is pinged, and the path's trust lapses so the peer rides DERP
/// until traffic resumes.
#[test]
fn an_active_peer_keeps_its_direct_path_through_heartbeats_until_it_goes_idle() {
    let addr: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([addr]);

    let t0 = Instant::now();
    let traffic_stops = Duration::from_secs(60);
    let heartbeat_ends = traffic_stops + SESSION_ACTIVE_TIMEOUT;
    let rtt = Duration::from_millis(1);
    let mut next_tx = 0u8;
    let mut last_ping = None;

    // The periodic pinger's 2s ticks, for three minutes.
    for secs in (0..=180).step_by(2) {
        let at = Duration::from_secs(secs);
        let now = t0 + at;
        if at <= traffic_stops {
            p.note_active(now);
        }
        for to in p.pings_due(now) {
            next_tx = next_tx.wrapping_add(1);
            p.note_ping_sent(tx(next_tx), to, now);
            p.note_pong(tx(next_tx), to, now + rtt);
            last_ping = Some(at);
        }

        let trusted = p.best_addr(now + rtt).is_some();
        if at <= heartbeat_ends {
            assert!(
                trusted,
                "an active peer's direct path must stay trusted at {at:?}"
            );
        }
        if at > heartbeat_ends + TRUST_DURATION {
            assert!(
                !trusted,
                "an idle peer's path must not be kept alive by heartbeats at {at:?}"
            );
        }
    }

    let last_ping = last_ping.expect("the active peer was heartbeated");
    assert!(
        last_ping <= heartbeat_ends,
        "the heartbeat must stop {SESSION_ACTIVE_TIMEOUT:?} after the traffic does; last ping \
         at {last_ping:?}"
    );
}

#[test]
fn pong_with_local_ip_records_and_invalidations_clear_it() {
    let mut p = PeerPaths::default();
    let addr_v4: SocketAddr = "203.0.113.1:41641".parse().unwrap();
    let local_v4: core::net::IpAddr = "192.168.10.1".parse().unwrap();
    let mismatched_v6: core::net::IpAddr = "2001:db8::1".parse().unwrap();
    let sender = ts_keys::DiscoPrivateKey::random().public_key();
    p.add_netmap_candidates([addr_v4]);

    let now = Instant::now();
    p.note_ping_sent(tx(1), addr_v4, now);
    assert!(
        p.note_pong_from_with_local_ip(
            tx(1),
            addr_v4,
            Some(local_v4),
            now + Duration::from_millis(5),
            sender,
        )
        .is_some()
    );
    assert_eq!(
        p.best_addr_and_local_ip(now + Duration::from_millis(6)),
        Some((addr_v4, Some(local_v4)))
    );

    // Family mismatch does not overwrite a matching local_ip.
    p.set_candidate_local_ip(addr_v4, Some(mismatched_v6));
    assert_eq!(p.candidate_local_ip(addr_v4), Some(local_v4));

    // invalidate_disco_path resets local_ip alongside measurements.
    p.invalidate_disco_path();
    assert_eq!(p.candidate_local_ip(addr_v4), None);

    // Re-confirm then invalidate_best also clears local_ip.
    p.note_ping_sent(tx(2), addr_v4, now);
    p.note_pong_from_with_local_ip(
        tx(2),
        addr_v4,
        Some(local_v4),
        now + Duration::from_millis(5),
        sender,
    );
    assert_eq!(p.candidate_local_ip(addr_v4), Some(local_v4));
    p.invalidate_best();
    assert_eq!(p.candidate_local_ip(addr_v4), None);
}

#[test]
fn h06_m04_call_me_maybe_and_inbound_ping_promote_to_learned_only_on_pong() {
    let mut p = PeerPaths::default();
    let cmm: SocketAddr = "203.0.113.10:41641".parse().unwrap();
    let inbound: SocketAddr = "203.0.113.20:41641".parse().unwrap();
    let now = Instant::now();

    p.add_call_me_maybe_candidates_at([cmm], now);
    p.add_inbound_ping_candidates_at([inbound], now);
    assert!(!p.has_verified_or_netmap_ip(cmm.ip()));
    assert!(!p.has_verified_or_netmap_candidate(cmm));
    assert!(!p.has_verified_or_netmap_ip(inbound.ip()));
    assert!(!p.has_verified_or_netmap_candidate(inbound));

    p.note_ping_sent(tx(10), cmm, now);
    assert!(
        p.note_pong(tx(10), cmm, now + Duration::from_millis(5))
            .is_some()
    );
    assert!(p.has_verified_or_netmap_ip(cmm.ip()));
    assert!(p.has_verified_or_netmap_candidate(cmm));
    assert!(!p.has_verified_or_netmap_ip(inbound.ip()));

    p.note_ping_sent(tx(11), inbound, now);
    assert!(
        p.note_pong(tx(11), inbound, now + Duration::from_millis(5))
            .is_some()
    );
    assert!(p.has_verified_or_netmap_ip(inbound.ip()));
    assert!(p.has_verified_or_netmap_candidate(inbound));
}

#[test]
fn post_8878c1c_note_ping_sent_tracked_does_not_create_candidate() {
    let mut p = PeerPaths::default();
    let absent: SocketAddr = "203.0.113.77:41641".parse().unwrap();
    let now = Instant::now();
    p.note_ping_sent_tracked(tx(1), absent, now, false);
    assert!(!p.has_candidate(absent));
    assert_eq!(p.learned_candidate_count(), 0);

    let present: SocketAddr = "203.0.113.78:41641".parse().unwrap();
    p.add_netmap_candidates([present]);
    p.note_ping_sent_tracked(tx(2), present, now + Duration::from_millis(5), false);
    assert!(p.has_candidate(present));
    assert_eq!(p.candidates.len(), 1);
    assert_eq!(
        p.candidates[&present].last_ping,
        Some(now + Duration::from_millis(5))
    );
}

#[test]
fn note_pong_source_verified_creates_bounded_learned_candidate() {
    let mut p: PeerPaths = PeerPaths::default();
    let absent: SocketAddr = "203.0.113.79:41641".parse().unwrap();
    let now = Instant::now();
    p.note_ping_sent(tx(1), absent, now);
    assert!(
        p.note_pong(tx(1), absent, now + Duration::from_millis(5))
            .is_some()
    );
    assert!(p.has_candidate(absent));
    let cand = &p.candidates[&absent];
    assert!(cand.source_verified);
    assert_eq!(cand.source, CandidateSource::Learned);
    assert_eq!(p.candidates.len(), 1);

    // A matched tx id from a different source must not materialize the pinged address.
    let other: SocketAddr = "203.0.113.80:41641".parse().unwrap();
    let absent2: SocketAddr = "203.0.113.81:41641".parse().unwrap();
    p.note_ping_sent(tx(2), absent2, now);
    assert!(
        p.note_pong(tx(2), other, now + Duration::from_millis(5))
            .is_some()
    );
    assert!(!p.has_candidate(absent2));
}

#[test]
fn stale_remembered_direct_quality_expires_and_resets_on_next_pong() {
    let mut p = PeerPaths::default();
    let addr: SocketAddr = "203.0.113.90:41641".parse().unwrap();
    p.add_netmap_candidates([addr]);
    let start = Instant::now();
    p.note_ping_sent(tx(1), addr, start);
    p.note_pong(tx(1), addr, start + Duration::from_millis(2_000));
    assert_eq!(
        p.remembered_direct_quality(start + Duration::from_secs(1))
            .and_then(|q| q.ewma_rtt()),
        Some(Duration::from_millis(2_000))
    );

    let stale =
        start + Duration::from_millis(2_000) + REMEMBERED_QUALITY_MAX_AGE + Duration::from_secs(1);
    assert!(
        p.remembered_direct_quality(stale).is_none(),
        "stale remembered quality must not permanently skew relay ranking"
    );

    p.note_ping_sent(tx(2), addr, stale);
    p.note_pong(tx(2), addr, stale + Duration::from_millis(40));
    assert_eq!(
        p.remembered_direct_quality(stale + Duration::from_millis(41))
            .and_then(|q| q.ewma_rtt()),
        Some(Duration::from_millis(40)),
        "a fresh pong after staleness starts a new quality window"
    );
}

#[test]
fn force_ping_sweep_is_bounded_and_rotates() {
    let mut p = PeerPaths::default();
    let addrs: Vec<SocketAddr> = (0..100)
        .map(|i| format!("203.0.113.{}:41641", i + 1).parse().unwrap())
        .collect();
    p.add_netmap_candidates(addrs.clone());
    let best = addrs[50];
    let now = Instant::now();
    p.note_ping_sent(tx(1), best, now);
    p.note_pong(tx(1), best, now + Duration::from_millis(5));

    let first = p.force_ping_sweep(now + Duration::from_secs(1));
    assert!(first.len() <= MAX_FORCE_PING_SWEEP);
    assert!(first.contains(&best), "the confirmed best is always probed");
    for (i, addr) in first.iter().enumerate() {
        p.note_ping_sent(tx(i as u8 + 10), *addr, now + Duration::from_secs(1));
    }
    let second = p.force_ping_sweep(now + Duration::from_secs(2));
    assert!(second.len() <= MAX_FORCE_PING_SWEEP);
    assert!(
        second.iter().any(|a| !first.contains(a)),
        "the next sweep must rotate to candidates skipped by the first"
    );
}

#[test]
fn best_quality_expires_while_silent_disco_trust_is_extended() {
    let addr: SocketAddr = "203.0.113.120:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([addr]);
    p.set_heartbeat_disabled(true);
    let start = Instant::now();
    p.note_ping_sent(tx(1), addr, start);
    p.note_pong(tx(1), addr, start + Duration::from_millis(5));
    assert!(p.best_quality(start + Duration::from_millis(6)).is_some());

    let stale = start + REMEMBERED_QUALITY_MAX_AGE + Duration::from_secs(1);
    p.note_recv_activity(addr, stale);
    assert_eq!(p.best_addr(stale), Some(addr), "data keeps trust alive");
    assert!(
        p.best_quality(stale).is_none(),
        "stale quality must not drive path selection under silent disco"
    );
    let diag = p.direct_candidates_diag(stale);
    assert!(diag[0].effective_score_ms.is_none());
    assert!(!diag[0].is_degraded);
}

#[test]
fn losing_rival_pong_does_not_claim_confirmed_by() {
    let fast: SocketAddr = "203.0.113.130:41641".parse().unwrap();
    let slow: SocketAddr = "203.0.113.131:41641".parse().unwrap();
    let active = ts_keys::DiscoPrivateKey::random().public_key();
    let rival = ts_keys::DiscoPrivateKey::random().public_key();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([fast, slow]);
    let now = Instant::now();
    p.note_ping_sent(tx(1), fast, now);
    p.note_pong_from(tx(1), fast, now + Duration::from_millis(5), active);
    assert_eq!(p.best_addr(now + Duration::from_millis(6)), Some(fast));
    assert_eq!(p.confirmed_by(), Some(active));

    p.note_ping_sent(tx(2), slow, now + Duration::from_millis(10));
    p.note_pong_from(tx(2), slow, now + Duration::from_millis(70), rival);
    assert_eq!(
        p.best_addr(now + Duration::from_millis(71)),
        Some(fast),
        "the slower rival must not replace the trusted best"
    );
    assert_eq!(
        p.confirmed_by(),
        Some(active),
        "confirmed_by must name the key that sealed the best path's pong"
    );
}

#[test]
fn delayed_inactive_key_pong_cannot_clear_fresh_active_confirmation() {
    let active_addr: SocketAddr = "203.0.113.140:41641".parse().unwrap();
    let old_addr: SocketAddr = "203.0.113.141:41641".parse().unwrap();
    let active = ts_keys::DiscoPrivateKey::random().public_key();
    let old = ts_keys::DiscoPrivateKey::random().public_key();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([active_addr, old_addr]);
    p.set_inactive_disco(Some(old));
    let now = Instant::now();

    // Old-key probe leaves first; its answer is delayed.
    p.note_ping_sent(tx(1), old_addr, now);
    // A newer active-key probe confirms the active path while old is still in flight.
    p.note_ping_sent(tx(2), active_addr, now + Duration::from_millis(10));
    p.note_pong_from(tx(2), active_addr, now + Duration::from_millis(20), active);
    let confirmed = p.best_addr(now + Duration::from_millis(21));
    assert_eq!(confirmed, Some(active_addr));

    // The delayed old-key pong arrives after the active confirmation and must be ignored.
    assert!(
        p.note_pong_from(tx(1), old_addr, now + Duration::from_millis(30), old,)
            .is_none()
    );
    assert_eq!(
        p.best_addr(now + Duration::from_millis(31)),
        Some(active_addr)
    );
    assert_eq!(p.confirmed_by(), Some(active));
}

#[test]
fn reconcile_netmap_candidates_respects_netmap_cap() {
    let mut p = PeerPaths::default();
    let wanted: Vec<SocketAddr> = (0..(MAX_NETMAP_CANDIDATES_PER_PEER + 50))
        .map(|i| {
            let a = (i / 250) as u8 + 1;
            let b = (i % 250) as u8 + 1;
            format!("198.51.{a}.{b}")
                .parse::<std::net::Ipv4Addr>()
                .unwrap();
            SocketAddr::from((std::net::Ipv4Addr::new(198, 51, a, b), 41641))
        })
        .collect();
    p.reconcile_netmap_candidates(wanted);
    assert_eq!(p.netmap_candidate_count(), MAX_NETMAP_CANDIDATES_PER_PEER);
    assert_eq!(p.candidates.len(), MAX_NETMAP_CANDIDATES_PER_PEER);
}

#[test]
fn cross_source_pong_does_not_pin_local_ip() {
    let to: SocketAddr = "203.0.113.150:41641".parse().unwrap();
    let from: SocketAddr = "203.0.113.151:41641".parse().unwrap();
    let sender = ts_keys::DiscoPrivateKey::random().public_key();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([to]);
    let now = Instant::now();
    p.note_ping_sent(tx(1), to, now);
    assert!(
        p.note_pong_from_with_local_ip(
            tx(1),
            from,
            Some("192.0.2.10".parse().unwrap()),
            now + Duration::from_millis(5),
            sender,
        )
        .is_some()
    );
    assert_eq!(
        p.candidate_local_ip(to),
        None,
        "a pong from a different source must not pin local_ip onto the pinged candidate"
    );
}

#[test]
fn fast_failover_expires_blackholed_best_subsecond_and_probes_alternates() {
    let primary: SocketAddr = "203.0.113.160:41641".parse().unwrap();
    let alt: SocketAddr = "198.51.100.160:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([primary, alt]);
    let start = Instant::now();

    // Confirm primary with 4 healthy 10ms pongs.
    for i in 0..4u8 {
        let t = start + Duration::from_millis(u64::from(i) * 20);
        p.note_ping_sent(tx(i + 1), primary, t);
        p.note_pong(tx(i + 1), primary, t + Duration::from_millis(10));
    }
    // Mark `alt` as probed >5s earlier so it isn't floored when primary expires, and simulate 6s
    // passing since initial confirmation plus one refresh pong at +5s.
    let refresh_at = start + Duration::from_secs(5);
    p.note_ping_sent(tx(99), alt, start);
    p.note_ping_sent(tx(10), primary, refresh_at);
    p.note_pong(tx(10), primary, refresh_at + Duration::from_millis(10));

    // Within 100ms of the pong, outbound TX does NOT arm fast failover (zero steady-state overhead).
    assert!(!p.note_direct_tx(refresh_at + Duration::from_millis(60)));
    assert_eq!(
        p.step_fast_failover(refresh_at + Duration::from_millis(60)),
        FastFailoverAction::Idle
    );

    // At +160ms after the last inbound RX, outbound TX arms fast failover.
    let t0 = refresh_at + Duration::from_millis(160);
    assert!(p.note_direct_tx(t0));
    assert_eq!(
        p.step_fast_failover(t0 + Duration::from_millis(60)),
        FastFailoverAction::Wait(Duration::from_millis(90))
    );

    // +150ms: rapid probe #1.
    let t1 = t0 + Duration::from_millis(150);
    assert_eq!(
        p.step_fast_failover(t1),
        FastFailoverAction::Probe {
            best: primary,
            next_wait: Duration::from_millis(120),
            became_degraded: false,
        }
    );
    p.note_fast_probe_sent(tx(21), primary, t1);

    // +270ms: probe #1 timed out (1/6 = 16% loss -> became_degraded = true), rapid probe #2 emitted.
    let t2 = t1 + Duration::from_millis(120);
    assert_eq!(
        p.step_fast_failover(t2),
        FastFailoverAction::Probe {
            best: primary,
            next_wait: Duration::from_millis(120),
            became_degraded: true,
        }
    );
    p.note_fast_probe_sent(tx(22), primary, t2);
    assert!(p.best_quality(t2).unwrap().is_degraded());

    // +390ms: probe #2 timed out, rapid probe #3 emitted.
    let t3 = t2 + Duration::from_millis(120);
    assert_eq!(
        p.step_fast_failover(t3),
        FastFailoverAction::Probe {
            best: primary,
            next_wait: Duration::from_millis(120),
            became_degraded: false,
        }
    );
    p.note_fast_probe_sent(tx(23), primary, t3);

    // +510ms: probe #3 timed out -> trust_until cleared immediately and `alt` returned for discovery!
    let t4 = t3 + Duration::from_millis(120);
    match p.step_fast_failover(t4) {
        FastFailoverAction::ExpiredBest { discovery_addrs } => {
            assert!(
                discovery_addrs.contains(&alt),
                "alternate candidate must be probed immediately when primary blackholes"
            );
        }
        other => panic!("expected ExpiredBest at +510ms, got {other:?}"),
    }
    assert_eq!(p.best_addr(t4), None);
    assert!(!p.has_unanswered_direct_tx());

    // Verify 5s prune does NOT double-count losses already attributed by fast failover.
    let losses_at_expiry = p.remembered_direct_quality(t4).unwrap().loss_pct();
    p.prune_expired_pings(t4 + Duration::from_secs(6));
    assert_eq!(
        p.remembered_direct_quality(t4 + Duration::from_secs(6))
            .unwrap()
            .loss_pct(),
        losses_at_expiry,
        "disarmed fast-probe in_flight entries must not double-count loss at PING_TIMEOUT"
    );
}

#[test]
fn fast_failover_high_rtt_scales_timers_and_pong_cancels_without_false_loss() {
    let transoceanic: SocketAddr = "203.0.113.161:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([transoceanic]);
    let start = Instant::now();

    // 180ms RTT link -> suspect_silence = 4*180ms = 720ms, probe_spacing = min(3*180ms, 500ms) = 500ms.
    p.note_ping_sent(tx(1), transoceanic, start);
    p.note_pong(tx(1), transoceanic, start + Duration::from_millis(180));

    let t0 = start + Duration::from_millis(400);
    assert!(p.note_direct_tx(t0));
    assert_eq!(
        p.step_fast_failover(t0 + Duration::from_millis(300)),
        FastFailoverAction::Wait(Duration::from_millis(420)),
        "high-RTT link must wait 4*RTT (720ms) rather than firing at 250ms"
    );

    let t_probe = t0 + Duration::from_millis(720);
    assert_eq!(
        p.step_fast_failover(t_probe),
        FastFailoverAction::Probe {
            best: transoceanic,
            next_wait: Duration::from_millis(500),
            became_degraded: false,
        }
    );
    p.note_fast_probe_sent(tx(2), transoceanic, t_probe);

    // Pong arrives 180ms later (unidirectional sender over high-RTT link): cancels with 0% loss.
    let t_pong = t_probe + Duration::from_millis(180);
    p.note_pong(tx(2), transoceanic, t_pong);
    assert!(!p.has_unanswered_direct_tx());
    assert_eq!(p.step_fast_failover(t_pong), FastFailoverAction::Idle);
    assert_eq!(p.best_quality(t_pong).unwrap().loss_pct(), 0);
    assert_eq!(p.best_addr(t_pong), Some(transoceanic));
}

#[test]
fn fast_failover_stays_inert_when_idle_or_bidirectional_or_silent_disco() {
    let addr: SocketAddr = "203.0.113.162:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([addr]);
    let start = Instant::now();
    p.note_ping_sent(tx(1), addr, start);
    p.note_pong(tx(1), addr, start + Duration::from_millis(8));

    // 1. Idle: never transmits -> Idle forever.
    assert_eq!(
        p.step_fast_failover(start + Duration::from_secs(2)),
        FastFailoverAction::Idle
    );

    // 2. Bidirectional: `note_direct_rx` every 50ms keeps `note_direct_tx` returning `false`.
    let mut t = start + Duration::from_millis(50);
    for _ in 0..20 {
        p.note_direct_rx(t);
        assert!(!p.note_direct_tx(t + Duration::from_millis(30)));
        t += Duration::from_millis(50);
    }

    // 3. Silent-disco: `set_heartbeat_disabled(true)` suppresses fast probes completely.
    p.set_heartbeat_disabled(true);
    assert!(!p.note_direct_tx(t + Duration::from_secs(1)));
    assert_eq!(
        p.step_fast_failover(t + Duration::from_secs(2)),
        FastFailoverAction::Idle
    );
}

#[test]
fn fast_failover_respects_high_rtt_satellite_links_without_false_loss() {
    for rtt_ms in [800u64, 1600u64] {
        let sat: SocketAddr = "203.0.113.199:41641".parse().unwrap();
        let mut p = PeerPaths::default();
        p.add_netmap_candidates([sat]);
        let start = Instant::now();
        let rtt = Duration::from_millis(rtt_ms);

        // Confirm healthy 0%-loss high-RTT satellite link.
        p.note_ping_sent(tx(1), sat, start);
        p.note_pong(tx(1), sat, start + rtt);
        assert_eq!(p.best_quality(start + rtt).unwrap().loss_pct(), 0);

        let t0 = start + rtt + Duration::from_millis(200);
        assert!(p.note_direct_tx(t0));

        // Must NOT fire Probe #1 before `rtt + 100ms` (`suspect_silence >= rtt + 100ms`).
        assert!(
            matches!(
                p.step_fast_failover(t0 + Duration::from_millis(600)),
                FastFailoverAction::Wait(_)
            ),
            "rtt={rtt_ms}ms: must wait at least rtt+100ms before first fast probe"
        );

        let t_p1 = t0 + rtt + Duration::from_millis(100);
        match p.step_fast_failover(t_p1) {
            FastFailoverAction::Probe {
                best,
                next_wait,
                became_degraded,
            } => {
                assert_eq!(best, sat);
                assert!(
                    next_wait >= rtt + Duration::from_millis(100),
                    "rtt={rtt_ms}ms: probe_spacing ({next_wait:?}) must exceed 1*RTT"
                );
                assert!(!became_degraded);
            }
            other => panic!("rtt={rtt_ms}ms: expected Probe #1 at rtt+100ms, got {other:?}"),
        }
        p.note_fast_probe_sent(tx(2), sat, t_p1);

        // While Pong #1 is still physically in flight (`t_p1 + rtt - 50ms`), step_fast_failover
        // must wait without recording fabricated packet loss or expiring trust.
        let mid_flight = t_p1 + rtt - Duration::from_millis(50);
        assert!(
            matches!(p.step_fast_failover(mid_flight), FastFailoverAction::Wait(_)),
            "rtt={rtt_ms}ms: must not time out probe while Pong is still in flight"
        );
        assert_eq!(p.best_quality(mid_flight).unwrap().loss_pct(), 0);
        assert_eq!(p.best_addr(mid_flight), Some(sat));

        // Pong arrives at `t_p1 + rtt`: cancels cleanly with 0% loss and keeps direct path alive.
        let t_pong = t_p1 + rtt;
        p.note_pong(tx(2), sat, t_pong);
        assert!(!p.has_unanswered_direct_tx());
        assert_eq!(p.best_quality(t_pong).unwrap().loss_pct(), 0);
        assert_eq!(p.best_addr(t_pong), Some(sat));
    }
}

#[test]
fn differential_mtu_blackhole_requires_small_pongs_demotes_broken_v6_to_v4_and_recovers() {
    let v6_ep: SocketAddr = "[2001:db8::1]:41641".parse().unwrap();
    let v4_ep: SocketAddr = "203.0.113.10:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([v6_ep, v4_ep]);
    let t0 = Instant::now();

    // 1. Confirm `v6_ep` at 4ms (`<= GOOD_ENOUGH_LATENCY = 5ms` and `+10` IPv6 bonus) and `v4_ep`
    // at 12ms. Without data TX, `mtu_probes_due` must stay empty (`0` idle/control chatter).
    p.note_active(t0);
    let initial = p.pings_due(t0);
    assert_eq!(initial.len(), 2);
    p.note_ping_sent(tx(1), v6_ep, t0);
    p.note_ping_sent(tx(2), v4_ep, t0);
    p.note_pong(tx(1), v6_ep, t0 + Duration::from_millis(4));
    p.note_pong(tx(2), v4_ep, t0 + Duration::from_millis(12));
    assert_eq!(p.best_addr(t0 + Duration::from_millis(20)), Some(v6_ep));
    assert!(
        p.mtu_probes_due(t0 + Duration::from_millis(20)).is_empty(),
        "no padded MTU probes may fire before outbound WireGuard data TX"
    );

    // 2. Total link outage test: send a padded MTU probe WITHOUT a matching small pong `>= sent`.
    // Timeout must NOT falsely flag `mtu_blackhole` when small pings also fail!
    let t1 = t0 + Duration::from_millis(100);
    p.note_data_tx(t1);
    assert_eq!(p.mtu_probes_due(t1), vec![v6_ep]);
    p.note_mtu_probe_sent(tx(10), v6_ep, t1);
    assert!(
        p.mtu_probes_due(t1 + Duration::from_millis(200)).is_empty(),
        "must not overlap a second MTU probe while one is already in flight"
    );
    for round in 0..4u8 {
        let t_out = t1 + Duration::from_secs(2 * u64::from(round + 1));
        p.note_data_tx(t_out);
        p.prune_expired_pings(t_out);
        assert!(
            !p.is_best_mtu_blackholed(t_out),
            "unanswered MTU probe without small-ping differential confirmation must not flag mtu_blackhole"
        );
        // Keep `v6_ep` trusted ONLY before sending the next MTU probe so `sent` has no `small_pong >= sent`.
        if round < 3 {
            p.note_ping_sent(tx(20 + round), v6_ep, t_out - Duration::from_millis(50));
            p.note_pong(
                tx(20 + round),
                v6_ep,
                t_out - Duration::from_millis(46),
            );
            p.note_mtu_probe_sent(tx(30 + round), v6_ep, t_out);
        }
    }

    // 3. True differential MTU blackhole: 3 consecutive rounds where small 124B Ping succeeds
    // (`small_pong >= mtu_sent`) while 1200B padded MTU Ping times out!
    let mut now = t0 + Duration::from_secs(12);
    for round in 0..3u8 {
        p.note_active(now);
        p.note_data_tx(now);
        p.prune_expired_pings(now);
        assert_eq!(p.mtu_probes_due(now), vec![v6_ep]);
        p.note_ping_sent(tx(50 + round), v6_ep, now);
        p.note_mtu_probe_sent(tx(60 + round), v6_ep, now);
        // Small 124B Pong arrives in 4ms; 1200B padded Ping is dropped by broken tunnel MTU!
        p.note_pong(tx(50 + round), v6_ep, now + Duration::from_millis(4));
        now += Duration::from_secs(2);
    }
    p.prune_expired_pings(now);
    assert!(
        p.is_best_mtu_blackholed(now),
        "3 consecutive differential padded timeouts with healthy small pongs must flag mtu_blackhole"
    );
    assert!(p.take_mtu_state_changed());
    assert_eq!(
        p.best_quality(now).unwrap().loss_pct(),
        0,
        "MTU probe timeouts must not pollute small-packet ProbeQuality loss_pct"
    );

    // 4. Even though `v6_ep` has 4ms (`<= GOOD_ENOUGH_LATENCY`), `mtu_blackhole` wakes full
    // candidate discovery so `v4_ep` is probed and immediately supersedes broken-MTU `v6_ep`!
    let due_after_bh = p.candidates_to_ping(now + Duration::from_secs(6));
    assert!(
        due_after_bh.contains(&v4_ep),
        "mtu_blackhole on <=5ms IPv6 best must un-quiet discovery of alternate IPv4 candidate"
    );
    let t_v4 = now + Duration::from_secs(6);
    p.note_ping_sent(tx(70), v4_ep, t_v4);
    p.note_pong(tx(70), v4_ep, t_v4 + Duration::from_millis(12));
    assert_eq!(
        p.best_addr(t_v4 + Duration::from_millis(20)),
        Some(v4_ep),
        "working 12ms IPv4 candidate must supersede MTU-blackholed 4ms IPv6 best"
    );
    assert!(!p.is_best_mtu_blackholed(t_v4 + Duration::from_millis(20)));

    // Confirm `v4_ep` passes its 1200B MTU probe (`mtu_verified = true`).
    let t_v4_mtu = t_v4 + Duration::from_millis(50);
    p.note_data_tx(t_v4_mtu);
    assert_eq!(p.mtu_probes_due(t_v4_mtu), vec![v4_ep]);
    p.note_mtu_probe_sent(tx(71), v4_ep, t_v4_mtu);
    p.note_pong(tx(71), v4_ep, t_v4_mtu + Duration::from_millis(13));
    let diag = p.direct_candidates_diag(t_v4_mtu + Duration::from_millis(20));
    let v4_diag = diag.iter().find(|d| d.addr == v4_ep).unwrap();
    let v6_diag = diag.iter().find(|d| d.addr == v6_ep).unwrap();
    assert!(v4_diag.mtu_verified && !v4_diag.mtu_blackhole);
    assert!(v6_diag.mtu_blackhole && !v6_diag.mtu_verified);

    // 5. After 30s (`MTU_RECOVERY_PROBE_INTERVAL`) while active `v4_ep` keeps refreshing its
    // normal `TRUST_DURATION` heartbeat, background recovery re-probes blackholed `v6_ep`; a
    // SINGLE recovery Pong must NOT prematurely exit `mtu_blackhole` (`[RT-I1]`), while a 2nd
    // consecutive confirming recovery Pong 2s later clears `mtu_blackhole` keeping
    // `mtu_verified == false` so the very next 2s tick immediately re-validates under bulk load!
    let t_hb = t_v4_mtu + Duration::from_secs(25);
    p.note_active(t_hb);
    p.note_ping_sent(tx(75), v4_ep, t_hb);
    p.note_pong(tx(75), v4_ep, t_hb + Duration::from_millis(12));

    let t_rec = t_v4_mtu + Duration::from_secs(31);
    p.note_active(t_rec);
    p.note_data_tx(t_rec);
    let rec_due = p.mtu_probes_due(t_rec);
    assert!(
        rec_due.contains(&v6_ep),
        "blackholed candidate must be re-probed after 30s recovery interval"
    );
    p.note_mtu_probe_sent(tx(80), v6_ep, t_rec);
    p.note_pong(tx(80), v6_ep, t_rec + Duration::from_millis(4));
    assert!(
        !p.take_mtu_state_changed(),
        "1st recovery Pong alone must not exit mtu_blackhole (anti-oscillation hysteresis)"
    );
    assert_eq!(
        p.best_addr(t_rec + Duration::from_millis(10)),
        Some(v4_ep),
        "v4_ep must stay best until 2nd consecutive recovery Pong confirms v6_ep"
    );

    let t_rec2 = t_rec + Duration::from_secs(2);
    p.note_active(t_rec2);
    p.note_data_tx(t_rec2);
    let rec_due2 = p.mtu_probes_due(t_rec2);
    assert!(
        rec_due2.contains(&v6_ep),
        "2nd confirming recovery probe must schedule promptly after 2s"
    );
    p.note_mtu_probe_sent(tx(81), v6_ep, t_rec2);
    p.note_pong(tx(81), v6_ep, t_rec2 + Duration::from_millis(4));
    assert!(p.take_mtu_state_changed());
    assert_eq!(
        p.best_addr(t_rec2 + Duration::from_millis(10)),
        Some(v6_ep),
        "healed 4ms IPv6 candidate must reclaim best after 2nd consecutive 1200B recovery Pong"
    );
    assert!(!p.is_best_mtu_blackholed(t_rec2 + Duration::from_millis(10)));
    let post_heal_v6 = p
        .direct_candidates_diag(t_rec2 + Duration::from_millis(10))
        .into_iter()
        .find(|d| d.addr == v6_ep)
        .unwrap();
    assert!(
        !post_heal_v6.mtu_verified,
        "freshly healed candidate must stay mtu_verified=false so next 2s tick re-validates under bulk traffic"
    );
    let t_verify = t_rec2 + Duration::from_secs(2);
    p.note_data_tx(t_verify);
    assert!(
        p.mtu_probes_due(t_verify).contains(&v6_ep),
        "healed candidate must immediately re-probe 2s later under real bulk load instead of sleeping 15s"
    );
    p.note_mtu_probe_sent(tx(82), v6_ep, t_verify);
    p.note_pong(tx(82), v6_ep, t_verify + Duration::from_millis(4));
    let verified_v6 = p
        .direct_candidates_diag(t_verify + Duration::from_millis(10))
        .into_iter()
        .find(|d| d.addr == v6_ep)
        .unwrap();
    assert!(verified_v6.mtu_verified && !verified_v6.mtu_blackhole);
}

#[test]
fn mtu_blackhole_recovery_refreshes_stale_latency_and_quality_and_backs_off_on_repeated_flaps() {
    let v6_ep: SocketAddr = "[2001:db8::2]:41641".parse().unwrap();
    let v4_ep: SocketAddr = "203.0.113.20:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([v6_ep, v4_ep]);
    let mut now = Instant::now();

    // Confirm `v6_ep` at 4ms and `v4_ep` at 12ms (`v6_ep` wins `best`).
    p.note_active(now);
    p.note_ping_sent(tx(1), v6_ep, now);
    p.note_ping_sent(tx(2), v4_ep, now);
    p.note_pong(tx(1), v6_ep, now + Duration::from_millis(4));
    p.note_pong(tx(2), v4_ep, now + Duration::from_millis(12));
    now += Duration::from_millis(50);

    // Put `v6_ep` into `mtu_blackhole` (episode 1 -> 30s backoff) and promote `v4_ep` (at 4ms so
    // `want_full_ping` is quieted and `v6_ep` receives no small pings for > 60s!).
    for r in 0..3u8 {
        p.note_active(now);
        p.note_data_tx(now);
        p.prune_expired_pings(now);
        p.note_ping_sent(tx(10 + r), v6_ep, now);
        p.note_mtu_probe_sent(tx(20 + r), v6_ep, now);
        p.note_pong(tx(10 + r), v6_ep, now + Duration::from_millis(4));
        now += Duration::from_secs(2);
    }
    p.prune_expired_pings(now);
    assert!(p.is_best_mtu_blackholed(now));
    assert!(p.remembered_direct_mtu_blackholed(now));

    p.note_ping_sent(tx(30), v4_ep, now);
    p.note_pong(tx(30), v4_ep, now + Duration::from_millis(4));
    assert_eq!(p.best_addr(now + Duration::from_millis(10)), Some(v4_ep));
    assert!(
        !p.remembered_direct_mtu_blackholed(now + Duration::from_millis(10)),
        "healthy non-blackholed best must clear remembered_direct_mtu_blackholed"
    );

    // Advance 65s (> REMEMBERED_QUALITY_MAX_AGE = 60s), keeping only `v4_ep` trusted.
    for step in 0..7u8 {
        now += Duration::from_secs(10);
        p.note_active(now);
        p.note_ping_sent(tx(40 + step), v4_ep, now);
        p.note_pong(tx(40 + step), v4_ep, now + Duration::from_millis(12));
    }
    p.note_data_tx(now);
    assert!(p.mtu_probes_due(now).contains(&v6_ep));

    // Partial recovery flap: 1st recovery Pong succeeds at regressed 150ms, 2nd confirming probe
    // times out (`small_ok` via companion small Pong) -> stays `mtu_blackhole` and backs off to 60s!
    p.note_mtu_probe_sent(tx(60), v6_ep, now);
    p.note_pong(tx(60), v6_ep, now + Duration::from_millis(150));
    now += Duration::from_secs(2);
    p.note_active(now);
    p.note_data_tx(now);
    assert!(p.mtu_probes_due(now).contains(&v6_ep));
    p.note_ping_sent(tx(61), v6_ep, now);
    p.note_mtu_probe_sent(tx(62), v6_ep, now);
    p.note_pong(tx(61), v6_ep, now + Duration::from_millis(150));
    now += Duration::from_secs(2);
    p.prune_expired_pings(now);
    let v6_still_bh = p
        .direct_candidates_diag(now)
        .into_iter()
        .find(|d| d.addr == v6_ep)
        .unwrap();
    assert!(v6_still_bh.mtu_blackhole);

    // At +35s (< 60s episode-2 backoff), `v6_ep` must NOT be due for recovery yet!
    let t_35 = now + Duration::from_secs(35);
    p.note_active(t_35);
    p.note_data_tx(t_35);
    assert!(
        !p.mtu_probes_due(t_35).contains(&v6_ep),
        "failed recovery confirmation must double backoff from 30s to 60s"
    );

    // At +61s (>= 60s backoff), `v6_ep` answers 2 consecutive recovery probes at regressed 150ms
    // WITHOUT any recent small Pong (> 60s stale). `v6_ep` must refresh `latency = 150ms` and
    // `quality_at`, so 12ms `v4_ep` stays `best` instead of stale pre-blackhole 4ms winning (`[A-I1]`)!
    now += Duration::from_secs(61);
    p.note_active(now);
    p.note_data_tx(now);
    p.note_ping_sent(tx(70), v4_ep, now);
    p.note_pong(tx(70), v4_ep, now + Duration::from_millis(12));
    assert!(p.mtu_probes_due(now).contains(&v6_ep));
    p.note_mtu_probe_sent(tx(71), v6_ep, now);
    p.note_pong(tx(71), v6_ep, now + Duration::from_millis(150));
    now += Duration::from_secs(2);
    p.note_active(now);
    p.note_data_tx(now);
    p.note_mtu_probe_sent(tx(72), v6_ep, now);
    p.note_pong(tx(72), v6_ep, now + Duration::from_millis(150));
    assert_eq!(
        p.best_addr(now + Duration::from_millis(200)),
        Some(v4_ep),
        "regressed 150ms recovery Pong on v6_ep must NOT beat 12ms v4_ep using stale 4ms RTT"
    );

    // Single-candidate stale `quality_at > 60s` recovery check: `best_quality(now)` must be
    // refreshed (`Some`) immediately on recovery Pong so `select_udp_leg` never sees `None`.
    let mut single = PeerPaths::default();
    single.add_netmap_candidates([v6_ep]);
    let mut ts = Instant::now();
    single.note_active(ts);
    single.note_ping_sent(tx(90), v6_ep, ts);
    single.note_pong(tx(90), v6_ep, ts + Duration::from_millis(5));
    for r in 0..3u8 {
        ts += Duration::from_secs(2);
        single.note_active(ts);
        single.note_data_tx(ts);
        single.prune_expired_pings(ts);
        single.note_ping_sent(tx(91 + r), v6_ep, ts);
        single.note_mtu_probe_sent(tx(95 + r), v6_ep, ts);
        single.note_pong(tx(91 + r), v6_ep, ts + Duration::from_millis(5));
    }
    ts += Duration::from_secs(2);
    single.prune_expired_pings(ts);
    assert!(single.is_best_mtu_blackholed(ts));
    ts += Duration::from_secs(65);
    single.note_active(ts);
    single.note_data_tx(ts);
    single.note_mtu_probe_sent(tx(100), v6_ep, ts);
    single.note_pong(tx(100), v6_ep, ts + Duration::from_millis(9));
    ts += Duration::from_secs(2);
    single.note_active(ts);
    single.note_data_tx(ts);
    single.note_mtu_probe_sent(tx(101), v6_ep, ts);
    single.note_pong(tx(101), v6_ep, ts + Duration::from_millis(9));
    let refreshed_q = single
        .best_quality(ts + Duration::from_millis(20))
        .expect("healed candidate with >60s old small pong must have fresh ProbeQuality");
    assert_eq!(refreshed_q.ewma_rtt(), Some(Duration::from_millis(9)));
}

#[test]
fn high_small_ping_loss_and_idle_gaps_reset_partial_mtu_failures_and_invalidation_clears_all_mtu_state()
 {
    let ep: SocketAddr = "203.0.113.30:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([ep]);
    let mut now = Instant::now();

    // 1. Seed > 25% small-packet loss (2 losses out of 4 small probes = 50% loss > 25% cap).
    p.note_active(now);
    p.note_ping_sent(tx(1), ep, now);
    p.note_pong(tx(1), ep, now + Duration::from_millis(10));
    for loss_round in 0..2u8 {
        now += Duration::from_secs(6);
        p.note_active(now);
        p.note_ping_sent(tx(2 + loss_round), ep, now);
        now += Duration::from_secs(6);
        p.prune_expired_pings(now);
    }
    now += Duration::from_millis(50);
    p.note_active(now);
    p.note_ping_sent(tx(5), ep, now);
    p.note_pong(tx(5), ep, now + Duration::from_millis(10));
    assert!(p.best_quality(now + Duration::from_millis(20)).unwrap().loss_pct() > 25);

    // Even 4 consecutive padded timeouts with contemporary small Pongs must NOT flag `mtu_blackhole`
    // while small-packet loss exceeds 25% (`MTU_DIFFERENTIAL_MAX_SMALL_LOSS_PCT`)!
    for r in 0..4u8 {
        now += Duration::from_secs(2);
        p.note_active(now);
        p.note_data_tx(now);
        p.prune_expired_pings(now);
        // Keep loss > 25% by alternating one lost tracked ping when needed.
        if r % 2 == 1 {
            p.note_ping_sent(tx(10 + r), ep, now - Duration::from_secs(6));
            p.prune_expired_pings(now);
        }
        p.note_ping_sent(tx(20 + r), ep, now);
        p.note_mtu_probe_sent(tx(30 + r), ep, now);
        p.note_pong(tx(20 + r), ep, now + Duration::from_millis(10));
    }
    now += Duration::from_secs(2);
    p.prune_expired_pings(now);
    assert!(
        !p.is_best_mtu_blackholed(now),
        "general packet loss > 25% on small Pings must suppress differential mtu_blackhole"
    );

    // 2. Restore 0% small-packet loss (8 consecutive small Pongs), accumulate 2 partial MTU
    // failures, then idle > 60s (`REMEMBERED_QUALITY_MAX_AGE`). A single post-idle drop must NOT
    // combine with stale partial failures to trigger `mtu_blackhole` on 1 probe!
    for r in 0..8u8 {
        now += Duration::from_millis(100);
        p.note_ping_sent(tx(40 + r), ep, now);
        p.note_pong(tx(40 + r), ep, now + Duration::from_millis(10));
    }
    assert_eq!(p.best_quality(now + Duration::from_millis(20)).unwrap().loss_pct(), 0);
    for r in 0..2u8 {
        now += Duration::from_secs(2);
        p.note_active(now);
        p.note_data_tx(now);
        p.prune_expired_pings(now);
        p.note_ping_sent(tx(60 + r), ep, now);
        p.note_mtu_probe_sent(tx(70 + r), ep, now);
        p.note_pong(tx(60 + r), ep, now + Duration::from_millis(10));
    }
    now += Duration::from_secs(2);
    p.prune_expired_pings(now);
    assert!(!p.is_best_mtu_blackholed(now));

    // Idle > 60s, then wake and drop 1 padded probe -> must stay `!mtu_blackhole`!
    now += Duration::from_secs(65);
    p.note_active(now);
    p.note_data_tx(now);
    p.note_ping_sent(tx(80), ep, now);
    p.note_pong(tx(80), ep, now + Duration::from_millis(10));
    p.note_mtu_probe_sent(tx(81), ep, now);
    p.note_ping_sent(tx(82), ep, now + Duration::from_millis(5));
    p.note_pong(tx(82), ep, now + Duration::from_millis(15));
    now += Duration::from_secs(2);
    p.prune_expired_pings(now);
    assert!(
        !p.is_best_mtu_blackholed(now),
        "idle gap > 60s must decay partial mtu_probe_failures so 1 post-idle drop does not trigger blackhole"
    );

    // 3. Drive to `mtu_blackhole = true`, then verify both `invalidate_best()` and
    // `invalidate_disco_path()` clear all MTU state cleanly.
    for r in 0..2u8 {
        p.note_active(now);
        p.note_data_tx(now);
        p.note_ping_sent(tx(90 + r), ep, now);
        p.note_mtu_probe_sent(tx(95 + r), ep, now);
        p.note_pong(tx(90 + r), ep, now + Duration::from_millis(10));
        now += Duration::from_secs(2);
        p.prune_expired_pings(now);
    }
    assert!(p.is_best_mtu_blackholed(now));
    assert!(p.invalidate_best());
    let d1 = &p.direct_candidates_diag(now)[0];
    assert!(!d1.mtu_blackhole && !d1.mtu_verified);

    // Verify `mtu_verified = true` is also cleared by `invalidate_disco_path()`.
    p.note_active(now);
    p.note_data_tx(now);
    p.note_ping_sent(tx(110), ep, now);
    p.note_pong(tx(110), ep, now + Duration::from_millis(10));
    p.note_mtu_probe_sent(tx(111), ep, now);
    p.note_pong(tx(111), ep, now + Duration::from_millis(10));
    assert!(p.direct_candidates_diag(now + Duration::from_millis(20))[0].mtu_verified);
    p.invalidate_disco_path();
    let d2 = &p.direct_candidates_diag(now + Duration::from_millis(20))[0];
    assert!(!d2.mtu_verified && !d2.mtu_blackhole);
}

#[test]
fn recovery_progress_expires_across_idle_gaps_and_preserves_fresh_small_packet_loss() {
    let ep: SocketAddr = "203.0.113.55:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([ep]);
    let mut now = Instant::now();

    // 1. Exact 25% vs 37% (`2/8` vs `3/8`) differential small-loss boundary (`[A2-M6]`):
    // Seed 4 pongs + 3 losses + 1 fresh pong = 3/8 (37% > 25%) with active `trust_until` -> 3
    // padded timeouts must NOT flag `mtu_blackhole`.
    p.note_active(now);
    for i in 0..4u8 {
        now += Duration::from_millis(20);
        p.note_ping_sent(tx(i), ep, now);
        p.note_pong(tx(i), ep, now + Duration::from_millis(5));
    }
    for i in 0..3u8 {
        now += Duration::from_secs(6);
        p.note_active(now);
        p.note_ping_sent(tx(10 + i), ep, now);
        now += Duration::from_secs(6);
        p.prune_expired_pings(now);
    }
    now += Duration::from_millis(20);
    p.note_ping_sent(tx(4), ep, now);
    p.note_pong(tx(4), ep, now + Duration::from_millis(5));
    assert_eq!(p.best_quality(now + Duration::from_millis(10)).unwrap().loss_pct(), 37);
    for i in 0..3u8 {
        now += Duration::from_secs(2);
        p.note_active(now);
        p.note_data_tx(now);
        p.prune_expired_pings(now);
        if i == 1 {
            // Keep rolling 8-probe window at 3/8 = 37% loss (`> 25%`).
            p.note_ping_sent(tx(15 + i), ep, now - Duration::from_secs(6));
            p.prune_expired_pings(now);
        }
        p.note_ping_sent(tx(20 + i), ep, now);
        p.note_mtu_probe_sent(tx(25 + i), ep, now);
        p.note_pong(tx(20 + i), ep, now + Duration::from_millis(5));
    }
    now += Duration::from_secs(2);
    p.prune_expired_pings(now);
    assert!(
        !p.is_best_mtu_blackholed(now),
        "37% (3/8) small-packet loss must suppress mtu_blackhole"
    );

    // Seed `[P, P, P, L, L, P, P, P]` so the rolling 8-probe window stays at exact `2/8 = 25%`
    // across all 3 consecutive MTU probe expirations -> MUST flag `mtu_blackhole`!
    let mut p25 = PeerPaths::default();
    p25.add_netmap_candidates([ep]);
    let mut t25 = now;
    p25.note_active(t25);
    for i in 0..3u8 {
        t25 += Duration::from_millis(20);
        p25.note_ping_sent(tx(30 + i), ep, t25);
        p25.note_pong(tx(30 + i), ep, t25 + Duration::from_millis(5));
    }
    for i in 0..2u8 {
        t25 += Duration::from_secs(6);
        p25.note_active(t25);
        p25.note_ping_sent(tx(35 + i), ep, t25);
        t25 += Duration::from_secs(6);
        p25.prune_expired_pings(t25);
    }
    for i in 0..3u8 {
        t25 += Duration::from_millis(20);
        p25.note_ping_sent(tx(37 + i), ep, t25);
        p25.note_pong(tx(37 + i), ep, t25 + Duration::from_millis(5));
    }
    assert_eq!(p25.best_quality(t25 + Duration::from_millis(10)).unwrap().loss_pct(), 25);
    for i in 0..3u8 {
        t25 += Duration::from_secs(2);
        p25.note_active(t25);
        p25.note_data_tx(t25);
        p25.prune_expired_pings(t25);
        p25.note_ping_sent(tx(40 + i), ep, t25);
        p25.note_mtu_probe_sent(tx(45 + i), ep, t25);
        p25.note_pong(tx(40 + i), ep, t25 + Duration::from_millis(5));
    }
    assert_eq!(p25.best_quality(t25 + Duration::from_millis(10)).unwrap().loss_pct(), 25);
    t25 += Duration::from_secs(2);
    p25.prune_expired_pings(t25);
    assert!(
        p25.is_best_mtu_blackholed(t25),
        "exact 25% (2/8) small-packet loss must still permit differential mtu_blackhole"
    );

    // 2. `[A2-I1]`: Advance `p25` to episode 3 (`120s` backoff) by failing two recovery confirmations,
    // then record 1 passing recovery Pong (`mtu_recovery_successes = 1`) and go idle for `65s` (> 60s).
    // Waking at `+65s` (< 120s backoff) must NOT bypass the 120s backoff, and at `+125s` a single
    // post-idle recovery Pong must NOT clear `mtu_blackhole` on 1 probe!
    for ep_bump in 0..2u8 {
        let wait_secs = if ep_bump == 0 { 31 } else { 61 };
        t25 += Duration::from_secs(wait_secs);
        p25.note_active(t25);
        p25.note_data_tx(t25);
        p25.note_ping_sent(tx(120 + ep_bump), ep, t25);
        p25.note_pong(tx(120 + ep_bump), ep, t25 + Duration::from_millis(5));
        assert_eq!(p25.mtu_probes_due(t25), vec![ep]);
        p25.note_mtu_probe_sent(tx(130 + ep_bump), ep, t25);
        p25.note_pong(tx(130 + ep_bump), ep, t25 + Duration::from_millis(5));
        t25 += Duration::from_secs(2);
        p25.note_active(t25);
        p25.note_data_tx(t25);
        p25.note_mtu_probe_sent(tx(140 + ep_bump), ep, t25);
        t25 += Duration::from_secs(2);
        p25.prune_expired_pings(t25);
    }
    // Episode 3 (`120s` backoff): wait 121s, get 1st recovery Pong (`mtu_recovery_successes = 1`),
    // then go idle for `65s` (`> 60s`, `< 120s`)!
    t25 += Duration::from_secs(121);
    p25.note_active(t25);
    p25.note_data_tx(t25);
    p25.note_ping_sent(tx(150), ep, t25);
    p25.note_pong(tx(150), ep, t25 + Duration::from_millis(5));
    assert_eq!(p25.mtu_probes_due(t25), vec![ep]);
    p25.note_mtu_probe_sent(tx(151), ep, t25);
    p25.note_pong(tx(151), ep, t25 + Duration::from_millis(5));

    // Idle 65s (> 60s): `mtu_recovery_successes` has expired, AND `65s < 120s` episode-3 backoff!
    let t_idle_wake = t25 + Duration::from_secs(65);
    p25.note_active(t_idle_wake);
    p25.note_data_tx(t_idle_wake);
    p25.note_ping_sent(tx(152), ep, t_idle_wake);
    p25.note_pong(tx(152), ep, t_idle_wake + Duration::from_millis(5));
    assert!(
        p25.mtu_probes_due(t_idle_wake).is_empty(),
        "expired mtu_recovery_successes after >60s idle gap must not bypass 120s episode-3 backoff"
    );

    // At +125s (>= 120s backoff), 1st fresh post-idle recovery Pong must NOT exit `mtu_blackhole` alone!
    let t_after_125 = t25 + Duration::from_secs(125);
    p25.note_active(t_after_125);
    p25.note_data_tx(t_after_125);
    p25.note_ping_sent(tx(153), ep, t_after_125);
    p25.note_pong(tx(153), ep, t_after_125 + Duration::from_millis(5));
    assert_eq!(p25.mtu_probes_due(t_after_125), vec![ep]);
    p25.note_mtu_probe_sent(tx(154), ep, t_after_125);
    p25.note_pong(tx(154), ep, t_after_125 + Duration::from_millis(5));
    assert!(
        p25.is_best_mtu_blackholed(t_after_125 + Duration::from_millis(20)),
        "single post-idle recovery Pong must not combine with pre-idle progress to clear mtu_blackhole"
    );

    // 3. `[A2-I3]`: Inject fresh 40% small-packet loss (2 fresh losses out of 5 probes -> >= 37% loss)
    // right before the 2nd confirming recovery Pong lands; clearing `mtu_blackhole` must preserve
    // the fresh small-packet loss bits instead of resetting `loss_pct()` to 0%!
    for l in 0..2u8 {
        let tl = t_after_125 + Duration::from_millis(100 * u64::from(l + 1));
        p25.note_ping_sent(tx(160 + l), ep, tl - Duration::from_secs(6));
        p25.prune_expired_pings(tl);
    }
    let loss_before_heal = p25
        .best_quality(t_after_125 + Duration::from_millis(300))
        .unwrap()
        .loss_pct();
    assert!(loss_before_heal >= 25, "expected elevated small-packet loss, got {loss_before_heal}%");

    let t_confirm = t_after_125 + Duration::from_secs(2);
    p25.note_active(t_confirm);
    p25.note_data_tx(t_confirm);
    assert_eq!(p25.mtu_probes_due(t_confirm), vec![ep]);
    p25.note_mtu_probe_sent(tx(170), ep, t_confirm);
    p25.note_pong(tx(170), ep, t_confirm + Duration::from_millis(18));
    assert!(!p25.is_best_mtu_blackholed(t_confirm + Duration::from_millis(30)));
    let healed_q = p25
        .best_quality(t_confirm + Duration::from_millis(30))
        .unwrap();
    assert_eq!(
        healed_q.loss_pct(),
        loss_before_heal,
        "healing mtu_blackhole while quality_at is fresh must NOT wipe small-packet loss history"
    );
    assert!(healed_q.is_degraded());
}

#[test]
fn same_tick_best_cancel_preserves_peer_recovery_throttle_and_silent_disco_cleans_inflight() {
    let v4_best: SocketAddr = "203.0.113.60:41641".parse().unwrap();
    let v6_a: SocketAddr = "[2001:db8::61]:41641".parse().unwrap();
    let v6_b: SocketAddr = "[2001:db8::62]:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([v4_best, v6_a, v6_b]);
    let mut now = Instant::now();

    // Put both `v6_a` and `v6_b` into `mtu_blackhole = true`, then promote healthy `v4_best`.
    for (idx, ep) in [v6_a, v6_b].into_iter().enumerate() {
        for r in 0..3u8 {
            now += Duration::from_secs(2);
            p.note_active(now);
            p.note_data_tx(now);
            p.prune_expired_pings(now);
            let base = (idx as u8) * 20 + r;
            p.note_ping_sent(tx(base), ep, now);
            p.note_mtu_probe_sent(tx(base + 10), ep, now);
            p.note_pong(tx(base), ep, now + Duration::from_millis(4));
        }
        now += Duration::from_secs(2);
        p.prune_expired_pings(now);
        // Let trust on `ep` expire so the next candidate promotes cleanly.
        now += Duration::from_secs(16);
    }

    // Confirm `v4_best` (unverified MTU, `!mtu_blackhole`) after > 30s so on `now` BOTH `v4_best`
    // and `v6_a` are due in `mtu_probes_due(now)`.
    now += Duration::from_secs(31);
    p.note_active(now);
    p.note_data_tx(now);
    p.note_ping_sent(tx(90), v4_best, now);
    p.note_pong(tx(90), v4_best, now + Duration::from_millis(10));
    let tick = now + Duration::from_millis(20);
    p.note_data_tx(tick);
    let due = p.mtu_probes_due(tick);
    assert_eq!(due, vec![v4_best, v6_a]);

    // Stamp both `tx_v4` (non-blackholed `best`) and `tx_v6a` (demoted recovery) at `tick`, then
    // cancel `tx_v4` (simulating transient local send error on `v4_best` while `tx_v6a` succeeded).
    // Peer-level `30s` recovery throttle stamped by `tx_v6a` MUST remain intact so `v6_b` is NOT
    // prematurely probed 2s later (`[A3-I1]`)!
    p.note_mtu_probe_sent(tx(91), v4_best, tick);
    p.note_mtu_probe_sent(tx(92), v6_a, tick);
    p.cancel_inflight_ping(&tx(91), false);

    let next_tick = tick + Duration::from_secs(2);
    p.note_active(next_tick);
    p.note_data_tx(next_tick);
    let next_due = p.mtu_probes_due(next_tick);
    assert!(
        !next_due.contains(&v6_b),
        "cancelling non-recovery best probe must not clobber peer-level 30s recovery throttle set by v6_a"
    );

    // Conversely, if `tx_v6a` itself failed locally with a non-`EMSGSIZE` error (`ENETUNREACH`,
    // `keep_blackholed_cand_stamp = true`), peer-level throttle rolls back while `v6_a` keeps its
    // 30s cooldown so sibling `v6_b` rotates onto the next tick instead of being starved (`[RT3-M2]`)!
    p.cancel_inflight_ping(&tx(92), true);
    let rotated_due = p.mtu_probes_due(next_tick);
    assert!(
        rotated_due.contains(&v6_b) && !rotated_due.contains(&v6_a),
        "local ENETUNREACH on v6_a must rotate fairly to sibling blackholed candidate v6_b"
    );

    // `[I-1]`: Even when `v6_b` has ALREADY received its 1st recovery Pong (`mtu_recovery_successes = 1`),
    // if confirming probe #2 hits a local non-`EMSGSIZE` error (`cancel_inflight_ping(..., true)`),
    // `v6_b` MUST drop back to its `30s..=300s` cooldown (NOT loop every `2s`!) and let `v6_a`
    // take its turn once `v6_a`'s 30s interval elapses!
    p.note_mtu_probe_sent(tx(94), v6_b, next_tick);
    p.note_pong(tx(94), v6_b, next_tick + Duration::from_millis(5));
    let confirm_tick = next_tick + Duration::from_secs(2);
    p.note_active(confirm_tick);
    p.note_data_tx(confirm_tick);
    assert!(p.mtu_probes_due(confirm_tick).contains(&v6_b));
    p.note_mtu_probe_sent(tx(95), v6_b, confirm_tick);
    p.cancel_inflight_ping(&tx(95), true);

    let after_err_2s = confirm_tick + Duration::from_secs(2);
    p.note_active(after_err_2s);
    p.note_data_tx(after_err_2s);
    assert!(
        !p.mtu_probes_due(after_err_2s).contains(&v6_b),
        "local ENETUNREACH on confirming recovery probe #2 must reset recovery progress and back off 30s instead of looping every 2s"
    );
    let after_31s = confirm_tick + Duration::from_secs(29);
    p.note_active(after_31s);
    p.note_data_tx(after_31s);
    p.note_ping_sent(tx(96), v4_best, after_31s);
    p.note_pong(tx(96), v4_best, after_31s + Duration::from_millis(10));
    let sib_due = p.mtu_probes_due(after_31s);
    assert!(
        sib_due.contains(&v6_a) && !sib_due.contains(&v6_b),
        "sibling v6_a (older last_mtu_probe_at) must not be starved by v6_b after v6_b's confirming probe hit ENETUNREACH"
    );

    // Non-vacuous `set_heartbeat_disabled(true)` verification (`[A4-M3]`): ensure `tx(97)` is
    // actually removed from `in_flight` (`note_pong` returns `None` after re-enabling heartbeat).
    p.note_mtu_probe_sent(tx(97), v4_best, after_31s);
    p.set_heartbeat_disabled(true);
    p.set_heartbeat_disabled(false);
    assert!(
        p.note_pong(tx(97), v4_best, after_31s + Duration::from_millis(5))
            .is_none(),
        "set_heartbeat_disabled(true) must purge in-flight MTU probes"
    );
}

#[test]
fn prune_expired_pings_evaluates_small_ping_losses_before_mtu_probes_deterministically() {
    let ep: SocketAddr = "203.0.113.77:41641".parse().unwrap();
    // Run across 24 distinct `(small_tx, mtu_tx)` pairs so HashMap SipHash bucket ordering visits
    // both `small_before_mtu` and `mtu_before_small` if `prune_expired_pings` were single-pass.
    for seed in 0..24u8 {
        let mut p = PeerPaths::default();
        p.add_netmap_candidates([ep]);
        let mut t = Instant::now();
        p.note_active(t);

        // Seed `[L, L, P, P, P, P, P, P]` (`2/8 = 25%` loss) so 1 more expired small ping shifts
        // `loss_pct()` to `3/8 = 37% > 25%`.
        p.note_ping_sent(tx(1), ep, t);
        p.note_pong(tx(1), ep, t + Duration::from_millis(5));
        for l in 0..2u8 {
            t += Duration::from_secs(6);
            p.note_active(t);
            p.note_ping_sent(tx(2 + l), ep, t);
            t += Duration::from_secs(6);
            p.prune_expired_pings(t);
        }
        for ok in 0..6u8 {
            t += Duration::from_millis(20);
            p.note_ping_sent(tx(10 + ok), ep, t);
            p.note_pong(tx(10 + ok), ep, t + Duration::from_millis(5));
        }
        assert_eq!(p.best_quality(t + Duration::from_millis(5)).unwrap().loss_pct(), 25);

        // Pre-seed 2 partial MTU failures (`mtu_probe_failures = 2`, 1 away from `mtu_blackhole`!).
        for r in 0..2u8 {
            t += Duration::from_secs(2);
            p.note_active(t);
            p.note_data_tx(t);
            p.prune_expired_pings(t);
            p.note_ping_sent(tx(30 + r), ep, t);
            p.note_mtu_probe_sent(tx(40 + r), ep, t);
            p.note_pong(tx(30 + r), ep, t + Duration::from_millis(5));
        }
        t += Duration::from_secs(2);
        p.prune_expired_pings(t);
        assert!(!p.is_best_mtu_blackholed(t));

        // Re-seed exact `[P, P, L, L, P, P, P, P]` (`2/8 = 25%`) without clearing `mtu_probe_failures == 2`
        // so that answering `tx(200)` keeps `[P, L, L, P, P, P, P, P]` (`25%`), and expiring
        // `small_expired_tx` shifts to `[L, L, P, P, P, P, P, L]` (`3/8 = 37% > 25%`)!
        for ok in 0..2u8 {
            t += Duration::from_millis(20);
            p.note_ping_sent(tx(45 + ok), ep, t);
            p.note_pong(tx(45 + ok), ep, t + Duration::from_millis(5));
        }
        for l in 0..2u8 {
            t += Duration::from_secs(6);
            p.note_active(t);
            p.note_ping_sent(tx(50 + l), ep, t);
            t += Duration::from_secs(6);
            p.prune_expired_pings(t);
        }
        for ok in 0..4u8 {
            t += Duration::from_millis(20);
            p.note_ping_sent(tx(60 + ok), ep, t);
            p.note_pong(tx(60 + ok), ep, t + Duration::from_millis(5));
        }
        assert_eq!(p.best_quality(t + Duration::from_millis(5)).unwrap().loss_pct(), 25);

        // Now dispatch a tracked small ping `S` at `t` (`PING_TIMEOUT = 5s`), and at `t + 4s`
        // dispatch an MTU probe `M` (`timeout = 1.5s`) + answered companion small ping (untracked
        // so the window is still `2/8 = 25%` right until `S` expires at `t + 5s`!).
        let small_expired_tx = [seed.wrapping_mul(17).wrapping_add(3); 12];
        let mtu_expired_tx = [seed.wrapping_mul(31).wrapping_add(9); 12];
        p.note_ping_sent(small_expired_tx, ep, t);
        let t_mtu = t + Duration::from_secs(4);
        p.note_active(t_mtu);
        p.note_data_tx(t_mtu);
        p.note_ping_sent_tracked(tx(200), ep, t_mtu, false);
        p.note_mtu_probe_sent(mtu_expired_tx, ep, t_mtu);
        p.note_pong(tx(200), ep, t_mtu + Duration::from_millis(5));

        // At `t + 6s`, BOTH `small_expired_tx` (`6s >= 5s`) AND `mtu_expired_tx` (`2s >= 1.5s`)
        // expire in the same `prune_expired_pings(t + 6s)` call!
        p.prune_expired_pings(t + Duration::from_secs(6));
        assert!(
            !p.is_best_mtu_blackholed(t + Duration::from_secs(6)),
            "seed {seed}: simultaneous small-ping loss pushing loss_pct to 37% (>25%) must deterministically suppress mtu_blackhole"
        );
    }
}

#[test]
fn v098_smart_path_and_derp_metrics_counters_increment() {
    crate::ensure_metrics_registered();
    let m = crate::metrics::metrics();
    let detected_before = m.mtu_blackhole_detected.value();
    let cleared_before = m.mtu_blackhole_cleared.value();
    let derp_tx_pkts_before = m.derp_send_packets.value();
    let derp_tx_bytes_before = m.derp_send_bytes.value();
    let derp_rx_pkts_before = m.derp_recv_packets.value();
    let derp_rx_bytes_before = m.derp_recv_bytes.value();

    let ep: SocketAddr = "198.51.100.77:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([ep]);
    let mut ts = Instant::now();
    p.note_active(ts);
    p.note_data_tx(ts);
    p.note_ping_sent(tx(1), ep, ts);
    p.note_pong(tx(1), ep, ts + Duration::from_millis(5));

    for r in 0..3u8 {
        ts += Duration::from_secs(2);
        p.note_active(ts);
        p.note_data_tx(ts);
        p.prune_expired_pings(ts);
        p.note_ping_sent(tx(10 + r), ep, ts);
        p.note_mtu_probe_sent(tx(20 + r), ep, ts);
        p.note_pong(tx(10 + r), ep, ts + Duration::from_millis(5));
    }
    ts += Duration::from_secs(2);
    p.prune_expired_pings(ts);
    assert!(p.is_best_mtu_blackholed(ts));
    assert_eq!(m.mtu_blackhole_detected.value(), detected_before + 1);
    assert_eq!(m.mtu_blackhole_cleared.value(), cleared_before);

    ts += Duration::from_secs(31);
    p.note_active(ts);
    p.note_data_tx(ts);
    p.note_mtu_probe_sent(tx(30), ep, ts);
    p.note_pong(tx(30), ep, ts + Duration::from_millis(5));
    assert_eq!(m.mtu_blackhole_cleared.value(), cleared_before);

    ts += Duration::from_secs(2);
    p.note_active(ts);
    p.note_data_tx(ts);
    p.note_mtu_probe_sent(tx(31), ep, ts);
    p.note_pong(tx(31), ep, ts + Duration::from_millis(5));
    assert!(!p.is_best_mtu_blackholed(ts + Duration::from_millis(10)));
    assert_eq!(m.mtu_blackhole_cleared.value(), cleared_before + 1);

    crate::record_derp_send(3, 1500);
    crate::record_derp_recv(2, 900);
    assert_eq!(m.derp_send_packets.value(), derp_tx_pkts_before + 3);
    assert_eq!(m.derp_send_bytes.value(), derp_tx_bytes_before + 1500);
    assert_eq!(m.derp_recv_packets.value(), derp_rx_pkts_before + 2);
    assert_eq!(m.derp_recv_bytes.value(), derp_rx_bytes_before + 900);

    let rendered = ts_metrics::write_prometheus();
    for expected in [
        "magicsock_mtu_blackhole_detected",
        "magicsock_mtu_blackhole_cleared",
        "magicsock_peer_relay_warm_wake_sent",
        "magicsock_derp_send_packets",
        "magicsock_derp_send_bytes",
        "magicsock_derp_recv_packets",
        "magicsock_derp_recv_bytes",
    ] {
        assert!(rendered.contains(expected), "missing metric {expected}");
    }
}

#[test]
fn v099_unmeasured_candidate_retains_full_5s_ping_timeout() {
    let ep: SocketAddr = "198.51.100.19:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([ep]);
    let t0 = Instant::now();
    p.note_active(t0);
    p.note_ping_sent(tx(1), ep, t0);

    // At 1,000 ms (and even 4,999 ms), an unmeasured candidate MUST NOT attribute loss.
    p.prune_expired_pings(t0 + Duration::from_millis(1000));
    assert_eq!(
        p.in_flight_len(),
        1,
        "unmeasured cold candidate must retain its in-flight ping past 1,000 ms"
    );
    p.prune_expired_pings(t0 + Duration::from_millis(4999));
    assert_eq!(
        p.in_flight_len(),
        1,
        "unmeasured cold candidate must retain its in-flight ping up to full 5,000 ms PING_TIMEOUT"
    );
    assert_eq!(p.remembered_direct_quality(t0 + Duration::from_millis(4999)), None);

    // At 5,000 ms it finally expires and records loss.
    p.prune_expired_pings(t0 + Duration::from_millis(5000));
    assert_eq!(p.in_flight_len(), 0);
}

#[test]
fn v099_measured_degraded_candidate_attributes_loss_on_rtt_adaptive_timeout() {
    let ep: SocketAddr = "198.51.100.20:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([ep]);
    let t0 = Instant::now();
    p.note_active(t0);
    p.note_ping_sent(tx(1), ep, t0);
    p.note_pong(tx(1), ep, t0 + Duration::from_millis(190));

    let t_send = t0 + Duration::from_millis(200);
    p.note_ping_sent(tx(2), ep, t_send);

    // 4 * 190 ms + 200 ms = 960 ms.
    assert_eq!(
        p.next_small_probe_expiry(t_send),
        Some(Duration::from_millis(960))
    );
    p.prune_expired_pings(t_send + Duration::from_millis(959));
    assert_eq!(p.in_flight_len(), 1);
    assert_eq!(
        p.best_quality(t_send + Duration::from_millis(959))
            .unwrap()
            .loss_pct(),
        0
    );

    p.prune_expired_pings(t_send + Duration::from_millis(960));
    assert_eq!(p.in_flight_len(), 0);
    let q = p.best_quality(t_send + Duration::from_millis(960)).unwrap();
    assert_eq!(q.sample_count(), 2);
    assert_eq!(q.loss_pct(), 50);
}

#[test]
fn v099_healthy_244ms_zero_loss_direct_caps_verify_probes_at_3_and_stays_direct() {
    use crate::quality::{ActiveUdpLeg, PathPolicy, ProbeQuality, choose_udp_leg};

    let ep: SocketAddr = "198.51.100.24:41641".parse().unwrap();
    let mut p = PeerPaths::default();
    p.add_netmap_candidates([ep]);
    let t0 = Instant::now();
    p.note_active(t0);
    p.note_ping_sent(tx(1), ep, t0);
    let t_pong1 = t0 + Duration::from_millis(244);
    p.note_pong(tx(1), ep, t_pong1);

    // Verify spacing is clamp(2 * 244ms, 250ms, 600ms) = 488ms, and at most 3 verify pings fire.
    let mut sent = 0usize;
    let mut now = t_pong1;
    for step in 0..12 {
        if let Some((addr, wait)) = p.degraded_verify_ping_due(now) {
            assert_eq!(addr, ep);
            assert_eq!(wait, Duration::from_millis(488));
            sent += 1;
            let probe_tx = tx(10 + step as u8);
            p.note_ping_sent(probe_tx, addr, now);
            p.note_pong(probe_tx, addr, now + Duration::from_millis(244));
        }
        now += Duration::from_millis(488);
    }
    assert_eq!(sent, 3, "must cap degraded verify burst at exactly 3 probes");
    let q = p.best_quality(now).unwrap();
    assert_eq!(q.sample_count(), 4);
    assert_eq!(q.loss_pct(), 0);
    assert_eq!(p.degraded_verify_ping_due(now), None);

    // Direct (244 ms, 0% loss) stays selected against a 220 ms (weighted 258 ms) PeerRelay.
    let mut rq = ProbeQuality::default();
    rq.record_pong(Duration::from_millis(220));
    assert_eq!(
        rq.effective_score_ms(crate::quality::DEFAULT_RELAY_COST_PERMILLE, crate::quality::DEFAULT_RELAY_HOP_OVERHEAD_MS),
        Some(258)
    );
    assert_eq!(
        choose_udp_leg(
            PathPolicy::Auto,
            None,
            Some(q),
            Some(rq),
            Some(ActiveUdpLeg::Direct)
        ),
        Some(ActiveUdpLeg::Direct)
    );

    // `silent-disco` (`heartbeat_disabled = true`) emits 0 verify probes.
    let mut silent = PeerPaths::default();
    silent.add_netmap_candidates([ep]);
    silent.set_heartbeat_disabled(true);
    silent.note_active(t0);
    silent.note_ping_sent(tx(1), ep, t0);
    silent.note_pong(tx(1), ep, t0 + Duration::from_millis(244));
    assert_eq!(
        silent.degraded_verify_ping_due(t0 + Duration::from_millis(244)),
        None,
        "silent-disco must suppress all degraded rapid-verify pings"
    );
}

#[test]
fn v099_stale_latency_reset_and_fast_to_slow_roam_fall_back_to_5s_ping_timeout() {
    let ep: SocketAddr = "198.51.100.25:41641".parse().unwrap();

    // Part A: `quality_at` / `last_pong_at` older than 60s (`REMEMBERED_QUALITY_MAX_AGE`) across
    // multiple SipHash bucket orders must NOT let stale `cand.latency = 5 ms` collapse a younger
    // probe's timeout from `5,000 ms` to `600 ms`.
    for seed in 0..16u8 {
        let mut p = PeerPaths::default();
        p.add_netmap_candidates([ep]);
        let t0 = Instant::now();
        p.note_active(t0);
        p.note_ping_sent(tx(1), ep, t0);
        p.note_pong(tx(1), ep, t0 + Duration::from_millis(5));
        assert_eq!(p.stored_latency(ep), Some(Duration::from_millis(5)));

        let t_ping1 = t0 + Duration::from_secs(56);
        let t_ping2 = t0 + Duration::from_millis(60_200);
        let old_tx = [seed.wrapping_mul(13).wrapping_add(1); 12];
        let young_tx = [seed.wrapping_mul(29).wrapping_add(7); 12];
        p.note_ping_sent(old_tx, ep, t_ping1);
        p.note_ping_sent(young_tx, ep, t_ping2);

        // At `t0 + 61.1s`: `old_tx` (age 5.1s >= 5s) expires and resets `quality` while leaving
        // stale `cand.latency = 5 ms` intact; `young_tx` (age 0.9s < 5s) MUST stay alive!
        let t_prune = t0 + Duration::from_millis(61_100);
        p.prune_expired_pings(t_prune);
        assert_eq!(
            p.in_flight_len(),
            1,
            "seed {seed}: stale 5 ms latency must not expire young probe at 900 ms after quality reset"
        );
        assert_eq!(
            p.next_small_probe_expiry(t_prune),
            Some(Duration::from_millis(4_100)),
            "seed {seed}: young probe must retain full 5,000 ms PING_TIMEOUT after stale quality reset"
        );

        let t_ping3 = t0 + Duration::from_millis(61_200);
        p.note_ping_sent(tx(200), ep, t_ping3);
        p.prune_expired_pings(t0 + Duration::from_millis(62_000));
        assert_eq!(
            p.in_flight_len(),
            2,
            "seed {seed}: subsequent probe after loss-reset must also retain full 5,000 ms PING_TIMEOUT"
        );
    }

    // Part B: 10 ms LAN -> 700 ms slow-link roam recovers cleanly after 2 consecutive small-probe
    // losses by falling back to full 5,000 ms PING_TIMEOUT instead of locking out forever at 600 ms.
    let mut roam = PeerPaths::default();
    roam.add_netmap_candidates([ep]);
    let t0 = Instant::now();
    roam.note_active(t0);
    roam.note_ping_sent(tx(1), ep, t0);
    roam.note_pong(tx(1), ep, t0 + Duration::from_millis(10));

    let t_r1 = t0 + Duration::from_millis(100);
    roam.note_ping_sent(tx(2), ep, t_r1);
    assert_eq!(
        roam.next_small_probe_expiry(t_r1),
        Some(Duration::from_millis(600))
    );
    roam.prune_expired_pings(t_r1 + Duration::from_millis(600));
    assert_eq!(roam.in_flight_len(), 0);

    // An interleaved 700 ms padded 1200 B MTU Pong that leaves `quality`/`ewma_rtt` stuck at 10 ms
    // must NOT refresh `last_pong_at` or clear `consecutive_small_probe_losses`!
    let t_mtu = t_r1 + Duration::from_millis(620);
    roam.note_mtu_probe_sent(tx(90), ep, t_mtu);
    roam.note_pong(tx(90), ep, t_mtu + Duration::from_millis(700));
    assert_eq!(
        roam.best_quality(t_mtu + Duration::from_millis(700))
            .unwrap()
            .ewma_rtt(),
        Some(Duration::from_millis(10))
    );

    let t_r2 = t_mtu + Duration::from_millis(720);
    roam.note_ping_sent(tx(3), ep, t_r2);
    assert_eq!(
        roam.next_small_probe_expiry(t_r2),
        Some(Duration::from_millis(600))
    );
    roam.prune_expired_pings(t_r2 + Duration::from_millis(600));
    assert_eq!(roam.in_flight_len(), 0);

    // After 2 consecutive small-probe losses with no intervening quality-updating Pong, probe #3
    // MUST fall back to full 5,000 ms PING_TIMEOUT so the 700 ms roam Pong lands and recovers.
    let t_r3 = t_r2 + Duration::from_millis(700);
    roam.note_ping_sent(tx(4), ep, t_r3);
    assert_eq!(
        roam.next_small_probe_expiry(t_r3),
        Some(Duration::from_secs(5)),
        "after 2 consecutive small-probe losses (even across non-updating MTU pong), timeout must fall back to full 5s PING_TIMEOUT"
    );
    roam.prune_expired_pings(t_r3 + Duration::from_millis(699));
    assert_eq!(roam.in_flight_len(), 1);
    let rtt = roam
        .note_pong(tx(4), ep, t_r3 + Duration::from_millis(700))
        .expect("700 ms roam pong must match and recover");
    assert_eq!(rtt, Duration::from_millis(700));

    // Also verify two simultaneous losses after `last_pong_at > 60s` accumulate `sample_count == 2`
    // rather than resetting `ProbeQuality` on each duplicate address in `lost_addrs`.
    let mut batch = PeerPaths::default();
    batch.add_netmap_candidates([ep]);
    let tb = Instant::now();
    batch.note_active(tb);
    batch.note_ping_sent(tx(1), ep, tb);
    batch.note_pong(tx(1), ep, tb + Duration::from_millis(5));
    batch.note_ping_sent(tx(2), ep, tb + Duration::from_secs(61));
    batch.note_ping_sent(tx(3), ep, tb + Duration::from_secs(61));
    batch.prune_expired_pings(tb + Duration::from_secs(67));
    assert_eq!(batch.direct_candidates_diag(tb + Duration::from_secs(67))[0].sample_count, 2);

    // Cold-start (`last_pong_at == None`) fresh loss followed by a 50 ms Pong (small or MTU)
    // must preserve the fresh loss sample (`sample_count == 2`, `loss_pct == 50`).
    for is_mtu in [false, true] {
        let mut cold = PeerPaths::default();
        cold.add_netmap_candidates([ep]);
        let tc = Instant::now();
        cold.note_active(tc);
        cold.note_ping_sent(tx(1), ep, tc);
        cold.prune_expired_pings(tc + Duration::from_secs(6));
        let t_ok = tc + Duration::from_secs(7);
        if is_mtu {
            cold.note_mtu_probe_sent(tx(2), ep, t_ok);
        } else {
            cold.note_ping_sent(tx(2), ep, t_ok);
        }
        cold.note_pong(tx(2), ep, t_ok + Duration::from_millis(50));
        let cq = cold.best_quality(t_ok + Duration::from_millis(50)).unwrap();
        assert_eq!(cq.sample_count(), 2, "is_mtu={is_mtu}");
        assert_eq!(cq.loss_pct(), 50, "is_mtu={is_mtu}");
    }
}

#[test]
fn dm19_roam_dropping_blackholed_best_trust_disarms_fast_failover_and_degraded_verify() {
    let mut p = PeerPaths::default();
    let learned: SocketAddr = "198.51.100.19:55000".parse().unwrap();
    let roamed: SocketAddr = "203.0.113.19:41641".parse().unwrap();
    let now = Instant::now();
    p.add_learned_candidates([learned]);
    p.note_ping_sent(tx(1), learned, now);
    p.note_pong(tx(1), learned, now + Duration::from_millis(10));
    // Past `DIRECT_RX_FRESH_WINDOW` (`100 ms`) so an outbound send can arm unanswered TX.
    let t = now + Duration::from_millis(200);
    assert_eq!(p.best_addr(t), Some(learned));

    // The trusted learned best is PMTU-blackholed, an outbound send armed the unanswered-TX
    // fast-failover window, and a degraded quality-verify episode targets it.
    p.candidates.get_mut(&learned).unwrap().mtu.blackhole = true;
    assert!(p.note_direct_tx(t));
    assert!(p.has_unanswered_direct_tx());
    p.degraded_verify_addr = Some(learned);
    p.degraded_verify_probes_sent = 1;
    p.last_degraded_verify_at = Some(t);

    // Same-disco netmap roam onto a disjoint IP drops the blackholed best's trust.
    p.reconcile_netmap_candidates([roamed]);
    assert_eq!(
        p.best_addr(t),
        None,
        "precondition: blackholed best trust dropped"
    );
    assert!(
        !p.has_unanswered_direct_tx(),
        "dropping blackholed best trust must disarm unanswered direct TX immediately"
    );
    assert_eq!(p.degraded_verify_addr, None);
    assert_eq!(p.degraded_verify_probes_sent, 0);
    assert_eq!(p.last_degraded_verify_at, None);
}
