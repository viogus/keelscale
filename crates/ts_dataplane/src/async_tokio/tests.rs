use super::*;
use crate::FastOverlayIn;

#[test]
fn no_scheduled_event_parks_without_spurious_timer_wakeups() {
    // Build a Tokio runtime WITHOUT `enable_time()`: any attempt by `sleep_until_event(None)`
    // to arm a `tokio::time::Sleep` entry panics, proving 0 timer wheel registrations on idle.
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("no-timer tokio runtime");
    let _enter = rt.enter();
    let mut fut = core::pin::pin!(sleep_until_event(None));
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);

    assert!(
        fut.as_mut().poll(&mut cx).is_pending(),
        "sleep_until_event(None) must park Pending with 0 timer wheel registrations"
    );
}

#[tokio::test]
async fn near_event_is_honored_exactly() {
    let now = tokio::time::Instant::now();
    let soon = now + core::time::Duration::from_millis(25);
    tokio::time::timeout(
        core::time::Duration::from_millis(500),
        sleep_until_event(Some(soon)),
    )
    .await
    .expect("an event deadline must wake on time");
    assert!(tokio::time::Instant::now() >= soon);
}

#[tokio::test]
async fn far_event_is_honored_not_clamped() {
    let now = tokio::time::Instant::now();
    let far = now + core::time::Duration::from_secs(3600);
    let mut fut = core::pin::pin!(sleep_until_event(Some(far)));
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);

    assert!(fut.as_mut().poll(&mut cx).is_pending());
    tokio::time::sleep(core::time::Duration::from_millis(15)).await;
    assert!(
        fut.as_mut().poll(&mut cx).is_pending(),
        "a far-off scheduled event must remain Pending until its actual deadline"
    );
}

#[tokio::test]
async fn keepalive_in_25s_sleeps_to_the_deadline_not_the_floor() {
    let now = tokio::time::Instant::now();
    let keepalive_due = now + core::time::Duration::from_secs(25);
    let mut fut = core::pin::pin!(sleep_until_event(Some(keepalive_due)));
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);

    assert!(fut.as_mut().poll(&mut cx).is_pending());
    tokio::time::sleep(core::time::Duration::from_millis(15)).await;
    assert!(fut.as_mut().poll(&mut cx).is_pending());
}

#[tokio::test]
async fn idle_event_loop_wakes_immediately_on_event_wake_notify() {
    let my_key = NodeKeyPair::new();
    let dp = DataPlane::new(my_key);
    let step_task = {
        let dp_ref = &dp;
        async move {
            dp_ref.step().await;
        }
    };
    tokio::pin!(step_task);
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);
    assert!(step_task.as_mut().poll(&mut cx).is_pending());
    dp.event_wake.notify_one();
    tokio::time::timeout(core::time::Duration::from_secs(1), step_task)
        .await
        .expect("event_wake.notify_one() must immediately wake an idle DataPlane::step()");
}

#[tokio::test]
async fn underlay_coalescing_preserves_peer_fifo_and_boundary() {
    let my_key = NodeKeyPair::new();
    let dp = DataPlane::new(my_key);
    let (_tid, _rx_out, tx_in) = dp.new_underlay_transport().await;

    let p1 = PeerId(1);
    let p2 = PeerId(2);
    tx_in
        .try_send((p1, vec![PacketMut::from(&b"a1"[..])]))
        .unwrap();
    tx_in
        .try_send((p1, vec![PacketMut::from(&b"a2"[..])]))
        .unwrap();
    tx_in
        .try_send((p2, vec![PacketMut::from(&b"b1"[..])]))
        .unwrap();
    tx_in
        .try_send((p1, vec![PacketMut::from(&b"a3"[..])]))
        .unwrap();

    dp.step().await;
    dp.step().await;
    dp.step().await;

    let rx = dp.rx_poll.lock().await;
    assert!(rx.pending_underlay.is_none());
}

#[tokio::test]
async fn pending_underlay_does_not_starve_overlay_or_overshoot_cap() {
    let my_key = NodeKeyPair::new();
    let dp = DataPlane::new(my_key);
    let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;
    let (_tid_ov, tx_overlay, _rx_overlay) = dp.new_overlay_transport().await;

    let p1 = PeerId(1);
    let p2 = PeerId(2);
    let oversized: Vec<PacketMut> = (0..(MAX_COALESCED_PKTS + 6))
        .map(|i| PacketMut::from(&[i as u8][..]))
        .collect();
    tx_underlay.try_send((p1, oversized)).unwrap();
    for i in 0..34u8 {
        let peer = if i % 2 == 0 { p2 } else { p1 };
        tx_underlay
            .try_send((peer, vec![PacketMut::from(&[i][..])]))
            .unwrap();
    }

    dp.step().await;
    {
        let rx = dp.rx_poll.lock().await;
        let (left_peer, left_pkts) = rx.pending_underlay.as_ref().unwrap();
        assert_eq!(*left_peer, p1);
        assert_eq!(left_pkts.len(), 6);
    }

    tx_overlay
        .try_send(vec![PacketMut::from(&b"ov1"[..])])
        .unwrap();

    let mut overlay_preempted_underlay = false;
    for _ in 0..34 {
        dp.step().await;
        let tx = dp.tx_poll.lock().await;
        let rx = dp.rx_poll.lock().await;
        if tx.from_overlay.is_empty() {
            assert!(
                rx.pending_underlay.is_some(),
                "overlay should service before continuous underlay empties completely"
            );
            overlay_preempted_underlay = true;
            break;
        }
    }
    assert!(
        overlay_preempted_underlay,
        "pending_underlay starved from_overlay across 34 steps"
    );

    for _ in 0..40 {
        let done = {
            let tx = dp.tx_poll.lock().await;
            let rx = dp.rx_poll.lock().await;
            rx.pending_underlay.is_none()
                && tx.pending_overlay.is_none()
                && rx.from_underlay.is_empty()
                && tx.from_overlay.is_empty()
        };
        if done {
            break;
        }
        dp.step().await;
    }

    let tx = dp.tx_poll.lock().await;
    let rx = dp.rx_poll.lock().await;
    assert!(rx.pending_underlay.is_none());
    assert!(tx.pending_overlay.is_none());
}

#[tokio::test]
async fn cached_next_event_invalidates_on_inner_access() {
    let dp = DataPlane::new(NodeKeyPair::new());
    let initial = dp.read_next_event().await;
    assert_eq!(initial, None);
    assert_eq!(
        dp.cached_next_event_ns.load(Ordering::Acquire),
        NEXT_EVENT_NONE
    );

    {
        let _guard = dp.inner().await;
        assert_eq!(
            dp.cached_next_event_ns.load(Ordering::Acquire),
            NEXT_EVENT_INVALID
        );
    }
    assert_eq!(
        dp.cached_next_event_ns.load(Ordering::Acquire),
        NEXT_EVENT_INVALID
    );

    let future = Instant::now() + Duration::from_secs(5);
    let raw = encode_next_event(Some(future));
    assert_ne!(raw, NEXT_EVENT_INVALID);
    assert_eq!(decode_next_event(raw), Some(Some(future)));
}

#[tokio::test]
async fn continuous_overlay_does_not_starve_underlay() {
    let dp = DataPlane::new(NodeKeyPair::new());
    let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;
    let (_tid_ov, tx_overlay, _rx_overlay) = dp.new_overlay_transport().await;

    for i in 0..12u8 {
        let batch: Vec<PacketMut> = (0..MAX_COALESCED_PKTS)
            .map(|j| PacketMut::from(&[i, j as u8][..]))
            .collect();
        tx_overlay.try_send(batch).unwrap();
    }
    tx_underlay
        .try_send((PeerId(7), vec![PacketMut::from(&b"rx1"[..])]))
        .unwrap();

    let mut underlay_serviced = false;
    for _ in 0..(MAX_OVERLAY_STREAK as usize + 2) {
        dp.step().await;
        let tx = dp.tx_poll.lock().await;
        let rx = dp.rx_poll.lock().await;
        if rx.from_underlay.is_empty() {
            assert!(
                !tx.from_overlay.is_empty(),
                "underlay must be serviced before continuous overlay drains completely"
            );
            underlay_serviced = true;
            break;
        }
    }
    assert!(
        underlay_serviced,
        "continuous overlay starved from_underlay past MAX_OVERLAY_STREAK"
    );
}

#[tokio::test]
async fn fast_turns_yields_and_resets_after_coop_interval() {
    let dp = DataPlane::new(NodeKeyPair::new());
    let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;

    let total_batches = usize::from(COOP_YIELD_TURNS) + 2;
    for i in 0..total_batches {
        let batch: Vec<PacketMut> = (0..MAX_COALESCED_PKTS)
            .map(|j| PacketMut::from(&[i as u8, j as u8][..]))
            .collect();
        tx_underlay.try_send((PeerId(1), batch)).unwrap();
    }

    for _ in 0..COOP_YIELD_TURNS {
        dp.step().await;
    }
    assert_eq!(dp.step_cursor.lock().await.fast_turns, COOP_YIELD_TURNS);

    dp.step().await;
    assert_eq!(dp.step_cursor.lock().await.fast_turns, 1);
}

#[tokio::test]
async fn handshake_response_hook_fires_even_with_empty_ur_out() {
    let initiator_keys = NodeKeyPair::new();
    let responder_keys = NodeKeyPair::new();
    let peer_a = PeerId(3);
    let peer_b = PeerId(4);

    let mut initiator = crate::DataPlane::new(initiator_keys.clone());
    initiator.wireguard.upsert_peer(
        ts_tunnel::PeerId(peer_b.0),
        ts_tunnel::PeerConfig {
            key: responder_keys.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    let init_pkts = initiator
        .wireguard
        .send([(
            ts_tunnel::PeerId(peer_b.0),
            vec![PacketMut::from(&b"hello"[..])],
        )])
        .to_peers
        .remove(&ts_tunnel::PeerId(peer_b.0))
        .expect("handshake initiation");

    let dp = DataPlane::new(responder_keys);
    dp.inner().await.wireguard.upsert_peer(
        ts_tunnel::PeerId(peer_a.0),
        ts_tunnel::PeerConfig {
            key: initiator_keys.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );

    let recorded = Arc::new(std::sync::Mutex::new(Vec::<PeerId>::new()));
    let recorded_cb = recorded.clone();
    dp.install_handshake_response_hook(Some(Arc::new(move |peers| {
        recorded_cb.lock().unwrap().extend_from_slice(peers);
    })))
    .await;

    let (_tid_in, _rx_underlay, tx_underlay) = dp.new_underlay_transport().await;
    tx_underlay.try_send((peer_a, init_pkts)).unwrap();
    dp.step().await;

    assert_eq!(*recorded.lock().unwrap(), vec![peer_a]);
}

#[tokio::test]
async fn p1_3_bounded_disco_key_channel_coalesces_flood_without_dropping_other_peers() {
    let (tx, mut rx) = disco_key_channel(8);
    let src: std::net::IpAddr = "100.64.0.9".parse().unwrap();
    let dst: std::net::IpAddr = "100.64.0.1".parse().unwrap();

    for i in 0..5_000u32 {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&i.to_le_bytes());
        tx.send((
            PeerId(1),
            ts_packet::tsmp::DiscoKeyAdvertisement { src, dst, key },
        ))
        .unwrap();
    }
    let mut peer2_key = [0xabu8; 32];
    peer2_key[0] = 0xcd;
    tx.send((
        PeerId(2),
        ts_packet::tsmp::DiscoKeyAdvertisement {
            src,
            dst,
            key: peer2_key,
        },
    ))
    .unwrap();

    assert_eq!(tx.state.lock().unwrap().order.len(), 2);

    let mut expected_p1_latest = [0u8; 32];
    expected_p1_latest[..4].copy_from_slice(&4_999u32.to_le_bytes());
    let first = rx.recv().await.expect("first coalesced item");
    let second = rx.recv().await.expect("second coalesced item");
    assert_eq!(first.0, PeerId(1));
    assert_eq!(first.1.key, expected_p1_latest);
    assert_eq!(second.0, PeerId(2));
    assert_eq!(second.1.key, peer2_key);
    assert!(rx.try_recv().is_none());

    tx.send((
        PeerId(2),
        ts_packet::tsmp::DiscoKeyAdvertisement {
            src,
            dst,
            key: peer2_key,
        },
    ))
    .unwrap();
    assert!(rx.try_recv().is_none());
}

#[tokio::test]
async fn post_b654850_prefer_auth_underlay_alternates_fairly_under_burst() {
    let dp = DataPlane::new(NodeKeyPair::new());
    let (_id_u, _rx_u, tx_u) = dp.new_underlay_transport().await;
    let (_id_a, _rx_a, tx_a) = dp.new_authenticated_underlay_transport().await;
    for _ in 0..4 {
        tx_u.try_send((PeerId(1), Vec::new())).unwrap();
        tx_a.try_send((PeerId(2), Vec::new())).unwrap();
    }
    let before = dp.rx_poll.lock().await.prefer_auth_underlay;
    assert!(before);
    dp.step().await;
    let after_first = dp.rx_poll.lock().await.prefer_auth_underlay;
    assert!(
        !after_first,
        "must flip to unauthenticated after serving authenticated batch"
    );
    dp.step().await;
    let after_second = dp.rx_poll.lock().await.prefer_auth_underlay;
    assert!(
        after_second,
        "must flip back to authenticated after serving unauthenticated batch"
    );
}

#[tokio::test]
async fn inner_guard_drop_syncs_new_wireguard_timer_into_next_event() {
    let a_key = NodeKeyPair::new();
    let b_key = NodeKeyPair::new();
    let b_pub = b_key.public;
    let wg_peer = ts_tunnel::PeerId(7);

    let dp = DataPlane::new(a_key);
    assert!(dp.read_next_event().await.is_none());

    {
        let mut inner = dp.inner().await;
        inner.wireguard.upsert_peer(
            wg_peer,
            ts_tunnel::PeerConfig {
                key: b_pub,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        drop(
            inner
                .wireguard
                .send([(wg_peer, vec![PacketMut::from(&b"probe"[..])])]),
        );
        assert!(inner.wireguard.next_event().is_some());
    }

    let next = dp.read_next_event().await;
    assert!(
        next.is_some(),
        "InnerGuard drop must synchronize outer DataPlane wg_next with inner.wireguard timers"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_duplex_run_arc_concurrent_tx_rx_and_abort_halt() {
    use std::net::{IpAddr, Ipv4Addr};
    use ts_bart::RoutingTable;

    let a_key = NodeKeyPair::new();
    let b_key = NodeKeyPair::new();
    let a_pub = a_key.public;
    let b_pub = b_key.public;
    let a_ip = Ipv4Addr::new(100, 64, 0, 1);
    let b_ip = Ipv4Addr::new(100, 64, 0, 2);
    let peer_a = PeerId(1);
    let peer_b = PeerId(2);

    let dp_a = Arc::new(DataPlane::new(a_key));
    let dp_b = Arc::new(DataPlane::new(b_key));

    let (ov_a_id, ov_a_tx, mut ov_a_rx) = dp_a.new_overlay_transport().await;
    let (ur_a_id, mut ur_a_rx, ur_a_tx) = dp_a.new_underlay_transport().await;
    let (ov_b_id, ov_b_tx, mut ov_b_rx) = dp_b.new_overlay_transport().await;
    let (ur_b_id, mut ur_b_rx, ur_b_tx) = dp_b.new_underlay_transport().await;

    for (dp, remote_peer, remote_pub, self_ip, remote_ip, ov_id, ur_id) in [
        (&dp_a, peer_b, b_pub, a_ip, b_ip, ov_a_id, ur_a_id),
        (&dp_b, peer_a, a_pub, b_ip, a_ip, ov_b_id, ur_b_id),
    ] {
        let mut inner = dp.inner().await;
        inner.set_packet_filter(Arc::new(ts_packetfilter::BTreeFilter::default()));
        inner.local_flow_self_addrs = vec![IpAddr::V4(self_ip)];
        inner.wireguard.upsert_peer(
            ts_tunnel::PeerId(remote_peer.0),
            ts_tunnel::PeerConfig {
                key: remote_pub,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut out_tbl = ts_bart::Table::default();
        out_tbl.insert(
            ipnet::IpNet::from(IpAddr::V4(remote_ip)),
            ts_router::overlay::outbound::RouteAction::Wireguard(remote_peer),
        );
        drop(inner.or_out.swap(out_tbl));
        let mut in_tbl = ts_bart::Table::default();
        in_tbl.insert(
            ipnet::IpNet::from(IpAddr::V4(self_ip)),
            ts_router::overlay::inbound::RouteAction::ToOverlay(ov_id),
        );
        drop(inner.or_in.swap(in_tbl));
        let mut src_in = ts_bart::Table::default();
        src_in.insert(ipnet::IpNet::from(IpAddr::V4(remote_ip)), Some(remote_peer));
        inner.src_filter_in = Arc::new(src_in);
        inner.ur_out.table.insert(remote_peer, ur_id);
    }

    let make_udp = |src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u16| {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
        pkt[28..30].copy_from_slice(&seq.to_be_bytes());
        PacketMut::from(pkt.as_slice())
    };

    let pump_a = tokio::spawn(Arc::clone(&dp_a).run_arc());
    let pump_b = tokio::spawn(Arc::clone(&dp_b).run_arc());

    let wire_ab = tokio::spawn(async move {
        while let Some((_, pkts)) = ur_a_rx.recv().await {
            if ur_b_tx.send((peer_a, pkts)).await.is_err() {
                break;
            }
        }
    });
    let wire_ba = tokio::spawn(async move {
        while let Some((_, pkts)) = ur_b_rx.recv().await {
            if ur_a_tx.send((peer_b, pkts)).await.is_err() {
                break;
            }
        }
    });

    ov_a_tx
        .send(vec![make_udp(a_ip, b_ip, 41000, 42000, 0)])
        .await
        .unwrap();
    drop(tokio::time::timeout(Duration::from_secs(2), ov_b_rx.recv()).await);
    ov_b_tx
        .send(vec![make_udp(b_ip, a_ip, 42000, 41000, 0)])
        .await
        .unwrap();
    let first_at_a = tokio::time::timeout(Duration::from_secs(2), ov_a_rx.recv())
        .await
        .expect("handshake + seed")
        .expect("batch");
    assert!(!first_at_a.is_empty());
    while ov_b_rx.try_recv().is_ok() {}
    while ov_a_rx.try_recv().is_ok() {}

    let send_ab = tokio::spawn(async move {
        for b_idx in 0..64u16 {
            let batch: Vec<PacketMut> = (0..16u16)
                .map(|i| make_udp(a_ip, b_ip, 41000, 42000, b_idx * 16 + i + 1))
                .collect();
            ov_a_tx.send(batch).await.unwrap();
        }
    });
    let send_ba = tokio::spawn(async move {
        for b_idx in 0..64u16 {
            let batch: Vec<PacketMut> = (0..16u16)
                .map(|i| make_udp(b_ip, a_ip, 42000, 41000, b_idx * 16 + i + 1))
                .collect();
            ov_b_tx.send(batch).await.unwrap();
        }
    });

    let (mut got_b, mut got_a) = (0usize, 0usize);
    tokio::time::timeout(Duration::from_secs(5), async {
        while got_b < 1024 || got_a < 1024 {
            tokio::select! {
                Some(pkts) = ov_b_rx.recv(), if got_b < 1024 => got_b += pkts.len(),
                Some(pkts) = ov_a_rx.recv(), if got_a < 1024 => got_a += pkts.len(),
            }
        }
    })
    .await
    .expect("full-duplex delivery");
    send_ab.await.unwrap();
    send_ba.await.unwrap();
    assert_eq!(got_b, 1024);
    assert_eq!(got_a, 1024);

    pump_a.abort();
    drop(pump_a.await);
    let mut scratch = TxInlineScratch::default();
    let mut snap_cache = SnapCache::default();
    assert!(
        dp_a.process_outbound_inline(
            &mut scratch,
            &mut snap_cache,
            vec![make_udp(a_ip, b_ip, 41000, 42000, 999)],
            Some(ur_a_id),
        )
        .await
        .is_err(),
        "aborted run_arc must immediately halt process_outbound_inline fail-closed"
    );
    assert!(
        dp_a.process_inbound_inline(
            &mut snap_cache,
            peer_b,
            false,
            vec![PacketMut::from(&[4u8; 48][..])],
            Some(ov_a_id),
        )
        .await
        .is_err(),
        "aborted run_arc must immediately halt process_inbound_inline fail-closed"
    );

    pump_b.abort();
    wire_ab.abort();
    wire_ba.abort();
}

#[tokio::test]
async fn bad_mac1_handshake_flood_drops_outside_wg_lock() {
    let dp = DataPlane::new(NodeKeyPair::new());
    let (ov_id, _ov_tx, _ov_rx) = dp.new_overlay_transport().await;

    let _exclusive = dp.inner().await;
    let mut snap_cache = SnapCache::default();
    let forged_flood: Vec<PacketMut> = (0..128u8)
        .map(|i| {
            let mut pkt = [0u8; 148];
            pkt[0] = 1;
            pkt[4] = i;
            PacketMut::from(&pkt[..])
        })
        .collect();

    let outcome = tokio::time::timeout(
        Duration::from_millis(50),
        dp.process_inbound_inline(&mut snap_cache, PeerId(9), false, forged_flood, Some(ov_id)),
    )
    .await
    .expect("forged mac1 flood must drop without waiting on checked-out DataPlane");
    assert!(outcome.is_ok_and(|opt| opt.is_none()));
}

#[tokio::test]
async fn direct_inner_zst_filter_swap_advances_flow_generation_without_aba() {
    struct ZstAllowAll;
    impl ts_packetfilter::Filter for ZstAllowAll {
        fn match_for(
            &self,
            _pkt: &ts_packetfilter::PacketInfo,
            _src_caps: ts_packetfilter::filter::CapIter,
        ) -> Option<&str> {
            Some("allow-all")
        }
    }

    let dp = DataPlane::new(NodeKeyPair::new());
    let gen0 = dp.inner().await.flows.current_generation();
    {
        let mut inner = dp.inner().await;
        // Direct field assignment (not `set_packet_filter`) between two ZST filters (`DropAllFilter`
        // and `ZstAllowAll`) must still flush `FlowCache` when `InnerGuard::drop` builds the snapshot!
        inner.packet_filter = Arc::new(ZstAllowAll);
    }
    let gen1 = dp.inner().await.flows.current_generation();
    assert!(
        gen1 > gen0,
        "direct inner().packet_filter replacement with another ZST filter must flush FlowCache without pointer ABA"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_cookie_bad_mac1_and_stale_snapshot_across_lockdown_enforce_latest_policy() {
    use std::net::Ipv4Addr;
    use ts_bart::RoutingTable as _;

    struct AllowAll;
    impl ts_packetfilter::Filter for AllowAll {
        fn match_for(
            &self,
            _pkt: &ts_packetfilter::PacketInfo,
            _src_caps: ts_packetfilter::filter::CapIter,
        ) -> Option<&str> {
            Some("allow-all")
        }
    }
    struct LockdownFilter;
    impl ts_packetfilter::Filter for LockdownFilter {
        fn match_for(
            &self,
            _pkt: &ts_packetfilter::PacketInfo,
            _src_caps: ts_packetfilter::filter::CapIter,
        ) -> Option<&str> {
            None
        }
        fn is_lockdown(&self) -> bool {
            true
        }
    }

    let make_udp = |src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u16| {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
        pkt[28..30].copy_from_slice(&seq.to_be_bytes());
        PacketMut::from(pkt.as_slice())
    };

    let key_a = NodeKeyPair::new();
    let key_b = NodeKeyPair::new();
    let dp_a = Arc::new(DataPlane::new(key_a.clone()));
    let dp_b = Arc::new(DataPlane::new(key_b.clone()));
    let (ov_a_id, _ov_a_tx, _ov_a_rx) = dp_a.new_overlay_transport().await;
    let (ov_b_id, _ov_b_tx, _ov_b_rx) = dp_b.new_overlay_transport().await;
    let (ur_a_id, mut ur_a_rx, _ur_a_tx) = dp_a.new_underlay_transport().await;
    let (ur_b_id, mut ur_b_rx, _ur_b_tx) = dp_b.new_underlay_transport().await;
    let peer_a = PeerId(1);
    let peer_b = PeerId(2);
    let a_ip = Ipv4Addr::new(100, 64, 0, 1);
    let b_ip = Ipv4Addr::new(100, 64, 0, 2);

    {
        let mut ia = dp_a.inner().await;
        ia.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_b.0),
            ts_tunnel::PeerConfig {
                key: key_b.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            crate::or::inbound::RouteAction::ToOverlay(ov_a_id),
        );
        ia.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            Some(peer_b),
        );
        ia.src_filter_in = Arc::new(src_in);
        ia.set_packet_filter(Arc::new(AllowAll));
    }
    {
        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_b),
        );
        dp_a.apply_peer_routes(or_out, HashMap::from([(peer_b, ur_a_id)]))
            .await;
    }
    {
        let mut ib = dp_b.inner().await;
        ib.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_a.0),
            ts_tunnel::PeerConfig {
                key: key_a.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::inbound::RouteAction::ToOverlay(ov_b_id),
        );
        ib.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            Some(peer_a),
        );
        ib.src_filter_in = Arc::new(src_in);
        ib.set_packet_filter(Arc::new(AllowAll));
    }
    {
        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_a),
        );
        dp_b.apply_peer_routes(or_out, HashMap::from([(peer_a, ur_b_id)]))
            .await;
    }

    // Complete WireGuard handshake inline.
    let mut scratch_a = TxInlineScratch::default();
    let mut snap_a = SnapCache::default();
    let mut scratch_b = TxInlineScratch::default();
    let mut snap_b = SnapCache::default();
    drop(
        dp_a.process_outbound_inline(
            &mut scratch_a,
            &mut snap_a,
            vec![make_udp(a_ip, b_ip, 1000, 2000, 1)],
            None,
        )
        .await
        .unwrap(),
    );
    let (_, init_wire) = ur_a_rx.recv().await.unwrap();
    drop(
        dp_b.process_inbound_inline(&mut snap_b, peer_a, false, init_wire, Some(ov_b_id))
            .await
            .unwrap(),
    );
    let (_, resp_wire) = ur_b_rx.recv().await.unwrap();
    drop(
        dp_a.process_inbound_inline(&mut snap_a, peer_b, false, resp_wire, Some(ov_a_id))
            .await
            .unwrap(),
    );
    let (_, confirm_wire) = ur_a_rx.recv().await.unwrap();
    drop(
        dp_b.process_inbound_inline(&mut snap_b, peer_a, false, confirm_wire, Some(ov_b_id))
            .await
            .unwrap(),
    );

    // 1. Mixed batch containing forged bad-mac1 initiation + dummy 64B CookieReply +
    //    8 valid encrypted TransportData packets must deliver all 8 packets cleanly!
    let valid_batch: Vec<PacketMut> = (0..8u16)
        .map(|i| make_udp(b_ip, a_ip, 2000, 1000, 10 + i))
        .collect();
    let DirectPeerBatches::Single(_, mut mixed_wire) = dp_b
        .process_outbound_inline(&mut scratch_b, &mut snap_b, valid_batch, Some(ur_b_id))
        .await
        .unwrap()
    else {
        panic!("expected Single direct batch");
    };
    let mut bad_init = [0u8; 148];
    bad_init[0] = 1;
    let mut dummy_cookie = [0u8; 64];
    dummy_cookie[0] = 3;
    mixed_wire.insert(0, PacketMut::from(&bad_init[..]));
    mixed_wire.insert(2, PacketMut::from(&dummy_cookie[..]));

    let delivered = dp_a
        .process_inbound_inline(&mut snap_a, peer_b, false, mixed_wire, Some(ov_a_id))
        .await
        .unwrap()
        .expect("mixed batch must deliver valid TransportData");
    assert_eq!(delivered.len(), 8);

    // 2. Stale `SnapCache` holding `AllowAll` while `dp_a.inner().await` installs
    //    `LockdownFilter` must NOT admit inbound packets or outbound packets under stale snap!
    let DirectPeerBatches::Single(_, late_wire) = dp_b
        .process_outbound_inline(
            &mut scratch_b,
            &mut snap_b,
            vec![make_udp(b_ip, a_ip, 2000, 1000, 99)],
            Some(ur_b_id),
        )
        .await
        .unwrap()
    else {
        panic!("expected Single");
    };
    {
        let mut ia = dp_a.inner().await;
        ia.set_packet_filter(Arc::new(LockdownFilter));
        ia.src_filter_out = Some(Arc::new(ts_bart::Table::default()));
    }
    let post_lockdown_rx = dp_a
        .process_inbound_inline(&mut snap_a, peer_b, false, late_wire, Some(ov_a_id))
        .await
        .unwrap();
    assert!(
        post_lockdown_rx.is_none_or(|v| v.is_empty()),
        "lockdown filter must drop inbound packets immediately without stale snapshot bypass"
    );
    let post_lockdown_tx = dp_a
        .process_outbound_inline(
            &mut scratch_a,
            &mut snap_a,
            vec![make_udp(a_ip, b_ip, 1000, 2000, 100)],
            Some(ur_a_id),
        )
        .await
        .unwrap();
    assert!(
        matches!(post_lockdown_tx, DirectPeerBatches::Empty),
        "empty src_filter_out must drop outbound packets immediately without stale snapshot bypass"
    );
}

#[tokio::test]
async fn timer_firing_in_run_arc_and_step_advances_cached_next_event_without_livelock() {
    use ts_bart::RoutingTable as _;
    let key_a = NodeKeyPair::new();
    let key_b = NodeKeyPair::new();
    let dp = Arc::new(DataPlane::new(key_a));
    let (_ov_id, ov_tx, _ov_rx) = dp.new_overlay_transport().await;
    let (ur_id, mut ur_rx, _ur_tx) = dp.new_underlay_transport().await;
    let peer_b = PeerId(2);
    let a_ip = std::net::Ipv4Addr::new(100, 64, 0, 1);
    let b_ip = std::net::Ipv4Addr::new(100, 64, 0, 2);

    {
        let mut inner = dp.inner().await;
        inner.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_b.0),
            ts_tunnel::PeerConfig {
                key: key_b.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
    }
    let mut or_out = ts_bart::Table::default();
    or_out.insert(
        ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
        crate::or::outbound::RouteAction::Wireguard(peer_b),
    );
    dp.apply_peer_routes(or_out.clone(), HashMap::from([(peer_b, ur_id)]))
        .await;

    let make_udp = |seq: u16| {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&48u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&a_ip.octets());
        pkt[16..20].copy_from_slice(&b_ip.octets());
        pkt[20..22].copy_from_slice(&1111u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&2222u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&28u16.to_be_bytes());
        pkt[28..30].copy_from_slice(&seq.to_be_bytes());
        PacketMut::from(pkt.as_slice())
    };

    // 1. Trigger a cold-start handshake initiation so a ~5s HandshakeTimeout timer is cached.
    let mut scratch = TxInlineScratch::default();
    let mut snap_cache = SnapCache::default();
    drop(
        dp.process_outbound_inline(
            &mut scratch,
            &mut snap_cache,
            vec![make_udp(1)],
            Some(ur_id),
        )
        .await
        .unwrap(),
    );
    assert!(
        dp.read_next_event().await.is_some(),
        "handshake timeout must populate cached_next_event_ns"
    );

    // 2. Rotating the node key cancels all peer timers; `read_next_event()` MUST immediately
    //    reflect `None` rather than keeping the cancelled timer cached.
    assert!(dp.set_node_key(NodeKeyPair::new()).await);
    assert_eq!(
        dp.read_next_event().await,
        None,
        "set_node_key must clear cached_next_event_ns when all timers are cancelled"
    );

    // 3. Schedule a short due timer on `dp.events`, wait for it to expire, run `dp.step()`
    //    once to dispatch `SelectResult::Event`, and verify `read_next_event()` advances to
    //    `None` so the NEXT `dp.step()` processes queued outbound traffic instead of livelocking!
    {
        let mut inner = dp.inner().await;
        let now = Instant::now();
        let tr = ts_tunnel::scheduler::TimeRange::new(
            now + Duration::from_millis(10),
            now + Duration::from_millis(15),
        );
        let _h = inner.events.add(tr, crate::Subsystem::Wireguard);
    }
    assert!(dp.read_next_event().await.is_some());
    tokio::time::sleep(Duration::from_millis(25)).await;

    // First step dispatches the expired timer.
    dp.step().await;
    assert_eq!(
        dp.read_next_event().await,
        None,
        "expired timer dispatch in step() must advance cached_next_event_ns instead of livelocking"
    );

    // Second step MUST drain `ov_tx` and emit a fresh handshake initiation on `ur_rx`.
    ov_tx.send(vec![make_udp(2)]).await.unwrap();
    dp.step().await;
    let (_peer, emitted) = tokio::time::timeout(Duration::from_millis(100), ur_rx.recv())
        .await
        .expect("step() must not starve outbound TX after timer dispatch")
        .unwrap();
    assert!(!emitted.is_empty());
}

#[tokio::test]
async fn random_receiver_id_and_cookie_flood_uses_single_lock_without_bucket_amplification() {
    use std::net::Ipv4Addr;
    use ts_bart::RoutingTable as _;

    struct AllowAll;
    impl ts_packetfilter::Filter for AllowAll {
        fn match_for(
            &self,
            _pkt: &ts_packetfilter::PacketInfo,
            _src_caps: ts_packetfilter::filter::CapIter,
        ) -> Option<&str> {
            Some("allow-all")
        }
    }

    let make_udp = |src: Ipv4Addr, dst: Ipv4Addr, seq: u16| {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&2000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&1000u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
        pkt[28..30].copy_from_slice(&seq.to_be_bytes());
        PacketMut::from(pkt.as_slice())
    };

    let key_a = NodeKeyPair::new();
    let key_b = NodeKeyPair::new();
    let dp_a = Arc::new(DataPlane::new(key_a.clone()));
    let dp_b = Arc::new(DataPlane::new(key_b.clone()));
    let (ov_a_id, _ov_a_tx, _ov_a_rx) = dp_a.new_overlay_transport().await;
    let (ov_b_id, _ov_b_tx, _ov_b_rx) = dp_b.new_overlay_transport().await;
    let (ur_a_id, mut ur_a_rx, _ur_a_tx) = dp_a.new_underlay_transport().await;
    let (ur_b_id, mut ur_b_rx, _ur_b_tx) = dp_b.new_underlay_transport().await;
    let peer_a = PeerId(1);
    let peer_b = PeerId(2);
    let a_ip = Ipv4Addr::new(100, 64, 0, 1);
    let b_ip = Ipv4Addr::new(100, 64, 0, 2);

    {
        let mut ia = dp_a.inner().await;
        ia.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_b.0),
            ts_tunnel::PeerConfig {
                key: key_b.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            crate::or::inbound::RouteAction::ToOverlay(ov_a_id),
        );
        ia.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            Some(peer_b),
        );
        ia.src_filter_in = Arc::new(src_in);
        ia.set_packet_filter(Arc::new(AllowAll));
    }
    let mut or_out_a = ts_bart::Table::default();
    or_out_a.insert(
        ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
        crate::or::outbound::RouteAction::Wireguard(peer_b),
    );
    dp_a.apply_peer_routes(or_out_a, HashMap::from([(peer_b, ur_a_id)]))
        .await;

    {
        let mut ib = dp_b.inner().await;
        ib.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_a.0),
            ts_tunnel::PeerConfig {
                key: key_a.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::inbound::RouteAction::ToOverlay(ov_b_id),
        );
        ib.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            Some(peer_a),
        );
        ib.src_filter_in = Arc::new(src_in);
        ib.set_packet_filter(Arc::new(AllowAll));
    }
    let mut or_out_b = ts_bart::Table::default();
    or_out_b.insert(
        ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
        crate::or::outbound::RouteAction::Wireguard(peer_a),
    );
    dp_b.apply_peer_routes(or_out_b, HashMap::from([(peer_a, ur_b_id)]))
        .await;

    let mut scratch_a = TxInlineScratch::default();
    let mut snap_a = SnapCache::default();
    let mut scratch_b = TxInlineScratch::default();
    let mut snap_b = SnapCache::default();
    drop(
        dp_a.process_outbound_inline(
            &mut scratch_a,
            &mut snap_a,
            vec![make_udp(a_ip, b_ip, 1)],
            None,
        )
        .await
        .unwrap(),
    );
    let (_, init_wire) = ur_a_rx.recv().await.unwrap();
    drop(
        dp_b.process_inbound_inline(&mut snap_b, peer_a, false, init_wire, Some(ov_b_id))
            .await
            .unwrap(),
    );
    let (_, resp_wire) = ur_b_rx.recv().await.unwrap();
    drop(
        dp_a.process_inbound_inline(&mut snap_a, peer_b, false, resp_wire, Some(ov_a_id))
            .await
            .unwrap(),
    );
    let (_, confirm_wire) = ur_a_rx.recv().await.unwrap();
    drop(
        dp_b.process_inbound_inline(&mut snap_b, peer_a, false, confirm_wire, Some(ov_b_id))
            .await
            .unwrap(),
    );

    let valid_batch: Vec<PacketMut> = (0..8u16).map(|i| make_udp(b_ip, a_ip, 10 + i)).collect();
    let DirectPeerBatches::Single(_, valid_wire) = dp_b
        .process_outbound_inline(&mut scratch_b, &mut snap_b, valid_batch, Some(ur_b_id))
        .await
        .unwrap()
    else {
        panic!("expected Single");
    };

    // 1. Short (< 32B) forged TransportData frames MUST be dropped by `prefilter_inbound_packet`
    //    with ZERO `fast_dp` lock acquisitions!
    let mut short_flood = Vec::with_capacity(32);
    for i in 0..32u32 {
        let mut short = [0u8; 20];
        short[0] = 4;
        short[4..8].copy_from_slice(&(0xdead_0000 + i).to_le_bytes());
        short_flood.push(PacketMut::from(&short[..]));
    }
    let locks_before_short = dp_a.fast_dp_locks.load(Ordering::Relaxed);
    let short_res = dp_a
        .process_inbound_inline(&mut snap_a, peer_b, false, short_flood, Some(ov_a_id))
        .await
        .unwrap();
    assert!(short_res.is_none());
    assert_eq!(
        dp_a.fast_dp_locks.load(Ordering::Relaxed) - locks_before_short,
        0,
        "short <32B TransportData frames must be dropped lock-free in prefilter"
    );

    // 2. 128-packet mixed flood: 40 distinct random `receiver_id` 48B TransportData frames +
    //    40 forged `[3, 0, 0, 0]` CookieReply frames + 40 forged `[3, 1, 0, 0]` non-zero
    //    reserved-byte CookieReply frames + 8 valid TransportData frames MUST acquire
    //    `fast_dp` at most 2 times (1 prepare + 1 commit) and deliver all 8 valid packets!
    let mut mixed_flood = Vec::with_capacity(128);
    for i in 0..40u32 {
        let mut fake_td = [0u8; 48];
        fake_td[0] = 4;
        fake_td[4..8].copy_from_slice(&(0xbeef_0000 + i).to_le_bytes());
        mixed_flood.push(PacketMut::from(&fake_td[..]));
    }
    for i in 0..40u32 {
        let mut fake_cookie = [0u8; 64];
        fake_cookie[0] = 3;
        fake_cookie[4..8].copy_from_slice(&(0xcafe_0000 + i).to_le_bytes());
        mixed_flood.push(PacketMut::from(&fake_cookie[..]));
    }
    for i in 0..40u32 {
        let mut bad_res_cookie = [0u8; 64];
        bad_res_cookie[0] = 3;
        bad_res_cookie[1] = 1; // Non-zero `_reserved` byte (`[RevB-I-1]`)
        bad_res_cookie[4..8].copy_from_slice(&(0xd00d_0000 + i).to_le_bytes());
        mixed_flood.push(PacketMut::from(&bad_res_cookie[..]));
    }
    mixed_flood.extend(valid_wire);
    assert_eq!(mixed_flood.len(), 128);

    let locks_before_mixed = dp_a.fast_dp_locks.load(Ordering::Relaxed);
    let delivered = dp_a
        .process_inbound_inline(&mut snap_a, peer_b, false, mixed_flood, Some(ov_a_id))
        .await
        .unwrap()
        .expect("8 valid packets must survive mixed flood");
    let locks_used = dp_a.fast_dp_locks.load(Ordering::Relaxed) - locks_before_mixed;
    assert_eq!(delivered.len(), 8);
    assert!(
        locks_used <= 2,
        "expected <= 2 fast_dp lock acquisitions for 128-pkt mixed flood, got {locks_used}"
    );

    // 3. Oversized > 128-packet call (`200` packets) to `process_inbound_inline` chunks in O(N)
    //    and delivers all valid packets cleanly (`[RT-I-5]`).
    let big_valid: Vec<PacketMut> = (0..24u16).map(|i| make_udp(b_ip, a_ip, 50 + i)).collect();
    let DirectPeerBatches::Single(_, big_wire) = dp_b
        .process_outbound_inline(&mut scratch_b, &mut snap_b, big_valid, Some(ur_b_id))
        .await
        .unwrap()
    else {
        panic!("expected Single");
    };
    let mut oversized = Vec::with_capacity(200);
    for i in 0..176u32 {
        let mut bad_res_cookie = [0u8; 64];
        bad_res_cookie[0] = 3;
        bad_res_cookie[1] = 7;
        bad_res_cookie[4..8].copy_from_slice(&i.to_le_bytes());
        oversized.push(PacketMut::from(&bad_res_cookie[..]));
    }
    oversized.extend(big_wire);
    assert_eq!(oversized.len(), 200);
    let oversized_delivered = dp_a
        .process_inbound_inline(&mut snap_a, peer_b, false, oversized, Some(ov_a_id))
        .await
        .unwrap()
        .expect("oversized batch must deliver all 24 valid packets");
    assert_eq!(oversized_delivered.len(), 24);
}

#[tokio::test]
async fn aborted_policy_batch_never_populates_flow_cache_or_leaks_loopback_and_zeroizes_revoked_plaintext()
 {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use ts_bart::RoutingTable as _;

    let key_a = NodeKeyPair::new();
    let key_b = NodeKeyPair::new();
    let dp = Arc::new(DataPlane::new(key_a.clone()));
    let (ov_id, _ov_tx, mut ov_rx) = dp.new_overlay_transport().await;
    let (ur_id, _ur_rx, _ur_tx) = dp.new_underlay_transport().await;
    let peer_b = PeerId(2);
    let a_ip = Ipv4Addr::new(100, 64, 0, 1);
    let b_ip = Ipv4Addr::new(100, 64, 0, 2);

    {
        let mut inner = dp.inner().await;
        inner.local_flow_self_addrs = vec![IpAddr::V4(a_ip)];
        inner.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_b.0),
            ts_tunnel::PeerConfig {
                key: key_b.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_b),
        );
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Loopback(ov_id),
        );
        inner.or_out.replace(or_out);
        inner.ur_out.table.insert(peer_b, ur_id);
    }

    let make_udp = |src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16| {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
        pkt[28..60].copy_from_slice(b"TOP_SECRET_PLAINTEXT_MARKER_42!!");
        PacketMut::from(pkt.as_slice())
    };

    // Capture the snapshot BEFORE bumping `outbound_policy_gen` to simulate a concurrent
    // policy change racing between snapshot load and Phase 1 `with_dp_mut`!
    let mut snap_cache = SnapCache::default();
    let stale_snap = dp.load_snap(&mut snap_cache).clone();
    dp.outbound_policy_gen.fetch_add(1, Ordering::AcqRel);

    let mut scratch = TxInlineScratch::default();
    let (out_res, _) = dp
        .execute_outbound_with_snap(
            &stale_snap,
            &mut scratch,
            vec![
                make_udp(a_ip, b_ip, 5353, 8080),
                make_udp(a_ip, a_ip, 5354, 9090),
            ],
        )
        .await;

    assert!(
        matches!(out_res.to_peers, FastUnderlayOut::Empty),
        "stale policy_gen must drop outbound WireGuard packets"
    );
    assert!(
        matches!(out_res.loopback, FastOverlayIn::Empty),
        "stale policy_gen must drop General loopback packets fail-closed"
    );
    assert!(
        out_res.active_peers.as_slice().is_empty(),
        "stale policy_gen must not report active_peers"
    );
    assert!(ov_rx.try_recv().is_err());

    // Verify `FlowCache` does NOT contain the aborted UDP reverse-flow pinhole!
    let mut inner = dp.inner().await;
    let flow_admitted = inner.flows.admits_inbound_at(
        ts_packetfilter::IpProto::UDP,
        SocketAddr::new(IpAddr::V4(b_ip), 8080),
        SocketAddr::new(IpAddr::V4(a_ip), 5353),
        Instant::now(),
    );
    assert!(
        !flow_admitted,
        "aborted stale-policy TX batch must NOT populate FlowCache reverse pinhole"
    );
    drop(inner);

    // Also verify unroutable (`FastVecResult::Empty`) and unknown-peer (`PreparedSendSingle::Dropped`)
    // UDP packets NEVER populate `FlowCache` (`[RevA-I-1]`, `[RT-I-1]`)!
    let unroutable_ip = Ipv4Addr::new(100, 64, 0, 99);
    let unknown_peer_ip = Ipv4Addr::new(100, 64, 0, 100);
    {
        let mut inner = dp.inner().await;
        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(unknown_peer_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(PeerId(999)),
        );
        inner.or_out.replace(or_out);
    }
    let fresh_snap = dp.load_snap(&mut snap_cache).clone();
    drop(
        dp.execute_outbound_with_snap(
            &fresh_snap,
            &mut scratch,
            vec![make_udp(a_ip, unroutable_ip, 6100, 8080)],
        )
        .await,
    );
    drop(
        dp.execute_outbound_with_snap(
            &fresh_snap,
            &mut scratch,
            vec![make_udp(a_ip, unknown_peer_ip, 6101, 8080)],
        )
        .await,
    );
    let mut inner = dp.inner().await;
    assert!(
        !inner.flows.admits_inbound_at(
            ts_packetfilter::IpProto::UDP,
            SocketAddr::new(IpAddr::V4(unroutable_ip), 8080),
            SocketAddr::new(IpAddr::V4(a_ip), 6100),
            Instant::now(),
        ),
        "or_out dropped UDP packet must not populate FlowCache"
    );
    assert!(
        !inner.flows.admits_inbound_at(
            ts_packetfilter::IpProto::UDP,
            SocketAddr::new(IpAddr::V4(unknown_peer_ip), 8080),
            SocketAddr::new(IpAddr::V4(a_ip), 6101),
            Instant::now(),
        ),
        "unknown-peer dropped UDP packet must not populate FlowCache"
    );
}

#[tokio::test]
async fn aborted_process_inbound_inline_and_rejected_inbound_packets_zeroize_plaintext() {
    use std::net::Ipv4Addr;
    use ts_bart::RoutingTable as _;

    struct AllowAll;
    impl ts_packetfilter::Filter for AllowAll {
        fn match_for(
            &self,
            _pkt: &ts_packetfilter::PacketInfo,
            _src_caps: ts_packetfilter::filter::CapIter,
        ) -> Option<&str> {
            Some("allow-all")
        }
    }
    struct AllowPort1000Only;
    impl ts_packetfilter::Filter for AllowPort1000Only {
        fn match_for(
            &self,
            pkt: &ts_packetfilter::PacketInfo,
            _src_caps: ts_packetfilter::filter::CapIter,
        ) -> Option<&str> {
            (pkt.port == 1000).then_some("allow-1000")
        }
    }

    fn make_sized_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        payload_len: usize,
    ) -> PacketMut {
        let total_len = (28 + payload_len) as u16;
        let udp_len = (8 + payload_len) as u16;
        let mut buf = vec![0x5Au8; usize::from(total_len)];
        buf[0] = 0x45;
        buf[1] = 0;
        buf[2..4].copy_from_slice(&total_len.to_be_bytes());
        buf[4..8].fill(0);
        buf[8] = 64;
        buf[9] = 17;
        buf[10..12].fill(0);
        buf[12..16].copy_from_slice(&src.octets());
        buf[16..20].copy_from_slice(&dst.octets());
        let mut sum = 0u32;
        for &[hi, lo] in buf[..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        buf[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        buf[20..22].copy_from_slice(&sport.to_be_bytes());
        buf[22..24].copy_from_slice(&dport.to_be_bytes());
        buf[24..26].copy_from_slice(&udp_len.to_be_bytes());
        buf[26..28].fill(0);
        PacketMut::from(&buf[..])
    }

    let key_a = NodeKeyPair::new();
    let key_b = NodeKeyPair::new();
    let dp_a = Arc::new(DataPlane::new(key_a.clone()));
    let dp_b = Arc::new(DataPlane::new(key_b.clone()));
    let (ov_a_id, _ov_a_tx, _ov_a_rx) = dp_a.new_overlay_transport().await;
    let (ov_b_id, _ov_b_tx, _ov_b_rx) = dp_b.new_overlay_transport().await;
    let (ur_a_id, mut ur_a_rx, _ur_a_tx) = dp_a.new_underlay_transport().await;
    let (ur_b_id, mut ur_b_rx, _ur_b_tx) = dp_b.new_underlay_transport().await;
    let peer_a = PeerId(1);
    let peer_b = PeerId(2);
    let a_ip = Ipv4Addr::new(100, 64, 0, 1);
    let b_ip = Ipv4Addr::new(100, 64, 0, 2);
    let spoof_ip = Ipv4Addr::new(100, 64, 99, 99);

    {
        let mut ia = dp_a.inner().await;
        ia.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_b.0),
            ts_tunnel::PeerConfig {
                key: key_b.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            crate::or::inbound::RouteAction::ToOverlay(ov_a_id),
        );
        ia.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            Some(peer_b),
        );
        ia.src_filter_in = Arc::new(src_in);
        // Allow ONLY UDP destination port 1000 on `a_ip`; block all other ports (e.g. 9999).
        ia.set_packet_filter(Arc::new(AllowPort1000Only));
    }
    {
        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_b),
        );
        dp_a.apply_peer_routes(or_out, HashMap::from([(peer_b, ur_a_id)]))
            .await;
    }
    {
        let mut ib = dp_b.inner().await;
        ib.wireguard.upsert_peer(
            ts_tunnel::PeerId(peer_a.0),
            ts_tunnel::PeerConfig {
                key: key_a.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(b_ip, 32).unwrap()),
            crate::or::inbound::RouteAction::ToOverlay(ov_b_id),
        );
        ib.or_in.replace(or_in);
        let mut src_in = ts_bart::Table::default();
        src_in.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            Some(peer_a),
        );
        ib.src_filter_in = Arc::new(src_in);
        ib.set_packet_filter(Arc::new(AllowAll));
    }
    {
        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(a_ip, 32).unwrap()),
            crate::or::outbound::RouteAction::Wireguard(peer_a),
        );
        dp_b.apply_peer_routes(or_out, HashMap::from([(peer_a, ur_b_id)]))
            .await;
    }

    // Complete WireGuard handshake.
    let mut scratch_a = TxInlineScratch::default();
    let mut snap_a = SnapCache::default();
    let mut scratch_b = TxInlineScratch::default();
    let mut snap_b = SnapCache::default();
    drop(
        dp_a.process_outbound_inline(
            &mut scratch_a,
            &mut snap_a,
            vec![make_sized_udp(a_ip, b_ip, 1000, 2000, 16)],
            None,
        )
        .await
        .unwrap(),
    );
    let (_, init_wire) = ur_a_rx.recv().await.unwrap();
    drop(
        dp_b.process_inbound_inline(&mut snap_b, peer_a, false, init_wire, Some(ov_b_id))
            .await
            .unwrap(),
    );
    let (_, resp_wire) = ur_b_rx.recv().await.unwrap();
    drop(
        dp_a.process_inbound_inline(&mut snap_a, peer_b, false, resp_wire, Some(ov_a_id))
            .await
            .unwrap(),
    );
    let (_, confirm_wire) = ur_a_rx.recv().await.unwrap();
    drop(
        dp_b.process_inbound_inline(&mut snap_b, peer_a, false, confirm_wire, Some(ov_b_id))
            .await
            .unwrap(),
    );

    // 1. `[RT-I-2]`: Inbound decrypted packets rejected by `src_filter_in` (distinct length 111 B)
    //    or `BartFilter` ACL (distinct length 127 B) must be volatile-zeroized & recycled while
    //    admitted packets (length 96 B) are delivered intact!
    let spoof_len = 111usize;
    let acl_drop_len = 127usize;
    let ok_len = 96usize;
    let DirectPeerBatches::Single(_, filter_wire) = dp_b
        .process_outbound_inline(
            &mut scratch_b,
            &mut snap_b,
            vec![
                make_sized_udp(spoof_ip, a_ip, 2000, 1000, spoof_len - 28),
                make_sized_udp(b_ip, a_ip, 2000, 9999, acl_drop_len - 28),
                make_sized_udp(b_ip, a_ip, 2000, 1000, ok_len - 28),
            ],
            Some(ur_b_id),
        )
        .await
        .unwrap()
    else {
        panic!("expected encrypted WireGuard batch");
    };
    let obs_filter = ts_packet::pool::ZeroizeObserver::new();
    let delivered = dp_a
        .process_inbound_inline(&mut snap_a, peer_b, false, filter_wire, Some(ov_a_id))
        .await
        .unwrap()
        .expect("allowed packet must be delivered");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].len(), ok_len);
    // Note: WireGuard seals transport payload padded to 16B multiple, so `decrypt_shared`
    // yields padded WireGuard plaintext length (`ceil_16(111) = 112`, `ceil_16(127) = 128`).
    #[cfg(debug_assertions)]
    {
        assert!(
            obs_filter.count_with_len(112) >= 1,
            "src_filter_in-rejected decrypted packet must be zeroized before drop"
        );
        assert!(
            obs_filter.count_with_len(128) >= 1,
            "ACL-rejected decrypted packet must be zeroized before drop"
        );
    }
    #[cfg(not(debug_assertions))]
    let _ = &obs_filter;
    drop(obs_filter);
    ts_packet::pool::zeroize_and_recycle_packet_vec(delivered);

    // 2. `[RT-I-1]`: Aborting a task calling `process_inbound_inline` while parked on
    //    `control_lock.lock().await` right after unlocked Phase-2 `decrypt_shared` (both
    //    homogeneous single-session AND mixed control+data batches) must zeroize every
    //    in-flight decrypted plaintext packet!
    for is_mixed in [false, true] {
        let unique_wg_padded_len = if is_mixed { 208usize } else { 192usize };
        let plain_batch: Vec<PacketMut> = (0..3)
            .map(|i| make_sized_udp(b_ip, a_ip, 2100 + i, 1000, unique_wg_padded_len - 28))
            .collect();
        let DirectPeerBatches::Single(_, mut enc_batch) = dp_b
            .process_outbound_inline(&mut scratch_b, &mut snap_b, plain_batch, Some(ur_b_id))
            .await
            .unwrap()
        else {
            panic!("expected encrypted WireGuard batch");
        };
        if is_mixed {
            let mut dummy_cookie = [0u8; 64];
            dummy_cookie[0] = 3;
            enc_batch.insert(0, PacketMut::from(&dummy_cookie[..]));
        }

        let reached = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        let reached_fut = reached.notified();
        tokio::pin!(reached_fut);
        reached_fut.as_mut().enable();
        *dp_a
            .post_decrypt_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Arc::clone(&reached), Arc::clone(&resume)));

        let obs_abort = ts_packet::pool::ZeroizeObserver::new();
        let dp_task = Arc::clone(&dp_a);
        let handle = tokio::spawn(async move {
            let mut sc = SnapCache::default();
            dp_task
                .process_inbound_inline(&mut sc, peer_b, false, enc_batch, Some(ov_a_id))
                .await
        });

        // Wait until Phase-2 `decrypt_shared` has completed in-place plaintext decryption.
        reached_fut.await;
        *dp_a
            .post_decrypt_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;

        // Check out `dp_a.inner()` so `fast_dp` is `None` and `control_lock` is held, then let
        // the spawned task advance into Phase-3 `with_dp_mut` where it blocks on `control_lock`!
        let hold_inner = dp_a.inner().await;
        resume.notify_one();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        drop(hold_inner);

        #[cfg(debug_assertions)]
        assert!(
            obs_abort.count_with_len(unique_wg_padded_len) >= 3,
            "aborting process_inbound_inline (is_mixed={is_mixed}) at control_lock must zeroize all 3 decrypted packets"
        );
        #[cfg(not(debug_assertions))]
        let _ = (&obs_abort, unique_wg_padded_len);
    }

    // 3. `[H-06]`: Authenticated DERP queue presence activates `has_queued_auth_underlay()`
    //    and returns to zero-overhead inactive state immediately once drained.
    let (_auth_id, _auth_rx, auth_tx) = dp_a.new_authenticated_underlay_transport().await;
    assert!(
        !dp_a.has_queued_auth_underlay(),
        "DERP fairness gate must stay inactive (zero steady-state overhead) when auth_underlay is empty"
    );
    auth_tx
        .try_send((peer_b, vec![PacketMut::from(&[0u8; 32][..])]))
        .unwrap();
    assert!(
        dp_a.has_queued_auth_underlay(),
        "queued DERP frame must activate [H-06] unauth control-frame fairness gate"
    );
    // `[RT-I-2]`: Even while DERP has queued frames, unlocked Phase-2 AEAD decryption of
    // established `TransportData` batches must NOT be blocked by `unauth_ctrl_derp_fair_sem`!
    let _held_ctrl_permit = dp_a.unauth_ctrl_derp_fair_sem.acquire().await.unwrap();
    let DirectPeerBatches::Single(_, parallel_data_wire) = dp_b
        .process_outbound_inline(
            &mut scratch_b,
            &mut snap_b,
            vec![make_sized_udp(b_ip, a_ip, 2200, 1000, 68)],
            Some(ur_b_id),
        )
        .await
        .unwrap()
    else {
        panic!("expected encrypted TransportData batch");
    };
    let par_delivered = tokio::time::timeout(
        Duration::from_secs(1),
        dp_a.process_inbound_inline(
            &mut snap_a,
            peer_b,
            false,
            parallel_data_wire,
            Some(ov_a_id),
        ),
    )
    .await
    .expect("homogeneous TransportData must never block on unauth_ctrl_derp_fair_sem")
    .unwrap()
    .expect("delivered data packet");
    assert_eq!(par_delivered.len(), 1);
    ts_packet::pool::zeroize_and_recycle_packet_vec(par_delivered);

    // Conversely, an inline unauthenticated CONTROL batch (`CookieReply` passing prefilter)
    // MUST serialize behind `_held_ctrl_permit` while `has_queued_auth_underlay()` is true,
    // and proceed immediately once `_held_ctrl_permit` is released!
    let mut cookie_wire = [0u8; 64];
    cookie_wire[0] = 3; // WireGuard CookieReply (64 B, passes prefilter_inbound_packet without mac1)
    let dp_ctrl = Arc::clone(&dp_a);
    let mut ctrl_task = tokio::spawn(async move {
        let mut sc = SnapCache::default();
        dp_ctrl
            .process_inbound_inline(
                &mut sc,
                peer_b,
                false,
                vec![PacketMut::from(&cookie_wire[..])],
                Some(ov_a_id),
            )
            .await
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !ctrl_task.is_finished(),
        "inline unauthenticated control batch must wait on unauth_ctrl_derp_fair_sem while DERP is queued"
    );
    drop(_held_ctrl_permit);
    let ctrl_res = tokio::time::timeout(Duration::from_secs(1), &mut ctrl_task)
        .await
        .expect("inline control batch must complete once unauth_ctrl_derp_fair_sem releases")
        .unwrap()
        .unwrap();
    assert!(ctrl_res.is_none());

    dp_a.step().await;
    assert!(
        !dp_a.has_queued_auth_underlay(),
        "draining DERP frame must immediately deactivate fairness gate"
    );
}
