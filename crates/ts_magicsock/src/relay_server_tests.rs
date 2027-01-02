use super::*;
use crate::{DerpSource, MagicSock, RelayedDisco};
use ts_capability::CapabilityVersion;
use ts_keys::NodePrivateKey;

#[tokio::test]
async fn allocate_enforces_distinct_clients_monotonic_lamport_and_expiry() {
    let srv_disco = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();

    let k1 = DiscoPrivateKey::random().public_key();
    let k2 = DiscoPrivateKey::random().public_key();
    assert!(
        srv.allocate_endpoint([k1, k1]).is_none(),
        "identical client keys must be rejected"
    );

    let t0 = Instant::now();
    let ep1 = srv.allocate_endpoint_at([k1, k2], t0).unwrap();
    let ep2 = srv.allocate_endpoint_at([k1, k2], t0).unwrap();
    assert!(ep2.lamport_id > ep1.lamport_id);
    assert_ne!(ep1.vni, ep2.vni);
    assert_eq!(ep1.server_disco, srv_disco.public_key());
    assert_eq!(srv.active_session_count(), 2);

    // Advance past bind lifetime: next allocation GCs the two unbound sessions.
    let t_expired = t0 + DEFAULT_RELAY_BIND_LIFETIME + Duration::from_secs(1);
    let k3 = DiscoPrivateKey::random().public_key();
    let _ep3 = srv.allocate_endpoint_at([k1, k3], t_expired).unwrap();
    let mut st = lock_state(&srv.inner.state);
    st.gc_expired(t_expired);
    assert_eq!(st.sessions_by_vni.len(), 1);
}

#[tokio::test]
async fn full_three_way_bind_and_bidirectional_wireguard_forwarding_between_two_magicsocks() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let srv_disco = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco,
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();

    let a_disco = DiscoPrivateKey::random();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_node = NodePrivateKey::random().public_key();

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();

    // Allocate a relay endpoint for [A, B] on the real UdpRelayServer.
    let ep = srv
        .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
        .expect("relay endpoint allocated");
    assert_eq!(ep.addr_ports, vec![srv.local_addr()]);

    // Drive the background recv loops on both MagicSocks so they complete the 3-way bind
    // handshake + relayed Disco Ping/Pong through `srv` and deliver WireGuard payloads.
    let (a_rx_tx, mut a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump_a = {
        let s = Arc::clone(&sock_a);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if a_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if b_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };

    // Simulate A and B each receiving `CallMeMaybeVia` over DERP for the allocated endpoint.
    let mut via_for_a = disco::seal_call_me_maybe_via(&b_disco, &a_disco.public_key(), &ep)
        .expect("seal via for A");
    let mut via_for_b = disco::seal_call_me_maybe_via(&a_disco, &b_disco.public_key(), &ep)
        .expect("seal via for B");
    assert_eq!(
        sock_a
            .handle_relayed_disco(
                &mut via_for_a,
                DerpSource {
                    node_key: b_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );
    assert_eq!(
        sock_b
            .handle_relayed_disco(
                &mut via_for_b,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );

    // Wait for both sides to confirm their relayed path through `srv`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sock_a.relay_path(&b_disco.public_key()) == Some((srv.local_addr(), ep.vni))
            && sock_b.relay_path(&a_disco.public_key()) == Some((srv.local_addr(), ep.vni))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for A and B to confirm peer-relay path via UdpRelayServer"
        );
        drop(sock_a.send_pings().await);
        drop(sock_b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Send WireGuard datagrams A -> B and B -> A over the confirmed Geneve peer-relay path!
    sock_a
        .send_wireguard(&b_disco.public_key(), b"wg-a-to-b-via-relay")
        .await
        .unwrap();
    let got_at_b = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
        .await
        .expect("B recv timeout")
        .expect("B packet");
    assert_eq!(got_at_b.from_disco, a_disco.public_key());
    assert_eq!(&got_at_b.data[..], b"wg-a-to-b-via-relay");

    sock_b
        .send_wireguard(&a_disco.public_key(), b"wg-b-to-a-via-relay")
        .await
        .unwrap();
    let got_at_a = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
        .await
        .expect("A recv timeout")
        .expect("A packet");
    assert_eq!(got_at_a.from_disco, b_disco.public_key());
    assert_eq!(&got_at_a.data[..], b"wg-b-to-a-via-relay");

    pump_a.abort();
    pump_b.abort();
}

#[tokio::test]
async fn derp_0x08_0x09_allocation_and_smart_failover_from_lossy_direct_to_peer_relay() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let r_disco = DiscoPrivateKey::random();
    let r_node = NodePrivateKey::random().public_key();
    let a_disco = DiscoPrivateKey::random();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_node = NodePrivateKey::random().public_key();

    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        r_disco.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();

    let authorized_requester = a_node;
    let sock_r = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), r_disco.clone(), r_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT)))
            .with_relay_alloc_authorizer(Arc::new(move |req_node, _| {
                *req_node == authorized_requester
            })),
    );
    sock_r.set_relay_server(Some(Arc::clone(&srv)));

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();

    // 1. Unauthorized requester (B) sending 0x08 to R must be refused fail-closed.
    let mut unauth_req = disco::seal_allocate_relay_request(
        &b_disco,
        &r_disco.public_key(),
        [b_disco.public_key(), a_disco.public_key()],
        77,
    )
    .unwrap();
    assert_eq!(
        sock_r
            .handle_relayed_disco(
                &mut unauth_req,
                DerpSource {
                    node_key: b_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );

    // 2. Authorized requester (A) prepares 0x08 -> R returns 0x09 -> A starts bind handshake
    //    and emits 0x07 CallMeMaybeVia for B!
    let mut alloc_req = sock_a
        .prepare_relay_alloc_request(r_disco.public_key(), b_disco.public_key(), b_node, Some(1))
        .unwrap()
        .expect("alloc request prepared");
    let RelayedDisco::Reply {
        to,
        frame: mut alloc_resp,
    } = sock_r
        .handle_relayed_disco(
            &mut alloc_req,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await
    else {
        panic!("expected 0x09 AllocateUDPRelayEndpointResponse from R");
    };
    assert_eq!(to, a_node);

    let (a_rx_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump_a = {
        let s = Arc::clone(&sock_a);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if a_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if b_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };

    assert_eq!(
        sock_a
            .handle_relayed_disco(
                &mut alloc_resp,
                DerpSource {
                    node_key: r_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );
    let vias = sock_a.drain_via_announcements();
    assert_eq!(vias.len(), 1);
    assert_eq!(vias[0].target_node, b_node);
    let mut via_frame = vias[0].frame.clone();
    assert_eq!(
        sock_b
            .handle_relayed_disco(
                &mut via_frame,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sock_a.relay_path(&b_disco.public_key()).is_some()
            && sock_b.relay_path(&a_disco.public_key()).is_some()
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        drop(sock_a.send_pings().await);
        drop(sock_b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Simulate a degraded direct path on A -> B (220ms RTT + 50% probe loss) while the
    //    Peer Relay path via R is fast (~1ms, 0% loss): Auto smart selection must choose
    //    PeerRelay instead of sticking to the lossy direct leg!
    let b_direct_addr = sock_b.local_addr().unwrap();
    sock_a.inject_direct_sample_for_test(
        b_disco.public_key(),
        b_direct_addr,
        Duration::from_millis(220),
        2,
    );
    assert_eq!(sock_a.best_addr(&b_disco.public_key()), Some(b_direct_addr));
    let summary = sock_a
        .peer_udp_path_summary(&b_disco.public_key())
        .expect("active udp summary");
    assert_eq!(
        summary.leg,
        crate::quality::ActiveUdpLeg::PeerRelay,
        "degraded high-RTT/lossy direct path must automatically fail over to fast PeerRelay"
    );

    sock_a
        .send_wireguard(&b_disco.public_key(), b"smart-routed-over-relay")
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
        .await
        .expect("B recv timeout")
        .expect("B packet");
    assert_eq!(got.from_addr, srv.local_addr());
    assert_eq!(&got.data[..], b"smart-routed-over-relay");

    pump_a.abort();
    pump_b.abort();
}

#[tokio::test]
async fn dual_stack_v6_relay_server_forwards_ipv4_clients_and_relay_only_blocks_direct() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let srv_disco = DiscoPrivateKey::random();
    let Ok(srv) = UdpRelayServer::bind(
        0,
        true,
        srv_disco,
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    else {
        return;
    };
    srv.allow_loopback_for_test();
    let v4_relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv.port());

    let a_disco = DiscoPrivateKey::random();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_node = NodePrivateKey::random().public_key();

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();
    sock_a.set_path_policy(crate::quality::PathPolicy::RelayOnly);
    sock_b.set_path_policy(crate::quality::PathPolicy::RelayOnly);

    // Even with a fake direct sample injected, `RelayOnly` must refuse direct selection and
    // `ping_now` must send zero direct P2P probes.
    let b_direct = sock_b.local_addr().unwrap();
    sock_a.inject_direct_sample_for_test(
        b_disco.public_key(),
        b_direct,
        Duration::from_millis(2),
        0,
    );
    assert!(
        sock_a
            .select_udp_leg(&b_disco.public_key(), Instant::now())
            .is_none()
    );
    assert_eq!(
        sock_a
            .ping_now(&b_disco.public_key(), Duration::from_millis(50))
            .await
            .unwrap(),
        None
    );

    let ep = srv
        .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
        .expect("dual-stack relay endpoint allocated");
    assert_eq!(ep.addr_ports, vec![v4_relay_addr]);

    let (a_rx_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump_a = {
        let s = Arc::clone(&sock_a);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if a_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if b_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };

    let mut via_for_a = disco::seal_call_me_maybe_via(&b_disco, &a_disco.public_key(), &ep)
        .expect("seal via for A");
    let mut via_for_b = disco::seal_call_me_maybe_via(&a_disco, &b_disco.public_key(), &ep)
        .expect("seal via for B");
    drop(
        sock_a
            .handle_relayed_disco(
                &mut via_for_a,
                DerpSource {
                    node_key: b_node,
                    region_id: 1,
                },
            )
            .await,
    );
    drop(
        sock_b
            .handle_relayed_disco(
                &mut via_for_b,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                },
            )
            .await,
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sock_a.has_udp_path(&b_disco.public_key()) && sock_b.has_udp_path(&a_disco.public_key())
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        drop(sock_a.send_pings().await);
        drop(sock_b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    sock_a
        .send_wireguard(&b_disco.public_key(), b"dual-stack-relay-only-ok")
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
        .await
        .expect("B recv timeout")
        .expect("B packet");
    assert_eq!(got.from_addr, v4_relay_addr);
    assert_eq!(&got.data[..], b"dual-stack-relay-only-ok");

    pump_a.abort();
    pump_b.abort();
}

#[tokio::test]
async fn p1_2_and_h3_pre_crypto_vni_gate_pair_cap_random_vni_and_dynamic_private_filter() {
    let r_disco = DiscoPrivateKey::random();
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let c_disco = DiscoPrivateKey::random();

    // Dynamic IP source returning both RFC 1918 `10.20.30.40` and public `198.51.100.77`.
    let dyn_ips: DynamicRelayIps = Arc::new(|| {
        vec![
            "10.20.30.40".parse().unwrap(),
            "198.51.100.77".parse().unwrap(),
        ]
    });
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        r_disco.clone(),
        vec![],
        dyn_ips,
    )
    .await
    .expect("bind relay server");
    let relay_port = srv.port();

    // 1. P2-11: By default (`allow_private_addrs == false`), RFC 1918 dynamic IPs are withheld.
    let ep_victim = srv
        .allocate_endpoint([a_disco.public_key(), c_disco.public_key()])
        .expect("allocate victim {A, C}");
    assert_eq!(
        ep_victim.addr_ports,
        vec![SocketAddr::new(
            "198.51.100.77".parse().unwrap(),
            relay_port
        )],
        "RFC1918 dynamic relay IPs must not be advertised unless allow_private_addrs is enabled"
    );
    srv.set_allow_private_addrs(true);
    let ep_priv = srv
        .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
        .expect("allocate {A, B} #1");
    assert_eq!(ep_priv.addr_ports.len(), 2);

    // 2. H-3: Pair `{A, B}` flooding 100 allocations MUST be capped to `MAX_RELAY_SESSIONS_PER_PAIR`
    // (2) and MUST NOT evict `{A, C}`'s session (`ep_victim.vni`)!
    let mut last_ab_vnis = Vec::new();
    for _ in 0..40 {
        let ep = srv
            .allocate_endpoint([a_disco.public_key(), b_disco.public_key()])
            .expect("allocate {A, B}");
        assert_ne!(ep.vni, 0);
        last_ab_vnis.push(ep.vni);
    }
    // VNIs must not be consecutive `1, 2, 3...`
    assert!(
        last_ab_vnis.windows(2).any(|w| w[1] != w[0] + 1),
        "VNIs must be randomly allocated across 24-bit space"
    );
    {
        let st = lock_state(&srv.inner.state);
        assert!(
            st.sessions_by_vni.contains_key(&ep_victim.vni),
            "flooding allocations for pair {{A, B}} must never evict victim pair {{A, C}}'s VNI"
        );
        let ab_count = st
            .sessions_by_vni
            .values()
            .filter(|s| s.involves(&a_disco.public_key()) && s.involves(&b_disco.public_key()))
            .count();
        assert!(
            ab_count <= MAX_RELAY_SESSIONS_PER_PAIR,
            "pair {{A, B}} sessions ({ab_count}) exceeded MAX_RELAY_SESSIONS_PER_PAIR"
        );
    }

    // 3. P1-2: Unallocated VNI control packet MUST be rejected pre-crypto without issuing any
    // challenge or creating state.
    let unallocated_vni = (1..1000u32)
        .find(|v| !lock_state(&srv.inner.state).sessions_by_vni.contains_key(v))
        .unwrap();
    let relay_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);
    let attacker_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bogus_bind = disco::seal_relay_bind(
        &a_disco,
        &r_disco.public_key(),
        RelayHandshakeCommon {
            vni: unallocated_vni,
            generation: 7,
            remote_key: b_disco.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    let wire = disco::geneve_encap_disco(unallocated_vni, true, &bogus_bind);
    attacker_sock.send_to(&wire, relay_local).await.unwrap();
    let mut ch_buf = [0u8; 512];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(60),
            attacker_sock.recv_from(&mut ch_buf)
        )
        .await
        .is_err(),
        "control frame on unallocated VNI must be dropped pre-crypto with no reply"
    );

    // 4. H-3 & M-3b: Unilateral bind (`only A binds, B never binds`) must NOT extend session
    // expiry to `300s`, and re-binding with `generation <= bound.generation` must be ignored.
    let active_vni = *last_ab_vnis.last().unwrap();
    let bind_gen_5 = disco::seal_relay_bind(
        &a_disco,
        &r_disco.public_key(),
        RelayHandshakeCommon {
            vni: active_vni,
            generation: 5,
            remote_key: b_disco.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    attacker_sock
        .send_to(
            &disco::geneve_encap_disco(active_vni, true, &bind_gen_5),
            relay_local,
        )
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), attacker_sock.recv_from(&mut ch_buf))
        .await
        .expect("challenge timeout")
        .expect("challenge packet");
    let (_, _, off) = disco::geneve_prefix(&ch_buf[..n]).unwrap();
    let mut inner = ch_buf[off..n].to_vec();
    let Inbound::BindUdpRelayEndpointChallenge { common, .. } =
        disco::open(&a_disco, &mut inner).unwrap()
    else {
        panic!("expected challenge");
    };
    let ans = disco::seal_relay_bind_answer(
        &a_disco,
        &r_disco.public_key(),
        RelayHandshakeCommon {
            vni: active_vni,
            generation: 5,
            remote_key: b_disco.public_key(),
            challenge: common.challenge,
        },
    )
    .unwrap();
    attacker_sock
        .send_to(
            &disco::geneve_encap_disco(active_vni, true, &ans),
            relay_local,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    {
        let st = lock_state(&srv.inner.state);
        let sess = st.sessions_by_vni.get(&active_vni).expect("active session");
        assert!(!sess.both_bound());
        assert!(
            sess.expires_at.saturating_duration_since(Instant::now())
                <= DEFAULT_RELAY_BIND_LIFETIME + Duration::from_secs(1),
            "unilateral bind must remain bounded by 30s bind_lifetime, not 300s steady_state_lifetime"
        );
    }

    // Stale `generation = 5` bind from another socket must NOT issue a challenge once gen 5 is bound.
    let spoof_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    spoof_sock
        .send_to(
            &disco::geneve_encap_disco(active_vni, true, &bind_gen_5),
            relay_local,
        )
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(60), spoof_sock.recv_from(&mut ch_buf))
            .await
            .is_err(),
        "re-bind with generation <= bound.generation must be rejected"
    );
}

#[tokio::test]
async fn h04_single_client_flood_cannot_starve_global_bucket_and_static_eps_skip_dynamic_ips() {
    use std::sync::atomic::AtomicUsize;

    let dyn_calls = Arc::new(AtomicUsize::new(0));
    let dyn_calls_cb = Arc::clone(&dyn_calls);
    let srv_key = DiscoPrivateKey::random();
    let static_ep: SocketAddr = "198.51.100.88:40100".parse().unwrap();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_key.clone(),
        vec![static_ep],
        Arc::new(move || {
            dyn_calls_cb.fetch_add(1, Ordering::Relaxed);
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]
        }),
    )
    .await
    .unwrap();
    let relay_local = srv.local_addr();

    // Allocating when `static_endpoints` is non-empty must NOT invoke `dynamic_ips` (`getifaddrs`).
    let attacker = DiscoPrivateKey::random();
    let honest_a = DiscoPrivateKey::random();
    let honest_b = DiscoPrivateKey::random();
    let mut attacker_vnis = Vec::new();
    for _ in 0..12 {
        let decoy = DiscoPrivateKey::random().public_key();
        let ep = srv
            .allocate_endpoint([attacker.public_key(), decoy])
            .expect("attacker VNI");
        attacker_vnis.push((ep.vni, decoy));
    }
    let honest_ep = srv
        .allocate_endpoint([honest_a.public_key(), honest_b.public_key()])
        .expect("honest VNI");
    assert_eq!(
        dyn_calls.load(Ordering::Relaxed),
        0,
        "static_endpoints must bypass dynamic_ips enumeration"
    );

    // Attacker floods 300 control frames across its 12 VNIs from distinct attacker source IPs
    // (avoiding `127.0.0.1`'s `src_pre_aead_buckets` slot, which `honest_sock` shares on macOS
    // loopback); per-client/per-source quotas must contain the flood so honest_a can still
    // immediately bind on `honest_ep.vni` over the live UDP socket.
    let honest_slot = src_pre_aead_slot(
        &srv.inner.src_bucket_hasher,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    let mut distinct_addrs = (1u8..=250).filter_map(|last| {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, last));
        (src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip) != honest_slot)
            .then_some(SocketAddr::new(ip, 50_000))
    });
    let attacker_addr_1 = distinct_addrs.next().expect("attacker_addr_1");
    let attacker_addr_2 = distinct_addrs.next().expect("attacker_addr_2");
    for (i, &(vni, decoy)) in attacker_vnis.iter().cycle().take(300).enumerate() {
        let mut bogus = disco::seal_relay_bind(
            &attacker,
            &srv_key.public_key(),
            RelayHandshakeCommon {
                vni,
                generation: (i as u32) + 1,
                remote_key: decoy,
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        // Corrupt AEAD tag so it mimics a cheap spoofed flood under `attacker`'s sender_pub.
        let last = bogus.len() - 1;
        bogus[last] ^= 0xff;
        srv.inner
            .handle_control_disco(&mut bogus, attacker_addr_1, None, vni, Instant::now())
            .await;
    }

    let honest_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let honest_bind = disco::seal_relay_bind(
        &honest_a,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: honest_ep.vni,
            generation: 1,
            remote_key: honest_b.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    honest_sock
        .send_to(
            &disco::geneve_encap_disco(honest_ep.vni, true, &honest_bind),
            relay_local,
        )
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), honest_sock.recv_from(&mut buf))
        .await
        .expect("honest client must NOT be starved by another client's control flood")
        .unwrap();
    assert!(n > 20);

    // [D-M01] Attacker sharing a VNI with `honest_a` spoofs `sender_pub = honest_a` on 120
    // corrupted control frames; `honest_a`'s `client_ctrl_buckets` must NOT be drained so
    // `honest_a` can still bind a brand-new VNI with `honest_b`.
    let shared_ep = srv
        .allocate_endpoint([attacker.public_key(), honest_a.public_key()])
        .expect("shared VNI");
    let spoof_template = disco::seal_relay_bind(
        &honest_a,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: shared_ep.vni,
            generation: 1,
            remote_key: attacker.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    let mut spoof_inner = spoof_template;
    let slast = spoof_inner.len() - 1;
    spoof_inner[slast] ^= 0xa5;
    for _ in 0..120 {
        let mut frame = spoof_inner.clone();
        srv.inner
            .handle_control_disco(
                &mut frame,
                attacker_addr_2,
                None,
                shared_ep.vni,
                Instant::now(),
            )
            .await;
    }

    let honest_ep2 = srv
        .allocate_endpoint([honest_a.public_key(), honest_b.public_key()])
        .expect("second honest VNI");
    let honest_bind2 = disco::seal_relay_bind(
        &honest_a,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: honest_ep2.vni,
            generation: 2,
            remote_key: honest_b.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    honest_sock
        .send_to(
            &disco::geneve_encap_disco(honest_ep2.vni, true, &honest_bind2),
            relay_local,
        )
        .await
        .unwrap();
    let (n2, _) = tokio::time::timeout(Duration::from_secs(1), honest_sock.recv_from(&mut buf))
        .await
        .expect("spoofed victim sender_pub must not starve victim client_ctrl_buckets")
        .unwrap();
    assert!(n2 > 20);
}

#[tokio::test]
async fn h03_m11_drop_udp_relay_server_releases_socket_and_expired_forward_prunes_aux() {
    let srv_key = DiscoPrivateKey::random();
    let a_key = DiscoPrivateKey::random();
    let b_key = DiscoPrivateKey::random();

    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_key.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    let bound_addr = srv.local_addr();

    // Populate `disco_boxes` and `client_ctrl_buckets` for `a_key`, then expire the VNI and
    // hit `forward_steady_state` (`[M-11]`).
    let ep = srv
        .allocate_endpoint([a_key.public_key(), b_key.public_key()])
        .expect("allocated VNI");
    let mut bind_frame = disco::seal_relay_bind(
        &a_key,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 1,
            remote_key: b_key.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    let from_a: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    srv.inner
        .handle_control_disco(&mut bind_frame, from_a, None, ep.vni, Instant::now())
        .await;
    {
        let mut st = lock_state(&srv.inner.state);
        assert!(st.disco_boxes.contains_key(&a_key.public_key()));
        assert!(st.client_ctrl_buckets.contains_key(&a_key.public_key()));
        st.sessions_by_vni.get_mut(&ep.vni).unwrap().expires_at =
            Instant::now() - Duration::from_secs(1);
    }
    let steady_wire = disco::geneve_encap_wireguard(ep.vni, b"expired-steady");
    srv.inner
        .forward_steady_state(&steady_wire, from_a, None, ep.vni, Instant::now())
        .await;
    {
        let st = lock_state(&srv.inner.state);
        assert!(st.sessions_by_vni.is_empty());
        assert!(
            st.disco_boxes.is_empty() && st.client_ctrl_buckets.is_empty(),
            "expired VNI removal in forward_steady_state must prune disco_boxes and client_ctrl_buckets"
        );
    }

    // `[H-03]`: Dropping the sole `Arc<UdpRelayServer>` must break any background pump cycle
    // and immediately release the bound UDP port for rebinding.
    drop(srv);
    tokio::task::yield_now().await;
    let rebound = UdpRelayServer::bind_on(
        bound_addr,
        srv_key,
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .expect("dropping UdpRelayServer must release UDP socket immediately without Arc leak");
    assert_eq!(rebound.local_addr(), bound_addr);
    rebound.shutdown().await;
}

#[tokio::test]
async fn h04_cross_vni_src_pre_aead_and_answer_bucket_isolation() {
    let srv_key = DiscoPrivateKey::random();
    let a_key = DiscoPrivateKey::random();
    let b_key = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_key.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();

    let ip_v4: IpAddr = "198.51.100.77".parse().unwrap();
    let ip_v6_a: IpAddr = "2001:db8:aaaa:1111::1".parse().unwrap();
    let ip_v6_b: IpAddr = "2001:db8:aaaa:9999::2".parse().unwrap();
    // `src_pre_aead_slot` is VNI-independent and collapses IPv6 `/48`.
    assert_eq!(
        src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip_v6_a),
        src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip_v6_b)
    );
    let _ = src_pre_aead_slot(&srv.inner.src_bucket_hasher, ip_v4);

    let ep = srv
        .allocate_endpoint([a_key.public_key(), b_key.public_key()])
        .expect("allocated VNI");
    let from_a: SocketAddr = "198.51.100.77:55555".parse().unwrap();
    let now = Instant::now();
    let mut bind_frame = disco::seal_relay_bind(
        &a_key,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 1,
            remote_key: b_key.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    srv.inner
        .handle_control_disco(&mut bind_frame, from_a, None, ep.vni, now)
        .await;

    let challenge = {
        let mut st = lock_state(&srv.inner.state);
        // Drain `ctrl_bucket`, `client_ctrl_buckets`, and `global_ctrl_bucket` (0x04 path).
        let a_pub = a_key.public_key();
        if let Some(cb) = st.client_ctrl_buckets.get_mut(&a_pub) {
            while cb.try_take(now) {}
        }
        while st.global_ctrl_bucket.try_take(now) {}
        let sess = st.sessions_by_vni.get_mut(&ep.vni).unwrap();
        let slot_idx = sess.slot_index(&a_pub).unwrap();
        while sess.slots[slot_idx].ctrl_bucket.try_take(now) {}
        sess.slots[slot_idx]
            .pending
            .iter()
            .flatten()
            .next()
            .expect("pending challenge must exist")
            .challenge
    };

    // Challenge-matched 0x06 answer must still bind using isolated `answer_ctrl_bucket`.
    let mut ans = disco::seal_relay_bind_answer(
        &a_key,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 1,
            remote_key: b_key.public_key(),
            challenge,
        },
    )
    .unwrap();
    srv.inner
        .handle_control_disco(&mut ans, from_a, None, ep.vni, now)
        .await;
    let bound = {
        let st = lock_state(&srv.inner.state);
        let sess = st.sessions_by_vni.get(&ep.vni).unwrap();
        let idx = sess.slot_index(&a_key.public_key()).unwrap();
        sess.slots[idx].bound.map(|b| b.addr)
    };
    assert_eq!(
        bound,
        Some(from_a),
        "0x06 answer must remain isolated from 0x04 ctrl buckets"
    );
    srv.shutdown().await;
}

#[test]
fn post_93fc38e_relay_server_per_slot_bucket_and_rx_local_ip_sanitization() {
    let now = Instant::now();
    let a = DiscoPrivateKey::random().public_key();
    let b = DiscoPrivateKey::random().public_key();
    let mut s1 = ClientSlot::new(a, b, now);
    let mut s2 = ClientSlot::new(b, a, now);
    while s1.soft_unbound_pre_aead_bucket.try_take(now) {}
    assert!(!s1.soft_unbound_pre_aead_bucket.try_take(now));
    assert!(s2.soft_unbound_pre_aead_bucket.try_take(now));

    let public_bind: IpAddr = "198.51.100.1".parse().unwrap();
    let loop_bind: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(
        sanitize_rx_local_ip(public_bind, Some("127.0.0.1".parse().unwrap())),
        None
    );
    assert_eq!(
        sanitize_rx_local_ip(public_bind, Some("0.0.0.0".parse().unwrap())),
        None
    );
    assert_eq!(
        sanitize_rx_local_ip(public_bind, Some("224.0.0.1".parse().unwrap())),
        None
    );
    assert_eq!(
        sanitize_rx_local_ip(public_bind, Some("100.64.0.5".parse().unwrap())),
        None
    );
    assert_eq!(
        sanitize_rx_local_ip(public_bind, Some("198.51.100.2".parse().unwrap())),
        Some("198.51.100.2".parse().unwrap())
    );
    assert_eq!(
        sanitize_rx_local_ip(loop_bind, Some("127.0.0.1".parse().unwrap())),
        Some("127.0.0.1".parse().unwrap())
    );
}

#[tokio::test]
async fn post_e7ead44_relay_server_cached_box_0x05_and_torsion_rejection() {
    let srv_key = DiscoPrivateKey::random();
    let a_key = DiscoPrivateKey::random();
    let b_key = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind(0, false, srv_key.clone(), Vec::new(), Arc::new(Vec::new))
        .await
        .unwrap();
    // Self key and non-contributory key are rejected by `is_valid_client_disco`.
    assert!(!srv.inner.is_valid_client_disco(&srv_key.public_key()));
    assert!(
        !srv.inner
            .is_valid_client_disco(&DiscoPublicKey::from([0u8; 32]))
    );
    assert!(srv.inner.is_valid_client_disco(&a_key.public_key()));
    assert!(
        !srv.inner
            .is_plausible_client_disco_wire(&DiscoPublicKey::from([0u8; 32]))
    );
    assert!(
        srv.inner
            .is_plausible_client_disco_wire(&a_key.public_key())
    );

    let mut non_canon = a_key.public_key().to_bytes();
    non_canon[31] |= 0x80;
    assert!(
        !srv.inner
            .is_plausible_client_disco_wire(&DiscoPublicKey::from(non_canon))
    );

    // Cached-box `seal_relay_bind_challenge_with_box` produces bytes decryptable by peer A.
    let cbox = disco::precompute_box(&srv_key, &a_key.public_key());
    let common = RelayHandshakeCommon {
        vni: 77,
        generation: 1,
        remote_key: b_key.public_key(),
        challenge: [0x55u8; 32],
    };
    let mut wire =
        disco::seal_relay_bind_challenge_with_box(srv_key.public_key(), &cbox, common).unwrap();
    match disco::open(&a_key, &mut wire).unwrap() {
        disco::Inbound::BindUdpRelayEndpointChallenge {
            common: got,
            sender,
            ..
        } => {
            assert_eq!(sender, srv_key.public_key());
            assert_eq!(got.vni, 77);
            assert_eq!(got.challenge, [0x55u8; 32]);
        }
        other => panic!("unexpected disco message: {other:?}"),
    }
    srv.shutdown().await;
}

#[tokio::test]
async fn post_33064f1_pre_aead_unbound_flood_cannot_starve_slot_and_torsion_pair_rejected() {
    let srv_key = DiscoPrivateKey::random();
    let a_key = DiscoPrivateKey::random();
    let b_key = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_key.clone(),
        vec!["127.0.0.1:41642".parse().unwrap()],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();

    // Pairwise torsion check rejects exact same key pair `[a, a]`.
    assert!(
        srv.allocate_endpoint([a_key.public_key(), a_key.public_key()])
            .is_none()
    );

    let ep = srv
        .allocate_endpoint([a_key.public_key(), b_key.public_key()])
        .unwrap();
    let mut bogus_bind = disco::seal_relay_bind(
        &a_key,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 1,
            remote_key: b_key.public_key(),
            challenge: [0u8; 32],
        },
    )
    .unwrap();
    let last = bogus_bind.len() - 1;
    bogus_bind[last] ^= 0xff;
    let now = Instant::now();
    // Unbound spoofed packets from 10 distinct IPs must never drain `global_pre_aead_bucket`.
    for i in 0..10u8 {
        let src: SocketAddr = format!("198.51.100.{}:41641", i + 1).parse().unwrap();
        for _ in 0..100 {
            srv.inner
                .handle_control_disco(&mut bogus_bind.clone(), src, None, ep.vni, now)
                .await;
        }
    }
    let mut real_bind = disco::seal_relay_bind(
        &a_key,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 2,
            remote_key: b_key.public_key(),
            challenge: [0u8; 32],
        },
    )
    .unwrap();
    {
        let st = lock_state(&srv.inner.state);
        assert!(
            st.global_pre_aead_bucket.millitokens > 0,
            "spoofed unbound flood must not exhaust global pre-AEAD bucket"
        );
    }
    srv.inner
        .handle_control_disco(
            &mut real_bind,
            "198.51.100.250:41641".parse().unwrap(),
            None,
            ep.vni,
            now,
        )
        .await;
    {
        let st = lock_state(&srv.inner.state);
        assert!(
            st.sessions_by_vni[&ep.vni].slots[0]
                .pending
                .iter()
                .any(Option::is_some)
        );
    }
    srv.shutdown().await;
}

#[tokio::test]
async fn post_7f7a06a_relay_bound_bad_aead_preserves_slot_and_uncontested_reserve() {
    let srv_key = DiscoPrivateKey::random();
    let a_key = DiscoPrivateKey::random();
    let b_key = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_key.clone(),
        vec!["127.0.0.1:3478".parse().unwrap()],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    let ep = srv
        .allocate_endpoint([a_key.public_key(), b_key.public_key()])
        .unwrap();
    let now = Instant::now();
    let bound_addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    {
        let mut st = lock_state(&srv.inner.state);
        st.sessions_by_vni.get_mut(&ep.vni).unwrap().slots[0].bound = Some(BoundPeer {
            addr: bound_addr,
            socket_idx: 0,
            local_ip: None,
            generation: 1,
            gso_disabled: false,
        });
    }
    let before_soft = {
        let st = lock_state(&srv.inner.state);
        st.sessions_by_vni[&ep.vni].slots[0]
            .soft_unbound_pre_aead_bucket
            .millitokens
    };
    let mut forged = disco::seal_relay_bind(
        &a_key,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 2,
            remote_key: b_key.public_key(),
            challenge: [0u8; 32],
        },
    )
    .unwrap();
    let last = forged.len() - 1;
    forged[last] ^= 0xff;
    srv.inner
        .handle_control_disco(&mut forged, bound_addr, None, ep.vni, now)
        .await;
    let after_soft = {
        let st = lock_state(&srv.inner.state);
        st.sessions_by_vni[&ep.vni].slots[0]
            .soft_unbound_pre_aead_bucket
            .millitokens
    };
    assert_eq!(
        after_soft, before_soft,
        "forged packet from exact bound SocketAddr must not debit soft_unbound_pre_aead_bucket"
    );

    // Seed global bucket near the uncontested reserve so the 400-packet multi-IP unbound flood
    // genuinely hits GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE (`post-35f8b10` Slice 2).
    {
        let mut st = lock_state(&srv.inner.state);
        st.global_pre_aead_bucket.millitokens =
            u64::from(GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE + 350) * 1000;
        st.global_pre_aead_bucket.last_refill = now;
    }
    for i in 0..400u32 {
        let ip = format!("198.51.100.{}:40001", (i % 250) + 1);
        let mut pkt = forged.clone();
        srv.inner
            .handle_control_disco(&mut pkt, ip.parse().unwrap(), None, ep.vni, now)
            .await;
    }
    // Uncontested-first admission spends headroom above GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE while
    // debiting the per-slot soft bucket (leaving the shared aggregate untouched), so once the
    // uncontested headroom runs dry the flooding slot halts strictly at the uncontested reserve.
    let floor = u64::from(GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE) * 1000;
    let rem = lock_state(&srv.inner.state)
        .global_pre_aead_bucket
        .millitokens;
    assert!(
        rem >= floor,
        "single-VNI multi-IP flood drained global bucket below uncontested reserve {floor}: {rem}"
    );
    let agg_mt = lock_state(&srv.inner.state)
        .aggregate_soft_unbound_bucket
        .millitokens;
    assert_eq!(
        agg_mt,
        u64::from(AGGREGATE_SOFT_UNBOUND_PRE_AEAD_BURST) * 1000,
        "single-VNI multi-IP flood must leave aggregate_soft_unbound_bucket untouched"
    );
    for i in 0..100u32 {
        let ip = format!("198.51.100.{}:40001", (i % 250) + 1);
        let mut pkt = forged.clone();
        srv.inner
            .handle_control_disco(&mut pkt, ip.parse().unwrap(), None, ep.vni, now)
            .await;
    }
    let rem_after_more = lock_state(&srv.inner.state)
        .global_pre_aead_bucket
        .millitokens;
    assert_eq!(
        rem_after_more, floor,
        "single-VNI multi-IP flood must halt strictly at uncontested reserve={floor}"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn post_35f8b10_relay_exact_bound_port_and_aggregate_soft_unbound_reserve() {
    let srv_key = DiscoPrivateKey::random();
    let a_key = DiscoPrivateKey::random();
    let b_key = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_key.clone(),
        vec!["127.0.0.1:3478".parse().unwrap()],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    let ep = srv
        .allocate_endpoint([a_key.public_key(), b_key.public_key()])
        .unwrap();
    let now = Instant::now();
    let bound_addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
    let diff_port: SocketAddr = "198.51.100.10:40001".parse().unwrap();
    {
        let mut st = lock_state(&srv.inner.state);
        st.sessions_by_vni.get_mut(&ep.vni).unwrap().slots[0].bound = Some(BoundPeer {
            addr: bound_addr,
            socket_idx: 0,
            local_ip: None,
            generation: 1,
            gso_disabled: false,
        });
        st.aggregate_soft_unbound_bucket.millitokens = 0;
        st.aggregate_soft_unbound_bucket.last_refill = now;
        st.global_pre_aead_bucket.millitokens =
            u64::from(GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE) * 1000;
        st.global_pre_aead_bucket.last_refill = now;
    }
    let mut forged = disco::seal_relay_bind(
        &a_key,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 2,
            remote_key: b_key.public_key(),
            challenge: [0u8; 32],
        },
    )
    .unwrap();
    let last = forged.len() - 1;
    forged[last] ^= 0xff;
    let src_before = {
        let st = lock_state(&srv.inner.state);
        st.src_pre_aead_buckets[src_pre_aead_slot(&srv.inner.src_bucket_hasher, diff_port.ip())]
            .millitokens()
    };
    srv.inner
        .handle_control_disco(&mut forged.clone(), diff_port, None, ep.vni, now)
        .await;
    // Same-IP different port must hit unbound `src_pre_aead_buckets` and stop at uncontested reserve.
    let src_after = {
        let st = lock_state(&srv.inner.state);
        assert_eq!(
            st.global_pre_aead_bucket.millitokens,
            u64::from(GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE) * 1000
        );
        st.src_pre_aead_buckets[src_pre_aead_slot(&srv.inner.src_bucket_hasher, diff_port.ip())]
            .millitokens()
    };
    assert!(src_after < src_before);

    // Exact bound `SocketAddr` may still consume below GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE.
    srv.inner
        .handle_control_disco(&mut forged, bound_addr, None, ep.vni, now)
        .await;
    let rem_after_bound = lock_state(&srv.inner.state)
        .global_pre_aead_bucket
        .millitokens;
    assert_eq!(
        rem_after_bound,
        u64::from(GLOBAL_UNCONTESTED_PRE_AEAD_RESERVE - 1) * 1000
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn global_session_table_evicts_oldest_session_instead_of_rejecting_new_pair() {
    let srv_key = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_key.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    let t0 = Instant::now();
    let mut first_vni = None;
    let mut first_key = None;
    for i in 0..MAX_RELAY_SESSIONS {
        let a_key = DiscoPrivateKey::random();
        let b_key = DiscoPrivateKey::random();
        let ep = srv
            .allocate_endpoint_at(
                [a_key.public_key(), b_key.public_key()],
                t0 + Duration::from_millis(i as u64),
            )
            .expect("allocation below global cap must succeed");
        if i == 0 {
            first_vni = Some(ep.vni);
            first_key = Some((a_key, b_key));
        }
    }
    let (first_a, first_b) = first_key.unwrap();
    let first_vni = first_vni.unwrap();
    // Populate auxiliary per-client tables for the session that global eviction
    // is about to remove; eviction must prune them rather than retaining an
    // unbounded map for keys with no live VNI.
    let mut bind_frame = disco::seal_relay_bind(
        &first_a,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: first_vni,
            generation: 1,
            remote_key: first_b.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    let from_a: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    srv.inner
        .handle_control_disco(&mut bind_frame, from_a, None, first_vni, Instant::now())
        .await;
    let mut bind_frame_b = disco::seal_relay_bind(
        &first_b,
        &srv_key.public_key(),
        RelayHandshakeCommon {
            vni: first_vni,
            generation: 1,
            remote_key: first_a.public_key(),
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    let from_b: SocketAddr = "127.0.0.1:54322".parse().unwrap();
    srv.inner
        .handle_control_disco(&mut bind_frame_b, from_b, None, first_vni, Instant::now())
        .await;
    {
        let st = lock_state(&srv.inner.state);
        assert!(st.disco_boxes.contains_key(&first_a.public_key()));
        assert!(st.disco_boxes.contains_key(&first_b.public_key()));
        assert!(st.client_ctrl_buckets.contains_key(&first_a.public_key()));
        assert!(st.client_ctrl_buckets.contains_key(&first_b.public_key()));
    }
    let a = DiscoPrivateKey::random().public_key();
    let b = DiscoPrivateKey::random().public_key();
    let new_ep = srv
        .allocate_endpoint_at(
            [a, b],
            t0 + Duration::from_millis(MAX_RELAY_SESSIONS as u64),
        )
        .expect("full table must evict the oldest session, not lock out a new pair");
    {
        let st = lock_state(&srv.inner.state);
        assert_eq!(st.sessions_by_vni.len(), MAX_RELAY_SESSIONS);
        assert!(
            !st.sessions_by_vni.contains_key(&first_vni),
            "oldest session must be the eviction victim"
        );
        for key in [first_a.public_key(), first_b.public_key()] {
            assert!(
                !st.disco_boxes.contains_key(&key),
                "global eviction must prune disco_boxes for both removed session keys"
            );
            assert!(
                !st.client_ctrl_buckets.contains_key(&key),
                "global eviction must prune client_ctrl_buckets for both removed session keys"
            );
        }
        assert!(st.sessions_by_vni.contains_key(&new_ep.vni));
    }
    srv.shutdown().await;
}

#[tokio::test]
async fn same_pair_replacement_is_allowed_at_client_cap() {
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    let t0 = Instant::now();
    let a = DiscoPrivateKey::random().public_key();
    let b = DiscoPrivateKey::random().public_key();
    let mut pair_vnis = Vec::new();
    for i in 0..(MAX_RELAY_SESSIONS_PER_CLIENT - MAX_RELAY_SESSIONS_PER_PAIR) {
        srv.allocate_endpoint_at(
            [a, DiscoPrivateKey::random().public_key()],
            t0 + Duration::from_millis(i as u64),
        )
        .expect("distinct-pair allocation must succeed below client cap");
    }
    for i in 0..MAX_RELAY_SESSIONS_PER_PAIR {
        let ep = srv
            .allocate_endpoint_at([a, b], t0 + Duration::from_millis((30 + i) as u64))
            .expect("same-pair allocations up to pair cap must succeed");
        pair_vnis.push(ep.vni);
    }
    let ep = srv
        .allocate_endpoint_at([a, b], t0 + Duration::from_millis(40))
        .expect("same-pair replacement must be allowed even when the client is at its cap");
    {
        let st = lock_state(&srv.inner.state);
        assert_eq!(
            st.sessions_by_vni
                .values()
                .filter(|s| s.involves(&a))
                .count(),
            MAX_RELAY_SESSIONS_PER_CLIENT,
            "replacement must keep the client at its existing session count"
        );
        assert!(!st.sessions_by_vni.contains_key(&pair_vnis[0]));
        assert!(st.sessions_by_vni.contains_key(&pair_vnis[1]));
        assert!(st.sessions_by_vni.contains_key(&ep.vni));
    }
    srv.shutdown().await;
}

#[tokio::test]
async fn full_table_quota_refusal_does_not_evict_a_live_session() {
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    let t0 = Instant::now();
    let a = DiscoPrivateKey::random().public_key();
    let mut original_vnis = Vec::new();
    for i in 0..MAX_RELAY_SESSIONS {
        let pair = if i < MAX_RELAY_SESSIONS_PER_CLIENT {
            [a, DiscoPrivateKey::random().public_key()]
        } else {
            [
                DiscoPrivateKey::random().public_key(),
                DiscoPrivateKey::random().public_key(),
            ]
        };
        let ep = srv
            .allocate_endpoint_at(pair, t0 + Duration::from_millis(i as u64))
            .expect("filling to cap must succeed");
        original_vnis.push(ep.vni);
    }
    assert_eq!(original_vnis.len(), MAX_RELAY_SESSIONS);

    let refused = srv.allocate_endpoint_at(
        [a, DiscoPrivateKey::random().public_key()],
        t0 + Duration::from_millis(MAX_RELAY_SESSIONS as u64),
    );
    assert!(
        refused.is_none(),
        "client already at per-client cap must be refused"
    );
    {
        let st = lock_state(&srv.inner.state);
        assert_eq!(
            st.sessions_by_vni.len(),
            MAX_RELAY_SESSIONS,
            "a refused allocation must not evict any live session"
        );
        for vni in original_vnis {
            assert!(
                st.sessions_by_vni.contains_key(&vni),
                "session {vni} must survive the refused allocation"
            );
        }
    }
    srv.shutdown().await;
}

async fn establish_loopback_relay_pair() -> (
    Arc<UdpRelayServer>,
    Arc<MagicSock>,
    Arc<MagicSock>,
    DiscoPublicKey,
    DiscoPublicKey,
) {
    let r_disco = DiscoPrivateKey::random();
    let r_node = NodePrivateKey::random().public_key();
    let a_disco = DiscoPrivateKey::random();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_node = NodePrivateKey::random().public_key();

    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        r_disco.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();

    let sock_r = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), r_disco.clone(), r_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT)))
            .with_relay_alloc_authorizer(Arc::new(move |req_node, _| *req_node == a_node)),
    );
    sock_r.set_relay_server(Some(Arc::clone(&srv)));

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();

    let mut alloc_req = sock_a
        .prepare_relay_alloc_request(r_disco.public_key(), b_disco.public_key(), b_node, Some(1))
        .unwrap()
        .expect("alloc request prepared");
    let RelayedDisco::Reply {
        frame: mut alloc_resp,
        ..
    } = sock_r
        .handle_relayed_disco(
            &mut alloc_req,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await
    else {
        panic!("expected 0x09 AllocateUDPRelayEndpointResponse from R");
    };

    let pump_a = {
        let s = Arc::clone(&sock_a);
        tokio::spawn(async move {
            let mut batch = Vec::new();
            loop {
                if s.recv_data_batch_into(&mut batch).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            let mut batch = Vec::new();
            loop {
                if s.recv_data_batch_into(&mut batch).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
    };

    assert_eq!(
        sock_a
            .handle_relayed_disco(
                &mut alloc_resp,
                DerpSource {
                    node_key: r_node,
                    region_id: 1,
                },
            )
            .await,
        RelayedDisco::Consumed
    );
    let vias = sock_a.drain_via_announcements();
    let mut via_frame = vias[0].frame.clone();
    assert_eq!(
        sock_b
            .handle_relayed_disco(
                &mut via_frame,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                },
            )
            .await,
        RelayedDisco::Consumed
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sock_a.relay_path(&b_disco.public_key()).is_some()
            && sock_b.relay_path(&a_disco.public_key()).is_some()
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        drop(sock_a.send_pings().await);
        drop(sock_b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    pump_a.abort();
    pump_b.abort();
    drop(pump_a.await);
    drop(pump_b.await);

    (
        srv,
        sock_a,
        sock_b,
        a_disco.public_key(),
        b_disco.public_key(),
    )
}

#[tokio::test]
async fn peer_relay_send_wireguard_batch_and_recv_data_batch_into_preserve_order() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let (srv, sock_a, sock_b, a_pub, b_pub) = establish_loopback_relay_pair().await;

    let m = crate::metrics::metrics();
    let tx_before = m.send_peer_relay.value();
    let rx_before = m.recv_data_peer_relay.value();

    // 70 packets > MAX_BATCH (64): exercises multi-chunk scatter-gather `sendmmsg` TX, batched
    // `UdpRelayServer` forwarding, and synchronous `recv_data_batch_into` Geneve WireGuard demux.
    let payloads: Vec<Vec<u8>> = (0..70u32)
        .map(|i| {
            let mut p = vec![0x04u8; 512];
            p[0..4].copy_from_slice(&4u32.to_le_bytes()); // WireGuard transport header type 4
            p[8..12].copy_from_slice(&i.to_be_bytes());
            p
        })
        .collect();

    let recv_task = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            let mut collected = Vec::with_capacity(70);
            let mut batch = Vec::with_capacity(70);
            while collected.len() < 70 {
                s.recv_data_batch_into(&mut batch).await.unwrap();
                for item in batch.drain(..) {
                    collected.push(item);
                }
            }
            collected
        })
    };

    sock_a
        .send_wireguard_batch(&b_pub, &payloads)
        .await
        .expect("batched peer-relay send");

    let received = tokio::time::timeout(Duration::from_secs(3), recv_task)
        .await
        .expect("batched peer-relay recv timeout")
        .unwrap();
    assert_eq!(received.len(), 70);
    for (idx, pkt) in received.iter().enumerate() {
        assert_eq!(pkt.from_disco, a_pub);
        assert_eq!(pkt.data.as_ref(), payloads[idx].as_slice());
    }
    assert_eq!(m.send_peer_relay.value() - tx_before, 70);
    assert_eq!(m.recv_data_peer_relay.value() - rx_before, 70);

    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual throughput benchmark"]
async fn bench_peer_relay_burst_throughput() {
    let (srv, sock_a, sock_b, _a_pub, b_pub) = establish_loopback_relay_pair().await;

    const BATCH_LEN: usize = 64;
    const TOTAL_BATCHES: usize = 2_000;
    const PKT_LEN: usize = 1312;
    const TARGET_RX: usize = (BATCH_LEN * TOTAL_BATCHES) * 9 / 10;

    let mut template = vec![0u8; PKT_LEN];
    template[0..4].copy_from_slice(&4u32.to_le_bytes());
    let batch_pkts: Vec<Vec<u8>> = (0..BATCH_LEN).map(|_| template.clone()).collect();

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_rx = Arc::clone(&done);
    let recv_task = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            let mut rx_pkts = 0usize;
            let mut rx_bytes = 0usize;
            let mut batch = Vec::with_capacity(128);
            while rx_pkts < TARGET_RX {
                s.recv_data_batch_into(&mut batch).await.unwrap();
                for item in batch.drain(..) {
                    rx_pkts += 1;
                    rx_bytes += item.data.len();
                    ts_packet::pool::recycle_packet(item.data);
                }
            }
            done_rx.store(true, Ordering::Release);
            (rx_pkts, rx_bytes)
        })
    };

    let start = Instant::now();
    let mut tx_batches = 0usize;
    while !done.load(Ordering::Acquire) {
        sock_a
            .send_wireguard_batch(&b_pub, &batch_pkts)
            .await
            .unwrap();
        tx_batches += 1;
        if tx_batches & 7 == 0 {
            tokio::task::yield_now().await;
        }
    }
    let (rx_pkts, rx_bytes) = recv_task.await.unwrap();
    let elapsed = start.elapsed();
    let mbps = (rx_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1e6);
    let kpps = (rx_pkts as f64) / (elapsed.as_secs_f64() * 1e3);
    println!(
        "peer_relay_bench: rx_pkts={rx_pkts} tx_batches={tx_batches} elapsed_ms={:.2} throughput_mbps={mbps:.1} kpps={kpps:.1}",
        elapsed.as_secs_f64() * 1e3
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn relay_server_gso_gro_forwards_mtu_44_packet_burst_with_tail_end_to_end() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let (srv, sock_a, sock_b, a_pub, b_pub) = establish_loopback_relay_pair().await;

    let mut payloads: Vec<Vec<u8>> = (0..44u32)
        .map(|i| {
            let mut p = vec![0x04u8; 1312];
            p[0..4].copy_from_slice(&4u32.to_le_bytes());
            p[8..12].copy_from_slice(&i.to_be_bytes());
            p
        })
        .collect();
    let mut tail = vec![0x04u8; 320];
    tail[0..4].copy_from_slice(&4u32.to_le_bytes());
    tail[8..12].copy_from_slice(&44u32.to_be_bytes());
    payloads.push(tail);

    let total = payloads.len();
    let recv_task = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            let mut collected = Vec::with_capacity(total);
            let mut batch = Vec::with_capacity(total);
            while collected.len() < total {
                s.recv_data_batch_into(&mut batch).await.unwrap();
                collected.append(&mut batch);
            }
            collected
        })
    };

    sock_a
        .send_wireguard_batch(&b_pub, &payloads)
        .await
        .expect("45-packet GSO+tail peer-relay burst send");

    let received = tokio::time::timeout(Duration::from_secs(3), recv_task)
        .await
        .expect("45-packet peer-relay recv timeout")
        .unwrap();
    assert_eq!(received.len(), total);
    for (idx, pkt) in received.iter().enumerate() {
        assert_eq!(pkt.from_disco, a_pub);
        assert_eq!(pkt.data.as_ref(), payloads[idx].as_slice());
    }

    srv.shutdown().await;
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
#[tokio::test]
async fn relay_server_batch_rejects_interleaved_forbidden_source_oversized_and_cmsg_truncated() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let (srv, sock_a, sock_b, a_pub, b_pub) = establish_loopback_relay_pair().await;

    let (_, vni) = sock_a.relay_path(&b_pub).expect("active relay path");
    let from_a = sock_a.local_addr().unwrap();
    let forbidden_from: SocketAddr = "0.0.0.0:41641".parse().unwrap();

    let make_wg_wire = |seq: u32, payload_len: usize| -> ts_packet::PacketMut {
        let mut inner = vec![0u8; payload_len];
        inner[0..4].copy_from_slice(&4u32.to_le_bytes());
        inner[8..12].copy_from_slice(&seq.to_be_bytes());
        let wire = disco::geneve_encap_wireguard(vni, &inner);
        ts_packet::PacketMut::from(wire.as_slice())
    };

    let mut rx_batch = vec![
        // 1. Valid bound client frame (#1) -> must forward.
        crate::receive_batch::Datagram::new(make_wg_wire(1, 512), from_a, None),
        // 2. Interleaved forbidden source address -> must NOT inherit cached `allowed = true`.
        crate::receive_batch::Datagram::new(make_wg_wire(99, 512), forbidden_from, None),
        // 3. Valid bound client address but `cmsg_truncated == true` -> must drop.
        crate::receive_batch::Datagram::new_with_trunc(make_wg_wire(98, 512), from_a, None, true),
        // 4. Valid bound client address but oversized (> RELAY_RECV_BUF = 4096) -> must drop.
        crate::receive_batch::Datagram::new(make_wg_wire(97, 4500), from_a, None),
        // 5. Valid bound client frame (#2) -> must re-validate and forward.
        crate::receive_batch::Datagram::new(make_wg_wire(2, 512), from_a, None),
    ];

    srv.inner.handle_datagram_batch(&mut rx_batch).await;

    let mut got = Vec::new();
    let mut batch = Vec::new();
    while got.len() < 2 {
        tokio::time::timeout(Duration::from_secs(2), sock_b.recv_data_batch_into(&mut batch))
            .await
            .expect("expected 2 valid forwarded frames")
            .unwrap();
        got.append(&mut batch);
    }
    // Give a brief window to confirm none of the 3 rejected frames were forwarded after #2.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            sock_b.recv_data_batch_into(&mut batch)
        )
        .await
        .is_err(),
        "forbidden, cmsg_truncated, and oversized frames must be dropped"
    );
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].from_disco, a_pub);
    assert_eq!(&got[0].data.as_ref()[8..12], &1u32.to_be_bytes());
    assert_eq!(got[1].from_disco, a_pub);
    assert_eq!(&got[1].data.as_ref()[8..12], &2u32.to_be_bytes());

    srv.shutdown().await;
}

#[test]
fn bound_peer_gso_disabled_persists_across_same_addr_rebind_and_resets_on_new_addr() {
    let now = Instant::now();
    let a = DiscoPrivateKey::random().public_key();
    let b = DiscoPrivateKey::random().public_key();
    let addr1: SocketAddr = "198.51.100.40:41641".parse().unwrap();
    let addr2: SocketAddr = "198.51.100.41:41641".parse().unwrap();

    let mut slot = ClientSlot::new(a, b, now);
    slot.set_bound_peer(addr1, None, 1);
    assert_eq!(slot.bound_target_with_gso(), Some((addr1, None, true)));

    slot.set_bound_gso_disabled(addr1, true);
    assert_eq!(slot.bound_target_with_gso(), Some((addr1, None, false)));

    // Re-binding the SAME address with a newer generation keeps `gso_disabled = true`.
    slot.set_bound_peer(addr1, None, 2);
    assert_eq!(slot.bound_target_with_gso(), Some((addr1, None, false)));

    // Re-binding a NEW address resets `gso_disabled = false` (`allow_gso = true`).
    slot.set_bound_peer(addr2, None, 3);
    assert_eq!(slot.bound_target_with_gso(), Some((addr2, None, true)));
}

#[test]
fn should_enable_udp_gro_requires_batched_receiver_enabled() {
    assert!(!UdpRelayServerInner::should_enable_udp_gro(false));
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
#[tokio::test]
async fn relay_server_batch_splits_oversized_64_run_and_invalidates_after_control_frame() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let (srv, sock_a, sock_b, a_pub, b_pub) = establish_loopback_relay_pair().await;

    let (_, vni) = sock_a.relay_path(&b_pub).expect("active relay path");
    let from_a = sock_a.local_addr().unwrap();

    let make_wg_wire = |seq: u32, payload_len: usize| -> ts_packet::PacketMut {
        let mut inner = vec![0u8; payload_len];
        inner[0..4].copy_from_slice(&4u32.to_le_bytes());
        inner[8..12].copy_from_slice(&seq.to_be_bytes());
        let wire = disco::geneve_encap_wireguard(vni, &inner);
        ts_packet::PacketMut::from(wire.as_slice())
    };

    // Build 70 valid packets + an interleaved control-bit disco garbage frame + 5 more valid packets
    // in ONE `rx_batch` (> 64 packets so `fwd_pkts` chunk-flushes at 64 without exceeding
    // MAX_POOLED_PACKET_VEC_CAPACITY, and control frame invalidates caches mid-batch).
    let mut rx_batch = Vec::with_capacity(76);
    for seq in 0..70u32 {
        rx_batch.push(crate::receive_batch::Datagram::new(
            make_wg_wire(seq, 400),
            from_a,
            None,
        ));
    }
    let bogus_ctrl = disco::geneve_encap_disco(vni, true, &[0x99; 80]);
    rx_batch.push(crate::receive_batch::Datagram::new(
        ts_packet::PacketMut::from(bogus_ctrl.as_slice()),
        from_a,
        None,
    ));
    for seq in 70..75u32 {
        rx_batch.push(crate::receive_batch::Datagram::new(
            make_wg_wire(seq, 400),
            from_a,
            None,
        ));
    }

    srv.inner.handle_datagram_batch(&mut rx_batch).await;

    let mut got = Vec::with_capacity(75);
    let mut batch = Vec::new();
    while got.len() < 75 {
        tokio::time::timeout(Duration::from_secs(2), sock_b.recv_data_batch_into(&mut batch))
            .await
            .expect("expected 75 forwarded frames across chunk + control flush")
            .unwrap();
        got.append(&mut batch);
    }
    assert_eq!(got.len(), 75);
    for (idx, pkt) in got.iter().enumerate() {
        assert_eq!(pkt.from_disco, a_pub);
        assert_eq!(&pkt.data.as_ref()[8..12], &(idx as u32).to_be_bytes());
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn multi_port_relay_server_replies_from_each_peer_bound_port_and_rolls_back_on_bind_conflict()
{
    let srv_disco = DiscoPrivateKey::random();

    // 1. Bind conflict on the 2nd port must cleanly drop and release the 1st bound port.
    let conflict_holder = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let occupied_port = conflict_holder.local_addr().unwrap().port();
    let mut verified_rollback = false;
    for _ in 0..8 {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let free_port = probe.local_addr().unwrap().port();
        drop(probe);
        if free_port == occupied_port {
            continue;
        }
        let err = UdpRelayServer::bind_ports(
            &[free_port, occupied_port],
            false,
            srv_disco.clone(),
            Vec::new(),
            Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        )
        .await;
        assert!(err.is_err(), "bind_ports must fail when 2nd port is occupied");
        if let Ok(rebound_first) = tokio::net::UdpSocket::bind(("0.0.0.0", free_port)).await {
            drop(rebound_first);
            verified_rollback = true;
            break;
        }
    }
    assert!(
        verified_rollback,
        "1st port must be immediately released when 2nd port bind fails"
    );
    drop(conflict_holder);

    // 2. Bind a 2-port UdpRelayServer where Client A binds to port 1 and Client B binds to port 2.
    let srv = UdpRelayServer::bind_ports(
        &[0, 0],
        false,
        srv_disco.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let ports = srv.ports();
    assert_eq!(ports.len(), 2);
    assert_ne!(ports[0], ports[1]);
    let srv_addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]);
    let srv_addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[1]);

    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let b_pub = b_disco.public_key();
    let ep = srv
        .allocate_endpoint([a_pub, b_pub])
        .expect("multi-port endpoint allocated");
    assert_eq!(ep.addr_ports, vec![srv_addr_1, srv_addr_2]);

    let client_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Client A binds on server port 1; `0x05` challenge MUST arrive from `srv_addr_1`.
    let bind_a = disco::seal_relay_bind(
        &a_disco,
        &srv_disco.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 1,
            remote_key: b_pub,
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    client_a
        .send_to(&disco::geneve_encap_disco(ep.vni, true, &bind_a), srv_addr_1)
        .await
        .unwrap();
    let mut buf = [0u8; 1024];
    let (n, from_a_chal) = tokio::time::timeout(Duration::from_secs(2), client_a.recv_from(&mut buf))
        .await
        .expect("0x05 challenge for client A")
        .unwrap();
    assert_eq!(
        from_a_chal, srv_addr_1,
        "0x05 challenge for client A must egress from server port 1"
    );
    let (_, _, off) = disco::geneve_prefix(&buf[..n]).unwrap();
    let Inbound::BindUdpRelayEndpointChallenge { common: chal_a, .. } =
        disco::open(&a_disco, &mut buf[off..n]).unwrap()
    else {
        panic!("expected challenge for A");
    };
    let ans_a = disco::seal_relay_bind_answer(&a_disco, &srv_disco.public_key(), chal_a).unwrap();
    client_a
        .send_to(&disco::geneve_encap_disco(ep.vni, true, &ans_a), srv_addr_1)
        .await
        .unwrap();

    // Client B binds on server port 2; `0x05` challenge MUST arrive from `srv_addr_2`.
    let bind_b = disco::seal_relay_bind(
        &b_disco,
        &srv_disco.public_key(),
        RelayHandshakeCommon {
            vni: ep.vni,
            generation: 1,
            remote_key: a_pub,
            challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    client_b
        .send_to(&disco::geneve_encap_disco(ep.vni, true, &bind_b), srv_addr_2)
        .await
        .unwrap();
    let (n, from_b_chal) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut buf))
        .await
        .expect("0x05 challenge for client B")
        .unwrap();
    assert_eq!(
        from_b_chal, srv_addr_2,
        "0x05 challenge for client B must egress from server port 2"
    );
    let (_, _, off) = disco::geneve_prefix(&buf[..n]).unwrap();
    let Inbound::BindUdpRelayEndpointChallenge { common: chal_b, .. } =
        disco::open(&b_disco, &mut buf[off..n]).unwrap()
    else {
        panic!("expected challenge for B");
    };
    let ans_b = disco::seal_relay_bind_answer(&b_disco, &srv_disco.public_key(), chal_b).unwrap();
    client_b
        .send_to(&disco::geneve_encap_disco(ep.vni, true, &ans_b), srv_addr_2)
        .await
        .unwrap();

    // Forwarded Disco frame A (via port 1) -> B MUST egress from B's bound server port 2!
    let ping_ab = disco::seal_ping(
        &a_disco,
        NodePrivateKey::random().public_key(),
        &b_pub,
        [0x11; 12],
    )
    .unwrap();
    client_a
        .send_to(&disco::geneve_encap_disco(ep.vni, false, &ping_ab), srv_addr_1)
        .await
        .unwrap();
    let (n, fwd_to_b_from) =
        tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut buf))
            .await
            .expect("forwarded Disco Ping to client B")
            .unwrap();
    assert_eq!(
        fwd_to_b_from, srv_addr_2,
        "forwarded Disco frame to client B must egress from client B's bound port 2"
    );
    assert!(n > 8);

    // Forwarded WireGuard frame B (via port 2) -> A MUST egress from A's bound server port 1!
    let wg_ba = disco::geneve_encap_wireguard(ep.vni, &[4u8; 64]);
    client_b.send_to(&wg_ba, srv_addr_2).await.unwrap();
    let (n, fwd_to_a_from) =
        tokio::time::timeout(Duration::from_secs(2), client_a.recv_from(&mut buf))
            .await
            .expect("forwarded WireGuard frame to client A")
            .unwrap();
    assert_eq!(
        fwd_to_a_from, srv_addr_1,
        "forwarded WireGuard frame to client A must egress from client A's bound port 1"
    );
    assert_eq!(&buf[..n], wg_ba.as_slice());

    srv.shutdown().await;
}

#[tokio::test]
async fn reconfigure_overlapping_relay_ports_avoids_eaddrinuse_and_rolls_back_failed_addition() {
    let probe_1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let probe_2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let occupier_3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p1 = probe_1.local_addr().unwrap().port();
    let p2 = probe_2.local_addr().unwrap().port();
    let p3 = occupier_3.local_addr().unwrap().port();
    drop(probe_1);
    drop(probe_2);

    let srv_disco = DiscoPrivateKey::random();
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let b_pub = b_disco.public_key();

    let srv1 = UdpRelayServer::bind_ports(
        &[p1],
        false,
        srv_disco.clone(),
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p1)],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv1.allow_loopback_for_test();
    assert_eq!(srv1.ports(), vec![p1]);

    // Bind a live 2-client VNI session on `p1`.
    let ep = srv1.allocate_endpoint([a_pub, b_pub]).expect("allocated VNI");
    let client_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_p1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p1);
    let mut buf = [0u8; 1024];

    for (sock, key, peer_pub) in [(&client_a, &a_disco, b_pub), (&client_b, &b_disco, a_pub)] {
        let bind = disco::seal_relay_bind(
            key,
            &srv_disco.public_key(),
            RelayHandshakeCommon {
                vni: ep.vni,
                generation: 1,
                remote_key: peer_pub,
                challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        sock.send_to(&disco::geneve_encap_disco(ep.vni, true, &bind), addr_p1)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (_, _, off) = disco::geneve_prefix(&buf[..n]).unwrap();
        let Inbound::BindUdpRelayEndpointChallenge { common, .. } =
            disco::open(key, &mut buf[off..n]).unwrap()
        else {
            panic!("expected 0x05 challenge");
        };
        let ans = disco::seal_relay_bind_answer(key, &srv_disco.public_key(), common).unwrap();
        sock.send_to(&disco::geneve_encap_disco(ep.vni, true, &ans), addr_p1)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1. Failed addition `[p1] -> [p1, p3]` while `occupier_3` holds `p3` must fail BEFORE
    //    detaching or stopping `srv1`.
    let released = Arc::new(AtomicBool::new(false));
    let released_cb = Arc::clone(&released);
    let err = UdpRelayServer::reconfigure_ports(
        Arc::clone(&srv1),
        &[p1, p3],
        false,
        srv_disco.clone(),
        vec![
            addr_p1,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p3),
        ],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        move || released_cb.store(true, Ordering::SeqCst),
    )
    .await;
    assert!(err.is_err(), "conflicting added port p3 must fail reconfigure_ports");
    assert!(
        !released.load(Ordering::SeqCst),
        "failed pre-bind of added port must leave existing server running untouched"
    );
    drop(occupier_3);

    // Verify `srv1` is still forwarding live traffic on `p1` after the failed reconfiguration!
    let wg1 = disco::geneve_encap_wireguard(ep.vni, &[0x31; 48]);
    client_a.send_to(&wg1, addr_p1).await.unwrap();
    let (n, from1) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut buf))
        .await
        .expect("srv1 still forwards after failed reconfigure")
        .unwrap();
    assert_eq!(from1, addr_p1);
    assert_eq!(&buf[..n], wg1.as_slice());

    // 2. Overlapping expansion `[p1] -> [p2, p1]` must succeed without EADDRINUSE even while an
    //    external `Arc<UdpRelayServer>` clone (`held_clone1`) stays alive (`R2-4`), and remap
    //    existing VNI sessions on `p1` (`socket_idx: 0 -> 1`).
    let held_clone1 = Arc::clone(&srv1);
    let addr_p2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p2);
    let srv2 = UdpRelayServer::reconfigure_ports(
        srv1,
        &[p2, p1],
        false,
        srv_disco.clone(),
        vec![addr_p2, addr_p1],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        || {},
    )
    .await
    .expect("overlapping [p1] -> [p2, p1] reconfiguration must succeed even with held Arc clone");
    assert_eq!(srv2.ports(), vec![p2, p1]);

    let wg2 = disco::geneve_encap_wireguard(ep.vni, &[0x32; 48]);
    client_a.send_to(&wg2, addr_p1).await.unwrap();
    let (n, from2) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut buf))
        .await
        .expect("surviving VNI session forwards on remapped socket_idx=1")
        .unwrap();
    assert_eq!(from2, addr_p1);
    assert_eq!(&buf[..n], wg2.as_slice());

    // 3. Overlapping shrink `[p2, p1] -> [p2]` must succeed without EADDRINUSE even while
    //    `held_clone2` is alive, AND remap `BoundPeer`s from removed `p1` onto surviving `p2`
    //    (`socket_idx = 0`) instead of wiping `slot.bound = None` (`R2-4`).
    let held_clone2 = Arc::clone(&srv2);
    let srv3 = UdpRelayServer::reconfigure_ports(
        srv2,
        &[p2],
        false,
        srv_disco,
        vec![addr_p2],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        || {},
    )
    .await
    .expect("overlapping [p2, p1] -> [p2] shrink must succeed even with held Arc clone");
    assert_eq!(srv3.ports(), vec![p2]);

    // `client_a` and `client_b` (originally bound on removed `p1`) can immediately exchange
    // steady-state 2-hop frames via surviving `addr_p2` without dropping the VNI to DERP!
    let disco_ping = disco::seal_ping(
        &a_disco,
        NodePrivateKey::random().public_key(),
        &b_pub,
        [0x55; 12],
    )
    .unwrap();
    let disco_wire = disco::geneve_encap_disco(ep.vni, false, &disco_ping);
    client_a.send_to(&disco_wire, addr_p2).await.unwrap();
    let (n3, from3) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut buf))
        .await
        .expect("remapped VNI session forwards 2-hop Disco ping via surviving p2 after port shrink")
        .unwrap();
    assert_eq!(from3, addr_p2);
    assert_eq!(&buf[..n3], disco_wire.as_slice());

    drop(held_clone1);
    drop(held_clone2);
    let reclaim_p1 = UdpSocket::bind(addr_p1)
        .await
        .expect("removed port p1 must be released once external Arc clones drop");
    drop(reclaim_p1);
    srv3.shutdown().await;
}

#[tokio::test]
async fn ecmp_rebind_retransmits_dropped_0x04_and_0x06_and_bounds_alt_disco_mirrors() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let r_disco = DiscoPrivateKey::random();
    let r_node = NodePrivateKey::random().public_key();
    let a_disco = DiscoPrivateKey::random();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_node = NodePrivateKey::random().public_key();
    let a_pub = a_disco.public_key();
    let b_pub = b_disco.public_key();

    let proxy_1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_1_addr = proxy_1.local_addr().unwrap();
    let proxy_2_addr = proxy_2.local_addr().unwrap();

    let srv = UdpRelayServer::bind_ports(
        &[0, 0],
        false,
        r_disco.clone(),
        vec![proxy_1_addr, proxy_2_addr],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let srv_ports = srv.ports();
    let srv_addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv_ports[0]);
    let srv_addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv_ports[1]);

    // --- Part 1 (R2-3): Verify `520 B` frame-size bound and `MAX_ALT_DISCO_MIRRORS` (`6`) cap ---
    let raw_vni = {
        let raw_a = DiscoPrivateKey::random();
        let raw_b_key = DiscoPrivateKey::random();
        let raw_a_pub = raw_a.public_key();
        let raw_b_pub = raw_b_key.public_key();
        let raw_a_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_ep = srv.allocate_endpoint([raw_a_pub, raw_b_pub]).unwrap();
        let mut buf = [0u8; 2048];
        for (sock, key, peer_k, dst) in [
            (&raw_a_sock, &raw_a, raw_b_pub, srv_addr_1),
            (&raw_b, &raw_b_key, raw_a_pub, srv_addr_1),
        ] {
            let bind = disco::seal_relay_bind(
                key,
                &r_disco.public_key(),
                RelayHandshakeCommon {
                    vni: raw_ep.vni,
                    generation: 1,
                    remote_key: peer_k,
                    challenge: [0u8; BIND_UDP_RELAY_CHALLENGE_LEN],
                },
            )
            .unwrap();
            sock.send_to(&disco::geneve_encap_disco(raw_ep.vni, true, &bind), dst)
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (_, _, off) = disco::geneve_prefix(&buf[..n]).unwrap();
            let Inbound::BindUdpRelayEndpointChallenge { common, .. } =
                disco::open(key, &mut buf[off..n]).unwrap()
            else {
                panic!("expected 0x05");
            };
            let ans = disco::seal_relay_bind_answer(key, &r_disco.public_key(), common).unwrap();
            sock.send_to(&disco::geneve_encap_disco(raw_ep.vni, true, &ans), dst)
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Oversized (`> 520 B`) Disco frame on `srv_addr_2` must NOT arm `recent_alt_disco`.
        let oversized_ping =
            disco::seal_ping_padded(&raw_a, a_node, &raw_b_pub, [0x71; 12], 500).unwrap();
        let oversized_wire = disco::geneve_encap_disco(raw_ep.vni, false, &oversized_ping);
        assert!(oversized_wire.len() > MAX_ALT_DISCO_DATAGRAM_LEN);
        raw_a_sock.send_to(&oversized_wire, srv_addr_2).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), raw_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        {
            let st = lock_state(&srv.inner.state);
            let sess = st.sessions_by_vni.get(&raw_ep.vni).unwrap();
            let a_idx = sess.slot_index(&raw_a_pub).unwrap();
            assert!(
                sess.slots[a_idx].recent_alt_disco.is_none(),
                "oversized >520B non-control Disco frame must not arm recent_alt_disco"
            );
        }

        // Compact (`<= 520 B`) Disco frame on `srv_addr_2` arms `MAX_ALT_DISCO_MIRRORS` (`6`).
        let small_ping = disco::seal_ping(&raw_a, a_node, &raw_b_pub, [0x72; 12]).unwrap();
        let small_wire = disco::geneve_encap_disco(raw_ep.vni, false, &small_ping);
        assert!(small_wire.len() <= MAX_ALT_DISCO_DATAGRAM_LEN);
        raw_a_sock.send_to(&small_wire, srv_addr_2).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), raw_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();

        let small_pong = disco::seal_pong(&raw_b_key, &raw_a_pub, [0x72; 12], srv_addr_1).unwrap();
        let pong_wire = disco::geneve_encap_disco(raw_ep.vni, false, &small_pong);
        // Oversized outbound Disco frame from B must NOT mirror onto `srv_addr_2`.
        let oversized_from_b = disco::geneve_encap_disco(
            raw_ep.vni,
            false,
            &disco::seal_ping_padded(&raw_b_key, b_node, &raw_a_pub, [0x73; 12], 500).unwrap(),
        );
        raw_b.send_to(&oversized_from_b, srv_addr_1).await.unwrap();
        let (_, src_only) =
            tokio::time::timeout(Duration::from_secs(2), raw_a_sock.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(src_only, srv_addr_1);
        assert!(
            tokio::time::timeout(Duration::from_millis(25), raw_a_sock.recv_from(&mut buf))
                .await
                .is_err(),
            "oversized >520B outbound Disco frame must not be mirrored"
        );

        // Send `MAX_ALT_DISCO_MIRRORS + 2` (`8`) compact Disco frames from B -> exactly `6` mirrors on `srv_addr_2`.
        let mut mirrors_on_p2 = 0usize;
        for _ in 0..(usize::from(MAX_ALT_DISCO_MIRRORS) + 2) {
            raw_b.send_to(&pong_wire, srv_addr_1).await.unwrap();
        }
        let drain_until = tokio::time::Instant::now() + Duration::from_millis(80);
        while let Ok(Ok((_, src))) =
            tokio::time::timeout_at(drain_until, raw_a_sock.recv_from(&mut buf)).await
        {
            if src == srv_addr_2 {
                mirrors_on_p2 += 1;
            }
        }
        assert_eq!(
            mirrors_on_p2,
            usize::from(MAX_ALT_DISCO_MIRRORS),
            "recent_alt_disco must mirror at most MAX_ALT_DISCO_MIRRORS frames per arming"
        );
        raw_ep.vni
    };

    // --- Part 2 (R2-1): Drop 1st `0x04` and 1st `0x06` during live port promotion ---
    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();
    sock_a.set_path_policy(crate::PathPolicy::RelayOnly);
    sock_b.set_path_policy(crate::PathPolicy::RelayOnly);
    let a_local_addr = sock_a.local_addr().unwrap();

    let drop_p1_all = Arc::new(AtomicBool::new(false));
    let drop_p2_uplink = Arc::new(AtomicBool::new(true));
    let drop_next_p2_bind_0x04 = Arc::new(AtomicBool::new(false));
    let drop_next_p2_ans_0x06 = Arc::new(AtomicBool::new(false));
    let dropped_0x04_count = Arc::new( std::sync::atomic::AtomicUsize::new(0));
    let dropped_0x06_count = Arc::new( std::sync::atomic::AtomicUsize::new(0));

    let p1_up_task = {
        let p1 = Arc::clone(&proxy_1);
        let ba = Arc::clone(&back_a);
        let drop_p1 = Arc::clone(&drop_p1_all);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = p1.recv_from(&mut buf).await {
                if from == a_local_addr && !drop_p1.load(Ordering::Acquire) {
                    drop(ba.send_to(&buf[..n], srv_addr_1).await);
                }
            }
        })
    };
    let p2_up_task = {
        let p2 = Arc::clone(&proxy_2);
        let ba = Arc::clone(&back_a);
        let drop_up = Arc::clone(&drop_p2_uplink);
        let drop_04 = Arc::clone(&drop_next_p2_bind_0x04);
        let drop_06 = Arc::clone(&drop_next_p2_ans_0x06);
        let cnt_04 = Arc::clone(&dropped_0x04_count);
        let cnt_06 = Arc::clone(&dropped_0x06_count);
        let srv_disco_chk = r_disco.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = p2.recv_from(&mut buf).await {
                if from != a_local_addr || drop_up.load(Ordering::Acquire) {
                    continue;
                }
                if let Some((_, GeneveKind::Disco { control: true }, off)) =
                    disco::geneve_prefix(&buf[..n])
                {
                    let mut copy = buf[off..n].to_vec();
                    match disco::open(&srv_disco_chk, &mut copy) {
                        Ok(Inbound::BindUdpRelayEndpoint { .. })
                            if drop_04.swap(false, Ordering::AcqRel) =>
                        {
                            cnt_04.fetch_add(1, Ordering::SeqCst);
                            continue;
                        }
                        Ok(Inbound::BindUdpRelayEndpointAnswer { .. })
                            if drop_06.swap(false, Ordering::AcqRel) =>
                        {
                            cnt_06.fetch_add(1, Ordering::SeqCst);
                            continue;
                        }
                        _ => {}
                    }
                }
                drop(ba.send_to(&buf[..n], srv_addr_2).await);
            }
        })
    };
    let down_task = {
        let p1 = Arc::clone(&proxy_1);
        let p2 = Arc::clone(&proxy_2);
        let ba = Arc::clone(&back_a);
        let drop_p1 = Arc::clone(&drop_p1_all);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src_srv)) = ba.recv_from(&mut buf).await {
                if src_srv == srv_addr_1 {
                    if !drop_p1.load(Ordering::Acquire) {
                        drop(p1.send_to(&buf[..n], a_local_addr).await);
                    }
                } else if src_srv == srv_addr_2 {
                    drop(p2.send_to(&buf[..n], a_local_addr).await);
                }
            }
        })
    };

    let sock_r = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), r_disco.clone(), r_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT)))
            .with_relay_alloc_authorizer(Arc::new(|_, _| true)),
    );
    sock_r.set_relay_server(Some(Arc::clone(&srv)));

    let (a_rx_tx, mut a_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump_a = {
        let s = Arc::clone(&sock_a);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                // Mirror `ts_tunnel`'s post-AEAD `AuthenticatedUdpRxHook` on valid WG packets (`F2`, `R2-1`).
                if let Some((src, lip, is_relay)) = pkt.data.udp_rx_src() {
                    s.confirm_authenticated_udp_rx_from(&pkt.from_disco, src, lip, is_relay);
                }
                if a_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            while let Ok(Some(_)) = s.recv_data().await {}
        })
    };

    let mut alloc_req = sock_a
        .prepare_relay_alloc_request(r_disco.public_key(), b_pub, b_node, Some(1))
        .unwrap()
        .expect("alloc request");
    let RelayedDisco::Reply {
        frame: mut alloc_resp,
        ..
    } = sock_r
        .handle_relayed_disco(
            &mut alloc_req,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await
    else {
        panic!("expected 0x09");
    };
    assert_eq!(
        sock_a
            .handle_relayed_disco(
                &mut alloc_resp,
                DerpSource {
                    node_key: r_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );
    drop(sock_a.drain_via_announcements());
    let vni = {
        let st = lock_state(&srv.inner.state);
        *st.sessions_by_vni
            .keys()
            .find(|&&k| k != raw_vni)
            .expect("allocated VNI for MagicSock pair")
    };
    let mut via_buf = disco::seal_call_me_maybe_via(
        &a_disco,
        &b_pub,
        &crate::RelayServerEndpoint {
            server_disco: r_disco.public_key(),
            client_disco: [a_pub, b_pub],
            lamport_id: 2,
            vni,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![srv_addr_1],
        },
    )
    .unwrap();
    assert_eq!(
        sock_b
            .handle_relayed_disco(
                &mut via_buf,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );

    let bind_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sock_a.relay_path(&b_pub) == Some((proxy_1_addr, vni))
            && sock_b.relay_path(&a_pub) == Some((srv_addr_1, vni))
        {
            break;
        }
        assert!(tokio::time::Instant::now() < bind_deadline, "initial bind timed out");
        drop(sock_a.send_pings().await);
        drop(sock_b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Arm `port_2` proxy to drop the 1st `0x04` AND 1st `0x06`, then blackhole `port_1`!
    drop_p2_uplink.store(false, Ordering::Release);
    drop_next_p2_bind_0x04.store(true, Ordering::Release);
    drop_next_p2_ans_0x06.store(true, Ordering::Release);
    drop_p1_all.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut wg_up = [0xA5u8; 64];
    wg_up[..4].copy_from_slice(&[4, 0, 0, 0]);
    let mut wg_down = [0x5Au8; 64];
    wg_down[..4].copy_from_slice(&[4, 0, 0, 0]);
    sock_a.send_wireguard(&b_pub, &wg_up).await.unwrap();

    // Drive fast-failover across both dropped control packets while Peer B continuously sends
    // downlink WireGuard traffic (which is blackholed on `port_1` until `0x06` #2 switches
    // `BoundPeer.socket_idx` to `1`!).
    let recover_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let pkt = loop {
        sock_b.send_wireguard(&a_pub, &wg_down).await.unwrap();
        if let Ok(pkt) = a_rx.try_recv()
            && pkt.from_addr == proxy_2_addr
        {
            break pkt;
        }
        assert!(
            tokio::time::Instant::now() < recover_deadline,
            "dropped 0x04 + dropped 0x06 did not recover via rebind retransmission; dropped_04={}, dropped_06={}, relay_path={:?}",
            dropped_0x04_count.load(Ordering::SeqCst),
            dropped_0x06_count.load(Ordering::SeqCst),
            sock_a.relay_path(&b_pub),
        );
        let wait = sock_a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap()
            .unwrap_or(Duration::from_millis(20));
        tokio::time::sleep(wait.min(Duration::from_millis(25))).await;
    };

    assert_eq!(dropped_0x04_count.load(Ordering::SeqCst), 1, "1st 0x04 must have been dropped");
    assert_eq!(dropped_0x06_count.load(Ordering::SeqCst), 1, "1st 0x06 must have been dropped");
    assert_eq!(pkt.data.as_ref(), &wg_down);
    {
        let st = lock_state(&srv.inner.state);
        let sess = st.sessions_by_vni.get(&vni).unwrap();
        let a_idx = sess.slot_index(&a_pub).unwrap();
        assert_eq!(sess.slots[a_idx].bound.unwrap().socket_idx, 1);
    }
    assert!(
        !sock_a.has_fast_work(),
        "authenticated inbound WG RX on promoted port 2 must disarm relay fast-failover work"
    );

    pump_a.abort();
    pump_b.abort();
    p1_up_task.abort();
    p2_up_task.abort();
    down_task.abort();
    srv.shutdown().await;
}

#[tokio::test]
async fn ecmp_blackholed_challenger_never_disrupts_incumbent_and_equal_rtt_failover_rebinds_downlink()
{
    let _guard = crate::sock::tests::counter_test_guard().await;
    let r_disco = DiscoPrivateKey::random();
    let r_node = NodePrivateKey::random().public_key();
    let a_disco = DiscoPrivateKey::random();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_node = NodePrivateKey::random().public_key();

    // Front `UdpRelayServer`'s 2 ports with two controllable localhost proxy ports sharing ONE
    // backend socket `back_a` for Client A, so `UdpRelayServer` sees the exact same `from`
    // (`back_a_addr`) across both server ports just like a real single-socket `MagicSock` client.
    let proxy_1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_1_addr = proxy_1.local_addr().unwrap();
    let proxy_2_addr = proxy_2.local_addr().unwrap();

    let srv = UdpRelayServer::bind_ports(
        &[0, 0],
        false,
        r_disco.clone(),
        vec![proxy_1_addr, proxy_2_addr],
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let srv_ports = srv.ports();
    let srv_addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv_ports[0]);
    let srv_addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv_ports[1]);

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_relay_server_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();
    sock_a.set_path_policy(crate::PathPolicy::RelayOnly);
    sock_b.set_path_policy(crate::PathPolicy::RelayOnly);
    let a_local_addr = sock_a.local_addr().unwrap();

    // Block port 2 uplink initially so Client A deterministically completes its initial bind on
    // `proxy_1_addr` (`socket_idx = 0`), while Client B binds directly to `srv_addr_1`.
    let drop_p1_all = Arc::new(AtomicBool::new(false));
    let drop_p2_uplink = Arc::new(AtomicBool::new(true));
    let drop_p2_downlink = Arc::new(AtomicBool::new(false));

    let p1_up_task = {
        let p1 = Arc::clone(&proxy_1);
        let ba = Arc::clone(&back_a);
        let drop_p1 = Arc::clone(&drop_p1_all);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = p1.recv_from(&mut buf).await {
                if from == a_local_addr && !drop_p1.load(Ordering::Acquire) {
                    drop(ba.send_to(&buf[..n], srv_addr_1).await);
                }
            }
        })
    };
    let p2_up_task = {
        let p2 = Arc::clone(&proxy_2);
        let ba = Arc::clone(&back_a);
        let drop_up = Arc::clone(&drop_p2_uplink);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = p2.recv_from(&mut buf).await {
                if from == a_local_addr && !drop_up.load(Ordering::Acquire) {
                    drop(ba.send_to(&buf[..n], srv_addr_2).await);
                }
            }
        })
    };
    let down_task = {
        let p1 = Arc::clone(&proxy_1);
        let p2 = Arc::clone(&proxy_2);
        let ba = Arc::clone(&back_a);
        let drop_p1 = Arc::clone(&drop_p1_all);
        let drop_p2_dn = Arc::clone(&drop_p2_downlink);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src_srv)) = ba.recv_from(&mut buf).await {
                if src_srv == srv_addr_1 {
                    if !drop_p1.load(Ordering::Acquire) {
                        drop(p1.send_to(&buf[..n], a_local_addr).await);
                    }
                } else if src_srv == srv_addr_2 && !drop_p2_dn.load(Ordering::Acquire) {
                    drop(p2.send_to(&buf[..n], a_local_addr).await);
                }
            }
        })
    };

    let sock_r = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), r_disco.clone(), r_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT)))
            .with_relay_alloc_authorizer(Arc::new(|_, _| true)),
    );
    sock_r.set_relay_server(Some(Arc::clone(&srv)));

    let (a_rx_tx, mut a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump_a = {
        let s = Arc::clone(&sock_a);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if a_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if b_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };

    // Allocate VNI via DERP 0x08 -> 0x09; A gets `[proxy_1_addr, proxy_2_addr]`, while B gets
    // `[srv_addr_1]` directly so B stays cleanly bound on `srv_addr_1`.
    let mut alloc_req = sock_a
        .prepare_relay_alloc_request(r_disco.public_key(), b_disco.public_key(), b_node, Some(1))
        .unwrap()
        .expect("alloc request");
    let RelayedDisco::Reply {
        frame: mut alloc_resp,
        ..
    } = sock_r
        .handle_relayed_disco(
            &mut alloc_req,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await
    else {
        panic!("expected 0x09 response");
    };
    assert_eq!(
        sock_a
            .handle_relayed_disco(
                &mut alloc_resp,
                DerpSource {
                    node_key: r_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );
    drop(sock_a.drain_via_announcements());
    let vni = {
        let st = lock_state(&srv.inner.state);
        *st.sessions_by_vni.keys().next().expect("allocated VNI")
    };
    let via_for_b = disco::seal_call_me_maybe_via(
        &a_disco,
        &b_disco.public_key(),
        &crate::RelayServerEndpoint {
            server_disco: r_disco.public_key(),
            client_disco: [a_disco.public_key(), b_disco.public_key()],
            lamport_id: 1,
            vni,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![srv_addr_1],
        },
    )
    .unwrap();
    let mut via_buf = via_for_b;
    assert_eq!(
        sock_b
            .handle_relayed_disco(
                &mut via_buf,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );

    let b_pub = b_disco.public_key();
    let a_pub = a_disco.public_key();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sock_a.relay_path(&b_pub) == Some((proxy_1_addr, vni))
            && sock_b.relay_path(&a_pub) == Some((srv_addr_1, vni))
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "initial bind on port 1 timed out");
        drop(sock_a.send_pings().await);
        drop(sock_b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // --- Phase A (F1): Open port 2 uplink, blackhole port 2 downlink (`Server:port_2 -> A`). ---
    drop_p2_uplink.store(false, Ordering::Release);
    drop_p2_downlink.store(true, Ordering::Release);

    // Client A probes port 2 AND an off-path/unauthenticated WireGuard frame arrives on port 2
    // matching `(back_a_addr, vni)` while Client A uploads and Client B downloads continuously.
    let spoof_wg_on_p2 = disco::geneve_encap_wireguard(vni, &[0xEE; 64]);
    back_a.send_to(&spoof_wg_on_p2, srv_addr_2).await.unwrap();
    drop(b_rx.recv().await);
    for round in 0..4u8 {
        let _ = sock_a
            .send_relay_ping_for_slot(b_pub, r_disco.public_key(), proxy_2_addr, vni)
            .await
            .unwrap();
        sock_a.send_wireguard(&b_pub, &[0xA0 + round; 64]).await.unwrap();
        let got_b = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
            .await
            .expect("B receives A's upload")
            .unwrap();
        assert_eq!(got_b.data.as_ref(), &[0xA0 + round; 64]);

        sock_b.send_wireguard(&a_pub, &[0xB0 + round; 64]).await.unwrap();
        let got_a = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
            .await
            .expect("downlink WG to A must NOT be blackholed by unconfirmed port 2 probe")
            .unwrap();
        assert_eq!(
            got_a.from_addr, proxy_1_addr,
            "server must keep downlink WireGuard pinned to bound port 1 during port 2 ECMP probe"
        );
        assert_eq!(got_a.data.as_ref(), &[0xB0 + round; 64]);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Verify `BoundPeer.socket_idx` for Client A remained `0` (`port_1`) and Client A never
    // falsely promoted dead-downlink `proxy_2_addr` despite mirrored pongs on `proxy_1_addr`!
    {
        let st = lock_state(&srv.inner.state);
        let sess = st.sessions_by_vni.get(&vni).unwrap();
        let a_idx = sess.slot_index(&a_pub).unwrap();
        assert_eq!(
            sess.slots[a_idx].bound.unwrap().socket_idx,
            0,
            "exploratory ECMP pings / unauth WG frames must never mutate BoundPeer.socket_idx"
        );
    }
    assert_eq!(
        sock_a.relay_path(&b_pub),
        Some((proxy_1_addr, vni)),
        "dead-downlink port 2 must never be falsely promoted by mirrored pongs from port 1"
    );

    // --- Phase B (F5 + F1): Unblock port 2 (equal localhost RTT < 12ms) and blackhole port 1! ---
    drop_p2_downlink.store(false, Ordering::Release);
    drop_p1_all.store(true, Ordering::Release);
    // Ensure `last_relay_rx_at` is past `RELAY_RX_FRESH_WINDOW` (`100ms`) so outbound TX arms
    // `unanswered_relay_tx_since` cleanly.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let t_failover = Instant::now();
    sock_a.send_wireguard(&b_pub, &[0xC1; 64]).await.unwrap();

    let failover_deadline = tokio::time::Instant::now() + Duration::from_millis(450);
    loop {
        if sock_a.relay_path(&b_pub) == Some((proxy_2_addr, vni)) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < failover_deadline,
            "single-VNI dead-port failover to equal-RTT port 2 exceeded 450ms; relay_path={:?}",
            sock_a.relay_path(&b_pub)
        );
        let wait = sock_a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap()
            .unwrap_or(Duration::from_millis(20));
        tokio::time::sleep(wait.min(Duration::from_millis(25))).await;
    }
    let failover_elapsed = t_failover.elapsed();
    assert!(
        failover_elapsed < Duration::from_millis(450),
        "equal-RTT single-VNI ECMP port failover must complete in < 450ms, took {failover_elapsed:?}"
    );

    // Wait briefly for the 1-hop authenticated `0x04 -> 0x05 -> 0x06` re-bind on `proxy_2_addr`
    // to flip `UdpRelayServer`'s `BoundPeer.socket_idx` from `0` -> `1`.
    let rebind_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    loop {
        let bound_idx = {
            let st = lock_state(&srv.inner.state);
            let sess = st.sessions_by_vni.get(&vni).unwrap();
            let a_idx = sess.slot_index(&a_pub).unwrap();
            sess.slots[a_idx].bound.unwrap().socket_idx
        };
        if bound_idx == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < rebind_deadline,
            "authenticated 0x04->0x05->0x06 re-bind did not switch BoundPeer.socket_idx to port 2"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // R3-1: Keep driving `drive_fast_failover_at` under continuous unidirectional A -> B upload
    // (ZERO B -> A WireGuard packets!) for >= 550 ms after port 2 promotion: `proxy_2_addr` MUST
    // settle cleanly (`has_fast_work() == false`) and remain `usable()` without self-expiring!
    let unidir_start = tokio::time::Instant::now();
    let mut saw_settled_idle = false;
    while unidir_start.elapsed() < Duration::from_millis(550) {
        sock_a.send_wireguard(&b_pub, &[0xC9; 64]).await.unwrap();
        drop(
            tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
                .await
                .expect("B continues receiving unidirectional upload on rebound port 2")
                .unwrap(),
        );
        let wait = sock_a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        if wait.is_none() && !sock_a.has_fast_work() {
            saw_settled_idle = true;
        }
        assert_eq!(
            sock_a.relay_path(&b_pub),
            Some((proxy_2_addr, vni)),
            "healthy rebound port 2 must never self-expire during unidirectional TX without downlink WG"
        );
        tokio::time::sleep(wait.unwrap_or(Duration::from_millis(30)).min(Duration::from_millis(30)))
            .await;
    }
    assert!(
        saw_settled_idle,
        "unidirectional rebound port 2 must settle server_bound_addr and disarm fast-failover"
    );

    // Downlink WireGuard traffic from Client B to Client A must now arrive via `proxy_2_addr`!
    sock_b.send_wireguard(&a_pub, &[0xD2; 64]).await.unwrap();
    let got_a_after = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
        .await
        .expect("downlink WG arrives on promoted port 2")
        .unwrap();
    assert_eq!(
        got_a_after.from_addr, proxy_2_addr,
        "after authenticated re-bind, downlink WireGuard must egress from promoted port 2"
    );
    assert_eq!(got_a_after.data.as_ref(), &[0xD2; 64]);

    pump_a.abort();
    pump_b.abort();
    p1_up_task.abort();
    p2_up_task.abort();
    down_task.abort();
    srv.shutdown().await;
}

#[tokio::test]
async fn dm3_dual_stack_full_port_pool_advertises_ipv6_by_interleaving_families() {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let mk_slots = |v6_bound: bool, ports: &[u16]| -> Vec<RelaySocketSlot> {
        ports
            .iter()
            .map(|&p| RelaySocketSlot {
                sock: Arc::clone(&sock),
                bound_addr: if v6_bound {
                    SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), p)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p)
                },
                udp_gro: false,
            })
            .collect()
    };
    let v4: IpAddr = "203.0.113.7".parse().unwrap();
    let v6: IpAddr = "2001:db8::7".parse().unwrap();
    let ports8: Vec<u16> = (40001..=40008).collect();

    // 8-port dual-stack pool, no static endpoints: at least one IPv6 candidate, interleaved
    // per port (v4, v6, v4, v6, ...).
    let out =
        compute_advertised_addrs_multi(&[], &[v4, v6], &mk_slots(true, &ports8), false, false);
    assert_eq!(out.len(), crate::relay::MAX_RELAY_ADDR_PORTS);
    assert!(
        out.iter().any(SocketAddr::is_ipv6),
        "8-port dual-stack relay must advertise at least one IPv6 candidate: {out:?}"
    );
    let expected: Vec<SocketAddr> = (40001..=40004)
        .flat_map(|p| [SocketAddr::new(v4, p), SocketAddr::new(v6, p)])
        .collect();
    assert_eq!(out, expected);

    // 2-port dual-stack (no truncation): order and set unchanged from the IP-major layout.
    let out2 = compute_advertised_addrs_multi(
        &[],
        &[v4, v6],
        &mk_slots(true, &[40001, 40002]),
        false,
        false,
    );
    assert_eq!(
        out2,
        vec![
            SocketAddr::new(v4, 40001),
            SocketAddr::new(v4, 40002),
            SocketAddr::new(v6, 40001),
            SocketAddr::new(v6, 40002),
        ]
    );

    // Single-stack (v4-only sockets cannot send v6): 8 v4 candidates in port order.
    let out_v4 =
        compute_advertised_addrs_multi(&[], &[v4, v6], &mk_slots(false, &ports8), false, false);
    let expected_v4: Vec<SocketAddr> = ports8.iter().map(|&p| SocketAddr::new(v4, p)).collect();
    assert_eq!(out_v4, expected_v4);
}

#[tokio::test]
async fn dm26_reconfigure_shrink_remaps_recent_alt_disco_to_new_slot_index() {
    let srv_disco = DiscoPrivateKey::random();
    let srv = UdpRelayServer::bind_ports(
        &[0, 0, 0],
        false,
        srv_disco.clone(),
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();
    srv.allow_loopback_for_test();
    let ports = srv.ports();
    assert_eq!(ports.len(), 3);
    let a_pub = DiscoPrivateKey::random().public_key();
    let b_pub = DiscoPrivateKey::random().public_key();
    let ep = srv
        .allocate_endpoint([a_pub, b_pub])
        .expect("allocated VNI");
    let client_a: SocketAddr = "127.0.0.1:50001".parse().unwrap();
    let client_b: SocketAddr = "127.0.0.1:50002".parse().unwrap();
    let now = Instant::now();
    {
        let mut st = lock_state(&srv.inner.state);
        let sess = st.sessions_by_vni.get_mut(&ep.vni).unwrap();
        let a_idx = sess.slot_index(&a_pub).unwrap();
        let b_idx = sess.slot_index(&b_pub).unwrap();
        // A is bound on port A (idx 0) with a mirror hint on surviving port C (idx 2).
        sess.slots[a_idx].set_bound_peer_on_socket(0, client_a, None, 1);
        sess.slots[a_idx].recent_alt_disco = Some((2, None, now, MAX_ALT_DISCO_MIRRORS));
        // B is bound on port A with a mirror hint on port B (idx 1), which is removed.
        sess.slots[b_idx].set_bound_peer_on_socket(0, client_b, None, 1);
        sess.slots[b_idx].recent_alt_disco = Some((1, None, now, MAX_ALT_DISCO_MIRRORS));
    }

    let srv2 = UdpRelayServer::reconfigure_ports(
        srv,
        &[ports[0], ports[2]],
        false,
        srv_disco,
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        || {},
    )
    .await
    .expect("[A, B, C] -> [A, C] shrink must succeed");
    assert_eq!(srv2.ports(), vec![ports[0], ports[2]]);
    {
        let st = lock_state(&srv2.inner.state);
        let sess = st.sessions_by_vni.get(&ep.vni).unwrap();
        let a_idx = sess.slot_index(&a_pub).unwrap();
        let b_idx = sess.slot_index(&b_pub).unwrap();
        assert_eq!(
            sess.slots[a_idx].recent_alt_disco,
            Some((1, None, now, MAX_ALT_DISCO_MIRRORS)),
            "mirror hint on surviving port C must be kept and remapped to its new index 1"
        );
        assert_eq!(
            sess.slots[b_idx].recent_alt_disco, None,
            "mirror hint on removed port B must be cleared"
        );
    }
    srv2.shutdown().await;
}

#[tokio::test]
async fn masked_geneve_and_masked_wireguard_type1_and_type4_forward_end_to_end() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let srv_disco = DiscoPrivateKey::random();
    let srv_pub = srv_disco.public_key();
    let srv = UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco,
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();

    let a_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let a_node = NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = NodePrivateKey::random().public_key();

    // Enable UDP header masking on relay server and both peers.
    srv.set_local_header_mask(true);
    srv.set_peer_header_mask(a_pub, true);
    srv.set_peer_header_mask(b_pub, true);

    let sock_a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let sock_b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    sock_a.allow_loopback_relay();
    sock_b.allow_loopback_relay();
    sock_a.set_local_header_mask(true);
    sock_a.set_peer_header_mask(b_pub, true);
    sock_a.set_peer_header_mask(srv_pub, true);
    sock_b.set_local_header_mask(true);
    sock_b.set_peer_header_mask(a_pub, true);
    sock_b.set_peer_header_mask(srv_pub, true);

    let ep = srv
        .allocate_endpoint([a_pub, b_pub])
        .expect("relay endpoint allocated");

    let (a_rx_tx, mut a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_rx_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump_a = {
        let s = Arc::clone(&sock_a);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if a_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&sock_b);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if b_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };

    let mut via_for_a =
        disco::seal_call_me_maybe_via(&b_disco, &a_pub, &ep).expect("seal via for A");
    let mut via_for_b =
        disco::seal_call_me_maybe_via(&a_disco, &b_pub, &ep).expect("seal via for B");
    assert_eq!(
        sock_a
            .handle_relayed_disco(
                &mut via_for_a,
                DerpSource {
                    node_key: b_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );
    assert_eq!(
        sock_b
            .handle_relayed_disco(
                &mut via_for_b,
                DerpSource {
                    node_key: a_node,
                    region_id: 1,
                }
            )
            .await,
        RelayedDisco::Consumed
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sock_a.relay_path(&b_pub) == Some((srv.local_addr(), ep.vni))
            && sock_b.relay_path(&a_pub) == Some((srv.local_addr(), ep.vni))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for masked peer-relay path confirmation"
        );
        drop(sock_a.send_pings().await);
        drop(sock_b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Masked Geneve + masked WireGuard Type 1 (148 B handshake initiation, padded on wire).
    let mut wg_type1 = vec![0u8; 148];
    wg_type1[0] = 1;
    for (i, b) in wg_type1[4..].iter_mut().enumerate() {
        *b = ((i * 19 + 7) & 0xFF) as u8;
    }
    sock_a.send_wireguard(&b_pub, &wg_type1).await.unwrap();
    let got_t1 = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
        .await
        .expect("WG Type 1 must arrive via masked PeerRelay")
        .expect("channel open");
    assert_eq!(got_t1.from_disco, a_pub);
    assert_eq!(
        got_t1.data.as_ref(),
        wg_type1.as_slice(),
        "masked WG Type 1 (148 B) must unmask and unpad cleanly through UdpRelayServer"
    );

    // 2. Masked Geneve + masked WireGuard Type 4 (1280 B data packet >= 70 B).
    let mut wg_type4 = vec![0u8; 1280];
    wg_type4[0] = 4;
    for (i, b) in wg_type4[4..].iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xFF) as u8;
    }
    sock_b.send_wireguard(&a_pub, &wg_type4).await.unwrap();
    let got_t4 = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
        .await
        .expect("WG Type 4 (1280 B) must arrive via masked PeerRelay")
        .expect("channel open");
    assert_eq!(got_t4.from_disco, b_pub);
    assert_eq!(
        got_t4.data.as_ref(),
        wg_type4.as_slice(),
        "masked WG Type 4 (1280 B) must unmask cleanly through UdpRelayServer"
    );

    pump_a.abort();
    pump_b.abort();
    srv.shutdown().await;
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
#[tokio::test]
async fn relay_server_masked_rx_batch_reuses_cached_key_and_handles_source_switch() {
    let _guard = crate::sock::tests::counter_test_guard().await;
    let (srv, sock_a, sock_b, a_pub, b_pub) = establish_loopback_relay_pair().await;

    let (_, vni) = sock_a.relay_path(&b_pub).expect("active relay path");
    let from_a = sock_a.local_addr().unwrap();
    let from_b = sock_b.local_addr().unwrap();

    // Enable v2 DH-keyed header masking on the relay server and both clients.
    srv.set_local_header_mask_version(true, true);
    srv.set_peer_header_mask_version(a_pub, true, true);
    srv.set_peer_header_mask_version(b_pub, true, true);

    let srv_pub = srv.inner.our_disco.public_key();
    sock_a.set_local_header_mask_version(true, true);
    sock_a.set_peer_header_mask_version(srv_pub, true, true);
    sock_b.set_local_header_mask_version(true, true);
    sock_b.set_peer_header_mask_version(srv_pub, true, true);

    let key_a_to_srv = sock_a
        .peer_header_mask_key(&srv_pub)
        .expect("v2 key A->srv");
    let key_b_to_srv = sock_b
        .peer_header_mask_key(&srv_pub)
        .expect("v2 key B->srv");

    let make_masked_wg =
        |key: &crate::header_mask::HeaderMaskKey, seq: u32| -> ts_packet::PacketMut {
            let mut inner = vec![0u8; 256];
            inner[0..4].copy_from_slice(&4u32.to_le_bytes());
            inner[8..12].copy_from_slice(&seq.to_be_bytes());
            for (i, b) in inner[12..].iter_mut().enumerate() {
                *b = ((seq as usize).wrapping_mul(31).wrapping_add(i) & 0xFF) as u8;
            }
            let mut hdr = ts_packet::geneve::GeneveHeader {
                control: false,
                protocol: ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD,
                vni,
            }
            .encode();
            key.mask_geneve_in_place(&mut hdr, &inner);
            let mut wire = Vec::with_capacity(8 + inner.len());
            wire.extend_from_slice(&hdr);
            wire.extend_from_slice(&inner);
            ts_packet::PacketMut::from(wire.as_slice())
        };

    // Mixed-source batch: A(1,2,3) -> B(10,11) -> A(4,5) -> garbage from A -> A(6).
    let mut garbage = vec![0xFFu8; 64];
    garbage[0] = 0xAA;
    let mut rx_batch = vec![
        crate::receive_batch::Datagram::new(make_masked_wg(&key_a_to_srv, 1), from_a, None),
        crate::receive_batch::Datagram::new(make_masked_wg(&key_a_to_srv, 2), from_a, None),
        crate::receive_batch::Datagram::new(make_masked_wg(&key_a_to_srv, 3), from_a, None),
        crate::receive_batch::Datagram::new(make_masked_wg(&key_b_to_srv, 10), from_b, None),
        crate::receive_batch::Datagram::new(make_masked_wg(&key_b_to_srv, 11), from_b, None),
        crate::receive_batch::Datagram::new(make_masked_wg(&key_a_to_srv, 4), from_a, None),
        crate::receive_batch::Datagram::new(make_masked_wg(&key_a_to_srv, 5), from_a, None),
        crate::receive_batch::Datagram::new(ts_packet::PacketMut::from(garbage.as_slice()), from_a, None),
        crate::receive_batch::Datagram::new(make_masked_wg(&key_a_to_srv, 6), from_a, None),
    ];

    srv.inner.handle_datagram_batch(&mut rx_batch).await;

    let mut got_b = Vec::new();
    let mut batch = Vec::new();
    while got_b.len() < 6 {
        tokio::time::timeout(
            Duration::from_secs(2),
            sock_b.recv_data_batch_into(&mut batch),
        )
        .await
        .expect("sock_b must receive all 6 masked frames from Peer A")
        .unwrap();
        got_b.append(&mut batch);
    }
    let seqs_b: Vec<u32> = got_b
        .iter()
        .map(|p| {
            assert_eq!(p.from_disco, a_pub);
            u32::from_be_bytes(p.data.as_ref()[8..12].try_into().unwrap())
        })
        .collect();
    assert_eq!(seqs_b, vec![1, 2, 3, 4, 5, 6]);

    let mut got_a = Vec::new();
    while got_a.len() < 2 {
        tokio::time::timeout(
            Duration::from_secs(2),
            sock_a.recv_data_batch_into(&mut batch),
        )
        .await
        .expect("sock_a must receive both masked frames from Peer B")
        .unwrap();
        got_a.append(&mut batch);
    }
    let seqs_a: Vec<u32> = got_a
        .iter()
        .map(|p| {
            assert_eq!(p.from_disco, b_pub);
            u32::from_be_bytes(p.data.as_ref()[8..12].try_into().unwrap())
        })
        .collect();
    assert_eq!(seqs_a, vec![10, 11]);

    srv.shutdown().await;
}
