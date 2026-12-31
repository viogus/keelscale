use ts_control::{Node, StableNodeId, TailnetAddress};

use super::*;

/// A node with the given tailnet addresses. `ipv4`/`ipv6` are prefix strings so a test can hand
/// in the unspecified placeholders `TailnetAddress` synthesizes for a family the tailnet does
/// not assign.
fn node(stable: &str, ipv4: &str, ipv6: &str, is_wireguard_only: bool) -> Node {
    Node {
        id: 1,
        stable_id: StableNodeId(stable.to_string()),
        hostname: stable.to_string(),
        user_id: 0,
        tailnet: None,
        tags: vec![],
        // Go's `Node.Addresses` is what control actually assigned, and the wire -> domain
        // `From` impl copies that list verbatim: the unspecified placeholder is synthesized
        // onto `tailnet_address` alone, for a family the tailnet does not assign. Keep the
        // same split here, or a fixture credits a node with an address it was never given.
        addresses: [ipv4.parse().unwrap(), ipv6.parse().unwrap()]
            .into_iter()
            .filter(|net: &ipnet::IpNet| !net.addr().is_unspecified())
            .collect(),
        tailnet_address: TailnetAddress {
            ipv4: ipv4.parse().unwrap(),
            ipv6: ipv6.parse().unwrap(),
        },
        node_key: {
            let mut seed = [0u8; 32];
            for (i, &b) in stable.as_bytes().iter().enumerate() {
                seed[i % 32] = seed[i % 32].wrapping_add(b).rotate_left(3);
            }
            seed[0] = seed[0].wrapping_add(1);
            ts_keys::NodePrivateKey::from(seed).public_key()
        },
        node_key_expiry: None,
        expired: false,
        online: None,
        last_seen: None,
        machine_key: None,
        disco_key: None,
        accepted_routes: vec![],
        underlay_addresses: vec![],
        derp_region: None,
        cap: Default::default(),
        cap_map: Default::default(),
        peerapi_port: None,
        peerapi_dns_proxy: false,
        is_wireguard_only,
        exit_node_dns_resolvers: vec![],
        peer_relay: false,
        ssh_host_keys: vec![],
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
    }
}

/// Data in either direction counts as traffic with a peer; a WireGuard keepalive does not,
/// since this fork keeps one going to every peer with a session, and neither does a handshake,
/// since those keepalives cause periodic rekeys. A peer is reported once per report interval
/// however many batches it sends.
#[tokio::test(start_paused = true)]
async fn peer_activity_counts_data_but_not_keepalives_or_handshakes() {
    let activity = PeerActivity::default();
    let peer = PeerId(7);
    let packet = |len: usize| PacketMut::from([vec![4u8, 0, 0, 0], vec![0; len - 4]].concat());
    let reported = async |activity: &PeerActivity| {
        tokio::time::timeout(std::time::Duration::from_millis(10), activity.next())
            .await
            .ok()
    };

    activity.note(peer, &[packet(32)]);
    assert_eq!(
        reported(&activity).await,
        None,
        "a keepalive is not traffic"
    );

    activity.note(peer, &[PacketMut::from(vec![1u8; 148])]);
    assert_eq!(
        reported(&activity).await,
        None,
        "a handshake initiation is not traffic"
    );

    activity.note(peer, &[PacketMut::from(vec![2u8; 92])]);
    assert_eq!(
        reported(&activity).await,
        None,
        "a handshake response is not traffic"
    );

    activity.note(peer, &[packet(32), packet(48)]);
    assert_eq!(reported(&activity).await, Some(vec![peer]), "data is");

    activity.note(peer, &[packet(48)]);
    assert_eq!(
        reported(&activity).await,
        None,
        "reported at most once per interval"
    );

    tokio::time::advance(PEER_ACTIVITY_REPORT_INTERVAL).await;
    activity.note(peer, &[packet(48)]);
    assert_eq!(reported(&activity).await, Some(vec![peer]));
}

/// `note_probes` reports peers in `probe` (never `active`), rate-limits per peer across
/// `PEER_ACTIVITY_REPORT_INTERVAL`, does not suppress concurrent traffic reports, and is cleared
/// by `retain`.
#[tokio::test(start_paused = true)]
async fn note_probes_reports_a_probe_not_traffic() {
    let activity = PeerActivity::default();
    let peer = PeerId(7);
    let other = PeerId(8);
    let data = || PacketMut::from([vec![4u8, 0, 0, 0], vec![0; 60]].concat());
    let batch = async |activity: &PeerActivity| {
        tokio::time::timeout(std::time::Duration::from_millis(10), activity.next_batch())
            .await
            .ok()
    };

    activity.note_probes(&[]);
    assert_eq!(batch(&activity).await, None);

    activity.note_probes(&[peer]);
    assert_eq!(
        batch(&activity).await,
        Some(PeerActivityBatch {
            active: vec![],
            probe: vec![peer],
        }),
        "note_probes reports a probe, not traffic"
    );

    // Concurrent data traffic is not suppressed by a recent probe.
    activity.note(peer, &[data()]);
    assert_eq!(
        batch(&activity).await,
        Some(PeerActivityBatch {
            active: vec![peer],
            probe: vec![],
        }),
        "a recent probe must not suppress traffic discovery"
    );

    // Rate-limited per peer within PEER_ACTIVITY_REPORT_INTERVAL.
    activity.note_probes(&[peer, other]);
    assert_eq!(
        batch(&activity).await,
        Some(PeerActivityBatch {
            active: vec![],
            probe: vec![other],
        }),
        "probes are reported at most once per interval per peer"
    );

    tokio::time::advance(PEER_ACTIVITY_REPORT_INTERVAL).await;
    activity.note_probes(&[peer]);
    assert_eq!(
        batch(&activity).await,
        Some(PeerActivityBatch {
            active: vec![],
            probe: vec![peer],
        })
    );

    // `retain` clears departed peers' probe state too.
    activity.note_probes(&[other]);
    activity.retain(|id| id != other);
    assert_eq!(batch(&activity).await, None);
    activity.note_probes(&[other]);
    assert_eq!(
        batch(&activity).await,
        Some(PeerActivityBatch {
            active: vec![],
            probe: vec![other],
        })
    );
}

/// Outbound overlay routing (`note_peers`) wakes path discovery immediately regardless of
/// WireGuard session state, while keeping the per-interval rate limit intact.
#[tokio::test(start_paused = true)]
async fn peer_activity_note_peers_reports_and_rate_limits() {
    let activity = PeerActivity::default();
    let p1 = PeerId(11);
    let p2 = PeerId(12);
    let reported = async |activity: &PeerActivity| {
        tokio::time::timeout(std::time::Duration::from_millis(10), activity.next())
            .await
            .ok()
    };

    activity.note_peers(&[]);
    assert_eq!(reported(&activity).await, None);

    activity.note_peers(&[p1, p2]);
    assert_eq!(reported(&activity).await, Some(vec![p1, p2]));

    // Rate-limited within the interval.
    activity.note_peers(&[p1, p2]);
    assert_eq!(reported(&activity).await, None);

    tokio::time::advance(PEER_ACTIVITY_REPORT_INTERVAL).await;
    activity.note_peers(&[p2]);
    assert_eq!(reported(&activity).await, Some(vec![p2]));
}

#[test]
fn expired_peer_update_removes_tunnel_and_recovery_recreates_it() {
    let mut peer = node("peer", "100.64.0.1/32", "fd7a::1/128", false);
    let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
    let id = PeerId(1);
    let tunnel_id = ts_tunnel::PeerId(id.0);
    peer.node_key = ts_tunnel::NodeKeyPair::new().public;
    apply_tunnel_peer(&mut wg, id, &peer, None);
    assert_eq!(wg.peer_key(tunnel_id), Some(peer.node_key));
    // Stage a handshake so expiry must also remove its queue, ID and retransmit timer.
    assert!(
        !wg.send([(tunnel_id, vec![PacketMut::from(&b"staged"[..])])])
            .to_peers
            .is_empty()
    );
    assert!(wg.next_event().is_some());
    peer.expired = true;
    apply_tunnel_peer(&mut wg, id, &peer, None);
    assert_eq!(wg.peer_key(tunnel_id), None);
    assert!(wg.next_event().is_none());
    assert!(!wg.remove_peer(tunnel_id));
    apply_tunnel_peer(&mut wg, id, &peer, None); // Repeated expired snapshot is idempotent.
    assert_eq!(wg.peer_key(tunnel_id), None);
    peer.expired = false;
    apply_tunnel_peer(&mut wg, id, &peer, None);
    assert_eq!(wg.peer_key(tunnel_id), Some(peer.node_key));
    assert!(wg.next_event().is_none());
}

/// This node's advertisement source addresses (Go `self.Addresses()` as
/// `selfIPMatchingFamily` walks it): IPv4 first, IPv6 second, and the unspecified placeholder
/// for a family the tailnet does not assign left out entirely.
#[test]
fn self_advertisement_addrs_skip_the_unassigned_family() {
    let dual = node("self", "100.64.0.1/32", "fd7a:115c:a1e0::1/128", false);
    assert_eq!(
        advertisement_self_addrs(&dual),
        vec![
            IpAddr::from([100, 64, 0, 1]),
            "fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap(),
        ],
        "IPv4 comes first, the order control sends"
    );

    let v4_only = node("self", "100.64.0.1/32", "::/128", false);
    assert_eq!(
        advertisement_self_addrs(&v4_only),
        vec![IpAddr::from([100, 64, 0, 1])],
        "the unspecified IPv6 placeholder is not an address"
    );

    let v6_only = node("self", "0.0.0.0/32", "fd7a:115c:a1e0::1/128", false);
    assert_eq!(
        advertisement_self_addrs(&v6_only),
        vec!["fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap()],
        "an IPv6-only tailnet still has a source address"
    );

    assert!(
        advertisement_self_addrs(&node("self", "0.0.0.0/32", "::/128", false)).is_empty(),
        "a node with no addresses at all advertises from nowhere"
    );
}

/// A placeholder for a family the tailnet does not assign belongs to `tailnet_address` alone,
/// never to `Node::addresses` (Go `Node.Addresses`, control's assigned list, which the wire ->
/// domain `From` impl copies verbatim). `Node::is_router` asks "does this node route anything
/// besides its own addresses" of exactly that list, so a placeholder left in it answers "the
/// unassigned family is mine" and swallows a genuinely routed prefix.
#[test]
fn placeholder_families_are_not_assigned_addresses() {
    let v4_only = node("self", "100.64.0.1/32", "::/128", false);

    // A route to the family the tailnet never assigned is a routed prefix, not one of this
    // node's own — the placeholder must not answer for it.
    let mut routes_the_unassigned_family = v4_only.clone();
    routes_the_unassigned_family.accepted_routes = vec!["::/128".parse().unwrap()];
    assert!(
        routes_the_unassigned_family.is_router(),
        "a prefix this node was never assigned is a route, whatever family it is in"
    );

    // The same prefixes `advertisement_self_addrs` is willing to speak from, and no others:
    // the two views of "what did control assign us" cannot disagree.
    assert_eq!(
        v4_only
            .addresses
            .iter()
            .map(|net| net.addr())
            .collect::<Vec<_>>(),
        advertisement_self_addrs(&v4_only),
        "the unspecified IPv6 placeholder is not an assigned prefix"
    );

    let dual = node("self", "100.64.0.1/32", "fd7a:115c:a1e0::1/128", false);
    assert_eq!(
        dual.addresses.len(),
        2,
        "a dual-stack node keeps both assigned prefixes"
    );
}

/// A peer's advertisement destination is Go's `endpoint.nodeAddr`, "the node's first tailscale
/// address" — IPv4 where the tailnet assigns one — and it carries `IsWireGuardOnly` through to
/// the refusal in the dataplane.
#[test]
fn peer_advertisement_target_is_the_nodes_first_address() {
    let dual = node("peer", "100.64.0.2/32", "fd7a:115c:a1e0::2/128", false);
    assert_eq!(
        advertisement_target(&dual),
        Some(AdvertisementTarget {
            node_addr: IpAddr::from([100, 64, 0, 2]),
            wireguard_only: false,
        }),
    );

    let v6_only = node("peer", "0.0.0.0/32", "fd7a:115c:a1e0::2/128", false);
    assert_eq!(
        advertisement_target(&v6_only),
        Some(AdvertisementTarget {
            node_addr: "fd7a:115c:a1e0::2".parse().unwrap(),
            wireguard_only: false,
        }),
        "a peer with no IPv4 is addressed over IPv6",
    );

    assert_eq!(
        advertisement_target(&node("peer", "100.64.0.3/32", "::/128", true)),
        Some(AdvertisementTarget {
            node_addr: IpAddr::from([100, 64, 0, 3]),
            wireguard_only: true,
        }),
        "IsWireGuardOnly is carried, not filtered out here",
    );

    assert_eq!(
        advertisement_target(&node("peer", "0.0.0.0/32", "::/128", false)),
        None,
        "a peer with no address at all cannot be advertised to",
    );
}

/// The per-peer map is rebuilt from the snapshot, so a peer that left the netmap stops being
/// advertised to without any separate deletion bookkeeping.
#[test]
fn advertisement_targets_follow_the_peer_snapshot() {
    let mut db = crate::peer_tracker::PeerDb::default();
    let a = db.upsert(&node("a", "100.64.0.2/32", "::/128", false));
    let b = db.upsert(&node("b", "100.64.0.3/32", "::/128", false));

    let targets = advertisement_targets(&db);
    assert_eq!(targets.len(), 2);
    assert_eq!(
        targets.get(&a).map(|t| t.node_addr),
        Some(IpAddr::from([100, 64, 0, 2]))
    );

    db.remove(&StableNodeId("b".to_string()));
    let targets = advertisement_targets(&db);
    assert_eq!(targets.len(), 1, "a departed peer is no longer a target");
    assert!(targets.contains_key(&a));
    assert!(!targets.contains_key(&b));
}

#[test]
fn outbound_src_filter_enforces_self_vip_and_local_advertise_opt_in() {
    use ts_bart::RoutingTable as _;

    let mut n = node("self", "100.64.0.1/32", "fd7a:115c:a1e0::1/128", false);
    n.service_vips
        .insert("svc:web".to_string(), vec!["100.64.99.1".parse().unwrap()]);
    n.accepted_routes = vec![
        "100.64.0.1/32".parse().unwrap(),
        "fd7a:115c:a1e0::1/128".parse().unwrap(),
        "100.64.99.1/32".parse().unwrap(),
        "100.100.100.200/32".parse().unwrap(),
        "100.100.2.136/32".parse().unwrap(),
        "192.168.1.0/24".parse().unwrap(),
        "172.17.0.0/16".parse().unwrap(),
        "0.0.0.0/0".parse().unwrap(),
    ];

    // Control pushed 172.17/16, 100.100.100.200/32, and 0.0.0.0/0, but local node only
    // advertised 192.168.1.0/24: filter stays Some(...) and admits only self, VIP, and
    // 192.168.1.0/24.
    let adv: Vec<ipnet::IpNet> = vec!["192.168.1.0/24".parse().unwrap()];
    let tbl = build_outbound_src_filter(&n, &adv).expect("non-exit filter must stay Some");
    assert!(tbl.lookup("100.64.0.1".parse().unwrap()).is_some());
    assert!(tbl.lookup("fd7a:115c:a1e0::1".parse().unwrap()).is_some());
    assert!(tbl.lookup("100.64.99.1".parse().unwrap()).is_some());
    assert!(tbl.lookup("192.168.1.42".parse().unwrap()).is_some());
    assert!(tbl.lookup("100.100.100.200".parse().unwrap()).is_none());
    assert!(tbl.lookup("100.100.2.136".parse().unwrap()).is_none());
    assert!(tbl.lookup("172.17.0.5".parse().unwrap()).is_none());
    assert!(tbl.lookup("8.8.8.8".parse().unwrap()).is_none());

    // When control and local node opt into v4-only exit (`0.0.0.0/0`), IPv4 sources are
    // permitted (`0.0.0.0/0`) while spoofed IPv6 sources remain blocked.
    let adv_exit_v4: Vec<ipnet::IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
    let tbl_v4_exit =
        build_outbound_src_filter(&n, &adv_exit_v4).expect("v4-only exit keeps v6 filter");
    assert!(tbl_v4_exit.lookup("8.8.8.8".parse().unwrap()).is_some());
    assert!(
        tbl_v4_exit
            .lookup("fd7a:115c:a1e0::1".parse().unwrap())
            .is_some()
    );
    assert!(tbl_v4_exit.lookup("2001:db8::1".parse().unwrap()).is_none());

    // When BOTH v4 and v6 exits are approved, the outbound source filter lifts entirely.
    n.accepted_routes.push("::/0".parse().unwrap());
    let adv_exit_both: Vec<ipnet::IpNet> =
        vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    assert!(build_outbound_src_filter(&n, &adv_exit_both).is_none());
}

#[tokio::test(start_paused = true)]
async fn peer_activity_fast_path_debounces_invalidates_on_retain_and_expires() {
    let activity = PeerActivity::default();
    // Exercise `PeerId(0)` as well to confirm the packed `AtomicU64` never aliases sentinel `0`.
    let p0 = PeerId(0);
    let p1 = PeerId(1);

    activity.note_peers(&[p0]);
    assert_eq!(activity.next().await, vec![p0]);

    // Repeat within < 950 ms: suppressed by lock-free fast path.
    tokio::time::advance(std::time::Duration::from_millis(200)).await;
    activity.note_peers(&[p0]);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), activity.next())
            .await
            .is_err(),
        "repeat within 950ms must stay debounced"
    );

    // `retain` dropping `p0` must invalidate the lock-free cache so immediate re-activity wakes.
    activity.retain(|id| id != p0);
    activity.note_peers(&[p0]);
    assert_eq!(activity.next().await, vec![p0]);

    // Switching to a different peer bypasses the single-peer cache immediately.
    activity.note_peers(&[p1]);
    assert_eq!(activity.next().await, vec![p1]);

    // Advancing past `PEER_ACTIVITY_REPORT_INTERVAL` (1s) expires both cache and map entry.
    tokio::time::advance(std::time::Duration::from_millis(1100)).await;
    activity.note_peers(&[p1]);
    assert_eq!(activity.next().await, vec![p1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_bridge_weak_refs_drop_immediately_and_abort_halts_inline_pipeline() {
    use crate::actor::Spawn as _;
    use crate::env::ForwarderConfig;

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let env = Env::new(
        ts_keys::NodeState::generate(),
        shutdown_rx,
        ForwarderConfig::from_control_config(&ts_control::Config::default()),
    );
    let dp_actor = DataplaneActor::spawn(env.clone());
    assert!(dp_actor.wait_for_startup_with_result(|r| r.is_ok()).await);

    let (ov_id, ov_up, _ov_down) = dp_actor.ask(NewOverlayTransport).await.unwrap();
    let (ur_id, _ur_from, ur_to) = dp_actor.ask(NewUnderlayTransport).await.unwrap();
    assert_eq!(ov_up.overlay_id(), Some(ov_id));
    assert!(ov_up.direct_bridge().is_some());
    assert!(ur_to.direct_bridge().is_some());

    // Register a live MagicSock via Weak reference on `env.direct_bridge` and confirm dropping
    // the strong `Arc<MagicSock>` immediately makes `upgrade_underlay` return `None`.
    let sock = Arc::new(
        ts_magicsock::MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            env.keys.disco_keys.private.clone(),
            env.keys.node_keys.public,
        )
        .await
        .expect("bind loopback magicsock"),
    );
    let peer_db = Arc::new(std::sync::RwLock::new(None));
    let peer_db_gen = Arc::new(std::sync::atomic::AtomicU64::new(1));
    env.direct_bridge
        .register_underlay(ur_id, &sock, peer_db, peer_db_gen);
    assert!(env.direct_bridge.upgrade_underlay().is_some());
    drop(sock);
    assert!(
        env.direct_bridge.upgrade_underlay().is_none(),
        "DirectDatapathBridge must hold only Weak<MagicSock> and never extend socket lifetime"
    );

    // Aborting `PacketPumpAbortHandle` (`SecurityGuard`) must immediately halt inline
    // `process_outbound_inline` / `process_inbound_inline` on the registered `DataPlane`.
    let pump_abort = dp_actor.ask(PacketPumpAbortHandle).await.unwrap();
    let dp = env
        .direct_bridge
        .dataplane()
        .expect("registered dataplane")
        .clone();
    assert!(!dp.is_halted());
    pump_abort.abort();
    for _ in 0..50 {
        if dp.is_halted() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        dp.is_halted(),
        "aborting PacketPumpAbortHandle must trip DataPlane::is_halted() fail-closed"
    );
    let mut scratch = ts_dataplane::async_tokio::TxInlineScratch::default();
    let mut snap_cache = ts_dataplane::async_tokio::SnapCache::default();
    assert!(
        dp.process_outbound_inline(&mut scratch, &mut snap_cache, Vec::new(), Some(ur_id))
            .await
            .is_err()
    );
    dp_actor.kill();
}

#[test]
fn multiqueue_tun_decouples_tx_and_rx_inline_flags_and_holds_weak_down_lanes() {
    let platform_mq_default = cfg!(any(target_os = "linux", target_os = "macos"));
    let hermetic = DirectDatapathBridge::new_with_defaults(false, platform_mq_default);
    hermetic.configure_for_tun_queues(4);
    assert!(
        !hermetic.is_inline_enabled(),
        "single-queue TX inline flag must stay disabled when n_tun_queues > 1"
    );
    assert_eq!(hermetic.is_rx_inline_enabled(), platform_mq_default);

    // `DirectDatapathBridge::default()` honors `multiqueue_rx_inline_default` and
    // `single_queue_inline_default` regardless of runner environment variables.
    let bridge = DirectDatapathBridge::default();
    bridge.configure_for_tun_queues(4);
    assert!(!bridge.is_inline_enabled());
    assert_eq!(
        bridge.is_rx_inline_enabled(),
        bridge.multiqueue_rx_inline_default()
    );

    // Transitioning back to single-queue must restore BOTH flags to single-queue defaults.
    bridge.configure_for_tun_queues(1);
    assert_eq!(
        bridge.is_inline_enabled(),
        bridge.single_queue_inline_default
    );
    assert_eq!(
        bridge.is_rx_inline_enabled(),
        bridge.single_queue_inline_default
    );

    // Explicit `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1` killswitch (`multiqueue_rx_inline_default = false`)
    // keeps `rx_inline_enabled == false` when `n_tun_queues > 1` even if `single_queue_inline_default == true`.
    let killswitched = DirectDatapathBridge::new_with_defaults(true, false);
    assert!(killswitched.is_inline_enabled());
    assert!(killswitched.is_rx_inline_enabled());
    killswitched.configure_for_tun_queues(4);
    assert!(!killswitched.is_inline_enabled());
    assert!(!killswitched.is_rx_inline_enabled());
    killswitched.configure_for_tun_queues(1);
    assert!(killswitched.is_inline_enabled());
    assert!(killswitched.is_rx_inline_enabled());

    #[cfg(feature = "tun")]
    {
        let (l0_tx, _l0_rx) = mpsc::channel(4);
        let (l1_tx, _l1_rx) = mpsc::channel(4);
        let lanes = Arc::new(vec![l0_tx, l1_tx]);
        bridge.register_multiqueue_overlay_for_test(OverlayTransportId(0), &lanes);
        assert_eq!(
            Arc::strong_count(&lanes),
            1,
            "DirectDatapathBridge must store only Weak down_lanes"
        );
        assert!(
            bridge
                .weak_overlay()
                .as_ref()
                .is_some_and(|ov| ov.target.is_alive())
        );
        drop(lanes);
        assert!(
            bridge
                .weak_overlay()
                .as_ref()
                .is_some_and(|ov| !ov.target.is_alive()),
            "dropping strong down_lanes Arc must immediately mark multi-queue overlay target dead"
        );
    }
}
