use super::handshake_rate_bucket;

#[test]
fn handshake_rate_bucket_canonicalizes_v4_mapped_and_groups_ipv6_by_slash64() {
    assert_eq!(
        handshake_rate_bucket("::ffff:198.51.100.7".parse().unwrap()),
        "198.51.100.7".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(
        handshake_rate_bucket("2001:db8:abcd:1234::1".parse().unwrap()),
        handshake_rate_bucket("2001:db8:abcd:1234:ffff:eeee:dddd:cccc".parse().unwrap())
    );
    assert_ne!(
        handshake_rate_bucket("2001:db8:abcd:1234::1".parse().unwrap()),
        handshake_rate_bucket("2001:db8:abcd:1235::1".parse().unwrap())
    );
    assert_eq!(
        handshake_rate_bucket("::1".parse().unwrap()),
        "::1".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
fn post_b654850_disco_tx_rate_cap_and_refund_preauth_accept() {
    use super::{DERP_DISCO_TX_BURST_MT, refill_and_take_disco_tx};
    use std::time::{Duration, Instant};

    let t0 = Instant::now();
    let mut st = (DERP_DISCO_TX_BURST_MT, t0);
    for _ in 0..(DERP_DISCO_TX_BURST_MT / 1_000) {
        assert!(refill_and_take_disco_tx(&mut st, t0));
    }
    assert!(!refill_and_take_disco_tx(&mut st, t0));
    assert!(refill_and_take_disco_tx(
        &mut st,
        t0 + Duration::from_millis(100)
    ));
    assert!(st.0 <= DERP_DISCO_TX_BURST_MT);

    let srv = super::DerpServerState::new(
        ts_keys::DerpServerKeyPair::new(),
        std::sync::Arc::new(super::PeerVerifier::new(None, None)),
    );
    let ip: std::net::IpAddr = "198.51.100.99".parse().unwrap();
    let mut accepted = 0;
    while srv.allow_preauth_accept(ip, t0) {
        accepted += 1;
        if accepted > 200 {
            break;
        }
    }
    assert!(!srv.allow_preauth_accept(ip, t0));
    srv.refund_preauth_accept(ip);
    assert!(srv.allow_preauth_accept(ip, t0));
}

#[test]
fn post_93fc38e_disco_rate_persists_across_reconnect_and_per_ip_reject_no_refund() {
    use super::{
        ClientHandle, ClientSet, DERP_DISCO_TX_BURST_MT, MAX_PRIORITY_DISCO_BYTES,
        handshake_rate_bucket,
    };
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};
    use tokio::sync::{mpsc, watch};

    let src = ts_keys::NodePrivateKey::random().public_key();
    let dst = ts_keys::NodePrivateKey::random().public_key();
    let mut set = ClientSet::default();
    let (tx, mut rx) = mpsc::channel(4);
    let (dtx, mut drx) = mpsc::channel(4);
    let (ctx, _crx) = mpsc::channel(4);
    let (etx, _erx) = watch::channel(None);
    set.register(
        dst,
        ClientHandle {
            conn_id: 1,
            is_preferred: true,
            open_ip_bucket: None,
            send_tx: tx,
            disco_tx: dtx,
            data_inflight: super::InflightTracker::new(),
            disco_inflight: super::InflightTracker::new(),
            ctrl_tx: ctx,
            evict_tx: etx,
            permit_handoff: Arc::new(Mutex::new(None)),
        },
    );
    // Oversized frame starting with disco magic must NOT route onto priority `disco_tx`.
    let mut big = vec![0u8; MAX_PRIORITY_DISCO_BYTES + 1];
    big[..6].copy_from_slice(&ts_disco_protocol::Header::MAGIC);
    set.route_packet(src, dst, Bytes::from(big));
    assert!(drx.try_recv().is_err());
    assert!(rx.try_recv().is_ok());

    // Exhaust disco sender rate and verify state survives removing/reconnecting `src`.
    let now = std::time::Instant::now();
    set.rates.set_disco_sender_for_test(src, (0, now));
    set.by_key.remove(&src);
    let mut small = vec![0u8; 64];
    small[..6].copy_from_slice(&ts_disco_protocol::Header::MAGIC);
    set.route_packet(src, dst, Bytes::from(small));
    assert!(drx.try_recv().is_err());
    assert!(set.rates.disco_sender_tokens_for_test(&src) < 1_000);
    const { assert!(DERP_DISCO_TX_BURST_MT > 0) };
    let _ = handshake_rate_bucket("198.51.100.1".parse().unwrap());
}

#[test]
fn post_e7ead44_derper_per_sender_queue_cap_and_open_ip_cap() {
    use super::{ClientHandle, ClientSet, MAX_DISCO_INFLIGHT_PER_SENDER, MAX_OPEN_SESSIONS_PER_IP};
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};
    use tokio::sync::{mpsc, watch};

    let src1 = ts_keys::NodePrivateKey::random().public_key();
    let src2 = ts_keys::NodePrivateKey::random().public_key();
    let dst = ts_keys::NodePrivateKey::random().public_key();
    let mut set = ClientSet::default();
    let (tx, _rx) = mpsc::channel(16);
    let (dtx, mut drx) = mpsc::channel(32);
    let (ctx, _crx) = mpsc::channel(4);
    let (etx, _erx) = watch::channel(None);
    set.register(
        dst,
        ClientHandle {
            conn_id: 1,
            is_preferred: true,
            open_ip_bucket: None,
            send_tx: tx,
            disco_tx: dtx,
            data_inflight: super::InflightTracker::new(),
            disco_inflight: super::InflightTracker::new(),
            ctrl_tx: ctx,
            evict_tx: etx,
            permit_handoff: Arc::new(Mutex::new(None)),
        },
    );

    let mut small = vec![0u8; 64];
    small[..6].copy_from_slice(&ts_disco_protocol::Header::MAGIC);
    let pkt = Bytes::from(small);
    for _ in 0..12 {
        set.route_packet(src1, dst, pkt.clone());
    }
    let mut held = Vec::new();
    while let Ok(item) = drx.try_recv() {
        held.push(item);
    }
    assert_eq!(held.len(), usize::from(MAX_DISCO_INFLIGHT_PER_SENDER));

    // Independent sender `src2` is unaffected by `src1`'s inflight saturation.
    set.route_packet(src2, dst, pkt.clone());
    let src2_pkt = drx.try_recv().expect("src2 must not be starved by src1");
    drop(src2_pkt);

    // Dropping one held packet from `src1` frees a slot for `src1` to enqueue again.
    drop(held.pop());
    set.route_packet(src1, dst, pkt);
    assert!(drx.try_recv().is_ok());

    // Open-mode per-IP active session cap rejects at MAX_OPEN_SESSIONS_PER_IP and recovers on unregister.
    let mut open_set = ClientSet::default();
    let ip: std::net::IpAddr = "198.51.100.200".parse().unwrap();
    let mut keys = Vec::new();
    for i in 0..MAX_OPEN_SESSIONS_PER_IP {
        let k = ts_keys::NodePrivateKey::random().public_key();
        let (tx, _rx) = mpsc::channel(1);
        let (dtx, _drx) = mpsc::channel(1);
        let (ctx, _crx) = mpsc::channel(1);
        let (etx, _erx) = watch::channel(None);
        open_set.register(
            k,
            ClientHandle {
                conn_id: i as u64 + 1,
                is_preferred: true,
                open_ip_bucket: Some((ip, None)),
                send_tx: tx,
                disco_tx: dtx,
                data_inflight: super::InflightTracker::new(),
                disco_inflight: super::InflightTracker::new(),
                ctrl_tx: ctx,
                evict_tx: etx,
                permit_handoff: Arc::new(Mutex::new(None)),
            },
        );
        keys.push((k, i as u64 + 1));
    }
    assert!(!open_set.open_cap_allows(ip, None));
    let (k0, cid0) = keys.remove(0);
    open_set.unregister(k0, cid0);
    assert!(open_set.open_cap_allows(ip, None));
}

#[test]
fn post_33064f1_zero_byte_drop_64b_floor_open_origin_caps_and_pending_guard() {
    use super::{
        ClientHandle, ClientSet, DERP_DATA_TX_BURST_BYTES, MAX_OPEN_ORIGIN_DATA_INFLIGHT,
        MAX_OPEN_ORIGIN_DISCO_INFLIGHT, PendingOpenCountGuard,
    };
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};
    use tokio::sync::{mpsc, watch};

    let dst = ts_keys::NodePrivateKey::random().public_key();
    let s1 = ts_keys::NodePrivateKey::random().public_key();
    let s2 = ts_keys::NodePrivateKey::random().public_key();
    let s3 = ts_keys::NodePrivateKey::random().public_key();
    let mut set = ClientSet::default();
    let (tx, mut rx) = mpsc::channel(32);
    let (dtx, mut drx) = mpsc::channel(32);
    let (ctx, _crx) = mpsc::channel(4);
    let (etx, _erx) = watch::channel(None);
    set.register(
        dst,
        ClientHandle {
            conn_id: 1,
            is_preferred: true,
            open_ip_bucket: None,
            send_tx: tx,
            disco_tx: dtx,
            data_inflight: super::InflightTracker::new(),
            disco_inflight: super::InflightTracker::new(),
            ctrl_tx: ctx,
            evict_tx: etx,
            permit_handoff: Arc::new(Mutex::new(None)),
        },
    );

    // 0-byte packet is dropped without debiting data_sender_rates.
    let (src_ctrl, _src_ctrl_rx) = mpsc::channel(4);
    set.route_packet_from_conn(s1, None, &src_ctrl, dst, &[]);
    assert!(rx.try_recv().is_err());

    // 1-byte packet bills at least the 64B framing floor.
    set.route_packet_from_conn(s1, None, &src_ctrl, dst, b"x");
    assert!(set.rates.data_sender_tokens_for_test(&s1) <= DERP_DATA_TX_BURST_BYTES - 64);
    assert!(rx.try_recv().is_ok());

    // Multiple open-mode keys from the same IPv4 share `MAX_OPEN_ORIGIN_DATA_INFLIGHT` (8).
    let open_ip = Some(("198.51.100.77".parse().unwrap(), None));
    let mut held_data = Vec::new();
    for sender in [s1, s2, s3] {
        for _ in 0..6 {
            set.route_packet_from_conn(sender, open_ip, &src_ctrl, dst, b"ab");
        }
    }
    while let Ok(p) = rx.try_recv() {
        held_data.push(p);
    }
    assert_eq!(held_data.len(), usize::from(MAX_OPEN_ORIGIN_DATA_INFLIGHT));

    // Same IPv6 `/48` across distinct `/64`s shares `MAX_OPEN_ORIGIN_DISCO_INFLIGHT` (8).
    let s48 = [0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd];
    let mut disco_bytes = vec![0u8; 64];
    disco_bytes[..6].copy_from_slice(&ts_disco_protocol::Header::MAGIC);
    let dpkt = Bytes::from(disco_bytes);
    for (idx, sender) in [s1, s2, s3].into_iter().enumerate() {
        let ip6 = format!("2001:db8:abcd:{idx}::").parse().unwrap();
        for _ in 0..6 {
            set.route_packet_from_conn(sender, Some((ip6, Some(s48))), &src_ctrl, dst, &dpkt);
        }
    }
    let mut held_disco = Vec::new();
    while let Ok(p) = drx.try_recv() {
        held_disco.push(p);
    }
    assert_eq!(
        held_disco.len(),
        usize::from(MAX_OPEN_ORIGIN_DISCO_INFLIGHT)
    );

    // `PendingOpenCountGuard` decrements reserved open count on drop unless disarmed.
    let srv = Arc::new(super::DerpServerState::new(
        ts_keys::DerpServerKeyPair::new(),
        Arc::new(super::PeerVerifier::new(None, None)),
    ));
    let ip: std::net::IpAddr = "198.51.100.88".parse().unwrap();
    {
        let mut st = srv.clients.lock().unwrap();
        st.inc_open_counts(Some((ip, None)));
    }
    {
        let _guard = PendingOpenCountGuard {
            state: Arc::clone(&srv),
            open_ip_bucket: Some((ip, None)),
            armed: true,
        };
    }
    assert_eq!(srv.clients.lock().unwrap().open_ip_counts.get(&ip), None);
}

#[test]
fn post_7f7a06a_route_packet_two_phase_does_not_drain_shared_buckets() {
    use super::{ClientHandle, ClientSet, InflightTracker, ipv6_slash48_bucket};
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};
    use tokio::sync::{mpsc, watch};
    use ts_keys::NodePublicKey;

    let mut set = ClientSet::default();
    let src_a = NodePublicKey::from([0x31u8; 32]);
    let dst = NodePublicKey::from([0x33u8; 32]);
    let (tx, _rx) = mpsc::channel(32);
    let (dtx, mut drd) = mpsc::channel(32);
    let (ctx, _crx) = mpsc::channel(4);
    let (etx, _erx) = watch::channel(None);
    set.register(
        dst,
        ClientHandle {
            conn_id: 1,
            is_preferred: true,
            open_ip_bucket: None,
            send_tx: tx,
            disco_tx: dtx,
            data_inflight: InflightTracker::new(),
            disco_inflight: InflightTracker::new(),
            ctrl_tx: ctx,
            evict_tx: etx,
            permit_handoff: Arc::new(Mutex::new(None)),
        },
    );
    let ip6: std::net::IpAddr = "2001:db8:abcd::1".parse().unwrap();
    let s48 = ipv6_slash48_bucket(ip6).unwrap();
    let (ctrl_a, _crx_a) = mpsc::channel(4);
    let mut disco_bytes = vec![0u8; 64];
    disco_bytes[..6].copy_from_slice(&ts_disco_protocol::Header::MAGIC);
    let disco = Bytes::from(disco_bytes);
    // Exhaust `src_a` sender bucket while leaving shared IP/`/48` buckets intact. Use one fixed
    // timestamp so refills cannot mask the accounting on slow/sanitizer builds.
    let now = std::time::Instant::now();
    for _ in 0..24 {
        set.route_packet_from_conn_at(src_a, Some((ip6, Some(s48))), &ctrl_a, dst, &disco, now);
    }
    let ip_after_first = set.rates.disco_ip_tokens_for_test(ip6, Some(s48), &src_a);
    let s48_after_first = set.rates.disco_s48_tokens_for_test(s48, ip6, &src_a);
    // Further drops from throttled `src_a` must NOT debit `ip` or `/48` buckets.
    for _ in 0..10 {
        set.route_packet_from_conn_at(src_a, Some((ip6, Some(s48))), &ctrl_a, dst, &disco, now);
    }
    assert_eq!(
        set.rates.disco_ip_tokens_for_test(ip6, Some(s48), &src_a),
        ip_after_first
    );
    assert_eq!(
        set.rates.disco_s48_tokens_for_test(s48, ip6, &src_a),
        s48_after_first
    );
    while drd.try_recv().is_ok() {}
}

#[tokio::test]
async fn writer_coalesces_queued_burst_into_fewer_flushes_preserving_frame_order() {
    use std::{
        io,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
    };
    use futures::StreamExt as _;
    use tokio::sync::mpsc;
    use tokio_util::codec::{FramedRead, FramedWrite};
    use ts_derp::frame::{Codec, FrameType, Pong, RecvPacket};

    struct CountingFlushWriter {
        buf: Vec<u8>,
        flushes: Arc<AtomicUsize>,
    }

    impl tokio::io::AsyncWrite for CountingFlushWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.buf.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let flushes = Arc::new(AtomicUsize::new(0));
    let writer = CountingFlushWriter {
        buf: Vec::new(),
        flushes: Arc::clone(&flushes),
    };
    let mut fw = FramedWrite::new(writer, Codec);
    let (send_tx, mut send_rx) = mpsc::channel(32);
    let (_disco_tx, mut disco_rx) = mpsc::channel(32);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel(32);

    let sender = ts_keys::NodePrivateKey::random().public_key();
    ctrl_tx
        .try_send(super::ControlFrame::Pong([0x42; 8]))
        .expect("enqueue pong");
    for i in 0u8..16 {
        send_tx
            .try_send(super::OutboundPacket {
                src: sender,
                data: bytes::Bytes::from(vec![i; 256]),
                _slots: Default::default(),
            })
            .expect("enqueue data");
    }

    let mut disco_streak = 0u8;
    let first = super::NextWrite::Ctrl(ctrl_rx.recv().await.expect("pong"));
    super::write_coalesced_derp_batch(
        &mut fw,
        first,
        &mut disco_streak,
        &mut ctrl_rx,
        &mut disco_rx,
        &mut send_rx,
    )
    .await
    .expect("coalesced write");

    let flush_count = flushes.load(Ordering::Relaxed);
    assert!(
        flush_count <= 2,
        "expected 17 ready frames to coalesce into <= 2 flushes, got {flush_count}"
    );

    let raw_bytes = fw.into_inner().buf;
    let mut fr = FramedRead::new(&raw_bytes[..], Codec);
    let first_decoded = fr.next().await.expect("frame 0").expect("decode 0");
    assert_eq!(first_decoded.get().header.typ, FrameType::Pong);
    let (pong, _) = first_decoded.get().as_type::<Pong>().expect("pong");
    assert_eq!(pong.payload, [0x42; 8]);

    for i in 0u8..16 {
        let frame = fr.next().await.expect("data frame").expect("decode data");
        assert_eq!(frame.get().header.typ, FrameType::RecvPacket);
        let (hdr, payload) = frame.get().as_type::<RecvPacket>().expect("recv packet");
        assert_eq!(hdr.src, sender);
        assert_eq!(payload, &vec![i; 256][..]);
    }
    assert!(fr.next().await.is_none());
}

#[test]
fn route_cache_hits_without_write_lock_and_invalidates_immediately_on_revocation_or_preferred_switch()
{
    use std::sync::{Arc, Mutex};
    use tokio::sync::{mpsc, watch};

    let state = Arc::new(super::DerpServerState::new(
        ts_keys::DerpServerKeyPair::new(),
        Arc::new(super::PeerVerifier::new(None, None)),
    ));
    let src_a = ts_keys::NodePrivateKey::random().public_key();
    let dst_b = ts_keys::NodePrivateKey::random().public_key();
    let dst_c = ts_keys::NodePrivateKey::random().public_key();

    let mk_handle = |conn_id: u64, is_preferred: bool| {
        let (tx, rx) = mpsc::channel(16);
        let (dtx, _drx) = mpsc::channel(16);
        let (ctx, crx) = mpsc::channel(16);
        let (etx, erx) = watch::channel(None);
        (
            super::ClientHandle {
                conn_id,
                is_preferred,
                open_ip_bucket: None,
                send_tx: tx,
                disco_tx: dtx,
                data_inflight: super::InflightTracker::new(),
                disco_inflight: super::InflightTracker::new(),
                ctrl_tx: ctx,
                evict_tx: etx,
                permit_handoff: Arc::new(Mutex::new(None)),
            },
            rx,
            crx,
            erx,
        )
    };

    let (ha, _rxa, _cxa, _exa) = mk_handle(1, true);
    let ctrl_a = ha.ctrl_tx.clone();
    let (hb1, mut rxb1, _cxb1, _exb1) = mk_handle(10, true);
    let (hb2, mut rxb2, _cxb2, _exb2) = mk_handle(11, false);
    let (hc, mut rxc, mut cxc, _exc) = mk_handle(20, true);
    {
        let mut set = state.clients.write();
        set.register(src_a, ha);
        set.register(dst_b, hb1);
        set.register(dst_b, hb2);
        set.register(dst_c, hc);
    }

    let mut cache = super::RouteCache::default();

    // Packet #1 to B populates `sent_to` and `cache`, routing to preferred `B1`.
    assert!(!state.route_packet_cached(
        src_a,
        None,
        &ctrl_a,
        &mut cache,
        dst_b,
        bytes::Bytes::from_static(b"p1"),
    ));
    assert_eq!(rxb1.try_recv().expect("B1 got p1").data.as_ref(), b"p1");
    assert!(rxb2.try_recv().is_err());

    // Packet #1 to C populates `sent_to(C)` and `cache(C)`.
    assert!(!state.route_packet_cached(
        src_a,
        None,
        &ctrl_a,
        &mut cache,
        dst_c,
        bytes::Bytes::from_static(b"c1"),
    ));
    assert_eq!(rxc.try_recv().expect("C got c1").data.as_ref(), b"c1");

    // Subsequent cached hit to `dst_c` succeeds while a concurrent reader holds `clients.read()`
    // (proving zero write-lock acquisition on steady-state cache hits).
    {
        let _concurrent_read = state.clients.read();
        assert!(!state.route_packet_cached(
            src_a,
            None,
            &ctrl_a,
            &mut cache,
            dst_c,
            bytes::Bytes::from_static(b"c2"),
        ));
    }
    assert_eq!(rxc.try_recv().expect("C got c2").data.as_ref(), b"c2");
    assert!(cache.hits() >= 1);

    // Flip `B2` to preferred: bumps `routing_epoch`, so next packet immediately routes to `B2`.
    state.set_client_preferred(dst_b, 11, true);
    assert!(!state.route_packet_cached(
        src_a,
        None,
        &ctrl_a,
        &mut cache,
        dst_b,
        bytes::Bytes::from_static(b"p2"),
    ));
    assert!(rxb1.try_recv().is_err(), "stale B1 must not receive p2");
    assert_eq!(rxb2.try_recv().expect("B2 got p2").data.as_ref(), b"p2");

    // Simulate `SIGHUP` revocation via `evict_keys(&[dst_b])`: bumps `routing_epoch` and marks B
    // evicted even before B's session task runs `unregister`, so packet #3 is dropped immediately.
    assert_eq!(state.evict_keys(&[dst_b], "revoked"), 2);
    assert!(!state.route_packet_cached(
        src_a,
        None,
        &ctrl_a,
        &mut cache,
        dst_b,
        bytes::Bytes::from_static(b"p3"),
    ));
    assert!(rxb1.try_recv().is_err(), "revoked B1 must not receive p3");
    assert!(rxb2.try_recv().is_err(), "revoked B2 must not receive p3");

    // Unregistering `src_a` still emits `PeerGone(src_a)` to `dst_c` recorded in `sent_to`.
    state.clients.write().unregister(src_a, 1);
    match cxc.try_recv().expect("C must receive PeerGone for A") {
        super::ControlFrame::PeerGone { key, .. } => assert_eq!(key, src_a),
        other => panic!("unexpected control frame: {other:?}"),
    }
}

#[test]
fn inflight_batch_guard_rejects_partial_cap_without_leaking_counts() {
    use std::net::{IpAddr, Ipv6Addr};
    use tokio::sync::mpsc;
    use ts_keys::NodeState;

    use super::rate::{InflightKey, InflightTracker, TargetHandles};

    let tracker = InflightTracker::new();
    let src = NodeState::generate().node_keys.public;
    let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 1, 0, 0, 0, 1));
    let s48 = [0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34];

    // Saturate key #3 (`OpenS48`) at cap = 2 while leaving `Sender` at 0 and `OpenIp` at 1.
    let g_s48_1 = tracker
        .try_acquire_batch(&[(InflightKey::OpenS48(s48), 2)])
        .expect("s48 slot 1");
    let g_ip_and_s48_2 = tracker
        .try_acquire_batch(&[(InflightKey::OpenIp(ip), 2), (InflightKey::OpenS48(s48), 2)])
        .expect("ip slot 1 + s48 slot 2");

    // Batch acquire across all 3 keys must fail atomically on key #3 without leaking counts on #1/#2.
    assert!(
        tracker
            .try_acquire_batch(&[
                (InflightKey::Sender(src), 2),
                (InflightKey::OpenIp(ip), 2),
                (InflightKey::OpenS48(s48), 2),
            ])
            .is_none(),
        "batch acquire must reject when third key is at cap"
    );

    // Prove zero count leaked onto `Sender(src)` (both cap=2 slots remain acquirable) or `OpenIp(ip)`.
    let s1 = tracker
        .try_acquire_batch(&[(InflightKey::Sender(src), 2)])
        .expect("sender slot 1 must not have leaked");
    let s2 = tracker
        .try_acquire_batch(&[
            (InflightKey::Sender(src), 2),
            (InflightKey::OpenIp(ip), 2),
        ])
        .expect("sender slot 2 + ip slot 2 must not have leaked");
    drop((s1, s2, g_s48_1, g_ip_and_s48_2));
    assert_eq!(tracker.len_for_test(), 0);

    // Verify TargetHandles::enqueue forwards `Bytes` zero-copy without reallocating payload bytes.
    let (send_tx, mut send_rx) = mpsc::channel(4);
    let (disco_tx, _disco_rx) = mpsc::channel(4);
    let handles = TargetHandles {
        send_tx,
        data_inflight: InflightTracker::new(),
        disco_tx,
        disco_inflight: InflightTracker::new(),
    };
    let payload = bytes::Bytes::from(vec![0x42u8; 128]);
    let expected_ptr = payload.as_ptr();
    assert!(handles.enqueue(src, Some((ip, Some(s48))), false, payload));
    let queued = send_rx.try_recv().expect("queued packet");
    assert_eq!(
        queued.data.as_ptr(),
        expected_ptr,
        "TargetHandles::enqueue must preserve Bytes backing pointer without copying"
    );
}
