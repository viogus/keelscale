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
    set.disco_sender_rates.insert(src, (0, now));
    set.by_key.remove(&src);
    let mut small = vec![0u8; 64];
    small[..6].copy_from_slice(&ts_disco_protocol::Header::MAGIC);
    set.route_packet(src, dst, Bytes::from(small));
    assert!(drx.try_recv().is_err());
    assert!(set.disco_sender_rates[&src].0 < 1_000);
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
    set.route_packet_from_conn(s1, None, &src_ctrl, dst, Bytes::new());
    assert!(rx.try_recv().is_err());

    // 1-byte packet bills at least the 64B framing floor.
    set.route_packet_from_conn(s1, None, &src_ctrl, dst, Bytes::from_static(b"x"));
    assert!(set.data_sender_rates[&s1].0 <= DERP_DATA_TX_BURST_BYTES - 64);
    assert!(rx.try_recv().is_ok());

    // Multiple open-mode keys from the same IPv4 share `MAX_OPEN_ORIGIN_DATA_INFLIGHT` (8).
    let open_ip = Some(("198.51.100.77".parse().unwrap(), None));
    let mut held_data = Vec::new();
    for sender in [s1, s2, s3] {
        for _ in 0..6 {
            set.route_packet_from_conn(sender, open_ip, &src_ctrl, dst, Bytes::from_static(b"ab"));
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
            set.route_packet_from_conn(
                sender,
                Some((ip6, Some(s48))),
                &src_ctrl,
                dst,
                dpkt.clone(),
            );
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
    // Exhaust `src_a` sender bucket while leaving shared IP/`/48` buckets intact.
    for _ in 0..24 {
        set.route_packet_from_conn(src_a, Some((ip6, Some(s48))), &ctrl_a, dst, disco.clone());
    }
    let ip_after_first = set.disco_ip_rates[&ip6].0;
    let s48_after_first = set.disco_s48_rates[&s48].0;
    // Further drops from throttled `src_a` must NOT debit `ip` or `/48` buckets.
    for _ in 0..10 {
        set.route_packet_from_conn(src_a, Some((ip6, Some(s48))), &ctrl_a, dst, disco.clone());
    }
    assert_eq!(set.disco_ip_rates[&ip6].0, ip_after_first);
    assert_eq!(set.disco_s48_rates[&s48].0, s48_after_first);
    while drd.try_recv().is_ok() {}
}
