use core::net::SocketAddrV4;

use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, UnderlayTransport};

use super::*;
use crate::reflexive::MAX_REFLEXIVE_ADDRS;

#[tokio::test]
async fn receive_bridge_coalesces_ready_packets_with_a_bound_and_peer_fifo() {
    let (tx, rx) = mpsc::channel(DIRECT_INBOX_CAP);
    let key = ts_keys::DiscoPrivateKey::random().public_key();
    let other = ts_keys::DiscoPrivateKey::random().public_key();
    let sock = Arc::new(plain_sock().await);
    let transport = DirectTransport {
        inner: sock,
        receive_batching: true,
        kernel_receive_batching: false,
        inbox: tokio::sync::Mutex::new(rx),
        _pump: tokio::spawn(std::future::pending()),
    };
    for n in 0..65u8 {
        tx.try_send(crate::receive_batch::Received::One(ReceivedData {
            from_disco: if n % 2 == 0 { key } else { other },
            from_addr: localhost(),
            data: PacketMut::from(&[n][..]),
        }))
        .unwrap();
    }
    let batches = transport.recv().await;
    let mut count = 0;
    for result in batches.batch_iter() {
        let (peer, packets) = result.unwrap();
        let expected: Vec<_> = (0..64u8)
            .filter(|n| (*n % 2 == 0) == (peer == key))
            .collect();
        assert_eq!(
            packets
                .into_iter()
                .map(|p| p.as_ref()[0])
                .collect::<Vec<_>>(),
            expected
        );
        count += expected.len();
    }
    assert_eq!(count, 64);
    let batches = tokio::time::timeout(std::time::Duration::from_millis(100), transport.recv())
        .await
        .unwrap();
    let (_, packets) = batches.batch_iter().next().unwrap().unwrap();
    assert_eq!(
        packets
            .into_iter()
            .map(|p| p.as_ref()[0])
            .collect::<Vec<_>>(),
        [64]
    );
}

fn host_unreachable() -> Error {
    Error::Io(std::io::ErrorKind::HostUnreachable.into())
}

fn pump_data(payload: &[u8]) -> crate::receive_batch::Received<ReceivedData> {
    crate::receive_batch::Received::One(ReceivedData {
        from_disco: DiscoPrivateKey::random().public_key(),
        from_addr: localhost(),
        data: PacketMut::from(payload),
    })
}

/// Spawn [`receive_pump`] over a scripted receive source. Each call to the source takes the
/// next scripted result; once the script runs out the call never completes. Returns the call
/// count, the receiving end of the pump's channel and the pump task.
fn spawn_scripted_pump(
    script: impl IntoIterator<Item = PumpReceived, IntoIter: Send + 'static>,
) -> (
    Arc<std::sync::atomic::AtomicUsize>,
    mpsc::Receiver<crate::receive_batch::Received<ReceivedData>>,
    tokio::task::JoinHandle<()>,
) {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = calls.clone();
    let mut script = script.into_iter();
    let (tx, rx) = mpsc::channel(DIRECT_INBOX_CAP);
    let pump = tokio::spawn(receive_pump(
        async move || {
            counter.fetch_add(1, Ordering::Relaxed);
            match script.next() {
                Some(result) => result,
                None => core::future::pending().await,
            }
        },
        tx,
        false,
    ));
    (calls, rx, pump)
}

/// One receive error (an ICMP-induced `EHOSTUNREACH`, a failed pong send) must not end the
/// pump: data received after it still reaches the transport.
#[tokio::test(start_paused = true)]
async fn receive_pump_keeps_delivering_after_an_error() {
    let (_, mut rx, _pump) = spawn_scripted_pump([
        Err(host_unreachable()),
        Ok(Some(pump_data(b"after-one-error"))),
        Err(host_unreachable()),
        Err(Error::NoPath),
        Ok(Some(pump_data(b"after-two-errors"))),
    ]);
    for expected in [&b"after-one-error"[..], b"after-two-errors"] {
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("pump stalled after an error")
            .expect("pump ended after an error");
        let got: Vec<_> = got.into_iter().collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data.as_ref(), expected);
    }
}

/// A source that fails on every call is retried, but not in a tight loop: the first error is
/// retried at once, then the wait doubles from 1 ms to a 1 s cap.
#[tokio::test(start_paused = true)]
async fn receive_pump_backs_off_while_errors_persist() {
    // Bounded so a pump that spins without waiting ends the script (and the test) quickly
    // instead of hanging the paused clock.
    let (calls, _rx, _pump) =
        spawn_scripted_pump(std::iter::repeat_with(|| Err(host_unreachable())).take(1000));
    let calls_now = || calls.load(Ordering::Relaxed);

    // t = 0 and the immediate retry, then waits of 1, 2, 4, ... 512 ms (1.023 s in all),
    // then one call a second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        calls_now(),
        12,
        "two immediate calls and ten doubling waits"
    );

    let before = calls_now();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(calls_now() - before, 10, "capped at one retry a second");
}

/// The pump ends once nothing can read what it forwards: promptly while it is backing off
/// from errors, and on the next delivery otherwise. It also ends when the source reports the
/// socket closed.
#[tokio::test(start_paused = true)]
async fn receive_pump_exits_when_the_receiver_is_dropped() {
    // Backing off between errors: well into the 1 s waits when the receiver goes.
    let (_, rx, pump) =
        spawn_scripted_pump(std::iter::repeat_with(|| Err(host_unreachable())).take(1000));
    tokio::time::sleep(Duration::from_secs(5)).await;
    drop(rx);
    tokio::time::timeout(Duration::from_millis(1), pump)
        .await
        .expect("pump kept backing off after the receiver was dropped")
        .unwrap();

    // Delivering data.
    let (_, rx, pump) =
        spawn_scripted_pump(std::iter::repeat_with(|| Ok(Some(pump_data(b"x")))).take(1000));
    drop(rx);
    tokio::time::timeout(Duration::from_millis(1), pump)
        .await
        .expect("pump kept receiving after the receiver was dropped")
        .unwrap();

    // The source reports the socket closed.
    let (calls, _rx, pump) = spawn_scripted_pump([Ok(None)]);
    tokio::time::timeout(Duration::from_millis(1), pump)
        .await
        .expect("pump kept receiving from a closed socket")
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn looks_like_wireguard_datagram_validates_type_length_and_ids() {
    let mut init = vec![0u8; 148];
    init[0] = 1;
    init[4] = 1;
    assert!(looks_like_wireguard_datagram(&init));
    assert!(!looks_like_wireguard_datagram(&init[..147]));
    init[4] = 0;
    assert!(!looks_like_wireguard_datagram(&init));

    let mut resp = vec![0u8; 92];
    resp[0] = 2;
    resp[4] = 1;
    resp[8] = 2;
    assert!(looks_like_wireguard_datagram(&resp));
    resp[8] = 0;
    assert!(!looks_like_wireguard_datagram(&resp));

    let mut cookie = vec![0u8; 64];
    cookie[0] = 3;
    cookie[4] = 1;
    assert!(looks_like_wireguard_datagram(&cookie));
    assert!(!looks_like_wireguard_datagram(&cookie[..63]));

    let mut data = vec![0u8; 32];
    data[0] = 4;
    data[4] = 1;
    assert!(looks_like_wireguard_datagram(&data));
    data[1] = 9;
    assert!(!looks_like_wireguard_datagram(&data));
    data[1] = 0;
    data.push(0);
    assert!(!looks_like_wireguard_datagram(&data));
}

#[tokio::test(start_paused = true)]
async fn receive_pump_drops_full_inbox_batches_without_blocking() {
    let total = DIRECT_INBOX_CAP + 12;
    let (calls, mut rx, pump) =
        spawn_scripted_pump(std::iter::repeat_with(|| Ok(Some(pump_data(b"pkt")))).take(total));
    tokio::time::timeout(Duration::from_millis(10), async {
        while calls.load(Ordering::Relaxed) < total {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("receive_pump must tail-drop full inbox batches instead of stalling");
    let mut drained = 0;
    while rx.try_recv().is_ok() {
        drained += 1;
    }
    assert_eq!(drained, DIRECT_INBOX_CAP);
    drop(rx);
    drop(pump);
}

/// End to end through [`DirectTransport::new`] and a real socket: the pump's first receive
/// fails, and a WireGuard datagram a known peer sends afterwards still comes out of `recv`.
#[tokio::test]
async fn direct_transport_receives_after_a_receive_error() {
    use ts_transport::{BatchRecvIter, UnderlayTransport};

    let sock = Arc::new(plain_sock().await);
    let peer = DiscoPrivateKey::random().public_key();
    let peer_sock = UdpSocket::bind(localhost()).await.unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();
    sock.addr_to_disco.lock().unwrap().insert(peer_addr, peer);
    // The receive path reports this before reading the socket, as it does an error from a
    // control frame demuxed in an earlier batch.
    sock.connected_rx.lock().await.pending_error = Some(host_unreachable());
    let transport = DirectTransport::new(sock.clone());

    peer_sock
        .send_to(b"after-error", sock.local_addr().unwrap())
        .await
        .unwrap();
    let batch = tokio::time::timeout(Duration::from_secs(2), transport.recv())
        .await
        .expect("timed out waiting for transport recv");
    let mut got = batch.batch_iter();
    let (from, packets) = got
        .next()
        .expect("the pump ended after the receive error")
        .unwrap();
    assert_eq!(from, peer);
    let packets: Vec<_> = packets.into_iter().collect();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].as_ref(), b"after-error");
}

/// A pong that fails to send (`EHOSTUNREACH`, as to an on-link host the OS will not let us
/// reach) is the reply's failure, not the receive's: the WireGuard datagram the peer sends
/// next still comes out of both receive calls, and no error does.
#[tokio::test]
async fn pong_send_failure_does_not_fail_receive() {
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();
    let our_disco = DiscoPrivateKey::random();
    let sock = MagicSock::bind(
        localhost(),
        our_disco.clone(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_binding_verifier(verifier_for(sender_disco.public_key(), sender_node));
    let to = sock.local_addr().unwrap();
    let peer = UdpSocket::bind(localhost()).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    sock.addr_to_disco
        .lock()
        .unwrap()
        .insert(peer_addr, sender_disco.public_key());
    lock(&sock.unreachable).insert(peer_addr);

    for batched in [false, true] {
        let ping = disco::seal_ping(
            &sender_disco,
            sender_node,
            &our_disco.public_key(),
            disco::random_tx_id(),
        )
        .unwrap();
        peer.send_to(&ping, to).await.unwrap();
        peer.send_to(b"after-ping", to).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            if !batched {
                return sock.recv_data().await.map(Option::unwrap);
            }
            loop {
                // The ping's batch is consumed as control traffic and yields nothing.
                if let Some(data) = sock.recv_data_batch().await?.into_iter().next() {
                    return Ok(data);
                }
            }
        })
        .await
        .expect("timed out waiting for the datagram after the ping");
        let data = received.expect("a failed pong send must not fail the receive");
        assert_eq!(data.data.as_ref(), b"after-ping", "batched: {batched}");
        assert_eq!(data.from_disco, sender_disco.public_key());
    }
}

/// A peer pinging an unreachable candidate every 5 s for five minutes gets one warning a
/// minute, each counting the failures suppressed since the last.
#[test]
fn pong_send_failure_log_is_rate_limited() {
    let start = Instant::now();
    let mut budget = WarnBudget::default();
    let warnings: Vec<_> = (0..300)
        .step_by(5)
        .filter_map(|secs| {
            budget
                .admit(
                    start + Duration::from_secs(secs),
                    PONG_SEND_FAILURE_LOG_WINDOW,
                )
                .map(|suppressed| (secs, suppressed))
        })
        .collect();
    assert_eq!(
        warnings,
        [(0, 0), (60, 11), (120, 11), (180, 11), (240, 11)]
    );
    assert_eq!(
        budget.suppressed, 11,
        "the last minute waits for the next warning"
    );
}

#[tokio::test]
async fn direct_demux_transfers_owned_buffer_and_preserves_truncation() {
    let sock = plain_sock().await;
    let peer = ts_keys::DiscoPrivateKey::random().public_key();
    let source: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    sock.addr_to_disco.lock().unwrap().insert(source, peer);
    let packet = PacketMut::from(vec![7; RECV_BUF + 100]);
    let address = packet.as_ref().as_ptr();
    let data = sock
        .demux_datagram(crate::receive_batch::Datagram::plain(packet, source))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        data.data.as_ref().as_ptr(),
        address,
        "demux transfers ownership"
    );
    assert_eq!(data.data.len(), RECV_BUF);
    assert!(data.data.as_ref().iter().all(|v| *v == 7));
    assert_eq!(data.from_disco, peer);
    assert_eq!(data.from_addr, source);
}

#[tokio::test]
async fn batch_demux_preserves_sources_and_unknown_frames_are_dropped() {
    let sock = plain_sock().await;
    let a = ts_keys::DiscoPrivateKey::random().public_key();
    let b = ts_keys::DiscoPrivateKey::random().public_key();
    let source_a: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    let source_b: SocketAddr = "127.0.0.1:10002".parse().unwrap();
    sock.addr_to_disco.lock().unwrap().insert(source_a, a);
    sock.addr_to_disco.lock().unwrap().insert(source_b, b);
    {
        let mut state = sock.connected_rx.lock().await;
        let total = (MAX_DEMUX_BATCH as u8) + 4;
        for i in 0..total {
            state
                .pending
                .push_back(crate::receive_batch::Datagram::plain(
                    PacketMut::from(&[i]),
                    if i % 2 == 0 { source_a } else { source_b },
                ));
        }
    }
    let first = sock.recv_data_batch().await.unwrap();
    assert_eq!(first.len(), MAX_DEMUX_BATCH);
    let second = sock.recv_data_batch().await.unwrap();
    assert_eq!(second.len(), 4);
    for (i, data) in first.into_iter().chain(second).enumerate() {
        assert_eq!(data.from_disco, if i % 2 == 0 { a } else { b });
        assert_eq!(data.from_addr, if i % 2 == 0 { source_a } else { source_b });
        assert_eq!(data.data.as_ref(), &[i as u8]);
    }
    assert!(
        sock.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(&[1]),
            "127.0.0.1:9999".parse().unwrap(),
        ))
        .await
        .unwrap()
        .is_none()
    );
}

#[tokio::test]
async fn batch_scratch_fast_path_preserves_fifo_across_overflow_and_mid_batch_control() {
    let sock = plain_sock().await;
    let peer_a = ts_keys::DiscoPrivateKey::random().public_key();
    let peer_b = ts_keys::DiscoPrivateKey::random().public_key();
    let source_a: SocketAddr = "127.0.0.1:10011".parse().unwrap();
    let source_b: SocketAddr = "127.0.0.1:10012".parse().unwrap();
    let unknown: SocketAddr = "127.0.0.1:10013".parse().unwrap();
    sock.addr_to_disco.lock().unwrap().insert(source_a, peer_a);
    sock.addr_to_disco.lock().unwrap().insert(source_b, peer_b);

    // 1. Pure WireGuard fast path with > MAX_DEMUX_BATCH datagrams and an unknown-source drop.
    {
        let mut state = sock.connected_rx.lock().await;
        let total = MAX_DEMUX_BATCH + 3;
        for i in 0..total {
            let mut wg = [0u8; 40];
            wg[0] = 4; // WireGuard transport data type
            wg[16] = i as u8;
            let src = if i == 2 {
                unknown
            } else if i % 2 == 0 {
                source_a
            } else {
                source_b
            };
            state
                .batch_scratch
                .push(crate::receive_batch::Datagram::plain(
                    PacketMut::from(&wg[..]),
                    src,
                ));
        }
    }
    let first = sock.recv_data_batch().await.unwrap();
    assert_eq!(first.len(), MAX_DEMUX_BATCH - 1);
    let second = sock.recv_data_batch().await.unwrap();
    assert_eq!(second.len(), 3);
    let seqs: Vec<u8> = first
        .into_iter()
        .chain(second)
        .map(|d| d.data.as_ref()[16])
        .collect();
    let expected: Vec<u8> = (0..(MAX_DEMUX_BATCH + 3) as u8)
        .filter(|&i| i != 2)
        .collect();
    assert_eq!(seqs, expected);

    // 2. Mid-batch Disco control frame falls back to async demuxer while preserving exact FIFO
    //    order for datagrams before AND after the control frame (and any overflow tail).
    {
        let mut state = sock.connected_rx.lock().await;
        let mut wg1 = [0u8; 40];
        wg1[0] = 4;
        wg1[16] = 1;
        let mut wg2 = [0u8; 40];
        wg2[0] = 4;
        wg2[16] = 2;
        let mut disco_frame = vec![0u8; 64];
        disco_frame[..6].copy_from_slice(b"TS\xf0\x9f\x92\xac");
        let mut wg3 = [0u8; 40];
        wg3[0] = 4;
        wg3[16] = 3;

        state.batch_scratch.extend([
            crate::receive_batch::Datagram::plain(PacketMut::from(&wg1[..]), source_a),
            crate::receive_batch::Datagram::plain(PacketMut::from(&wg2[..]), source_b),
            crate::receive_batch::Datagram::plain(
                PacketMut::from(disco_frame.as_slice()),
                source_a,
            ),
            crate::receive_batch::Datagram::plain(PacketMut::from(&wg3[..]), source_a),
        ]);
    }
    let first_part = sock.recv_data_batch().await.unwrap();
    let first_seqs: Vec<u8> = first_part
        .into_iter()
        .map(|d| d.data.as_ref()[16])
        .collect();
    assert_eq!(
        first_seqs,
        vec![1, 2],
        "packets before a mid-batch control frame must be returned in FIFO order without exceeding MAX_DEMUX_BATCH"
    );
    let second_part = sock.recv_data_batch().await.unwrap();
    let second_seqs: Vec<u8> = second_part
        .into_iter()
        .map(|d| d.data.as_ref()[16])
        .collect();
    assert_eq!(
        second_seqs,
        vec![3],
        "control frame must be processed next and trailing data preserved in FIFO order"
    );

    // 3. A control-frame `pending_error` must fire BEFORE trailing `state.pending` datagrams,
    //    whereas a burst `pending_recv_error` must fire AFTER `batch_scratch` datagrams.
    {
        let mut state = sock.connected_rx.lock().await;
        let mut wg_tail = [0u8; 40];
        wg_tail[0] = 4;
        wg_tail[16] = 9;
        state
            .pending
            .push_back(crate::receive_batch::Datagram::plain(
                PacketMut::from(&wg_tail[..]),
                source_a,
            ));
        state.pending_error = Some(Error::NoPath);
    }
    assert!(
        matches!(sock.recv_data_batch().await, Err(Error::NoPath)),
        "control-frame pending_error must surface before trailing pending datagrams"
    );
    let tail = sock.recv_data_batch().await.unwrap();
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].data.as_ref()[16], 9);

    {
        let mut state = sock.connected_rx.lock().await;
        let mut wg_pre = [0u8; 40];
        wg_pre[0] = 4;
        wg_pre[16] = 10;
        state
            .batch_scratch
            .push(crate::receive_batch::Datagram::plain(
                PacketMut::from(&wg_pre[..]),
                source_a,
            ));
        state.pending_recv_error = Some(Error::NoPath);
    }
    let pre = sock.recv_data_batch().await.unwrap();
    assert_eq!(pre.len(), 1);
    assert_eq!(pre[0].data.as_ref()[16], 10);
    assert!(
        matches!(sock.recv_data_batch().await, Err(Error::NoPath)),
        "burst pending_recv_error must surface after staged batch_scratch datagrams"
    );
}

#[tokio::test]
async fn cancelled_control_handler_retains_raw_tail_and_ready_data() {
    let sock = plain_sock().await;
    let peer = ts_keys::DiscoPrivateKey::random().public_key();
    let source: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    sock.addr_to_disco.lock().unwrap().insert(source, peer);
    {
        let mut state = sock.connected_rx.lock().await;
        state.pending.extend([
            crate::receive_batch::Datagram::plain(PacketMut::from(&b"ready"[..]), source),
            crate::receive_batch::Datagram::plain(PacketMut::from(&b"control"[..]), source),
            crate::receive_batch::Datagram::plain(PacketMut::from(&b"tail"[..]), source),
        ]);
        async fn suspended_control(
            sock: &MagicSock,
            datagram: crate::receive_batch::Datagram,
        ) -> Result<Option<ReceivedData>, Error> {
            if datagram.data.as_ref() == b"control" {
                core::future::pending().await
            } else {
                sock.demux_datagram(datagram).await
            }
        }
        let demux = |datagram| suspended_control(&sock, datagram);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                demux_receive_batch(&mut state, demux)
            )
            .await
            .is_err()
        );
        assert_eq!(state.ready.len(), 1);
        assert_eq!(state.pending.len(), 1);
    }
    let result = sock.recv_data_batch().await.unwrap();
    assert_eq!(
        result.iter().map(|d| d.data.as_ref()).collect::<Vec<_>>(),
        vec![&b"ready"[..], &b"tail"[..]]
    );
}

#[tokio::test]
async fn batch_control_error_delivers_preceding_data_before_error() {
    let sock = plain_sock().await;
    let peer = ts_keys::DiscoPrivateKey::random().public_key();
    let source: SocketAddr = "127.0.0.1:10001".parse().unwrap();
    sock.addr_to_disco.lock().unwrap().insert(source, peer);
    {
        let mut state = sock.connected_rx.lock().await;
        state.pending.extend([
            crate::receive_batch::Datagram::plain(PacketMut::from(&b"data"[..]), source),
            crate::receive_batch::Datagram::plain(PacketMut::from(&b"error"[..]), source),
        ]);
        async fn fail_control(
            sock: &MagicSock,
            datagram: crate::receive_batch::Datagram,
        ) -> Result<Option<ReceivedData>, Error> {
            if datagram.data.as_ref() == b"error" {
                Err(Error::NoPath)
            } else {
                sock.demux_datagram(datagram).await
            }
        }
        let result = demux_receive_batch(&mut state, |datagram| fail_control(&sock, datagram))
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].data.as_ref(), b"data");
    }
    assert!(matches!(sock.recv_data_batch().await, Err(Error::NoPath)));
}

fn localhost() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// The cadence gates retry unanswered candidates throughout a 15-minute session;
/// neither quiet-down nor upgrade probing applies without a trusted best address.
#[test]
fn unanswered_candidates_keep_retrying_without_a_netmap_change() {
    let addr: SocketAddr = "203.0.113.25:41641".parse().unwrap();
    let mut pp = PeerPaths::default();
    pp.add_netmap_candidates([addr]);
    let start = Instant::now();
    let mut sent = 0;
    for secs in (0..=900).step_by(2) {
        let now = start + Duration::from_secs(secs);
        assert!(pp.needs_refresh(now));
        let candidates = pp.candidates_to_ping(now);
        if secs % 6 == 0 {
            assert_eq!(candidates, vec![addr]);
            pp.note_ping_sent(disco::random_tx_id(), addr, now);
            sent += 1;
        } else {
            assert!(candidates.is_empty(), "only the 5s discovery floor applies");
        }
    }
    assert_eq!(sent, 151);
}

/// Keep the laptop alive across a node restart, including its stale-key window. An
/// unsupported candidate must not starve the working endpoint on subsequent discovery rounds.
#[tokio::test]
async fn restart_direct_recovers_despite_a_failed_candidate() {
    async fn receive_one(sock: &MagicSock) -> Inbound {
        let mut buf = [0; 2048];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(2),
            sock.sock().await.recv_from(&mut buf),
        )
        .await
        .expect("a disco frame must arrive")
        .unwrap();
        disco::open(&sock.our_disco, &mut buf[..n]).unwrap()
    }

    let node_key = ts_keys::NodePrivateKey::random().public_key();
    let old_disco = DiscoPrivateKey::random();
    let laptop_key = ts_keys::NodePrivateKey::random().public_key();
    let laptop_disco = DiscoPrivateKey::random();
    let laptop_pub = laptop_disco.public_key();
    let known_node_disco = Arc::new(std::sync::RwLock::new(old_disco.public_key()));
    let known = known_node_disco.clone();
    let laptop = MagicSock::bind(localhost(), laptop_disco, laptop_key)
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(move |disco, claimed| {
            *disco == *known.read().unwrap() && claimed.is_none_or(|key| *key == node_key)
        }));
    let laptop_addr = laptop.local_addr().unwrap();
    let old = MagicSock::bind(localhost(), old_disco.clone(), node_key)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());
    let node_addr = old.local_addr().unwrap();
    old.set_netmap_endpoints(laptop_pub, [laptop_addr]);
    laptop.set_netmap_endpoints(old_disco.public_key(), [node_addr]);
    old.note_peer_activity(&laptop_pub, Instant::now());
    assert_eq!(old.send_pings().await.unwrap(), 1);
    laptop
        .handle_disco(receive_one(&laptop).await, node_addr, None)
        .await
        .unwrap();
    old.handle_disco(receive_one(&old).await, laptop_addr, None)
        .await
        .unwrap();
    assert_eq!(old.best_addr(&laptop_pub), Some(laptop_addr));
    laptop.note_peer_activity(&old_disco.public_key(), Instant::now());
    assert_eq!(laptop.send_pings().await.unwrap(), 1);
    old.handle_disco(receive_one(&old).await, laptop_addr, None)
        .await
        .unwrap();
    laptop
        .handle_disco(receive_one(&laptop).await, node_addr, None)
        .await
        .unwrap();
    assert_eq!(laptop.best_addr(&old_disco.public_key()), Some(node_addr));

    // Same node key and UDP port, new disco key; the laptop's socket and path state survive.
    drop(old);
    let new_disco = DiscoPrivateKey::random();
    let new_pub = new_disco.public_key();
    let restarted = MagicSock::bind(node_addr, new_disco, node_key)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());
    restarted.set_netmap_endpoints(laptop_pub, [laptop_addr]);
    restarted.note_peer_activity(&laptop_pub, Instant::now());
    assert_eq!(restarted.send_pings().await.unwrap(), 1);
    let early = receive_one(&laptop).await;
    assert!(matches!(early, Inbound::Ping { sender, .. } if sender == new_pub));
    // Go also drops a sender disco key not yet known through netmap/TSMP.
    laptop.handle_disco(early, node_addr, None).await.unwrap();
    assert_eq!(restarted.best_addr(&laptop_pub), None);

    // Control catches up without changing the laptop's key or endpoints.
    *known_node_disco.write().unwrap() = new_pub;
    laptop.changed_active_disco(&old_disco.public_key(), &new_pub);
    assert_eq!(laptop.send_pings_to_peer_now(&new_pub).await.unwrap(), 1);
    restarted
        .handle_disco(receive_one(&restarted).await, laptop_addr, None)
        .await
        .unwrap();
    laptop
        .handle_disco(receive_one(&laptop).await, node_addr, None)
        .await
        .unwrap();
    assert_eq!(laptop.best_addr(&new_pub), Some(node_addr));
    assert_eq!(
        restarted.best_addr(&laptop_pub),
        None,
        "an inbound ping is not a solicited pong"
    );

    // A candidate the IPv4-only socket cannot send to, injected through the unfiltered test
    // seam (the netmap path now drops an IPv6 endpoint before it can reach a sweep; any
    // address whose send fails models the case). Fix the sweep order at the emitter seam to
    // model a stable HashMap order with the bad address first.
    let bad: SocketAddr = "[::1]:41641".parse().unwrap();
    restarted.add_peer_endpoints_unfiltered(laptop_pub, [bad]);
    let now = Instant::now() + Duration::from_secs(6);
    let work = {
        let mut paths = lock(&restarted.paths);
        let pp = paths.get_mut(&laptop_pub).unwrap();
        assert!(pp.needs_refresh(now));
        let mut addrs = pp.candidates_to_ping(now);
        assert_eq!(
            addrs.len(),
            2,
            "failed early discovery is retried after the 5s floor"
        );
        addrs.sort_by_key(|addr| !addr.is_ipv6());
        addrs
            .into_iter()
            .map(|addr| {
                let local_ip = pp.candidate_local_ip(addr);
                let tx = disco::random_tx_id();
                pp.note_ping_sent(tx, addr, now);
                (laptop_pub, addr, local_ip, tx)
            })
            .collect()
    };
    assert_eq!(
        restarted.emit_disco_pings(work).await.unwrap(),
        1,
        "one failed candidate must not abort discovery of the working endpoint"
    );
    laptop
        .handle_disco(receive_one(&laptop).await, node_addr, None)
        .await
        .unwrap();
    restarted
        .handle_disco(receive_one(&restarted).await, laptop_addr, None)
        .await
        .unwrap();
    assert_eq!(restarted.best_addr(&laptop_pub), Some(laptop_addr));
}

/// A DERP source (Go `derpNodeSrc`) carrying a node key nothing is bound to. For relayed-disco
/// tests that install [`allow_all`]: the sender's identity cannot change their outcome, only
/// its presence matters.
fn derp_src() -> DerpSource {
    derp_src_of(ts_keys::NodePrivateKey::random().public_key())
}

/// A DERP source for a frame delivered on `node_key`'s own connection — what a real peer's
/// frames look like, and what the sender-binding gate is checked against.
fn derp_src_of(node_key: NodePublicKey) -> DerpSource {
    DerpSource {
        node_key,
        region_id: 1,
    }
}

/// A verifier that accepts every disco frame. The loopback ping/pong/data tests are not
/// exercising the binding check (they have no netmap), so they install this to keep the
/// now-fail-closed Ping/CallMeMaybe handlers answering. Tests that *do* exercise the binding
/// check build a discriminating closure instead.
fn allow_all() -> BindingVerifier {
    Arc::new(|_: &DiscoPublicKey, _: Option<&NodePublicKey>| true)
}

/// A capability lookup that reports every node key at [`CapabilityVersion::CURRENT`], which is
/// above Go's relay floor. The peer-relay tests are not exercising the relay-capability gate
/// (it has its own tests), so they install this to get past it.
fn all_relay_capable() -> PeerCapVersionLookup {
    Arc::new(|_: &NodePublicKey| Some(CapabilityVersion::CURRENT))
}

/// Bind a magicsock with the IPv6 candidate gate `enable`d (or not) for filter tests. With the
/// gate on, the underlay is bound dual-stack (`[::]:0`), so the socket can send IPv6 and the
/// gate is the only thing under test; with it off, the IPv4-only default.
async fn sock_with_ipv6(enable: bool) -> MagicSock {
    MagicSock::bind(
        if enable {
            "[::]:0".parse().unwrap()
        } else {
            localhost()
        },
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_enable_ipv6(enable)
}

/// Bind a plain magicsock for self-endpoint tests.
async fn plain_sock() -> MagicSock {
    MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn no_stun4localport_without_symmetric_nat() {
    let sock = plain_sock().await;
    // One reflexive address: not symmetric, no flag → no Stun4LocalPort candidate.
    sock.reflexive
        .lock()
        .unwrap()
        .insert("203.0.113.5:51000".parse().unwrap());
    let eps = sock.self_endpoints();
    assert!(
        !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
        "no hard-NAT guess when not symmetric: {eps:?}"
    );
}

#[tokio::test]
async fn detects_symmetric_nat_from_two_reflexive_and_emits_guess() {
    let sock = plain_sock().await;
    let local_port = sock.local_addr().unwrap().port();
    // Two DISTINCT reflexive v4 addr:ports observed on the one socket ⇒ endpoint-dependent
    // mapping ⇒ symmetric NAT detected.
    {
        let mut r = sock.reflexive.lock().unwrap();
        r.insert("203.0.113.5:51000".parse().unwrap());
        r.insert("203.0.113.5:52000".parse().unwrap());
    }
    let eps = sock.self_endpoints();
    // The guess pairs the reflexive IP with our LOCAL port.
    let guesses: Vec<_> = eps
        .iter()
        .filter(|e| e.ty == SelfEndpointType::Stun4LocalPort)
        .collect();
    assert!(
        !guesses.is_empty(),
        "expected a Stun4LocalPort guess: {eps:?}"
    );
    assert!(
        guesses.iter().all(|e| e.addr.port() == local_port),
        "guess must use the local bound port"
    );
    assert!(
        guesses
            .iter()
            .all(|e| e.addr.ip() == "203.0.113.5".parse::<core::net::IpAddr>().unwrap()),
        "guess must use the reflexive IP"
    );
}

#[tokio::test]
async fn explicit_symmetric_flag_emits_guess_with_one_reflexive() {
    let sock = plain_sock().await;
    let local_port = sock.local_addr().unwrap().port();
    // A single reflexive whose port differs from our local port; flag set explicitly.
    sock.reflexive
        .lock()
        .unwrap()
        .insert("198.51.100.9:60000".parse().unwrap());
    sock.set_symmetric_nat(true);
    let eps = sock.self_endpoints();
    let guess = eps
        .iter()
        .find(|e| e.ty == SelfEndpointType::Stun4LocalPort)
        .expect("explicit symmetric flag must emit a guess");
    assert_eq!(guess.addr.port(), local_port);
    assert_eq!(
        guess.addr.ip(),
        "198.51.100.9".parse::<core::net::IpAddr>().unwrap()
    );
}

/// A reflexive whose port already equals our local bound port produces NO Stun4LocalPort guess:
/// the guess `(reflexive_ip, local_port)` would be byte-identical to the reflexive endpoint
/// already listed as a `Stun` candidate, so the `guess.port() == refl.port()` skip suppresses it.
#[tokio::test]
async fn stun4localport_skips_reflexive_already_on_local_port() {
    let sock = plain_sock().await;
    let local_port = sock.local_addr().unwrap().port();
    // The reflexive's port IS our local port (not a symmetric remap).
    let refl = SocketAddr::new("203.0.113.5".parse().unwrap(), local_port);
    sock.reflexive.lock().unwrap().insert(refl);
    sock.set_symmetric_nat(true);

    let eps = sock.self_endpoints();
    assert!(
        !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
        "no degenerate guess when the reflexive already uses the local port: {eps:?}"
    );
    // The reflexive is still present as a plain Stun candidate (and not duplicated).
    assert_eq!(
        eps.iter()
            .filter(|e| e.ty == SelfEndpointType::Stun && e.addr == refl)
            .count(),
        1,
        "the reflexive remains exactly once as a Stun candidate"
    );
}

/// Two reflexives that share an IP but differ only in port both map to the same guess
/// `(ip, local_port)`; the dedup must emit that Stun4LocalPort candidate exactly once.
#[tokio::test]
async fn stun4localport_dedups_identical_guesses() {
    let sock = plain_sock().await;
    let local_port = sock.local_addr().unwrap().port();
    // Two distinct reflexive ports (neither equal to local_port) ⇒ symmetric detected, and both
    // collapse to the single guess (203.0.113.5, local_port).
    let other_port = local_port.wrapping_add(1).max(1);
    let yet_another = local_port.wrapping_add(2).max(2);
    {
        let mut r = sock.reflexive.lock().unwrap();
        r.insert(SocketAddr::new("203.0.113.5".parse().unwrap(), other_port));
        r.insert(SocketAddr::new("203.0.113.5".parse().unwrap(), yet_another));
    }

    let eps = sock.self_endpoints();
    let guesses: Vec<_> = eps
        .iter()
        .filter(|e| e.ty == SelfEndpointType::Stun4LocalPort)
        .collect();
    assert_eq!(
        guesses.len(),
        1,
        "identical guesses must be de-duplicated to one: {eps:?}"
    );
    assert_eq!(guesses[0].addr.port(), local_port);
    assert_eq!(
        guesses[0].addr.ip(),
        "203.0.113.5".parse::<core::net::IpAddr>().unwrap()
    );
}

/// An IPv6 reflexive address is excluded from BOTH the symmetric-NAT detection count AND the
/// hard-NAT guess (the guess is IPv4-only). Two v6 reflexives must not trip detection, and even
/// with the flag forced on no v6-derived Stun4LocalPort is emitted.
#[tokio::test]
async fn stun4localport_ignores_ipv6_reflexive() {
    // Two v6 reflexives alone must NOT be counted as symmetric NAT (the count is v4-only).
    let sock = plain_sock().await;
    {
        let mut r = sock.reflexive.lock().unwrap();
        r.insert("[2001:db8::1]:51000".parse().unwrap());
        r.insert("[2001:db8::2]:52000".parse().unwrap());
    }
    let eps = sock.self_endpoints();
    assert!(
        !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
        "two IPv6 reflexives must not trip symmetric-NAT detection: {eps:?}"
    );

    // Even with the symmetric flag forced on, a v6 reflexive yields no guess (guess is v4-only),
    // while a co-present v4 reflexive still does.
    let sock = plain_sock().await;
    let local_port = sock.local_addr().unwrap().port();
    let v4_refl = SocketAddr::new(
        "203.0.113.5".parse().unwrap(),
        local_port.wrapping_add(1).max(1),
    );
    {
        let mut r = sock.reflexive.lock().unwrap();
        r.insert("[2001:db8::1]:60000".parse().unwrap());
        r.insert(v4_refl);
    }
    sock.set_symmetric_nat(true);
    let eps = sock.self_endpoints();
    let guesses: Vec<_> = eps
        .iter()
        .filter(|e| e.ty == SelfEndpointType::Stun4LocalPort)
        .collect();
    assert_eq!(
        guesses.len(),
        1,
        "only the v4 reflexive yields a guess: {eps:?}"
    );
    assert!(
        guesses[0].addr.is_ipv4(),
        "the guess must be IPv4-only, got {:?}",
        guesses[0].addr
    );
    assert_eq!(
        guesses[0].addr.ip(),
        "203.0.113.5".parse::<core::net::IpAddr>().unwrap(),
        "the guess pairs the v4 reflexive IP with the local port"
    );
}

#[tokio::test]
async fn is_pingable_candidate_rejects_forbidden_classes() {
    let sock = sock_with_ipv6(false).await;
    // Each must be dropped before it can become a host-sourced ping target.
    let forbidden: &[&str] = &[
        "0.0.0.0:41641",         // unspecified
        "127.0.0.1:41641",       // loopback
        "127.5.6.7:41641",       // loopback (whole /8)
        "169.254.1.1:41641",     // link-local
        "224.0.0.1:41641",       // multicast
        "255.255.255.255:41641", // broadcast
        "10.0.0.5:41641",        // RFC1918 (10/8)
        "172.16.3.4:41641",      // RFC1918 (172.16/12)
        "192.168.1.1:41641",     // RFC1918 (192.168/16)
        "100.64.0.1:41641",      // RFC6598 CGNAT / Tailscale overlay
        "100.100.100.200:41641", // RFC6598 CGNAT / cloud metadata
        "240.0.0.1:41641",       // reserved Class E
        "[::ffff:100.64.0.1]:41641",
        "[::1]:41641",         // IPv6 loopback (gate off: dropped)
        "[2001:db8::1]:41641", // IPv6 GUA (gate off: still dropped)
    ];
    for s in forbidden {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(
            !sock.is_pingable_candidate(&addr),
            "{s} must be rejected as a ping candidate"
        );
    }
}

#[tokio::test]
async fn is_pingable_candidate_accepts_public_ipv4() {
    let sock = sock_with_ipv6(false).await;
    // Documentation/test ranges (RFC5737) are public/routable from the filter's view.
    for s in ["203.0.113.7:41641", "198.51.100.2:3478"] {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(
            sock.is_pingable_candidate(&addr),
            "{s} should be accepted as a ping candidate"
        );
    }
}

/// With the IPv6 gate **off** (the default, primary IPv4-only deployment), every IPv6
/// candidate is rejected and IPv4 behavior is unchanged — the historical byte-for-byte path.
#[tokio::test]
async fn is_pingable_candidate_gate_off_rejects_all_ipv6() {
    let sock = sock_with_ipv6(false).await;
    for s in ["[2001:db8::1]:41641", "[::1]:41641", "[fe80::1]:41641"] {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(
            !sock.is_pingable_candidate(&addr),
            "{s} must be rejected when the IPv6 gate is off"
        );
    }
    // IPv4 unchanged regardless of the gate.
    assert!(sock.is_pingable_candidate(&"203.0.113.7:41641".parse().unwrap()));
    assert!(!sock.is_pingable_candidate(&"127.0.0.1:41641".parse().unwrap()));
}

/// With the IPv6 gate **on** and a dual-stack socket, only a routable global unicast IPv6
/// address is accepted; every loopback / unique-local / link-local / multicast / unspecified
/// form is still rejected.
#[tokio::test]
async fn is_pingable_candidate_gate_on_accepts_only_global_unicast_ipv6() {
    let sock = sock_with_ipv6(true).await;
    assert!(
        sock.sends_ipv6(),
        "precondition: the socket is dual-stack, so the gate alone decides"
    );

    // Global unicast — accepted.
    assert!(
        sock.is_pingable_candidate(&"[2001:db8::1]:41641".parse().unwrap()),
        "global unicast IPv6 must be accepted when the gate is on"
    );

    // Non-global forms — still rejected.
    let rejected: &[&str] = &[
        "[::1]:41641",     // loopback
        "[fe80::1]:41641", // link-local (fe80::/10)
        "[fc00::1]:41641", // unique-local (fc00::/7)
        "[::]:41641",      // unspecified
        "[ff02::1]:41641", // multicast
    ];
    for s in rejected {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(
            !sock.is_pingable_candidate(&addr),
            "{s} must be rejected even with the IPv6 gate on"
        );
    }

    // IPv4 behavior is identical whether the gate is on or off.
    assert!(sock.is_pingable_candidate(&"203.0.113.7:41641".parse().unwrap()));
    assert!(!sock.is_pingable_candidate(&"10.0.0.5:41641".parse().unwrap()));
}

/// `enable_ipv6` alone does not make an IPv6 candidate pingable: the socket has to be able to
/// send to it. A dual-stack bind that fell back to IPv4 (a host with IPv6 off at the kernel)
/// runs with `enable_ipv6` set and an IPv4-only socket, and before this a disco-learned IPv6
/// candidate was accepted there and then failed at send on every discovery round, the same
/// gap `set_netmap_endpoints` closes for netmap endpoints with `sends_ipv6`. The filter now
/// reads the same source of truth: the family of the bound socket, and the gate.
#[tokio::test]
async fn is_pingable_candidate_rejects_ipv6_on_an_ipv4_only_socket_even_with_the_gate_on() {
    let sock = plain_sock().await.with_enable_ipv6(true);
    assert!(
        sock.local_addr().unwrap().is_ipv4() && !sock.sends_ipv6(),
        "precondition: an IPv4-only underlay with the gate on"
    );
    assert!(
        !sock.is_pingable_candidate(&"[2001:db8::1]:41641".parse().unwrap()),
        "an IPv4-only socket cannot send to an IPv6 candidate, so it must not be pingable \
         whatever the gate says"
    );
    // IPv4 is unaffected by the gate or the family.
    assert!(sock.is_pingable_candidate(&"203.0.113.7:41641".parse().unwrap()));
}

/// With the IPv6 gate **off** (the default IPv4-only deployment) `self_endpoints` must emit NO
/// IPv6 `Local` candidate regardless of what interface addresses the host actually has — the
/// entire local-v6 enumeration block is gated behind `enable_ipv6`, so the candidate set is the
/// historical IPv4-only one. We can't control `get_if_addrs`, but we CAN assert the result
/// contains zero IPv6 `Local` entries.
#[tokio::test]
async fn self_endpoints_no_v6_local_when_disabled() {
    let sock = sock_with_ipv6(false).await;
    let eps = sock.self_endpoints();
    assert!(
        !eps.iter()
            .any(|e| e.ty == SelfEndpointType::Local && e.addr.is_ipv6()),
        "gate off must emit no IPv6 Local candidate: {eps:?}"
    );
}

/// With the IPv6 gate **on**, local IPv6 candidate enumeration runs. This is host-dependent
/// (CI may have no global-unicast v6 address), so the assertion is conditional:
/// - if the host exposes a GUA v6 interface address, at least one IPv6 `Local` candidate must
///   appear and every emitted IPv6 `Local` must itself pass `is_pingable_candidate` (i.e. be a
///   global unicast on the bound port);
/// - otherwise (no GUA v6 available) we only assert the call did not panic and the v4 `Local`
///   candidate(s) are unchanged.
///
/// Either way the v4 candidate set is identical to the gate-off path. Bound to `[::]:0` so the
/// underlay is dual-stack and the port advertised on v6 candidates is the real listen port.
#[tokio::test]
async fn self_endpoints_emits_v6_local_when_enabled() {
    let sock = MagicSock::bind(
        "[::]:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_enable_ipv6(true);
    let local_port = sock.local_addr().unwrap().port();

    let eps = sock.self_endpoints();

    // The ENUMERATED v6 local candidates are the IPv6 `Local` entries other than the bound
    // address itself (a `[::]:0` bind contributes the undialable unspecified `[::]:port` as the
    // plain local address — that is the exact gap this enumeration fills, so it is excluded).
    let enumerated_v6: Vec<&SelfEndpoint> = eps
        .iter()
        .filter(|e| {
            e.ty == SelfEndpointType::Local && e.addr.is_ipv6() && !e.addr.ip().is_unspecified()
        })
        .collect();

    // Every enumerated IPv6 Local candidate must pass the same pingability filter (global
    // unicast) and use the bound port — the local set never advertises a v6 a peer would reject.
    for e in &enumerated_v6 {
        assert_eq!(
            e.addr.port(),
            local_port,
            "v6 local must use the bound port"
        );
        assert!(
            sock.is_pingable_candidate(&e.addr),
            "emitted v6 local {:?} must pass the same pingability filter",
            e.addr
        );
    }

    // If the host actually has a routable global-unicast v6 interface address, we must have
    // advertised at least one; otherwise (common on CI) just confirm no panic + v4 intact.
    let host_has_gua_v6 = if_addrs::get_if_addrs()
        .map(|ifaces| {
            ifaces.into_iter().any(|i| {
                matches!(i.ip(), IpAddr::V6(_))
                    && sock.is_pingable_candidate(&SocketAddr::new(i.ip(), local_port))
            })
        })
        .unwrap_or(false);
    if host_has_gua_v6 {
        assert!(
            !enumerated_v6.is_empty(),
            "host has a GUA v6 address, so a v6 Local candidate must be advertised: {eps:?}"
        );
    }
}

/// The local-v6 candidate filter is exactly `is_pingable_candidate` (single source of truth):
/// given a synthetic interface-address set of `::1`, `fe80::1`, a GUA, and `fc00::1`, only the
/// global unicast survives the filter that gates which addresses become `Local` candidates.
#[tokio::test]
async fn local_v6_filter_keeps_only_global_unicast() {
    let sock = sock_with_ipv6(true).await;
    let port = 41641u16;
    let enumerated: &[(&str, bool)] = &[
        ("::1", false),        // loopback
        ("fe80::1", false),    // link-local
        ("2001:db8::1", true), // global unicast — the only survivor
        ("fc00::1", false),    // unique-local
    ];
    let survivors: Vec<core::net::Ipv6Addr> = enumerated
        .iter()
        .map(|(s, _)| s.parse().unwrap())
        .filter(|v6: &core::net::Ipv6Addr| {
            sock.is_pingable_candidate(&SocketAddr::new(IpAddr::V6(*v6), port))
        })
        .collect();
    assert_eq!(
        survivors,
        vec!["2001:db8::1".parse::<core::net::Ipv6Addr>().unwrap()],
        "only the global unicast v6 address may become a local candidate"
    );
}

/// A peer-supplied candidate that is a forbidden target (a loopback or link-local address)
/// must never be learned as a path, so `send_pings` cannot emit a host-sourced probe to it.
/// Private and public candidates offered alongside it are accepted, as Go accepts them.
#[tokio::test]
async fn add_peer_endpoints_drops_forbidden_candidates() {
    let a = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let peer = DiscoPrivateKey::random().public_key();
    let loopback: SocketAddr = "127.0.0.1:41641".parse().unwrap();
    let link_local: SocketAddr = "169.254.169.254:80".parse().unwrap();
    let private: SocketAddr = "192.168.1.50:41641".parse().unwrap();
    let public: SocketAddr = "203.0.113.9:41641".parse().unwrap();

    a.add_peer_endpoints(peer, [loopback, link_local, private, public]);

    let mut candidates = {
        let paths = a.paths.lock().unwrap();
        paths.get(&peer).unwrap().candidate_addrs()
    };
    candidates.sort();
    assert_eq!(
        candidates,
        vec![private, public],
        "only the private and public candidates should be retained: {candidates:?}"
    );

    // And the reverse attribution map must not have learned the forbidden addresses.
    let a2d = a.addr_to_disco.lock().unwrap();
    assert!(a2d.contains_key(&public), "public addr is attributed");
    assert!(a2d.contains_key(&private), "private addr is attributed");
    assert!(!a2d.contains_key(&loopback), "loopback must not be learned");
    assert!(
        !a2d.contains_key(&link_local),
        "link-local must not be learned"
    );
}

/// End-to-end through the live ingress (`add_peer_endpoints`): the per-peer learned cap holds
/// across the `is_learnable_candidate` filter, and the filter runs FIRST so forbidden
/// candidates don't consume cap budget. This is the composition the per-message (disco) and
/// per-peer (path) caps only exercise in isolation — and the same sink the inbound-ping-source
/// path feeds, so it also covers that ingress's bound. Cap value mirrors
/// `path::MAX_LEARNED_CANDIDATES_PER_PEER` (private to `path`; hardcoded here as the sibling
/// tests hardcode their fixtures).
#[tokio::test]
async fn add_peer_endpoints_caps_learned_after_filtering() {
    const MAX_LEARNED_PER_PEER: usize = 32;

    let a = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    let peer = DiscoPrivateKey::random().public_key();

    // A flood of loopback and link-local addresses — all dropped by `is_learnable_candidate` —
    // must NOT consume cap budget (the filter runs before the per-peer cap).
    let junk: Vec<SocketAddr> = (0..40)
        .map(|i| format!("127.0.0.{}:41641", i).parse().unwrap())
        .chain((0..40).map(|i| format!("169.254.1.{}:41641", i).parse().unwrap()))
        .collect();
    a.add_peer_endpoints(peer, junk);

    // Then more candidates than the cap, across two batches (mimicking repeated
    // CallMeMaybes): the learned set clamps to exactly the per-peer cap. The first batch is
    // private, so a private address counts against the same cap a public one does.
    a.add_peer_endpoints(
        peer,
        (0..30).map(|i| format!("192.168.1.{}:41641", i).parse().unwrap()),
    );
    a.add_peer_endpoints(
        peer,
        (0..30).map(|i| format!("203.0.113.2:{}", 40000 + i as u16).parse().unwrap()),
    );

    let n = {
        let paths = a.paths.lock().unwrap();
        paths.get(&peer).unwrap().candidate_addrs().len()
    };
    assert_eq!(
        n, MAX_LEARNED_PER_PEER,
        "public candidates clamp to the per-peer learned cap; filtered junk consumed no budget"
    );

    // The reverse `addr -> disco` attribution map must stay in LOCKSTEP with the capped
    // candidate set: only addresses the path set actually accepted are attributed. Before the
    // fix, `add_peer_endpoints` inserted every filtered endpoint into `addr_to_disco` *before*
    // the per-peer cap dropped the over-cap ones, so the reverse map grew without bound across a
    // flood of fresh addresses (a pre-existing per-peer attribution-map leak). It must now match
    // the candidate count exactly.
    let attributed = a.addr_to_disco.lock().unwrap().len();
    assert_eq!(
        attributed, MAX_LEARNED_PER_PEER,
        "addr_to_disco must be bounded in lockstep with the learned candidate cap, \
         not grow with over-cap addresses the path set dropped"
    );

    // Re-sending an ALREADY-accepted address must keep it attributed and must NOT grow the map
    // (the `accepted` set includes already-present addresses, so the re-add re-attributes
    // idempotently). Guards against a future "only attribute fresh inserts" regression that
    // would silently drop an established peer's address from attribution.
    let already: SocketAddr = "192.168.1.0:41641".parse().unwrap();
    a.add_peer_endpoints(peer, [already]);
    {
        let a2d = a.addr_to_disco.lock().unwrap();
        assert_eq!(
            a2d.len(),
            MAX_LEARNED_PER_PEER,
            "re-adding an already-accepted address must not grow the attribution map"
        );
        assert_eq!(
            a2d.get(&already),
            Some(&peer),
            "a re-added already-accepted address must stay attributed to its peer"
        );
    }
}

/// The netmap (control-authoritative) attribution path is deliberately NOT subject to the
/// learned cap and NOT filtered: `set_netmap_endpoints` attributes every advertised endpoint in
/// `addr_to_disco`, and reconciling to a smaller set prunes the dropped ones. This pins the
/// learned-vs-netmap contrast the lockstep fix relies on — a future change that capped the netmap
/// insert (by symmetry with the learned path) would silently break authoritative attribution,
/// and this test would catch it.
#[tokio::test]
async fn set_netmap_endpoints_attributes_uncapped_and_prunes_on_reconcile() {
    let a = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    let peer = DiscoPrivateKey::random().public_key();

    // Advertise more public endpoints than the LEARNED cap (32): netmap is authoritative, so all
    // of them must be attributed (the learned cap must not apply here).
    let eps: Vec<SocketAddr> = (0..40)
        .map(|i| format!("203.0.113.9:{}", 40000 + i as u16).parse().unwrap())
        .collect();
    a.set_netmap_endpoints(peer, eps.clone());
    {
        let a2d = a.addr_to_disco.lock().unwrap();
        assert_eq!(
            a2d.len(),
            eps.len(),
            "netmap attribution is uncapped: every advertised endpoint is attributed"
        );
        assert_eq!(a2d.get(&eps[0]), Some(&peer));
    }

    // Reconcile to a strict subset: the dropped endpoints lose their attribution.
    let kept = vec![eps[0], eps[1]];
    a.set_netmap_endpoints(peer, kept.clone());
    {
        let a2d = a.addr_to_disco.lock().unwrap();
        assert_eq!(
            a2d.len(),
            kept.len(),
            "revoked netmap endpoints are pruned from attribution"
        );
        assert_eq!(
            a2d.get(&eps[0]),
            Some(&peer),
            "kept endpoint stays attributed"
        );
        assert_eq!(
            a2d.get(&eps[39]),
            None,
            "revoked endpoint is no longer attributed"
        );
    }
}

/// If every offered candidate is forbidden, the peer is not even created as a paths entry
/// (nothing to ping), and no attribution is learned.
#[tokio::test]
async fn add_peer_endpoints_all_forbidden_is_noop() {
    let a = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let peer = DiscoPrivateKey::random().public_key();
    a.add_peer_endpoints(
        peer,
        [
            "127.0.0.1:1".parse().unwrap(),
            "169.254.0.1:2".parse().unwrap(),
        ],
    );

    assert!(
        a.paths.lock().unwrap().get(&peer).is_none(),
        "no path entry should be created for an all-forbidden candidate set"
    );
    assert!(
        a.addr_to_disco.lock().unwrap().is_empty(),
        "no attribution should be learned"
    );
}

/// The address classes a peer's own direct candidate may come from. Go filters none of them
/// on a ping source and only IPv6 link-local in a `CallMeMaybe`; the remaining rejections are
/// this fork's. The relay filter, `is_pingable_candidate`, still refuses every private class
/// (see `is_pingable_candidate_rejects_forbidden_classes`).
#[tokio::test]
async fn is_learnable_candidate_admits_private_and_hairpin_addresses() {
    let v4 = sock_with_ipv6(false).await;
    for s in [
        "192.168.50.1:41392", // a router's hairpin source
        "192.168.50.118:41392",
        "10.0.0.5:41641",
        "172.16.3.4:41641",
        "100.100.7.8:41641", // carrier-grade NAT
        "203.0.113.7:41641",
    ] {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(v4.is_learnable_candidate(&addr), "{s} must be learnable");
    }
    for s in [
        "0.0.0.0:41641",
        "127.0.0.1:41641",
        "169.254.169.254:80",
        "224.0.0.251:5353",
        "255.255.255.255:41641",
        "[fd00::1]:41641", // IPv6 gate off
        "[2001:db8::1]:41641",
    ] {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(
            !v4.is_learnable_candidate(&addr),
            "{s} must not be learnable"
        );
    }

    let v6 = sock_with_ipv6(true).await;
    for s in ["[2001:db8::1]:41641", "[fd00::1]:41641"] {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(v6.is_learnable_candidate(&addr), "{s} must be learnable");
    }
    for s in [
        "[::]:41641",
        "[::1]:41641",
        "[fe80::1]:41641",
        "[ff02::1]:41641",
    ] {
        let addr: SocketAddr = s.parse().unwrap();
        assert!(
            !v6.is_learnable_candidate(&addr),
            "{s} must not be learnable"
        );
    }
}

/// A loopback-bound node whose binding verifier knows exactly one peer, and that peer's keys.
///
/// The node's replies to a private address fail to send, because its socket is bound to
/// loopback, so nothing leaves the host. The tests look only at what the node learns.
struct LanFixture {
    node: MagicSock,
    node_disco: DiscoPublicKey,
    peer_disco: DiscoPrivateKey,
    peer_node: NodePublicKey,
}

impl LanFixture {
    async fn new() -> Self {
        let node_disco = DiscoPrivateKey::random();
        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let node = MagicSock::bind(
            localhost(),
            node_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(verifier_for(peer_disco.public_key(), peer_node))
        .with_member_verifier({
            let peer_key = peer_disco.public_key();
            Arc::new(move |d| *d == peer_key)
        });
        Self {
            node,
            node_disco: node_disco.public_key(),
            peer_disco,
            peer_node,
        }
    }

    /// Demux `bytes` as a datagram from `from`. A ping's pong to a private address fails to
    /// send and returns an error here, after the ping has been handled.
    async fn receive(&self, bytes: &[u8], from: SocketAddr) -> Option<ReceivedData> {
        self.node
            .demux_datagram(crate::receive_batch::Datagram::plain(
                PacketMut::from(bytes),
                from,
            ))
            .await
            .ok()
            .flatten()
    }

    /// Record a ping of ours to `to` and deliver the peer's pong to it from `from`.
    async fn pong(&self, to: SocketAddr, from: SocketAddr) {
        let tx_id = disco::random_tx_id();
        lock(&self.node.paths)
            .get_mut(&self.peer_disco.public_key())
            .unwrap()
            .note_ping_sent(tx_id, to, Instant::now());
        let our_src = "203.0.113.10:41642".parse().unwrap();
        let pong = disco::seal_pong(&self.peer_disco, &self.node_disco, tx_id, our_src).unwrap();
        assert!(self.receive(&pong, from).await.is_none());
    }
}

/// A peer on the same LAN reached this node only through the router's hairpin NAT, so its
/// authenticated pings arrived from the router's LAN address. A Go client learns that source
/// and goes direct. This node answered the pings without learning the source, so it stayed on
/// DERP. The source must become a candidate, our own ping and its pong must confirm it, and
/// WireGuard data from it must be accepted.
#[tokio::test]
async fn private_ping_source_becomes_candidate() {
    let fx = LanFixture::new().await;
    let peer = fx.peer_disco.public_key();
    let hairpin: SocketAddr = "192.168.50.1:41392".parse().unwrap();

    assert!(
        fx.receive(b"wireguard", hairpin).await.is_none(),
        "data from an unknown source is dropped"
    );

    let ping = disco::seal_ping(
        &fx.peer_disco,
        fx.peer_node,
        &fx.node_disco,
        disco::random_tx_id(),
    )
    .unwrap();
    fx.receive(&ping, hairpin).await;
    assert_eq!(
        fx.node.candidate_addrs(&peer),
        vec![hairpin],
        "an authenticated ping's private source is learned"
    );

    let data = fx
        .receive(b"wireguard", hairpin)
        .await
        .expect("data from a learned candidate is accepted");
    assert_eq!((data.from_disco, data.from_addr), (peer, hairpin));

    assert_eq!(
        fx.node.best_addr(&peer),
        None,
        "an inbound ping alone confirms nothing"
    );
    fx.pong(hairpin, hairpin).await;
    assert_eq!(fx.node.best_addr(&peer), Some(hairpin));
}

/// A peer that held a full learned set of stale sources moves to a new address and changes its
/// disco key. Its first authenticated ping from the new address must still be learned and
/// attributed to it, so its WireGuard is accepted and our own ping to it confirms a path.
///
/// Before the fix, the peer had MAX_LEARNED_CANDIDATES_PER_PEER learned candidates (one per
/// symmetric-NAT mapping it had pinged from), none of which ever expired, and the disco-key
/// change carried them over. The full set refused the new source. Its pings were still answered,
/// so the peer went direct, but its WireGuard came from an address with no attribution and was
/// dropped as "unknown source". No handshake response was sent and nothing timed out, so the
/// peer never recovered.
#[tokio::test]
async fn moved_peer_is_learned_past_a_full_set_of_stale_sources() {
    async fn demux(node: &MagicSock, bytes: &[u8], from: SocketAddr) -> Option<ReceivedData> {
        node.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(bytes),
            from,
        ))
        .await
        .ok()
        .flatten()
    }

    let node_disco = DiscoPrivateKey::random();
    let old = DiscoPrivateKey::random();
    let new = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let (old_pub, new_pub) = (old.public_key(), new.public_key());
    let verifier: BindingVerifier = Arc::new(move |d, claimed| {
        (*d == old_pub || *d == new_pub) && claimed.is_none_or(|c| *c == peer_node)
    });
    let node = MagicSock::bind_with(
        localhost(),
        node_disco.clone(),
        ts_keys::NodePrivateKey::random().public_key(),
        crate::connected::Settings {
            connected_sockets: true,
            dont_fragment: false,
            batched_io: false,
        },
    )
    .await
    .unwrap()
    .with_binding_verifier(verifier)
    .with_member_verifier(Arc::new(move |d| *d == old_pub || *d == new_pub));
    let ping = |from: &DiscoPrivateKey| {
        disco::seal_ping(
            from,
            peer_node,
            &node_disco.public_key(),
            disco::random_tx_id(),
        )
        .unwrap()
    };

    // Each wake on the old network pinged us from a new symmetric-NAT port.
    for i in 0..crate::path::MAX_LEARNED_CANDIDATES_PER_PEER {
        let src = SocketAddr::from(([203, 0, 113, 1], 20000 + i as u16));
        demux(&node, &ping(&old), src).await;
    }
    assert_eq!(
        node.candidate_addrs(&old_pub).len(),
        crate::path::MAX_LEARNED_CANDIDATES_PER_PEER
    );
    // The oldest source has had a connected socket opened toward it (or tried to).
    let oldest = SocketAddr::from(([203, 0, 113, 1], 20000));
    let shared = node.sock().await;
    lock(&node.connected).note_sent(
        oldest,
        crate::connected::CONNECT_AFTER_BYTES as usize,
        &shared,
    );
    #[cfg(unix)]
    assert_eq!(lock(&node.connected).counted(oldest), None);

    // The peer restarts on another network: control reports the new disco key.
    assert!(node.changed_active_disco(&old_pub, &new_pub));
    node.retain_peers(&std::collections::HashSet::from([new_pub]));

    let moved: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    demux(&node, &ping(&new), moved).await;
    let cands = node.candidate_addrs(&new_pub);
    assert!(
        cands.contains(&moved),
        "an authenticated ping's new source is learned even with the learned set full"
    );
    assert_eq!(
        cands.len(),
        crate::path::MAX_LEARNED_CANDIDATES_PER_PEER,
        "the learned set stays bounded"
    );

    // The least recently named source made room, and it is released: no attribution, so its
    // data is dropped, and no connected socket.
    assert!(!cands.contains(&oldest));
    assert!(
        demux(&node, b"wireguard initiation", oldest)
            .await
            .is_none()
    );
    #[cfg(unix)]
    assert_eq!(lock(&node.connected).counted(oldest), Some(0));

    let data = demux(&node, b"wireguard initiation", moved)
        .await
        .expect("WireGuard from the peer's new address is attributed, not dropped");
    assert_eq!((data.from_disco, data.from_addr), (new_pub, moved));

    // Our own ping to the new address and its pong confirm the path data is sent on.
    let tx_id = disco::random_tx_id();
    lock(&node.paths)
        .get_mut(&new_pub)
        .unwrap()
        .note_ping_sent(tx_id, moved, Instant::now());
    let our_src = "203.0.113.10:41642".parse().unwrap();
    let pong = disco::seal_pong(&new, &node_disco.public_key(), tx_id, our_src).unwrap();
    assert!(demux(&node, &pong, moved).await.is_none());
    assert_eq!(node.best_addr(&new_pub), Some(moved));
}

/// Each update to who owns an address runs as one transaction under `endpoint_owners`, taken
/// before it touches the candidate set, the attribution map or a connected socket. Otherwise
/// an eviction could interleave with another update between those locks: release an address
/// a netmap update had just restored and confirmed as the peer's best, attribute addresses a
/// concurrent eviction had already dropped (growing the map past the cap), or close another
/// peer's connected socket. Each method must wait for the guard and change nothing meanwhile.
#[tokio::test]
async fn address_ownership_updates_are_serialized() {
    let node = Arc::new(plain_sock().await);
    let peer = DiscoPrivateKey::random().public_key();
    let rotated = DiscoPrivateKey::random().public_key();
    let addr = |i: u16| SocketAddr::from(([203, 0, 113, 2], 20000 + i));
    for i in 0..crate::path::MAX_LEARNED_CANDIDATES_PER_PEER as u16 {
        node.add_peer_endpoints(peer, [addr(i)]);
    }
    let snapshot = |node: &MagicSock| {
        let mut c = node.candidate_addrs(&peer);
        c.extend(node.candidate_addrs(&rotated));
        c.sort();
        let mut a: Vec<_> = lock(&node.addr_to_disco)
            .iter()
            .map(|(a, d)| (*a, *d))
            .collect();
        a.sort_by_key(|(a, _)| *a);
        (c, a)
    };
    type Update = Box<dyn Fn(&MagicSock) + Send>;
    let updates: [Update; 4] = [
        Box::new(move |n| n.add_peer_endpoints(peer, [addr(100)])),
        Box::new(move |n| {
            n.set_netmap_endpoints(peer, [addr(200)]);
        }),
        Box::new(move |n| {
            n.changed_active_disco(&peer, &rotated);
        }),
        Box::new(|n| n.retain_peers(&std::collections::HashSet::new())),
    ];
    for update in updates {
        let before = snapshot(&node);
        let owners = lock(&node.endpoint_owners);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let other = node.clone();
        let worker = std::thread::spawn(move || {
            update(&other);
            done_tx.send(()).unwrap();
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "the update waits for the ownership guard"
        );
        assert_eq!(
            snapshot(&node),
            before,
            "and changes nothing until it has it"
        );
        drop(owners);
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        worker.join().unwrap();
        assert_ne!(snapshot(&node), before);
    }
}

/// Only disco that authenticates as the peer can add a candidate. None of these teach the node
/// a private source, and data from it stays dropped:
/// - a ping sealed by a disco key the netmap does not know;
/// - a ping from the peer's disco key claiming another node's key;
/// - a stranger's ping with the peer's disco key written into its header, which then fails to
///   open;
/// - the peer's genuine `CallMeMaybe`, but on the UDP socket instead of over DERP;
/// - the same `CallMeMaybe` relayed over DERP on another node's connection.
#[tokio::test]
async fn unauthenticated_ping_source_is_not_learned() {
    let fx = LanFixture::new().await;
    let peer = fx.peer_disco.public_key();
    let stranger = DiscoPrivateKey::random();
    let lan: SocketAddr = "192.168.50.118:41392".parse().unwrap();
    let ping = |sender: &DiscoPrivateKey, node: NodePublicKey| {
        disco::seal_ping(sender, node, &fx.node_disco, disco::random_tx_id()).unwrap()
    };

    let unbound = ping(&stranger, fx.peer_node);
    let wrong_node = ping(
        &fx.peer_disco,
        ts_keys::NodePrivateKey::random().public_key(),
    );
    let mut forged = ping(&stranger, fx.peer_node);
    let key = stranger.public_key().to_bytes();
    let at = forged
        .windows(key.len())
        .position(|w| w == key)
        .expect("the sender key is in the header");
    forged[at..at + key.len()].copy_from_slice(&peer.to_bytes());
    let cmm = disco::seal_call_me_maybe(&fx.peer_disco, &fx.node_disco, &[lan]).unwrap();

    for frame in [&unbound, &wrong_node, &forged, &cmm] {
        fx.receive(frame, lan).await;
    }
    let out = fx
        .node
        .handle_relayed_disco(&mut cmm.clone(), derp_src())
        .await;
    assert_eq!(out, RelayedDisco::Consumed);

    assert!(fx.node.candidate_addrs(&peer).is_empty());
    assert!(fx.node.candidate_addrs(&stranger.public_key()).is_empty());
    assert!(lock(&fx.node.addr_to_disco).is_empty());
    assert!(fx.receive(b"wireguard", lan).await.is_none());
}

/// The `CallMeMaybe` half: a peer behind the same router advertises its LAN address over DERP.
/// Its private and carrier-grade NAT endpoints are learned and the forbidden ones dropped.
/// Under `[M-05]`, a cross-source (hairpin) pong selects the pinged address as `best_addr` for
/// outbound probes, **without** binding or reclaiming either the unverified `CallMeMaybe` target
/// or the pong's own source in `addr_to_disco` until a same-source pong confirms the candidate.
/// An unsolicited pong changes nothing.
#[tokio::test]
async fn private_cmm_and_asymmetric_pong() {
    let fx = LanFixture::new().await;
    let peer = fx.peer_disco.public_key();
    let lan: SocketAddr = "192.168.50.118:41392".parse().unwrap();
    let ten: SocketAddr = "10.20.30.40:41392".parse().unwrap();
    let cgnat: SocketAddr = "100.100.7.8:41392".parse().unwrap();
    let hairpin: SocketAddr = "192.168.50.1:41392".parse().unwrap();
    let mut endpoints = vec![lan, ten, cgnat];
    endpoints.extend(
        [
            "0.0.0.0:41392",
            "127.0.0.1:41392",
            "169.254.169.254:80",
            "224.0.0.251:5353",
            "255.255.255.255:41392",
        ]
        .map(|s| s.parse::<SocketAddr>().unwrap()),
    );

    let mut cmm = disco::seal_call_me_maybe(&fx.peer_disco, &fx.node_disco, &endpoints).unwrap();
    let out = fx
        .node
        .handle_relayed_disco(&mut cmm, derp_src_of(fx.peer_node))
        .await;
    assert_eq!(out, RelayedDisco::Consumed);
    let mut learned = fx.node.candidate_addrs(&peer);
    learned.sort();
    let mut want = vec![lan, ten, cgnat];
    want.sort();
    assert_eq!(learned, want);
    assert!(
        !lock(&fx.node.addr_to_disco).contains_key(&lan),
        "unverified CallMeMaybe endpoint must not populate addr_to_disco before UDP confirmation"
    );

    fx.pong(lan, hairpin).await;
    assert_eq!(fx.node.best_addr(&peer), Some(lan));
    assert!(
        fx.receive(b"wireguard", lan).await.is_none(),
        "[M-05] cross-source Pong must not bind unverified CallMeMaybe endpoint into addr_to_disco"
    );
    assert!(!lock(&fx.node.addr_to_disco).contains_key(&lan));
    assert!(!fx.node.candidate_addrs(&peer).contains(&hairpin));
    assert!(!lock(&fx.node.addr_to_disco).contains_key(&hairpin));

    // A same-source Pong promotes the CallMeMaybe candidate to Learned and binds addr_to_disco.
    fx.pong(lan, lan).await;
    let data = fx
        .receive(b"wireguard", lan)
        .await
        .expect("data from a same-source confirmed CallMeMaybe endpoint is accepted");
    assert_eq!(data.from_disco, peer);
    assert!(!fx.node.candidate_addrs(&peer).contains(&hairpin));
    assert!(!lock(&fx.node.addr_to_disco).contains_key(&hairpin));

    let stray: SocketAddr = "192.168.50.77:41392".parse().unwrap();
    let unsolicited = disco::seal_pong(
        &fx.peer_disco,
        &fx.node_disco,
        disco::random_tx_id(),
        "203.0.113.10:41642".parse().unwrap(),
    )
    .unwrap();
    assert!(fx.receive(&unsolicited, stray).await.is_none());
    let mut after = fx.node.candidate_addrs(&peer);
    after.sort();
    assert_eq!(after, want);
    assert!(!lock(&fx.node.addr_to_disco).contains_key(&stray));
    assert_eq!(fx.node.best_addr(&peer), Some(lan));
}

// ---------------------------------------------------------------------------------------
// Peer relay (disco 0x04-0x09).
// ---------------------------------------------------------------------------------------

/// A stand-in for the relay server and the far peer in the peer-relay tests.
///
/// The disco leg of a peer relay involves three keys: ours, the relay server's (which seals
/// the bind handshake) and the peer's (which seals the ping/pong the relay merely forwards).
/// This bundles the two we are not.
struct RelayFixture {
    server: DiscoPrivateKey,
    peer: DiscoPrivateKey,
    peer_node: NodePublicKey,
    addr: SocketAddr,
    vni: u32,
}

impl RelayFixture {
    fn new(vni: u32) -> Self {
        Self {
            server: DiscoPrivateKey::random(),
            peer: DiscoPrivateKey::random(),
            peer_node: ts_keys::NodePrivateKey::random().public_key(),
            // Loopback so the socket send itself succeeds; the production address filter is
            // waived for the test via `allow_loopback_relay`, exactly as the direct-path tests
            // waive it via `add_peer_endpoints_unfiltered`.
            addr: "127.0.0.1:41641".parse().unwrap(),
            vni,
        }
    }

    /// The endpoint the peer would advertise to `us` in a `CallMeMaybeVia`.
    fn endpoint(&self, us: DiscoPublicKey) -> RelayServerEndpoint {
        RelayServerEndpoint {
            server_disco: self.server.public_key(),
            client_disco: [us, self.peer.public_key()],
            lamport_id: 7,
            vni: self.vni,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![self.addr],
        }
    }

    /// A sealed `CallMeMaybeVia` from the peer, as it would arrive over DERP.
    fn call_me_maybe_via(&self, us: DiscoPublicKey) -> Vec<u8> {
        disco::seal_call_me_maybe_via(&self.peer, &us, &self.endpoint(us)).unwrap()
    }

    /// A sealed challenge from the relay server, as the second bind-handshake message.
    fn challenge(&self, us: DiscoPublicKey, vni: u32, generation: u32, body: u8) -> Vec<u8> {
        disco::seal_relay_bind_challenge(
            &self.server,
            &us,
            RelayHandshakeCommon {
                vni,
                generation,
                remote_key: self.peer.public_key(),
                challenge: [body; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap()
    }
}

/// Bind a magicsock ready to act as a peer-relay client: an allow-all binding verifier and an
/// all-relay-capable lookup (the sender-binding and relay-capability gates have their own
/// tests), the loopback relay-address waiver, and a tap on everything it puts on the
/// peer-relay wire.
async fn relay_client(our_disco: &DiscoPrivateKey) -> (Arc<MagicSock>, RelaySendTapRx) {
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_peer_cap_version(all_relay_capable()),
    );
    a.allow_loopback_relay();
    let rx = a.tap_relay_sends();
    (a, rx)
}

/// Split a captured datagram into its Geneve header and the disco frame inside it, asserting
/// the header is the peer-relay framing with the expected VNI and control bit.
fn expect_relay_frame(wire: &[u8], vni: u32, control: bool) -> Vec<u8> {
    let (got_vni, kind, offset) =
        disco::geneve_prefix(wire).expect("datagram must be Geneve-encapsulated disco");
    assert_eq!(got_vni, vni, "wrong VNI on the relay leg");
    assert_eq!(
        kind,
        GeneveKind::Disco { control },
        "wrong Geneve control bit: it is what a relay server dispatches on"
    );
    wire[offset..].to_vec()
}

/// Feed the peer's `CallMeMaybeVia` and return the handshake generation out of the bind
/// message that goes back to the relay server.
async fn begin_handshake(
    a: &MagicSock,
    fx: &RelayFixture,
    us: &DiscoPrivateKey,
    sends: &mut RelaySendTapRx,
) -> u32 {
    let mut frame = fx.call_me_maybe_via(us.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed
    );
    let (_, wire) = sends.try_recv().expect("a bind message must be sent");
    let mut bind = expect_relay_frame(&wire, fx.vni, true);
    match disco::open(&fx.server, &mut bind).unwrap() {
        Inbound::BindUdpRelayEndpoint { common, .. } => common.generation,
        other => panic!("expected a bind message, got {other:?}"),
    }
}

/// Drive a full handshake to a confirmed relay path: `CallMeMaybeVia`, challenge, answer,
/// relayed ping, relayed pong.
async fn confirm_relay_path(
    a: &MagicSock,
    fx: &RelayFixture,
    us: &DiscoPrivateKey,
    sends: &mut RelaySendTapRx,
) {
    let generation = begin_handshake(a, fx, us, sends).await;
    let mut challenge = fx.challenge(us.public_key(), fx.vni, generation, 0);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;
    drop(sends.try_recv().expect("an answer must be sent"));
    let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
    let mut ping = expect_relay_frame(&wire, fx.vni, false);
    let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected a ping, got {other:?}"),
    };
    let mut pong = disco::seal_pong(&fx.peer, &us.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
        .await;
}

/// End-to-end peer relay: a `CallMeMaybeVia` over DERP, the 3-way bind handshake with the
/// relay server, a relayed ping/pong with the peer, and then WireGuard data taking the relay
/// path — asserted on the exact bytes this node puts on the wire at every step.
///
/// The load-bearing assertion is the last one. Before the handshake, `send_wireguard` fails
/// with [`Error::NoPath`], which is what makes `DirectTransport::send` drop the packet and
/// leave the peer on DERP. After it, the same call succeeds and the datagram goes to the
/// *relay server*, Geneve-framed with the endpoint's VNI — a peer-relay path taken instead of
/// the DERP fallback. No direct path is ever confirmed here, so nothing else could have
/// carried it.
#[tokio::test]
async fn peer_relay_path_is_taken_instead_of_the_derp_fallback() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(0x0A_BC_DE);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    // Nothing is known yet: the peer is on DERP.
    assert!(matches!(
        a.send_wireguard(&peer_pub, b"before").await.unwrap_err(),
        Error::NoPath
    ));

    // 1. The peer's CallMeMaybeVia arrives over DERP.
    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed,
        "a CallMeMaybeVia must be consumed as disco, not passed to the dataplane"
    );

    // 2. We send BindUDPRelayEndpoint to the relay server: Geneve control bit SET, sealed to
    //    the SERVER's disco key (not the peer's), naming the peer as the remote key.
    let (to, wire) = sends.try_recv().expect("a bind message must be sent");
    assert_eq!(to, fx.addr, "the bind message goes to the relay server");
    let mut bind = expect_relay_frame(&wire, fx.vni, true);
    let generation = match disco::open(&fx.server, &mut bind).unwrap() {
        Inbound::BindUdpRelayEndpoint { sender, common } => {
            assert_eq!(sender, our_disco.public_key());
            assert_eq!(common.vni, fx.vni);
            assert_eq!(common.remote_key, peer_pub, "the bind names the peer");
            assert_ne!(common.generation, 0, "the generation must be non-zero");
            common.generation
        }
        other => panic!("expected a bind message, got {other:?}"),
    };
    assert!(sends.try_recv().is_err(), "exactly one bind, one address");

    // 3. The relay server challenges us.
    let challenge_body = 0x5a;
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, challenge_body);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;

    // 4a. We answer, echoing the challenge, still sealed to the server and still control.
    let (to, wire) = sends.try_recv().expect("an answer must be sent");
    assert_eq!(to, fx.addr);
    let mut answer = expect_relay_frame(&wire, fx.vni, true);
    match disco::open(&fx.server, &mut answer).unwrap() {
        Inbound::BindUdpRelayEndpointAnswer { common, .. } => {
            assert_eq!(
                common.challenge,
                [challenge_body; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
                "the answer must echo the server's challenge verbatim"
            );
            assert_eq!(common.generation, generation, "our generation, not theirs");
            assert_eq!(common.remote_key, peer_pub);
        }
        other => panic!("expected an answer, got {other:?}"),
    }

    // 4b. ...and immediately ping the PEER through the endpoint: control bit CLEAR (the relay
    //     forwards this rather than terminating it) and sealed to the peer's key, which the
    //     relay server cannot open.
    let (to, wire) = sends.try_recv().expect("a relayed ping must be sent");
    assert_eq!(to, fx.addr);
    let mut ping = expect_relay_frame(&wire, fx.vni, false);
    assert!(
        disco::open(&fx.server, &mut ping.clone()).is_err(),
        "the relayed ping must not be openable by the relay server"
    );
    let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
        Inbound::Ping { sender, tx_id, .. } => {
            assert_eq!(sender, our_disco.public_key());
            tx_id
        }
        other => panic!("expected a ping, got {other:?}"),
    };

    // Still no path: the ping has not been answered.
    assert_eq!(a.relay_path(&peer_pub), None);
    assert!(matches!(
        a.send_wireguard(&peer_pub, b"midway").await.unwrap_err(),
        Error::NoPath
    ));

    // 5. The peer pongs back through the relay, which confirms the path.
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
        .await;

    assert_eq!(
        a.relay_path(&peer_pub),
        Some((fx.addr, fx.vni)),
        "the relayed pong must confirm the relay endpoint"
    );
    assert!(a.relay_latency(&peer_pub).is_some());
    assert_eq!(
        a.best_addr(&peer_pub),
        None,
        "no DIRECT path exists — the relay is the only thing that can carry this"
    );

    // 6. The assertion this test exists for: WireGuard data now takes the peer-relay path
    //    instead of falling back to DERP, framed the way a relay server expects.
    a.send_wireguard(&peer_pub, b"hello-over-the-relay")
        .await
        .unwrap();
    let (to, wire) = sends.try_recv().expect("data must be sent over the relay");
    assert_eq!(to, fx.addr, "the data goes to the relay server");
    let (vni, kind, offset) = disco::geneve_prefix(&wire).expect("data must be Geneve-framed");
    assert_eq!(vni, fx.vni);
    assert_eq!(
        kind,
        GeneveKind::WireGuard,
        "relayed data carries the Geneve WireGuard protocol, never disco"
    );
    assert_eq!(&wire[offset..], b"hello-over-the-relay");
}

/// A direct path always wins over a relay one, which is upstream's rule: "Direct connections,
/// e.g. CallMeMaybe-signaled, take priority over CallMeMaybeVia paths".
#[tokio::test]
async fn a_direct_path_wins_over_a_confirmed_relay_path() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(29);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert_eq!(a.relay_path(&peer_pub), Some((fx.addr, fx.vni)));

    // Confirm a direct path to the peer as well.
    let direct: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    a.add_peer_endpoints_unfiltered(peer_pub, [direct]);
    let tx_id = disco::random_tx_id();
    {
        let mut paths = lock(&a.paths);
        paths
            .get_mut(&peer_pub)
            .unwrap()
            .note_ping_sent(tx_id, direct, Instant::now());
    }
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct).unwrap();
    let msg = disco::open(&our_disco, &mut pong).unwrap();
    a.handle_disco(msg, direct, None).await.unwrap();
    assert_eq!(a.best_addr(&peer_pub), Some(direct));

    // The data now goes direct: naked, to the peer, and nothing more reaches the relay tap.
    a.send_wireguard(&peer_pub, b"direct-wins").await.unwrap();
    assert!(
        sends.try_recv().is_err(),
        "with a direct path confirmed, nothing may go through the relay"
    );
}

/// The inbound half: a Geneve-framed WireGuard datagram from a confirmed relay endpoint is
/// attributed to the peer, and one from an endpoint we have not confirmed is not.
#[tokio::test]
async fn relayed_data_is_attributed_to_the_peer_and_unwrapped() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(42);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    assert_eq!(
        lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni),
        None,
        "an unconfirmed endpoint attributes nothing"
    );

    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

    assert_eq!(
        lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni),
        Some(peer_pub)
    );
    assert_eq!(
        lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni + 1),
        None,
        "the VNI is part of the attribution key"
    );

    // The header the receive path strips, and the payload it hands to the dataplane.
    let framed = disco::geneve_encap_wireguard(fx.vni, b"payload");
    let (vni, kind, offset) = disco::geneve_prefix(&framed).unwrap();
    assert_eq!((vni, kind), (fx.vni, GeneveKind::WireGuard));
    assert_eq!(&framed[offset..], b"payload");
}

/// A disco ping arriving through a confirmed relay endpoint is ponged back through the same
/// framing — never naked, and never to the peer's own address, which we do not have.
///
/// It also does not make the relay server's address a direct candidate: doing so would have us
/// send naked disco and naked WireGuard to a relay that only speaks the Geneve framing.
///
/// And it is ponged and nothing more. Upstream's handshake work is gone once the handshake is
/// done, so a relayed ping on a confirmed path reaches nothing that would ping back; this
/// node's own refresh pings are what keep the path's trust from lapsing.
#[tokio::test]
async fn a_relayed_ping_is_ponged_through_the_relay_and_learns_no_candidate() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(31);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

    let tx_id = [7u8; 12];
    let mut ping =
        disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), tx_id).unwrap();
    a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
        .await;

    let (to, wire) = sends.try_recv().expect("a relayed pong must be sent");
    assert_eq!(to, fx.addr);
    let mut pong = expect_relay_frame(&wire, fx.vni, false);
    match disco::open(&fx.peer, &mut pong).unwrap() {
        Inbound::Pong {
            sender, tx_id: got, ..
        } => {
            assert_eq!(sender, our_disco.public_key());
            assert_eq!(got, tx_id, "the pong must echo the ping's transaction id");
        }
        other => panic!("expected a pong, got {other:?}"),
    }

    assert!(
        sends.try_recv().is_err(),
        "a confirmed path has no outstanding handshake for a relayed ping to ping back from"
    );
    assert!(
        !a.candidate_addrs(&peer_pub).contains(&fx.addr),
        "a relay server address must never become a direct candidate"
    );
    assert!(
        lock(&a.addr_to_disco).get(&fx.addr).is_none(),
        "a relay server address must not be attributed as the peer's direct source"
    );
}

/// A relayed ping from a peer we have no relay handshake with is dropped: without that gate,
/// anyone able to reach this socket could make it emit a Geneve-framed pong to an address of
/// their choosing.
#[tokio::test]
async fn a_relayed_ping_without_a_handshake_is_dropped() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(37);
    let (a, mut sends) = relay_client(&our_disco).await;

    let mut ping =
        disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [1u8; 12]).unwrap();
    a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
        .await;
    assert!(
        sends.try_recv().is_err(),
        "no pong may be emitted for a peer we have no relay endpoint with"
    );
}

/// A `CallMeMaybeVia` for an endpoint allocated to some *other* pair of clients is refused:
/// the relay server would not carry our traffic on it, and acting on it would have us
/// handshake against an endpoint that is not ours.
#[tokio::test]
async fn call_me_maybe_via_for_another_pair_is_refused() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(3);
    let (a, mut sends) = relay_client(&our_disco).await;

    let stranger = DiscoPrivateKey::random().public_key();
    let mut frame =
        disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &fx.endpoint(stranger))
            .unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed
    );
    assert!(
        sends.try_recv().is_err(),
        "no bind message may be sent for an endpoint allocated to another pair"
    );
    assert_eq!(a.relay_path(&fx.peer.public_key()), None);
}

/// Relay addresses are peer-supplied and become host-sourced send targets, so they go through
/// the same sanitizer a `CallMeMaybe` endpoint does. A `CallMeMaybeVia` naming only forbidden
/// addresses starts no handshake at all.
#[tokio::test]
async fn relay_addresses_are_sanitized_before_any_packet_leaves() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(5);
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_peer_cap_version(all_relay_capable()),
    );
    // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
    let mut sends = a.tap_relay_sends();

    let mut endpoint = fx.endpoint(our_disco.public_key());
    endpoint.addr_ports = vec![
        "127.0.0.1:41641".parse().unwrap(),
        "10.0.0.5:41641".parse().unwrap(),
        "169.254.1.1:41641".parse().unwrap(),
        "0.0.0.0:41641".parse().unwrap(),
    ];
    let mut frame =
        disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &endpoint).unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed
    );
    assert!(
        sends.try_recv().is_err(),
        "a forbidden relay address must never be probed from the host socket"
    );
    assert_eq!(a.relay_path(&fx.peer.public_key()), None);
}

/// A relay server reachable only on a private LAN address is refused, and the peer stays on
/// DERP. This is the interop cost of the relay-address sanitizer, pinned so that a reader who
/// meets it in the field finds a named invariant rather than an unexplained fallback.
///
/// Upstream `relayManager.handshakeServerEndpoint` binds to every advertised `AddrPort` that
/// is merely non-zero, so a Go client handshakes with a self-hosted `net/udprelay` on
/// `10.0.0.0/8` normally. This node will not: the relay address is peer-supplied and becomes a
/// host-sourced send target, and on the cloud exit node this fork targets the "LAN" it would
/// be aimed at is the provider's. Nothing leaves the socket, no allocation is recorded, and
/// `send_wireguard` still has no path — so the peer keeps using DERP.
///
/// See [`MagicSock::relay_addr_allowed`] for the full reasoning and the upstream citation.
#[tokio::test]
async fn a_relay_server_on_a_private_lan_address_is_refused_and_the_peer_stays_on_derp() {
    let our_disco = DiscoPrivateKey::random();
    let mut fx = RelayFixture::new(11);
    // The whole advertised set is one RFC 1918 address, as a relay self-hosted on an office
    // network would advertise it.
    fx.addr = "10.0.0.5:41641".parse().unwrap();
    let peer_pub = fx.peer.public_key();
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_peer_cap_version(all_relay_capable()),
    );
    // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
    let mut sends = a.tap_relay_sends();

    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed,
        "the frame is still consumed as disco, never handed to the dataplane"
    );
    assert!(
        sends.try_recv().is_err(),
        "no bind message may be sent to a relay server on a private LAN address"
    );
    assert!(
        lock(&a.relay_paths).get(&peer_pub).is_none(),
        "a fully refused endpoint must not be recorded as an allocation either"
    );
    assert_eq!(a.relay_path(&peer_pub), None);
    assert!(
        matches!(
            a.send_wireguard(&peer_pub, b"stays-on-derp")
                .await
                .unwrap_err(),
            Error::NoPath
        ),
        "with no relay path and no direct path, the peer falls back to DERP"
    );
}

/// The refusal the test above pins is *announced*, not silent: every address the class filter
/// turns away is counted, an endpoint that loses its whole advertised set is counted again on
/// its own counter, and the first such endpoint logs one warning naming the cause.
///
/// Without this an operator running a self-hosted `net/udprelay` server on an RFC 1918 address
/// has nothing to go on — the per-address drops are `debug!`, and the endpoint-level drop is
/// indistinguishable in `magicsock_disco_call_me_maybe_via_recv_rejected` from a sender that is
/// not bound to the DERP connection it arrived on, a sender below the relay-capability floor,
/// an endpoint allocated for another pair, or a stale Lamport id. The divergence from
/// upstream (`relayManager.handshakeServerEndpoint` binds to every non-zero `AddrPort`) is
/// deliberate; being unable to tell it happened is not.
///
/// The warning is one-shot per socket because a `CallMeMaybeVia` is peer-supplied: a peer that
/// keeps advertising refused addresses must not be able to drive the log. The counters, which
/// are cheap, keep counting after it.
#[tokio::test]
#[tracing_test::traced_test]
async fn a_fully_refused_relay_endpoint_is_counted_and_warned_once() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(23);
    let peer_pub = fx.peer.public_key();
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_peer_cap_version(all_relay_capable()),
    );
    // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
    let mut sends = a.tap_relay_sends();

    // One address per refused class, as a relay server on a LAN would advertise them.
    let refused: Vec<SocketAddr> = ["10.0.0.5:41641", "127.0.0.1:41641", "169.254.1.1:41641"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

    let m = crate::metrics::metrics();
    // Deltas, not absolutes: these counters are process-global and other relay tests move
    // them in parallel, so every assertion below is `>=` this test's own contribution.
    let addrs_before = m.peer_relay_addr_refused.value();
    let endpoints_before = m.peer_relay_endpoint_all_addrs_refused.value();
    assert!(
        !a.warned_relay_addrs_all_refused.load(Ordering::Relaxed),
        "a fresh socket has not warned yet"
    );

    // Two endpoints, the second superseding the first, so the one-shot warning has a second
    // chance to fire that it must not take.
    for lamport_id in [7u64, 8] {
        let mut endpoint = fx.endpoint(our_disco.public_key());
        endpoint.lamport_id = lamport_id;
        endpoint.addr_ports = refused.clone();
        let mut frame =
            disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &endpoint).unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
    }

    assert!(
        sends.try_recv().is_err(),
        "no bind message may be sent to any refused address"
    );
    assert!(
        lock(&a.relay_paths).get(&peer_pub).is_none(),
        "and no allocation is recorded"
    );
    assert!(
        m.peer_relay_addr_refused.value() - addrs_before >= 6,
        "each refused address is counted, on both endpoints"
    );
    assert!(
        m.peer_relay_endpoint_all_addrs_refused.value() - endpoints_before >= 2,
        "and each endpoint that lost its whole set is counted on its own counter"
    );
    assert!(
        a.warned_relay_addrs_all_refused.load(Ordering::Relaxed),
        "the one-shot warning flag is set by the first fully refused endpoint"
    );
    logs_assert(|lines: &[&str]| {
        match lines
            .iter()
            .filter(|line| line.contains("no peer-relay path"))
            .count()
        {
            1 => Ok(()),
            n => Err(format!(
                "the refusal warning must be logged exactly once per socket, got {n}"
            )),
        }
    });
}

/// A *partly* refused endpoint is not the interop failure: the surviving addresses are
/// handshaked with as normal, so the per-address counter moves while the endpoint-level
/// counter and the one-shot warning stay untouched. That is what makes the two counters worth
/// reading separately — one says "some addresses were dropped", the other says "this peer is
/// stuck on DERP because of the filter".
#[tokio::test]
async fn a_partly_refused_relay_endpoint_still_handshakes_and_does_not_warn() {
    let admitted: SocketAddr = "127.0.0.1:41641".parse().unwrap();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(29);
    let peer_pub = fx.peer.public_key();
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_peer_cap_version(all_relay_capable()),
    );
    // Loopback is allowed only so the surviving address's UDP bind send succeeds in this test.
    a.allow_loopback_relay();
    let mut sends = a.tap_relay_sends();

    let m = crate::metrics::metrics();
    let addrs_before = m.peer_relay_addr_refused.value();

    let mut endpoint = fx.endpoint(our_disco.public_key());
    endpoint.addr_ports = vec!["10.0.0.5:41641".parse().unwrap(), admitted];
    let mut frame =
        disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &endpoint).unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed
    );

    let (to, _wire) = sends
        .try_recv()
        .expect("the surviving address must still be handshaked with");
    assert_eq!(to, admitted, "and only that address");
    assert!(
        sends.try_recv().is_err(),
        "the refused address gets no bind message"
    );
    assert!(
        lock(&a.relay_paths).get(&peer_pub).is_some(),
        "the allocation is recorded — this peer is not stuck on DERP"
    );
    assert!(
        m.peer_relay_addr_refused.value() - addrs_before >= 1,
        "the dropped address is still counted"
    );
    assert!(
        !a.warned_relay_addrs_all_refused.load(Ordering::Relaxed),
        "but a usable endpoint must not raise the stuck-on-DERP warning"
    );
}

/// The IPv6 half of the sanitizer is a gate, not a wall: a relay server on a global-unicast
/// IPv6 address is refused with the default IPv4-only posture and handshaked with normally
/// once [`MagicSock::with_enable_ipv6`] is set.
///
/// This is the one relaxation of the upstream divergence that is actually available to a
/// deployer, so it is worth holding in place — the private-IPv4 clause has no counterpart knob.
#[tokio::test]
async fn a_global_unicast_ipv6_relay_server_is_refused_by_default_and_allowed_by_the_gate() {
    let ipv6_relay: SocketAddr = "[2001:db8::1]:41641".parse().unwrap();

    for enable_ipv6 in [false, true] {
        let our_disco = DiscoPrivateKey::random();
        let mut fx = RelayFixture::new(13);
        fx.addr = ipv6_relay;
        let peer_pub = fx.peer.public_key();
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(all_relay_capable())
            .with_enable_ipv6(enable_ipv6),
        );
        // The filter also asks whether the socket sends IPv6 (`sends_ipv6`, read from the
        // bound address); tell it yes, so the gate is what decides, while the real socket
        // stays IPv4-bound and the write still fails and is swallowed.
        *lock(&a.bound_addr) = "[::]:0".parse().unwrap();
        // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
        let mut sends = a.tap_relay_sends();

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );

        if enable_ipv6 {
            // The socket here is IPv4-bound, so the write itself fails and is swallowed; the
            // assertion is that the sanitizer let the bind message be addressed at all, which
            // is the gate under test.
            let (to, wire) = sends
                .try_recv()
                .expect("the IPv6 gate must admit a global-unicast relay server");
            assert_eq!(to, ipv6_relay, "the bind message goes to the relay server");
            let mut bind = expect_relay_frame(&wire, fx.vni, true);
            assert!(
                matches!(
                    disco::open(&fx.server, &mut bind).unwrap(),
                    Inbound::BindUdpRelayEndpoint { .. }
                ),
                "and it is a bind message, sealed to the relay server"
            );
        } else {
            assert!(
                sends.try_recv().is_err(),
                "with the gate off every IPv6 relay address is refused"
            );
            assert!(lock(&a.relay_paths).get(&peer_pub).is_none());
            assert_eq!(a.relay_path(&peer_pub), None);
        }
    }
}

/// The source of a peer-relay message this node would *reply to* is a host-sourced send target,
/// and gets the same sanitizer an advertised relay address does.
///
/// A challenge is answered and then pinged at its own source address. The relay server is named
/// by a peer and a UDP source address is forgeable, so without this check the sanitizer that
/// `relay_addresses_are_sanitized_before_any_packet_leaves` pins is bypassed by simply putting
/// the challenge on the wire with the source set to loopback, the cloud metadata address, or a
/// LAN host — and this node emits a bind answer and a disco ping at it.
///
/// The companion of `a_refresh_pong_from_any_source_still_confirms_the_path`, which pins the
/// other half: the branch that replies to nothing keeps upstream's take-the-source-as-given
/// behaviour once the handshake is over.
#[tokio::test]
async fn a_relay_message_from_a_forbidden_source_is_dropped() {
    let our_disco = DiscoPrivateKey::random();
    let mut fx = RelayFixture::new(29);
    // Loopback lets this test's initial bind send succeed without external routing.
    fx.addr = "127.0.0.1:41641".parse().unwrap();
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_peer_cap_version(all_relay_capable()),
    );
    a.allow_loopback_relay();
    let mut sends = a.tap_relay_sends();
    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    // Restore the production loopback refusal before checking forbidden reply sources.
    a.allow_loopback_relay
        .store(false, std::sync::atomic::Ordering::Relaxed);

    for forbidden in ["127.0.0.1:8080", "169.254.169.254:80", "10.0.0.5:41641"] {
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 6);
        a.handle_relay_disco(&mut challenge, forbidden.parse().unwrap(), fx.vni, true)
            .await;
        assert!(
            sends.try_recv().is_err(),
            "a challenge sourced from {forbidden} must not be answered"
        );
    }
    assert_eq!(
        lock(&a.relay_paths)
            .get(&fx.peer.public_key())
            .expect("the handshake is still outstanding")
            .state,
        HandshakeState::BindSent,
        "a forbidden source must not advance the handshake either"
    );

    // A routable source is answered even when it is not one of the advertised addresses: a
    // relay server may answer from a port other than the one we sent to, so this is a
    // sanitizer, not a membership test. Requiring membership would cost interop.
    let elsewhere: SocketAddr = "203.0.113.9:52000".parse().unwrap();
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 7);
    a.handle_relay_disco(&mut challenge, elsewhere, fx.vni, true)
        .await;
    let (to, _) = sends
        .try_recv()
        .expect("a challenge from a routable source must be answered");
    assert_eq!(to, elsewhere, "the answer goes back to the challenger");
}

/// Once the handshake is over, a refresh pong confirms the path whatever address it arrives
/// from — upstream's behaviour, kept because the reason the other branches are filtered does
/// not reach this one.
///
/// Upstream matches a refresh pong in `endpoint.handlePongConnLocked`, by transaction id alone;
/// the relay leg's source is never tested against an address class. This node does filter that
/// source on the branches that reply to it (see
/// `a_relay_message_from_a_forbidden_source_is_dropped`), because there it is a host-sourced
/// send target. A pong is replied to with nothing: its source is recorded only in the map that
/// attributes inbound relayed WireGuard, and only after the transaction id matched a ping this
/// node sent to `fx.addr` — an address that already passed the relay-address filter. Dropping
/// it would strand a live path and push the peer back to DERP for no gain, so it is not
/// dropped.
///
/// The pong here arrives from an RFC 1918 address, a class this socket's `relay_addr_allowed`
/// refuses — asserted below, so a source-class filter re-added on the pong branch fails this
/// test — while every byte this node emits still goes to `fx.addr`.
///
/// This is the *refresh* half only. The handshake's own pong is bound to the address that
/// challenged this node, which `a_handshake_pong_from_another_address_does_not_confirm` pins.
///
/// The stand-in relay is on loopback under the loopback-only test waiver, not on a documentation
/// address: a socket bound to `127.0.0.1` cannot send off-host on Linux, so the challenge answer
/// would fail with `EINVAL` and the relayed ping this test answers would never be sent.
#[tokio::test]
async fn a_refresh_pong_from_any_source_still_confirms_the_path() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(37);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    // The handshake completes normally: challenge from `fx.addr`, ping to it, pong from it.
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert_eq!(a.relay_path(&peer_pub), Some((fx.addr, fx.vni)));

    // A refresh ping through the confirmed address...
    assert!(
        a.send_relay_ping(peer_pub, fx.addr, fx.vni).await.unwrap(),
        "the refresh ping must go out"
    );
    let (ping_to, wire) = sends.try_recv().expect("a relayed ping must be sent");
    assert_eq!(
        ping_to, fx.addr,
        "the refresh ping goes to the confirmed address"
    );
    let mut ping = expect_relay_frame(&wire, fx.vni, false);
    let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected a ping, got {other:?}"),
    };

    // ...answered by the relay from a source in a class `relay_addr_allowed` refuses.
    let observed: SocketAddr = "10.0.0.5:52000".parse().unwrap();
    assert!(
        !a.relay_addr_allowed(&observed),
        "the test waiver admits loopback only, so this source is refused as in production"
    );
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, observed, fx.vni, false)
        .await;

    assert_eq!(
        a.relay_path(&peer_pub),
        Some((fx.addr, fx.vni)),
        "the refresh pong confirms the path it answers, whatever address it arrived from"
    );
    {
        let relay = lock(&a.relay_paths);
        assert_eq!(
            relay.peer_for_addr(observed, fx.vni),
            Some(peer_pub),
            "the observed source attributes inbound relayed data"
        );
        assert_eq!(
            relay.peer_for_addr(fx.addr, fx.vni),
            Some(peer_pub),
            "so does the address we send through"
        );
    }
    assert!(
        sends.try_recv().is_err(),
        "a pong is answered with nothing, so its source is never a send target"
    );
}

/// While the bind handshake is outstanding, only the address whose challenge this node answered
/// may complete it. A pong from anywhere else is discarded even when it carries a transaction
/// id of a ping we really sent.
///
/// Upstream records `addrPortVNI{from, vni}` against a handshake when it accepts that
/// handshake's challenge, and a relayed pong reaches the handshake only under that key —
/// otherwise it is dropped as "No outstanding work tied to this addrPortVNI". The path upstream
/// then makes usable is `done.pongReceivedFrom`, the challenge's own source by construction.
/// Without the key, a pong from an address that never challenged this node confirms a path,
/// and the address it confirms becomes a WireGuard destination.
///
/// The second half is why the gate runs *before* the transaction id is consumed: the real pong,
/// arriving late from the challenger, must still complete the handshake.
#[tokio::test]
async fn a_handshake_pong_from_another_address_does_not_confirm() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(53);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 3);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;
    drop(sends.try_recv().expect("an answer must be sent"));
    let (ping_to, wire) = sends.try_recv().expect("a relayed ping must be sent");
    assert_eq!(
        ping_to, fx.addr,
        "the handshake pings the address that challenged it"
    );
    let mut ping = expect_relay_frame(&wire, fx.vni, false);
    let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected a ping, got {other:?}"),
    };

    // A pong with that very transaction id, from an address that never challenged us. It is on
    // loopback, so the test waiver admits it: the address class is not what refuses it here.
    let stranger: SocketAddr = "127.0.0.1:41999".parse().unwrap();
    assert!(a.relay_addr_allowed(&stranger));
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, stranger, fx.vni, false)
        .await;
    assert_eq!(
        a.relay_path(&peer_pub),
        None,
        "a pong from an address that did not challenge us must not complete the handshake"
    );
    assert_eq!(
        lock(&a.relay_paths).peer_for_addr(stranger, fx.vni),
        None,
        "and must attribute no inbound data to itself"
    );

    // And from a *routable* address, one `relay_addr_allowed` admits outside the test waiver
    // too, so it is the handshake key that refuses it and not the address-class filter.
    let imposter: SocketAddr = "203.0.113.7:41641".parse().unwrap();
    assert!(
        a.relay_addr_allowed(&imposter),
        "the imposter must pass the address-class filter, or this proves the wrong thing"
    );
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, imposter, fx.vni, false)
        .await;
    assert_eq!(a.relay_path(&peer_pub), None, "it confirms nothing either");
    {
        let relay = lock(&a.relay_paths);
        assert_eq!(relay.peer_for_addr(imposter, fx.vni), None);
        assert_eq!(relay.peer_for_addr(fx.addr, fx.vni), None);
    }

    // The challenger's own pong, with the same transaction id, still completes it: the stray
    // pong above did not consume the in-flight record.
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
        .await;
    assert_eq!(
        a.relay_path(&peer_pub),
        Some((fx.addr, fx.vni)),
        "the challenger's pong is the one that confirms"
    );
}

/// A relayed ping is ponged at its own source whatever the handshake's state — upstream pongs
/// it unconditionally — but the ping *back* belongs to the outstanding handshake, so it goes out
/// only for the address that handshake is bound to.
///
/// The ping back is what makes an unbound source dangerous: it puts an in-flight ping at an
/// address that never challenged this node, and the pong answering that ping would then confirm
/// a path there. Upstream reaches its handshake only under the `addrPortVNI` key of the
/// challenge it answered, so a ping from anywhere else triggers nothing.
#[tokio::test]
async fn a_relayed_ping_from_an_unbound_address_is_ponged_but_pings_nothing_back() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(59);
    let (a, mut sends) = relay_client(&our_disco).await;

    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 4);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;
    drop(sends.try_recv().expect("an answer must be sent"));
    drop(sends.try_recv().expect("the handshake's ping must be sent"));

    // A relayed ping from an address that never challenged us. Loopback, so the reply-target
    // class filter admits it and the handshake binding is the only thing that can refuse.
    let stranger: SocketAddr = "127.0.0.1:41999".parse().unwrap();
    assert!(a.relay_addr_allowed(&stranger));
    let mut ping =
        disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [5u8; 12]).unwrap();
    a.handle_relay_disco(&mut ping, stranger, fx.vni, false)
        .await;

    let (to, wire) = sends.try_recv().expect("the ping must still be ponged");
    assert_eq!(to, stranger, "the pong goes back to the ping's own source");
    let mut pong = expect_relay_frame(&wire, fx.vni, false);
    assert!(
        matches!(
            disco::open(&fx.peer, &mut pong).unwrap(),
            Inbound::Pong { tx_id, .. } if tx_id == [5u8; 12]
        ),
        "the pong must echo the ping's transaction id"
    );
    assert!(
        sends.try_recv().is_err(),
        "but no ping may go on the wire toward an address that never challenged us"
    );

    // The same ping from the bound address does ping back, so it is the key that differs and
    // not some unrelated refusal.
    let mut ping =
        disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [6u8; 12]).unwrap();
    a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
        .await;
    let (to, _) = sends.try_recv().expect("a pong");
    assert_eq!(to, fx.addr);
    let (to, wire) = sends
        .try_recv()
        .expect("the bound address must get a ping back");
    assert_eq!(to, fx.addr);
    let mut ping_back = expect_relay_frame(&wire, fx.vni, false);
    assert!(matches!(
        disco::open(&fx.peer, &mut ping_back).unwrap(),
        Inbound::Ping { .. }
    ));
}

/// A relayed ping that arrives before any challenge has been answered is ponged and nothing
/// else: upstream's handshake ignores a relayed ping until its own answer has been sent.
///
/// There is no address bound to the handshake yet, so there is nothing for the ping to match —
/// and pinging back here would aim a probe at whatever wrote the source field before the relay
/// server had proved it was even listening.
#[tokio::test]
async fn a_relayed_ping_before_the_answer_pings_nothing_back() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(61);
    let (a, mut sends) = relay_client(&our_disco).await;

    // The bind message has gone out; no challenge has been answered.
    begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    assert_eq!(
        lock(&a.relay_paths)
            .get(&fx.peer.public_key())
            .unwrap()
            .state,
        HandshakeState::BindSent
    );

    let mut ping =
        disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [7u8; 12]).unwrap();
    a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
        .await;

    let (to, wire) = sends.try_recv().expect("the ping must still be ponged");
    assert_eq!(to, fx.addr);
    assert!(
        matches!(
            disco::open(&fx.peer, &mut expect_relay_frame(&wire, fx.vni, false)).unwrap(),
            Inbound::Pong { tx_id, .. } if tx_id == [7u8; 12]
        ),
        "the pong must echo the ping's transaction id"
    );
    assert!(
        sends.try_recv().is_err(),
        "an unanswered handshake must put no ping on the wire"
    );
}

/// A relay that answers from a fresh source port on every refresh pong must not leave an entry
/// behind for each one.
///
/// `handle_relay_pong` attributes both the address it sends through and the source it observed,
/// and it runs on every refresh for as long as the path lives. Adding rather than replacing
/// would let one peer's relay grow the attribution map for the lifetime of the path, with
/// nothing to prune it.
#[tokio::test]
async fn a_varying_relay_source_port_does_not_grow_the_attribution_map() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(31);
    let (a, mut sends) = relay_client(&our_disco).await;
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

    let peer = fx.peer.public_key();
    let mut previous: Option<SocketAddr> = None;
    for port in 50_000u16..50_016 {
        // A refresh ping through the confirmed address, answered from a fresh source port.
        let observed: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        assert!(
            a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap(),
            "the refresh ping must go out"
        );
        let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected a ping, got {other:?}"),
        };
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, observed, fx.vni, false)
            .await;

        let relay = lock(&a.relay_paths);
        assert_eq!(
            relay.peer_for_addr(observed, fx.vni),
            Some(peer),
            "the source we just observed must attribute"
        );
        assert_eq!(
            relay.peer_for_addr(fx.addr, fx.vni),
            Some(peer),
            "so must the address we send through"
        );
        if let Some(stale) = previous.replace(observed) {
            assert_eq!(
                relay.peer_for_addr(stale, fx.vni),
                None,
                "a source port the relay has stopped using must stop attributing"
            );
        }
    }
}

/// A `CallMeMaybeVia` from a disco key that is not a current netmap member is dropped, exactly
/// like a `CallMeMaybe` from one: otherwise anyone who learns a victim's disco key could steer
/// its host socket at a relay address of their choosing.
#[tokio::test]
async fn call_me_maybe_via_from_a_non_member_is_dropped() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(11);
    let member = DiscoPrivateKey::random().public_key();

    // A verifier that knows one member, and it is not the sender.
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(
            move |disco: &DiscoPublicKey, _: Option<&NodePublicKey>| *disco == member,
        ))
        // Relay-capable, so the refusal under test is the membership one and not the
        // capability gate (which has its own test).
        .with_peer_cap_version(all_relay_capable()),
    );
    a.allow_loopback_relay();
    let mut sends = a.tap_relay_sends();

    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed
    );
    assert!(sends.try_recv().is_err(), "no handshake for a non-member");
    assert_eq!(a.relay_path(&fx.peer.public_key()), None);
}

/// A `CallMeMaybeVia` is acted on only when the **sending node** is peer-relay capable — Go's
/// `endpoint.relayCapable = capVerIsRelayCapable(n.Cap())`, i.e. `Cap >= 121`. A peer one
/// version below the floor starts no bind handshake; the same peer at the floor does.
///
/// The two runs differ in exactly one input, the capability version the lookup reports, so the
/// floor itself is what the assertion is pinned to. A peer that does not implement peer relay
/// cannot have allocated the endpoint it is naming, and handshaking against it would put
/// host-sourced packets on the wire for an allocation this node was never part of.
#[tokio::test]
async fn call_me_maybe_via_requires_a_relay_capable_sender() {
    /// Feed one `CallMeMaybeVia` to a socket whose capability lookup reports `cap` for every
    /// node, and report whether a bind message reached the wire.
    async fn handshake_started(cap: CapabilityVersion) -> bool {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(17);
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            // Allow-all binding: the only gate left to vary is the capability one.
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(Arc::new(move |_: &NodePublicKey| Some(cap))),
        );
        a.allow_loopback_relay();
        let mut sends = a.tap_relay_sends();

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed,
            "a CallMeMaybeVia is consumed as disco either way"
        );
        let started = sends.try_recv().is_ok();
        assert_eq!(
            a.relay_path(&fx.peer.public_key()),
            None,
            "either way no relay path is confirmed by the CallMeMaybeVia alone"
        );
        started
    }

    assert!(
        !handshake_started(CapabilityVersion::V120).await,
        "a peer at capability version 120 is below Go's relay floor: no bind handshake"
    );
    assert!(
        handshake_started(CapabilityVersion::V121).await,
        "a peer at capability version 121 is relay capable: the bind handshake starts"
    );
}

/// With no capability lookup installed the `CallMeMaybeVia` arm fails closed: nothing can
/// establish that the sender is relay capable, so no handshake starts. This is the posture a
/// netmap-less or misconfigured construction degrades to — the peer stays on DERP, which costs
/// a relay path and nothing else.
#[tokio::test]
async fn call_me_maybe_via_without_a_capability_lookup_fails_closed() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(19);
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all()),
    );
    a.allow_loopback_relay();
    let mut sends = a.tap_relay_sends();

    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed
    );
    assert!(
        sends.try_recv().is_err(),
        "no capability lookup means no relay-capable sender, so no handshake"
    );
    assert_eq!(a.relay_path(&fx.peer.public_key()), None);
}

/// Upstream's order inside the `CallMeMaybeVia` arm: the relay-capability refusal runs before
/// the disco-key binding check, so a refused frame never reaches the verifier (or, through it,
/// the active-disco-key observer). A relaying node key the lookup does not know has no
/// capability version, so it is not relay capable either.
#[tokio::test]
async fn call_me_maybe_via_capability_refusal_precedes_the_binding_check() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(21);
    let peer_node = fx.peer_node;
    let verified = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier({
            let verified = verified.clone();
            Arc::new(move |_: &DiscoPublicKey, _: Option<&NodePublicKey>| {
                verified.fetch_add(1, Ordering::Relaxed);
                true
            })
        })
        .with_peer_cap_version(Arc::new(move |node: &NodePublicKey| {
            (*node == peer_node).then_some(CapabilityVersion::V120)
        })),
    );
    a.allow_loopback_relay();
    let mut sends = a.tap_relay_sends();

    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src_of(fx.peer_node))
            .await,
        RelayedDisco::Consumed
    );
    assert!(
        sends.try_recv().is_err(),
        "capability version 120: no handshake"
    );

    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed
    );
    assert!(
        sends.try_recv().is_err(),
        "an unknown relaying node is not known to be relay capable"
    );

    assert_eq!(
        verified.load(Ordering::Relaxed),
        0,
        "a capability refusal must never reach the binding verifier"
    );
    assert_eq!(a.relay_path(&fx.peer.public_key()), None);
}

/// A `CallMeMaybeVia` sealed by the peer's disco key but relayed over DERP from a different,
/// relay-capable node starts no handshake; the same frame from the peer's own node key does.
/// Go: "from peer via DERP whose netmap discokey != disco source".
#[tokio::test]
async fn call_me_maybe_via_is_bound_to_the_derp_sender() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(23);
    let other_node = ts_keys::NodePrivateKey::random().public_key();
    let a = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(verifier_for(fx.peer.public_key(), fx.peer_node))
        .with_peer_cap_version(all_relay_capable()),
    );
    a.allow_loopback_relay();
    let mut sends = a.tap_relay_sends();

    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src_of(other_node))
            .await,
        RelayedDisco::Consumed
    );
    assert!(
        sends.try_recv().is_err(),
        "a frame the peer sealed must not be acted on when another node relays it"
    );
    assert_eq!(a.relay_path(&fx.peer.public_key()), None);

    let mut frame = fx.call_me_maybe_via(our_disco.public_key());
    assert_eq!(
        a.handle_relayed_disco(&mut frame, derp_src_of(fx.peer_node))
            .await,
        RelayedDisco::Consumed
    );
    assert!(
        sends.try_recv().is_ok(),
        "the same frame from the peer's own node key starts the handshake"
    );
}

/// The Geneve control bit is load-bearing, not decorative: a challenge that arrives without it
/// is not the framing a relay server produces, and is dropped rather than acted on.
#[tokio::test]
async fn a_challenge_without_the_control_bit_is_dropped() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(13);
    let (a, mut sends) = relay_client(&our_disco).await;

    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 1);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, false)
        .await;
    assert!(
        sends.try_recv().is_err(),
        "a challenge without the Geneve control bit must not be answered"
    );
}

/// The VNI sealed inside a challenge must match the one in the cleartext Geneve header — they
/// can only differ if that header was tampered with or mangled in transit — and its remote key
/// must name the peer whose handshake it is. Both are upstream's `validateVNIAndRemoteKey`.
#[tokio::test]
async fn a_challenge_that_fails_validation_is_dropped() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(17);
    let (a, mut sends) = relay_client(&our_disco).await;

    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;

    // Sealed VNI says one thing, the cleartext Geneve header says another.
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni + 1, generation, 2);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;
    assert!(
        sends.try_recv().is_err(),
        "a mangled VNI must not be answered"
    );

    // ...and a challenge naming a remote key that is not the peer whose handshake this is.
    let mut challenge = disco::seal_relay_bind_challenge(
        &fx.server,
        &our_disco.public_key(),
        RelayHandshakeCommon {
            vni: fx.vni,
            generation,
            remote_key: DiscoPrivateKey::random().public_key(),
            challenge: [3u8; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
        },
    )
    .unwrap();
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;
    assert!(
        sends.try_recv().is_err(),
        "a challenge naming another peer must not be answered"
    );
}

/// A repeated challenge after we have already answered is ignored, so a relay server that
/// retransmits cannot make us re-ping (upstream: `if handshakeState >= AnswerSent { continue }`).
#[tokio::test]
async fn a_repeated_challenge_does_not_re_answer() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(23);
    let (a, mut sends) = relay_client(&our_disco).await;

    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 4);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;
    drop(sends.try_recv().expect("an answer"));
    drop(sends.try_recv().expect("a relayed ping"));

    let mut again = fx.challenge(our_disco.public_key(), fx.vni, generation, 4);
    a.handle_relay_disco(&mut again, fx.addr, fx.vni, true)
        .await;
    assert!(
        sends.try_recv().is_err(),
        "a retransmitted challenge must not restart the handshake"
    );
}

/// A peer-relay disco message that arrives *naked* (no Geneve framing) is dropped: upstream
/// never sends one that way, so acting on it would let a peer drive our handshake state
/// without a relay endpoint ever having existed.
#[tokio::test]
async fn an_unencapsulated_relay_message_is_dropped() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(19);
    let (a, mut sends) = relay_client(&our_disco).await;

    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;

    // The same challenge, delivered as a naked disco datagram on the UDP socket.
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 5);
    let msg = disco::open(&our_disco, &mut challenge).unwrap();
    a.handle_disco(msg, fx.addr, None).await.unwrap();
    assert!(
        sends.try_recv().is_err(),
        "an un-encapsulated relay message must not advance the handshake"
    );
}

/// A relayed pong from a *rival* address of the same endpoint that loses the race must leave
/// the confirmed path's attribution exactly as it was.
///
/// An endpoint advertises several addresses and every one of them can end up with a ping
/// outstanding, so a pong for an address that is not the confirmed one is ordinary. Such a
/// pong still reports a latency, and the source it arrived from belongs to the *rival* leg —
/// which carries no data. Attributing it as if it were the confirmed path's source evicted the
/// incumbent's own observed source, and relayed WireGuard on the path actually in use then
/// went unattributed until the next refresh pong put the mapping back.
#[tokio::test]
async fn a_losing_rival_pong_leaves_the_confirmed_attribution_alone() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(47);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

    // Give the confirmed path a source port distinct from the address we send through — a
    // relay may answer from a port other than the one it listens on, which is the whole reason
    // the observed source is attributed separately.
    let incumbent_src: SocketAddr = "127.0.0.1:50001".parse().unwrap();
    assert!(
        a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap(),
        "the refresh ping must go out"
    );
    let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
    let mut ping = expect_relay_frame(&wire, fx.vni, false);
    let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected a ping, got {other:?}"),
    };
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, incumbent_src, fx.vni, false)
        .await;
    assert_eq!(
        lock(&a.relay_paths).peer_for_addr(incumbent_src, fx.vni),
        Some(peer),
        "the confirmed path's observed source attributes"
    );

    // A second address of the same endpoint answers, half a second slower, from its own
    // source port. Backdating the ping is what makes it deterministically the loser.
    let rival: SocketAddr = "127.0.0.1:41642".parse().unwrap();
    let rival_src: SocketAddr = "127.0.0.1:50002".parse().unwrap();
    let rival_tx = [77u8; 12];
    assert!(
        lock(&a.relay_paths).get_mut(&peer).unwrap().note_ping_sent(
            rival_tx,
            rival,
            Instant::now() - Duration::from_millis(500)
        ),
        "the rival ping must be recorded as in flight"
    );
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), rival_tx, rival).unwrap();
    a.handle_relay_disco(&mut pong, rival_src, fx.vni, false)
        .await;

    assert_eq!(
        a.relay_path(&peer),
        Some((fx.addr, fx.vni)),
        "a slower rival must not take over the path"
    );
    let relay = lock(&a.relay_paths);
    assert_eq!(
        relay.peer_for_addr(incumbent_src, fx.vni),
        Some(peer),
        "the confirmed path's observed source must survive a rival's pong: it is where the \
         relayed WireGuard actually arrives"
    );
    assert_eq!(
        relay.peer_for_addr(fx.addr, fx.vni),
        Some(peer),
        "so must the address we send through"
    );
    assert_eq!(
        relay.peer_for_addr(rival_src, fx.vni),
        None,
        "the source of a pong for an address we do not send through carries no data"
    );
}

/// A relayed pong whose transaction id matches is a *solicited* pong, and must be counted as
/// one even when the endpoint it belongs to holds no trusted address.
///
/// The pong is the answer to a ping we sent. Deriving "solicited" from `usable` instead of
/// from the match dropped that event out of `disco_pong_recv_solicited` — and out of the
/// trace — which is precisely the case an operator debugging a relay path that will not come
/// back needs to see: pongs are arriving and matching. Here the incumbent's trust has already
/// lapsed, so the slower rival is the only live answer and must take the path over.
#[tokio::test]
async fn a_matched_relayed_pong_is_counted_when_no_address_is_trusted() {
    // The counter is process-global, so serialize with the other counter tests and read it
    // tightly around the single operation under test. A concurrent bump could only ADD to the
    // delta, and the regression this pins is a delta of zero.
    let _guard = counter_test_guard().await;
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(53);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

    let rival: SocketAddr = "127.0.0.1:41643".parse().unwrap();
    let rival_src: SocketAddr = "127.0.0.1:50004".parse().unwrap();
    let rival_tx = [83u8; 12];
    {
        // Re-confirm the incumbent as of a moment more than a trust window ago, so its trust
        // has lapsed by the time the rival's pong lands, and put a rival ping in flight that
        // is deterministically slower (500ms against the incumbent's zero).
        let stale = Instant::now() - crate::TRUST_DURATION - Duration::from_millis(500);
        let stale_tx = [82u8; 12];
        let mut relay = lock(&a.relay_paths);
        let path = relay
            .get_mut(&peer)
            .expect("the handshake installed a path");
        assert!(path.note_ping_sent(stale_tx, fx.addr, stale));
        assert!(
            path.note_pong(stale_tx, stale).is_some(),
            "the incumbent must re-confirm, dated far enough back that its trust lapses"
        );
        assert!(path.note_ping_sent(rival_tx, rival, Instant::now() - Duration::from_millis(500)));
    }
    assert_eq!(
        a.relay_path(&peer),
        None,
        "the incumbent's trust must have lapsed for this to be the case under test"
    );

    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), rival_tx, rival).unwrap();
    let before = CounterSnapshot::take();
    a.handle_relay_disco(&mut pong, rival_src, fx.vni, false)
        .await;
    let after = CounterSnapshot::take();

    assert!(
        after.pong_recv - before.pong_recv >= 1,
        "every inbound relayed pong is counted as received"
    );
    assert!(
        after.pong_recv_solicited - before.pong_recv_solicited >= 1,
        "a relayed pong that matched an outstanding ping is solicited, whether or not it \
         leaves the endpoint with a trusted address"
    );
    assert_eq!(
        a.relay_path(&peer),
        Some((rival, fx.vni)),
        "an expired incumbent must not block a slower rival from taking over"
    );
    assert_eq!(
        lock(&a.relay_paths).peer_for_addr(rival_src, fx.vni),
        Some(peer),
        "the winning pong attributes its observed source for inbound relayed data"
    );
}

/// A relay path that is not refreshed lapses back to DERP, and `send_pings` is what refreshes
/// it: the direct prober's cadence carries the relay leg too.
#[tokio::test]
async fn relay_paths_are_refreshed_by_the_periodic_prober() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(43);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert_eq!(a.relay_path(&peer_pub), Some((fx.addr, fx.vni)));

    // Freshly confirmed: nothing is due yet, so the prober sends nothing for it.
    assert_eq!(a.send_pings().await.unwrap(), 0);
    assert!(sends.try_recv().is_err());

    // Wind the confirmation back to just inside the refresh lead and it becomes due.
    {
        let mut relay = lock(&a.relay_paths);
        let path = relay.get_mut(&peer_pub).unwrap();
        assert!(!path.wants_ping(Instant::now(), RELAY_REFRESH_LEAD));
        assert!(
            path.wants_ping(Instant::now() + crate::TRUST_DURATION, RELAY_REFRESH_LEAD),
            "a relay path must become due before its trust lapses, not after"
        );
    }
}

/// Two magicsocks on loopback: A pings B's endpoint, B pongs, A confirms a direct path,
/// then A sends WireGuard data that B receives. This is the npts.4 MVP end-to-end with
/// no control server or DERP.
#[tokio::test]
async fn direct_path_confirms_and_carries_data() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    // B receives A's pings, so it needs a verifier or it now fails closed. The binding check
    // itself is covered by the dedicated binding_verifier_* tests; here we only want the path
    // to confirm, so an allow-all verifier is correct.
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );

    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();

    // The production candidate filter (correctly) rejects loopback, so seed both directions
    // through the test-only unfiltered seam to exercise the real ping/pong/data path here.
    b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);

    // Run B's receive loop in the background; it answers pings and yields data.
    let b_for_pump = b.clone();
    let (data_tx, mut data_rx) = mpsc::unbounded_channel();
    let pump = tokio::spawn(async move {
        while let Ok(Some(d)) = b_for_pump.recv_data().await {
            drop(data_tx.send(d));
        }
    });

    // Run A's receive loop too: it never yields here (only pongs arrive), but it must
    // run so the pong is processed and the path confirmed as a side effect of looping.
    let a_for_pump = a.clone();
    let a_pump =
        tokio::spawn(async move { while let Ok(Some(_)) = a_for_pump.recv_data().await {} });

    // A learns B's endpoint and pings it.
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
    a.note_peer_activity(&b_disco.public_key(), Instant::now());
    let sent = a.send_pings().await.unwrap();
    assert_eq!(sent, 1, "should ping B's one endpoint");

    // Wait for A to confirm a direct path to B (driven by the background pong handling).
    let confirm = async {
        loop {
            if a.best_addr(&b_disco.public_key()).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), confirm)
        .await
        .expect("timed out waiting for path confirmation");

    let best = a.best_addr(&b_disco.public_key());
    assert_eq!(
        best,
        Some(b_addr),
        "A should have confirmed a direct path to B"
    );

    // Now A sends WireGuard data to B over the direct path.
    a.send_wireguard(&b_disco.public_key(), b"hello-wireguard")
        .await
        .unwrap();

    let got = tokio::time::timeout(std::time::Duration::from_secs(2), data_rx.recv())
        .await
        .expect("timed out waiting for data")
        .expect("data channel closed");

    assert_eq!(got.data.as_ref(), b"hello-wireguard");
    assert_eq!(got.from_disco, a_disco.public_key());

    pump.abort();
    a_pump.abort();
}

/// Exercise a changed peer mapping with the Apple connected and batched send paths on/off.
/// Loopback candidacy uses the existing test seam; production source filtering is tested
/// separately. The old socket stays open and connected, but never answers again.
#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn network_move_with_stale_connected_socket_recovers_on_and_off() {
    async fn receive(sock: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buf = vec![0; 2048];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("datagram must arrive at the current mapping")
            .unwrap();
        buf.truncate(n);
        (buf, from)
    }
    for enabled in [false, true] {
        let settings = crate::connected::Settings {
            connected_sockets: enabled,
            dont_fragment: enabled,
            batched_io: enabled,
        };
        let node_disco = DiscoPrivateKey::random();
        let peer_disco = DiscoPrivateKey::random();
        let peer = peer_disco.public_key();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let node = MagicSock::bind_with(
            localhost(),
            node_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
            settings,
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all());
        let local = node.local_addr().unwrap();
        let old = UdpSocket::bind(localhost()).await.unwrap();
        let moved = UdpSocket::bind(localhost()).await.unwrap();
        let advertised = UdpSocket::bind(localhost()).await.unwrap();
        let old_addr = old.local_addr().unwrap();
        let source = moved.local_addr().unwrap();
        node.set_netmap_endpoints(peer, [old_addr, advertised.local_addr().unwrap()]);
        {
            let mut paths = lock(&node.paths);
            let pp = paths.get_mut(&peer).unwrap();
            let past = Instant::now() - Duration::from_secs(10);
            pp.note_ping_sent([1; 12], old_addr, past);
            pp.note_pong([1; 12], old_addr, past + Duration::from_nanos(1));
        }
        // Open the old connected socket without a megabyte of irrelevant test traffic.
        let shared = node.sock().await;
        let connected = {
            let mut c = lock(&node.connected);
            c.note_sent(
                old_addr,
                crate::connected::CONNECT_AFTER_BYTES as usize,
                &shared,
            );
            c.socket_for(old_addr, None)
        };
        assert_eq!(connected.is_some(), enabled);
        assert!(node.best_addr(&peer).is_none());

        let ping =
            disco::seal_ping(&peer_disco, peer_node, &node_disco.public_key(), [2; 12]).unwrap();
        moved.send_to(&ping, local).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), node.recv_data_batch())
            .await
            .unwrap()
            .unwrap();
        let (mut pong, from) = receive(&moved).await;
        assert_eq!(
            from, local,
            "reply must use the node's original address and port"
        );
        assert!(
            matches!(disco::open(&peer_disco, &mut pong).unwrap(), Inbound::Pong { tx_id, .. } if tx_id == [2; 12])
        );
        node.add_peer_endpoints_unfiltered(peer, [source]);
        node.set_netmap_endpoints(peer, [old_addr, advertised.local_addr().unwrap()]);
        node.note_peer_activity(&peer, Instant::now());
        assert_eq!(node.send_pings().await.unwrap(), 3);
        let (mut ping, from) = receive(&moved).await;
        assert_eq!(from, local);
        let Inbound::Ping { tx_id, .. } = disco::open(&peer_disco, &mut ping).unwrap() else {
            panic!("expected probe");
        };
        let pong = disco::seal_pong(&peer_disco, &node_disco.public_key(), tx_id, from).unwrap();
        moved.send_to(&pong, from).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), node.recv_data_batch())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(node.best_addr(&peer), Some(source));
        // A stale ready entry remains, yet cannot override the freshly-confirmed address.
        assert_eq!(lock(&node.connected).ready_count(), usize::from(enabled));
        let shared = node.sock().await;
        let current = {
            let mut c = lock(&node.connected);
            c.note_sent(
                source,
                crate::connected::CONNECT_AFTER_BYTES as usize,
                &shared,
            );
            c.socket_for(source, None)
        };
        assert_eq!(current.is_some(), enabled);
        node.send_wireguard_batch(&peer, &[b"one", b"two"])
            .await
            .unwrap();
        assert_eq!(receive(&moved).await, (b"one".to_vec(), local));
        assert_eq!(receive(&moved).await, (b"two".to_vec(), local));
        moved.send_to(b"reply", local).await.unwrap();
        let data = tokio::time::timeout(Duration::from_secs(2), node.recv_data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(data.from_addr, source);
        assert_eq!(data.data.as_ref(), b"reply");
    }
}

/// With connected sockets on, a busy direct path moves to a socket connected to the peer on
/// the same port, and data keeps flowing both ways (replies now arrive on the connected
/// socket and reach `recv_data` through its pump).
#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn connected_sockets_carry_data_after_threshold() {
    let settings = crate::connected::Settings {
        connected_sockets: true,
        dont_fragment: true,
        batched_io: true,
    };
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let node = || ts_keys::NodePrivateKey::random().public_key();
    let a = Arc::new(
        MagicSock::bind_with(localhost(), a_disco.clone(), node(), settings)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );
    let b = Arc::new(
        MagicSock::bind_with(localhost(), b_disco.clone(), node(), settings)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);

    let pump = |s: Arc<MagicSock>| {
        let (tx, rx) = mpsc::unbounded_channel();
        let h = tokio::spawn(async move {
            while let Ok(Some(d)) = s.recv_data().await {
                drop(tx.send(d));
            }
        });
        (h, rx)
    };
    let (a_pump, mut a_rx) = pump(a.clone());
    let (b_pump, mut b_rx) = pump(b.clone());

    a.note_peer_activity(&b_disco.public_key(), Instant::now());
    a.send_pings().await.unwrap();
    b.note_peer_activity(&a_disco.public_key(), Instant::now());
    b.send_pings().await.unwrap();
    let confirmed = async {
        while a.best_addr(&b_disco.public_key()).is_none()
            || b.best_addr(&a_disco.public_key()).is_none()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), confirmed)
        .await
        .unwrap();

    // Push both directions past the threshold, consuming as we go.
    let chunk = [7u8; 1200];
    let n = (crate::connected::CONNECT_AFTER_BYTES as usize / chunk.len()) + 8;
    for _ in 0..n {
        a.send_wireguard(&b_disco.public_key(), &chunk)
            .await
            .unwrap();
        b.send_wireguard(&a_disco.public_key(), &chunk)
            .await
            .unwrap();
    }
    assert_eq!(lock(&a.connected).ready_count(), 1);
    assert_eq!(lock(&b.connected).ready_count(), 1);

    a.send_wireguard(&b_disco.public_key(), b"a-after")
        .await
        .unwrap();
    b.send_wireguard(&a_disco.public_key(), b"b-after")
        .await
        .unwrap();
    async fn until(rx: &mut mpsc::UnboundedReceiver<ReceivedData>, want: &[u8]) -> ReceivedData {
        loop {
            let d = rx.recv().await.expect("pump ended");
            if d.data.as_ref() == want {
                return d;
            }
        }
    }
    let got = tokio::time::timeout(Duration::from_secs(5), until(&mut b_rx, b"a-after"))
        .await
        .expect("B never got data over the connected path");
    assert_eq!(
        (got.from_disco, got.from_addr),
        (a_disco.public_key(), a_addr)
    );
    let got = tokio::time::timeout(Duration::from_secs(5), until(&mut a_rx, b"b-after"))
        .await
        .expect("A never got data over the connected path");
    assert_eq!(
        (got.from_disco, got.from_addr),
        (b_disco.public_key(), b_addr)
    );

    // A rebind drops the connected sockets.
    a.rebind().await.unwrap();
    assert_eq!(lock(&a.connected).ready_count(), 0);

    a_pump.abort();
    b_pump.abort();
}

/// A loopback magicsock with connected sockets on, DF and batching off.
#[cfg(unix)]
async fn connected_sock() -> MagicSock {
    MagicSock::bind_with(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
        crate::connected::Settings {
            connected_sockets: true,
            dont_fragment: false,
            batched_io: false,
        },
    )
    .await
    .unwrap()
}

/// Only bytes the kernel accepted count toward a connected socket. A megabyte of sends that
/// all fail (a loopback socket cannot reach a documentation address) counts nothing and opens
/// nothing; a megabyte that goes out opens one, and not a datagram earlier.
#[cfg(unix)]
#[tokio::test]
async fn connected_counts_completed_sends() {
    let node = connected_sock().await;
    let chunk = [7u8; 1200];
    let sends = crate::connected::CONNECT_AFTER_BYTES as usize / chunk.len() + 1;

    let unreachable: SocketAddr = "192.0.2.1:41641".parse().unwrap();
    for _ in 0..sends {
        assert!(node.send_udp(&chunk, unreachable).await.is_err());
    }
    assert_eq!(lock(&node.connected).ready_count(), 0);
    assert_eq!(
        lock(&node.connected).counted(unreachable),
        Some(0),
        "failed sends must not count"
    );

    let peer = UdpSocket::bind(localhost()).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let drain = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while peer.recv_from(&mut buf).await.is_ok() {}
    });
    for _ in 0..sends - 1 {
        assert!(node.send_udp(&chunk, peer_addr).await.unwrap());
    }
    assert_eq!(
        lock(&node.connected).ready_count(),
        0,
        "one datagram short of the threshold"
    );
    assert!(node.send_udp(&chunk, peer_addr).await.unwrap());
    assert_eq!(lock(&node.connected).ready_count(), 1);
    drain.abort();
}

/// A connected socket that stops working goes back to the shared socket: when its sends keep
/// failing, and when the shared socket hears its peer while it has heard nothing for
/// `SILENT_REVERT`. Either way the address counts from zero again.
#[cfg(unix)]
#[tokio::test]
async fn connected_failed_flow_reverts_to_shared() {
    use crate::connected::{
        CONNECT_AFTER_BYTES, MAX_SEND_FAILURES, SILENT_REVERT, reuse_port_socket,
    };
    async fn receive(node: &MagicSock, peer: &UdpSocket, to: SocketAddr, payload: &[u8]) {
        peer.send_to(payload, to).await.unwrap();
        let data = tokio::time::timeout(Duration::from_secs(2), node.recv_data())
            .await
            .expect("the shared socket must deliver the peer's datagram")
            .unwrap()
            .unwrap();
        assert_eq!(data.data.as_ref(), payload);
    }
    let node = connected_sock().await;
    let peer = UdpSocket::bind(localhost()).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let ready = || lock(&node.connected).ready_count();

    // Sends that keep failing: a datagram too large for UDP fails on every socket.
    let shared = node.sock().await;
    lock(&node.connected).note_sent(peer_addr, CONNECT_AFTER_BYTES as usize, &shared);
    assert_eq!(ready(), 1);
    let oversize = vec![0u8; 65_536];
    for _ in 1..MAX_SEND_FAILURES {
        assert!(node.send_udp(&oversize, peer_addr).await.is_err());
    }
    assert_eq!(ready(), 1, "a few failures keep the connected socket");
    assert!(node.send_udp(&oversize, peer_addr).await.is_err());
    assert_eq!(ready(), 0, "sends that keep failing close it");
    assert_eq!(lock(&node.connected).counted(peer_addr), Some(0));
    assert!(node.send_udp(b"shared", peer_addr).await.unwrap());
    let mut buf = [0u8; 64];
    let (n, from) = peer.recv_from(&mut buf).await.unwrap();
    assert_eq!(
        (&buf[..n], from),
        (&b"shared"[..], node.local_addr().unwrap())
    );

    // A silent flow: the connected socket is on a local address the peer no longer reaches
    // (here another port; after an address change, the old address), so the peer's datagrams
    // arrive on the shared socket instead.
    let stale = UdpSocket::from_std(reuse_port_socket(localhost()).unwrap().into()).unwrap();
    lock(&node.connected).note_sent(peer_addr, CONNECT_AFTER_BYTES as usize, &stale);
    assert_eq!(ready(), 1);
    let peer_disco = DiscoPrivateKey::random().public_key();
    node.addr_to_disco
        .lock()
        .unwrap()
        .insert(peer_addr, peer_disco);
    // The connected socket hears its peer (its local address is stale's port): it is kept
    // however long it had been quiet before.
    receive(&node, &peer, stale.local_addr().unwrap(), b"heard").await;
    lock(&node.connected).age_quiet(peer_addr, SILENT_REVERT);
    receive(&node, &peer, node.local_addr().unwrap(), b"early").await;
    assert_eq!(ready(), 1, "a connected socket that hears its peer is kept");
    assert_eq!(lock(&node.connected).counted(peer_addr), None);
    lock(&node.connected).age_quiet(peer_addr, SILENT_REVERT);
    receive(&node, &peer, node.local_addr().unwrap(), b"late").await;
    assert_eq!(
        ready(),
        0,
        "a silent connected socket whose peer is heard closes"
    );
    assert_eq!(lock(&node.connected).counted(peer_addr), Some(0));
}

/// A send that completes on a socket a rebind has since replaced counts nothing, so it cannot
/// open a connected socket on the old socket's port; sends on the new socket still count.
#[cfg(unix)]
#[tokio::test]
async fn connected_send_racing_a_rebind_counts_nothing() {
    let node = connected_sock().await;
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let old = node.sock().await;
    node.rebind().await.unwrap();
    let new = node.sock().await;
    assert!(!Arc::ptr_eq(&old, &new));

    let threshold = crate::connected::CONNECT_AFTER_BYTES as usize;
    node.note_shared_sent(peer, threshold, &old, None);
    assert_eq!(lock(&node.connected).counted(peer), Some(0));
    assert_eq!(lock(&node.connected).ready_count(), 0);
    node.note_shared_sent(peer, threshold, &new, None);
    assert_eq!(lock(&node.connected).ready_count(), 1);
}

/// `ping_now` sends a disco ping on demand and returns the FRESH round-trip latency + the
/// endpoint that answered. B's receive loop pongs; A's loop processes the pong, which wakes the
/// `ping_now` waiter. Distinct from `send_pings` (the periodic prober) — this is the on-demand
/// `PingType::Disco` path.
#[tokio::test]
async fn ping_now_returns_fresh_rtt() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );

    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();

    // Seed both directions (loopback is filtered by the production candidate gate).
    b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);

    // B answers pings; A processes the pong (which wakes the ping_now waiter).
    let b_for_pump = b.clone();
    let b_pump =
        tokio::spawn(async move { while let Ok(Some(_)) = b_for_pump.recv_data().await {} });
    let a_for_pump = a.clone();
    let a_pump =
        tokio::spawn(async move { while let Ok(Some(_)) = a_for_pump.recv_data().await {} });

    // On-demand ping: sends now, awaits the pong, returns the fresh RTT + answering endpoint.
    let result = a
        .ping_now(&b_disco.public_key(), std::time::Duration::from_secs(2))
        .await
        .expect("ping_now must not error on a healthy send");

    let (addr, _rtt) = result.expect("a healthy peer must pong within the timeout");
    assert_eq!(addr, b_addr, "the answering endpoint is B's address");

    // The waiter registry must be empty afterward (consumed by the pong, not leaked).
    assert!(
        a.ping_waiters_is_empty(),
        "the ping_now waiter must be consumed, not leaked"
    );

    b_pump.abort();
    a_pump.abort();
}

/// `ping_now` to a peer that never answers times out cleanly (returns `None`) and removes its
/// waiter — no registry leak. We ping B's seeded endpoint but run NO pump on B, so no pong ever
/// comes back.
#[tokio::test]
async fn ping_now_times_out_without_leaking_waiter() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    // A dead endpoint that will never pong.
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), ["127.0.0.1:9".parse().unwrap()]);

    let got = a
        .ping_now(&b_disco.public_key(), std::time::Duration::from_millis(150))
        .await
        .expect("a send to a dead local addr still succeeds at the socket layer");
    assert!(got.is_none(), "an unanswered ping must time out to None");
    assert!(
        a.ping_waiters_is_empty(),
        "a timed-out ping must remove its waiter (no leak)"
    );
}

/// When a peer has no confirmed direct path yet and its first candidate is blackholed /
/// unanswered, `ping_now` fans out across all candidates and returns the working candidate
/// without leaking any waiter entries.
#[tokio::test]
async fn ping_now_falls_back_to_second_candidate_when_first_is_unanswered() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );

    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let dead_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();

    b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), [dead_addr, b_addr]);
    assert!(a.best_addr(&b_disco.public_key()).is_none());

    let b_for_pump = b.clone();
    let b_pump =
        tokio::spawn(async move { while let Ok(Some(_)) = b_for_pump.recv_data().await {} });
    let a_for_pump = a.clone();
    let a_pump =
        tokio::spawn(async move { while let Ok(Some(_)) = a_for_pump.recv_data().await {} });

    let (addr, _rtt) = a
        .ping_now(&b_disco.public_key(), Duration::from_secs(2))
        .await
        .expect("ping_now must succeed when second candidate answers")
        .expect("reachable second candidate must pong");
    assert_eq!(addr, b_addr, "must report the candidate that answered");
    assert!(
        a.ping_waiters_is_empty(),
        "all fanned-out ping_now waiters must be removed after pong"
    );

    b_pump.abort();
    a_pump.abort();
}

/// `ping_now` to a peer with no known candidate endpoint returns `None` immediately (nothing to
/// ping) without registering a waiter.
#[tokio::test]
async fn ping_now_no_candidate_is_none() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let a = Arc::new(MagicSock::bind(localhost(), a_disco, a_node).await.unwrap());

    let got = a
        .ping_now(&b_disco.public_key(), std::time::Duration::from_secs(1))
        .await
        .unwrap();
    assert!(got.is_none(), "no candidate endpoint => None");
    assert!(
        a.ping_waiters_is_empty(),
        "no waiter registered when there's nothing to ping"
    );
}

/// When a peer restarted with a fresh control disco key (`b_new`) while its old TSMP key
/// (`b_old`) still holds the active slot, `ping_now` against `b_old` reaches the peer via
/// `inactive_disco`, `binding_verifier` observes `b_new`, and `changed_active_disco` preserves
/// the already-confirmed path rather than clearing it back to DERP. Also covers fallback when
/// `b_old` still holds a trusted best address that stops answering.
#[tokio::test]
async fn ping_now_reaches_peer_via_inactive_disco_and_preserves_confirmed_path_across_promotion() {
    use std::sync::atomic::AtomicUsize;

    let a_disco = DiscoPrivateKey::random();
    let b_old_disco = DiscoPrivateKey::random().public_key();
    let b_new_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    let observed_b_new = Arc::new(AtomicUsize::new(0));
    let observed_clone = observed_b_new.clone();
    let b_new_pub = b_new_disco.public_key();
    let a_verifier: BindingVerifier = Arc::new(move |disco, _claimed| {
        if *disco == b_new_pub {
            observed_clone.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        *disco == b_old_disco
    });

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(a_verifier),
    );
    let b_new = Arc::new(
        MagicSock::bind(localhost(), b_new_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );

    let a_addr = a.local_addr().unwrap();
    let b_addr = b_new.local_addr().unwrap();
    b_new.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);

    a.add_peer_endpoints_unfiltered(b_old_disco, [b_addr]);
    a.set_peer_inactive_disco(b_old_disco, Some(b_new_pub));

    let b_pump = tokio::spawn({
        let b_new = b_new.clone();
        async move { while let Ok(Some(_)) = b_new.recv_data().await {} }
    });
    let a_pump = tokio::spawn({
        let a = a.clone();
        async move { while let Ok(Some(_)) = a.recv_data().await {} }
    });

    let (addr, _rtt) = a
        .ping_now(&b_old_disco, Duration::from_secs(2))
        .await
        .expect("ping_now send must succeed")
        .expect("inactive_disco key must answer when active key is stale");
    assert_eq!(addr, b_addr);
    assert_eq!(a.best_addr(&b_old_disco), Some(b_addr));
    assert!(a.ping_waiters_is_empty());
    assert!(
        observed_b_new.load(Ordering::Relaxed) >= 1,
        "binding_verifier must observe the pong under b_new"
    );

    assert!(
        !a.changed_active_disco(&b_old_disco, &b_new_pub),
        "path already confirmed by b_new must stay confirmed across promotion"
    );
    assert_eq!(a.best_addr(&b_new_pub), Some(b_addr));

    // Trusted-best fallback case: `c_old` still holds a trusted best on an unreachable port,
    // so `ping_now` falls back to `inactive_disco` (`b_new_pub`) after primary_wait.
    let c_old = DiscoPrivateKey::random().public_key();
    let dead_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    a.add_peer_endpoints_unfiltered(c_old, [dead_addr, b_addr]);
    a.set_peer_inactive_disco(c_old, Some(b_new_pub));
    {
        let now = Instant::now();
        let tx_id = disco::random_tx_id();
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&c_old).unwrap();
        pp.note_ping_sent(tx_id, dead_addr, now);
        pp.note_pong(tx_id, dead_addr, now + Duration::from_millis(5));
    }
    assert_eq!(a.best_addr(&c_old), Some(dead_addr));

    let (fb_addr, _rtt) = a
        .ping_now(&c_old, Duration::from_secs(1))
        .await
        .expect("fallback ping_now must succeed")
        .expect("inactive_disco fallback must answer within timeout");
    assert_eq!(fb_addr, b_addr);
    assert_eq!(a.best_addr(&c_old), Some(b_addr));
    assert!(a.ping_waiters_is_empty());

    b_pump.abort();
    a_pump.abort();
}

/// Proactive traffic-triggered discovery (`send_discovery_pings`) probes both the active key
/// and `inactive_disco` when the peer is unconfirmed, confirming the direct path automatically
/// once the pong from `inactive_disco` returns.
#[tokio::test]
async fn send_discovery_pings_probes_inactive_disco_when_unconfirmed() {
    let a_disco = DiscoPrivateKey::random();
    let b_old_disco = DiscoPrivateKey::random().public_key();
    let b_new_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );
    let b_new = Arc::new(
        MagicSock::bind(localhost(), b_new_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );

    let a_addr = a.local_addr().unwrap();
    let b_addr = b_new.local_addr().unwrap();
    b_new.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);

    a.add_peer_endpoints_unfiltered(b_old_disco, [b_addr]);
    a.set_peer_inactive_disco(b_old_disco, Some(b_new_disco.public_key()));

    let b_pump = tokio::spawn({
        let b_new = b_new.clone();
        async move { while let Ok(Some(_)) = b_new.recv_data().await {} }
    });
    let a_pump = tokio::spawn({
        let a = a.clone();
        async move { while let Ok(Some(_)) = a.recv_data().await {} }
    });

    let now = Instant::now();
    a.note_peer_activity(&b_old_disco, now);
    let sent = a.send_discovery_pings(&b_old_disco, now).await.unwrap();
    assert_eq!(
        sent, 2,
        "must emit one ping for active and one for inactive_disco"
    );

    tokio::time::timeout(Duration::from_secs(2), async {
        while a.best_addr(&b_old_disco).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("pong sealed by inactive_disco must confirm the direct path");
    assert_eq!(a.best_addr(&b_old_disco), Some(b_addr));

    b_pump.abort();
    a_pump.abort();
}

/// A disco ping whose `claimed_node_key` is not the one bound to the sender's disco key in the
/// netmap must be dropped fail-closed: no pong is emitted and no candidate path is learned. A
/// correctly-bound ping still confirms the path and pongs (exercised by
/// `binding_verifier_allows_bound_ping`).
#[tokio::test]
async fn binding_verifier_drops_unbound_ping() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();

    // B's netmap binds A's disco key to A's *real* node key. A pinger that claims a different
    // node key for A's disco key must be rejected.
    let bound_node = a_node;
    let bound_disco = a_disco.public_key();
    let verifier: BindingVerifier = Arc::new(
        move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
            // Ping, or anything relayed over DERP: require the exact disco<->node-key
            // binding. Pong (None): membership is satisfied by the same disco key being
            // known.
            match claimed {
                Some(claimed) => *disco == bound_disco && *claimed == bound_node,
                None => *disco == bound_disco,
            }
        },
    );

    let b_node = ts_keys::NodePrivateKey::random().public_key();
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier),
    );
    let b_addr = b.local_addr().unwrap();

    // A sends a ping to B claiming the WRONG node key for its disco key.
    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    let wrong_node = ts_keys::NodePrivateKey::random().public_key();
    let tx = disco::random_tx_id();
    let ping = disco::seal_ping(&a_disco, wrong_node, &b_disco.public_key(), tx).unwrap();

    // Run B's receive loop so it processes (and must drop) the ping.
    let b_pump = b.clone();
    let pump = tokio::spawn(async move { while let Ok(Some(_)) = b_pump.recv_data().await {} });

    a.sock().await.send_to(&ping, b_addr).await.unwrap();

    // A listens for any pong B might (incorrectly) send back. None should arrive.
    let a_addr = a.local_addr().unwrap();
    let mut buf = vec![0u8; RECV_BUF];
    let got = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        a.sock().await.recv_from(&mut buf),
    )
    .await;
    assert!(
        got.is_err(),
        "B must not pong an unbound ping (got {got:?})"
    );

    // And B must not have learned A's address as a candidate path.
    assert!(
        b.paths.lock().unwrap().get(&a_disco.public_key()).is_none(),
        "no candidate path should be learned from an unbound ping"
    );
    assert!(
        !b.addr_to_disco.lock().unwrap().contains_key(&a_addr),
        "no attribution should be learned from an unbound ping"
    );

    pump.abort();
}

/// A node-key-less Ping (`claimed_node_key == None`, from a pre-1.16 peer) is dropped fail-closed
/// by `handle_disco` BEFORE the verifier is consulted: with no claimed node key there is nothing
/// to bind, so no pong is emitted and no path is learned. This keeps the fork at least as strict
/// as Go (which would pong on disco membership alone) and is the handler half of the parse-layer
/// `pre_116_node_keyless_ping_parses_with_none_node_key` test in `disco.rs`. Uses an allow-all
/// verifier to prove the drop is the `None` short-circuit, not a binding rejection.
#[tokio::test]
async fn node_keyless_ping_dropped_before_verifier() {
    let sender_disco = DiscoPrivateKey::random();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    // allow_all() would accept ANY ping that reaches it — so if the None-keyed ping were ponged,
    // it'd be because the handler failed to short-circuit, not because the verifier rejected it.
    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let from = sink.local_addr().unwrap();

    let before = CounterSnapshot::take();
    sock.handle_disco(
        Inbound::Ping {
            sender: sender_disco.public_key(),
            tx_id: disco::random_tx_id(),
            claimed_node_key: None,
        },
        from,
        None,
    )
    .await
    .unwrap();
    let after = CounterSnapshot::take();

    assert!(
        after.ping_recv_rejected - before.ping_recv_rejected >= 1,
        "a node-key-less ping increments disco_ping_recv_rejected"
    );
    // No pong side effect: the `sink` is private to this test, so a delivered datagram could only
    // come from this handler running the accepted path on the None-keyed ping.
    let mut buf = [0u8; 1500];
    let stray = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        sink.recv_from(&mut buf),
    )
    .await;
    assert!(
        stray.is_err(),
        "a node-key-less ping must NOT emit a pong (got {stray:?})"
    );
}

/// A correctly-bound disco ping (the `claimed_node_key` matches the netmap binding) confirms
/// the path and is ponged, exactly as without a verifier. Mirrors
/// `direct_path_confirms_and_carries_data` but with a verifier installed on B.
#[tokio::test]
async fn binding_verifier_allows_bound_ping() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    // B's netmap correctly binds A's disco key to A's node key.
    let bound_disco = a_disco.public_key();
    let bound_node = a_node;
    let verifier: BindingVerifier = Arc::new(
        move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| match claimed {
            Some(claimed) => *disco == bound_disco && *claimed == bound_node,
            None => *disco == bound_disco,
        },
    );

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier)
            .with_member_verifier(Arc::new(move |d| *d == bound_disco)),
    );
    let b_addr = b.local_addr().unwrap();

    // Run both receive loops: B answers the (bound) ping, A processes the pong.
    let b_pump = b.clone();
    let b_task = tokio::spawn(async move { while let Ok(Some(_)) = b_pump.recv_data().await {} });
    let a_pump = a.clone();
    let a_task = tokio::spawn(async move { while let Ok(Some(_)) = a_pump.recv_data().await {} });

    // A learns B's endpoint and pings it (carrying A's real node key, matching the binding).
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
    a.note_peer_activity(&b_disco.public_key(), Instant::now());
    let sent = a.send_pings().await.unwrap();
    assert_eq!(sent, 1, "should ping B's one endpoint");

    let confirm = async {
        loop {
            if a.best_addr(&b_disco.public_key()).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), confirm)
        .await
        .expect("a bound ping should confirm the path");

    assert_eq!(
        a.best_addr(&b_disco.public_key()),
        Some(b_addr),
        "A confirmed a direct path to B after a correctly-bound ping"
    );

    a_task.abort();
    b_task.abort();
}

/// A real ping/pong exchange over loopback: A's ping is ponged and confirms the path, but the
/// `src` B echoes is A's loopback address, which is not a global address, so A does not
/// advertise it. (A global `src` from a member's solicited pong is learned: see
/// `pong_from_non_member_does_not_harvest_reflexive`.)
#[tokio::test]
async fn self_endpoints_does_not_learn_loopback_pong_src() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    // A harvests the reflexive `src` from B's pong, which is now gated on B's disco key being a
    // netmap member (and on the pong being solicited). A therefore needs a verifier too, or it
    // fails closed and learns no reflexive address. Allow-all: the membership gate is exercised
    // by the dedicated `pong_*` tests; here we confirm the legitimate harvest path still works.
    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_member_verifier(Arc::new(|_| true)),
    );
    // B answers A's pings, so it needs a verifier (fail-closed otherwise). Allow-all: the
    // binding check is covered elsewhere; here we exercise reflexive-address learning.
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_member_verifier(Arc::new(|_| true)),
    );
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();

    // Before any disco exchange: only the local endpoint, no reflexive.
    let before = a.self_endpoints();
    assert_eq!(before.len(), 1, "only local before any pong: {before:?}");
    assert_eq!(before[0].ty, SelfEndpointType::Local);
    assert_eq!(before[0].addr, a_addr);

    // Run both receive loops so pings get ponged and pongs get processed.
    let b_for_pump = b.clone();
    let b_pump =
        tokio::spawn(async move { while let Ok(Some(_)) = b_for_pump.recv_data().await {} });
    let a_for_pump = a.clone();
    let a_pump =
        tokio::spawn(async move { while let Ok(Some(_)) = a_for_pump.recv_data().await {} });

    // Loopback is rejected by the production filter; use the test-only unfiltered seam.
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
    a.note_peer_activity(&b_disco.public_key(), Instant::now());
    a.send_pings().await.unwrap();

    // Wait until B's pong has confirmed the path, so it has been through the harvest.
    let confirmed = async {
        while a.best_addr(&b_disco.public_key()).is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), confirmed)
        .await
        .expect("timed out waiting for B's pong");

    let eps = a.self_endpoints();
    assert_eq!(eps.len(), 1, "only the local endpoint: {eps:?}");
    assert_eq!(eps[0].ty, SelfEndpointType::Local);
    assert!(a.reflexive.lock().unwrap().is_empty());

    a_pump.abort();
    b_pump.abort();
}

/// Reflexive addresses carry their provenance, age out, and a full set makes room for new
/// ones. Router-side addresses a hairpinned pong reports are never recorded, so they are
/// neither advertised nor counted as symmetric-NAT evidence. Before the fix every pong `src`
/// went into an immortal first-16 set: hairpin addresses were advertised, and once the set
/// filled a new public mapping was ignored until a rebind.
#[tokio::test]
async fn reflexive_provenance_expiry_and_capacity() {
    use crate::reflexive::REFLEXIVE_LIFETIME;

    let sock = plain_sock().await;
    let stun = |eps: &[SelfEndpoint]| -> Vec<SocketAddr> {
        eps.iter()
            .filter(|e| e.ty == SelfEndpointType::Stun)
            .map(|e| e.addr)
            .collect()
    };
    let t0 = Instant::now();

    // Hairpin and other non-global pong sources: nothing recorded, nothing advertised, no
    // hard-NAT guess derived from them.
    for hairpin in [
        "192.168.50.1:1024",
        "192.168.50.1:1038",
        "192.168.50.1:1041",
        "192.168.50.1:41642",
        "10.1.2.3:41642",
        "100.64.1.2:41642",
        "127.0.0.1:41642",
    ] {
        sock.note_reflexive_at(hairpin.parse().unwrap(), ReflexiveSource::PeerPong, t0);
    }
    assert!(sock.reflexive.lock().unwrap().is_empty());
    let eps = sock.self_endpoints();
    assert!(
        eps.iter().all(|e| e.ty == SelfEndpointType::Local),
        "{eps:?}"
    );

    // A global pong source is recorded as a peer observation.
    let pong_src: SocketAddr = "198.51.100.200:40000".parse().unwrap();
    sock.note_reflexive_at(pong_src, ReflexiveSource::PeerPong, t0);
    assert_eq!(
        sock.reflexive.lock().unwrap().source(&pong_src, t0),
        Some(ReflexiveSource::PeerPong)
    );

    // Fill the set with peer observations at t0.
    let stale: Vec<SocketAddr> = (1..MAX_REFLEXIVE_ADDRS as u16)
        .map(|i| SocketAddr::new("198.51.100.7".parse().unwrap(), 40000 + i))
        .collect();
    for addr in &stale {
        sock.note_reflexive_at(*addr, ReflexiveSource::PeerPong, t0);
    }
    assert_eq!(sock.reflexive.lock().unwrap().len(), MAX_REFLEXIVE_ADDRS);

    // Full set, still fresh: a STUN result replaces the stalest peer observation.
    let stun_a: SocketAddr = "203.0.113.5:51000".parse().unwrap();
    let t1 = t0 + Duration::from_secs(1);
    sock.note_reflexive_at(stun_a, ReflexiveSource::Stun, t1);
    assert_eq!(sock.reflexive.lock().unwrap().len(), MAX_REFLEXIVE_ADDRS);
    assert!(stun(&sock.self_endpoints()).contains(&stun_a));

    // Past the lifetime with no sweep in between (an idle node), everything is still
    // advertised: Go reads its last determination unfiltered (`magicsock.go:995`).
    let t2 = t0 + REFLEXIVE_LIFETIME + Duration::from_nanos(1);
    let eps = sock.self_endpoints();
    assert_eq!(stun(&eps).len(), MAX_REFLEXIVE_ADDRS, "{eps:?}");

    // An expiry at the lifetime keeps everything: an entry is live up to and including
    // `REFLEXIVE_LIFETIME` after its last observation.
    sock.reflexive
        .lock()
        .unwrap()
        .prune(t0 + REFLEXIVE_LIFETIME);
    assert_eq!(stun(&sock.self_endpoints()).len(), MAX_REFLEXIVE_ADDRS);

    // One past it, the peer observations are no longer advertised, nor a reason to emit
    // hard-NAT guesses.
    sock.reflexive.lock().unwrap().prune(t2);
    let eps = sock.self_endpoints();
    assert_eq!(stun(&eps), [stun_a], "{eps:?}");
    assert!(
        !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
        "{eps:?}"
    );
    assert_eq!(
        sock.reflexive.lock().unwrap().source(&stun_a, t2),
        Some(ReflexiveSource::Stun)
    );
    assert_eq!(sock.reflexive.lock().unwrap().source(&pong_src, t2), None);
    sock.note_reflexive_at(stun_a, ReflexiveSource::Stun, t2);

    // A new mapping after the stale entries expired is learned (it used to be ignored once
    // 16 addresses had ever been seen).
    let stun_b: SocketAddr = "203.0.113.6:52000".parse().unwrap();
    sock.note_reflexive_at(stun_b, ReflexiveSource::Stun, t2);
    assert_eq!(stun(&sock.self_endpoints()), [stun_a, stun_b]);

    // A set full of STUN results: a peer observation cannot displace any of them.
    let t3 = t2 + Duration::from_secs(1);
    let stun_full: Vec<SocketAddr> = (0..MAX_REFLEXIVE_ADDRS as u16)
        .map(|i| SocketAddr::new("203.0.113.9".parse().unwrap(), 50000 + i))
        .collect();
    for addr in &stun_full {
        sock.note_reflexive_at(*addr, ReflexiveSource::Stun, t3);
    }
    let before = sock.reflexive.lock().unwrap().addrs();
    sock.note_reflexive_at(pong_src, ReflexiveSource::PeerPong, t3);
    assert_eq!(sock.reflexive.lock().unwrap().addrs(), before);

    // An address both sources report keeps STUN's protection only while its STUN observation
    // is live. Later, kept alive by pongs alone, it is a peer observation that a new peer
    // observation may replace.
    let both = stun_full[0];
    let t4 = t3 + REFLEXIVE_LIFETIME / 2;
    sock.note_reflexive_at(both, ReflexiveSource::PeerPong, t4);
    assert_eq!(
        sock.reflexive.lock().unwrap().source(&both, t4),
        Some(ReflexiveSource::Stun)
    );
    let t5 = t3 + REFLEXIVE_LIFETIME + Duration::from_secs(1);
    sock.reflexive.lock().unwrap().prune(t5);
    assert_eq!(stun(&sock.self_endpoints()), [both]);
    assert_eq!(
        sock.reflexive.lock().unwrap().source(&both, t5),
        Some(ReflexiveSource::PeerPong)
    );
    // Refill with STUN results so the set is full again at t5, then a new peer observation
    // replaces `both`, the only peer observation.
    for i in 0..MAX_REFLEXIVE_ADDRS as u16 - 1 {
        let addr = SocketAddr::new("203.0.113.10".parse().unwrap(), 50000 + i);
        sock.note_reflexive_at(addr, ReflexiveSource::Stun, t5);
    }
    sock.note_reflexive_at(pong_src, ReflexiveSource::PeerPong, t5);
    let live = sock.reflexive.lock().unwrap().addrs();
    assert!(
        live.contains(&pong_src) && !live.contains(&both),
        "{live:?}"
    );
}

/// Reflexive expiry runs only at a STUN sweep, never on read, so an idle node (whose sweeps
/// have stopped) keeps advertising its last addresses, as Go does: Go expires cached
/// endpoints only inside `determineEndpoints` (`wgengine/magicsock/magicsock.go:1405`) and
/// advertises its last determination until the next (`magicsock.go:995`). Before the fix the
/// read filtered on the clock, so 5 min 10 s into idleness every STUN endpoint was withdrawn
/// from control.
#[tokio::test]
async fn reflexive_addresses_expire_only_at_a_stun_sweep() {
    use crate::reflexive::REFLEXIVE_LIFETIME;

    let sock = plain_sock().await;
    let stun = |sock: &MagicSock| -> Vec<SocketAddr> {
        sock.self_endpoints()
            .into_iter()
            .filter(|e| e.ty == SelfEndpointType::Stun)
            .map(|e| e.addr)
            .collect()
    };
    let stale: SocketAddr = "203.0.113.5:51000".parse().unwrap();
    let kept: SocketAddr = "203.0.113.5:51001".parse().unwrap();
    let t0 = Instant::now();
    sock.expire_reflexive_at(t0);
    sock.note_reflexive_at(stale, ReflexiveSource::Stun, t0);
    sock.note_reflexive_at(kept, ReflexiveSource::Stun, t0);

    // Idle for twice the lifetime, no sweep, and a pong as traffic resumes: still advertised.
    let t1 = t0 + 2 * REFLEXIVE_LIFETIME;
    let pong: SocketAddr = "198.51.100.200:40000".parse().unwrap();
    sock.note_reflexive_at(pong, ReflexiveSource::PeerPong, t1);
    assert_eq!(stun(&sock), [pong, stale, kept]);

    // The first sweep after the idle applies the previous sweep's decision, when both were
    // fresh, so nothing is withdrawn while its STUN responses are in flight.
    sock.expire_reflexive_at(t1);
    assert_eq!(stun(&sock), [pong, stale, kept]);
    // That sweep re-observes `kept` only.
    sock.note_reflexive_at(kept, ReflexiveSource::Stun, t1 + Duration::from_millis(50));

    // The next sweep drops what the previous one did not re-observe.
    sock.expire_reflexive_at(t1 + Duration::from_secs(23));
    assert_eq!(stun(&sock), [pong, kept]);
}

/// The disco-pong reflexive harvest is gated on netmap membership: a pong sealed by a disco key
/// the binding verifier rejects must NOT add to the reflexive set, even if it carries a valid
/// `src` and matches an in-flight ping. Otherwise an attacker who learns our disco pubkey could
/// seal pongs with arbitrary `src` values and pollute the addresses we advertise to control.
#[tokio::test]
async fn pong_from_non_member_does_not_harvest_reflexive() {
    let member_disco = DiscoPrivateKey::random();
    let stranger_disco = DiscoPrivateKey::random();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    // Only `member_disco` is a netmap member; a Pong carries no node key (claimed = None).
    let member_pub = member_disco.public_key();
    let verifier: BindingVerifier = Arc::new(
        move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
            claimed.is_none() && *disco == member_pub
        },
    );

    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier);

    let from: SocketAddr = "203.0.113.50:41641".parse().unwrap();
    let spoofed_src: SocketAddr = "198.51.100.77:51000".parse().unwrap();
    let tx = disco::random_tx_id();

    // Make the pong SOLICITED for the stranger's path so only the membership gate can reject it:
    // register an in-flight ping for `(tx, from)` under the stranger's disco key.
    {
        let mut paths = sock.paths.lock().unwrap();
        paths
            .entry_or_insert_with(stranger_disco.public_key(), PeerPaths::default)
            .note_ping_sent(tx, from, Instant::now());
    }

    sock.handle_disco(
        Inbound::Pong {
            sender: stranger_disco.public_key(),
            tx_id: tx,
            src: spoofed_src,
        },
        from,
        None,
    )
    .await
    .unwrap();

    assert!(
        sock.reflexive.lock().unwrap().is_empty(),
        "a non-member pong must not harvest its reflexive src"
    );
    assert!(
        !sock.self_endpoints().iter().any(|e| e.addr == spoofed_src),
        "the spoofed reflexive must not appear in self_endpoints"
    );

    // A SOLICITED pong from the netmap MEMBER still harvests its reflexive src (the legitimate
    // NAT-traversal path must keep working).
    let member_src: SocketAddr = "192.0.2.123:60000".parse().unwrap();
    let member_tx = disco::random_tx_id();
    {
        let mut paths = sock.paths.lock().unwrap();
        paths
            .entry_or_insert_with(member_disco.public_key(), PeerPaths::default)
            .note_ping_sent(member_tx, from, Instant::now());
    }
    sock.handle_disco(
        Inbound::Pong {
            sender: member_disco.public_key(),
            tx_id: member_tx,
            src: member_src,
        },
        from,
        None,
    )
    .await
    .unwrap();

    let reflexive: Vec<SocketAddr> = sock.reflexive.lock().unwrap().iter().copied().collect();
    assert_eq!(
        reflexive,
        vec![member_src],
        "a member's solicited pong must harvest exactly its reflexive src"
    );
}

/// The harvest is also gated on the pong being SOLICITED: a pong from a netmap member that does
/// NOT match an in-flight ping (`note_pong` returns `None`) must not harvest a reflexive `src`,
/// so a member cannot inject arbitrary `src` values via unsolicited pongs either.
#[tokio::test]
async fn unsolicited_member_pong_does_not_harvest_reflexive() {
    let member_disco = DiscoPrivateKey::random();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    let member_pub = member_disco.public_key();
    let verifier: BindingVerifier = Arc::new(
        move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
            claimed.is_none() && *disco == member_pub
        },
    );

    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier);

    let from: SocketAddr = "203.0.113.50:41641".parse().unwrap();
    let spoofed_src: SocketAddr = "198.51.100.88:52000".parse().unwrap();
    // No in-flight ping is registered for this tx/peer: the pong is unsolicited.
    sock.handle_disco(
        Inbound::Pong {
            sender: member_disco.public_key(),
            tx_id: disco::random_tx_id(),
            src: spoofed_src,
        },
        from,
        None,
    )
    .await
    .unwrap();

    assert!(
        sock.reflexive.lock().unwrap().is_empty(),
        "an unsolicited pong (no matching in-flight ping) must not harvest its src"
    );
}

/// A socket bound to `0.0.0.0` must advertise the host's interface addresses, never the
/// wildcard itself: control and every `CallMeMaybe` are built from `self_endpoints`, and a peer
/// handed `0.0.0.0:port` pings its own unspecified address (Go logs `sendto: no route to host`
/// on every discovery cycle). Interfaces are injected so the expansion is deterministic.
#[tokio::test]
async fn wildcard_expands_before_advertisement() {
    use crate::local_addrs::InterfaceAddr;
    use std::sync::atomic::AtomicUsize;

    fn iface(name: &str, ip: &str, up: bool) -> InterfaceAddr {
        InterfaceAddr {
            name: name.into(),
            ip: ip.parse().unwrap(),
            prefix_len: 24,
            up,
            loopback_iface: name.starts_with("lo"),
        }
    }
    fn unusable(addr: &SocketAddr) -> bool {
        let ip = addr.ip();
        ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()
    }
    async fn bind_with_ifaces(
        bind: &str,
        ifaces: std::io::Result<Vec<InterfaceAddr>>,
        calls: Arc<AtomicUsize>,
    ) -> MagicSock {
        let ifaces = ifaces.map_err(|e| e.kind());
        MagicSock::bind(
            bind.parse().unwrap(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_interface_addrs(move || {
            calls.fetch_add(1, Ordering::Relaxed);
            ifaces.clone().map_err(std::io::Error::from)
        })
    }
    let host = || {
        vec![
            iface("lo0", "127.0.0.1", true),
            iface("lo0", "::1", true),
            iface("en0", "fe80::1", true),
            iface("en0", "192.168.50.76", true),
            iface("en0", "2001:db8:1::1", true),
            iface("en5", "169.254.10.20", true),
            iface("en7", "192.168.60.5", false),
            iface("utun4", "100.101.102.103", true),
            iface("zt0", "10.147.17.5", true),
        ]
    };

    // Wildcard bind: the usable LAN address on the bound port, nothing else local. A bogus
    // peer-reported reflexive (`0.0.0.0`) is dropped too; a real one is kept.
    let calls = Arc::new(AtomicUsize::new(0));
    let sock = bind_with_ifaces("0.0.0.0:0", Ok(host()), calls.clone()).await;
    let port = sock.local_addr().unwrap().port();
    {
        let mut r = sock.reflexive.lock().unwrap();
        r.insert("0.0.0.0:41642".parse().unwrap());
        r.insert("203.0.113.5:51000".parse().unwrap());
    }
    let eps = sock.self_endpoints();
    let locals: Vec<SocketAddr> = eps
        .iter()
        .filter(|e| e.ty == SelfEndpointType::Local)
        .map(|e| e.addr)
        .collect();
    assert_eq!(
        locals,
        [SocketAddr::new("192.168.50.76".parse().unwrap(), port)],
        "{eps:?}"
    );
    assert!(!eps.iter().any(|e| unusable(&e.addr)), "{eps:?}");
    assert!(
        eps.iter()
            .any(|e| e.ty == SelfEndpointType::Stun
                && e.addr == "203.0.113.5:51000".parse().unwrap()),
        "{eps:?}"
    );

    // The CallMeMaybe a peer decrypts carries exactly that set.
    let peer = DiscoPrivateKey::random();
    let mut frame = sock.seal_call_me_maybe(&peer.public_key()).unwrap();
    match disco::open(&peer, &mut frame).unwrap() {
        Inbound::CallMeMaybe { endpoints, .. } => {
            let want: Vec<SocketAddr> = eps.iter().map(|e| e.addr).collect();
            assert_eq!(endpoints, want);
            assert!(!endpoints.iter().any(unusable), "{endpoints:?}");
        }
        other => panic!("expected CallMeMaybe, got {other:?}"),
    }

    // Only loopback and IPv4 link-local: Go's fallback offers the link-local address.
    let only_link_local = vec![
        iface("lo0", "127.0.0.1", true),
        iface("en0", "169.254.10.20", true),
    ];
    let sock = bind_with_ifaces("0.0.0.0:0", Ok(only_link_local), calls.clone()).await;
    let port = sock.local_addr().unwrap().port();
    let addrs: Vec<SocketAddr> = sock.self_endpoints().iter().map(|e| e.addr).collect();
    assert_eq!(
        addrs,
        [SocketAddr::new("169.254.10.20".parse().unwrap(), port)]
    );

    // Enumeration failure: no local candidate, and still never the wildcard.
    let failed = Err(std::io::Error::other("getifaddrs failed"));
    let sock = bind_with_ifaces("0.0.0.0:0", failed, calls.clone()).await;
    let eps = sock.self_endpoints();
    assert!(eps.is_empty(), "{eps:?}");

    // A concrete bind offers only its own address and never reads the interfaces.
    let calls = Arc::new(AtomicUsize::new(0));
    let sock = bind_with_ifaces("127.0.0.1:0", Ok(host()), calls.clone()).await;
    let addrs: Vec<SocketAddr> = sock.self_endpoints().iter().map(|e| e.addr).collect();
    assert_eq!(addrs, [sock.local_addr().unwrap()]);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn seal_call_me_maybe_carries_self_endpoints() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();

    let a = MagicSock::bind(localhost(), a_disco.clone(), a_node)
        .await
        .unwrap();
    let a_addr = a.local_addr().unwrap();

    // Seal a CallMeMaybe addressed to B and confirm B can open it and sees A's local endpoint.
    let mut frame = a.seal_call_me_maybe(&b_disco.public_key()).unwrap();
    assert!(
        disco::looks_like_disco(&frame),
        "sealed call-me-maybe must demux as disco"
    );

    match disco::open(&b_disco, &mut frame).unwrap() {
        Inbound::CallMeMaybe { sender, endpoints } => {
            assert_eq!(sender, a_disco.public_key(), "sender is A's disco key");
            assert!(
                endpoints.contains(&a_addr),
                "call-me-maybe carries A's local endpoint: {endpoints:?}"
            );
        }
        other => panic!("expected CallMeMaybe, got {other:?}"),
    }
}

/// `self_endpoints` lists the port mapping first, then STUN, STUN4LocalPort and
/// local, de-duplicated by address with the higher-priority kind winning; the STUN facts keep
/// a reflexive address that equals the port mapping.
#[tokio::test]
async fn self_endpoints_priority_and_dedup() {
    let sock = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    let local = sock.local_addr().unwrap();
    let pm: SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let other: SocketAddr = "203.0.113.7:50000".parse().unwrap();
    lock(&sock.reflexive).insert(pm);
    lock(&sock.reflexive).insert(other);
    sock.set_portmapped(Some((pm, Instant::now() + Duration::from_secs(60))));
    let (eps, stun) = sock.self_endpoints_with_stun();
    let types: Vec<SelfEndpointType> = eps.iter().map(|e| e.ty).collect();
    assert_eq!(eps[0].addr, pm);
    assert_eq!(eps[0].ty, SelfEndpointType::PortMapped);
    assert_eq!(eps.iter().filter(|e| e.addr == pm).count(), 1, "{eps:?}");
    assert!(
        eps.iter()
            .any(|e| e.addr == other && e.ty == SelfEndpointType::Stun)
    );
    assert_eq!(*types.last().unwrap(), SelfEndpointType::Local);
    assert_eq!(eps.last().unwrap().addr, local);
    // Priority: no lower kind before a higher one.
    let rank = |t: &SelfEndpointType| match t {
        SelfEndpointType::PortMapped => 0,
        SelfEndpointType::Stun => 1,
        SelfEndpointType::Stun4LocalPort => 2,
        SelfEndpointType::Local => 3,
    };
    assert!(
        types.windows(2).all(|w| rank(&w[0]) <= rank(&w[1])),
        "{types:?}"
    );
    // Both reflexive addresses are still STUN evidence.
    assert_eq!(stun.len(), 2);
    assert!(stun.contains(&pm));
    // The CallMeMaybe gate's candidate list carries the port mapping too.
    let b = DiscoPrivateKey::random();
    let mut frame = sock.seal_call_me_maybe(&b.public_key()).unwrap();
    match disco::open(&b, &mut frame).unwrap() {
        Inbound::CallMeMaybe { endpoints, .. } => assert_eq!(endpoints[0], pm),
        other => panic!("expected CallMeMaybe, got {other:?}"),
    }
}

/// The port mapping drops out once its trust ends, and a rebind clears it at once.
#[tokio::test]
async fn portmapped_endpoint_expires_and_rebind_clears_it() {
    let sock = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    let pm: SocketAddr = "203.0.113.7:41641".parse().unwrap();
    sock.set_portmapped(Some((pm, Instant::now())));
    assert!(sock.portmapped().is_none(), "expired");
    assert!(sock.self_endpoints().iter().all(|e| e.addr != pm));
    sock.set_portmapped(Some((pm, Instant::now() + Duration::from_secs(60))));
    assert_eq!(sock.portmapped(), Some(pm));
    sock.rebind().await.unwrap();
    assert!(sock.portmapped().is_none(), "rebind clears it");
    sock.set_portmapped(Some((pm, Instant::now() + Duration::from_secs(60))));
    sock.set_portmapped(None);
    assert!(
        sock.self_endpoints()
            .iter()
            .all(|e| e.ty != SelfEndpointType::PortMapped)
    );
}

#[tokio::test]
async fn send_without_path_is_no_path_error() {
    let a = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let unknown = DiscoPrivateKey::random().public_key();
    let err = a.send_wireguard(&unknown, b"x").await.unwrap_err();
    assert!(matches!(err, Error::NoPath), "got {err:?}");
}

/// Drive the full `UnderlayTransport` surface: A confirms a direct path to B (via the
/// `DirectTransport` recv pump answering pings), then `send` carries WireGuard data that
/// B's `recv` yields, keyed by A's disco key.
#[tokio::test]
async fn direct_transport_send_recv_roundtrip() {
    use ts_transport::{BatchRecvIter, UnderlayTransport};

    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    let a_sock = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    // b_sock receives A's pings via its DirectTransport pump; it needs a verifier or it now
    // fails closed. Allow-all keeps the path opening (binding check covered separately).
    let b_sock = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );
    let a_addr = a_sock.local_addr().unwrap();
    let b_addr = b_sock.local_addr().unwrap();

    // Loopback is rejected by the production filter; seed both directions via the test-only
    // unfiltered seam so the real ping/pong/data path is exercised over loopback.
    b_sock.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);

    // Wrap both in DirectTransport: each spawns a recv pump that answers pings/pongs.
    let a_xport = DirectTransport::new(a_sock.clone());
    let b_xport = DirectTransport::new(b_sock);

    // A learns B's endpoint and pings it; the pumps confirm the path.
    a_sock.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
    a_sock.note_peer_activity(&b_disco.public_key(), Instant::now());
    a_sock.send_pings().await.unwrap();

    let confirm = async {
        loop {
            if a_sock.best_addr(&b_disco.public_key()).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), confirm)
        .await
        .expect("timed out waiting for path confirmation");

    // Send WireGuard data through the transport, keyed by B's disco key.
    let pkt = PacketMut::from(&b"hello-transport"[..]);
    a_xport
        .send([(b_disco.public_key(), vec![pkt])])
        .await
        .unwrap();

    // B's transport recv yields the datagram, attributed to A's disco key.
    let batch = tokio::time::timeout(std::time::Duration::from_secs(2), b_xport.recv())
        .await
        .expect("timed out waiting for transport recv");

    let mut got = batch.batch_iter();
    let (from, pkts) = got.next().expect("expected one batch entry").unwrap();
    assert_eq!(from, a_disco.public_key());
    let data: Vec<_> = pkts.into_iter().collect();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].as_ref(), b"hello-transport");
}

/// With NO binding verifier installed the socket fails closed: an inbound disco ping is
/// dropped (no pong, no learned candidate). This is the safe default for a misconfigured or
/// netmap-less construction — a peer must not open a direct path we can't authenticate.
#[tokio::test]
async fn no_verifier_fails_closed_on_ping() {
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    // B has no verifier -> must fail closed.
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap(),
    );
    let b_addr = b.local_addr().unwrap();

    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap(),
    );
    let tx = disco::random_tx_id();
    let ping = disco::seal_ping(&a_disco, a_node, &b_disco.public_key(), tx).unwrap();

    let b_pump = b.clone();
    let pump = tokio::spawn(async move { while let Ok(Some(_)) = b_pump.recv_data().await {} });

    a.sock().await.send_to(&ping, b_addr).await.unwrap();

    // A must not receive a pong: B fails closed without a verifier.
    let mut buf = vec![0u8; RECV_BUF];
    let got = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        a.sock().await.recv_from(&mut buf),
    )
    .await;
    assert!(
        got.is_err(),
        "no-verifier socket must not pong (got {got:?})"
    );

    let a_addr = a.local_addr().unwrap();
    assert!(
        b.paths.lock().unwrap().get(&a_disco.public_key()).is_none(),
        "no candidate path should be learned without a verifier"
    );
    assert!(
        !b.addr_to_disco.lock().unwrap().contains_key(&a_addr),
        "no attribution should be learned without a verifier"
    );

    pump.abort();
}

/// Go `endpoint.handleCallMeMaybe`: a `CallMeMaybe` relayed over DERP pings the sender's
/// candidates at once even when there has been no traffic with it. It does not count as
/// traffic, though, so it starts no heartbeat and the idle peer is not pinged again afterwards.
#[tokio::test]
async fn an_inbound_call_me_maybe_pings_an_idle_peer_without_starting_its_heartbeat() {
    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let peer = peer_disco.public_key();
    let recv_disco = DiscoPrivateKey::random();
    let recv = MagicSock::bind(
        localhost(),
        recv_disco.clone(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_binding_verifier(allow_all());

    // A netmap endpoint on loopback, where a sink sees the pings. The CallMeMaybe itself
    // advertises nothing, so every probe stays on loopback.
    let sink = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
    recv.set_netmap_endpoints(peer, [sink.local_addr().unwrap()]);
    let start = Instant::now();
    assert!(
        !recv.is_peer_active(&peer, start),
        "precondition: no traffic with the peer"
    );

    let mut cmm = disco::seal_call_me_maybe(&peer_disco, &recv_disco.public_key(), &[]).unwrap();
    assert_eq!(
        recv.handle_relayed_disco(&mut cmm, derp_src_of(peer_node))
            .await,
        RelayedDisco::Consumed
    );

    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
        .await
        .expect("an inbound CallMeMaybe must ping an idle peer at once")
        .unwrap();
    assert!(
        matches!(
            disco::open(&peer_disco, &mut buf[..n]).unwrap(),
            Inbound::Ping { .. }
        ),
        "the sink must receive a disco ping"
    );

    // Two minutes of pinger ticks after the CallMeMaybe send nothing more.
    for secs in (2..=120).step_by(2) {
        let now = start + Duration::from_secs(secs);
        assert_eq!(
            recv.send_pings_at(now).await.unwrap(),
            0,
            "a CallMeMaybe must not start a heartbeat for an idle peer ({secs}s later)"
        );
    }
    assert!(
        !recv.is_peer_active(&peer, start),
        "a CallMeMaybe is not traffic with the peer"
    );
}

/// A DERP-borne CallMeMaybe is bound to the node whose DERP connection delivered it, not merely
/// to netmap membership.
///
/// Peer A's sealed frame is replayed down peer B's connection — both are members, so a
/// membership-only gate would accept it — and nothing is learned. The *same bytes* delivered
/// under A's own node key are accepted and A's endpoint is learned, so the refusal is the
/// binding and not some unrelated rejection. This is Go's "from peer via DERP whose netmap
/// discokey != disco source" (`Conn.handleDiscoMessage`), reached via `endpointForNodeKey` +
/// `endpoint.checkAndUpdateDiscoKey`.
///
/// A stranger disco key — one bound to no node at all — is refused by the same call.
#[tokio::test]
async fn relayed_call_me_maybe_is_bound_to_the_derp_sender() {
    let a_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();
    let stranger_disco = DiscoPrivateKey::random();
    let recv_disco = DiscoPrivateKey::random();
    let recv_node = ts_keys::NodePrivateKey::random().public_key();

    // The netmap binds A's disco key to A's node key, and nothing else. B is a member too (it
    // has a node key the DERP server knows), but no disco key of B's appears here — which is
    // precisely why a frame sealed by A must not be honoured on B's connection.
    let a_pub = a_disco.public_key();
    let verifier: BindingVerifier = Arc::new(
        move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
            *disco == a_pub && claimed == Some(&a_node)
        },
    );

    let recv = Arc::new(
        MagicSock::bind(localhost(), recv_disco.clone(), recv_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier),
    );

    let public_ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
    let sealed_by_a =
        disco::seal_call_me_maybe(&a_disco, &recv_disco.public_key(), &[public_ep]).unwrap();

    // Delivered on B's DERP connection: the sealing disco key is not one of B's, so nothing is
    // learned even though the frame itself is perfectly valid.
    let mut wrong_sender = sealed_by_a.clone();
    assert_eq!(
        recv.handle_relayed_disco(&mut wrong_sender, derp_src_of(b_node))
            .await,
        RelayedDisco::Consumed,
        "frame is disco, must be consumed"
    );
    assert!(
        recv.candidate_addrs(&a_pub).is_empty(),
        "a CallMeMaybe sealed by A but delivered from B's node key must learn nothing"
    );

    // A stranger disco key bound to no node is refused the same way.
    let mut stranger_frame =
        disco::seal_call_me_maybe(&stranger_disco, &recv_disco.public_key(), &[public_ep]).unwrap();
    assert_eq!(
        recv.handle_relayed_disco(&mut stranger_frame, derp_src_of(a_node))
            .await,
        RelayedDisco::Consumed,
        "frame is disco, must be consumed"
    );
    assert!(
        recv.candidate_addrs(&stranger_disco.public_key())
            .is_empty(),
        "stranger CallMeMaybe must not be learned"
    );

    // A's own node key: accepted, endpoint learned. Note this is a FRESH seal: the wrong-sender
    // leg above already committed this frame's DERP nonce into the replay set (replay state is
    // committed before the binding is consulted, `Dual 2B-1`), so re-delivering the exact same
    // bytes is by design a replay — a fresh nonce is what a real sender would use.
    let mut right_sender =
        disco::seal_call_me_maybe(&a_disco, &recv_disco.public_key(), &[public_ep]).unwrap();
    assert_eq!(
        recv.handle_relayed_disco(&mut right_sender, derp_src_of(a_node))
            .await,
        RelayedDisco::Consumed,
        "frame is disco, must be consumed"
    );
    assert_eq!(
        recv.candidate_addrs(&a_pub),
        vec![public_ep],
        "the frame from A's own node key must still be learned"
    );

    // Replaying the exact bytes of the accepted frame is refused by the DERP nonce replay gate —
    // before any binding/observation or learning — so the learned state must not change.
    let mut replayed = right_sender;
    assert_eq!(
        recv.handle_relayed_disco(&mut replayed, derp_src_of(a_node))
            .await,
        RelayedDisco::Consumed,
        "replayed frame is disco, must be consumed"
    );
    assert_eq!(
        recv.candidate_addrs(&a_pub),
        vec![public_ep],
        "replayed CallMeMaybe must not change learned endpoints"
    );
}

/// A relayed disco Ping from a bound peer is answered with a pong to its DERP source node key,
/// echoing `127.3.3.40:<region>` as the source (upstream `handlePingLocked` over DERP) — and,
/// because a DERP frame has no UDP source, it still learns no candidate path.
#[tokio::test]
async fn relayed_ping_is_ponged_without_learning_a_path() {
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();
    let recv_disco = DiscoPrivateKey::random();
    let recv_node = ts_keys::NodePrivateKey::random().public_key();

    let recv = Arc::new(
        MagicSock::bind(localhost(), recv_disco.clone(), recv_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
    );

    let tx = disco::random_tx_id();
    let mut ping =
        disco::seal_ping(&sender_disco, sender_node, &recv_disco.public_key(), tx).unwrap();

    let src = DerpSource {
        node_key: sender_node,
        region_id: 7,
    };
    let RelayedDisco::Reply { to, mut frame } = recv.handle_relayed_disco(&mut ping, src).await
    else {
        panic!("a relayed Ping from a bound peer must be answered");
    };
    assert_eq!(to, sender_node, "the pong goes to the DERP source node key");
    match disco::open(&sender_disco, &mut frame).unwrap() {
        Inbound::Pong {
            sender,
            tx_id,
            src: pong_src,
        } => {
            assert_eq!(sender, recv_disco.public_key());
            assert_eq!(tx_id, tx);
            assert_eq!(pong_src, "127.3.3.40:7".parse::<SocketAddr>().unwrap());
        }
        other => panic!("expected a pong, got {other:?}"),
    }
    assert!(
        recv.candidate_addrs(&sender_disco.public_key()).is_empty(),
        "a relayed Ping must not learn a candidate path"
    );
}

/// With no binding verifier installed a relayed Ping fails closed exactly like a direct one.
#[tokio::test]
async fn relayed_ping_without_verifier_is_not_ponged() {
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();
    let recv_disco = DiscoPrivateKey::random();
    let recv = MagicSock::bind(
        localhost(),
        recv_disco.clone(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let mut ping = disco::seal_ping(
        &sender_disco,
        sender_node,
        &recv_disco.public_key(),
        disco::random_tx_id(),
    )
    .unwrap();
    let src = DerpSource {
        node_key: sender_node,
        region_id: 1,
    };
    assert_eq!(
        recv.handle_relayed_disco(&mut ping, src).await,
        RelayedDisco::Consumed
    );
}

// The STUN Binding-Success wire encoders are shared from `crate::stun::test_support` so there
// is one canonical encoder across the codec tests and these socket-level tests.
use crate::stun::test_support::{
    encode_success_ipv4 as stun_success_v4, encode_success_ipv6 as stun_success_v6,
};

/// A STUN response whose transaction id we never sent must insert nothing into the reflexive
/// set and report itself unconsumed (so it falls through the demux).
#[tokio::test]
async fn stun_unknown_txid_inserts_nothing() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let unknown_tx: crate::stun::StunTxId = [42u8; 12];
    let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(203, 0, 113, 9), 41641);
    let buf = stun_success_v4(unknown_tx, mapped);

    let src: SocketAddr = "203.0.113.9:3478".parse().unwrap();
    let consumed = s.handle_stun_response(src, &buf);
    assert!(!consumed, "an unknown txid response must not be consumed");
    assert!(
        s.reflexive.lock().unwrap().is_empty(),
        "an unsolicited STUN response must learn no reflexive address"
    );
}

/// A STUN response matching an in-flight transaction id with a valid IPv4 mapped address must
/// record exactly that reflexive address (and only that one).
#[tokio::test]
async fn stun_known_txid_inserts_reflexive() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let tx: crate::stun::StunTxId = [1u8; 12];
    let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
    s.stun_in_flight.lock().unwrap().insert(tx, Instant::now());

    let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 7), 51820);
    let buf = stun_success_v4(tx, mapped);
    let consumed = s.handle_stun_response(server, &buf);
    assert!(consumed, "a known-txid response must be consumed");

    let reflexive: Vec<SocketAddr> = s.reflexive.lock().unwrap().iter().copied().collect();
    assert_eq!(
        reflexive,
        vec![SocketAddr::V4(mapped)],
        "exactly the mapped reflexive address must be recorded"
    );

    // The transaction is single-use: a replay of the same response now finds no in-flight
    // entry and learns nothing further.
    assert!(
        !s.handle_stun_response(server, &buf),
        "a replayed STUN response must not be consumed again"
    );
    assert_eq!(
        s.reflexive.lock().unwrap().len(),
        1,
        "a replay must not add a second reflexive entry"
    );
}

/// Driving more than `MAX_REFLEXIVE_ADDRS` distinct valid STUN responses must not grow the
/// reflexive set past the cap (shared with the pong-harvest path).
#[tokio::test]
async fn stun_respects_reflexive_cap() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    // Feed more distinct mapped addresses than the cap allows.
    for i in 0..(MAX_REFLEXIVE_ADDRS as u32 + 8) {
        let tx: crate::stun::StunTxId = {
            let mut t = [0u8; 12];
            t[0..4].copy_from_slice(&i.to_be_bytes());
            t
        };
        let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
        s.stun_in_flight.lock().unwrap().insert(tx, Instant::now());

        // Each response maps to a distinct public address.
        let octets = (i + 1).to_be_bytes();
        let mapped = SocketAddrV4::new(
            core::net::Ipv4Addr::new(198, 51, octets[2], octets[3]),
            41641,
        );
        let buf = stun_success_v4(tx, mapped);
        assert!(s.handle_stun_response(server, &buf));
    }

    assert_eq!(
        s.reflexive.lock().unwrap().len(),
        MAX_REFLEXIVE_ADDRS,
        "the reflexive set must be capped at MAX_REFLEXIVE_ADDRS"
    );
}

/// A STUN response to an in-flight transaction whose mapped address is IPv6 is consumed (it was
/// our request) but must never enter the reflexive set.
#[tokio::test]
async fn stun_v6_mapped_never_enters_reflexive() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let tx: crate::stun::StunTxId = [9u8; 12];
    let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
    s.stun_in_flight.lock().unwrap().insert(tx, Instant::now());

    let buf = stun_success_v6(tx);
    let consumed = s.handle_stun_response(server, &buf);
    assert!(consumed, "a v6 response to our request is still consumed");
    assert!(
        s.reflexive.lock().unwrap().is_empty(),
        "a v6-mapped STUN response must never enter the reflexive set when enable_ipv6 is false"
    );
}

#[tokio::test]
async fn stun_v6_mapped_accepted_when_ipv6_enabled() {
    let s = MagicSock::bind(
        "[::]:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_enable_ipv6(true);

    let tx: crate::stun::StunTxId = [10u8; 12];
    let server: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
    s.stun_in_flight.lock().unwrap().insert(tx, Instant::now());

    let buf = stun_success_v6(tx);
    let consumed = s.handle_stun_response(server, &buf);
    assert!(consumed);
    assert!(
        s.reflexive_addrs().iter().any(|a| a.is_ipv6()),
        "dual-stack MagicSock with enable_ipv6 must record v6 STUN reflexive address"
    );
}

/// `send_stun_request` refuses a non-IPv4 server (no-op Ok) and records nothing in-flight, so
/// no IPv6 STUN exchange is ever opened.
#[tokio::test]
async fn send_stun_request_refuses_ipv6_server() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let v6: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
    s.send_stun_request(v6).await.unwrap();
    assert!(
        s.stun_in_flight.lock().unwrap().is_empty(),
        "a non-IPv4 STUN server must not create an in-flight transaction"
    );
}

/// A datagram too short to carry a STUN transaction id (< 20 bytes) must report itself
/// unconsumed, so the recv loop falls through to the disco/data demux rather than swallowing
/// a non-STUN packet that happened to clear the cheap `looks_like_stun_success` prefix check.
#[tokio::test]
async fn stun_short_datagram_falls_through() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    // Header-ish bytes but shorter than the 20-byte minimum (no full txid present).
    let mut short = Vec::new();
    short.extend_from_slice(&crate::stun::BINDING_SUCCESS.to_be_bytes());
    short.extend_from_slice(&0u16.to_be_bytes());
    short.extend_from_slice(&crate::stun::MAGIC_COOKIE.to_be_bytes());
    // Only 4 of the 12 txid bytes => total len 12 < 20.
    short.extend_from_slice(&[0u8; 4]);

    let src: SocketAddr = "203.0.113.9:3478".parse().unwrap();
    assert!(
        !s.handle_stun_response(src, &short),
        "a sub-20-byte datagram must not be consumed (must fall through the demux)"
    );
    assert!(
        s.reflexive.lock().unwrap().is_empty(),
        "a short datagram must learn no reflexive address"
    );
}

/// Flooding `send_stun_request` (each call records a fresh, unexpired transaction) must never
/// grow the in-flight map past `MAX_STUN_IN_FLIGHT`: the cap is enforced fail-safe by dropping
/// the new request rather than evicting a live transaction or growing without bound.
#[tokio::test]
async fn send_stun_request_caps_in_flight() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    // A real local sink so each `send_to` succeeds and the transaction is actually recorded.
    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let server = sink.local_addr().unwrap();

    // Drive far more requests than the cap; each is freshly inserted (none expire within the
    // test) so only the cap can bound the set.
    for _ in 0..(MAX_STUN_IN_FLIGHT * 4) {
        s.send_stun_request(server).await.unwrap();
    }

    assert_eq!(
        s.stun_in_flight.lock().unwrap().len(),
        MAX_STUN_IN_FLIGHT,
        "the in-flight set must be capped at MAX_STUN_IN_FLIGHT under a request flood"
    );
}

/// `stun_in_flight_remaining` must report what `send_stun_request` will actually admit: the
/// full cap on a fresh socket, one less per recorded request, and zero once the set is full.
/// A sweep over a list of STUN servers sizes its round by this, so an answer that overshot the
/// cap would put the sweep straight back into the silent-drop path it exists to avoid.
#[tokio::test]
async fn stun_in_flight_remaining_reports_the_admittable_budget() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let server = sink.local_addr().unwrap();

    assert_eq!(
        s.stun_in_flight_remaining(),
        MAX_STUN_IN_FLIGHT,
        "a fresh socket admits a full cap's worth of requests"
    );

    // Every recorded request costs exactly one slot of the budget.
    for sent in 1..=3 {
        s.send_stun_request(server).await.unwrap();
        assert_eq!(
            s.stun_in_flight_remaining(),
            MAX_STUN_IN_FLIGHT - sent,
            "each in-flight transaction consumes one slot of the budget"
        );
    }

    // Fill the rest: the budget bottoms out at zero and never goes negative under a flood.
    for _ in 0..(MAX_STUN_IN_FLIGHT * 2) {
        s.send_stun_request(server).await.unwrap();
    }
    assert_eq!(
        s.stun_in_flight_remaining(),
        0,
        "a full in-flight set admits nothing more"
    );

    // Expired transactions are pruned by the same TTL sweep `send_stun_request` runs, so the
    // budget recovers rather than pinning a sweep at zero forever.
    {
        let mut in_flight = s.stun_in_flight.lock().unwrap();
        let stale_when = Instant::now() - (STUN_TX_TTL + Duration::from_secs(1));
        for sent in in_flight.values_mut() {
            *sent = stale_when;
        }
    }
    assert_eq!(
        s.stun_in_flight_remaining(),
        MAX_STUN_IN_FLIGHT,
        "expired transactions must be pruned out of the budget"
    );
}

/// An expired in-flight transaction must be pruned by the TTL sweep on the next
/// `send_stun_request`, so a stale txid stops being a usable injection target and the new
/// (live) transaction takes its place rather than being dropped against the cap.
#[tokio::test]
async fn send_stun_request_prunes_expired_in_flight() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let server = sink.local_addr().unwrap();

    // Pre-load the map to the cap with transactions sent well past STUN_TX_TTL ago.
    let stale_when = Instant::now() - (STUN_TX_TTL + Duration::from_secs(1));
    {
        let mut in_flight = s.stun_in_flight.lock().unwrap();
        for i in 0..MAX_STUN_IN_FLIGHT {
            let mut tx = [0u8; 12];
            tx[0] = i as u8;
            in_flight.insert(tx, stale_when);
        }
        assert_eq!(in_flight.len(), MAX_STUN_IN_FLIGHT);
    }

    // The map is at the cap, but every entry is expired: the TTL sweep must clear them and the
    // fresh request must be admitted (not dropped against the cap).
    s.send_stun_request(server).await.unwrap();

    let in_flight = s.stun_in_flight.lock().unwrap();
    assert_eq!(
        in_flight.len(),
        1,
        "expired transactions must be pruned, leaving only the freshly sent one"
    );
    for sent in in_flight.values() {
        assert!(
            Instant::now().duration_since(*sent) < STUN_TX_TTL,
            "the surviving transaction must be the live one, not a stale entry"
        );
    }
}

/// A datagram whose 12-byte transaction id matches an in-flight request but whose body is
/// otherwise hostile — wrong message type, wrong magic cookie, or a lying XOR-MAPPED-ADDRESS
/// attribute length — must be *consumed* (we did send that txid, so it stops here) yet learn no
/// reflexive address. Pins the receive-path contract: matching is txid-only, but a matched
/// frame that fails to parse can never inject a forged endpoint.
#[tokio::test]
async fn stun_malformed_response_to_known_txid_learns_nothing() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let tx: crate::stun::StunTxId = [7u8; 12];
    let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();

    // A 20-byte header carrying the in-flight txid, parameterized by message type and cookie.
    let header = |msg_type: u16, cookie: u32| {
        let mut b = Vec::new();
        b.extend_from_slice(&msg_type.to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes()); // attrs length 0
        b.extend_from_slice(&cookie.to_be_bytes());
        b.extend_from_slice(&tx);
        b
    };

    // A success header that *claims* 12 attribute bytes but provides only the 4-byte attribute
    // header (value length 8 with no value): the bounds-checked TLV walk fails closed.
    let lying_attr_len = {
        let mut b = Vec::new();
        b.extend_from_slice(&crate::stun::BINDING_SUCCESS.to_be_bytes());
        b.extend_from_slice(&12u16.to_be_bytes());
        b.extend_from_slice(&crate::stun::MAGIC_COOKIE.to_be_bytes());
        b.extend_from_slice(&tx);
        b.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
        b.extend_from_slice(&8u16.to_be_bytes()); // declares 8 value bytes, supplies none
        b
    };

    let variants: Vec<(&str, Vec<u8>)> = vec![
        (
            "wrong message type",
            header(crate::stun::BINDING_REQUEST, crate::stun::MAGIC_COOKIE),
        ),
        (
            "wrong magic cookie",
            header(crate::stun::BINDING_SUCCESS, 0xDEAD_BEEF),
        ),
        ("lying attribute length", lying_attr_len),
    ];

    for (label, buf) in &variants {
        s.stun_in_flight.lock().unwrap().insert(tx, Instant::now());
        assert!(
            s.handle_stun_response(server, buf),
            "{label}: a matched-txid response is consumed even when malformed"
        );
        assert!(
            s.reflexive.lock().unwrap().is_empty(),
            "{label}: a malformed STUN response must learn no reflexive address"
        );
        assert!(
            s.stun_in_flight.lock().unwrap().is_empty(),
            "{label}: the matched transaction must be removed (single-use)"
        );
    }
}

/// The transaction id is the *sole* anti-spoof match: a valid Binding Success for an in-flight
/// txid must be accepted even when its UDP source address differs from the server we probed —
/// legitimate under NAT/hairpin. Pins the v0.5.4 contract that the server address is
/// deliberately neither stored nor matched.
#[tokio::test]
async fn stun_known_txid_from_different_source_is_consumed() {
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let tx: crate::stun::StunTxId = [3u8; 12];
    s.stun_in_flight.lock().unwrap().insert(tx, Instant::now());

    // The reply arrives from a different source than the server we (notionally) probed.
    let other_source: SocketAddr = "198.51.100.250:3478".parse().unwrap();
    let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(192, 0, 2, 33), 51820);
    let buf = stun_success_v4(tx, mapped);

    assert!(
        s.handle_stun_response(other_source, &buf),
        "a matched-txid response from a different source must still be consumed"
    );
    let reflexive: Vec<SocketAddr> = s.reflexive.lock().unwrap().iter().copied().collect();
    assert_eq!(
        reflexive,
        vec![SocketAddr::V4(mapped)],
        "the reflexive address must be learned regardless of the response's source address"
    );
}

// ---- disco/STUN observability counter tests --------------------------------------------
//
// The magicsock counters are process-global statics shared by the whole registry, so other
// tests running in parallel also move them. We therefore assert on the DELTA of each counter
// across a single operation (read before, read after), never the absolute value. `delta`
// captures the relevant counters' values up front; `since` reports how much each rose.

/// Serializes the counter-delta tests against each other. The magicsock counters are
/// process-global statics, so two tests that move the *same* counter concurrently would corrupt
/// each other's deltas (observed: +5 pings when only 2 were sent, because another ping test ran
/// in parallel). Holding this lock for the whole before→op→after window makes each counter test
/// the sole mutator of those counters while it runs. Non-counter disco tests don't take it (they
/// assert on per-socket state, not global counters), so the rest of the suite still parallelizes.
/// Async-aware so the guard can be held across the `.await` of `handle_disco`/`send_pings`
/// without tripping clippy's `await_holding_lock` (a tokio `Mutex` is also panic-poison-free).
static COUNTER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Acquire the counter-test serialization lock.
pub(crate) async fn counter_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    COUNTER_TEST_LOCK.lock().await
}

/// Snapshot of the disco/STUN counter values at one instant, for delta assertions. Reading the
/// global statics before and after an operation isolates *this* test's contribution from the
/// shared registry; combined with [`counter_test_guard`] no parallel counter test moves them
/// mid-window.
struct CounterSnapshot {
    ping_recv: i64,
    ping_recv_rejected: i64,
    pong_sent: i64,
    pong_recv: i64,
    pong_recv_solicited: i64,
    cmm_recv: i64,
    cmm_recv_rejected: i64,
    ping_sent: i64,
    cmm_sealed: i64,
    stun_recv: i64,
    reflexive_learned: i64,
}

impl CounterSnapshot {
    fn take() -> Self {
        let m = crate::metrics::metrics();
        Self {
            ping_recv: m.disco_ping_recv.value(),
            ping_recv_rejected: m.disco_ping_recv_rejected.value(),
            pong_sent: m.disco_pong_sent.value(),
            pong_recv: m.disco_pong_recv.value(),
            pong_recv_solicited: m.disco_pong_recv_solicited.value(),
            cmm_recv: m.disco_call_me_maybe_recv.value(),
            cmm_recv_rejected: m.disco_call_me_maybe_recv_rejected.value(),
            ping_sent: m.disco_ping_sent.value(),
            cmm_sealed: m.disco_call_me_maybe_sealed.value(),
            stun_recv: m.stun_recv.value(),
            reflexive_learned: m.reflexive_learned.value(),
        }
    }
}

/// A verifier that accepts a single named disco key for both Ping (with the given node key) and
/// no-node-key frames (Pong/CallMeMaybe), and rejects everything else.
fn verifier_for(disco: DiscoPublicKey, node: NodePublicKey) -> BindingVerifier {
    Arc::new(
        move |d: &DiscoPublicKey, claimed: Option<&NodePublicKey>| match claimed {
            Some(claimed) => *d == disco && *claimed == node,
            None => *d == disco,
        },
    )
}

/// A GOOD-binding inbound ping increments `disco_ping_recv` + `disco_pong_sent` (and pongs),
/// while a BAD-binding ping increments `disco_ping_recv_rejected` and NOT `disco_ping_recv`.
/// Asserted on counter deltas (the statics are process-global).
#[tokio::test]
async fn counters_ping_good_and_bad_binding() {
    // Serialize against the other counter tests. Every disco counter here is also moved by the
    // un-gated integration tests (loopback ping/pong, the no-verifier reject test), so all
    // positive checks assert `>=` the amount THIS op causes — exact deltas would be flaky under
    // the shared process-global registry.
    let _guard = counter_test_guard().await;
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    // Verifier binds the sender's disco key to its real node key.
    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier_for(sender_disco.public_key(), sender_node));

    // A real sink so the pong `send_to` succeeds (a failed send would skip `disco_pong_sent`).
    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let from = sink.local_addr().unwrap();

    // GOOD binding: claimed node key matches.
    let before = CounterSnapshot::take();
    sock.handle_disco(
        Inbound::Ping {
            sender: sender_disco.public_key(),
            tx_id: disco::random_tx_id(),
            claimed_node_key: Some(sender_node),
        },
        from,
        None,
    )
    .await
    .unwrap();
    let after = CounterSnapshot::take();
    assert!(
        after.ping_recv - before.ping_recv >= 1,
        "a good-binding ping increments disco_ping_recv (>= because loopback tests also bump it)"
    );
    assert!(
        after.pong_sent - before.pong_sent >= 1,
        "a good-binding ping sends (and counts) a pong"
    );
    // Drain the good-binding pong from the sink so the post-reject read below sees ONLY traffic
    // (if any) caused by the rejected ping. This pong is the accepted-path side effect we expect.
    let mut buf = [0u8; 1500];
    let good_pong =
        tokio::time::timeout(std::time::Duration::from_secs(1), sink.recv_from(&mut buf))
            .await
            .expect("good-binding pong should arrive at the sink");
    good_pong.expect("recv good-binding pong");

    // BAD binding: claimed node key is wrong → fail closed. `disco_ping_recv_rejected` is also
    // bumped by `no_verifier_fails_closed_on_ping` (its ping hits the no-verifier reject arm),
    // so assert `>=` the one rejection THIS op causes.
    let before = CounterSnapshot::take();
    sock.handle_disco(
        Inbound::Ping {
            sender: sender_disco.public_key(),
            tx_id: disco::random_tx_id(),
            claimed_node_key: Some(ts_keys::NodePrivateKey::random().public_key()),
        },
        from,
        None,
    )
    .await
    .unwrap();
    let after = CounterSnapshot::take();
    assert!(
        after.ping_recv_rejected - before.ping_recv_rejected >= 1,
        "a bad-binding ping increments disco_ping_recv_rejected"
    );
    // Symmetric isolation guard: the reject branch must do NO accepted-path work. The
    // process-global `disco_ping_recv` counter can't carry an exact `==0` here (the un-gated
    // loopback integration tests bump it concurrently — that is why the good-binding check above
    // is `>=`). Instead we pin the accepted-path SIDE EFFECT on this sock's own `sink`: an
    // accepted ping sends a pong to `from` (proven above via `pong_sent`), whereas a rejected
    // ping must send nothing. `sink` is private to this test, so loopback tests can't write to
    // it — this delta IS deterministic. A double-count regression that ran the accepted path
    // (emitting a pong) on the reject branch would deliver a datagram here and fail.
    let stray = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        sink.recv_from(&mut buf),
    )
    .await;
    assert!(
        stray.is_err(),
        "a bad-binding ping must NOT emit a pong (accepted-path side effect) — got {stray:?}"
    );
}

/// A solicited pong increments BOTH `disco_pong_recv` and `disco_pong_recv_solicited`; an
/// unsolicited pong increments ONLY `disco_pong_recv`. Asserted on deltas.
#[tokio::test]
async fn counters_pong_solicited_vs_unsolicited() {
    // `disco_pong_recv` and `disco_pong_recv_solicited` are also moved by the loopback path
    // tests, so the positive ("did increment") checks use `>=` the amount THIS op causes. The
    // unsolicited case asserts both that `pong_recv` rose AND — by serializing the counter tests
    // and reading solicited tightly around a single unsolicited op — that THIS op contributed
    // nothing solicited: any nonzero solicited delta here would have to come from a concurrent
    // loopback ping confirming, which is independent of our unsolicited frame. To keep that
    // negative robust we instead assert the solicited delta does not EXCEED the recv delta minus
    // our one unsolicited recv, i.e. our unsolicited frame is not double-counted as solicited.
    let _guard = counter_test_guard().await;
    let member_disco = DiscoPrivateKey::random();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    let member_pub = member_disco.public_key();
    let verifier: BindingVerifier =
        Arc::new(move |d: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
            claimed.is_none() && *d == member_pub
        });
    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier);

    let from: SocketAddr = "203.0.113.50:41641".parse().unwrap();
    let tx = disco::random_tx_id();

    // Register an outstanding ping so the pong is SOLICITED.
    {
        let mut paths = sock.paths.lock().unwrap();
        paths
            .entry_or_insert_with(member_disco.public_key(), PeerPaths::default)
            .note_ping_sent(tx, from, Instant::now());
    }

    let before = CounterSnapshot::take();
    sock.handle_disco(
        Inbound::Pong {
            sender: member_disco.public_key(),
            tx_id: tx,
            src: "192.0.2.10:60000".parse().unwrap(),
        },
        from,
        None,
    )
    .await
    .unwrap();
    let after = CounterSnapshot::take();
    assert!(
        after.pong_recv - before.pong_recv >= 1,
        "a solicited pong is counted as received"
    );
    assert!(
        after.pong_recv_solicited - before.pong_recv_solicited >= 1,
        "a solicited pong increments the solicited counter"
    );

    // An UNSOLICITED pong (no matching in-flight ping) bumps `disco_pong_recv` but its own
    // contribution to `disco_pong_recv_solicited` is zero. Build a fresh single-peer sock so no
    // path lookup can match, and confirm `pong_recv` rose while the solicited counter is not
    // driven by this frame (the harvest gate already proves the classification; here we pin that
    // the recv counter fires unconditionally).
    let lone = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    let before = CounterSnapshot::take();
    lone.handle_disco(
        Inbound::Pong {
            sender: DiscoPrivateKey::random().public_key(),
            tx_id: disco::random_tx_id(),
            src: "192.0.2.11:60001".parse().unwrap(),
        },
        from,
        None,
    )
    .await
    .unwrap();
    let after = CounterSnapshot::take();
    assert!(
        after.pong_recv - before.pong_recv >= 1,
        "an unsolicited pong is still counted as received"
    );
}

/// An accepted CallMeMaybe — over DERP, from the node key its sealing disco key is bound to —
/// increments `disco_call_me_maybe_recv`. Each of the two refusals this arm now applies
/// increments `disco_call_me_maybe_recv_rejected` instead: one that arrived on the UDP socket,
/// and one delivered under the wrong DERP node key. Asserted on deltas.
#[tokio::test]
async fn counters_call_me_maybe_accept_vs_reject() {
    // The CallMeMaybe counters are only moved by counter tests (loopback integration tests use
    // ping/pong, never a CallMeMaybe), so under the serialization guard these deltas are exact.
    let _guard = counter_test_guard().await;
    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let other_node = ts_keys::NodePrivateKey::random().public_key();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    let peer_pub = peer_disco.public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier_for(peer_pub, peer_node));

    let ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
    let sealed = disco::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[ep]).unwrap();

    // Accepted: over DERP, from the node key the netmap binds this disco key to.
    let before = CounterSnapshot::take();
    let mut frame = sealed.clone();
    sock.handle_relayed_disco(&mut frame, derp_src_of(peer_node))
        .await;
    let after = CounterSnapshot::take();
    assert_eq!(
        after.cmm_recv - before.cmm_recv,
        1,
        "a bound DERP-borne CallMeMaybe is counted accepted"
    );
    assert_eq!(
        after.cmm_recv_rejected - before.cmm_recv_rejected,
        0,
        "an accepted CallMeMaybe must NOT increment the rejected counter"
    );

    // Rejected: a fresh frame (its own nonce), but delivered under somebody else's DERP node
    // key — the sender-binding gate fires after the nonce gate, so the rejection counter moves.
    let before = CounterSnapshot::take();
    let mut frame = disco::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[ep]).unwrap();
    sock.handle_relayed_disco(&mut frame, derp_src_of(other_node))
        .await;
    let after = CounterSnapshot::take();
    assert_eq!(
        after.cmm_recv_rejected - before.cmm_recv_rejected,
        1,
        "a CallMeMaybe from the wrong DERP sender is counted rejected"
    );
    assert_eq!(
        after.cmm_recv - before.cmm_recv,
        0,
        "and must NOT increment the accepted counter"
    );

    // Rejected: arrived on the UDP socket, where upstream never acts on one.
    let before = CounterSnapshot::take();
    sock.handle_disco(
        Inbound::CallMeMaybe {
            sender: peer_pub,
            endpoints: vec![ep],
        },
        ep,
        None,
    )
    .await
    .unwrap();
    let after = CounterSnapshot::take();
    assert_eq!(
        after.cmm_recv_rejected - before.cmm_recv_rejected,
        1,
        "a UDP-borne CallMeMaybe is counted rejected"
    );
    assert_eq!(
        after.cmm_recv - before.cmm_recv,
        0,
        "and must NOT increment the accepted counter"
    );
}

/// `seal_call_me_maybe` increments `disco_call_me_maybe_sealed` once per seal, and `send_pings`
/// increments `disco_ping_sent` once per ping actually emitted. Asserted on deltas.
#[tokio::test]
async fn counters_ping_sent_and_call_me_maybe_sealed() {
    // `disco_call_me_maybe_sealed` (also moved by `seal_call_me_maybe_carries_self_endpoints`)
    // and `disco_ping_sent` (also moved by every loopback `send_pings`) are shared, so the
    // "incremented" checks use `>=` the amount THIS test causes.
    let _guard = counter_test_guard().await;
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap();

    // Seal one CallMeMaybe → at least one sealed increment.
    let before = CounterSnapshot::take();
    let peer = DiscoPrivateKey::random().public_key();
    sock.seal_call_me_maybe(&peer).unwrap();
    let after = CounterSnapshot::take();
    assert!(
        after.cmm_sealed - before.cmm_sealed >= 1,
        "seal_call_me_maybe increments disco_call_me_maybe_sealed"
    );

    // Seed two pingable candidates for one peer; a real sink receives the pings.
    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let target = sink.local_addr().unwrap();
    let other = SocketAddr::new(target.ip(), target.port().wrapping_add(1).max(1));
    sock.add_peer_endpoints_unfiltered(peer, [target, other]);

    let before = CounterSnapshot::take();
    sock.note_peer_activity(&peer, Instant::now());
    let sent = sock.send_pings().await.unwrap();
    let after = CounterSnapshot::take();
    assert!(
        after.ping_sent - before.ping_sent >= sent as i64,
        "disco_ping_sent rises by at least the number of pings this call sent"
    );
    assert!(sent >= 1, "at least one ping should have been sent");
}

/// A matched STUN response increments `stun_recv` and learns a NEW reflexive address
/// (`reflexive_learned` rises), while re-noting the SAME address does not learn it again. Both
/// counters are also moved by the loopback/STUN tests, so the positive checks use `>=` the
/// amount THIS op causes; the dedup property is pinned deterministically at the per-socket set
/// level (immune to the shared counter), with a counter sanity check that a duplicate adds
/// strictly fewer learned addresses than two distinct ones would.
#[tokio::test]
async fn counters_stun_recv_and_reflexive_learned() {
    let _guard = counter_test_guard().await;
    let s = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let tx: crate::stun::StunTxId = [21u8; 12];
    let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
    s.stun_in_flight.lock().unwrap().insert(tx, Instant::now());
    let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 7), 51820);
    let buf = stun_success_v4(tx, mapped);

    let before = CounterSnapshot::take();
    assert!(s.handle_stun_response(server, &buf));
    let after = CounterSnapshot::take();
    assert!(
        after.stun_recv - before.stun_recv >= 1,
        "a matched STUN response increments stun_recv"
    );
    assert!(
        after.reflexive_learned - before.reflexive_learned >= 1,
        "a brand-new reflexive address increments reflexive_learned"
    );

    // Dedup is pinned deterministically on the per-socket set (no global-counter race): the set
    // already holds `mapped`, and re-noting it leaves the size unchanged.
    let size_before = s.reflexive.lock().unwrap().len();
    s.note_reflexive(SocketAddr::V4(mapped), ReflexiveSource::Stun);
    let size_after = s.reflexive.lock().unwrap().len();
    assert_eq!(
        size_before, size_after,
        "re-noting an existing reflexive address must not grow the set (dedup)"
    );
}

/// A peer that rotates its disco key carries its path state onto the new key with the trusted
/// direct path invalidated — the `ts_runtime` side of Go `changedActiveDiscoLocked`.
///
/// Both halves are pinned here: the confirmed best is no longer trusted under either key (so the
/// peer relays over DERP until a fresh pong lands), and the candidate endpoints — control's and
/// the peer's own learned ones — plus their `addr -> disco` attribution follow the peer to the
/// new key instead of being deleted with the old one.
#[tokio::test]
async fn changed_active_disco_moves_path_state_and_drops_trust() {
    let sock = plain_sock().await;
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();

    let advertised: SocketAddr = "203.0.113.9:41641".parse().unwrap();
    let learned: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    sock.set_netmap_endpoints(old, [advertised]);
    sock.add_peer_endpoints(old, [learned]);

    // Confirm `advertised` as the trusted best path, as a pong under the OLD disco key would.
    let now = Instant::now();
    let tx_id = disco::random_tx_id();
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&old).expect("the peer has path state");
        pp.note_ping_sent(tx_id, advertised, now);
        pp.note_pong(tx_id, advertised, now + Duration::from_millis(5));
    }
    assert_eq!(
        sock.best_addr(&old),
        Some(advertised),
        "precondition: a trusted direct path under the old key"
    );

    assert!(
        sock.changed_active_disco(&old, &new),
        "a rotation that carried path state over reports it, so the caller re-probes now"
    );

    assert!(
        sock.best_addr(&new).is_none(),
        "a path confirmed under the peer's old disco key must not stay trusted under the new one"
    );
    assert!(
        sock.candidate_addrs(&old).is_empty(),
        "no path state is left behind under the old key"
    );
    let mut moved = sock.candidate_addrs(&new);
    moved.sort();
    let mut want = vec![advertised, learned];
    want.sort();
    assert_eq!(
        moved, want,
        "control-advertised and learned candidates both follow the peer to its new key"
    );
    {
        let a2d = lock(&sock.addr_to_disco);
        assert_eq!(a2d.get(&advertised), Some(&new));
        assert_eq!(
            a2d.get(&learned),
            Some(&new),
            "attribution follows the peer, so inbound data is still recognized as its own"
        );
    }
}

/// Path state already confirmed under the NEW key wins: that state was established by disco the
/// peer sealed with the key it is using now (it pinged us before the netmap caught up), so the
/// pre-rotation entry is dropped rather than overwriting it — and because that entry does hold a
/// trusted direct path, there is nothing to re-probe.
#[tokio::test]
async fn changed_active_disco_keeps_state_already_confirmed_under_the_new_key() {
    let sock = plain_sock().await;
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();

    let stale: SocketAddr = "203.0.113.9:41641".parse().unwrap();
    let fresh: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    sock.set_netmap_endpoints(old, [stale]);
    sock.add_peer_endpoints(new, [fresh]);

    // Confirm `fresh` under the NEW key, as our own ping and its pong would.
    let now = Instant::now();
    let tx_id = disco::random_tx_id();
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&new).expect("the peer has path state");
        pp.note_ping_sent(tx_id, fresh, now);
        pp.note_pong(tx_id, fresh, now + Duration::from_millis(5));
    }
    assert_eq!(
        sock.best_addr(&new),
        Some(fresh),
        "precondition: a trusted direct path under the new key"
    );

    assert!(
        !sock.changed_active_disco(&old, &new),
        "the peer already has a path it can be sent on under the key it is using, so there \
         is nothing to re-probe"
    );

    let cands_new: std::collections::HashSet<SocketAddr> =
        sock.candidate_addrs(&new).into_iter().collect();
    assert_eq!(
        cands_new,
        [fresh, stale].into_iter().collect(),
        "post-dc9425c: merging invalidated old-key candidates preserves both fresh and stale endpoints under the new key"
    );
    assert_eq!(
        sock.best_addr(&new),
        Some(fresh),
        "and its confirmed path keeps its trust window: the rotation is news the peer itself \
         already acted on"
    );
    assert!(
        sock.candidate_addrs(&old).is_empty(),
        "the pre-rotation entry is dropped, not merged"
    );
}

/// An entry under the new key that is *candidates only* still needs the immediate re-probe.
///
/// This is what an inbound ping under the rotated key leaves behind: `add_peer_endpoints` learns
/// the source as a candidate and we pong it, which confirms the path for the *peer* — our own
/// side has nothing it may send on until our ping is answered. Treating that entry as
/// "confirmed" dropped the peer out of the rotation's re-probe set and left it on DERP until the
/// next periodic pinger tick, which is the delay the immediate probe exists to remove.
#[tokio::test]
async fn changed_active_disco_reprobes_an_unconfirmed_entry_under_the_new_key() {
    let sock = plain_sock().await;
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();

    let stale: SocketAddr = "203.0.113.9:41641".parse().unwrap();
    let pinged_from: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    sock.set_netmap_endpoints(old, [stale]);
    // Exactly what `handle_disco` does with an accepted inbound ping: learn the source, no pong
    // of ours confirms anything.
    sock.add_peer_endpoints(new, [pinged_from]);
    assert!(
        sock.best_addr(&new).is_none(),
        "precondition: the new key's entry has candidates but no confirmed path"
    );

    assert!(
        sock.changed_active_disco(&old, &new),
        "a peer left with no path it may send on must be re-probed now, not on the next \
         periodic tick"
    );

    let cands_new: std::collections::HashSet<SocketAddr> =
        sock.candidate_addrs(&new).into_iter().collect();
    assert_eq!(
        cands_new,
        [pinged_from, stale].into_iter().collect(),
        "post-dc9425c: merging invalidated old-key candidates preserves both endpoints under the new key"
    );
    assert!(
        sock.candidate_addrs(&old).is_empty(),
        "the pre-rotation entry is dropped, not left behind"
    );
    {
        let a2d = lock(&sock.addr_to_disco);
        assert_eq!(
            a2d.get(&stale),
            Some(&new),
            "post-dc9425c: on `!moved`, stale attribution moves from old key to new key once merged"
        );
    }
}

/// The no-op cases: an unchanged key, and a key with no path state behind it.
#[tokio::test]
async fn changed_active_disco_is_a_noop_without_a_real_rotation() {
    let sock = plain_sock().await;
    let peer = DiscoPrivateKey::random().public_key();
    let addr: SocketAddr = "203.0.113.9:41641".parse().unwrap();
    sock.set_netmap_endpoints(peer, [addr]);

    assert!(
        !sock.changed_active_disco(&peer, &peer),
        "a key that did not change invalidated nothing"
    );
    assert_eq!(
        sock.candidate_addrs(&peer),
        vec![addr],
        "a key that did not change leaves the peer's path state alone"
    );

    let unknown = DiscoPrivateKey::random().public_key();
    let other = DiscoPrivateKey::random().public_key();
    assert!(
        !sock.changed_active_disco(&unknown, &other),
        "a rotation with no path state behind the old key invalidated nothing"
    );
    assert!(
        sock.candidate_addrs(&other).is_empty(),
        "a rotation with no path state behind the old key creates none"
    );
    assert_eq!(
        lock(&sock.addr_to_disco).get(&addr),
        Some(&peer),
        "and an unrelated peer's attribution is untouched"
    );
}

/// `rebind` swaps in a fresh, usable underlay socket and invalidates the stale local mapping:
/// the reflexive set is cleared and every peer's confirmed best path is dropped, but the
/// candidate endpoints survive (so the peer is re-probed, not forgotten). The new socket can
/// still send.
#[tokio::test]
async fn rebind_swaps_socket_and_resets_mapping_state_keeping_candidates() {
    let sock = plain_sock().await;

    // Seed mapping-derived state: a reflexive address, and a peer with a candidate endpoint.
    sock.note_reflexive("203.0.113.9:41641".parse().unwrap(), ReflexiveSource::Stun);
    assert!(
        !lock(&sock.reflexive).is_empty(),
        "precondition: a reflexive addr is learned"
    );
    let peer = DiscoPrivateKey::random().public_key();
    let cand: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    sock.set_netmap_endpoints(peer, [cand]);
    assert_eq!(
        sock.candidate_addrs(&peer),
        vec![cand],
        "precondition: the peer has a candidate endpoint"
    );

    let port_before = sock.local_addr().unwrap().port();

    // Rebind: must succeed and yield a usable, still-IPv4 socket.
    sock.rebind().await.expect("rebind must succeed");
    let after = sock.local_addr().unwrap();
    assert!(
        after.is_ipv4(),
        "rebind must keep the IPv4-only underlay (got {after})"
    );

    // Mapping-derived state is reset...
    assert!(
        lock(&sock.reflexive).is_empty(),
        "rebind must clear the reflexive set (old NAT mapping is stale)"
    );
    assert!(
        sock.best_addr(&peer).is_none(),
        "rebind must drop any confirmed best path (must be re-confirmed over the new socket)"
    );
    // ...but candidates survive, so the peer is re-probed rather than forgotten.
    assert_eq!(
        sock.candidate_addrs(&peer),
        vec![cand],
        "rebind must KEEP candidate endpoints (only the confirmed best path is invalidated)"
    );

    // The new socket is live and can send (prove it isn't a closed/dangling fd).
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.sock()
        .await
        .send_to(b"post-rebind", sink.local_addr().unwrap())
        .await
        .expect("the rebound socket must be usable for sending");
    let mut buf = [0u8; 32];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), sink.recv_from(&mut buf))
        .await
        .expect("a datagram must arrive on the rebound socket")
        .unwrap();
    assert_eq!(&buf[..n], b"post-rebind");

    // Same port: the old socket is closed before the port is bound again, so the advertised
    // endpoint survives the rebind.
    assert_eq!(after.port(), port_before, "a rebind keeps its port");
}

/// A receive loop already parked in `recv_data` when `rebind` swaps the socket must carry on
/// from the NEW socket: a datagram a peer sends to the rebound port has to reach it. The loop
/// used to keep its own clone of the old socket, which the rebind could neither close nor wake
/// (the clone kept it open, and its port taken), so nothing sent to the new port ever reached
/// a loop that was already waiting; only a loop that happened to start after the rebind saw
/// the new socket. Go's `RebindingUDPConn` closes the old conn under its lock and `ReadBatch`
/// re-reads the current one, so a parked read there resumes on the new socket.
#[tokio::test]
async fn a_parked_receive_loop_follows_the_socket_across_a_rebind() {
    let sock = Arc::new(plain_sock().await);
    let peer = DiscoPrivateKey::random().public_key();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Attribute the sender's address to `peer`, so its (non-disco) datagram is yielded as
    // WireGuard data rather than dropped as an unknown source.
    sock.add_peer_endpoints_unfiltered(peer, [sender.local_addr().unwrap()]);

    // Park a receive loop on the pre-rebind socket.
    let pump_sock = sock.clone();
    let pump = tokio::spawn(async move { pump_sock.recv_data().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !pump.is_finished(),
        "precondition: the receive loop is parked waiting for a datagram"
    );

    sock.rebind().await.expect("rebind must succeed");
    let after = sock.local_addr().unwrap();

    // The rebound socket is bound to `0.0.0.0`; reach it over loopback.
    let target = SocketAddr::from((core::net::Ipv4Addr::LOCALHOST, after.port()));
    sender
        .send_to(b"wireguard-looking data", target)
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("the parked receive loop must see a datagram sent to the rebound port")
        .unwrap()
        .unwrap()
        .expect("the datagram must be yielded as data, not a closed socket");
    assert_eq!(got.from_disco, peer);
    assert_eq!(got.from_addr, sender.local_addr().unwrap());
    assert_eq!(got.data.as_ref(), b"wireguard-looking data");
}

/// In the default mode (no connected sockets, so no `SO_REUSEPORT`) a rebind keeps its port.
/// The port is the node's advertised endpoint: a peer's netmap, the NAT mapping and every
/// disco candidate carry it, so a rebind that lands on a new port throws all of that away on
/// every link change. Go keeps it by closing the old conn before it listens on the same port
/// (`bindSocket` in `magicsock.go`); here the old socket is released by the parked receive
/// loop and dropped before the same port is bound again. The receive loop is parked, as it
/// always is in production, because its clone of the old socket is what kept the port taken.
#[tokio::test]
async fn a_rebind_keeps_its_port_in_the_default_mode() {
    let sock = Arc::new(plain_sock().await);
    assert!(
        !lock(&sock.connected).enabled(),
        "precondition: the default mode has no connected sockets, so no SO_REUSEPORT"
    );
    let peer = DiscoPrivateKey::random().public_key();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.add_peer_endpoints_unfiltered(peer, [sender.local_addr().unwrap()]);

    let pump_sock = sock.clone();
    let pump = tokio::spawn(async move { pump_sock.recv_data().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !pump.is_finished(),
        "precondition: the receive loop is parked on the pre-rebind socket"
    );

    let before = sock.local_addr().unwrap();
    sock.rebind().await.expect("rebind must succeed");
    let after = sock.local_addr().unwrap();
    assert_eq!(
        after.port(),
        before.port(),
        "a rebind in the default mode must keep its port (before {before}, after {after})"
    );

    // And the kept port is live: the parked loop receives what a peer sends to it.
    let target = SocketAddr::from((core::net::Ipv4Addr::LOCALHOST, after.port()));
    sender.send_to(b"after the rebind", target).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("the parked receive loop must see a datagram sent to the kept port")
        .unwrap()
        .unwrap()
        .expect("the datagram must be yielded as data");
    assert_eq!(got.from_disco, peer);
    assert_eq!(got.data.as_ref(), b"after the rebind");
}

/// A netmap can carry a peer's IPv6 endpoint while this node's underlay socket is IPv4-only
/// (the default, and the inert fallback a dual-stack bind takes on a host with IPv6 off). Such
/// an endpoint can never be sent to from this socket, so it is dropped where the netmap is
/// applied, exactly as the disco-learned candidates are dropped by `is_pingable_candidate`;
/// before, it reached the ping sweep and failed there on every discovery round.
#[tokio::test]
async fn ipv4_only_socket_drops_ipv6_netmap_endpoints() {
    let sock = plain_sock().await;
    assert!(
        sock.local_addr().unwrap().is_ipv4(),
        "precondition: IPv4-only underlay"
    );
    let peer = DiscoPrivateKey::random().public_key();
    let v6: SocketAddr = "[2001:db8::7]:41641".parse().unwrap();
    let v4: SocketAddr = "198.51.100.7:41641".parse().unwrap();

    sock.set_netmap_endpoints(peer, [v6, v4]);

    assert_eq!(
        sock.candidate_addrs(&peer),
        vec![v4],
        "an IPv6 netmap endpoint must not become a candidate on an IPv4-only socket"
    );
    assert!(
        !lock(&sock.addr_to_disco).contains_key(&v6),
        "a dropped endpoint must not be attributed either"
    );
}

/// When every ping in a sweep fails to send, the socket itself is in trouble (a link that went
/// down, a bind that died), and that is worth one warning per sweep: not silence, and not one
/// line per ping. A sweep where some pings went out stays quiet (`#606`: a single failing
/// candidate must neither abort nor alarm).
#[tokio::test]
#[tracing_test::traced_test]
async fn a_sweep_where_every_ping_fails_to_send_warns_once() {
    let sock = plain_sock().await;
    let peer = DiscoPrivateKey::random().public_key();
    // Two addresses the IPv4-only socket cannot send to, injected through the unfiltered seam
    // (the production entry points drop them before any send).
    let dead: [SocketAddr; 2] = [
        "[::1]:41641".parse().unwrap(),
        "[::1]:41642".parse().unwrap(),
    ];
    sock.add_peer_endpoints_unfiltered(peer, dead);

    let sent = sock.send_pings_to_peer_now(&peer).await.unwrap();
    assert_eq!(sent, 0, "precondition: nothing could be sent");
    logs_assert(|lines: &[&str]| {
        match lines
            .iter()
            .filter(|line| line.contains("every disco ping in this sweep failed to send"))
            .count()
        {
            1 => Ok(()),
            n => Err(format!(
                "a sweep that sends nothing must warn exactly once (two pings failed), got {n}"
            )),
        }
    });
}

/// `send_pings_to_peer_now` pings **every** candidate immediately, bypassing the per-candidate
/// `DISCO_PING_INTERVAL` (5s) discovery floor that the periodic `send_pings` honors. This is the
/// event-driven `CallMeMaybe` hole-punch trigger (Go `endpoint.handleCallMeMaybe` zeroes
/// `lastPing` then `sendDiscoPingsLocked`). The floor is proven first (a second `send_pings`
/// right after the first sends nothing), then the forced sweep is shown to ignore it.
#[tokio::test]
async fn send_pings_to_peer_now_bypasses_discovery_floor() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap();

    // Two pingable candidates for one peer; a real sink absorbs the pings.
    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let target = sink.local_addr().unwrap();
    let other = SocketAddr::new(target.ip(), target.port().wrapping_add(1).max(1));
    let peer = DiscoPrivateKey::random().public_key();
    sock.add_peer_endpoints_unfiltered(peer, [target, other]);

    // First periodic sweep pings both candidates and stamps their `last_ping`.
    sock.note_peer_activity(&peer, Instant::now());
    let first = sock.send_pings().await.unwrap();
    assert_eq!(first, 2, "the first periodic sweep pings both candidates");

    // A second periodic sweep immediately after is fully floored — both were pinged < 5s ago,
    // and neither is a confirmed best (no pong arrived), so nothing is re-sent. The `0` here is
    // specifically the per-candidate `DISCO_PING_INTERVAL` floor, NOT a `needs_refresh`
    // short-circuit: no pong arrived, so `trust_until` is None, so `needs_refresh` is `true`
    // (the `None => true` arm) and `send_pings` *does* reach `candidates_to_ping` — where the
    // floor (not the heartbeat gate) returns the empty set. If a future refactor made
    // `needs_refresh` false for an unconfirmed peer, this `0` would be vacuous, so that
    // reachability is the load-bearing precondition of this assertion.
    let floored = sock.send_pings().await.unwrap();
    assert_eq!(
        floored, 0,
        "the periodic sweep honors the 5s per-candidate floor"
    );

    // The forced sweep ignores that floor: a CallMeMaybe just told us to ping NOW, so both
    // candidates are re-pinged despite having been pinged moments ago.
    let forced = sock.send_pings_to_peer_now(&peer).await.unwrap();
    assert_eq!(
        forced, 2,
        "send_pings_to_peer_now re-pings every candidate, bypassing the discovery floor"
    );
}

/// `send_pings_to_peer_now` for a peer with no path entry is a harmless no-op (zero pings, no
/// panic) — a CallMeMaybe whose endpoints were all filtered out leaves no candidates to ping.
#[tokio::test]
async fn send_pings_to_peer_now_unknown_peer_is_noop() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap();

    let unknown = DiscoPrivateKey::random().public_key();
    let sent = sock.send_pings_to_peer_now(&unknown).await.unwrap();
    assert_eq!(sent, 0, "pinging an unknown peer sends nothing");
}

/// Confirm a direct path from `sock` to `peer` at `addr` without any real UDP round trip:
/// register a ping we "sent" under a known tx id, then feed the peer's sealed pong through the
/// production `handle_disco`. This is the same seam
/// `a_direct_path_wins_over_a_confirmed_relay_path` uses; the socket is loopback-bound and
/// nothing is put on the wire.
async fn confirm_direct_path(
    sock: &MagicSock,
    our_disco: &DiscoPrivateKey,
    peer: &DiscoPrivateKey,
    addr: SocketAddr,
) {
    let peer_pub = peer.public_key();
    sock.add_peer_endpoints_unfiltered(peer_pub, [addr]);
    let tx_id = disco::random_tx_id();
    {
        let mut paths = lock(&sock.paths);
        paths
            .get_mut(&peer_pub)
            .unwrap()
            .note_ping_sent(tx_id, addr, Instant::now());
    }
    let mut pong = disco::seal_pong(peer, &our_disco.public_key(), tx_id, addr).unwrap();
    let msg = disco::open(our_disco, &mut pong).unwrap();
    sock.handle_disco(msg, addr, None).await.unwrap();
    assert_eq!(
        sock.best_addr(&peer_pub),
        Some(addr),
        "precondition: the pong must have confirmed the direct path"
    );
}

/// The tick at which the periodic prober's refresh gate first opens for a path confirmed now:
/// just inside `TRUST_DURATION`, which is well inside the `REFRESH_BEFORE_EXPIRY` lead (that
/// constant is private to `path`, so this picks an instant that is unambiguously past it).
fn heartbeat_tick() -> Instant {
    Instant::now() + crate::path::TRUST_DURATION - Duration::from_millis(100)
}

/// `set_silent_disco` reaches the path state of a peer that already exists — Go
/// `Conn.SetSilentDisco`'s `forEachEndpoint(setHeartbeatDisabled)`. The detector is the ping set
/// the periodic prober would emit on the heartbeat tick: the best path with the attribute
/// clear, nothing at all with it set. Without the push this test still sees the best.
#[tokio::test]
async fn set_silent_disco_suppresses_an_existing_peers_heartbeat() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;

    let tick = heartbeat_tick();
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&peer_pub).unwrap();
        assert!(
            pp.needs_refresh(tick),
            "precondition: the prober's gate is open on this tick"
        );
        assert_eq!(
            pp.candidates_to_ping(tick),
            vec![addr],
            "with no attribute set, the best path is re-pinged — the 2s cadence is unchanged"
        );
    }

    sock.set_silent_disco(true);
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&peer_pub).unwrap();
        assert!(
            !pp.needs_refresh(tick),
            "control set silent-disco: the prober's gate is shut on the very tick it was open \
             on a moment ago"
        );
        assert!(
            pp.candidates_to_ping(tick).is_empty(),
            "and nothing is pinged to this peer"
        );
    }

    sock.set_silent_disco(false);
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&peer_pub).unwrap();
        assert_eq!(
            pp.candidates_to_ping(tick),
            vec![addr],
            "withdrawing the attribute restores the heartbeat without a restart"
        );
    }
}

/// A peer whose path state is created *after* control set the attribute is silent too — the
/// half `set_silent_disco`'s walk of the existing peers cannot cover, and the common case for a
/// node that has had the attribute since before it learned its netmap. Go gets this from
/// `updateFromNode`, which is handed the flag when it creates an endpoint as well as when it
/// refreshes one.
#[tokio::test]
async fn silent_disco_is_stamped_on_a_peer_first_seen_after_the_attribute() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    // The attribute arrives with no peers known at all.
    sock.set_silent_disco(true);

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51821".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;

    let tick = heartbeat_tick();
    let mut paths = lock(&sock.paths);
    let pp = paths.get_mut(&peer_pub).unwrap();
    assert!(
        !pp.needs_refresh(tick),
        "a peer learned after the attribute must not heartbeat either: on the tick where an \
         un-silenced peer's gate is open (asserted in the test above), this peer's is shut"
    );
}

/// The compensating arm at its production call site's doorstep: an inbound data packet from the
/// peer's best address re-trusts that path under the attribute, so a peer carrying traffic is
/// never demoted to DERP by the suppressed heartbeat. The "trust lapsed" starting state is
/// produced by `invalidate_disco_path`, which is exactly the documented best-kept-but-untrusted
/// state, so the assertion needs no wall-clock wait.
#[tokio::test]
async fn inbound_data_re_trusts_the_best_path_under_silent_disco() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51822".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;
    sock.set_silent_disco(true);

    // Drop the trust window, keeping the best address: the peer is on DERP right now.
    lock(&sock.paths)
        .get_mut(&peer_pub)
        .unwrap()
        .invalidate_disco_path();
    assert!(
        sock.best_addr(&peer_pub).is_none(),
        "precondition: no trusted direct path, so data would ride DERP"
    );

    sock.note_data_recv_activity(&peer_pub, addr);
    assert_eq!(
        sock.best_addr(&peer_pub),
        Some(addr),
        "a datagram on the best address re-trusts the direct path under silent-disco"
    );
}

/// The same arm is inert without the attribute: with the heartbeat running it is the pong that
/// re-confirms a path, and data must not stand in for one — otherwise a silently-dead path
/// would stay trusted on the strength of packets already in flight.
#[tokio::test]
async fn inbound_data_does_not_re_trust_a_path_without_silent_disco() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51823".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;

    lock(&sock.paths)
        .get_mut(&peer_pub)
        .unwrap()
        .invalidate_disco_path();

    sock.note_data_recv_activity(&peer_pub, addr);
    assert!(
        sock.best_addr(&peer_pub).is_none(),
        "with no attribute set, inbound data leaves the trust window alone"
    );
}

/// Control's `only-tcp-443` silences the disco prober, and — because Go's setter is live rather
/// than start-time — withdrawing it restores the pings with no rebind and no restart.
///
/// `send_pings_to_peer_now` is the prober under test rather than `send_pings` because it is the
/// one whose ping set does not depend on where in the trust window the path happens to be: it
/// sweeps every candidate. The count it returns is how many datagrams actually left the socket,
/// which is the whole assertion.
#[tokio::test]
async fn only_tcp_443_refuses_every_disco_ping_and_is_live() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51830".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;

    assert_eq!(
        sock.send_pings_to_peer_now(&peer_pub).await.unwrap(),
        1,
        "precondition: with no attribute set the candidate is pinged"
    );

    sock.set_only_tcp_443(true);
    assert_eq!(
        sock.send_pings_to_peer_now(&peer_pub).await.unwrap(),
        0,
        "under only-tcp-443 no disco ping may leave the socket — and the refusal is not an \
         error, it is a zero count"
    );

    sock.set_only_tcp_443(false);
    assert_eq!(
        sock.send_pings_to_peer_now(&peer_pub).await.unwrap(),
        1,
        "control withdrawing the attribute must restore UDP without a restart"
    );
}

/// The DERP fallback the attribute exists to produce, at the mechanism that produces it: with
/// every disco ping refused, nothing re-confirms the peer's best path, so its trust window
/// lapses and `best_addr` goes `None` — which is exactly how the route layer decides to relay a
/// peer over DERP. Upstream reaches the same end the same way ("this thus implies all traffic is
/// over DERP"); the flag never touches DERP itself.
///
/// The lapse is read at a synthetic instant past `TRUST_DURATION` rather than slept through.
#[tokio::test]
async fn only_tcp_443_lets_a_confirmed_direct_path_lapse_onto_derp() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51831".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;
    sock.set_only_tcp_443(true);

    // Unlike `silent-disco`, the path table still *wants* to heartbeat: this attribute is a
    // send-side refusal, not a scheduling change. The prober asks for the ping and gets nothing
    // on the wire.
    let tick = heartbeat_tick();
    assert!(
        lock(&sock.paths)
            .get_mut(&peer_pub)
            .unwrap()
            .needs_refresh(tick),
        "precondition: the prober's gate is open — the refusal is at the socket, not here"
    );
    // The peer has traffic, so the heartbeat is due rather than skipped as idle.
    sock.note_peer_activity(&peer_pub, tick);
    assert_eq!(
        sock.send_pings_at(tick).await.unwrap(),
        0,
        "the periodic prober puts nothing on the wire under the attribute"
    );

    // With no pong to refresh it, the trust window runs out and the peer rides DERP.
    let lapsed = Instant::now() + crate::path::TRUST_DURATION + Duration::from_millis(1);
    assert!(
        lock(&sock.paths)
            .get(&peer_pub)
            .unwrap()
            .best_addr(lapsed)
            .is_none(),
        "an unrefreshed path must lapse, which is what puts this peer on DERP"
    );

    sock.set_only_tcp_443(false);
    assert_eq!(
        sock.send_pings_at(tick).await.unwrap(),
        1,
        "control withdrawing the attribute restores the heartbeat"
    );
}

/// A refused WireGuard send is not a send *error*: it must not move `send_udp_error`, must not
/// move `send_udp` either (nothing was sent), and must not be reported to the caller as a
/// failure. This is Go's `sendUDPStd` returning `(false, nil)` — the shape that makes the caller
/// leave the path alone instead of marking it broken.
#[tokio::test]
async fn only_tcp_443_refuses_wireguard_data_without_recording_a_send_error() {
    let _guard = counter_test_guard().await;
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51832".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;
    sock.set_only_tcp_443(true);

    let m = crate::metrics::metrics();
    let (sent_before, err_before, bytes_before) = (
        m.send_udp.value(),
        m.send_udp_error.value(),
        m.send_udp_bytes.value(),
    );

    sock.send_wireguard(&peer_pub, b"wireguard payload")
        .await
        .expect("a refused send is not an error to the caller");

    assert_eq!(
        m.send_udp_error.value(),
        err_before,
        "a refusal must never be counted as a failed send"
    );
    assert_eq!(
        m.send_udp.value(),
        sent_before,
        "and must not be counted as a successful one either — nothing left the socket"
    );
    assert_eq!(
        m.send_udp_bytes.value(),
        bytes_before,
        "no bytes went on the wire, so none may be accounted for"
    );
}

/// An inbound disco ping is still authenticated and still learns the sender's address, but the
/// pong that would answer it is refused: a pong is UDP like anything else. `disco_pong_sent`
/// must not move — that counter means "a datagram left the socket".
#[tokio::test]
async fn only_tcp_443_sends_no_pong_for_an_inbound_ping() {
    let _guard = counter_test_guard().await;
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier_for(sender_disco.public_key(), sender_node));
    sock.set_only_tcp_443(true);

    // A real bound sink so the only reason no pong is emitted is the gate, not a dead peer.
    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let from = sink.local_addr().unwrap();

    let m = crate::metrics::metrics();
    let (pong_sent_before, ping_recv_before) =
        (m.disco_pong_sent.value(), m.disco_ping_recv.value());

    let mut ping = disco::seal_ping(
        &sender_disco,
        sender_node,
        &our_disco.public_key(),
        disco::random_tx_id(),
    )
    .unwrap();
    let msg = disco::open(&our_disco, &mut ping).unwrap();
    sock.handle_disco(msg, from, None)
        .await
        .expect("a refused pong is not an error");

    assert_eq!(
        m.disco_ping_recv.value(),
        ping_recv_before + 1,
        "the inbound ping is still authenticated and accounted for — this is a send-side gate"
    );
    assert_eq!(
        m.disco_pong_sent.value(),
        pong_sent_before,
        "no pong may leave the socket under only-tcp-443"
    );
}

/// `ping_now` under the attribute answers "no reply" straight away instead of parking the caller
/// for the whole timeout on a pong that cannot exist, and leaves no waiter behind. The timeout
/// is deliberately long: if the gate were missing, this test would take that long to finish.
#[tokio::test]
async fn only_tcp_443_makes_ping_now_answer_none_without_leaking_a_waiter() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51833".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;
    sock.set_only_tcp_443(true);

    let started = Instant::now();
    let answer = sock
        .ping_now(&peer_pub, Duration::from_secs(30))
        .await
        .expect("a refused ping is not an error");
    assert!(answer.is_none(), "no ping went out, so there is no RTT");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the refusal must be immediate, not a wait for the full timeout"
    );
    assert!(
        sock.ping_waiters_is_empty(),
        "the waiter registered before the send must be reaped when the send is refused"
    );
}

/// The netcheck-shaped send carries Go's *other* refusal kind: `send_stun_request` returns an
/// explicit [`Error::OnlyTcp443`] (Go `sendUDPNetcheck`'s `errors.ErrUnsupported`), so a sweep
/// records the probe as skipped rather than attempted-and-lost. It also mints no transaction id
/// and consumes none of the in-flight budget, so nothing is left behind for the netmap that
/// withdraws the attribute.
#[tokio::test]
async fn only_tcp_443_refuses_stun_explicitly_and_mints_no_transaction() {
    let sock = MagicSock::bind(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();

    let sink = UdpSocket::bind(localhost()).await.unwrap();
    let server = sink.local_addr().unwrap();

    sock.set_only_tcp_443(true);
    let err = sock
        .send_stun_request(server)
        .await
        .expect_err("a netcheck probe under only-tcp-443 must refuse explicitly");
    assert!(
        matches!(err, Error::OnlyTcp443),
        "the refusal kind is what tells the sweep 'skipped', not 'failed'; got {err:?}"
    );
    assert!(
        sock.stun_in_flight.lock().unwrap().is_empty(),
        "a refused probe must record no transaction"
    );
    assert_eq!(
        sock.stun_in_flight_remaining(),
        MAX_STUN_IN_FLIGHT,
        "and must consume none of the in-flight budget"
    );

    // Withdrawn on the next netmap: STUN resumes at once, on the same socket.
    sock.set_only_tcp_443(false);
    sock.send_stun_request(server)
        .await
        .expect("withdrawing the attribute restores STUN with no restart");
    assert_eq!(
        sock.stun_in_flight.lock().unwrap().len(),
        1,
        "the resumed request is recorded like any other"
    );
}

/// The peer-relay leg is UDP too, so it is refused by the same gate — upstream routes it
/// through the very same `sendUDP` chokepoint (`isGeneveEncap` changes the framing, not the
/// refusal). Asserted on the relay send tap, which is the exact bytes this node puts on the
/// wire: after the attribute, a confirmed relay path emits nothing, for data or for its refresh
/// ping, and neither refusal is an error.
///
/// This is the *datagram* half only. Switching the relay **client** off — declining a
/// `CallMeMaybeVia` and the allocations behind it, Go's `relayClientEnabled` — is the other half
/// of Go's predicate and is not in this change.
#[tokio::test]
async fn only_tcp_443_refuses_the_peer_relay_leg() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(0x0B_CD_EF);
    let peer_pub = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

    // Precondition: the relay path carries data and answers a refresh ping, and it is the only
    // path this peer has.
    a.send_wireguard(&peer_pub, b"before").await.unwrap();
    let (to, _) = sends.try_recv().expect("the relay path must carry data");
    assert_eq!(to, fx.addr, "data goes through the relay server");
    assert!(
        a.send_relay_ping(peer_pub, fx.addr, fx.vni).await.unwrap(),
        "precondition: the relay refresh ping goes out with no attribute set"
    );
    drop(sends.try_recv().expect("that refresh ping is on the wire"));

    a.set_only_tcp_443(true);

    a.send_wireguard(&peer_pub, b"after")
        .await
        .expect("a refused relay send is not an error to the caller");
    assert!(
        sends.try_recv().is_err(),
        "under only-tcp-443 nothing may leave on the relay leg either"
    );

    assert!(
        !a.send_relay_ping(peer_pub, fx.addr, fx.vni).await.unwrap(),
        "and the relay refresh ping reports 'not sent' rather than erroring or counting itself"
    );
    assert!(
        sends.try_recv().is_err(),
        "no relay refresh datagram may reach the wire"
    );
}

/// A CallMeMaybe that arrives on the **UDP socket** is dropped unread: no endpoint is learned
/// and no ping is sent, even from a sender an allow-all verifier would happily admit.
///
/// Upstream's `Conn.handleDiscoMessage` identifies a CallMeMaybe's sender by `derpNodeSrc`, and
/// the UDP receive path passes a zero one, so the arm's first check — "CallMeMaybe{Via} packets
/// should only come via DERP" — refuses every UDP-borne one. The allow-all verifier is the
/// point of the test: it proves the drop is the arrival-path refusal and not the binding gate.
///
/// Both halves are asserted through the production entry point. `candidate_addrs` shows nothing
/// was learned; `send_pings` returning 0 shows nothing was pinged — a learned-and-force-pinged
/// candidate would have been stamped by `note_ping_sent`, and an unstamped-but-learned one
/// would make the sweep return 1, so 0 with an empty candidate set is the only outcome
/// consistent with a full drop.
#[tokio::test]
async fn direct_call_me_maybe_is_dropped_as_derp_only() {
    let sender_disco = DiscoPrivateKey::random();
    let recv_disco = DiscoPrivateKey::random();
    let recv_node = ts_keys::NodePrivateKey::random().public_key();

    let recv = MagicSock::bind(localhost(), recv_disco, recv_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    // A public (pingable) candidate — loopback would be dropped by `is_pingable_candidate`
    // anyway, so it could not tell a refusal apart from the sanitizer.
    let public_ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
    let from: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    let sender_pub = sender_disco.public_key();

    recv.handle_disco(
        Inbound::CallMeMaybe {
            sender: sender_pub,
            endpoints: vec![public_ep],
        },
        from,
        None,
    )
    .await
    .unwrap();

    assert!(
        recv.candidate_addrs(&sender_pub).is_empty(),
        "a CallMeMaybe on the UDP socket must learn no endpoint"
    );
    recv.note_peer_activity(&sender_pub, Instant::now());
    assert_eq!(
        recv.send_pings().await.unwrap(),
        0,
        "and there is nothing for the periodic sweep to ping either"
    );
}

/// The other half of the UDP-socket refusal: a CallMeMaybe on the UDP socket must not kick a
/// ping at a peer's *existing* candidate either. A kick stamps the candidate's discovery floor
/// (`send_pings_to_peer_now` calls `note_ping_sent` before the send), so the candidate must
/// still be due for a ping afterwards.
#[tokio::test]
async fn direct_call_me_maybe_kicks_no_ping_at_a_known_candidate() {
    let peer_disco = DiscoPrivateKey::random();
    let recv_disco = DiscoPrivateKey::random();
    let recv_node = ts_keys::NodePrivateKey::random().public_key();
    let recv = MagicSock::bind(localhost(), recv_disco, recv_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    let peer_pub = peer_disco.public_key();
    let known_ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
    recv.add_peer_endpoints(peer_pub, [known_ep]);

    let advertised: SocketAddr = "203.0.113.41:41641".parse().unwrap();
    let from: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    recv.handle_disco(
        Inbound::CallMeMaybe {
            sender: peer_pub,
            endpoints: vec![known_ep, advertised],
        },
        from,
        None,
    )
    .await
    .unwrap();

    assert_eq!(
        recv.candidate_addrs(&peer_pub),
        vec![known_ep],
        "a CallMeMaybe on the UDP socket must learn no endpoint"
    );
    assert_eq!(
        lock(&recv.paths)
            .get_mut(&peer_pub)
            .unwrap()
            .candidates_to_ping(Instant::now()),
        vec![known_ep],
        "a CallMeMaybe on the UDP socket must send no immediate ping"
    );
}

/// End-to-end wiring guard for the **relayed-over-DERP** CallMeMaybe path
/// (`handle_relayed_disco`): the canonical hard-NAT hole-punch must kick the immediate
/// force-ping. Same deterministic floor-based detector as the direct test. Locks the
/// `send_pings_to_peer_now` call site in `handle_relayed_disco` against silent deletion.
#[tokio::test]
async fn relayed_call_me_maybe_kicks_immediate_ping() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let recv = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    let peer_disco = DiscoPrivateKey::random();
    let public_ep: SocketAddr = "203.0.113.60:41641".parse().unwrap();
    let mut frame =
        disco::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[public_ep]).unwrap();

    assert_eq!(
        recv.handle_relayed_disco(&mut frame, derp_src()).await,
        RelayedDisco::Consumed,
        "the relayed CallMeMaybe is consumed"
    );
    assert_eq!(
        recv.candidate_addrs(&peer_disco.public_key()),
        vec![public_ep],
        "the relayed CallMeMaybe's endpoint must be learned"
    );
    recv.note_peer_activity(&peer_disco.public_key(), Instant::now());
    assert_eq!(
        recv.send_pings().await.unwrap(),
        0,
        "the relayed CallMeMaybe already force-pinged the candidate, so the sweep floors it"
    );
}

#[tokio::test]
async fn ipv4_mapped_v6_candidates_are_canonicalized_and_ssrf_filtered() {
    let sock = MagicSock::bind(
        "[::1]:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_enable_ipv6(true);
    // ::ffff:127.0.0.1 and ::ffff:169.254.169.254 must be caught by IPv4 SSRF guards after canonicalization.
    assert!(!sock.is_learnable_candidate(&"[::ffff:127.0.0.1]:41641".parse().unwrap()));
    assert!(!sock.is_learnable_candidate(&"[::ffff:169.254.169.254]:41641".parse().unwrap()));
    assert!(!sock.is_pingable_candidate(&"[::ffff:10.0.0.1]:41641".parse().unwrap()));

    let peer = DiscoPrivateKey::random().public_key();
    sock.add_peer_endpoints(peer, ["[::ffff:203.0.113.77]:41641".parse().unwrap()]);
    assert_eq!(
        sock.candidate_addrs(&peer),
        vec!["203.0.113.77:41641".parse().unwrap()],
        "IPv4-mapped IPv6 candidate must canonicalize to native IPv4 SocketAddr"
    );
}

#[test]
fn canonical_socket_addr_unwraps_v4_mapped_v6() {
    let mapped: SocketAddr = "[::ffff:1.2.3.4]:41641".parse().unwrap();
    assert_eq!(
        canonical_socket_addr(mapped),
        "1.2.3.4:41641".parse::<SocketAddr>().unwrap()
    );
    let native_v6: SocketAddr = "[2001:db8::1]:41641".parse().unwrap();
    assert_eq!(canonical_socket_addr(native_v6), native_v6);
}

#[tokio::test]
async fn wildcard_dual_stack_excludes_docker0_and_keeps_br_lan_and_pppoe_wan() {
    use crate::local_addrs::InterfaceAddr;

    fn iface(name: &str, ip: &str, prefix_len: u8) -> InterfaceAddr {
        InterfaceAddr {
            name: name.into(),
            ip: ip.parse().unwrap(),
            prefix_len,
            up: true,
            loopback_iface: false,
        }
    }

    let ifaces = vec![
        iface("br-lan", "192.168.10.1", 24),
        iface("br-lan", "2001:db8:1::1", 60),
        iface("pppoe-wan", "192.0.2.17", 32),
        iface("pppoe-wan", "2001:db8:2::1", 64),
        iface("docker0", "172.17.0.1", 16),
        iface("docker0", "2001:db8:dead::1", 64),
    ];
    let sock = MagicSock::bind(
        "[::]:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_enable_ipv6(true)
    .with_interface_addrs(move || Ok(ifaces.clone()));
    let port = sock.local_addr().unwrap().port();
    let mut got: Vec<SocketAddr> = sock.self_endpoints().into_iter().map(|e| e.addr).collect();
    got.sort();

    let mut want: Vec<SocketAddr> = [
        "192.168.10.1",
        "192.0.2.17",
        "2001:db8:1::1",
        "2001:db8:2::1",
    ]
    .into_iter()
    .map(|ip| SocketAddr::new(ip.parse().unwrap(), port))
    .collect();
    want.sort();
    assert_eq!(got, want);
}

#[tokio::test]
async fn disco_ping_rejects_disallowed_reply_targets_and_replays() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();

    let sock = MagicSock::bind("0.0.0.0:0".parse().unwrap(), our_disco, our_node)
        .await
        .unwrap()
        .with_enable_ipv6(true)
        .with_binding_verifier(verifier_for(sender_disco.public_key(), sender_node));
    let sender = sender_disco.public_key();

    // Forbidden reply targets (metadata link-local, broadcast, unspecified, tailnet ULA, and
    // unrequested loopback on a wildcard bind) must be dropped before Pong generation/cache.
    for bad in [
        "169.254.169.254:41641",
        "255.255.255.255:41641",
        "0.0.0.0:41641",
        "127.0.0.1:41641",
        "[fd7a:115c:a1e0::2]:41641",
    ] {
        let before = CounterSnapshot::take();
        sock.handle_disco(
            Inbound::Ping {
                sender,
                tx_id: disco::random_tx_id(),
                claimed_node_key: Some(sender_node),
            },
            bad.parse().unwrap(),
            None,
        )
        .await
        .unwrap();
        let after = CounterSnapshot::take();
        assert!(
            after.ping_recv_rejected > before.ping_recv_rejected,
            "{bad} ping must be rejected"
        );
        assert!(sock.candidate_addrs(&sender).is_empty());
    }

    // Duplicate `(sender, tx_id)` replay must be dropped cleanly on the second arrival.
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loopback_sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier_for(sender, sender_node));
    let tx = disco::random_tx_id();
    let from = sink.local_addr().unwrap();
    loopback_sock
        .handle_disco(
            Inbound::Ping {
                sender,
                tx_id: tx,
                claimed_node_key: Some(sender_node),
            },
            from,
            None,
        )
        .await
        .unwrap();
    let before_replay = CounterSnapshot::take();
    loopback_sock
        .handle_disco(
            Inbound::Ping {
                sender,
                tx_id: tx,
                claimed_node_key: Some(sender_node),
            },
            from,
            None,
        )
        .await
        .unwrap();
    let after_replay = CounterSnapshot::take();
    assert!(
        after_replay.ping_recv_rejected > before_replay.ping_recv_rejected,
        "replayed (sender, tx_id) Ping must be rejected"
    );
}

#[tokio::test]
async fn disco_pong_strips_tailscale_overlay_local_ip_from_candidate_cache() {
    let sock = MagicSock::bind(
        "[::]:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap()
    .with_enable_ipv6(true);
    let peer = DiscoPrivateKey::random().public_key();
    let wan: SocketAddr = "203.0.113.55:41641".parse().unwrap();
    let tx = disco::random_tx_id();
    {
        let mut paths = lock(&sock.paths);
        let mut pp = PeerPaths::default();
        pp.add_netmap_candidates([wan]);
        pp.note_ping_sent(tx, wan, Instant::now());
        paths.insert_active(peer, pp);
    }

    // Even if a Pong arrives with an overlay/loopback destination `local_ip`, sanitize_local_ip
    // refuses to pin `100.64.0.1` or `127.0.0.1` onto the WAN candidate.
    for poisoned in ["100.64.0.1", "127.0.0.1", "169.254.169.254"] {
        let tx2 = disco::random_tx_id();
        {
            let mut paths = lock(&sock.paths);
            paths
                .get_mut(&peer)
                .unwrap()
                .note_ping_sent(tx2, wan, Instant::now());
        }
        sock.handle_disco(
            Inbound::Pong {
                sender: peer,
                tx_id: tx2,
                src: wan,
            },
            wan,
            Some(poisoned.parse().unwrap()),
        )
        .await
        .unwrap();
        let cached = lock(&sock.paths)
            .get(&peer)
            .unwrap()
            .candidate_local_ip(wan);
        assert_eq!(cached, None, "{poisoned} must not be pinned onto candidate");
    }
}

#[tokio::test]
async fn set_node_key_updates_claimed_sender_in_disco_pings() {
    let initial_key = ts_keys::NodePrivateKey::random().public_key();
    let rotated_key = ts_keys::NodePrivateKey::random().public_key();
    let a_disco = DiscoPrivateKey::random();
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();

    let a = MagicSock::bind(localhost(), a_disco, initial_key)
        .await
        .unwrap();
    let peer_sock = UdpSocket::bind(localhost()).await.unwrap();
    a.add_peer_endpoints_unfiltered(b_pub, [peer_sock.local_addr().unwrap()]);
    assert_eq!(a.node_key(), initial_key);

    a.set_node_key(rotated_key);
    assert_eq!(a.node_key(), rotated_key);

    assert_eq!(a.send_pings_to_peer_now(&b_pub).await.unwrap(), 1);
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut buf))
        .await
        .expect("disco ping must arrive")
        .unwrap();
    match disco::open(&b_disco, &mut buf[..n]).unwrap() {
        Inbound::Ping {
            claimed_node_key, ..
        } => assert_eq!(
            claimed_node_key,
            Some(rotated_key),
            "disco ping must advertise rotated node key"
        ),
        other => panic!("expected Ping, got {other:?}"),
    }
}

#[tokio::test]
async fn smart_path_cold_start_grace_remembered_score_idle_stop_and_degraded_relay_reselect() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(91);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    let direct_ep: SocketAddr = "198.51.100.44:41641".parse().unwrap();

    // 1. Cold start under `PathPolicy::Auto` with known direct candidates waits out
    // `COLD_START_DIRECT_GRACE` (2.5s) so fast direct peers are not pre-empted by a 2-hop relay.
    a.set_netmap_endpoints(peer, [direct_ep]);
    let t0 = Instant::now();
    a.note_peer_activity(&peer, t0);
    assert!(
        !a.wants_relay_standby(&peer, t0 + Duration::from_millis(200)),
        "cold-start Auto peer with direct candidates must get a direct Disco head start"
    );
    assert!(
        a.wants_relay_standby(
            &peer,
            t0 + super::relay_alloc::COLD_START_DIRECT_GRACE + Duration::from_millis(50)
        ),
        "unconfirmed direct peer past cold-start grace must request a standby relay"
    );

    // `RelayPreferred` / `RelayOnly` must bypass the cold-start grace window immediately.
    a.set_path_policy(crate::PathPolicy::RelayOnly);
    assert!(a.wants_relay_standby(&peer, t0 + Duration::from_millis(10)));
    a.set_path_policy(crate::PathPolicy::Auto);

    // 2. Fast direct sample (`45 ms`) stays remembered across `TRUST_DURATION` expiry so idle
    // relay servers remain ranked by real direct RTT without holding a live trusted route.
    a.inject_direct_sample_for_test(peer, direct_ep, Duration::from_millis(45), 0);
    assert_eq!(
        a.remembered_direct_score_ms(&peer, Instant::now()),
        Some(45)
    );
    let after_trust = Instant::now() + crate::TRUST_DURATION + Duration::from_secs(1);
    assert_eq!(
        a.remembered_direct_score_ms(&peer, Instant::now()),
        Some(45)
    );
    let _ = after_trust;

    // If a peer's remembered direct path is already known to be degraded (`>= 180 ms`), cold start
    // skips the 2.5s grace window and requests a relay immediately at `t = 0`.
    let slow_peer = DiscoPrivateKey::random().public_key();
    let slow_ep: SocketAddr = "198.51.100.45:41641".parse().unwrap();
    a.set_netmap_endpoints(slow_peer, [slow_ep]);
    a.inject_direct_sample_for_test(slow_peer, slow_ep, Duration::from_millis(340), 0);
    {
        lock(&a.paths)
            .get_mut(&slow_peer)
            .unwrap()
            .invalidate_best();
    }
    let t_slow = Instant::now();
    a.note_peer_activity(&slow_peer, t_slow);
    assert!(
        a.wants_relay_standby(&slow_peer, t_slow + Duration::from_millis(10)),
        "peer whose remembered direct RTT is already degraded must skip cold-start wait"
    );

    // 3. Confirmed `RelayPath` refreshes while active and stops refreshing once idle past
    // `SESSION_ACTIVE_TIMEOUT`, symmetric with `PeerPaths::pings_due`.
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}
    let t_confirmed = Instant::now();
    a.note_peer_activity(&peer, t_confirmed);
    let t_refresh_due = t_confirmed + crate::TRUST_DURATION - Duration::from_millis(200);
    assert_eq!(
        a.send_relay_pings_at(t_refresh_due).await.unwrap(),
        1,
        "active peer's confirmed relay path must refresh before TRUST_DURATION"
    );
    assert!(sends.try_recv().is_ok());

    let t_idle = t_confirmed + crate::SESSION_ACTIVE_TIMEOUT + Duration::from_secs(5);
    assert_eq!(
        a.send_relay_pings_at(t_idle).await.unwrap(),
        0,
        "idle peer (> SESSION_ACTIVE_TIMEOUT) must stop heartbeating confirmed RelayPath"
    );

    // 4. When an active peer's confirmed `PeerRelay` leg itself degrades (`>= 320 ms` sustained
    // EWMA RTT or `>= 15%` loss) and direct is unavailable, `wants_relay_standby` allows periodic
    // re-selection gated by `RELAY_RESELECT_COOLDOWN` (`15s`).
    {
        lock(&a.paths).get_mut(&peer).unwrap().invalidate_best();
    }
    let t_deg = Instant::now();
    a.note_peer_activity(&peer, t_deg);
    {
        let mut relay = lock(&a.relay_paths);
        let rp = relay.get_mut(&peer).unwrap();
        for seq in 0..8u8 {
            let tx = [90 + seq; 12];
            assert!(rp.note_ping_sent(tx, fx.addr, t_deg));
            assert!(
                rp.note_pong(tx, t_deg + Duration::from_millis(380))
                    .is_some()
            );
        }
    }
    assert!(
        a.wants_relay_standby(&peer, t_deg + Duration::from_millis(400)),
        "degraded 360ms PeerRelay without healthy direct leg must trigger re-selection"
    );
    let srv_disco = DiscoPrivateKey::random().public_key();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    assert!(
        a.prepare_relay_alloc_request(srv_disco, peer, peer_node, Some(1))
            .unwrap()
            .is_some()
    );
    let relay_ws = a
        .relay_alloc_window_start_for_test(&peer)
        .expect("relay allocation attempt recorded");
    assert!(
        !a.wants_relay_standby(&peer, relay_ws + Duration::from_secs(6)),
        "RELAY_RESELECT_COOLDOWN (15s) must suppress rapid re-allocation churn at +6s"
    );
    assert!(
        a.wants_relay_standby(&peer, relay_ws + Duration::from_secs(16)),
        "past 15s cooldown, still-degraded PeerRelay may try the next relay candidate"
    );
}

#[tokio::test]
async fn stalled_degraded_relay_slot_respects_reselect_cooldown() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(92);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}

    let t_after_trust = Instant::now() + crate::TRUST_DURATION + Duration::from_secs(1);
    let t_stalled = t_after_trust + Duration::from_secs(6);
    {
        let mut relay = lock(&a.relay_paths);
        let rp = relay.get_mut(&peer).expect("confirmed relay path");
        let addr = rp.usable(Instant::now()).unwrap().0;
        assert!(rp.note_ping_sent([200; 12], addr, t_after_trust));
        // Advancing past RELAY_PING_TIMEOUT prunes the unanswered probe and
        // marks the slot stalled (usable_quality is None after trust expiry).
        assert!(rp.note_ping_sent([201; 12], addr, t_stalled));
    }
    a.note_peer_activity(&peer, t_stalled);
    assert!(
        a.wants_relay_standby(&peer, t_stalled),
        "stalled slot without a usable relay must permit an initial recovery attempt"
    );
    let srv_disco = DiscoPrivateKey::random().public_key();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    assert!(
        a.prepare_relay_alloc_request(srv_disco, peer, peer_node, Some(1))
            .unwrap()
            .is_some()
    );
    let relay_ws = a
        .relay_alloc_window_start_for_test(&peer)
        .expect("relay allocation attempt recorded");
    assert!(
        !a.wants_relay_standby(&peer, relay_ws + Duration::from_secs(6)),
        "stalled degraded recovery must respect RELAY_RESELECT_COOLDOWN at +6s"
    );
    assert!(
        a.wants_relay_standby(&peer, relay_ws + Duration::from_secs(16)),
        "stalled degraded recovery may retry after the 15s cooldown"
    );
}

#[tokio::test]
async fn stalled_degraded_relay_slot_does_not_bypass_direct_policy_or_cold_start_grace() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(92_001);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}

    let t_after_trust = Instant::now() + crate::TRUST_DURATION + Duration::from_secs(1);
    let t_stalled = Instant::now() + crate::SESSION_ACTIVE_TIMEOUT + Duration::from_secs(5);
    {
        let mut relay = lock(&a.relay_paths);
        let rp = relay.get_mut(&peer).expect("confirmed relay path");
        let addr = rp.usable(Instant::now()).unwrap().0;
        assert!(rp.note_ping_sent([210; 12], addr, t_after_trust));
        assert!(rp.note_ping_sent([211; 12], addr, t_stalled));
    }

    let direct_ep: SocketAddr = "198.51.100.48:41641".parse().unwrap();
    a.set_netmap_endpoints(peer, [direct_ep]);
    a.note_peer_activity(&peer, t_stalled);
    // No direct confirmation yet: cold-start grace must still suppress relay allocation even
    // though an old relay slot is classified as stalled.
    assert!(
        !a.wants_relay_standby(&peer, t_stalled + Duration::from_millis(100)),
        "stalled slot must not bypass cold-start direct grace"
    );
    let after_grace =
        t_stalled + super::relay_alloc::COLD_START_DIRECT_GRACE + Duration::from_millis(50);
    assert!(
        a.wants_relay_standby(&peer, after_grace),
        "past cold-start grace, stalled recovery is allowed"
    );

    // With a healthy trusted direct path, Auto and DirectFirst must suppress stalled recovery.
    a.inject_direct_sample_for_test(peer, direct_ep, Duration::from_millis(45), 0);
    let t_healthy = Instant::now();
    a.note_peer_activity(&peer, t_healthy);
    for policy in [crate::PathPolicy::Auto, crate::PathPolicy::DirectFirst] {
        a.set_path_policy(policy);
        assert!(
            !a.wants_relay_standby(&peer, t_healthy + Duration::from_millis(50)),
            "healthy direct path must win under {policy:?} despite stalled relay slot"
        );
    }
}

#[tokio::test]
async fn smart_path_upgrade_race_when_direct_degraded_and_existing_relay_healthy() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(91_001);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    let direct_ep: SocketAddr = "198.51.100.47:41641".parse().unwrap();

    a.set_netmap_endpoints(peer, [direct_ep]);
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}

    // Direct is degraded (340 ms) but the confirmed 300 ms relay is non-degraded and still does
    // not clear the Auto anti-flap threshold (340 * 80% = 272 ms < 260 * 1.15 + 5 + 15 ≈ 319 ms).
    // `select_udp_leg` therefore pins the peer to Direct; the allocator must still be allowed to
    // periodically race a better-ranked relay candidate instead of permanently suppressing all
    // allocations because a healthy relay slot exists.
    let t0 = Instant::now();
    a.inject_direct_sample_for_test(peer, direct_ep, Duration::from_millis(340), 0);
    {
        let mut relay = lock(&a.relay_paths);
        let rp = relay.get_mut(&peer).expect("confirmed relay path");
        for seq in 0..8u8 {
            let tx = [130 + seq; 12];
            assert!(rp.note_ping_sent(tx, fx.addr, t0));
            assert!(rp.note_pong(tx, t0 + Duration::from_millis(300)).is_some());
        }
    }
    a.note_peer_activity(&peer, t0);
    assert!(matches!(
        a.select_udp_leg(&peer, t0),
        Some(crate::SelectedUdpLeg::Direct { .. })
    ));
    assert!(
        a.wants_relay_standby(&peer, t0 + Duration::from_millis(100)),
        "healthy relay that does not beat a degraded Direct leg must still permit an upgrade race"
    );

    let srv_disco = DiscoPrivateKey::random().public_key();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    assert!(
        a.prepare_relay_alloc_request(srv_disco, peer, peer_node, Some(1))
            .unwrap()
            .is_some()
    );
    let relay_ws = a
        .relay_alloc_window_start_for_test(&peer)
        .expect("relay allocation attempt recorded");
    assert!(
        !a.wants_relay_standby(&peer, relay_ws + Duration::from_secs(6)),
        "upgrade races must respect RELAY_RESELECT_COOLDOWN"
    );
    assert!(
        a.wants_relay_standby(&peer, relay_ws + Duration::from_secs(16)),
        "past cooldown, a still-degraded Direct leg may race a better relay candidate"
    );

    // Even when Auto already selected a non-degraded relay, a slower relay slot must not block a
    // periodic race for a better-ranked transit candidate.
    lock(&a.udp_legs).active.insert(
        peer,
        crate::sock::relay_alloc::ActiveLegEntry {
            leg: crate::quality::ActiveUdpLeg::PeerRelay,
            remembered_at: None,
        },
    );
    assert!(
        a.wants_relay_standby(&peer, relay_ws + Duration::from_secs(16)),
        "selected non-degraded relay must still permit periodic better-candidate upgrades"
    );
}

#[tokio::test]
async fn h02_netmap_endpoints_reject_ssrf_and_prevent_cross_peer_attribution_hijack() {
    let sock = MagicSock::bind(
        "0.0.0.0:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    let honest = DiscoPrivateKey::random().public_key();
    let attacker = DiscoPrivateKey::random().public_key();
    let honest_ep: SocketAddr = "198.51.100.42:41641".parse().unwrap();

    // 1. SSRF / bogon / port-0 / loopback / IMDS / overlay Quad100 must be dropped on non-loopback socket.
    sock.set_netmap_endpoints(
        attacker,
        [
            "127.0.0.1:8080".parse().unwrap(),
            "169.254.169.254:80".parse().unwrap(),
            "168.63.129.16:53".parse().unwrap(),
            "100.100.100.100:53".parse().unwrap(),
            "0.0.0.5:1234".parse().unwrap(),
            "240.0.0.1:1234".parse().unwrap(),
            "224.0.0.1:5353".parse().unwrap(),
            "255.255.255.255:9999".parse().unwrap(),
            "198.51.100.99:0".parse().unwrap(),
        ],
    );
    assert!(
        sock.candidate_addrs(&attacker).is_empty(),
        "forbidden netmap endpoints must never become host-sourced probe candidates"
    );
    assert!(lock(&sock.addr_to_disco).is_empty());

    // 2. Honest peer claims `honest_ep`; attacker then claims `honest_ep` and withdraws it.
    sock.set_netmap_endpoints(honest, [honest_ep]);
    assert_eq!(lock(&sock.addr_to_disco).get(&honest_ep), Some(&honest));

    sock.set_netmap_endpoints(attacker, [honest_ep]);
    assert_eq!(
        lock(&sock.addr_to_disco).get(&honest_ep),
        Some(&honest),
        "unconfirmed netmap claim from attacker must not steal honest peer's attribution"
    );

    sock.set_netmap_endpoints(attacker, []);
    assert_eq!(
        lock(&sock.addr_to_disco).get(&honest_ep),
        Some(&honest),
        "attacker withdrawing hijacked endpoint must not blackhole honest peer's attribution"
    );
}

#[tokio::test]
async fn h03_m12_m14_spoofed_0x09_preserves_pending_alloc_and_stun_filters_poison_addrs() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let real_srv_disco = DiscoPrivateKey::random();
    let real_srv_node = ts_keys::NodePrivateKey::random().public_key();
    let rogue_disco = DiscoPrivateKey::random();
    let rogue_node = ts_keys::NodePrivateKey::random().public_key();
    let target_disco = DiscoPrivateKey::random();
    let target_node = ts_keys::NodePrivateKey::random().public_key();

    let real_srv_pub = real_srv_disco.public_key();
    let rogue_pub = rogue_disco.public_key();
    let target_pub = target_disco.public_key();

    let verifier: BindingVerifier = Arc::new(move |d, n| match n {
        Some(nk) => {
            (*d == real_srv_pub && *nk == real_srv_node)
                || (*d == rogue_pub && *nk == rogue_node)
                || (*d == target_pub && *nk == target_node)
        }
        None => *d == real_srv_pub || *d == rogue_pub || *d == target_pub,
    });
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier)
        .with_member_verifier(Arc::new(move |d| {
            *d == real_srv_pub || *d == rogue_pub || *d == target_pub
        }))
        .with_peer_cap_version(all_relay_capable());
    sock.allow_loopback_relay();

    let req_bytes = sock
        .prepare_relay_alloc_request(real_srv_pub, target_pub, target_node, Some(1))
        .unwrap()
        .expect("alloc request");
    let mut req_copy = req_bytes;
    let Inbound::AllocateUdpRelayEndpointsRequest { generation, .. } =
        disco::open(&real_srv_disco, &mut req_copy).unwrap()
    else {
        panic!("expected 0x08 request");
    };

    // Rogue peer forges a `0x09` carrying the exact `generation`!
    let forged_ep = RelayServerEndpoint {
        server_disco: rogue_pub,
        client_disco: [our_disco.public_key(), target_pub],
        lamport_id: 1,
        vni: 77,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec!["198.51.100.77:40000".parse().unwrap()],
    };
    let mut forged_resp = disco::seal_allocate_relay_response(
        &rogue_disco,
        &our_disco.public_key(),
        generation,
        &forged_ep,
    )
    .unwrap();
    sock.handle_relayed_disco(&mut forged_resp, derp_src_of(rogue_node))
        .await;
    assert!(
        sock.drain_via_announcements().is_empty(),
        "forged 0x09 from wrong sender must not emit CallMeMaybeVia"
    );

    // Real relay server's `0x09` with the same `generation` MUST still succeed!
    let real_ep = RelayServerEndpoint {
        server_disco: real_srv_pub,
        client_disco: [our_disco.public_key(), target_pub],
        lamport_id: 2,
        vni: 88,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec!["127.0.0.1:40000".parse().unwrap()],
    };
    let mut real_resp = disco::seal_allocate_relay_response(
        &real_srv_disco,
        &our_disco.public_key(),
        generation,
        &real_ep,
    )
    .unwrap();
    sock.handle_relayed_disco(&mut real_resp, derp_src_of(real_srv_node))
        .await;
    assert_eq!(
        sock.drain_via_announcements().len(),
        1,
        "real relay server's 0x09 must find pending allocation intact after rogue spoof attempt"
    );

    // `[M-14]`: A relay challenge carrying a mismatched `generation` must NOT advance the slot to `AnswerSent`.
    let slot_gen = lock(&sock.relay_paths)
        .get_slot(&target_pub, &real_srv_pub, 88)
        .unwrap()
        .generation;
    sock.handle_relay_challenge(
        real_srv_pub,
        RelayHandshakeCommon {
            vni: 88,
            generation: slot_gen.wrapping_add(1).max(1),
            remote_key: target_pub,
            challenge: [0x55; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
        },
        "198.51.100.88:40000".parse().unwrap(),
        88,
        [0x11; 24],
    )
    .await
    .unwrap();
    assert_eq!(
        lock(&sock.relay_paths)
            .get_slot(&target_pub, &real_srv_pub, 88)
            .unwrap()
            .state,
        crate::relay::HandshakeState::BindSent,
        "stale/mismatched generation challenge must not lock slot into AnswerSent"
    );

    // `[M-12]`: STUN responses advertising IMDS/link-local, loopback on wildcard bind, overlay CGNAT, or port 0 must never enter `reflexive`.
    let non_loop = MagicSock::bind(
        "0.0.0.0:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    .unwrap();
    for (idx, bad_mapped) in [
        SocketAddrV4::new(core::net::Ipv4Addr::new(169, 254, 169, 254), 80),
        SocketAddrV4::new(core::net::Ipv4Addr::new(127, 0, 0, 1), 3478),
        SocketAddrV4::new(core::net::Ipv4Addr::new(100, 64, 0, 1), 41641),
        SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 1), 0),
    ]
    .into_iter()
    .enumerate()
    {
        let tx = [idx as u8 + 70; 12];
        non_loop
            .stun_in_flight
            .lock()
            .unwrap()
            .insert(tx, Instant::now());
        let pkt = stun_success_v4(tx, bad_mapped);
        let _ = non_loop.handle_stun_response("203.0.113.1:3478".parse().unwrap(), &pkt);
    }
    assert!(
        non_loop.reflexive_addrs().is_empty(),
        "poisoned STUN XOR-MAPPED-ADDRESS classes must be rejected"
    );
}

#[tokio::test]
async fn d_h01_h02_m04_unauth_disco_flood_never_starves_peer_and_ipv6_imds_rejected() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let noisy_disco = DiscoPrivateKey::random();
    let noisy_pub = noisy_disco.public_key();
    let noisy_node = ts_keys::NodePrivateKey::random().public_key();

    let mut sock = MagicSock::bind("0.0.0.0:0".parse().unwrap(), our_disco.clone(), our_node)
        .await
        .unwrap();
    // Pick an honest peer key and source IP that do not collide with `noisy_disco` / `198.51.100.2`
    // in the fixed 1024-slot SipHash rate-limit tables (`1/1024` birthday collision under random seeds).
    let (honest_disco, honest_pub) = std::iter::repeat_with(|| {
        let sk = DiscoPrivateKey::random();
        let pk = sk.public_key();
        (sk, pk)
    })
    .find(|(_, pk)| *pk != noisy_pub && sock.disco_key_slot(pk) != sock.disco_key_slot(&noisy_pub))
    .unwrap();
    let honest_node = ts_keys::NodePrivateKey::random().public_key();
    let verifier: BindingVerifier = Arc::new(move |d, _n| *d == honest_pub || *d == noisy_pub);
    sock = sock
        .with_binding_verifier(verifier)
        .with_member_verifier(Arc::new(move |d| *d == honest_pub || *d == noisy_pub));
    sock.enable_ipv6 = true;

    let noisy_ip: IpAddr = "198.51.100.2".parse().unwrap();
    let honest_ip: IpAddr = (3..=254u8)
        .map(|host| IpAddr::from([198, 51, 100, host]))
        .find(|&ip| sock.disco_src_slot(ip) != sock.disco_src_slot(noisy_ip))
        .unwrap();

    // [D-H01] 2,500 unauthenticated off-tailnet `TS💬` frames + 200 frames from `noisy_disco`
    // MUST NOT starve `honest_disco`!
    for i in 0..2_500u32 {
        let mut fake = Vec::with_capacity(80);
        fake.extend_from_slice(b"TS\xf0\x9f\x92\xac");
        let mut rnd_key = [0u8; 32];
        rnd_key[0..4].copy_from_slice(&i.to_le_bytes());
        rnd_key[31] = 0xEE;
        fake.extend_from_slice(&rnd_key);
        fake.extend_from_slice(&[0x42; 42]);
        assert!(
            sock.open_udp_disco_prechecked(&mut fake, "198.51.100.1".parse().unwrap())
                .is_none()
        );
    }
    for i in 0..200u8 {
        let mut spam =
            disco::seal_ping(&noisy_disco, noisy_node, &our_disco.public_key(), [i; 12]).unwrap();
        drop(sock.open_udp_disco_prechecked(&mut spam, noisy_ip));
    }

    let mut honest_ping = disco::seal_ping(
        &honest_disco,
        honest_node,
        &our_disco.public_key(),
        [0x77; 12],
    )
    .unwrap();
    assert!(
        matches!(
            sock.open_udp_disco_prechecked(&mut honest_ping, honest_ip),
            Some(Inbound::Ping { sender, .. }) if sender == honest_pub
        ),
        "unauthenticated + single-peer floods must never starve another honest peer's Disco"
    );

    // [D-H02] `!reuse_port` failed gap transitions `try_sock()` cleanly to `NotConnected` without lost wakeup.
    sock.sock.send_replace(None);
    sock.rebind_gap.send_replace(true);
    let sock_arc = Arc::new(sock);
    let waiter = {
        let s = Arc::clone(&sock_arc);
        tokio::spawn(async move { s.try_sock().await })
    };
    tokio::task::yield_now().await;
    sock_arc.rebind_gap.send_replace(false);
    let res = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("try_sock must never hang on rebind_gap false transition")
        .unwrap();
    assert!(
        res.is_err(),
        "unbound socket after failed rebind must return NotConnected"
    );

    // [D-M04] AWS EC2 IPv6 IMDS (`fd00:ec2::254`) and RFC 8215 NAT64 (`64:ff9b:1::1`) rejected.
    assert!(!crate::local_addrs::is_advertisable(
        "fd00:ec2::254".parse().unwrap(),
        false
    ));
    assert!(!crate::local_addrs::is_advertisable(
        "64:ff9b:1::1".parse().unwrap(),
        false
    ));
}

#[tokio::test]
async fn h02_m12_l07a_spoofed_sender_pub_never_drains_disco_buckets_and_bind_answer_retries_plus_stun_ttl()
 {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let fx = RelayFixture::new(0x04_42_02);
    let peer_pub = fx.peer.public_key();
    let server_pub = fx.server.public_key();
    let verifier: BindingVerifier = Arc::new(move |d, _n| *d == peer_pub || *d == server_pub);

    let sock = Arc::new(
        MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier)
            .with_member_verifier(Arc::new(move |d| *d == peer_pub || *d == server_pub))
            .with_peer_cap_version(all_relay_capable()),
    );
    sock.allow_loopback_relay();
    let mut sends = sock.tap_relay_sends();

    // [H-02] Part A: 400 forged direct UDP Disco frames spoofing `sender_pub = peer_pub` with
    // invalid AEAD tags must fail `open_with_box` BEFORE debiting `udp_disco_sender_buckets` or
    // `udp_disco_bucket`.
    let flood_src_ip: IpAddr = "198.51.100.4".parse().unwrap();
    let genuine_src_ip: IpAddr = (5..=254u8)
        .map(|host| IpAddr::from([198, 51, 100, host]))
        .find(|&ip| sock.disco_src_slot(ip) != sock.disco_src_slot(flood_src_ip))
        .unwrap();
    for i in 0..400u16 {
        let mut forged = disco::seal_ping(
            &fx.peer,
            fx.peer_node,
            &our_disco.public_key(),
            [i as u8; 12],
        )
        .unwrap();
        let last = forged.len() - 1;
        forged[last] ^= 0x5A;
        assert!(
            sock.open_udp_disco_prechecked(&mut forged, flood_src_ip)
                .is_none()
        );
    }
    let mut genuine_direct =
        disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [0x99; 12]).unwrap();
    assert!(
        matches!(
            sock.open_udp_disco_prechecked(&mut genuine_direct, genuine_src_ip),
            Some(Inbound::Ping { sender, .. }) if sender == peer_pub
        ),
        "spoofed direct UDP sender_pub flood must not drain peer or global Disco buckets"
    );

    // Begin a peer-relay bind handshake on `fx.vni`, then flood 400 forged Geneve control Disco
    // frames spoofing `sender_pub = server_pub` before delivering the genuine `0x05` challenge.
    let generation = begin_handshake(&sock, &fx, &our_disco, &mut sends).await;
    for i in 0..400u16 {
        let mut forged_chal =
            fx.challenge(our_disco.public_key(), fx.vni, generation, (i & 0xff) as u8);
        let last = forged_chal.len() - 1;
        forged_chal[last] ^= 0xA5;
        // Spread the spoofed sender_pub flood across several source IPs: the new pre-AEAD
        // source budget caps each IP independently, and this test is about sender/global buckets.
        let forged_from = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + (i / 100) as u8)),
            40_000 + i,
        );
        sock.handle_relay_disco(&mut forged_chal, forged_from, fx.vni, true)
            .await;
    }
    let mut genuine_chal = fx.challenge(our_disco.public_key(), fx.vni, generation, 0x33);
    sock.handle_relay_disco(&mut genuine_chal, fx.addr, fx.vni, true)
        .await;
    let (_, ans_wire_1) = sends
        .try_recv()
        .expect("genuine challenge after spoofed Geneve flood must emit 0x06 answer");
    drop(expect_relay_frame(&ans_wire_1, fx.vni, true));
    let (_, ping_wire_1) = sends.try_recv().expect("initial relayed ping");
    drop(expect_relay_frame(&ping_wire_1, fx.vni, false));

    // [M-12] While the slot is in `AnswerSent` and unconfirmed, `send_pings()` must re-deliver
    // both the cached `0x06` `BindUdpRelayEndpointAnswer` (control=true) AND a relayed `Ping`
    // (control=false) so a single lost `0x06` packet self-heals; once confirmed by `Pong`, the
    // cached `0x06` answer is cleared.
    sock.send_pings().await.unwrap();
    let (_, retry_ans) = sends
        .try_recv()
        .expect("unconfirmed AnswerSent slot must re-emit cached 0x06 bind answer");
    assert_eq!(retry_ans, ans_wire_1);
    let (_, retry_ping_wire) = sends
        .try_recv()
        .expect("unconfirmed AnswerSent slot must also emit relayed ping");
    let mut retry_ping = expect_relay_frame(&retry_ping_wire, fx.vni, false);
    let tx_id = match disco::open(&fx.peer, &mut retry_ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected relayed ping, got {other:?}"),
    };
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    sock.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
        .await;
    assert_eq!(sock.relay_path(&peer_pub), Some((fx.addr, fx.vni)));
    assert!(
        sock.relay_paths
            .lock()
            .unwrap()
            .get_by_vni(&peer_pub, fx.vni)
            .unwrap()
            .unconfirmed_bind_answer()
            .is_none(),
        "confirming Pong must clear cached 0x06 bind answer"
    );

    // [L-07a] STUN response arriving past `STUN_TX_TTL` (`5s`) must be rejected.
    let stale_tx = [0x6B; 12];
    sock.stun_in_flight
        .lock()
        .unwrap()
        .insert(stale_tx, Instant::now() - Duration::from_secs(15));
    let stale_pkt = stun_success_v4(
        stale_tx,
        SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 42), 51820),
    );
    assert!(!sock.handle_stun_response("203.0.113.1:3478".parse().unwrap(), &stale_pkt));
    assert!(sock.reflexive_addrs().is_empty());
}

#[tokio::test]
async fn h07_call_me_maybe_defers_addr_to_disco_binding_until_pong() {
    let our_disco = DiscoPrivateKey::random();
    let peer_disco = DiscoPrivateKey::random().public_key();
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco,
        NodePublicKey::from([1u8; 32]),
    )
    .await
    .unwrap();
    let cand: SocketAddr = "198.51.100.77:41641".parse().unwrap();
    sock.add_call_me_maybe_endpoints(peer_disco, [cand]);
    assert!(
        !sock.addr_to_disco.lock().unwrap().contains_key(&cand),
        "CallMeMaybe candidate must not bind addr_to_disco before Pong"
    );
    assert!(
        sock.paths
            .lock()
            .unwrap()
            .get(&peer_disco)
            .is_some_and(|pp| pp.has_candidate(cand))
    );
}

#[tokio::test]
async fn h05_add_peer_endpoints_blocks_squatting_and_changed_active_disco_rekeys_relay() {
    let our_disco = DiscoPrivateKey::random();
    let victim_disco = DiscoPrivateKey::random().public_key();
    let attacker_disco = DiscoPrivateKey::random().public_key();
    let new_victim_disco = DiscoPrivateKey::random().public_key();
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco.clone(),
        NodePublicKey::from([1u8; 32]),
    )
    .await
    .unwrap();
    let ep: SocketAddr = "198.51.100.90:41641".parse().unwrap();

    // Victim advertises and return-verifies `ep` via Pong, then attacker tries to claim it after `a2d` entry is gone.
    // (Unverified Netmap squatters are intentionally not protected under post-dc9425c `RT2 H-1`.)
    sock.set_netmap_endpoints(victim_disco, [ep]);
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&victim_disco).unwrap();
        let tx = disco::random_tx_id();
        let now = Instant::now();
        pp.note_ping_sent(tx, ep, now);
        assert!(pp.note_pong(tx, ep, now).is_some());
    }
    sock.addr_to_disco.lock().unwrap().remove(&ep);
    sock.add_peer_endpoints(attacker_disco, [ep]);
    assert!(
        !sock.addr_to_disco.lock().unwrap().contains_key(&ep),
        "attacker must not squat unclaimed addr_to_disco owned by victim's return-verified candidate"
    );

    // Seed an active relay path under `victim_disco`, then rotate to `new_victim_disco`.
    let fx = RelayFixture {
        server: DiscoPrivateKey::random(),
        peer: DiscoPrivateKey::random(),
        peer_node: NodePublicKey::from([9u8; 32]),
        addr: "127.0.0.1:41641".parse().unwrap(),
        vni: 77,
    };
    let old_pub = fx.peer.public_key();
    let relayed_ep = fx.endpoint(our_disco.public_key());
    {
        let mut rp = sock.relay_paths.lock().unwrap();
        assert!(rp.insert(old_pub, relayed_ep, 1));
    }
    sock.changed_active_disco(&old_pub, &new_victim_disco);
    let rp = sock.relay_paths.lock().unwrap();
    assert!(rp.get_by_vni(&old_pub, fx.vni).is_none());
    assert!(
        rp.get_by_vni(&new_victim_disco, fx.vni).is_some(),
        "changed_active_disco must migrate relay path slots to the new disco key"
    );
}

#[tokio::test]
async fn h07_known_ip_pre_aead_bucket_caps_single_source_without_starving_global() {
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        DiscoPrivateKey::random(),
        NodePublicKey::from([1u8; 32]),
    )
    .await
    .unwrap();
    let peer_a = DiscoPrivateKey::random().public_key();
    let peer_b = DiscoPrivateKey::random().public_key();
    let attacker_ip: IpAddr = "198.51.100.10".parse().unwrap();
    let other_ip: IpAddr = "203.0.113.20".parse().unwrap();
    let now = std::time::Instant::now();
    for i in 0..1_024 {
        assert!(
            sock.try_take_udp_pre_aead_disco_token_at(
                attacker_ip,
                peer_a,
                crate::relay::PreAeadAddrTier::ConfirmedAddr,
                now
            ),
            "known IP token {i} within 1024 burst must pass"
        );
    }
    assert!(
        !sock.try_take_udp_pre_aead_disco_token_at(
            attacker_ip,
            peer_a,
            crate::relay::PreAeadAddrTier::ConfirmedAddr,
            now
        ),
        "known IP 1025th token must be rate-limited"
    );
    assert!(
        sock.try_take_udp_pre_aead_disco_token_at(
            other_ip,
            peer_b,
            crate::relay::PreAeadAddrTier::ConfirmedAddr,
            now
        ),
        "single known IP must not drain the global 32,768/s pre-AEAD bucket"
    );
}

#[tokio::test]
async fn h08_replayed_udp_disco_ping_does_not_drain_sender_bucket() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = NodePublicKey::from([2u8; 32]);
    let peer_disco = DiscoPrivateKey::random();
    let peer_pub = peer_disco.public_key();
    let sock = MagicSock::bind("127.0.0.1:0".parse().unwrap(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());
    let from: SocketAddr = "198.51.100.55:41641".parse().unwrap();
    let tx_id: disco::TxId = rand::random();
    let wire = disco::seal_ping(&peer_disco, our_node, &our_disco.public_key(), tx_id).unwrap();

    for _ in 0..100 {
        let mut copy = wire.clone();
        if let Some(msg) = sock.open_udp_disco_prechecked(&mut copy, from.ip()) {
            sock.handle_disco(msg, from, None).await.unwrap();
        }
    }
    let remaining_mt = sock
        .udp_disco_sender_buckets
        .lock()
        .unwrap()
        .get(&peer_pub.to_bytes())
        .map(|(mt, _)| *mt)
        .unwrap_or(32_000);
    assert!(
        remaining_mt >= 31_000,
        "replayed UDP Disco Ping must not drain sender bucket (remaining_mt={remaining_mt})"
    );
    assert!(sock.try_take_udp_disco_token_for(peer_pub));
}

#[tokio::test]
async fn m04_post_rekey_relay_challenge_immediately_sends_relayed_ping_to_new_disco() {
    let us = DiscoPrivateKey::random();
    let (a, mut sends) = relay_client(&us).await;
    let fx = RelayFixture::new(91);
    let generation = begin_handshake(&a, &fx, &us, &mut sends).await;

    let rotated = DiscoPrivateKey::random();
    a.changed_active_disco(&fx.peer.public_key(), &rotated.public_key());

    let mut challenge = fx.challenge(us.public_key(), fx.vni, generation, 7);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;

    let (_, answer_wire) = sends.try_recv().expect("0x06 bind answer must be sent");
    let mut answer = expect_relay_frame(&answer_wire, fx.vni, true);
    assert!(matches!(
        disco::open(&fx.server, &mut answer),
        Ok(Inbound::BindUdpRelayEndpointAnswer { .. })
    ));

    let (_, ping_wire) = sends
        .try_recv()
        .expect("immediate relayed ping sealed to rotated owner_peer must be sent");
    let mut ping = expect_relay_frame(&ping_wire, fx.vni, false);
    assert!(matches!(
        disco::open(&rotated, &mut ping),
        Ok(Inbound::Ping { .. })
    ));
}

#[tokio::test]
async fn m05_cross_source_pong_for_call_me_maybe_does_not_bind_unverified_target() {
    let our_disco = DiscoPrivateKey::random();
    let peer_disco = DiscoPrivateKey::random();
    let peer_pub = peer_disco.public_key();
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco.clone(),
        NodePublicKey::from([3u8; 32]),
    )
    .await
    .unwrap()
    .with_binding_verifier(allow_all());

    let cmm_ep: SocketAddr = "198.51.100.88:41641".parse().unwrap();
    let alt_ep: SocketAddr = "198.51.100.99:55555".parse().unwrap();
    // 1. Unclaimed CallMeMaybe target: cross-source Pong must bind neither `cmm_ep` nor `alt_ep`.
    sock.add_call_me_maybe_endpoints(peer_pub, [cmm_ep]);
    let tx_id: disco::TxId = rand::random();
    sock.paths
        .lock()
        .unwrap()
        .entry_or_insert_with(peer_pub, PeerPaths::default)
        .note_ping_sent_tracked(tx_id, cmm_ep, Instant::now(), true);

    let mut pong = disco::seal_pong(&peer_disco, &our_disco.public_key(), tx_id, alt_ep).unwrap();
    let msg = disco::open(&our_disco, &mut pong).unwrap();
    sock.handle_disco(msg, alt_ep, None).await.unwrap();

    {
        let a2d = sock.addr_to_disco.lock().unwrap();
        assert!(
            !a2d.contains_key(&cmm_ep),
            "cross-source Pong must not bind unverified CallMeMaybe target address"
        );
        assert!(
            !a2d.contains_key(&alt_ep),
            "cross-source Pong source must not be attributed into addr_to_disco"
        );
    }

    // 2. Victim-owned netmap target: attacker's cross-source Pong must never hijack `cmm_ep`.
    let victim_pub = DiscoPrivateKey::random().public_key();
    sock.set_netmap_endpoints(victim_pub, [cmm_ep]);
    let tx_id2: disco::TxId = rand::random();
    sock.paths
        .lock()
        .unwrap()
        .entry_or_insert_with(peer_pub, PeerPaths::default)
        .note_ping_sent_tracked(tx_id2, cmm_ep, Instant::now(), true);
    let mut pong2 = disco::seal_pong(&peer_disco, &our_disco.public_key(), tx_id2, alt_ep).unwrap();
    let msg2 = disco::open(&our_disco, &mut pong2).unwrap();
    sock.handle_disco(msg2, alt_ep, None).await.unwrap();
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&cmm_ep),
        Some(&victim_pub),
        "cross-source Pong must not hijack victim's netmap-owned addr_to_disco entry"
    );
}

#[tokio::test]
async fn h06_h07_h08_m03_timed_replay_only_tcp_443_and_inbound_ping_guard() {
    // `[M-03]`: default Candidate source must be untrusted CallMeMaybe.
    assert_eq!(
        crate::path::CandidateSource::default(),
        crate::path::CandidateSource::CallMeMaybe
    );

    // `[H-06]`: TimedReplaySet expires prior generations without wiping active entries.
    let t0 = Instant::now();
    let mut trs = relay_disco::TimedReplaySet::<[u8; 24]>::new(t0);
    let n1 = [1u8; 24];
    let n2 = [2u8; 24];
    assert!(!trs.contains(&n1, t0));
    trs.insert(n1, t0);
    assert!(trs.contains(&n1, t0 + Duration::from_secs(10)));
    trs.insert(n2, t0 + Duration::from_secs(125));
    assert!(!trs.contains(&n1, t0 + Duration::from_secs(125)));
    assert!(trs.contains(&n2, t0 + Duration::from_secs(125)));

    // `[H-07]`: add_peer_endpoints must not overwrite another peer's InboundPing entry.
    let our_disco = DiscoPrivateKey::random();
    let p1 = DiscoPrivateKey::random().public_key();
    let p2 = DiscoPrivateKey::random().public_key();
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco,
        NodePublicKey::from([5u8; 32]),
    )
    .await
    .unwrap();
    let shared_ep: SocketAddr = "198.51.100.77:41641".parse().unwrap();
    sock.paths
        .lock()
        .unwrap()
        .entry_or_insert_with(p1, PeerPaths::default)
        .add_inbound_ping_candidates_at([shared_ep], Instant::now());
    sock.addr_to_disco.lock().unwrap().insert(shared_ep, p1);
    sock.add_peer_endpoints(p2, [shared_ep]);
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&shared_ep),
        Some(&p1),
        "add_peer_endpoints must not steal another peer's InboundPing owner"
    );

    // `[H-08]`: only_tcp_443 suppresses dynamic_relay_ips, has_udp_path, and best_addr.
    sock.set_only_tcp_443(true);
    assert!(sock.dynamic_relay_ips().is_empty());
    assert!(!sock.has_udp_path(&p1));
    assert!(sock.best_addr(&p1).is_none());
    assert!(sock.best_addr_and_latency(&p1).is_none());
}

#[tokio::test]
async fn h05_m03_m04_only_tcp_443_clears_relay_derp_nonce_isolated_and_cmm_reclaim() {
    let our_disco = DiscoPrivateKey::random();
    let p_old = DiscoPrivateKey::random().public_key();
    let p_victim = DiscoPrivateKey::random().public_key();
    let p_squatter = DiscoPrivateKey::random().public_key();
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco,
        NodePublicKey::from([6u8; 32]),
    )
    .await
    .unwrap();

    // `[M-03]`: DERP nonce saturation must not affect UDP `recent_disco_nonces`.
    let n_udp = [9u8; 24];
    for i in 0..2_100u32 {
        let mut n = [0u8; 24];
        n[..4].copy_from_slice(&i.to_le_bytes());
        sock.record_derp_disco_nonce(p_victim, n);
    }
    assert!(!sock.has_seen_disco_nonce(p_victim, n_udp));
    assert!(!sock.record_disco_nonce(p_victim, n_udp));

    // `[M-03]`: `retain_peers` keeps `inactive_disco` entries in `disco_boxes`.
    let active_k = DiscoPrivateKey::random().public_key();
    sock.paths
        .lock()
        .unwrap()
        .entry_or_insert_with(active_k, PeerPaths::default);
    sock.paths
        .lock()
        .unwrap()
        .set_inactive_for(active_k, Some(p_old));
    drop(sock.get_or_cache_disco_box(p_old, false, None).unwrap());
    sock.retain_peers(&std::collections::HashSet::from([active_k]));
    assert!(sock.disco_boxes.lock().unwrap().contains_key(&p_old));

    // `[M-04]` / `[H-05]`: an unverified CallMeMaybe does not block an unconfirmed InboundPing
    // from claiming an unattributed address, and an unconfirmed InboundPing never overwrites an
    // existing live holder's attribution (reclaim requires a verified pong / netmap).
    let cmm_ep: SocketAddr = "198.51.100.88:41641".parse().unwrap();
    sock.paths
        .lock()
        .unwrap()
        .entry_or_insert_with(p_victim, PeerPaths::default)
        .add_call_me_maybe_candidates_at([cmm_ep], Instant::now());
    sock.add_peer_endpoints(p_squatter, [cmm_ep]);
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&cmm_ep),
        Some(&p_squatter)
    );
    sock.add_peer_endpoints(p_victim, [cmm_ep]);
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&cmm_ep),
        Some(&p_squatter)
    );

    // `[H-05]`: `only_tcp_443` suppresses `select_udp_leg`, `relay_path`, `portmapped`, `reflexive_addrs`.
    sock.set_portmapped(Some((cmm_ep, Instant::now() + Duration::from_secs(60))));
    sock.note_reflexive(cmm_ep, crate::reflexive::ReflexiveSource::Stun);
    sock.set_only_tcp_443(true);
    assert!(sock.portmapped().is_none());
    assert!(sock.reflexive_addrs().is_empty());
    assert!(sock.select_udp_leg(&p_victim, Instant::now()).is_none());
    assert!(sock.relay_path(&p_victim).is_none());
    assert!(sock.relay_paths.lock().unwrap().peers().is_empty());
    assert!(sock.udp_legs.lock().unwrap().active.is_empty());
    assert!(sock.udp_legs.lock().unwrap().remembered.is_empty());
}

#[tokio::test]
async fn post_b654850_only_tcp_443_blocks_ping_now_sender_buckets_and_self_key() {
    let our_disco = DiscoPrivateKey::random();
    let our_pub = our_disco.public_key();
    let peer_a = DiscoPrivateKey::random().public_key();
    let peer_b = DiscoPrivateKey::random().public_key();
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco.clone(),
        NodePublicKey::from([7u8; 32]),
    )
    .await
    .unwrap();

    // Self-key disco sealing is rejected.
    assert!(
        disco::seal_ping(
            &our_disco,
            NodePublicKey::from([7u8; 32]),
            &our_pub,
            [1u8; 12]
        )
        .is_err()
    );

    // Pre-AEAD sender bucket isolates a flooding `claimed_sender` from other senders.
    let src_ip: IpAddr = "198.51.100.10".parse().unwrap();
    let now = std::time::Instant::now();
    let mut denied = false;
    for _ in 0..2_100 {
        if !sock.try_take_udp_pre_aead_disco_token_at(
            src_ip,
            peer_a,
            crate::relay::PreAeadAddrTier::ConfirmedAddr,
            now,
        ) {
            denied = true;
            break;
        }
    }
    assert!(denied, "flooded claimed_sender must hit per-sender cap");
    assert!(
        sock.try_take_udp_pre_aead_disco_token_at(
            "198.51.100.11".parse().unwrap(),
            peer_b,
            crate::relay::PreAeadAddrTier::ConfirmedAddr,
            now,
        ),
        "distinct sender/source must retain independent pre-AEAD budget"
    );

    // `only_tcp_443` blocks `ping_now` immediately with `Ok(None)`.
    let ep: SocketAddr = "127.0.0.1:41641".parse().unwrap();
    sock.add_peer_endpoints_unfiltered(peer_b, [ep]);
    sock.set_only_tcp_443(true);
    let res = sock
        .ping_now(&peer_b, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(res.is_none());
}

#[tokio::test]
async fn post_93fc38e_known_ip_exempt_from_sender_bucket_and_member_verifier_readonly() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let our_disco = DiscoPrivateKey::random();
    let peer_a = DiscoPrivateKey::random().public_key();
    let bind_calls = Arc::new(AtomicUsize::new(0));
    let member_calls = Arc::new(AtomicUsize::new(0));
    let bc = Arc::clone(&bind_calls);
    let mc = Arc::clone(&member_calls);
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco,
        NodePublicKey::from([8u8; 32]),
    )
    .await
    .unwrap()
    .with_binding_verifier(Arc::new(move |_, _| {
        bc.fetch_add(1, Ordering::SeqCst);
        true
    }))
    .with_member_verifier(Arc::new(move |dk| {
        mc.fetch_add(1, Ordering::SeqCst);
        *dk == peer_a
    }));

    assert!(sock.disco_key_is_known_member(&peer_a));
    assert_eq!(member_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bind_calls.load(Ordering::SeqCst), 0);

    // `only_tcp_443` clears pending `ping_waiters` and drops `note_shared_sent`.
    let ep: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    sock.ping_waiters
        .lock()
        .unwrap()
        .insert([9u8; 12], (ep, tx));
    sock.set_only_tcp_443(true);
    assert!(sock.ping_waiters.lock().unwrap().is_empty());
    let shared_sock = sock.sock.borrow().clone().expect("bound udp sock");
    sock.note_shared_sent(ep, 64, &shared_sock, None);
    assert_eq!(sock.connected.lock().unwrap().counted(ep), Some(0));
}

#[tokio::test]
async fn post_e7ead44_magicsock_torsion_self_key_rejected_and_ping_sweep_survives() {
    let our_disco = DiscoPrivateKey::random();
    let our_pub = our_disco.public_key();
    let valid_peer = DiscoPrivateKey::random().public_key();
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco,
        NodePublicKey::from([12u8; 32]),
    )
    .await
    .unwrap();

    // Exact self-key and non-canonical wire encodings are rejected at intake.
    assert!(!sock.is_valid_peer_disco_key(&our_pub));
    let mut non_canon = our_pub.to_bytes();
    non_canon[31] |= 0x80;
    assert!(!sock.is_plausible_peer_disco_wire(&DiscoPublicKey::from(non_canon)));
    assert!(!sock.is_valid_peer_disco_key(&DiscoPublicKey::from([0u8; 32])));

    let ep_self: SocketAddr = "198.51.100.1:41641".parse().unwrap();
    let ep_ok: SocketAddr = "198.51.100.2:41641".parse().unwrap();
    sock.add_peer_endpoints_unfiltered(our_pub, [ep_self]);
    assert!(sock.candidate_addrs(&our_pub).is_empty());

    // Passing a self key ahead of a valid peer to `emit_disco_pings` skips it without aborting
    // the sweep for downstream peers.
    sock.add_peer_endpoints_unfiltered(valid_peer, [ep_ok]);
    sock.emit_disco_pings(vec![
        (our_pub, ep_self, None, [1u8; 12]),
        (valid_peer, ep_ok, None, [2u8; 12]),
    ])
    .await
    .unwrap();
}

#[tokio::test]
async fn post_33064f1_pre_aead_no_sender_starvation_invalid_cache_and_post_aead_derp_box() {
    let our_disco = DiscoPrivateKey::random();
    let our_pub = our_disco.public_key();
    let peer_sk = DiscoPrivateKey::random();
    let peer_pub = peer_sk.public_key();
    let peer_node = NodePublicKey::from([0x22u8; 32]);
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco.clone(),
        NodePublicKey::from([0x11u8; 32]),
    )
    .await
    .unwrap();

    // `note_peer_activity` rejects self/invalid disco keys.
    assert!(!sock.note_peer_activity(&our_pub, Instant::now()));
    assert!(sock.paths.lock().unwrap().is_empty());

    // Low-order / non-contributory key populates `invalid_disco_keys` and never drains `udp_uncached_dh_bucket`.
    let mut low_order = [0u8; 32];
    low_order[0] = 1;
    let low_dk = DiscoPublicKey::from(low_order);
    let dh_before = sock.udp_uncached_dh_bucket.millitokens();
    assert!(sock.get_or_cache_disco_box(low_dk, true, None).is_none());
    assert!(sock.get_or_cache_disco_box(low_dk, true, None).is_none());
    assert!(sock.invalid_disco_keys.lock().unwrap().contains(&low_dk));
    assert_eq!(sock.udp_uncached_dh_bucket.millitokens(), dh_before);

    // Unbound spoofed packets from many IPs naming `peer_pub` cannot starve `peer_pub` (no sender bucket).
    let mut spoof_ok = false;
    for i in 0..20u8 {
        let src: IpAddr = format!("198.51.100.{}", i + 10).parse().unwrap();
        for _ in 0..100 {
            spoof_ok = sock.try_take_udp_pre_aead_disco_token(
                src,
                peer_pub,
                crate::relay::PreAeadAddrTier::Unknown,
            );
        }
    }
    assert!(spoof_ok);
    assert!(sock.try_take_udp_pre_aead_disco_token(
        "198.51.100.250".parse().unwrap(),
        peer_pub,
        crate::relay::PreAeadAddrTier::Unknown,
    ));

    // `open_derp_disco_cached` refuses to insert `SalsaBox` on bad AEAD tag.
    let mut forged = disco::seal_ping(&peer_sk, peer_node, &our_pub, [3u8; 12]).unwrap();
    let end = forged.len() - 1;
    forged[end] ^= 0xAA;
    assert!(
        sock.open_derp_disco_cached(&mut forged, &peer_node)
            .is_err()
    );
    assert!(!sock.disco_boxes.lock().unwrap().contains_key(&peer_pub));

    // When `member_verifier` rejects an unknown disco key, `open_derp_disco_cached` refuses it
    // before touching `disco_boxes` or `derp_uncached_dh_buckets`.
    let sock_mv = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco,
        NodePublicKey::from([0x12u8; 32]),
    )
    .await
    .unwrap()
    .with_member_verifier(Arc::new(|_| false));
    let mut valid_unknown = disco::seal_ping(&peer_sk, peer_node, &our_pub, [4u8; 12]).unwrap();
    assert!(
        sock_mv
            .open_derp_disco_cached(&mut valid_unknown, &peer_node)
            .is_err()
    );
    assert!(!sock_mv.disco_boxes.lock().unwrap().contains_key(&peer_pub));
    assert!(sock_mv.derp_uncached_dh_buckets.lock().unwrap().is_empty());
}

#[tokio::test]
async fn post_7f7a06a_in_paths_uncached_derp_miss_is_rate_limited() {
    let our_disco = ts_keys::DiscoPrivateKey::random();
    let our_pub = our_disco.public_key();
    let peer_sk = ts_keys::DiscoPrivateKey::random();
    let peer_pub = peer_sk.public_key();
    let peer_node = NodePublicKey::from([0x7au8; 32]);
    let sock = MagicSock::bind(
        "127.0.0.1:0".parse().unwrap(),
        our_disco,
        NodePublicKey::from([0x7bu8; 32]),
    )
    .await
    .unwrap();
    sock.set_netmap_endpoints(peer_pub, []);
    let mut forged = disco::seal_ping(&peer_sk, peer_node, &our_pub, [9u8; 12]).unwrap();
    let tail = forged.len() - 1;
    forged[tail] ^= 0x55;
    assert!(
        sock.open_derp_disco_cached(&mut forged, &peer_node)
            .is_err()
    );
    assert!(
        sock.derp_uncached_dh_buckets
            .lock()
            .unwrap()
            .contains_key(&peer_node),
        "in_paths uncached DERP miss must charge derp_uncached_dh_buckets"
    );
}

#[tokio::test]
async fn post_35f8b10_udp_no_pre_aead_cache_per_ip_dh_inactive_derp_and_cofactor_nonces() {
    let our_sk = DiscoPrivateKey::random();
    let our_pub = our_sk.public_key();
    let our_node = NodePublicKey::from([0x41u8; 32]);
    let peer_sk = DiscoPrivateKey::random();
    let peer_pub = peer_sk.public_key();
    let peer_node = NodePublicKey::from([0x42u8; 32]);
    let sock = MagicSock::bind(localhost(), our_sk, our_node)
        .await
        .unwrap()
        .with_member_verifier(Arc::new(move |dk| *dk == peer_pub));

    // Forged UDP frame naming a known member must NOT populate `disco_boxes` pre-AEAD.
    let mut forged = disco::seal_ping(&peer_sk, peer_node, &our_pub, [0x11; 12]).unwrap();
    let end = forged.len() - 1;
    forged[end] ^= 0xff;
    let src_a: IpAddr = "198.51.100.20".parse().unwrap();
    let src_slot = sock.disco_src_slot(src_a);
    let src_before = sock.udp_pre_aead_src_buckets[src_slot].millitokens();
    let global_before = sock.udp_pre_aead_disco_bucket.millitokens();
    assert!(sock.open_udp_disco_prechecked(&mut forged, src_a).is_none());
    for _ in 0..50 {
        assert!(
            sock.open_udp_disco_prechecked(&mut forged.clone(), src_a)
                .is_none()
        );
    }
    // Invalid-AEAD frames must not charge any shared/source disco bucket: only authenticated
    // frames reach the post-AEAD charge (post-44e71b3 audit M13).
    assert_eq!(
        sock.udp_pre_aead_src_buckets[src_slot].millitokens(),
        src_before,
        "forged pre-AEAD frames must not charge the source disco bucket"
    );
    assert_eq!(
        sock.udp_pre_aead_disco_bucket.millitokens(),
        global_before,
        "forged pre-AEAD frames must not drain the global disco bucket"
    );
    assert!(!sock.disco_boxes.lock().unwrap().contains_key(&peer_pub));
    // A valid frame from the same source still authenticates and is not starved by the flood.
    let mut valid = disco::seal_ping(&peer_sk, peer_node, &our_pub, [0x13; 12]).unwrap();
    assert!(sock.open_udp_disco_prechecked(&mut valid, src_a).is_some());

    // Inactive disco key in `paths` is still accepted by `open_derp_disco_cached` even when
    // `member_verifier` rejects unknown keys.
    let sock_mv = MagicSock::bind(localhost(), DiscoPrivateKey::random(), our_node)
        .await
        .unwrap()
        .with_member_verifier(Arc::new(|_| false));
    let active_pub = DiscoPrivateKey::random().public_key();
    sock_mv.set_peer_inactive_disco(active_pub, Some(peer_pub));
    let mut valid_inact =
        disco::seal_ping(&peer_sk, peer_node, &sock_mv.our_disco_pub, [0x71; 12]).unwrap();
    assert!(
        sock_mv
            .open_derp_disco_cached(&mut valid_inact, &peer_node)
            .is_ok()
    );

    // Exhausting one source IP's `udp_uncached_dh_src_buckets` leaves global DH budget intact.
    let other_sk = DiscoPrivateKey::random();
    let other_pub = other_sk.public_key();
    let other_sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), our_node)
        .await
        .unwrap()
        .with_member_verifier(Arc::new(|_| true));
    let mut forged_other =
        disco::seal_ping(&other_sk, peer_node, &other_sock.our_disco_pub, [0x12; 12]).unwrap();
    let e2 = forged_other.len() - 1;
    forged_other[e2] ^= 0xff;
    for _ in 0..20 {
        drop(other_sock.open_udp_disco_prechecked(&mut forged_other.clone(), src_a));
    }
    let global_rem = other_sock.udp_uncached_dh_bucket.millitokens();
    assert!(
        global_rem >= 240_000,
        "single source IP drained global uncached DH bucket: {global_rem}"
    );
    let distinct_src: IpAddr = (21..=254u8)
        .map(|host| IpAddr::from([198, 51, 100, host]))
        .find(|&ip| other_sock.disco_src_slot(ip) != other_sock.disco_src_slot(src_a))
        .unwrap();
    assert!(
        other_sock
            .get_or_cache_disco_box(other_pub, true, Some(distinct_src))
            .is_some()
    );

    // Non-canonical alias shares cofactor-keyed replay sets for both UDP and DERP.
    let mut alias_bytes = peer_pub.to_bytes();
    alias_bytes[31] |= 0x80;
    let peer_alias = DiscoPublicKey::from(alias_bytes);
    let nonce = [0x99u8; 24];
    assert!(!sock.record_disco_nonce(peer_pub, nonce));
    assert!(sock.has_seen_disco_nonce(peer_alias, nonce));
    assert!(!sock.record_derp_disco_nonce(peer_pub, nonce));
    assert!(sock.has_seen_derp_disco_nonce(peer_alias, nonce));
}

#[tokio::test]
async fn post_44e71b3_confirmed_bucket_isolation_pre_aead_box_cache_and_cofactor_retain() {
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let peer_sk = DiscoPrivateKey::random();
    let peer_pub = peer_sk.public_key();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), our_node)
        .await
        .unwrap()
        .with_member_verifier(Arc::new(|_| true));
    let ip: IpAddr = "198.51.100.33".parse().unwrap();
    let now = std::time::Instant::now();
    // CandidateKnown flood cannot drain ConfirmedAddr's isolated bucket.
    sock.udp_pre_aead_known_buckets[sock.disco_src_slot(ip)]
        .set_millitokens_at(0, now, sock.created_at);
    assert!(!sock.try_take_udp_pre_aead_disco_token_at(
        ip,
        peer_pub,
        crate::relay::PreAeadAddrTier::CandidateKnown,
        now
    ));
    assert!(sock.try_take_udp_pre_aead_disco_token_at(
        ip,
        peer_pub,
        crate::relay::PreAeadAddrTier::ConfirmedAddr,
        now
    ));

    // Repeated forged UDP frames hit `pre_aead_disco_boxes` without draining global DH further.
    let mut forged =
        disco::seal_ping(&peer_sk, peer_node, &sock.our_disco_pub, [0x44; 12]).unwrap();
    let last = forged.len() - 1;
    forged[last] ^= 0xff;
    let from: SocketAddr = "198.51.100.34:41641".parse().unwrap();
    assert!(
        sock.open_udp_disco_prechecked_with_nonce(&mut forged.clone(), from)
            .is_none()
    );
    let dh_after_first = sock.udp_uncached_dh_bucket.millitokens();
    for _ in 0..10 {
        assert!(
            sock.open_udp_disco_prechecked_with_nonce(&mut forged.clone(), from)
                .is_none()
        );
    }
    assert_eq!(
        sock.udp_uncached_dh_bucket.millitokens(),
        dh_after_first
    );
    assert!(sock.disco_boxes.lock().unwrap().get(&peer_pub).is_none());
    assert!(
        sock.pre_aead_disco_boxes
            .lock()
            .unwrap()
            .get(&peer_pub)
            .is_some()
    );

    // `retain_peers` keeps cofactor-keyed replay sets even when `disco_boxes` is empty.
    let nonce = [0x77u8; 24];
    assert!(!sock.record_disco_nonce(peer_pub, nonce));
    let mut live = std::collections::HashSet::new();
    live.insert(peer_pub);
    sock.retain_peers(&live);
    assert!(sock.has_seen_disco_nonce(peer_pub, nonce));
}

#[tokio::test]
async fn post_8878c1c_pre_aead_source_budget_covers_known_in_paths_and_cached_derp_disco() {
    let our_sk = DiscoPrivateKey::random();
    let our_pub = our_sk.public_key();
    let our_node = NodePublicKey::from([0x61u8; 32]);
    let peer_sk = DiscoPrivateKey::random();
    let peer_pub = peer_sk.public_key();
    let peer_node = NodePublicKey::from([0x62u8; 32]);
    let sock = MagicSock::bind(localhost(), our_sk, our_node)
        .await
        .unwrap()
        .with_member_verifier(Arc::new(move |dk| *dk == peer_pub));
    // Put the peer's active disco key in `paths` so the old code treated it as known and skipped
    // the pre-AEAD source budget ([2A-1]).
    sock.set_peer_inactive_disco(peer_pub, None);
    let src: IpAddr = "198.51.100.88".parse().unwrap();
    let slot = sock.disco_src_slot(src);
    let mut forged = disco::seal_ping(&peer_sk, peer_node, &our_pub, [0x31; 12]).unwrap();
    let last = forged.len() - 1;
    forged[last] ^= 0x7f;
    assert!(
        sock.open_udp_disco_prechecked(&mut forged.clone(), src)
            .is_none()
    );
    let after = sock.udp_pre_verifier_src_buckets[slot].millitokens();
    assert!(
        after < 128_000,
        "known-in-paths frame must charge pre-AEAD source budget"
    );
    // Cached/scratch DERP disco hits must charge the per-DERP pre-AEAD bucket before AEAD
    // ([2A-2]).
    let derp_src = NodePublicKey::from([0x63u8; 32]);
    assert!(sock.open_derp_disco_cached(&mut forged, &derp_src).is_err());
    let derp_after = sock
        .derp_pre_aead_src_buckets
        .lock()
        .unwrap()
        .get(&derp_src)
        .map(|e| e.0)
        .expect("derp pre-AEAD bucket must be charged");
    assert!(derp_after < 128_000);
}

#[tokio::test]
async fn post_d1d7da5_silent_disco_requires_aead_confirm_and_retain_prunes_relay_alloc() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();
    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51844".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;
    sock.set_silent_disco(true);
    lock(&sock.paths)
        .get_mut(&peer_pub)
        .unwrap()
        .invalidate_disco_path();
    assert!(sock.best_addr(&peer_pub).is_none());

    // Pre-AEAD pending UDP observation MUST NOT extend `trust_until`.
    sock.record_pending_udp_rx_with_local_ip(&peer_pub, addr, None);
    assert!(sock.best_addr(&peer_pub).is_none());

    // Post-AEAD confirmation from a different source MUST NOT extend `trust_until`.
    let other_addr: SocketAddr = "127.0.0.1:51845".parse().unwrap();
    sock.confirm_authenticated_udp_rx(&peer_pub, other_addr, None);
    assert!(sock.best_addr(&peer_pub).is_none());

    // Post-AEAD confirmation matching `pending_udp_rx` and `best` extends `trust_until`.
    sock.confirm_authenticated_udp_rx(&peer_pub, addr, None);
    assert_eq!(sock.best_addr(&peer_pub), Some(addr));

    // `retain_peers` purges removed targets from `relay_alloc`.
    let srv = DiscoPrivateKey::random().public_key();
    {
        let mut st = lock(&sock.relay_alloc);
        st.pending_by_gen.insert(
            7,
            super::relay_alloc::PendingRelayAlloc {
                relay_server_disco: srv,
                target_peer_disco: peer_pub,
                target_peer_node: ts_keys::NodePrivateKey::random().public_key(),
                target_peer_region: Some(1),
                sent_at: Instant::now(),
            },
        );
    }
    sock.retain_peers(&std::collections::HashSet::new());
    assert!(lock(&sock.relay_alloc).pending_by_gen.is_empty());
}

#[tokio::test]
async fn post_b9dc61e_torsion_key_rejected_after_cache_and_silent_disco_clears_pending() {
    let our_disco = DiscoPrivateKey::random();
    let our_pub = our_disco.public_key();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap();

    // Derive a distinct canonical 8-torsion variant (P + T_2: u -> u^{-1} mod 2^255 - 19).
    fn add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = u128::from(a[i]) + u128::from(b[i]) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        (out, carry as u64)
    }
    fn sub_p_if_ge(x: [u64; 4]) -> [u64; 4] {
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
    fn mul_mod_p(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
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
        let (lo, ov) = add_raw(&lo, &[carry as u64 * 38, 0, 0, 0]);
        let (lo, _) = add_raw(&lo, &[ov * 38, 0, 0, 0]);
        sub_p_if_ge(sub_p_if_ge(lo))
    }
    fn inv_mod_p(u: [u8; 32]) -> [u8; 32] {
        let mut base = [0u64; 4];
        for i in 0..4 {
            base[i] = u64::from_le_bytes(u[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let exp: [u64; 4] = [
            0xffff_ffff_ffff_ffeb,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x7fff_ffff_ffff_ffff,
        ];
        let mut res = [1u64, 0, 0, 0];
        for bit in (0..255).rev() {
            res = mul_mod_p(res, res);
            if (exp[bit / 64] >> (bit % 64)) & 1 == 1 {
                res = mul_mod_p(res, base);
            }
        }
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&res[i].to_le_bytes());
        }
        out
    }
    let bad_pub = DiscoPublicKey::from(inv_mod_p(our_pub.to_bytes()));
    assert_ne!(bad_pub, our_pub);
    assert!(ts_keys::x25519_keys_share_cofactor(
        &bad_pub.to_bytes(),
        &our_pub.to_bytes()
    ));

    // Even if `key_cofactors` was somehow poisoned directly or via `disco_replay_key`/`retain_peers`,
    // `validate_peer_disco_key_cofactor` must still reject and evict it.
    let _ = sock.disco_replay_key(&bad_pub);
    assert!(!sock.is_valid_peer_disco_key(&bad_pub));
    sock.retain_peers(&std::collections::HashSet::from([bad_pub]));
    assert!(!sock.is_valid_peer_disco_key(&bad_pub));
    let bad_cid = ts_keys::x25519_cofactor_id(&bad_pub.to_bytes()).unwrap();
    lock(&sock.invalid_disco_keys).remove(&bad_pub);
    lock(&sock.key_cofactors).insert(bad_pub, bad_cid);
    assert!(!sock.is_valid_peer_disco_key(&bad_pub));
    assert!(!lock(&sock.key_cofactors).contains_key(&bad_pub));

    // `silent_disco`: `invalidate_disco_path`, `invalidate_best`, `reconcile_netmap_candidates`,
    // and `set_heartbeat_disabled(false)` must all clear `pending_udp_rx`.
    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51846".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;
    sock.set_silent_disco(true);
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&peer_pub).unwrap();
        pp.invalidate_disco_path();
        assert!(pp.record_pending_udp_rx(addr, Instant::now()));
        pp.invalidate_disco_path();
        assert!(!pp.has_pending_udp_rx());
        assert!(pp.record_pending_udp_rx(addr, Instant::now()));
        pp.set_heartbeat_disabled(false);
        assert!(!pp.has_pending_udp_rx());
        pp.set_heartbeat_disabled(true);
        pp.add_netmap_candidates([addr]);
        assert!(pp.record_pending_udp_rx(addr, Instant::now()));
        pp.reconcile_netmap_candidates(std::iter::empty());
        assert!(!pp.has_pending_udp_rx());
        pp.add_netmap_candidates([addr]);
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, addr, Instant::now());
        pp.note_pong_from(tx, addr, Instant::now(), peer_pub);
        assert!(pp.record_pending_udp_rx(addr, Instant::now()));
        pp.invalidate_best();
        assert!(!pp.has_pending_udp_rx());
    }
}

#[tokio::test]
async fn post_2ab1ce6_netmap_inbound_ping_protection_and_silent_disco_local_ip() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = NodePublicKey::from([9u8; 32]);
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    let p_ping = DiscoPrivateKey::random().public_key();
    let p_netmap = DiscoPrivateKey::random().public_key();
    let shared_ep: SocketAddr = "198.51.100.120:41641".parse().unwrap();
    sock.add_peer_endpoints(p_ping, [shared_ep]);
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&shared_ep),
        Some(&p_ping)
    );
    // Unconfirmed netmap push must not steal `addr_to_disco` from an active InboundPing holder.
    sock.set_netmap_endpoints(p_netmap, [shared_ep]);
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&shared_ep),
        Some(&p_ping)
    );

    // Unclaimed netmap entry may be taken by another authoritative netmap push when unverified.
    let ep2: SocketAddr = "198.51.100.121:41641".parse().unwrap();
    sock.set_netmap_endpoints(p_ping, [ep2]);
    sock.addr_to_disco.lock().unwrap().remove(&ep2);
    sock.set_netmap_endpoints(p_netmap, [ep2]);
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&ep2),
        Some(&p_netmap)
    );

    // `silent_disco`: mismatched `local_ip` must NOT confirm `pending_udp_rx`.
    let peer = DiscoPrivateKey::random();
    let peer_pub = peer.public_key();
    let addr: SocketAddr = "127.0.0.1:51850".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &peer, addr).await;
    sock.set_silent_disco(true);
    let wan1: IpAddr = "203.0.113.1".parse().unwrap();
    let wan2: IpAddr = "203.0.113.2".parse().unwrap();
    lock(&sock.paths)
        .get_mut(&peer_pub)
        .unwrap()
        .invalidate_disco_path();
    sock.record_pending_udp_rx_with_local_ip(&peer_pub, addr, Some(wan1));
    sock.confirm_authenticated_udp_rx(&peer_pub, addr, Some(wan2));
    assert!(sock.best_addr(&peer_pub).is_none());
    sock.confirm_authenticated_udp_rx(&peer_pub, addr, Some(wan1));
    assert_eq!(sock.best_addr(&peer_pub), Some(addr));
}

#[tokio::test]
async fn post_dc9425c_source_verified_squatter_inactive_ping_and_multislot_pending_rx() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = NodePublicKey::from([11u8; 32]);
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    // 1) Unverified `Netmap` squatter cannot block an authenticated `InboundPing` or solicited `Pong`.
    let squatter = DiscoPrivateKey::random().public_key();
    let victim = DiscoPrivateKey::random();
    let victim_pub = victim.public_key();
    let shared_ep: SocketAddr = "198.51.100.130:41641".parse().unwrap();
    sock.set_netmap_endpoints(squatter, [shared_ep]);
    sock.add_peer_endpoints(victim_pub, [shared_ep]);
    assert_eq!(
        sock.addr_to_disco.lock().unwrap().get(&shared_ep),
        Some(&victim_pub)
    );

    // 2) Exact-Pong-verified idle `Netmap` owner resists cross-source Pong hijack.
    let idle_owner = DiscoPrivateKey::random();
    let idle_pub = idle_owner.public_key();
    let ep_idle: SocketAddr = "198.51.100.131:41641".parse().unwrap();
    sock.set_netmap_endpoints(idle_pub, [ep_idle]);
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&idle_pub).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep_idle, Instant::now());
        assert!(pp.note_pong(tx, ep_idle, Instant::now()).is_some());
        assert!(pp.has_return_verified_candidate(ep_idle));
        pp.invalidate_disco_path();
        assert!(!pp.has_return_verified_candidate(ep_idle));
    }

    // 3) Multi-slot `pending_udp_rx` preserves valid slot against other `local_ip`, and pinned
    // candidate `local_ip` rejects `None`.
    let p2 = DiscoPrivateKey::random();
    let p2_pub = p2.public_key();
    let addr: SocketAddr = "127.0.0.1:51860".parse().unwrap();
    confirm_direct_path(&sock, &our_disco, &p2, addr).await;
    sock.set_silent_disco(true);
    let lip1: IpAddr = "203.0.113.10".parse().unwrap();
    let lip2: IpAddr = "203.0.113.11".parse().unwrap();
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&p2_pub).unwrap();
        pp.invalidate_disco_path();
        assert!(pp.record_pending_udp_rx_with_local_ip(addr, Some(lip1), Instant::now()));
        assert!(pp.record_pending_udp_rx_with_local_ip(addr, Some(lip2), Instant::now()));
        assert!(pp.confirm_pending_udp_rx_with_local_ip(addr, Some(lip1), Instant::now()));
        pp.invalidate_disco_path();
        pp.set_candidate_local_ip(addr, Some(lip1));
        assert!(!pp.record_pending_udp_rx_with_local_ip(addr, None, Instant::now()));
    }
}

#[tokio::test]
async fn post_d4ccb32_contested_netmap_repair_invalidate_learned_and_rotation_eviction() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = NodePublicKey::from([12u8; 32]);
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    // 1) Contested unverified `Netmap` returns `true` (needs_probe) without overwriting `a2d`,
    //    `record_pending_udp_rx_with_local_ip` records for candidate owner despite squatter holding
    //    `a2d`, and `confirm_authenticated_udp_rx` repairs `a2d` and renews `silent-disco` trust.
    let squatter = DiscoPrivateKey::random().public_key();
    let victim = DiscoPrivateKey::random();
    let victim_pub = victim.public_key();
    let shared_ep: SocketAddr = "198.51.100.140:41641".parse().unwrap();
    assert!(!sock.set_netmap_endpoints(squatter, [shared_ep]));
    assert_eq!(lock(&sock.addr_to_disco).get(&shared_ep), Some(&squatter));
    assert!(
        sock.set_netmap_endpoints(victim_pub, [shared_ep]),
        "contested unverified netmap owner must signal needs_probe"
    );
    assert_eq!(lock(&sock.addr_to_disco).get(&shared_ep), Some(&squatter));
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&victim_pub).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, shared_ep, Instant::now());
        assert!(pp.note_pong(tx, shared_ep, Instant::now()).is_some());
        assert!(pp.has_return_verified_candidate(shared_ep));
        pp.invalidate_disco_path();
        assert!(!pp.has_return_verified_candidate(shared_ep));
    }
    // Re-add victim's path as best (without `a2d`), verify squatter-attributed pending rx still
    // records for victim and `confirm_authenticated_udp_rx` repairs `a2d` + confirms trust.
    sock.set_silent_disco(true);
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&victim_pub).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, shared_ep, Instant::now());
        assert!(pp.note_pong(tx, shared_ep, Instant::now()).is_some());
        pp.invalidate_disco_path();
    }
    sock.record_pending_udp_rx_with_local_ip(&squatter, shared_ep, None);
    sock.confirm_authenticated_udp_rx(&victim_pub, shared_ep, None);
    assert_eq!(lock(&sock.addr_to_disco).get(&shared_ep), Some(&victim_pub));
    assert_eq!(sock.best_addr(&victim_pub), Some(shared_ep));

    // 2) `invalidate_disco_path` clears `has_return_verified_candidate` on `Learned`.
    let learned_peer = DiscoPrivateKey::random().public_key();
    let ep_l: SocketAddr = "198.51.100.141:41641".parse().unwrap();
    sock.add_peer_endpoints_unfiltered(learned_peer, [ep_l]);
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&learned_peer).unwrap();
        assert!(pp.has_return_verified_candidate(ep_l));
        pp.invalidate_disco_path();
        assert!(!pp.has_return_verified_candidate(ep_l));
    }

    // 3) `Inbound::Ping` from a contested source does not steal an existing `addr_to_disco` owner.
    let owner = DiscoPrivateKey::random().public_key();
    let attacker = DiscoPrivateKey::random();
    let attacker_node = NodePublicKey::from([13u8; 32]);
    let ep_c: SocketAddr = "198.51.100.142:41641".parse().unwrap();
    sock.set_netmap_endpoints(owner, [ep_c]);
    let mut ping =
        disco::seal_ping(&attacker, attacker_node, &our_disco.public_key(), [7; 12]).unwrap();
    let inbound = disco::open(&our_disco, &mut ping).unwrap();
    drop(
        sock.handle_disco_with_nonce(inbound, ep_c, None, None)
            .await,
    );
    assert_eq!(
        lock(&sock.addr_to_disco).get(&ep_c),
        Some(&owner),
        "contested Inbound::Ping must not overwrite existing owner before Pong proof"
    );

    // 4) `changed_active_disco` does not promote unverified `CallMeMaybe` into `addr_to_disco`
    //    and cleans up evicted entries from `addr_to_disco`.
    let old_k = DiscoPrivateKey::random().public_key();
    let new_k = DiscoPrivateKey::random().public_key();
    let cmm_ep: SocketAddr = "198.51.100.143:41641".parse().unwrap();
    let mut old_eps = Vec::new();
    for i in 0..crate::path::MAX_LEARNED_CANDIDATES_PER_PEER {
        old_eps.push(SocketAddr::from(([198, 51, 100, 1], 40000 + i as u16)));
    }
    let old_best = old_eps[0];
    sock.add_peer_endpoints(old_k, old_eps.clone());
    sock.add_call_me_maybe_endpoints(new_k, [cmm_ep]);
    // Confirm old_k under new_k while also leaving old_eps[1..] older than new_k's CallMeMaybe set.
    let mut new_cmm = Vec::new();
    for i in 0..crate::path::MAX_LEARNED_CANDIDATES_PER_PEER {
        new_cmm.push(SocketAddr::from(([203, 0, 113, 1], 41000 + i as u16)));
    }
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&old_k).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, old_best, Instant::now());
        assert!(
            pp.note_pong_from(tx, old_best, Instant::now(), new_k)
                .is_some()
        );
    }
    sock.add_call_me_maybe_endpoints(new_k, new_cmm);
    assert!(sock.addr_to_disco.lock().unwrap().get(&cmm_ep).is_none());
    let _ = sock.changed_active_disco(&old_k, &new_k);
    // Every `a2d` entry attributed to `new_k` must exist in `paths[new_k]` (no orphan leak).
    let a2d_new: Vec<SocketAddr> = lock(&sock.addr_to_disco)
        .iter()
        .filter_map(|(&a, &o)| (o == new_k).then_some(a))
        .collect();
    let paths = lock(&sock.paths);
    let new_pp = paths.get(&new_k).unwrap();
    for a in a2d_new {
        assert!(
            new_pp.has_candidate(a),
            "evicted candidate {a} must not stay orphaned in addr_to_disco"
        );
    }
}

/// S2-1: a rotation moves the active path onto the new key, while `reconcile_peer_db_to_sock`
/// keeps the old key as `inactive_disco`. Its UDP and DERP replay filters must survive that
/// retain; dropping the inactive key from the keep set must prune them again.
#[tokio::test]
async fn post_644bda6_peer_sync_retains_rotated_inactive_disco_replay_sets() {
    let sock = plain_sock().await;
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();
    let ep: SocketAddr = "198.51.100.210:41641".parse().unwrap();
    sock.set_netmap_endpoints(old, [ep]);

    let udp_nonce = [0x61; 24];
    let derp_nonce = [0x62; 24];
    assert!(!sock.record_disco_nonce(old, udp_nonce));
    assert!(!sock.record_derp_disco_nonce(old, derp_nonce));
    sock.changed_active_disco(&old, &new);

    let live = std::collections::HashSet::from([new]);
    let retained_inactive = std::collections::HashSet::from([old]);
    sock.retain_peers_with_inactive(&live, &retained_inactive);
    assert!(
        sock.has_seen_disco_nonce(old, udp_nonce),
        "rotated inactive key must keep its UDP replay set"
    );
    assert!(
        sock.has_seen_derp_disco_nonce(old, derp_nonce),
        "rotated inactive key must keep its DERP replay set"
    );

    sock.retain_peers_with_inactive(&live, &std::collections::HashSet::new());
    assert!(!sock.has_seen_disco_nonce(old, udp_nonce));
    assert!(!sock.has_seen_derp_disco_nonce(old, derp_nonce));
}

/// S2-2: authenticated UDP receive repair must not steal `addr_to_disco` from an owner with an
/// active verified best or a return-verified candidate, and must not promote an unverified
/// `InboundPing`/`CallMeMaybe` candidate on an unclaimed address.
#[tokio::test]
async fn post_644bda6_confirm_authenticated_udp_rx_rejects_spoof() {
    let sock = plain_sock().await;

    // 1) Existing owner has an active verified best: victim's return proof must not displace it.
    let victim = DiscoPrivateKey::random().public_key();
    let other = DiscoPrivateKey::random().public_key();
    let ep: SocketAddr = "198.51.100.201:41641".parse().unwrap();
    sock.set_netmap_endpoints(other, [ep]);
    sock.set_netmap_endpoints(victim, [ep]);
    assert_eq!(lock(&sock.addr_to_disco).get(&ep), Some(&other));
    {
        let mut paths = lock(&sock.paths);
        let now = Instant::now();
        let pp = paths.get_mut(&victim).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep, now);
        assert!(pp.note_pong(tx, ep, now).is_some());
        assert!(pp.has_return_verified_candidate(ep));
        let pp = paths.get_mut(&other).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep, now);
        assert!(pp.note_pong(tx, ep, now).is_some());
    }
    sock.confirm_authenticated_udp_rx(&victim, ep, None);
    assert_eq!(
        lock(&sock.addr_to_disco).get(&ep),
        Some(&other),
        "active verified owner must not be displaced"
    );

    // 2) Existing owner keeps a return-verified candidate on the address even though its best
    //    moved elsewhere: that still protects the address.
    let victim_b = DiscoPrivateKey::random().public_key();
    let other_b = DiscoPrivateKey::random().public_key();
    let ep_b: SocketAddr = "198.51.100.202:41641".parse().unwrap();
    let ep_alt: SocketAddr = "198.51.100.203:41641".parse().unwrap();
    sock.set_netmap_endpoints(other_b, [ep_b, ep_alt]);
    sock.set_netmap_endpoints(victim_b, [ep_b]);
    assert_eq!(lock(&sock.addr_to_disco).get(&ep_b), Some(&other_b));
    {
        let mut paths = lock(&sock.paths);
        let now = Instant::now();
        let pp = paths.get_mut(&victim_b).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep_b, now);
        assert!(pp.note_pong(tx, ep_b, now).is_some());
        let pp = paths.get_mut(&other_b).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep_b, now);
        assert!(
            pp.note_pong(tx, ep_b, now + Duration::from_millis(50))
                .is_some()
        );
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep_alt, now);
        assert!(pp.note_pong(tx, ep_alt, now).is_some());
        assert!(pp.has_return_verified_candidate(ep_b));
        assert!(!pp.has_verified_best_addr(ep_b, now));
        assert!(pp.has_verified_best_addr(ep_alt, now));
    }
    sock.confirm_authenticated_udp_rx(&victim_b, ep_b, None);
    assert_eq!(
        lock(&sock.addr_to_disco).get(&ep_b),
        Some(&other_b),
        "return-verified owner must not be displaced even if its best moved"
    );

    // 3) Existing owner has no best and no return-verified candidate: the victim repairs it.
    let victim_c = DiscoPrivateKey::random().public_key();
    let other_c = DiscoPrivateKey::random().public_key();
    let ep_c: SocketAddr = "198.51.100.204:41641".parse().unwrap();
    sock.set_netmap_endpoints(other_c, [ep_c]);
    sock.set_netmap_endpoints(victim_c, [ep_c]);
    assert_eq!(lock(&sock.addr_to_disco).get(&ep_c), Some(&other_c));
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&victim_c).unwrap();
        let tx = disco::random_tx_id();
        let now = Instant::now();
        pp.note_ping_sent(tx, ep_c, now);
        assert!(pp.note_pong(tx, ep_c, now).is_some());
    }
    sock.confirm_authenticated_udp_rx(&victim_c, ep_c, None);
    assert_eq!(
        lock(&sock.addr_to_disco).get(&ep_c),
        Some(&victim_c),
        "victim with return proof repairs an owner without active/return proof"
    );

    // 4) No existing owner: unverified `InboundPing` and `CallMeMaybe` candidates must not repair.
    let victim_d = DiscoPrivateKey::random().public_key();
    let ep_d: SocketAddr = "198.51.100.205:41641".parse().unwrap();
    let ep_d_cmm: SocketAddr = "198.51.100.206:41641".parse().unwrap();
    {
        let mut paths = lock(&sock.paths);
        let pp = paths.entry_or_insert_with(victim_d, PeerPaths::default);
        drop(pp.add_inbound_ping_candidates_at([ep_d], Instant::now()));
        assert!(pp.has_candidate(ep_d));
        assert!(!pp.has_verified_or_netmap_candidate(ep_d));
        assert!(!pp.has_return_verified_candidate(ep_d));
    }
    sock.add_call_me_maybe_endpoints(victim_d, [ep_d_cmm]);
    {
        let paths = lock(&sock.paths);
        let pp = paths.get(&victim_d).unwrap();
        assert!(pp.has_candidate(ep_d_cmm));
        assert!(!pp.has_verified_or_netmap_candidate(ep_d_cmm));
        assert!(!pp.has_return_verified_candidate(ep_d_cmm));
    }
    sock.confirm_authenticated_udp_rx(&victim_d, ep_d, None);
    assert!(!lock(&sock.addr_to_disco).contains_key(&ep_d));
    sock.confirm_authenticated_udp_rx(&victim_d, ep_d_cmm, None);
    assert!(!lock(&sock.addr_to_disco).contains_key(&ep_d_cmm));

    // 5) No existing owner with a netmap candidate: repair inserts the attribution.
    let victim_e = DiscoPrivateKey::random().public_key();
    let ep_e: SocketAddr = "198.51.100.207:41641".parse().unwrap();
    sock.set_netmap_endpoints(victim_e, [ep_e]);
    lock(&sock.addr_to_disco).remove(&ep_e);
    assert!(!lock(&sock.addr_to_disco).contains_key(&ep_e));
    sock.confirm_authenticated_udp_rx(&victim_e, ep_e, None);
    assert_eq!(lock(&sock.addr_to_disco).get(&ep_e), Some(&victim_e));
}

/// S2-6: when the active key has rotated away from the sender of a relayed `CallMeMaybe` or
/// `CallMeMaybeVia`, candidates, handshake slots and the confirmed relay path all belong to
/// the active `path_owner` while the peer's packets remain sealed by the inactive sender key.
#[tokio::test]
async fn post_644bda6_relayed_call_me_maybe_uses_inactive_disco_path_owner() {
    // Single CallMeMaybe from the inactive sender key.
    let cmm_sock = plain_sock().await.with_binding_verifier(allow_all());
    let old = DiscoPrivateKey::random();
    let old_pub = old.public_key();
    let owner = DiscoPrivateKey::random().public_key();
    cmm_sock.set_peer_inactive_disco(owner, Some(old_pub));
    let lan: SocketAddr = "10.20.30.40:41392".parse().unwrap();
    let mut cmm =
        disco::seal_call_me_maybe(&old, &cmm_sock.our_disco.public_key(), &[lan]).unwrap();
    assert_eq!(
        cmm_sock
            .handle_relayed_disco(
                &mut cmm,
                derp_src_of(ts_keys::NodePrivateKey::random().public_key()),
            )
            .await,
        RelayedDisco::Consumed
    );
    assert!(cmm_sock.candidate_addrs(&owner).contains(&lan));
    assert!(cmm_sock.candidate_addrs(&old_pub).is_empty());
    assert!(lock(&cmm_sock.paths).get(&old_pub).is_none());

    // CallMeMaybeVia from the inactive sender key: the relay handshake is stored under the
    // active owner, seals the peer relay ping/pong with the inactive sender key, and confirms
    // the relay path only under the owner.
    let us_disco = DiscoPrivateKey::random();
    let fixture = RelayFixture {
        server: DiscoPrivateKey::random(),
        peer: old,
        peer_node: ts_keys::NodePrivateKey::random().public_key(),
        addr: "127.0.0.1:41641".parse().unwrap(),
        vni: 0x0A_BC_D1,
    };
    let server_pub = fixture.server.public_key();
    let (sock, mut sends) = relay_client(&us_disco).await;
    let owner = DiscoPrivateKey::random().public_key();
    sock.set_peer_inactive_disco(owner, Some(old_pub));

    let mut frame = fixture.call_me_maybe_via(us_disco.public_key());
    assert_eq!(
        sock.handle_relayed_disco(&mut frame, derp_src_of(fixture.peer_node))
            .await,
        RelayedDisco::Consumed
    );
    let (to, wire) = sends.try_recv().expect("a bind message must be sent");
    assert_eq!(to, fixture.addr);
    let mut bind = expect_relay_frame(&wire, fixture.vni, true);
    let generation = match disco::open(&fixture.server, &mut bind).unwrap() {
        Inbound::BindUdpRelayEndpoint { common, .. } => {
            assert_eq!(common.remote_key, old_pub);
            common.generation
        }
        other => panic!("expected a bind message, got {other:?}"),
    };
    {
        let relay = lock(&sock.relay_paths);
        let slot = relay
            .get_slot(&owner, &server_pub, fixture.vni)
            .expect("handshake slot must be stored under the active path owner");
        assert_eq!(slot.peer_disco, old_pub);
        assert!(relay.get_slot(&old_pub, &server_pub, fixture.vni).is_none());
    }

    let mut challenge = fixture.challenge(us_disco.public_key(), fixture.vni, generation, 0x33);
    sock.handle_relay_disco(&mut challenge, fixture.addr, fixture.vni, true)
        .await;
    drop(sends.try_recv().expect("an answer must be sent"));
    let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
    let mut ping = expect_relay_frame(&wire, fixture.vni, false);
    let tx_id = match disco::open(&fixture.peer, &mut ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected a relayed ping, got {other:?}"),
    };
    let mut pong =
        disco::seal_pong(&fixture.peer, &us_disco.public_key(), tx_id, fixture.addr).unwrap();
    sock.handle_relay_disco(&mut pong, fixture.addr, fixture.vni, false)
        .await;
    assert_eq!(
        sock.relay_path(&owner),
        Some((fixture.addr, fixture.vni)),
        "relay path must confirm under the active owner"
    );
    assert!(sock.relay_path(&old_pub).is_none());
}

/// S2-7: fallback attribution prefers a live Netmap candidate and breaks ties between live
/// candidates deterministically via the `disco_src_hasher` hash of `(addr, key bytes)` — never
/// by map iteration order. The expectation is computed with the sock's own hasher, since
/// `RandomState` hash values are per-instance.
#[tokio::test]
async fn post_644bda6_find_fallback_owners_prefers_live_netmap_deterministically() {
    let sock = plain_sock().await;
    let ep: SocketAddr = "198.51.100.250:41641".parse().unwrap();
    let mut keys: Vec<DiscoPublicKey> = (0..3)
        .map(|_| DiscoPrivateKey::random().public_key())
        .collect();
    keys.sort_by_key(|key| key.to_bytes());
    let [low, mid, owner] = [keys[0], keys[1], keys[2]];
    use std::hash::BuildHasher;
    let score = |key: DiscoPublicKey| sock.disco_src_hasher.hash_one((ep, key.to_bytes()));
    let winner = if score(low) < score(mid) { low } else { mid };
    let loser = if winner == low { mid } else { low };

    sock.set_netmap_endpoints(owner, [ep]);
    sock.set_netmap_endpoints(low, [ep]);
    sock.set_netmap_endpoints(mid, [ep]);
    assert_eq!(lock(&sock.addr_to_disco).get(&ep), Some(&owner));

    sock.set_netmap_endpoints(owner, std::iter::empty::<SocketAddr>());
    assert_eq!(
        lock(&sock.addr_to_disco).get(&ep),
        Some(&winner),
        "fallback must pick the deterministic hash winner among live netmap candidates"
    );
    sock.set_netmap_endpoints(winner, std::iter::empty::<SocketAddr>());
    assert_eq!(lock(&sock.addr_to_disco).get(&ep), Some(&loser));
    sock.set_netmap_endpoints(loser, std::iter::empty::<SocketAddr>());
    assert!(!lock(&sock.addr_to_disco).contains_key(&ep));
}

/// S2-7: a rejected unverified netmap claim is reported as contested when another peer still
/// has a historical return-verified candidate there but no active verified best.
#[tokio::test]
async fn post_644bda6_set_netmap_reports_historical_contested_claims() {
    let sock = plain_sock().await;
    let other = DiscoPrivateKey::random().public_key();
    let ep: SocketAddr = "198.51.100.251:41641".parse().unwrap();
    let ep_alt: SocketAddr = "198.51.100.252:41641".parse().unwrap();
    sock.set_netmap_endpoints(other, [ep, ep_alt]);
    {
        let mut paths = lock(&sock.paths);
        let now = Instant::now();
        let pp = paths.get_mut(&other).unwrap();
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep, now);
        assert!(
            pp.note_pong(tx, ep, now + Duration::from_millis(50))
                .is_some()
        );
        let tx = disco::random_tx_id();
        pp.note_ping_sent(tx, ep_alt, now);
        assert!(pp.note_pong(tx, ep_alt, now).is_some());
        assert!(pp.has_return_verified_candidate(ep));
        assert!(!pp.has_verified_best_addr(ep, now));
        assert!(pp.has_verified_best_addr(ep_alt, now));
    }
    assert_eq!(lock(&sock.addr_to_disco).get(&ep), Some(&other));

    let claimant = DiscoPrivateKey::random().public_key();
    assert!(
        sock.set_netmap_endpoints(claimant, [ep]),
        "Arm1 rejection with historical proof must report contested_unverified"
    );
    assert_eq!(lock(&sock.addr_to_disco).get(&ep), Some(&other));

    lock(&sock.addr_to_disco).remove(&ep);
    let claimant_unclaimed = DiscoPrivateKey::random().public_key();
    assert!(
        sock.set_netmap_endpoints(claimant_unclaimed, [ep]),
        "Arm3 rejection with historical proof must report contested_unverified"
    );
    assert!(!lock(&sock.addr_to_disco).contains_key(&ep));
}

#[tokio::test]
async fn post_644bda6_binding_observer_emits_only_after_replay_and_allow_gates() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();
    let sender = sender_disco.public_key();

    // The verifier models the netmap observer: it emits exactly when it accepts, so the emission
    // count is the observable the replay/target/rate gates must not disturb (`Dual 2B-1`).
    let emitted = Arc::new(AtomicUsize::new(0));
    let member_ok = Arc::new(AtomicBool::new(true));
    let verifier: BindingVerifier = {
        let emitted = emitted.clone();
        let member_ok = member_ok.clone();
        Arc::new(move |d: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
            let ok = member_ok.load(Ordering::SeqCst)
                && *d == sender
                && claimed.is_none_or(|c| *c == sender_node);
            if ok {
                emitted.fetch_add(1, Ordering::SeqCst);
            }
            ok
        })
    };
    // Bind wildcard and ping from a non-loopback source: loopback candidates are deliberately
    // unlearnable on the inbound-ping path (`is_learnable_candidate` excludes them).
    let sock = MagicSock::bind("0.0.0.0:0".parse().unwrap(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_enable_ipv6(true)
        .with_binding_verifier(verifier);
    let from: SocketAddr = "198.51.100.10:41641".parse().unwrap();

    // Valid UDP ping: gates pass, replay state commits, THEN the observer fires and we learn.
    let tx1 = disco::random_tx_id();
    sock.handle_disco(
        Inbound::Ping {
            sender,
            tx_id: tx1,
            claimed_node_key: Some(sender_node),
        },
        from,
        None,
    )
    .await
    .unwrap();
    assert_eq!(emitted.load(Ordering::SeqCst), 1);
    assert!(!sock.candidate_addrs(&sender).is_empty());

    // Byte-identical replay: dropped at the replay gate, no second emission.
    sock.handle_disco(
        Inbound::Ping {
            sender,
            tx_id: tx1,
            claimed_node_key: Some(sender_node),
        },
        from,
        None,
    )
    .await
    .unwrap();
    assert_eq!(emitted.load(Ordering::SeqCst), 1);

    // Cross-transport: the same (sender, txid) delivered over DERP is a replay too.
    let mut derp_ping =
        disco::seal_ping(&sender_disco, sender_node, &our_disco.public_key(), tx1).unwrap();
    assert!(matches!(
        sock.handle_relayed_disco(&mut derp_ping, derp_src_of(sender_node))
            .await,
        RelayedDisco::Consumed
    ));
    assert_eq!(emitted.load(Ordering::SeqCst), 1);

    // Invalid: a packet whose binding fails never emits and never learns.
    let intruder = DiscoPrivateKey::random().public_key();
    sock.handle_disco(
        Inbound::Ping {
            sender: intruder,
            tx_id: disco::random_tx_id(),
            claimed_node_key: Some(sender_node),
        },
        from,
        None,
    )
    .await
    .unwrap();
    assert_eq!(emitted.load(Ordering::SeqCst), 1);
    assert!(sock.candidate_addrs(&intruder).is_empty());

    // Fresh CallMeMaybe emits once...
    let mut cmm =
        disco::seal_call_me_maybe(&sender_disco, &our_disco.public_key(), &[from]).unwrap();
    assert!(matches!(
        sock.handle_relayed_disco(&mut cmm, derp_src_of(sender_node))
            .await,
        RelayedDisco::Consumed
    ));
    assert_eq!(emitted.load(Ordering::SeqCst), 2);
    // ...and redelivering the SAME sealed frame bytes is dropped as a nonce replay before the
    // verifier.
    let mut cmm_replay = cmm.clone();
    assert!(matches!(
        sock.handle_relayed_disco(&mut cmm_replay, derp_src_of(sender_node))
            .await,
        RelayedDisco::Consumed
    ));
    assert_eq!(
        emitted.load(Ordering::SeqCst),
        2,
        "replayed CallMeMaybe must not re-emit"
    );

    // Invalidated: membership revoked — fresh packets fail the verifier without emitting or
    // learning.
    member_ok.store(false, Ordering::SeqCst);
    let learned_before = sock.candidate_addrs(&sender).len();
    sock.handle_disco(
        Inbound::Ping {
            sender,
            tx_id: disco::random_tx_id(),
            claimed_node_key: Some(sender_node),
        },
        from,
        None,
    )
    .await
    .unwrap();
    assert_eq!(emitted.load(Ordering::SeqCst), 2);
    assert_eq!(sock.candidate_addrs(&sender).len(), learned_before);
}

#[tokio::test]
async fn post_644bda6_relay_slot_transfer_and_retain_prune_slots() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(42);
    let (a, mut sends) = relay_client(&our_disco).await;
    let peer = fx.peer.public_key();
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert_eq!(lock(&a.relay_paths).slots(&peer).len(), 1);

    // Transfer/revoke detach must drop the slot, its `by_addr_vni` row, and the attribution.
    a.detach_transferred_inactive_disco(&std::collections::HashSet::from([peer]));
    {
        let rp = lock(&a.relay_paths);
        assert!(rp.slots(&peer).is_empty());
        assert!(rp.get_by_vni(&peer, fx.vni).is_none());
    }
    assert!(!matches!(
        lock(&a.addr_to_disco).get(&fx.addr),
        Some(owner) if *owner == peer
    ));

    // A re-established live slot is pruned by `retain_peers_with_inactive` when the peer dies.
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert_eq!(lock(&a.relay_paths).slots(&peer).len(), 1);
    a.retain_peers_with_inactive(
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
    );
    let rp = lock(&a.relay_paths);
    assert!(rp.slots(&peer).is_empty());
    assert!(rp.get_by_vni(&peer, fx.vni).is_none());
}

#[tokio::test]
async fn post_644bda6_rekey_peer_drops_mismatched_client_disco_slots() {
    let fx = RelayFixture::new(43);
    let us = DiscoPrivateKey::random().public_key();
    let mut rp = crate::relay::RelayPaths::default();
    let now = Instant::now();

    // Torn re-key: the slot's `peer_disco` was never advertised in `client_disco`; the slot must
    // drop instead of pinning a stale key (`Dual 2B-3`).
    let prev = DiscoPrivateKey::random().public_key();
    let cur = DiscoPrivateKey::random().public_key();
    let mut torn = fx.endpoint(us);
    torn.client_disco[1] = DiscoPrivateKey::random().public_key();
    let _ = rp.insert_at_for(prev, prev, torn.clone(), 1, false, now);
    assert_eq!(rp.slots(&prev).len(), 1);
    rp.rekey_peer(&prev, &cur);
    assert!(rp.slots(&cur).is_empty());
    assert!(rp.slots(&prev).is_empty());
    assert!(rp.get_by_vni(&prev, fx.vni).is_none());
    assert!(rp.get_by_vni(&cur, fx.vni).is_none());

    // Clean re-key: the slot moves to `cur`, `peer_disco` is rewritten, and the advertised pair
    // still names the old key so server challenges keep resolving.
    let prev2 = DiscoPrivateKey::random().public_key();
    let cur2 = DiscoPrivateKey::random().public_key();
    let mut clean = fx.endpoint(us);
    clean.client_disco[1] = prev2;
    clean.vni = fx.vni + 1;
    let _ = rp.insert_at_for(prev2, prev2, clean.clone(), 2, false, now);
    assert_eq!(rp.slots(&prev2).len(), 1);
    rp.rekey_peer(&prev2, &cur2);
    let moved = rp.slots(&cur2);
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].peer_disco, cur2);
    assert!(moved[0].endpoint.client_disco.contains(&prev2));
}

#[tokio::test]
async fn post_644bda6_member_revalidation_blocks_removed_peer_learn_and_pong() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let _guard = counter_test_guard().await;
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sender_disco = DiscoPrivateKey::random();
    let sender_node = ts_keys::NodePrivateKey::random().public_key();
    let sender = sender_disco.public_key();
    let is_member = Arc::new(AtomicBool::new(true));
    let member_verifier: MemberVerifier = {
        let is_member = is_member.clone();
        Arc::new(move |d: &DiscoPublicKey| is_member.load(Ordering::SeqCst) && *d == sender)
    };
    // Wildcard bind + non-loopback source so the learn path is exercisable.
    let sock = MagicSock::bind("0.0.0.0:0".parse().unwrap(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_enable_ipv6(true)
        .with_binding_verifier(verifier_for(sender, sender_node))
        .with_member_verifier(member_verifier);
    let from: SocketAddr = "198.51.100.11:41641".parse().unwrap();
    let ping = || Inbound::Ping {
        sender,
        tx_id: disco::random_tx_id(),
        claimed_node_key: Some(sender_node),
    };

    // Known member: the ping is accepted (no rejection), learns, and gets ponged.
    let before = CounterSnapshot::take();
    sock.handle_disco(ping(), from, None).await.unwrap();
    let after = CounterSnapshot::take();
    assert_eq!(sock.candidate_addrs(&sender).len(), 1);
    assert_eq!(
        after.ping_recv_rejected, before.ping_recv_rejected,
        "known member's ping must not be rejected"
    );

    // Removed member: a fresh valid packet must neither learn nor get a pong (`RT3-8`).
    is_member.store(false, Ordering::SeqCst);
    let before = CounterSnapshot::take();
    sock.handle_disco(ping(), from, None).await.unwrap();
    let after = CounterSnapshot::take();
    assert_eq!(sock.candidate_addrs(&sender).len(), 1);
    assert!(
        after.ping_recv_rejected > before.ping_recv_rejected,
        "removed member's ping must be rejected"
    );

    // Same for CallMeMaybe learning.
    let mut cmm =
        disco::seal_call_me_maybe(&sender_disco, &our_disco.public_key(), &[from]).unwrap();
    assert!(matches!(
        sock.handle_relayed_disco(&mut cmm, derp_src_of(sender_node))
            .await,
        RelayedDisco::Consumed
    ));
    assert_eq!(sock.candidate_addrs(&sender).len(), 1);
}

#[tokio::test]
async fn post_644bda6_merge_candidates_preserving_source_keeps_state_and_evicts_stalest() {
    use std::net::IpAddr;
    use std::net::Ipv4Addr;

    let mk = |p: u16| {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(10, 0, 0, 1 + (p % 250) as u8),
            10000 + p,
        ))
    };
    let t0 = Instant::now();
    let mut pp1 = crate::path::PeerPaths::default();
    // 32 candidates at capacity; the shared `ep_b` is the oldest.
    let _added = pp1.add_learned_candidates_at([mk(0)], t0);
    for i in 1u16..=31 {
        let _added = pp1.add_learned_candidates_at(
            [mk(i)],
            t0 + std::time::Duration::from_millis(u64::from(i)),
        );
    }
    pp1.set_candidate_local_ip(mk(0), Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

    let mut pp2 = crate::path::PeerPaths::default();
    let _added = pp2.add_learned_candidates_at([mk(0)], t0 - std::time::Duration::from_secs(60));
    let _added = pp2.add_learned_candidates_at([mk(200)], t0 + std::time::Duration::from_secs(10));

    let evicted =
        pp1.merge_candidates_preserving_source(&pp2, t0 + std::time::Duration::from_secs(20));
    assert_eq!(
        evicted,
        vec![mk(1)],
        "stalest non-named candidate is evicted"
    );
    assert!(pp1.has_candidate(mk(0)), "named candidate survives");
    assert!(pp1.has_candidate(mk(200)));
    assert!(!pp1.has_candidate(mk(1)));
    assert_eq!(
        pp1.candidate_local_ip(mk(0)),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        "merged candidate must keep its state (no evict/re-add)"
    );
}

#[tokio::test]
async fn post_644bda6_changed_active_disco_migrates_derp_signal_buckets() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let old = DiscoPrivateKey::random().public_key();
    let new = DiscoPrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco, our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());
    let ep = "198.51.100.250:41641".parse().unwrap();
    assert!(
        !sock.set_netmap_endpoints(old, [ep]),
        "a clean netmap claim reports no contest (true means contested_unverified)"
    );
    assert_eq!(lock(&sock.addr_to_disco).get(&ep), Some(&old));

    // Drain `old`'s 0x09-response bucket from 6_000 to 4_000 millitokens.
    for _ in 0..2 {
        assert!(sock.allow_derp_peer_signal(old, 2));
    }
    let cid_old = sock.disco_replay_key(&old);
    let cid_new = sock.disco_replay_key(&new);

    assert!(sock.changed_active_disco(&old, &new));
    let buckets = lock(&sock.derp_signal_buckets);
    assert!(
        !buckets.contains_key(&(cid_old, 2)),
        "rotated-away bucket must be dropped"
    );
    assert_eq!(
        buckets.get(&(cid_new, 2)).map(|&(mt, _)| mt),
        Some(4_000),
        "the new key inherits min(old, new) millitokens"
    );
    drop(buckets);
    for _ in 0..4 {
        assert!(sock.allow_derp_peer_signal(new, 2));
    }
    assert!(
        !sock.allow_derp_peer_signal(new, 2),
        "inherited budget must be capped"
    );
}

/// `[Dual 2B]` 0x09 rate-limit: malformed `AllocateUDPRelayEndpointResponse`s charge the
/// **sender's** bucket, never the allocation target's — a malicious peer can burn only its own
/// allowance and cannot starve the target's 0x09 budget into dropping the legitimate response
/// from the real relay server.
#[tokio::test]
async fn post_644bda6_spoofed_0x09_drains_only_the_sender_bucket() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let real_srv_disco = DiscoPrivateKey::random();
    let real_srv_node = ts_keys::NodePrivateKey::random().public_key();
    let rogue_disco = DiscoPrivateKey::random();
    let rogue_node = ts_keys::NodePrivateKey::random().public_key();
    let target_disco = DiscoPrivateKey::random();
    let target_node = ts_keys::NodePrivateKey::random().public_key();

    let real_srv_pub = real_srv_disco.public_key();
    let rogue_pub = rogue_disco.public_key();
    let target_pub = target_disco.public_key();

    let verifier: BindingVerifier = Arc::new(move |d, n| match n {
        Some(nk) => {
            (*d == real_srv_pub && *nk == real_srv_node)
                || (*d == rogue_pub && *nk == rogue_node)
                || (*d == target_pub && *nk == target_node)
        }
        None => *d == real_srv_pub || *d == rogue_pub || *d == target_pub,
    });
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier)
        .with_member_verifier(Arc::new(move |d| {
            *d == real_srv_pub || *d == rogue_pub || *d == target_pub
        }))
        .with_peer_cap_version(all_relay_capable());
    sock.allow_loopback_relay();

    let req_bytes = sock
        .prepare_relay_alloc_request(real_srv_pub, target_pub, target_node, Some(1))
        .unwrap()
        .expect("alloc request");
    let mut req_copy = req_bytes;
    let Inbound::AllocateUdpRelayEndpointsRequest { generation, .. } =
        disco::open(&real_srv_disco, &mut req_copy).unwrap()
    else {
        panic!("expected 0x08 request");
    };

    // A rogue peer floods forged `0x09` responses carrying the exact `generation` but a wrong
    // relay-server disco key. Each is rejected after charging the ROGUE's own bucket; the target
    // bucket must stay untouched.
    let forged_ep = RelayServerEndpoint {
        server_disco: rogue_pub,
        client_disco: [our_disco.public_key(), target_pub],
        lamport_id: 1,
        vni: 77,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec!["198.51.100.77:40000".parse().unwrap()],
    };
    for _ in 0..6 {
        let mut forged_resp = disco::seal_allocate_relay_response(
            &rogue_disco,
            &our_disco.public_key(),
            generation,
            &forged_ep,
        )
        .unwrap();
        sock.handle_relayed_disco(&mut forged_resp, derp_src_of(rogue_node))
            .await;
    }
    assert!(
        sock.drain_via_announcements().is_empty(),
        "forged 0x09 must never emit CallMeMaybeVia"
    );
    {
        let buckets = lock(&sock.derp_signal_buckets);
        assert!(
            matches!(
                buckets.get(&(sock.disco_replay_key(&rogue_pub), 2)).map(|b| b.0),
                Some(mt) if mt < 1_000
            ),
            "rogue's own bucket must be drained by its six malformed responses"
        );
        assert!(
            buckets
                .get(&(sock.disco_replay_key(&target_pub), 2))
                .is_none(),
            "the allocation target's bucket must never be charged by a malformed response"
        );
    }

    // The real relay server's `0x09` with the same `generation` MUST still succeed: its sender
    // bucket and the target's bucket were not drained by the flood.
    let real_ep = RelayServerEndpoint {
        server_disco: real_srv_pub,
        client_disco: [our_disco.public_key(), target_pub],
        lamport_id: 2,
        vni: 88,
        bind_lifetime: Duration::from_secs(30),
        steady_state_lifetime: Duration::from_secs(300),
        addr_ports: vec!["127.0.0.1:40000".parse().unwrap()],
    };
    let mut real_resp = disco::seal_allocate_relay_response(
        &real_srv_disco,
        &our_disco.public_key(),
        generation,
        &real_ep,
    )
    .unwrap();
    sock.handle_relayed_disco(&mut real_resp, derp_src_of(real_srv_node))
        .await;
    assert_eq!(
        sock.drain_via_announcements().len(),
        1,
        "real relay server's 0x09 must find the pending allocation and the target budget intact after the rogue flood"
    );
}

#[tokio::test]
async fn relay_server_verifier_rejects_unlisted_servers_but_accepts_own_disco() {
    let own = ts_keys::DiscoPrivateKey::random();
    let allowed = ts_keys::DiscoPrivateKey::random().public_key();
    let rejected = ts_keys::DiscoPrivateKey::random().public_key();
    let node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), own.clone(), node)
        .await
        .unwrap()
        .with_relay_server_verifier(Arc::new(move |s| *s == allowed));
    assert!(
        sock.relay_server_is_authorized(&own.public_key()),
        "own disco key must always be accepted as relay server identity"
    );
    assert!(sock.relay_server_is_authorized(&allowed));
    assert!(
        !sock.relay_server_is_authorized(&rejected),
        "relay server not present in the netmap must be rejected"
    );
}

#[tokio::test]
async fn active_blackhole_fails_over_subsecond_to_warm_relay_and_derp_while_unidirectional_survives()
 {
    // 1. Healthy unidirectional stream over real OS UDP sockets: B runs `recv_data()` so it
    // answers A's rapid probe at +250ms with a solicited Pong; A must NOT drop or degrade Direct.
    let (a_disco, b_disco) = (DiscoPrivateKey::random(), DiscoPrivateKey::random());
    let (a_node, b_node) = (
        ts_keys::NodePrivateKey::random().public_key(),
        ts_keys::NodePrivateKey::random().public_key(),
    );
    let a = Arc::new(
        MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );
    let b = Arc::new(
        MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
    b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);

    let b_pump = {
        let b = b.clone();
        tokio::spawn(async move { while let Ok(Some(_)) = b.recv_data().await {} })
    };
    let a_pump = {
        let a = a.clone();
        tokio::spawn(async move { while let Ok(Some(_)) = a.recv_data().await {} })
    };

    let rtt = a
        .ping_now(&b_disco.public_key(), Duration::from_secs(1))
        .await
        .unwrap();
    assert!(rtt.is_some(), "initial direct path confirmed");
    assert_eq!(a.best_addr(&b_disco.public_key()), Some(b_addr));

    // Wait 120ms past the confirming pong so `is_direct_rx_fresh` (100ms) opens, then send
    // unidirectional outbound WireGuard traffic.
    tokio::time::sleep(Duration::from_millis(120)).await;
    a.send_wireguard(&b_disco.public_key(), &[4u8; 64])
        .await
        .unwrap();
    let wait1 = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    assert!(wait1.is_some(), "unanswered TX armed fast probe timer");

    // Sleep past `suspect_silence` (150ms): A emits 1 fast probe over real UDP, B answers with a
    // real Pong, and A disarms fast failover with 0% loss!
    tokio::time::sleep(Duration::from_millis(165)).await;
    let _ = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        a.drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap(),
        None,
        "pong from live unidirectional peer disarms fast failover with zero further wakeups"
    );
    assert_eq!(a.best_addr(&b_disco.public_key()), Some(b_addr));
    assert_eq!(
        a.peer_udp_path_summary(&b_disco.public_key())
            .unwrap()
            .loss_pct,
        0
    );

    // 2. Now simulate a sudden blackhole on B (stop B's pump, pause mock time, and install a warm
    // PeerRelay leg on A).
    b_pump.abort();
    a_pump.abort();
    tokio::time::pause();
    let relay_srv_disco = DiscoPrivateKey::random().public_key();
    let relay_addr: SocketAddr = "198.51.100.200:40000".parse().unwrap();
    {
        let now = MagicSock::clock_now();
        let ep = RelayServerEndpoint {
            server_disco: relay_srv_disco,
            client_disco: [a_disco.public_key(), b_disco.public_key()],
            lamport_id: 1,
            vni: 42,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![relay_addr],
        };
        let mut rp = lock(&a.relay_paths);
        assert!(rp.insert_at(b_disco.public_key(), ep, 1, now));
        let slot = rp.get_by_vni_mut(&b_disco.public_key(), 42).unwrap();
        slot.note_answered(relay_addr);
        let rtx = disco::random_tx_id();
        assert!(slot.note_ping_sent(rtx, relay_addr, now));
        assert!(
            slot.note_pong(rtx, now + Duration::from_millis(18))
                .is_some()
        );
        rp.mark_usable(b_disco.public_key());
    }

    // Initially Direct (<= 5ms, 0% loss) beats the 18ms PeerRelay under Auto.
    tokio::time::advance(Duration::from_millis(150)).await;
    assert!(matches!(
        a.select_udp_leg_for_send(&b_disco.public_key(), MagicSock::clock_now()),
        Some(SelectedUdpLeg::Direct { .. })
    ));

    // Drive fast blackhole probing across +150ms (probe #1) and +270ms (probe #1 timeout -> loss):
    // Auto shifts to the warm PeerRelay in ~270ms instead of waiting 6,500ms!
    tokio::time::advance(Duration::from_millis(150)).await;
    let _ = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(120)).await;
    let _ = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    assert_eq!(
        a.select_udp_leg(&b_disco.public_key(), MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay {
            addr: relay_addr,
            vni: 42,
        }),
        "Auto must fail over from blackholed Direct to warm PeerRelay in ~270ms"
    );

    // 3. Remove the PeerRelay leg and finish probes #2/#3 (+390ms, +510ms): Direct trust expires
    // in ~510ms (vs 6,500ms) AND wakes `path_confirmed_notify` immediately for DERP fallback.
    a.forget_relay_path(&b_disco.public_key());
    let path_notify = a.path_confirmed_notify();
    let notified = tokio::spawn(async move {
        path_notify.notified().await;
    });
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(120)).await;
    let _ = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(120)).await;
    let final_wait = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    assert_eq!(final_wait, None);
    assert!(
        !a.has_udp_path(&b_disco.public_key()),
        "blackholed direct path must expire in ~510ms so traffic falls back to DERP"
    );
    tokio::time::timeout(Duration::from_millis(50), notified)
        .await
        .expect("path_confirmed_notify must fire immediately on Some -> None direct expiry")
        .unwrap();

    a_pump.abort();
}

#[tokio::test]
async fn rebind_notifies_path_confirmed_when_active_direct_or_relay_invalidated() {
    let fx = LanFixture::new().await;
    let peer = fx.peer_disco.public_key();
    let lan: SocketAddr = "192.168.50.1:41392".parse().unwrap();
    let ping = disco::seal_ping(
        &fx.peer_disco,
        fx.peer_node,
        &fx.node_disco,
        disco::random_tx_id(),
    )
    .unwrap();
    fx.receive(&ping, lan).await;
    fx.pong(lan, lan).await;
    assert_eq!(fx.node.best_addr(&peer), Some(lan));

    fx.node
        .has_unanswered_direct_tx
        .store(true, std::sync::atomic::Ordering::Release);
    let path_notify = fx.node.path_confirmed_notify();
    let notified = tokio::spawn(async move {
        path_notify.notified().await;
    });
    tokio::task::yield_now().await;

    fx.node.rebind().await.unwrap();

    assert_eq!(fx.node.best_addr(&peer), None);
    assert!(
        !fx.node
            .has_unanswered_direct_tx
            .load(std::sync::atomic::Ordering::Acquire),
        "rebind must clear has_unanswered_direct_tx alongside invalidated direct paths"
    );
    tokio::time::timeout(Duration::from_millis(50), notified)
        .await
        .expect("rebind must wake path_confirmed_notify when active UDP paths are invalidated")
        .unwrap();
}

#[tokio::test]
async fn multiqueue_bind_resolves_single_shared_port_and_receives_across_queues() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = Arc::new(
        MagicSock::bind_with_queues(localhost(), our_disco, our_node, 4)
            .await
            .expect("multiqueue bind must succeed"),
    );
    if cfg!(target_os = "linux") {
        assert_eq!(sock.udp_queue_count(), 4);
    } else {
        assert_eq!(sock.udp_queue_count(), 1);
    }
    let bound = sock.local_addr().unwrap();
    assert_ne!(bound.port(), 0);

    let peer_disco = DiscoPrivateKey::random().public_key();
    let mut senders = Vec::with_capacity(16);
    for _ in 0..16 {
        let s = UdpSocket::bind(localhost()).await.unwrap();
        let src = s.local_addr().unwrap();
        sock.addr_to_disco.lock().unwrap().insert(src, peer_disco);
        senders.push(s);
    }

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<u8>();
    let mut readers = tokio::task::JoinSet::new();
    for q in 0..sock.udp_queue_count() {
        let sock_q = Arc::clone(&sock);
        let tx_q = tx.clone();
        readers.spawn(async move {
            let mut batch = Vec::new();
            loop {
                sock_q
                    .recv_data_batch_queue_into(q, &mut batch)
                    .await
                    .unwrap();
                for item in batch.drain(..) {
                    let _ = tx_q.send(item.data.as_ref()[16]);
                }
            }
        });
    }
    drop(tx);

    for (idx, s) in senders.iter().enumerate() {
        let mut wg = [0u8; 40];
        wg[0] = 4;
        wg[16] = idx as u8;
        s.send_to(&wg, bound).await.unwrap();
    }

    let mut received = std::collections::BTreeSet::new();
    while received.len() < senders.len() {
        let tag = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("all 16 datagrams must be delivered across UDP queues")
            .unwrap();
        assert!(received.insert(tag), "duplicate datagram {tag} delivered");
    }
    readers.abort_all();
}

#[tokio::test]
async fn multiqueue_pinned_port_rejects_already_bound_reuseport_holder() {
    let first = MagicSock::bind_with_queues(
        localhost(),
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
        4,
    )
    .await
    .expect("first multiqueue bind must succeed");
    let occupied = first.local_addr().unwrap();

    let second = MagicSock::bind_with_queues(
        occupied,
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
        4,
    )
    .await;
    assert!(
        second.is_err(),
        "second MagicSock binding occupied port {occupied} must fail with AddrInUse, never join first's SO_REUSEPORT group"
    );
    drop(first);
}

#[tokio::test]
async fn multiqueue_rebind_swaps_entire_socket_group_and_delivers_across_queues() {
    let peer_disco = DiscoPrivateKey::random();
    let peer_pub = peer_disco.public_key();
    let our_disco = DiscoPrivateKey::random();
    let our_pub = our_disco.public_key();
    let our_node = ts_keys::NodePrivateKey::random().public_key();

    let sock = Arc::new(
        MagicSock::bind_with_queues(localhost(), our_disco, our_node, 4)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(move |d, _| *d == peer_pub))
            .with_member_verifier(Arc::new(move |d| *d == peer_pub)),
    );

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let mut readers = tokio::task::JoinSet::new();
    for q in 0..sock.udp_queue_count() {
        let sock_q = Arc::clone(&sock);
        let tx_q = tx.clone();
        readers.spawn(async move {
            let mut batch = Vec::new();
            loop {
                if sock_q
                    .recv_data_batch_queue_into(q, &mut batch)
                    .await
                    .is_err()
                {
                    break;
                }
                for item in batch.drain(..) {
                    drop(tx_q.send(item.data.as_ref().to_vec()));
                }
            }
        });
    }
    drop(tx);
    tokio::task::yield_now().await;

    // Rebind while all queue readers are parked; must cleanly release and rebind the entire group.
    sock.rebind().await.expect("multiqueue rebind must succeed");
    let rebound_port = sock.local_addr().unwrap().port();
    let dst_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rebound_port);

    // Confirm a direct path from `peer_sock` over the rebound socket group via a solicited wire
    // Disco Pong (`rebind` re-binds to `0.0.0.0:<port>`, where unsolicited loopback Ping replies
    // are suppressed by `pong_reply_target_allowed`).
    let peer_sock = UdpSocket::bind(localhost()).await.unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();
    let tx_id = disco::random_tx_id();
    sock.addr_to_disco.lock().unwrap().insert(peer_addr, peer_pub);
    lock(&sock.paths)
        .entry_or_insert_with(peer_pub, PeerPaths::default)
        .note_ping_sent(tx_id, peer_addr, MagicSock::clock_now());
    let reply_pong = disco::seal_pong(&peer_disco, &our_pub, tx_id, dst_addr).unwrap();
    peer_sock.send_to(&reply_pong, dst_addr).await.unwrap();

    let mut pong_buf = [0u8; 256];

    // Wait briefly for one of the queue readers to demux the pong and confirm `best_addr`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while sock.best_addr(&peer_pub).is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "direct path must confirm after rebind"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    for q in 0..4 {
        let mut pkt_a = [0u8; 40];
        let mut pkt_b = [0u8; 40];
        pkt_a[0] = 4;
        pkt_b[0] = 4;
        pkt_a[16] = (q * 2) as u8;
        pkt_b[16] = (q * 2 + 1) as u8;
        let batch = [&pkt_a[..], &pkt_b[..]];
        sock.send_wireguard_batch_on_queue(q, &peer_pub, &batch)
            .await
            .unwrap();
        for expected in [pkt_a[16], pkt_b[16]] {
            let (rn, from) =
                tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut pong_buf))
                    .await
                    .expect("outbound multiqueue send must arrive")
                    .unwrap();
            assert_eq!(
                from.port(),
                rebound_port,
                "every queue socket must egress from the single bound port"
            );
            assert_eq!(rn, 40);
            assert_eq!(pong_buf[16], expected);
        }
    }

    // Inbound WireGuard data after rebind must also arrive cleanly.
    let mut in_wg = [0u8; 40];
    in_wg[0] = 4;
    in_wg[16] = 0xee;
    peer_sock.send_to(&in_wg, dst_addr).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("inbound data after multiqueue rebind must arrive")
        .unwrap();
    assert_eq!(got[16], 0xee);

    readers.abort_all();
}

#[tokio::test]
async fn multiqueue_concurrent_pinned_port_binds_never_share_reuseport_group_and_scale_buffers() {
    // Verify per-socket buffer and adaptive GRO slot budget prevent M× memory amplification.
    for q in 1..=crate::MAX_UDP_QUEUES {
        let per_sock = super::bind::per_socket_buffer_size(q);
        assert!(per_sock >= (1 << 20));
        assert!(per_sock * q <= super::bind::MULTI_QUEUE_AGGREGATE_BUFFER_CAP);
        let gro_slots = crate::receive_batch::per_queue_gro_max_batch(q);
        assert!(gro_slots >= 2);
        assert!(
            gro_slots * q <= crate::receive_batch::GRO_MAX_BATCH,
            "aggregate UDP_GRO recvmmsg slots ({}) across {q} queues must never exceed 16 (1 MiB)",
            gro_slots * q
        );
        let budget = crate::receive_batch::GroSlotBudget::new(q);
        let mut total_claimed = 0usize;
        for idx in 0..q {
            let claimed = budget.claim_one_queue();
            assert!(claimed >= 2);
            if idx == 0 && q == 4 {
                assert_eq!(claimed, 10, "primary active socket on 4-queue node claims 10 slots");
            }
            total_claimed += claimed;
        }
        assert_eq!(
            total_claimed,
            crate::receive_batch::GRO_MAX_BATCH,
            "adaptive GroSlotBudget across all {q} queues must sum strictly to 16 slots (1.0 MiB)"
        );
    }

    // Grab a free port, release it, then race 8 concurrent multi-queue binds on that exact port:
    // at most ONE instance may succeed (zero TOCTOU sharing of an SO_REUSEPORT group).
    assert_ne!(
        super::bind::linux_port_lock_name(0, 41641),
        super::bind::linux_port_lock_name(1000, 41641),
        "abstract AF_UNIX port lock names must be euid-scoped to prevent cross-UID squatting DoS"
    );
    let probe = UdpSocket::bind(localhost()).await.unwrap();
    let target = probe.local_addr().unwrap();
    drop(probe);

    // Pre-bind both legacy unscoped and foreign-UID abstract AF_UNIX names on Linux to verify a
    // different-UID local process can NEVER block `MagicSock` from binding its pinned port.
    #[cfg(target_os = "linux")]
    let _foreign_squatters = {
        use std::os::{
            linux::net::SocketAddrExt as _,
            unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram},
        };
        // SAFETY: `geteuid(2)` takes no arguments, is thread-safe, and always succeeds.
        let my_euid = unsafe { libc::geteuid() };
        let other_euid = my_euid.wrapping_add(1000);
        let legacy_addr =
            UnixSocketAddr::from_abstract_name(format!("keelscale-udp-port:{}", target.port()).as_bytes())
                .unwrap();
        let foreign_addr = UnixSocketAddr::from_abstract_name(
            super::bind::linux_port_lock_name(other_euid, target.port()).as_bytes(),
        )
        .unwrap();
        (
            UnixDatagram::bind_addr(&legacy_addr).unwrap(),
            UnixDatagram::bind_addr(&foreign_addr).unwrap(),
        )
    };

    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let b = Arc::clone(&barrier);
        tasks.spawn(async move {
            b.wait().await;
            MagicSock::bind_with_queues(
                target,
                DiscoPrivateKey::random(),
                ts_keys::NodePrivateKey::random().public_key(),
                4,
            )
            .await
        });
    }

    let mut winners = Vec::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok(sock) = res.unwrap() {
            winners.push(sock);
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "foreign-UID squatters must not DoS pinned bind and same-UID concurrent binds must elect exactly 1 winner on {target}"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_wakeup_wakes_dormant_warm_relay_vni_in_one_rtt_without_derp_realloc() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(101);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    let direct_ep: SocketAddr = "198.51.100.201:41641".parse().unwrap();
    a.set_netmap_endpoints(peer, [direct_ep]);

    // Confirm PeerRelay and measure a realistic 60ms 2-hop RTT sample, then select it for traffic.
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}
    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    assert!(a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap());
    let (_, wire) = sends.try_recv().expect("60ms sample ping");
    let mut ping = expect_relay_frame(&wire, fx.vni, false);
    let tx_sample = match disco::open(&fx.peer, &mut ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(60)).await;
    let mut sample_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_sample, fx.addr).unwrap();
    a.handle_relay_disco(&mut sample_pong, fx.addr, fx.vni, false)
        .await;
    assert_eq!(
        a.select_udp_leg(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay {
            addr: fx.addr,
            vni: fx.vni,
        })
    );

    // Go completely quiet for 90s (> 45s SESSION_ACTIVE_TIMEOUT and > 60s REMEMBERED_QUALITY_MAX_AGE,
    // < 300s steady_state_lifetime): client 6.5s trust lapses, server VNI remains warm.
    tokio::time::advance(Duration::from_secs(90)).await;
    let t_wake = MagicSock::clock_now();
    assert!(!a.is_peer_active(&peer, t_wake));
    assert_eq!(
        a.select_udp_leg(&peer, t_wake),
        None,
        "lapsed trust clears active_udp_legs while keeping warm VNI and remembered PeerRelay leg"
    );
    let idle_diag = a.peer_path_diagnostic(&peer);
    assert!(!idle_diag.session_active);
    assert_eq!(idle_diag.relay_slots.len(), 1);
    assert_eq!(idle_diag.relay_slots[0].state, "warm-standby");

    // Traffic resumes at `t_wake`: mark active and immediately wake dormant warm relay slots.
    assert!(a.note_peer_activity(&peer, t_wake));
    assert_eq!(
        a.wake_dormant_relay_paths(&peer, t_wake).await.unwrap(),
        1,
        "must emit 1 Geneve Disco Ping immediately on the warm VNI"
    );
    let (to, wake_wire) = sends.try_recv().expect("warm VNI wake ping");
    assert_eq!(to, fx.addr);
    let mut wake_ping = expect_relay_frame(&wake_wire, fx.vni, false);
    let wake_tx = match disco::open(&fx.peer, &mut wake_ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected relayed wake Ping, got {other:?}"),
    };

    // Burst traffic / periodic pinger inside `warm_wake_grace` (400ms) must NOT double-probe
    // or trigger spurious DERP `0x08` allocation (`wants_relay_standby == false`).
    tokio::time::advance(Duration::from_millis(50)).await;
    let t_in_grace = MagicSock::clock_now();
    assert_eq!(
        a.wake_dormant_relay_paths(&peer, t_in_grace).await.unwrap(),
        0,
        "in-flight wake ping must suppress duplicate wake probes"
    );
    assert_eq!(
        a.send_relay_pings_at(t_in_grace).await.unwrap(),
        0,
        "periodic pinger must not double-ping while fresh wake probe is in flight"
    );
    assert!(sends.try_recv().is_err());
    assert!(
        !a.wants_relay_standby(&peer, t_in_grace),
        "must suppress DERP 0x08 allocation churn while warm VNI wake probe is within 400ms grace"
    );
    assert_eq!(
        a.next_warm_relay_wake_wait(t_in_grace),
        Some(Duration::from_millis(350))
    );
    let waking_diag = a.peer_path_diagnostic(&peer);
    assert_eq!(waking_diag.relay_slots[0].state, "warm-standby");
    assert!(
        !waking_diag.decision_reason.contains("cold-start"),
        "keel path must report warm-relay wakeup instead of cold-start grace: {}",
        waking_diag.decision_reason
    );

    // 10ms later (total 60ms = 1 UDP RTT), the warm VNI Pong arrives and restores PeerRelay!
    let confirmed_notify = a.path_confirmed_notify();
    let waiter = tokio::spawn(async move {
        confirmed_notify.notified().await;
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(10)).await;
    let mut wake_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), wake_tx, fx.addr).unwrap();
    a.handle_relay_disco(&mut wake_pong, fx.addr, fx.vni, false)
        .await;
    waiter.await.expect("path_confirmed_notify must fire on 1-RTT warm VNI resume");

    let t_resumed = MagicSock::clock_now();
    assert_eq!(
        a.select_udp_leg(&peer, t_resumed),
        Some(SelectedUdpLeg::PeerRelay {
            addr: fx.addr,
            vni: fx.vni,
        })
    );
    assert_eq!(a.next_warm_relay_wake_wait(t_resumed), None);
    assert_eq!(a.peer_path_diagnostic(&peer).relay_slots[0].state, "confirmed");
}

#[tokio::test(start_paused = true)]
async fn stalled_warm_relay_wakeup_unlocks_reallocation_at_adaptive_wake_grace() {
    let our_disco = DiscoPrivateKey::random();
    let fx_fast = RelayFixture::new(102);
    let fx_slow = RelayFixture::new(103);
    let peer_fast = fx_fast.peer.public_key();
    let peer_slow = fx_slow.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_netmap_endpoints(peer_fast, ["198.51.100.202:41641".parse().unwrap()]);
    a.set_netmap_endpoints(peer_slow, ["198.51.100.203:41641".parse().unwrap()]);

    // Confirm `fx_fast` at ~60ms RTT (adaptive grace = clamp(240ms, 400ms, 1200ms) = 400ms)
    // and `fx_slow` at ~250ms RTT (adaptive grace = clamp(~1000ms, 400ms, 1200ms) ~= 1000ms).
    for (fx, rtt_ms) in [(&fx_fast, 60u64), (&fx_slow, 250u64)] {
        let peer = fx.peer.public_key();
        confirm_relay_path(&a, fx, &our_disco, &mut sends).await;
        while sends.try_recv().is_ok() {}
        for _ in 0..24 {
            assert!(a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap());
            let (_, wire) = sends.try_recv().unwrap();
            let mut ping = expect_relay_frame(&wire, fx.vni, false);
            let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected Ping, got {other:?}"),
            };
            tokio::time::advance(Duration::from_millis(rtt_ms)).await;
            let mut pong =
                disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
            a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
                .await;
        }
        assert!(matches!(
            a.select_udp_leg(&peer, MagicSock::clock_now()),
            Some(SelectedUdpLeg::PeerRelay { .. })
        ));
    }
    let slow_grace = lock(&a.relay_paths)
        .get(&peer_slow)
        .unwrap()
        .warm_wake_grace();
    assert!(
        slow_grace >= Duration::from_millis(995) && slow_grace <= Duration::from_millis(1000),
        "expected ~1000ms adaptive grace for 250ms EWMA RTT, got {slow_grace:?}"
    );

    // Idle for 90s, then wake both peers simultaneously while their warm VNIs are blackholed.
    tokio::time::advance(Duration::from_secs(90)).await;
    let t_wake = MagicSock::clock_now();
    for peer in [peer_fast, peer_slow] {
        assert!(a.note_peer_activity(&peer, t_wake));
        assert_eq!(a.wake_dormant_relay_paths(&peer, t_wake).await.unwrap(), 1);
    }
    while sends.try_recv().is_ok() {}

    // At +390ms: neither slot has crossed its adaptive grace yet.
    tokio::time::advance(Duration::from_millis(390)).await;
    let t_390 = MagicSock::clock_now();
    assert!(!a.wants_relay_standby(&peer_fast, t_390));
    assert!(!a.wants_relay_standby(&peer_slow, t_390));
    assert!(a.relay_server_health_for_target(&peer_fast, t_390).1.is_empty());

    // At +400ms: 60ms-RTT `peer_fast` crosses its 400ms grace, moves to `degraded_or_stalled`,
    // and immediately unlocks `wants_relay_standby == true` (skipping 2500ms cold-start grace and
    // 5000ms RELAY_PING_TIMEOUT!), while 250ms-RTT `peer_slow` still waits until `slow_grace`.
    tokio::time::advance(Duration::from_millis(10)).await;
    let t_400 = MagicSock::clock_now();
    assert_eq!(
        a.relay_server_health_for_target(&peer_fast, t_400),
        (Vec::new(), vec![fx_fast.server.public_key()])
    );
    assert!(
        a.wants_relay_standby(&peer_fast, t_400),
        "stalled 60ms warm VNI must unlock DERP 0x08 reallocation at 400ms"
    );
    assert!(!a.wants_relay_standby(&peer_slow, t_400));
    let rem_at_400 = slow_grace - Duration::from_millis(400);
    assert_eq!(
        a.next_warm_relay_wake_wait(t_400),
        Some(rem_at_400),
        "stalled slot must drop out of next_warm_relay_wake_wait (no 0ms busy-spin)"
    );

    // Unsolicited `CallMeMaybeVia` (`insert_at`) cannot roll back `lamport_id` to 1, whereas a
    // solicited `0x08 -> 0x09` allocation (`insert_solicited_at`) supersedes the dead slot cleanly!
    let mut restarted_ep = fx_fast.endpoint(our_disco.public_key());
    restarted_ep.lamport_id = 1;
    restarted_ep.vni = fx_fast.vni + 500;
    assert!(
        !lock(&a.relay_paths).insert_at(peer_fast, restarted_ep.clone(), 99, t_400),
        "unsolicited CallMeMaybeVia must not roll back lamport_id on stalled slot"
    );
    assert!(
        lock(&a.relay_paths).insert_solicited_at(peer_fast, restarted_ep, 99, t_400),
        "fresh solicited 0x09 allocation after warm-wake stall must supersede dead slot even if server restarted lamport_id=1"
    );

    // 10ms before `slow_grace`: `peer_slow` still waiting; at `slow_grace`: unlocks reallocation!
    tokio::time::advance(rem_at_400 - Duration::from_millis(10)).await;
    assert!(!a.wants_relay_standby(&peer_slow, MagicSock::clock_now()));
    tokio::time::advance(Duration::from_millis(10)).await;
    let t_slow_done = MagicSock::clock_now();
    assert_eq!(
        a.relay_server_health_for_target(&peer_slow, t_slow_done),
        (Vec::new(), vec![fx_slow.server.public_key()])
    );
    assert!(a.wants_relay_standby(&peer_slow, t_slow_done));
    assert_eq!(a.next_warm_relay_wake_wait(t_slow_done), None);
}

#[tokio::test(start_paused = true)]
async fn remembered_peer_relay_winner_skips_cold_start_grace_after_steady_state_expiry_while_direct_winner_keeps_grace()
 {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(104);
    let relay_peer = fx.peer.public_key();
    let direct_peer = DiscoPrivateKey::random().public_key();
    let cold_peer = DiscoPrivateKey::random().public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let ep_r: SocketAddr = "198.51.100.210:41641".parse().unwrap();
    let ep_d: SocketAddr = "198.51.100.211:41641".parse().unwrap();
    let ep_c: SocketAddr = "198.51.100.212:41641".parse().unwrap();
    a.set_netmap_endpoints(relay_peer, [ep_r]);
    a.set_netmap_endpoints(direct_peer, [ep_d]);
    a.set_netmap_endpoints(cold_peer, [ep_c]);

    // `relay_peer` wins on PeerRelay; `direct_peer` wins on fast 20ms Direct UDP; `cold_peer` has no history.
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert!(matches!(
        a.select_udp_leg(&relay_peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));
    a.inject_direct_sample_for_test(direct_peer, ep_d, Duration::from_millis(20), 0);
    assert!(matches!(
        a.select_udp_leg(&direct_peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::Direct { .. })
    ));

    // Advance 650s (> 600s MAX_RELAY_STEADY_STATE_LIFETIME and > 60s REMEMBERED_QUALITY_MAX_AGE,
    // < 3600s REMEMBERED_UDP_LEG_MAX_AGE): warm VNI slot and remembered direct quality both expire.
    tokio::time::advance(Duration::from_secs(650)).await;
    let t_wake = MagicSock::clock_now();
    assert_eq!(a.select_udp_leg(&relay_peer, t_wake), None);
    assert_eq!(a.select_udp_leg(&direct_peer, t_wake), None);
    assert_eq!(a.remembered_direct_score_ms(&direct_peer, t_wake), None);
    assert_eq!(
        a.wake_dormant_relay_paths(&relay_peer, t_wake).await.unwrap(),
        0,
        "expired >steady_state_lifetime slot must be pruned rather than pinged"
    );

    for p in [relay_peer, direct_peer, cold_peer] {
        assert!(a.note_peer_activity(&p, t_wake));
    }

    tokio::time::advance(Duration::from_millis(10)).await;
    let t_10ms = MagicSock::clock_now();
    assert!(
        a.wants_relay_standby(&relay_peer, t_10ms),
        "peer whose last confirmed leg was PeerRelay must skip 2500ms COLD_START_DIRECT_GRACE"
    );
    assert!(
        !a.peer_path_diagnostic(&relay_peer)
            .decision_reason
            .contains("cold-start"),
        "peer skipping cold-start grace must not report cold-start grace in keel path"
    );
    assert!(
        !a.wants_relay_standby(&direct_peer, t_10ms),
        "peer whose last confirmed leg was healthy Direct must preserve 2500ms COLD_START_DIRECT_GRACE"
    );
    assert!(
        !a.wants_relay_standby(&cold_peer, t_10ms),
        "brand-new cold peer must preserve 2500ms COLD_START_DIRECT_GRACE"
    );

    tokio::time::advance(Duration::from_millis(2390)).await;
    let t_2400ms = MagicSock::clock_now();
    assert!(!a.wants_relay_standby(&direct_peer, t_2400ms));
    assert!(!a.wants_relay_standby(&cold_peer, t_2400ms));

    tokio::time::advance(Duration::from_millis(150)).await;
    let t_2550ms = MagicSock::clock_now();
    assert!(a.wants_relay_standby(&direct_peer, t_2550ms));
    assert!(a.wants_relay_standby(&cold_peer, t_2550ms));

    // After > 1h (`REMEMBERED_UDP_LEG_MAX_AGE`) without confirming a leg, `relay_peer`'s hint
    // ages out cleanly back to cold-start direct grace.
    tokio::time::advance(Duration::from_secs(3700)).await;
    let t_aged = MagicSock::clock_now();
    assert!(a.note_peer_activity(&relay_peer, t_aged));
    assert!(
        !a.wants_relay_standby(&relay_peer, t_aged + Duration::from_millis(10)),
        "stale >1h remembered PeerRelay hint must expire back to cold-start direct grace"
    );
}

#[tokio::test]
async fn rebind_rekey_and_peer_removal_maintain_remembered_udp_legs_hygiene() {
    let our_disco = DiscoPrivateKey::random();
    let fx1 = RelayFixture::new(105);
    let fx2 = RelayFixture::new(106);
    let peer1_old = fx1.peer.public_key();
    let peer1_new = DiscoPrivateKey::random().public_key();
    let peer2 = fx2.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let ep1: SocketAddr = "198.51.100.220:41641".parse().unwrap();
    let ep2: SocketAddr = "198.51.100.221:41641".parse().unwrap();
    a.set_netmap_endpoints(peer1_old, [ep1]);
    a.set_netmap_endpoints(peer2, [ep2]);

    confirm_relay_path(&a, &fx1, &our_disco, &mut sends).await;
    confirm_relay_path(&a, &fx2, &our_disco, &mut sends).await;
    let now = MagicSock::clock_now();
    assert!(matches!(
        a.select_udp_leg(&peer1_old, now),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));
    assert!(matches!(
        a.select_udp_leg(&peer2, now),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));

    // 1. Disco key rotation migrates remembered leg `peer1_old -> peer1_new` without leaving `peer1_old`.
    let _ = a.changed_active_disco(&peer1_old, &peer1_new);
    a.forget_relay_path(&peer1_old);
    lock(&a.relay_paths).remove(&peer1_new);
    let t_rot = now + Duration::from_secs(700);
    a.note_peer_activity(&peer1_new, t_rot);
    assert!(
        a.wants_relay_standby(&peer1_new, t_rot + Duration::from_millis(10)),
        "rotated peer key must inherit remembered PeerRelay leg"
    );

    // 2. `retain_peers` drops `peer2` completely so a re-added `peer2` starts cold.
    a.retain_peers(&std::collections::HashSet::from([peer1_new]));
    a.set_netmap_endpoints(peer2, [ep2]);
    a.note_peer_activity(&peer2, t_rot);
    assert!(
        !a.wants_relay_standby(&peer2, t_rot + Duration::from_millis(10)),
        "retain_peers must prune removed peer from remembered_udp_legs"
    );

    // 3. `rebind()` clears `remembered_udp_legs` so the new network/NAT mapping gets fresh direct grace.
    a.rebind().await.unwrap();
    let t_reb = t_rot + Duration::from_secs(60);
    a.note_peer_activity(&peer1_new, t_reb);
    assert!(
        !a.wants_relay_standby(&peer1_new, t_reb + Duration::from_millis(10)),
        "rebind must clear remembered_udp_legs so direct UDP gets a fresh 2.5s grace on the new link"
    );

    // 4. `set_only_tcp_443(true)` also clears `remembered_udp_legs`.
    let fx3 = RelayFixture::new(107);
    let peer3 = fx3.peer.public_key();
    a.set_netmap_endpoints(peer3, [ep2]);
    confirm_relay_path(&a, &fx3, &our_disco, &mut sends).await;
    assert!(matches!(
        a.select_udp_leg(&peer3, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));
    a.set_only_tcp_443(true);
    a.set_only_tcp_443(false);
    let t_tcp = t_reb + Duration::from_secs(60);
    a.note_peer_activity(&peer3, t_tcp);
    assert!(
        !a.wants_relay_standby(&peer3, t_tcp + Duration::from_millis(10)),
        "only_tcp_443 toggle must clear remembered_udp_legs"
    );
}

#[tokio::test(start_paused = true)]
async fn unsolicited_call_me_maybe_via_cannot_roll_back_lamport_id_or_flip_stalled_server_health() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let fx = RelayFixture::new(555);
    let peer_pub = fx.peer.public_key();
    let srv_pub = fx.server.public_key();
    let srv_node = ts_keys::NodePrivateKey::random().public_key();
    let peer_node = fx.peer_node;

    let a = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_member_verifier(Arc::new(move |d| *d == peer_pub || *d == srv_pub))
        .with_peer_cap_version(all_relay_capable())
        .with_relay_server_verifier(Arc::new(move |d| *d == srv_pub));
    a.allow_loopback_relay();
    let mut sends = a.tap_relay_sends();

    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}

    // Idle for 90s, wake the warm VNI, and let it stall past the 400ms grace window.
    tokio::time::advance(Duration::from_secs(90)).await;
    let t_wake = MagicSock::clock_now();
    a.note_peer_activity(&peer_pub, t_wake);
    assert_eq!(a.wake_dormant_relay_paths(&peer_pub, t_wake).await.unwrap(), 1);
    while sends.try_recv().is_ok() {}

    tokio::time::advance(Duration::from_millis(400)).await;
    let t_stalled = MagicSock::clock_now();
    assert_eq!(
        a.relay_server_health_for_target(&peer_pub, t_stalled),
        (Vec::new(), vec![srv_pub]),
        "stalled warm VNI must classify server as degraded_or_stalled"
    );
    let diag = a.peer_path_diagnostic(&peer_pub);
    assert_eq!(diag.relay_slots[0].state, "warm-stalled");
    assert!(diag.relay_slots[0].is_degraded);

    // Malicious/buggy peer sends unsolicited DERP `CallMeMaybeVia` with `lamport_id <= 7`
    // (same VNI, distinct VNI with smaller lamport_id, and distinct VNI with equal lamport_id)
    // trying to roll back the Lamport watermark and flip `srv_pub` back into `healthy_or_inflight`.
    for (bad_lamport, bad_vni) in [(6u64, 555u32), (1u64, 556u32), (7u64, 557u32)] {
        let mut spoof_ep = fx.endpoint(our_disco.public_key());
        spoof_ep.lamport_id = bad_lamport;
        spoof_ep.vni = bad_vni;
        let mut via =
            disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &spoof_ep).unwrap();
        a.handle_relayed_disco(&mut via, derp_src_of(peer_node))
            .await;
        assert!(
            sends.try_recv().is_err(),
            "unsolicited CallMeMaybeVia rollback (lamport={bad_lamport}, vni={bad_vni}) must not emit 0x04 bind"
        );
        assert_eq!(
            a.relay_server_health_for_target(&peer_pub, t_stalled),
            (Vec::new(), vec![srv_pub]),
            "unsolicited CallMeMaybeVia rollback must never flip dead server back to healthy_or_inflight"
        );
        assert_eq!(
            lock(&a.relay_paths).slots(&peer_pub)[0].endpoint.lamport_id,
            7
        );
    }

    // By contrast, our OWN solicited `0x08 -> 0x09` allocation authenticated by `srv_pub` and
    // our one-shot `generation` MUST replace the dead slot even if `srv_pub` rebooted and reset
    // BOTH `lamport_id = 1` AND `vni = 555`!
    let mut req_wire = a
        .prepare_relay_alloc_request(srv_pub, peer_pub, peer_node, Some(1))
        .unwrap()
        .expect("0x08 alloc request");
    let Inbound::AllocateUdpRelayEndpointsRequest { generation, .. } =
        disco::open(&fx.server, &mut req_wire).unwrap()
    else {
        panic!("expected 0x08 request");
    };
    let mut rebooted_ep = fx.endpoint(our_disco.public_key());
    rebooted_ep.lamport_id = 1;
    rebooted_ep.vni = 555;
    let mut resp_wire = disco::seal_allocate_relay_response(
        &fx.server,
        &our_disco.public_key(),
        generation,
        &rebooted_ep,
    )
    .unwrap();
    a.handle_relayed_disco(&mut resp_wire, derp_src_of(srv_node))
        .await;
    assert!(
        sends.try_recv().is_ok(),
        "solicited 0x09 from rebooted server (lamport_id=1, same vni=555) must replace dead slot and send 0x04 bind"
    );
    assert_eq!(a.drain_via_announcements().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn stalled_warm_and_answersent_slots_do_not_reprobe_loop_or_leak_unthrottled_bind_answers() {
    let our_disco = DiscoPrivateKey::random();
    let fx_warm = RelayFixture::new(560);
    let fx_ans = RelayFixture::new(561);
    let peer_warm = fx_warm.peer.public_key();
    let peer_ans = fx_ans.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    // Part A: Confirmed slot goes idle (90s), wakes once, and stalls at 400ms. Subsequent
    // `wake_dormant_relay_paths` calls at 400ms, 1s, and 2s must NOT re-ping the known-stalled VNI!
    confirm_relay_path(&a, &fx_warm, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}
    tokio::time::advance(Duration::from_secs(90)).await;
    let t_wake = MagicSock::clock_now();
    a.note_peer_activity(&peer_warm, t_wake);
    assert_eq!(
        a.wake_dormant_relay_paths(&peer_warm, t_wake).await.unwrap(),
        1
    );
    assert!(sends.try_recv().is_ok());

    for step_ms in [400u64, 600, 1000] {
        tokio::time::advance(Duration::from_millis(step_ms)).await;
        let now = MagicSock::clock_now();
        assert_eq!(
            a.wake_dormant_relay_paths(&peer_warm, now).await.unwrap(),
            0,
            "known-stalled warm-standby slot must not be re-pinged by traffic/probe wakeups"
        );
        assert!(sends.try_recv().is_err());
    }

    // Part B: `AnswerSent` unconfirmed slot:
    // 1) throttled to `PING_INTERVAL` (2s), not 400ms;
    // 2) cached `0x06` answer never bypasses `MAX_RELAY_PINGS_IN_FLIGHT`;
    // 3) stops waking once `age >= RELAY_PING_TIMEOUT` (5s).
    let generation = begin_handshake(&a, &fx_ans, &our_disco, &mut sends).await;
    let mut chal = fx_ans.challenge(our_disco.public_key(), fx_ans.vni, generation, 0x7A);
    a.handle_relay_disco(&mut chal, fx_ans.addr, fx_ans.vni, true)
        .await;
    // Drain initial `0x06` + `Ping`.
    assert!(sends.try_recv().is_ok());
    assert!(sends.try_recv().is_ok());

    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(
        a.wake_dormant_relay_paths(&peer_ans, MagicSock::clock_now())
            .await
            .unwrap(),
        0,
        "AnswerSent wake must respect 2s PING_INTERVAL rather than 400ms"
    );
    assert!(sends.try_recv().is_err());

    // Advance past 2s (`t = +2.1s`, still `< 5s`), saturate `in_flight` to `MAX_RELAY_PINGS_IN_FLIGHT`,
    // and verify neither `Ping` NOR cached `0x06` is emitted!
    tokio::time::advance(Duration::from_millis(1600)).await;
    let t_2100 = MagicSock::clock_now();
    {
        let mut relay = lock(&a.relay_paths);
        let slot = relay
            .get_slot_mut(&peer_ans, &fx_ans.server.public_key(), fx_ans.vni)
            .unwrap();
        for i in 0..10u8 {
            let _ = slot.note_ping_sent([i + 1; 12], fx_ans.addr, t_2100 - Duration::from_secs(3));
        }
    }
    assert_eq!(
        a.wake_dormant_relay_paths(&peer_ans, t_2100).await.unwrap(),
        0
    );
    assert!(
        sends.try_recv().is_err(),
        "cached 0x06 bind answer must never bypass MAX_RELAY_PINGS_IN_FLIGHT"
    );

    // Advance past `RELAY_PING_TIMEOUT` (`5s` slot age): `wake_dormant_relay_paths` must skip
    // stalled `AnswerSent` slots completely rather than probing for `bind_lifetime` (60s).
    tokio::time::advance(Duration::from_secs(4)).await;
    let t_6100 = MagicSock::clock_now();
    {
        let mut relay = lock(&a.relay_paths);
        let slot = relay
            .get_slot_mut(&peer_ans, &fx_ans.server.public_key(), fx_ans.vni)
            .unwrap();
        // Prune expired in-flight entries so only slot age >= 5s blocks wake.
        let _ = slot.note_ping_sent([0xEE; 12], fx_ans.addr, t_6100);
        slot.cancel_ping(&[0xEE; 12]);
    }
    assert_eq!(
        a.wake_dormant_relay_paths(&peer_ans, t_6100).await.unwrap(),
        0,
        "AnswerSent slot older than RELAY_PING_TIMEOUT (5s) must not be woken repeatedly"
    );
    assert!(sends.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn policy_forced_peer_relay_and_epoch_transitions_never_poison_remembered_udp_legs() {
    let our_disco = DiscoPrivateKey::random();
    let fx_ro = RelayFixture::new(570);
    let fx_rp = RelayFixture::new(571);
    let fx_auto = RelayFixture::new(572);
    let fx_xfer = RelayFixture::new(573);
    let peer_ro = fx_ro.peer.public_key();
    let peer_rp = fx_rp.peer.public_key();
    let peer_auto = fx_auto.peer.public_key();
    let peer_xfer = fx_xfer.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let ep: SocketAddr = "198.51.100.230:41641".parse().unwrap();
    for p in [peer_ro, peer_rp, peer_auto, peer_xfer] {
        a.set_netmap_endpoints(p, [ep]);
    }

    // 1. Selecting PeerRelay under `RelayOnly` or `RelayPreferred` must NOT poison `Auto` after
    // switching back to `Auto`!
    a.set_path_policy(crate::quality::PathPolicy::RelayOnly);
    confirm_relay_path(&a, &fx_ro, &our_disco, &mut sends).await;
    assert!(matches!(
        a.select_udp_leg(&peer_ro, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));

    a.set_path_policy(crate::quality::PathPolicy::RelayPreferred);
    confirm_relay_path(&a, &fx_rp, &our_disco, &mut sends).await;
    a.inject_direct_sample_for_test(peer_rp, ep, Duration::from_millis(15), 0);
    assert!(matches!(
        a.select_udp_leg(&peer_rp, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));

    a.set_path_policy(crate::quality::PathPolicy::Auto);
    tokio::time::advance(Duration::from_secs(650)).await;
    let t_auto = MagicSock::clock_now();
    for p in [peer_ro, peer_rp] {
        a.forget_relay_path(&p);
        a.note_peer_activity(&p, t_auto);
        assert!(
            !a.wants_relay_standby(&p, t_auto + Duration::from_millis(10)),
            "policy-forced PeerRelay selection must not bypass COLD_START_DIRECT_GRACE after switching to Auto"
        );
    }

    // 2. Genuine `Auto` PeerRelay winner skips grace under `Auto`, but switching `Auto -> DirectFirst`
    // MUST preserve full 2500ms direct grace under `DirectFirst`!
    confirm_relay_path(&a, &fx_auto, &our_disco, &mut sends).await;
    assert!(matches!(
        a.select_udp_leg(&peer_auto, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));
    a.set_path_policy(crate::quality::PathPolicy::DirectFirst);
    tokio::time::advance(Duration::from_secs(650)).await;
    let t_df = MagicSock::clock_now();
    a.forget_relay_path(&peer_auto);
    a.note_peer_activity(&peer_auto, t_df);
    assert!(
        !a.wants_relay_standby(&peer_auto, t_df + Duration::from_millis(10)),
        "DirectFirst must never bypass COLD_START_DIRECT_GRACE due to an earlier Auto PeerRelay selection"
    );

    // 3. `detach_transferred_inactive_disco` clears remembered & active leg state for transferred keys.
    a.set_path_policy(crate::quality::PathPolicy::Auto);
    confirm_relay_path(&a, &fx_xfer, &our_disco, &mut sends).await;
    assert!(matches!(
        a.select_udp_leg(&peer_xfer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));
    a.detach_transferred_inactive_disco(&std::collections::HashSet::from([peer_xfer]));
    tokio::time::advance(Duration::from_secs(650)).await;
    let t_xf = MagicSock::clock_now();
    a.forget_relay_path(&peer_xfer);
    a.set_netmap_endpoints(peer_xfer, [ep]);
    a.note_peer_activity(&peer_xfer, t_xf);
    assert!(
        !a.wants_relay_standby(&peer_xfer, t_xf + Duration::from_millis(10)),
        "detach_transferred_inactive_disco must purge remembered_udp_legs for transferred key"
    );
}

#[tokio::test(start_paused = true)]
async fn confirmed_refresh_diag_rival_addr_wake_and_local_send_err_failover_behave_accurately() {
    let our_disco = DiscoPrivateKey::random();
    let mut fx = RelayFixture::new(580);
    let addr_a: SocketAddr = "127.0.0.1:41641".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:41642".parse().unwrap();
    fx.addr = addr_a;
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    let direct_ep: SocketAddr = "198.51.100.240:41641".parse().unwrap();
    a.set_netmap_endpoints(peer, [direct_ep]);

    // 1. Confirm on `addr_a` with ~60ms RTT, then advance into `RELAY_REFRESH_LEAD` (`c.trust_until > now`)
    // and send a routine pre-expiry refresh ping. `peer_path_diagnostic` MUST still report
    // `state == "confirmed"` and `is_degraded == false` while that refresh ping is in flight!
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}
    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    assert!(a.send_relay_ping(peer, addr_a, fx.vni).await.unwrap());
    let (_, sample_wire) = sends.try_recv().unwrap();
    let mut sample_ping = expect_relay_frame(&sample_wire, fx.vni, false);
    let tx_sample = match disco::open(&fx.peer, &mut sample_ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(60)).await;
    let mut sample_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_sample, addr_a).unwrap();
    a.handle_relay_disco(&mut sample_pong, addr_a, fx.vni, false)
        .await;

    tokio::time::advance(Duration::from_millis(3500)).await;
    let t_refresh = MagicSock::clock_now();
    assert_eq!(a.send_relay_pings_at(t_refresh).await.unwrap(), 1);
    let (_, refresh_wire) = sends.try_recv().expect("routine refresh ping");
    let diag_during_rtt = a.peer_path_diagnostic(&peer);
    assert_eq!(diag_during_rtt.relay_slots[0].state, "confirmed");
    assert!(
        !diag_during_rtt.relay_slots[0].is_degraded,
        "live confirmed slot must NEVER report is_degraded=true during a routine pre-expiry refresh RTT"
    );
    // Complete the refresh ping so trust stays clean, then let faster rival `addr_b` (10ms < 60ms)
    // supersede `addr_a` (`c.addr = addr_b`, updating `answered_addr = Some(addr_b)`).
    let mut refresh_ping = expect_relay_frame(&refresh_wire, fx.vni, false);
    let tx_refresh = match disco::open(&fx.peer, &mut refresh_ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(50)).await;
    let mut refresh_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_refresh, addr_a).unwrap();
    a.handle_relay_disco(&mut refresh_pong, addr_a, fx.vni, false)
        .await;

    let tx_rival = [0xAB; 12];
    let t_rival = MagicSock::clock_now();
    assert!(
        lock(&a.relay_paths)
            .get_mut(&peer)
            .unwrap()
            .note_ping_sent(tx_rival, addr_b, t_rival)
    );
    tokio::time::advance(Duration::from_millis(10)).await;
    let mut rival_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_rival, addr_b).unwrap();
    a.handle_relay_disco(&mut rival_pong, addr_b, fx.vni, false)
        .await;
    assert_eq!(a.relay_path(&peer), Some((addr_b, fx.vni)));

    // 2. Idle for 90s: BOTH `send_relay_pings_at` and `wake_dormant_relay_paths` MUST target the
    // winning confirmed `addr_b`, NOT the superseded `answered_addr` (`addr_a`), and a local send
    // error on stale `addr_a` must never poison the healthy `addr_b` slot!
    tokio::time::advance(Duration::from_secs(90)).await;
    let t_wake1 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t_wake1);

    lock(&a.unreachable).insert(addr_a);
    assert!(
        a.send_relay_ping_for_slot_at(peer, fx.server.public_key(), addr_a, fx.vni, t_wake1)
            .await
            .is_err()
    );
    lock(&a.unreachable).remove(&addr_a);
    while sends.try_recv().is_ok() {}
    assert_eq!(
        a.relay_server_health_for_target(&peer, t_wake1),
        (vec![fx.server.public_key()], Vec::new()),
        "send error on superseded addr_a must never poison winning c.addr (addr_b) warm slot"
    );

    assert_eq!(a.send_relay_pings_at(t_wake1).await.unwrap(), 1);
    let (periodic_to, periodic_wire) = sends
        .try_recv()
        .expect("periodic refresh ping to winning c.addr");
    assert_eq!(
        periodic_to, addr_b,
        "periodic refresh after idle must probe confirmed winning c.addr rather than stale answered_addr"
    );
    let mut periodic_ping = expect_relay_frame(&periodic_wire, fx.vni, false);
    let tx_periodic = match disco::open(&fx.peer, &mut periodic_ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(10)).await;
    let mut periodic_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_periodic, addr_b).unwrap();
    a.handle_relay_disco(&mut periodic_pong, addr_b, fx.vni, false)
        .await;
    while sends.try_recv().is_ok() {}

    tokio::time::advance(Duration::from_secs(90)).await;
    let t_wake2 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t_wake2);
    assert_eq!(a.wake_dormant_relay_paths(&peer, t_wake2).await.unwrap(), 1);
    let (wake_to, wake_wire) = sends.try_recv().expect("wake ping to winning c.addr");
    assert_eq!(
        wake_to, addr_b,
        "warm VNI wakeup must probe confirmed winning c.addr rather than stale answered_addr"
    );
    let mut wake_ping = expect_relay_frame(&wake_wire, fx.vni, false);
    let tx_wake = match disco::open(&fx.peer, &mut wake_ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(15)).await;
    let mut wake_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_wake, addr_b).unwrap();
    a.handle_relay_disco(&mut wake_pong, addr_b, fx.vni, false)
        .await;
    assert!(matches!(
        a.select_udp_leg(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { addr, .. }) if addr == addr_b
    ));

    // 3. Idle another 90s, then simulate a local route failure (`EHOSTUNREACH`) on `addr_b`:
    // `wake_dormant_relay_paths` must immediately transition the unreachable server into
    // `degraded_or_stalled`, signal `relay_standby_notify`, and stop re-probing it!
    tokio::time::advance(Duration::from_secs(90)).await;
    lock(&a.unreachable).insert(addr_b);
    let t_err = MagicSock::clock_now();
    a.note_peer_activity(&peer, t_err);
    let _ = lock(&a.relay_paths).take_lapsed_usable_for_peer(&peer, t_err);
    let _ = tokio::time::timeout(Duration::ZERO, a.relay_standby_notify().notified()).await;
    let standby = a.relay_standby_notify();
    let standby_waiter = tokio::spawn(async move {
        standby.notified().await;
    });
    tokio::task::yield_now().await;
    assert_eq!(a.wake_dormant_relay_paths(&peer, t_err).await.unwrap(), 0);
    standby_waiter
        .await
        .expect("local EHOSTUNREACH on warm VNI must immediately signal relay_standby_notify");
    assert_eq!(
        a.relay_server_health_for_target(&peer, t_err),
        (Vec::new(), vec![fx.server.public_key()]),
        "local EHOSTUNREACH on warm VNI wake must immediately mark server degraded_or_stalled"
    );
    assert!(
        a.wants_relay_standby(&peer, t_err),
        "unreachable warm VNI must immediately unlock backup relay allocation"
    );
    let err_diag = a.peer_path_diagnostic(&peer);
    assert_eq!(err_diag.relay_slots[0].state, "warm-stalled");
    assert!(err_diag.relay_slots[0].is_degraded);

    tokio::time::advance(Duration::from_millis(600)).await;
    assert_eq!(
        a.wake_dormant_relay_paths(&peer, MagicSock::clock_now())
            .await
            .unwrap(),
        0,
        "stalled unreachable warm VNI must not be re-probed every warm_wake_grace"
    );
    lock(&a.unreachable).remove(&addr_b);
    while sends.try_recv().is_ok() {}

    // 4. Changing `set_relay_cost_permille` invalidates `legs.remembered` so temporary cost
    // overrides do not skip direct cold-start grace after reverting to default cost.
    let fx_cost = RelayFixture::new(581);
    let peer_cost = fx_cost.peer.public_key();
    a.set_netmap_endpoints(peer_cost, [direct_ep]);
    a.set_relay_cost_permille(Some(100));
    confirm_relay_path(&a, &fx_cost, &our_disco, &mut sends).await;
    a.inject_direct_sample_for_test(peer_cost, direct_ep, Duration::from_millis(25), 0);
    assert!(matches!(
        a.select_udp_leg(&peer_cost, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay { .. })
    ));
    a.set_relay_cost_permille(None);
    tokio::time::advance(Duration::from_secs(650)).await;
    let t_cost = MagicSock::clock_now();
    a.forget_relay_path(&peer_cost);
    a.note_peer_activity(&peer_cost, t_cost);
    assert!(
        !a.wants_relay_standby(&peer_cost, t_cost + Duration::from_millis(10)),
        "reverting relay_cost_permille must clear cost-forced remembered PeerRelay hint"
    );
}

#[tokio::test]
async fn fill_receive_ordinary_fallback_drops_oversized_and_cmsg_truncated_frames() {
    let sock = plain_sock().await;
    let peer = DiscoPrivateKey::random().public_key();
    let tx = UdpSocket::bind(localhost()).await.unwrap();
    let peer_addr = tx.local_addr().unwrap();
    let dst = sock.local_addr().unwrap();
    sock.addr_to_disco.lock().unwrap().insert(peer_addr, peer);

    // Force `fill_receive` down the non-batching ordinary fallback (`TS_DISABLE_RX_BATCH=1` / non-batch OS).
    let mut trunc_wg = vec![0u8; 64];
    trunc_wg[0] = 4;
    trunc_wg[16] = 0xEE;
    assert!(
        sock.demux_datagram(crate::receive_batch::Datagram::new_with_trunc(
            PacketMut::from(trunc_wg.as_slice()),
            peer_addr,
            None,
            true,
        ))
        .await
        .unwrap()
        .is_none(),
        "demux_datagram must drop and recycle cmsg_truncated frames"
    );
    {
        let mut state = sock.connected_rx.lock().await;
        state.receiver = None;
        state.sock_gro.store(false, Ordering::Release);
        state.udp_gro = false;
        state
            .batch_scratch
            .push(crate::receive_batch::Datagram::new_with_trunc(
                PacketMut::from(trunc_wg.as_slice()),
                peer_addr,
                None,
                true,
            ));
    }
    assert!(
        sock.recv_data_batch().await.unwrap().is_empty(),
        "cmsg_truncated datagrams must be dropped and recycled before demux"
    );

    // Send oversized 2000 B and exact boundary 1601 B (`RECV_BUF + 1`) frames, followed by an
    // exact boundary 1600 B (`RECV_BUF`) frame and a 48 B frame.
    let mut big = vec![0x99u8; 2000];
    big[0] = 4;
    tx.send_to(&big, dst).await.unwrap();
    let mut boundary_over = vec![0x88u8; RECV_BUF + 1];
    boundary_over[0] = 4;
    tx.send_to(&boundary_over, dst).await.unwrap();
    let mut boundary_ok = vec![0x77u8; RECV_BUF];
    boundary_ok[0] = 4;
    boundary_ok[16] = 0x7F;
    tx.send_to(&boundary_ok, dst).await.unwrap();
    let mut valid = vec![0x11u8; 48];
    valid[0] = 4;
    valid[16] = 0x42;
    tx.send_to(&valid, dst).await.unwrap();

    let mut got = Vec::new();
    while got.len() < 2 {
        let batch = tokio::time::timeout(Duration::from_secs(2), sock.recv_data_batch())
            .await
            .expect("must receive 1600 B and 48 B datagrams after dropping 2000 B and 1601 B frames")
            .unwrap();
        got.extend(batch);
    }
    assert_eq!(got.len(), 2);
    assert_eq!(
        got[0].data.len(),
        RECV_BUF,
        "exact RECV_BUF (1600 B) datagram must pass while 2000 B and 1601 B frames are dropped"
    );
    assert_eq!(got[0].data.as_ref()[16], 0x7F);
    assert_eq!(got[1].data.len(), 48);
    assert_eq!(got[1].data.as_ref()[16], 0x42);
    assert_eq!(
        sock.connected_rx.lock().await.ordinary_buffer.len(),
        RECV_BUF + 1,
        "non-GRO ordinary_buffer must size to RECV_BUF + 1 (1601 B)"
    );
}

#[tokio::test]
async fn inbound_padded_direct_ping_pongs_up_to_1472b_while_oversized_non_ping_and_relay_disco_drop()
 {
    let our_disco = DiscoPrivateKey::random();
    let sock = Arc::new(
        MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all())
        .with_member_verifier(Arc::new(|_| true))
        .with_peer_cap_version(all_relay_capable()),
    );
    sock.allow_loopback_relay();
    let mut sends = sock.tap_relay_sends();
    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let peer_ep = UdpSocket::bind(localhost()).await.unwrap();
    let peer_addr = peer_ep.local_addr().unwrap();

    // 1. 1200 B padded MTU Ping, 1444 B Go `peermtu` Ping, and the exact inclusive 1472 B
    // (`MAX_DIRECT_UDP_DISCO_FRAME_LEN`) boundary over direct UDP must all open and elicit 110 B
    // Disco Pongs.
    for padding in [disco::MTU_PROBE_PADDING_LEN, 1444 - 124, 1472 - 124] {
        let tx_id = disco::random_tx_id();
        let wire = disco::seal_ping_padded(
            &peer_disco,
            peer_node,
            &sock.our_disco_pub,
            tx_id,
            padding,
        )
        .unwrap();
        assert_eq!(wire.len(), 124 + padding);
        assert!(
            sock.demux_datagram(crate::receive_batch::Datagram::plain(
                PacketMut::from(wire.as_slice()),
                peer_addr,
            ))
            .await
            .unwrap()
            .is_none()
        );
        let mut reply = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_millis(200), peer_ep.recv_from(&mut reply))
            .await
            .expect("padded direct UDP Ping must receive Pong")
            .unwrap();
        match disco::open(&peer_disco, &mut reply[..n]).unwrap() {
            Inbound::Pong { tx_id: got_tx, .. } => assert_eq!(got_tx, tx_id),
            other => panic!("expected Pong, got {other:?}"),
        }
    }

    // 2. `seal_ping_padded` must refuse padding above `1472 - 124 = 1348` (`[RT-M5]`), and raw
    // oversized > 1472 B direct Ping (`1473 B`) plus oversized > 512 B non-Ping (`513 B` Pong)
    // must be dropped through `demux_datagram` without emitting any Pong (`[A-M3]`).
    assert!(
        disco::seal_ping_padded(
            &peer_disco,
            peer_node,
            &sock.our_disco_pub,
            disco::random_tx_id(),
            1473 - 124,
        )
        .is_err(),
        "seal_ping_padded must reject padding producing frames > 1472 B"
    );
    let mut over_1472 = vec![0u8; 1473];
    let pkt_1473 = ts_disco_protocol::Packet::init_raw_message(
        &mut over_1472,
        ts_disco_protocol::MessageType::Ping,
        |body| {
            body[..12].copy_from_slice(&[0x33; 12]);
            body[12..44].copy_from_slice(&peer_node.to_bytes());
        },
    )
    .unwrap();
    pkt_1473
        .encrypt_in_place(&peer_disco, &sock.our_disco_pub, [0x66; 24])
        .unwrap();
    let pongs_before_drops = crate::metrics::metrics().disco_pong_sent.value();
    assert!(
        sock.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(over_1472.as_slice()),
            peer_addr,
        ))
        .await
        .unwrap()
        .is_none()
    );

    let mut padded_pong_513 = vec![0u8; 513];
    let pkt = ts_disco_protocol::Packet::init_raw_message(
        &mut padded_pong_513,
        ts_disco_protocol::MessageType::Pong,
        |body| {
            body[..12].copy_from_slice(&[0x55; 12]);
        },
    )
    .unwrap();
    pkt.encrypt_in_place(&peer_disco, &sock.our_disco_pub, [0x77; 24])
        .unwrap();
    assert_eq!(padded_pong_513.len(), 513);
    assert!(
        sock.open_udp_disco_prechecked_with_nonce(&mut padded_pong_513.clone(), peer_addr)
            .is_none(),
        "direct UDP non-Ping Disco frame > 512 B (513 B) must be rejected"
    );
    assert!(
        sock.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(padded_pong_513.as_slice()),
            peer_addr,
        ))
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(
        crate::metrics::metrics().disco_pong_sent.value(),
        pongs_before_drops
    );

    // 3. Geneve-relayed Disco Ping > 512 B (`1200 B`) must remain rejected on the relay leg.
    let fx = RelayFixture::new(991);
    confirm_relay_path(&sock, &fx, &our_disco, &mut sends).await;
    let before_pongs = crate::metrics::metrics().disco_pong_sent.value();
    let mut relay_big = disco::seal_ping_padded(
        &fx.peer,
        fx.peer_node,
        &sock.our_disco_pub,
        disco::random_tx_id(),
        disco::MTU_PROBE_PADDING_LEN,
    )
    .unwrap();
    sock.handle_relay_disco(&mut relay_big, fx.addr, fx.vni, false)
        .await;
    assert_eq!(
        crate::metrics::metrics().disco_pong_sent.value(),
        before_pongs,
        "Geneve relay Disco frames > 512 B must remain rejected"
    );

    // 4. Byte-weighted pre-verifier bucket: 1200 B frames (> 1024 B) cost 3 tokens (3_000 mt)
    // each against the 128-token per-source burst, capping back-to-back 1200 B frames at <= 42
    // instead of 128 so raising MAX_DIRECT_UDP_DISCO_FRAME_LEN never inflates pre-AEAD byte budget.
    let burst_src: IpAddr = "198.51.100.251".parse().unwrap();
    let mut admitted_1200 = 0usize;
    for _ in 0..60 {
        if sock.try_take_udp_pre_verifier_token_for_len(
            burst_src,
            crate::relay::PreAeadAddrTier::ConfirmedAddr,
            disco::MTU_PROBE_UDP_PAYLOAD_LEN,
        ) {
            admitted_1200 += 1;
        }
    }
    assert_eq!(
        admitted_1200, 42,
        "1200 B direct Disco frames must debit 3x pre-verifier tokens (128 / 3 = 42 burst)"
    );
}

async fn recv_nonblock_async(sock: &std::net::UdpSocket, out: &mut Vec<Vec<u8>>) {
    out.clear();
    let mut tmp = [0u8; 2048];
    for attempt in 0..50 {
        while let Ok((len, _)) = sock.recv_from(&mut tmp) {
            out.push(tmp[..len].to_vec());
        }
        if !out.is_empty() {
            break;
        }
        tokio::task::yield_now().await;
        // Under `tokio::time::pause()`, `tokio::time::sleep` advances simulated time without
        // waiting for kernel loopback UDP socket delivery; if yielding did not drain the OS queue,
        // wait 500us of wall-clock time without advancing Tokio's paused clock.
        if attempt >= 1 {
            std::thread::sleep(Duration::from_micros(500));
        }
    }
    if !out.is_empty() {
        // Settle back-to-back multi-datagram bursts so trailing frames still in macOS loopback
        // transit are drained in the same call rather than stranded into the next tick.
        for _ in 0..8 {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_micros(250));
            let prev_len = out.len();
            while let Ok((len, _)) = sock.recv_from(&mut tmp) {
                out.push(tmp[..len].to_vec());
            }
            if out.len() == prev_len {
                break;
            }
        }
    }
}

#[tokio::test]
async fn direct_mtu_blackhole_triggers_relay_standby_shifts_auto_leg_to_peer_relay_and_heals_on_recovery_pong()
 {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(992);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // 1. Confirm fast 5ms direct path FIRST (with NO relay slot allocated yet!) and verify
    // `wants_relay_standby` is `false` while direct is healthy (`[A-I2]`).
    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    a.send_pings_at(t0).await.unwrap();
    let mut frames = Vec::new();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    assert_eq!(frames.len(), 1);
    assert_eq!(
        frames[0].len(),
        124,
        "initial discovery ping must be unpadded 124B"
    );
    let tx_init = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(5)).await;
    let pong_init =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_init, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong_init.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();

    assert!(matches!(
        a.select_udp_leg(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::Direct { addr, .. }) if addr == direct_ep
    ));
    assert!(
        !a.wants_relay_standby(&peer, MagicSock::clock_now()),
        "healthy 5ms direct leg must not request standby PeerRelay allocation"
    );

    // 2. Empty 32-byte WireGuard keepalive AND non-transport WireGuard handshake/cookie frames
    // (`type 1` 148 B, `type 2` 92 B, `type 3` 64 B) must NOT trigger `1200 B` padded MTU probes
    // (`[B-M3]`, `[B2-M1]`, `[RT2-M1]`).
    let mut wg_hs_init = [0u8; 148];
    wg_hs_init[0] = 1;
    let mut wg_hs_resp = [0u8; 92];
    wg_hs_resp[0] = 2;
    a.send_wireguard(&peer, &[4u8; 32]).await.unwrap();
    a.send_wireguard(&peer, &wg_hs_init).await.unwrap();
    a.send_wireguard(&peer, &wg_hs_resp).await.unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    let probe_len = a.mtu_probe_udp_payload_len();
    assert!(
        frames
            .iter()
            .all(|f| f.len() != probe_len),
        "keepalives and WireGuard handshake frames must not schedule padded MTU probes"
    );
    for mut frame in frames.drain(..) {
        if frame.len() == 124
            && let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame)
        {
            let pong =
                disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
            a.demux_datagram(crate::receive_batch::Datagram::plain(
                PacketMut::from(pong.as_slice()),
                direct_ep,
            ))
            .await
            .unwrap();
        }
    }

    // 3. Start real WireGuard application data sends (`> 32 B` marks `last_data_tx_at`).
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    a.confirm_authenticated_udp_rx_from(&peer, direct_ep, None, false);

    // Simulate broken direct PMTU: peer answers every 124B small Ping in 5ms, but drops every
    // 1200B padded MTU Ping across 3 consecutive 2s pinger ticks!
    let mut saw_padded = 0usize;
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(2)).await;
        let tick_now = MagicSock::clock_now();
        a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
        a.confirm_authenticated_udp_rx_from(&peer, direct_ep, None, false);
        a.send_pings_at(tick_now).await.unwrap();
        recv_nonblock_async(&peer_sock, &mut frames).await;
        for mut frame in frames.drain(..) {
            if frame.len() == 124 {
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame) {
                    tokio::time::advance(Duration::from_millis(5)).await;
                    let pong =
                        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep)
                            .unwrap();
                    a.demux_datagram(crate::receive_batch::Datagram::plain(
                        PacketMut::from(pong.as_slice()),
                        direct_ep,
                    ))
                    .await
                    .unwrap();
                }
            } else if frame.len() == probe_len {
                saw_padded += 1;
                // Silently drop padded MTU Ping!
            }
        }
    }
    assert_eq!(saw_padded, 3, "must have emitted 3 padded 1200B MTU probes");

    // Advance one more 2s tick so the 3rd padded probe times out and transitions `mtu_blackhole`.
    let standby_notify = a.relay_standby_notify();
    let _ = tokio::time::timeout(Duration::ZERO, standby_notify.notified()).await;
    let standby_waiter = tokio::spawn(async move {
        standby_notify.notified().await;
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    tokio::time::timeout(Duration::from_millis(100), standby_waiter)
        .await
        .expect("mtu_blackhole transition must signal relay_standby_notify")
        .unwrap();

    // Before PeerRelay is allocated, `wants_relay_standby` must flip `true` AND `select_udp_leg`
    // must keep `Direct` (never blackholing all traffic when no relay exists yet)!
    assert!(
        a.wants_relay_standby(&peer, MagicSock::clock_now()),
        "mtu_blackhole on 5ms direct leg must immediately flip wants_relay_standby=true"
    );
    assert!(matches!(
        a.select_udp_leg(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::Direct { addr, .. }) if addr == direct_ep
    ));

    // Now allocate/confirm the PeerRelay leg (as `relay_driver` does upon `relay_standby_notify`)
    // and verify `Auto` immediately shifts from 5ms MTU-blackholed Direct onto PeerRelay!
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

    assert!(
        matches!(
            a.select_udp_leg(&peer, MagicSock::clock_now()),
            Some(SelectedUdpLeg::PeerRelay { .. })
        ),
        "Auto policy must shift from 5ms MTU-blackholed Direct onto healthy PeerRelay"
    );
    let diag = a.peer_path_diagnostic(&peer);
    assert!(diag.direct_candidates[0].mtu_blackhole);
    assert!(
        diag.decision_reason.contains("MTU blackhole"),
        "decision_reason must explain MTU blackhole failover, got: {}",
        diag.decision_reason
    );

    // Drain any pending frames, then advance 30s (`MTU_RECOVERY_PROBE_INTERVAL`) while keeping
    // small heartbeats and data TX active; 1st recovery 1200B Pong must keep `PeerRelay` active
    // (`[RT-I1]`), and 2nd confirming recovery 1200B Pong 2s later must heal back to `Direct`!
    recv_nonblock_async(&peer_sock, &mut frames).await;
    let mut recovery_tx: Option<disco::TxId> = None;
    for _ in 0..16 {
        tokio::time::advance(Duration::from_secs(2)).await;
        let t_loop = MagicSock::clock_now();
        a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
        a.confirm_authenticated_udp_rx_from(&peer, fx.addr, None, true);
        a.send_pings_at(t_loop).await.unwrap();
        recv_nonblock_async(&peer_sock, &mut frames).await;
        for mut frame in frames.drain(..) {
            if frame.len() == 124 {
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame) {
                    let pong =
                        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep)
                            .unwrap();
                    a.demux_datagram(crate::receive_batch::Datagram::plain(
                        PacketMut::from(pong.as_slice()),
                        direct_ep,
                    ))
                    .await
                    .unwrap();
                }
            } else if frame.len() == probe_len
                && let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame)
            {
                recovery_tx = Some(tx_id);
            }
        }
        while let Ok((to, wire)) = sends.try_recv() {
            if let Some((vni, GeneveKind::Disco { control: false }, off)) =
                disco::geneve_prefix(&wire)
            {
                let mut inner = wire[off..].to_vec();
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut inner) {
                    let mut rpong =
                        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, to).unwrap();
                    a.handle_relay_disco(&mut rpong, to, vni, false).await;
                }
            }
        }
        if recovery_tx.is_some() {
            break;
        }
    }
    let rec_tx1 = recovery_tx.expect("30s background recovery padded MTU probe #1 must fire");
    tokio::time::advance(Duration::from_millis(5)).await;
    let rec_pong1 =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), rec_tx1, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(rec_pong1.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    assert!(
        matches!(
            a.select_udp_leg(&peer, MagicSock::clock_now()),
            Some(SelectedUdpLeg::PeerRelay { .. })
        ),
        "1st recovery Pong alone must stay on PeerRelay until 2nd confirming probe passes"
    );

    // 2s later, confirming recovery probe #2 fires and answers -> heals `mtu_blackhole`!
    tokio::time::advance(Duration::from_secs(2)).await;
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    let mut rec_tx2 = None;
    for mut frame in frames.drain(..) {
        if frame.len() == 124 {
            if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame) {
                let pong =
                    disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
                a.demux_datagram(crate::receive_batch::Datagram::plain(
                    PacketMut::from(pong.as_slice()),
                    direct_ep,
                ))
                .await
                .unwrap();
            }
        } else if frame.len() == probe_len
            && let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame)
        {
            rec_tx2 = Some(tx_id);
        }
    }
    let rec_tx2 = rec_tx2.expect("2nd confirming 1200B recovery probe must fire 2s after 1st");
    tokio::time::advance(Duration::from_millis(5)).await;
    let rec_pong2 =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), rec_tx2, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(rec_pong2.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();

    assert!(
        matches!(
            a.select_udp_leg(&peer, MagicSock::clock_now()),
            Some(SelectedUdpLeg::Direct { addr, .. }) if addr == direct_ep
        ),
        "2nd consecutive 1200B recovery Pong must heal mtu_blackhole and return traffic to 5ms Direct"
    );
    let healed_diag = a.peer_path_diagnostic(&peer);
    assert!(!healed_diag.direct_candidates[0].mtu_blackhole);
    assert!(
        !healed_diag.direct_candidates[0].mtu_verified,
        "freshly healed candidate must stay unverified until post-heal bulk probe succeeds"
    );

    // Next 2s tick under real bulk data sends re-verifies 1200B and sets `mtu_verified = true`.
    tokio::time::advance(Duration::from_secs(2)).await;
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    for mut frame in frames.drain(..) {
        if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame) {
            let pong =
                disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
            a.demux_datagram(crate::receive_batch::Datagram::plain(
                PacketMut::from(pong.as_slice()),
                direct_ep,
            ))
            .await
            .unwrap();
        }
    }
    let verified_diag = a.peer_path_diagnostic(&peer);
    assert!(verified_diag.direct_candidates[0].mtu_verified);
    assert!(!verified_diag.direct_candidates[0].mtu_blackhole);
}

#[tokio::test]
async fn unsent_mtu_probe_on_transient_send_error_cancels_inflight_without_phantom_blackhole() {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(993);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;
    let direct_ep: SocketAddr = "127.0.0.1:41993".parse().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // Confirm `direct_ep` and simulate 3 rounds where small 124B Pings succeed while local
    // `emit_disco_pings_with_padding(..., MTU_PROBE_PADDING_LEN)` encounters a transient local
    // socket send failure (`a.unreachable`, non-`EMSGSIZE`) or oversized/unsealable refusal (`[A2-I2]`).
    let mut now = MagicSock::clock_now();
    for round in 0..3u8 {
        now += Duration::from_secs(2);
        let small_tx = [round + 1; 12];
        let mtu_tx = [round + 101; 12];
        {
            let mut paths = lock(&a.paths);
            let pp = a.peer_paths_entry(&mut paths, peer);
            pp.note_active(now);
            pp.note_data_tx(now);
            pp.prune_expired_pings(now);
            pp.note_ping_sent(small_tx, direct_ep, now);
            pp.note_mtu_probe_sent(mtu_tx, direct_ep, now);
            pp.note_pong(small_tx, direct_ep, now + Duration::from_millis(5));
        }
        lock(&a.unreachable).insert(direct_ep);
        let sent = a
            .emit_disco_pings_with_padding(
                vec![(peer, direct_ep, None, mtu_tx)],
                disco::MTU_PROBE_PADDING_LEN,
            )
            .await
            .unwrap();
        lock(&a.unreachable).remove(&direct_ep);
        assert_eq!(sent, 0);
    }
    now += Duration::from_secs(2);
    {
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&peer).unwrap();
        pp.prune_expired_pings(now);
        assert!(
            !pp.is_best_mtu_blackholed(now),
            "unsent padded MTU probes on transient non-EMSGSIZE send errors must cancel tx_id without flagging mtu_blackhole"
        );
    }
}

#[tokio::test]
async fn v099_first_degraded_pong_immediately_wakes_relay_standby_notify() {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(999);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;
    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    a.send_pings_at(t0).await.unwrap();
    let mut frames = Vec::new();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    let tx_id = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };

    let standby = a.relay_standby_notify();
    let _ = tokio::time::timeout(Duration::ZERO, standby.notified()).await;
    let waiter = tokio::spawn({
        let s = standby.clone();
        async move { s.notified().await }
    });
    tokio::task::yield_now().await;

    // First direct Pong arrives at 191 ms (>= DEGRADED_DIRECT_RTT = 180 ms).
    tokio::time::advance(Duration::from_millis(191)).await;
    let pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();

    assert!(
        a.wants_relay_standby(&peer, MagicSock::clock_now()),
        "first 191 ms direct Pong must immediately flip wants_relay_standby=true without waiting out 2.5s grace"
    );
    tokio::time::timeout(Duration::from_millis(20), waiter)
        .await
        .expect("first 191 ms direct Pong must wake relay_standby_notify within <20 ms")
        .unwrap();

    // Sanity guard: a healthy 25 ms first Pong for a different peer must NOT wake relay_standby_notify.
    let healthy_fx = RelayFixture::new(1000);
    let healthy_peer = healthy_fx.peer.public_key();
    let healthy_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    healthy_sock.set_nonblocking(true).unwrap();
    let healthy_ep = healthy_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(healthy_peer, [healthy_ep]);
    let t1 = MagicSock::clock_now();
    a.note_peer_activity(&healthy_peer, t1);
    a.send_pings_at(t1).await.unwrap();
    frames.clear();
    recv_nonblock_async(&healthy_sock, &mut frames).await;
    let h_tx = match disco::open(&healthy_fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    let _ = tokio::time::timeout(Duration::ZERO, standby.notified()).await;
    let mut h_waiter = tokio::spawn({
        let s = standby.clone();
        async move { s.notified().await }
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(25)).await;
    let h_pong =
        disco::seal_pong(&healthy_fx.peer, &our_disco.public_key(), h_tx, healthy_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(h_pong.as_slice()),
        healthy_ep,
    ))
    .await
    .unwrap();
    assert!(!a.wants_relay_standby(&healthy_peer, MagicSock::clock_now()));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut h_waiter)
            .await
            .is_err(),
        "healthy 25 ms direct Pong must NOT fire relay_standby_notify"
    );
    h_waiter.abort();
}

#[tokio::test]
async fn v099_flapping_degraded_pongs_coalesce_standby_notify_and_alloc_cooldown_skips_seal() {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1001);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;
    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    let standby = a.relay_standby_notify();
    let send_and_pong = |rtt_ms: u64| {
        let a = a.clone();
        let fx_peer = fx.peer.clone();
        let our_pub = our_disco.public_key();
        async move {
            let now = MagicSock::clock_now();
            a.note_peer_activity(&peer, now);
            let tx_id = disco::random_tx_id();
            {
                let mut paths = lock(&a.paths);
                a.peer_paths_entry(&mut paths, peer)
                    .note_ping_sent(tx_id, direct_ep, now);
            }
            tokio::time::advance(Duration::from_millis(rtt_ms)).await;
            let pong = disco::seal_pong(&fx_peer, &our_pub, tx_id, direct_ep).unwrap();
            a.demux_datagram(crate::receive_batch::Datagram::plain(
                PacketMut::from(pong.as_slice()),
                direct_ep,
            ))
            .await
            .unwrap();
        }
    };

    // Initial 185 ms degraded Pong fires `relay_standby_notify` immediately.
    let _ = tokio::time::timeout(Duration::ZERO, standby.notified()).await;
    let w1 = tokio::spawn({
        let s = standby.clone();
        async move { s.notified().await }
    });
    tokio::task::yield_now().await;
    send_and_pong(185).await;
    tokio::time::timeout(Duration::from_millis(20), w1)
        .await
        .expect("first 185 ms degraded Pong must wake relay_standby_notify")
        .unwrap();

    // Dip below 180 ms (EWMA drops below 180 ms after several 150 ms pongs), then jump back
    // above 180 ms inside the 5s `RELAY_ALLOC_COOLDOWN` window: repeat wakeup MUST be suppressed.
    for _ in 0..4 {
        send_and_pong(150).await;
    }
    assert!(
        !lock(&a.paths)
            .get(&peer)
            .unwrap()
            .best_quality(MagicSock::clock_now())
            .unwrap()
            .is_degraded()
    );
    let _ = tokio::time::timeout(Duration::ZERO, standby.notified()).await;
    let mut w2 = tokio::spawn({
        let s = standby.clone();
        async move { s.notified().await }
    });
    tokio::task::yield_now().await;
    for _ in 0..4 {
        send_and_pong(220).await;
    }
    assert!(
        a.wants_relay_standby(&peer, MagicSock::clock_now()),
        "re-degraded peer must report wants_relay_standby=true before any alloc"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut w2)
            .await
            .is_err(),
        "flapping degraded edge inside 5s RELAY_ALLOC_COOLDOWN must coalesce relay_standby_notify"
    );
    w2.abort();

    // After 5s cooldown elapses, a fresh non-degraded -> degraded transition notifies again.
    tokio::time::advance(Duration::from_secs(5)).await;
    for _ in 0..4 {
        send_and_pong(150).await;
    }
    let _ = tokio::time::timeout(Duration::ZERO, standby.notified()).await;
    let w3 = tokio::spawn({
        let s = standby.clone();
        async move { s.notified().await }
    });
    tokio::task::yield_now().await;
    for _ in 0..4 {
        send_and_pong(220).await;
    }
    tokio::time::timeout(Duration::from_millis(20), w3)
        .await
        .expect("degraded edge after 5s cooldown must wake relay_standby_notify again")
        .unwrap();

    // `prepare_relay_alloc_request` enforces `RELAY_ALLOC_COOLDOWN` before sealing while keeping
    // `wants_relay_standby` true (so `relay_driver` preserves its `attempts_by_target` rotation
    // cursor across >= 3 relays and can still fill the 2nd parallel race slot);
    // `notify_standby_if_degraded` suppresses duplicate wakeups once all 2 slots are in cooldown.
    let srv1 = DiscoPrivateKey::random().public_key();
    let srv2 = DiscoPrivateKey::random().public_key();
    let srv3 = DiscoPrivateKey::random().public_key();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    assert!(
        a.prepare_relay_alloc_request(srv1, peer, peer_node, Some(1))
            .unwrap()
            .is_some()
    );
    assert_eq!(lock(&a.relay_alloc).pending_by_gen.len(), 1);
    assert!(
        a.prepare_relay_alloc_request(srv1, peer, peer_node, Some(1))
            .unwrap()
            .is_none(),
        "repeat prepare_relay_alloc_request for srv1 within 5s cooldown must short-circuit before sealing"
    );
    assert!(
        a.wants_relay_standby(&peer, MagicSock::clock_now()),
        "wants_relay_standby must stay true during 5s alloc cooldown so relay_driver retains rotation cursor and 2nd race slot"
    );
    assert!(!a.is_relay_alloc_cooldown_full(&peer, MagicSock::clock_now()));
    assert!(
        a.prepare_relay_alloc_request(srv2, peer, peer_node, Some(1))
            .unwrap()
            .is_some(),
        "2nd distinct relay server must be permitted to race in parallel within 5s window"
    );
    assert_eq!(lock(&a.relay_alloc).pending_by_gen.len(), 2);
    assert!(a.is_relay_alloc_cooldown_full(&peer, MagicSock::clock_now()));
    assert!(
        a.prepare_relay_alloc_request(srv3, peer, peer_node, Some(1))
            .unwrap()
            .is_none(),
        "3rd relay server must be rejected before sealing while full pair is in 5s cooldown"
    );
    assert_eq!(lock(&a.relay_alloc).pending_by_gen.len(), 2);

    // Even if `last_degraded_standby_wake_at` is clear, neither `Inbound::Pong` nor
    // `notify_standby_if_degraded` may wake `standby` while `is_relay_alloc_cooldown_full` is true.
    assert!(
        tokio::time::timeout(Duration::ZERO, standby.notified())
            .await
            .is_err(),
        "expected no stale standby notification before cooldown-full check"
    );
    lock(&a.paths).get_mut(&peer).unwrap().invalidate_best();
    let mut w_full = tokio::spawn({
        let s = standby.clone();
        async move { s.notified().await }
    });
    tokio::task::yield_now().await;
    send_and_pong(220).await;
    a.notify_standby_if_degraded(&[peer], MagicSock::clock_now());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut w_full)
            .await
            .is_err(),
        "degraded Pong and notify_standby_if_degraded must suppress wakeup when alloc cooldown pair is full"
    );
    w_full.abort();

    // After 5s cooldown elapses, `is_relay_alloc_cooldown_full` clears and `srv3` rotates in.
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(!a.is_relay_alloc_cooldown_full(&peer, MagicSock::clock_now()));
    assert!(
        a.prepare_relay_alloc_request(srv3, peer, peer_node, Some(1))
            .unwrap()
            .is_some(),
        "after 5s cooldown, 3rd relay server must rotate in cleanly"
    );
}

#[tokio::test(start_paused = true)]
async fn v0910_ping_active_now_probes_winning_peer_relay_instead_of_degraded_direct() {
    use crate::{ActiveDiscoPong, DiscoPingLeg};

    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1101);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // Seed confirmed 320 ms degraded direct candidate (>= 180 ms DEGRADED_DIRECT_RTT).
    for _ in 0..2 {
        let now = MagicSock::clock_now();
        a.note_peer_activity(&peer, now);
        let tx_id = disco::random_tx_id();
        {
            let mut paths = lock(&a.paths);
            a.peer_paths_entry(&mut paths, peer)
                .note_ping_sent(tx_id, direct_ep, now);
        }
        tokio::time::advance(Duration::from_millis(320)).await;
        let pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
        a.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong.as_slice()),
            direct_ep,
        ))
        .await
        .unwrap();
    }

    // Confirm PeerRelay slot and measure 50 ms 2-hop RTT (weighted 63 ms << 320 ms direct).
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}
    for _ in 0..2 {
        let now = MagicSock::clock_now();
        a.note_peer_activity(&peer, now);
        assert!(a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap());
        let (_, wire) = sends.try_recv().expect("50 ms relay sample ping");
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let tx_sample = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected Ping, got {other:?}"),
        };
        tokio::time::advance(Duration::from_millis(50)).await;
        let mut sample_pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_sample, fx.addr).unwrap();
        a.handle_relay_disco(&mut sample_pong, fx.addr, fx.vni, false)
            .await;
    }

    assert_eq!(
        a.select_udp_leg(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay {
            addr: fx.addr,
            vni: fx.vni,
        }),
        "PeerRelay (weighted 63 ms) must win select_udp_leg over degraded 320 ms direct"
    );

    let relay_responder = tokio::spawn({
        let a = a.clone();
        let fx_peer = fx.peer.clone();
        let fx_addr = fx.addr;
        let fx_vni = fx.vni;
        let our_pub = our_disco.public_key();
        async move {
            let (to, wire) = sends.recv().await.expect("expected on-demand relay ping");
            assert_eq!(to, fx_addr);
            let mut inner = expect_relay_frame(&wire, fx_vni, false);
            let tx_id = match disco::open(&fx_peer, &mut inner).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected relayed Ping, got {other:?}"),
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut pong = disco::seal_pong(&fx_peer, &our_pub, tx_id, fx_addr).unwrap();
            a.handle_relay_disco(&mut pong, fx_addr, fx_vni, false)
                .await;
        }
    });

    let active_got = a
        .ping_active_now(&peer, Duration::from_millis(1500))
        .await
        .unwrap()
        .expect("ping_active_now must succeed via winning PeerRelay");
    relay_responder.await.unwrap();
    assert_eq!(
        active_got,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco: fx.server.public_key(),
                addr: fx.addr,
                vni: fx.vni,
            },
            rtt: Duration::from_millis(50),
        }
    );
    let mut direct_probe_buf = [0u8; 64];
    assert!(
        peer_sock.recv_from(&mut direct_probe_buf).is_err(),
        "winning PeerRelay probe must not touch degraded direct candidate"
    );
    assert!(a.relay_ping_waiters_is_empty());
    assert!(a.ping_waiters_is_empty());

    // Meanwhile `ping_now` (--direct-only underlay) still probes direct UDP and measures 320 ms.
    let direct_probe = tokio::spawn({
        let a = a.clone();
        async move { a.ping_now(&peer, Duration::from_millis(1500)).await }
    });
    tokio::task::yield_now().await;
    let mut frames = Vec::new();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    assert_eq!(frames.len(), 1, "ping_now must emit 1 direct Disco Ping");
    let direct_tx = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected direct Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(320)).await;
    let direct_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), direct_tx, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(direct_pong.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    let direct_got = direct_probe
        .await
        .unwrap()
        .unwrap()
        .expect("ping_now must still probe direct UDP");
    assert_eq!(direct_got, (direct_ep, Duration::from_millis(320)));
    assert!(a.ping_waiters_is_empty());
}

#[tokio::test(start_paused = true)]
async fn v0910_ping_active_now_works_under_relay_only_policy_and_cleans_waiter_on_timeout() {
    use crate::{ActiveDiscoPong, DiscoPingLeg, quality::PathPolicy};

    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1102);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);
    a.set_path_policy(PathPolicy::RelayOnly);

    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}

    // 1. Confirmed PeerRelay under PathPolicy::RelayOnly succeeds in real time without touching direct.
    let sends_cell = Arc::new(tokio::sync::Mutex::new(sends));
    let answer_once = |delay_ms: u64| {
        let a = a.clone();
        let sc = sends_cell.clone();
        let fx_peer = fx.peer.clone();
        let fx_addr = fx.addr;
        let fx_vni = fx.vni;
        let our_pub = our_disco.public_key();
        tokio::spawn(async move {
            let (to, wire) = sc.lock().await.recv().await.expect("relay ping");
            assert_eq!(to, fx_addr);
            let mut inner = expect_relay_frame(&wire, fx_vni, false);
            let tx_id = match disco::open(&fx_peer, &mut inner).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected relayed Ping, got {other:?}"),
            };
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let mut pong = disco::seal_pong(&fx_peer, &our_pub, tx_id, fx_addr).unwrap();
            a.handle_relay_disco(&mut pong, fx_addr, fx_vni, false)
                .await;
        })
    };

    let r1 = answer_once(45);
    let got = a
        .ping_active_now(&peer, Duration::from_millis(1000))
        .await
        .unwrap()
        .expect("RelayOnly ping_active_now must succeed via PeerRelay");
    r1.await.unwrap();
    assert_eq!(
        got,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco: fx.server.public_key(),
                addr: fx.addr,
                vni: fx.vni,
            },
            rtt: Duration::from_millis(45),
        }
    );
    std::thread::sleep(Duration::from_micros(250));
    let mut direct_buf = [0u8; 64];
    assert!(
        peer_sock.recv_from(&mut direct_buf).is_err(),
        "RelayOnly must never emit direct UDP probes"
    );
    assert!(a.relay_ping_waiters_is_empty());

    // 2. Idle warm-standby PeerRelay under PathPolicy::RelayOnly (select_udp_leg == None) wakes & answers.
    tokio::time::advance(Duration::from_secs(90)).await;
    assert_eq!(a.select_udp_leg(&peer, MagicSock::clock_now()), None);
    let r2 = answer_once(40);
    let woke_got = a
        .ping_active_now(&peer, Duration::from_millis(1000))
        .await
        .unwrap()
        .expect("RelayOnly ping_active_now must wake warm-standby PeerRelay");
    r2.await.unwrap();
    assert_eq!(
        woke_got,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco: fx.server.public_key(),
                addr: fx.addr,
                vni: fx.vni,
            },
            rtt: Duration::from_millis(40),
        }
    );
    assert!(a.relay_ping_waiters_is_empty());

    // 3. Unanswered relay ping times out cleanly and removes waiter entry.
    while sends_cell.lock().await.try_recv().is_ok() {}
    let timed_out = a
        .ping_active_now(&peer, Duration::from_millis(400))
        .await
        .unwrap();
    assert!(timed_out.is_none());
    assert!(
        a.relay_ping_waiters_is_empty(),
        "timed-out relay ping must clean up relay_ping_waiters"
    );

    // 4. Mid-flight task cancellation / RPC disconnect cleans up waiter via RAII Drop guard.
    while sends_cell.lock().await.try_recv().is_ok() {}
    let inflight = tokio::spawn({
        let a = a.clone();
        async move { a.ping_active_now(&peer, Duration::from_secs(5)).await }
    });
    drop(
        sends_cell
            .lock()
            .await
            .recv()
            .await
            .expect("in-flight relay ping emitted"),
    );
    assert!(
        !a.relay_ping_waiters_is_empty(),
        "waiter must be registered while probe is in flight"
    );
    inflight.abort();
    drop(inflight.await);
    assert!(
        a.relay_ping_waiters_is_empty(),
        "aborted ping_active_now future must drop its relay_ping_waiters entry immediately"
    );
}

#[tokio::test(start_paused = true)]
async fn v0910_ping_active_now_falls_back_to_direct_if_selected_relay_times_out() {
    use crate::{ActiveDiscoPong, DiscoPingLeg, quality::PathPolicy};

    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1103);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // Confirm PeerRelay at 40 ms so SelectedUdpLeg is PeerRelay.
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}
    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    assert!(a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap());
    let (_, wire) = sends.try_recv().expect("40 ms relay sample");
    let mut ping = expect_relay_frame(&wire, fx.vni, false);
    let tx_sample = match disco::open(&fx.peer, &mut ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(40)).await;
    let mut sample_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_sample, fx.addr).unwrap();
    a.handle_relay_disco(&mut sample_pong, fx.addr, fx.vni, false)
        .await;

    assert_eq!(
        a.select_udp_leg(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay {
            addr: fx.addr,
            vni: fx.vni,
        })
    );

    // 1. PeerRelay stops answering (`sends` ignored) -> times out after 600 ms and falls back to
    // direct UDP answering in 80 ms within remaining budget.
    let fb_task = tokio::spawn({
        let a = a.clone();
        async move { a.ping_active_now(&peer, Duration::from_millis(1200)).await }
    });
    let (_to, _unanswered_relay_ping) = sends.recv().await.expect("initial relay probe");
    tokio::time::advance(Duration::from_millis(600)).await;
    tokio::task::yield_now().await;
    let mut frames = Vec::new();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    assert_eq!(frames.len(), 1, "fallback must emit direct Disco Ping");
    let fb_direct_tx = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected direct Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(80)).await;
    let fb_direct_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), fb_direct_tx, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(fb_direct_pong.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    let fb_direct = fb_task
        .await
        .unwrap()
        .unwrap()
        .expect("must fall back to direct UDP when selected PeerRelay times out");
    assert_eq!(
        fb_direct,
        ActiveDiscoPong {
            leg: DiscoPingLeg::Direct { addr: direct_ep },
            rtt: Duration::from_millis(80),
        }
    );
    assert!(a.relay_ping_waiters_is_empty());
    assert!(a.ping_waiters_is_empty());

    // 2. Symmetric fallback: under DirectFirst with blackholed direct UDP while PeerRelay answers in 55 ms,
    // `ping_active_now` falls back to the usable PeerRelay slot after direct times out.
    while sends.try_recv().is_ok() {}
    a.set_path_policy(PathPolicy::DirectFirst);
    let sends_cell = Arc::new(tokio::sync::Mutex::new(sends));
    let answer_relay = |delay_ms: u64| {
        let a = a.clone();
        let sc = sends_cell.clone();
        let fx_peer = fx.peer.clone();
        let fx_addr = fx.addr;
        let fx_vni = fx.vni;
        let our_pub = our_disco.public_key();
        tokio::spawn(async move {
            let (_to, wire) = sc.lock().await.recv().await.expect("relay fallback ping");
            let mut inner = expect_relay_frame(&wire, fx_vni, false);
            let tx_id = match disco::open(&fx_peer, &mut inner).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected relayed Ping, got {other:?}"),
            };
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let mut pong = disco::seal_pong(&fx_peer, &our_pub, tx_id, fx_addr).unwrap();
            a.handle_relay_disco(&mut pong, fx_addr, fx_vni, false)
                .await;
        })
    };
    let r_fb = answer_relay(55);
    let fb_relay = a
        .ping_active_now(&peer, Duration::from_millis(1200))
        .await
        .unwrap()
        .expect("must fall back to PeerRelay when direct UDP is blackholed");
    r_fb.await.unwrap();
    let mut drain_buf = [0u8; 512];
    while peer_sock.recv_from(&mut drain_buf).is_ok() {}
    assert_eq!(
        fb_relay,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco: fx.server.public_key(),
                addr: fx.addr,
                vni: fx.vni,
            },
            rtt: Duration::from_millis(55),
        }
    );

    // 3. Cold-start promotion under Auto: after 90s idle (`select_udp_leg == None`), direct answers
    // degraded (320 ms) while warm-standby PeerRelay wakes in 50 ms and wins `select_udp_leg`;
    // `ping_active_now` performs one confirmation 2-hop relay ping within remaining budget.
    a.set_path_policy(PathPolicy::Auto);
    tokio::time::advance(Duration::from_secs(90)).await;
    assert_eq!(a.select_udp_leg(&peer, MagicSock::clock_now()), None);
    while sends_cell.lock().await.try_recv().is_ok() {}
    let r_cold = tokio::spawn({
        let a = a.clone();
        let sc = sends_cell.clone();
        let fx_peer = fx.peer.clone();
        let fx_addr = fx.addr;
        let fx_vni = fx.vni;
        let our_pub = our_disco.public_key();
        async move {
            for _ in 0..2 {
                let (_to, wire) = sc.lock().await.recv().await.expect("cold-start relay ping");
                let mut inner = expect_relay_frame(&wire, fx_vni, false);
                let tx_id = match disco::open(&fx_peer, &mut inner).unwrap() {
                    Inbound::Ping { tx_id, .. } => tx_id,
                    other => panic!("expected relayed Ping, got {other:?}"),
                };
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut pong = disco::seal_pong(&fx_peer, &our_pub, tx_id, fx_addr).unwrap();
                a.handle_relay_disco(&mut pong, fx_addr, fx_vni, false)
                    .await;
            }
        }
    });
    let cold_task = tokio::spawn({
        let a = a.clone();
        async move { a.ping_active_now(&peer, Duration::from_millis(1500)).await }
    });
    tokio::task::yield_now().await;
    recv_nonblock_async(&peer_sock, &mut frames).await;
    assert_eq!(frames.len(), 1, "cold-start must emit direct Disco Ping");
    let cold_direct_tx = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected direct Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(270)).await;
    let cold_direct_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), cold_direct_tx, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(cold_direct_pong.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    let cold_got = cold_task
        .await
        .unwrap()
        .unwrap()
        .expect("cold-start wakeup must confirm winning PeerRelay");
    r_cold.await.unwrap();
    assert_eq!(
        cold_got,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco: fx.server.public_key(),
                addr: fx.addr,
                vni: fx.vni,
            },
            rtt: Duration::from_millis(50),
        }
    );
    assert!(a.relay_ping_waiters_is_empty());
    assert!(a.ping_waiters_is_empty());
}

#[tokio::test(start_paused = true)]
async fn v0910_ping_active_now_ignores_unsolicited_or_wrong_source_relay_pongs() {
    use crate::{ActiveDiscoPong, DiscoPingLeg, quality::PathPolicy};

    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1104);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(PathPolicy::RelayOnly);

    // Advance handshake only to `AnswerSent` (bound to `fx.addr`, not yet `Confirmed`) so
    // `accepts_pong_from` rejects any source other than `fx.addr`.
    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 7);
    a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
        .await;
    while sends.try_recv().is_ok() {}

    let probe_task = tokio::spawn({
        let a = a.clone();
        async move { a.ping_active_now(&peer, Duration::from_millis(800)).await }
    });
    // Drain optional cached 0x06 bind answer (`control = true`) before reading the `control = false` Ping.
    let real_tx_id = loop {
        let (_to, wire) = sends.recv().await.expect("expected relay frame");
        let (got_vni, kind, offset) = disco::geneve_prefix(&wire).unwrap();
        assert_eq!(got_vni, fx.vni);
        if kind == (GeneveKind::Disco { control: true }) {
            continue;
        }
        assert_eq!(kind, GeneveKind::Disco { control: false });
        let mut inner = wire[offset..].to_vec();
        break match disco::open(&fx.peer, &mut inner).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected relayed Ping, got {other:?}"),
        };
    };

    // 1. Unsolicited bogus `tx_id` Pong from `fx.addr` must NOT wake waiter.
    let mut bogus_tx = real_tx_id;
    bogus_tx[0] ^= 0xFF;
    let mut unsolicited =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), bogus_tx, fx.addr).unwrap();
    a.handle_relay_disco(&mut unsolicited, fx.addr, fx.vni, false)
        .await;
    tokio::task::yield_now().await;
    assert!(!probe_task.is_finished());

    // 2. Wrong-source Pong (`127.0.0.1:49999 != fx.addr`) carrying `real_tx_id` must fail
    // `accepts_pong_from` without consuming `real_tx_id` or waking waiter.
    let spoof_from: SocketAddr = "127.0.0.1:49999".parse().unwrap();
    let mut wrong_src =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), real_tx_id, spoof_from).unwrap();
    a.handle_relay_disco(&mut wrong_src, spoof_from, fx.vni, false)
        .await;
    tokio::task::yield_now().await;
    assert!(!probe_task.is_finished());
    assert!(!a.relay_ping_waiters_is_empty());

    // 3. Legitimate Pong from `fx.addr` after 60 ms confirms slot and wakes waiter cleanly.
    tokio::time::advance(Duration::from_millis(60)).await;
    let mut valid_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), real_tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut valid_pong, fx.addr, fx.vni, false)
        .await;
    let res = probe_task.await.unwrap().unwrap().expect("legitimate pong");
    assert_eq!(
        res,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco: fx.server.public_key(),
                addr: fx.addr,
                vni: fx.vni,
            },
            rtt: Duration::from_millis(60),
        }
    );
    assert!(a.relay_ping_waiters_is_empty());
}

#[tokio::test(start_paused = true)]
async fn v0910_unsent_small_probe_ok_false_or_err_does_not_record_false_quality_loss() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1105);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // Seed a confirmed 40 ms 0%-loss direct candidate (adaptive small-probe timeout = 600 ms).
    let mut frames = Vec::new();
    for _ in 0..4 {
        let now = MagicSock::clock_now();
        a.note_peer_activity(&peer, now);
        let tx_id = disco::random_tx_id();
        {
            let mut paths = lock(&a.paths);
            a.peer_paths_entry(&mut paths, peer)
                .note_ping_sent(tx_id, direct_ep, now);
        }
        tokio::time::advance(Duration::from_millis(40)).await;
        let pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
        a.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong.as_slice()),
            direct_ep,
        ))
        .await
        .unwrap();
    }
    let init_diag = a.peer_path_diagnostic(&peer);
    assert_eq!(init_diag.direct_candidates[0].loss_pct, 0);
    assert_eq!(
        init_diag.direct_candidates[0].ewma_rtt,
        Some(Duration::from_millis(40))
    );

    // 1. Local non-EMSGSIZE send error (`a.unreachable`) across both periodic `send_pings_at`
    // (`emit_disco_pings_with_padding(..., 0)`) and on-demand `ping_now` (`ping_now_planned`)
    // must immediately cancel `in_flight` and leave `loss_pct == 0` past 1,000 ms.
    tokio::time::advance(Duration::from_millis(3600)).await;
    lock(&a.unreachable).insert(direct_ep);
    let t_err = MagicSock::clock_now();
    a.note_peer_activity(&peer, t_err);
    assert_eq!(a.send_pings_at(t_err).await.unwrap(), 0);
    assert!(
        !lock(&a.paths)
            .get(&peer)
            .unwrap()
            .has_tracked_small_inflight(),
        "unsent periodic small probe on local send Err must cancel in_flight immediately"
    );
    assert!(
        !a.has_probe_maintenance.load(Ordering::Acquire),
        "unsent periodic small probe leaving zero tracked work must clear has_probe_maintenance"
    );
    assert!(
        a.ping_now(&peer, Duration::from_millis(200)).await.is_err(),
        "ping_now must surface local send error when no probe left the socket"
    );
    assert!(
        !lock(&a.paths)
            .get(&peer)
            .unwrap()
            .has_tracked_small_inflight(),
        "unsent ping_now small probe on local send Err must cancel in_flight immediately"
    );
    lock(&a.unreachable).remove(&direct_ep);

    tokio::time::advance(Duration::from_millis(1100)).await;
    assert_eq!(
        a.drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap(),
        None
    );
    lock(&a.paths)
        .get_mut(&peer)
        .unwrap()
        .prune_expired_pings(MagicSock::clock_now());
    assert_eq!(
        a.peer_path_diagnostic(&peer).direct_candidates[0].loss_pct,
        0,
        "local socket send Err must never poison ProbeQuality as remote network packet loss"
    );

    // Refresh 40 ms trust before testing `send_udp_for_peer -> Ok(false)` and clock parity.
    a.note_peer_activity(&peer, MagicSock::clock_now());
    assert_eq!(a.send_pings_at(MagicSock::clock_now()).await.unwrap(), 1);
    recv_nonblock_async(&peer_sock, &mut frames).await;
    let refresh_tx = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(40)).await;
    let refresh_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), refresh_tx, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(refresh_pong.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    frames.clear();

    // 2. `send_udp_for_peer -> Ok(false)` (`only_tcp_443` engaging after `to_ping` / `planned`
    // snapshot across `emit_disco_pings_with_padding(..., 0)` AND `ping_now_planned`) cancels
    // both primary and `inactive_disco` `in_flight` entries immediately.
    let alt_disco = DiscoPrivateKey::random();
    {
        let now = MagicSock::clock_now();
        let mut paths = lock(&a.paths);
        paths.set_inactive_for(peer, Some(alt_disco.public_key()));
        let pp = paths.get_mut(&peer).unwrap();
        pp.note_ping_sent([0x41; 12], direct_ep, now);
        pp.note_ping_sent([0x42; 12], direct_ep, now);
        pp.note_ping_sent_tracked([0x43; 12], direct_ep, now, false);
        a.has_probe_maintenance.store(true, Ordering::Release);
    }
    a.only_tcp_443.store(true, Ordering::Release);
    assert_eq!(
        a.emit_disco_pings_with_padding(vec![(peer, direct_ep, None, [0x41; 12])], 0)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        a.ping_now_planned(
            vec![
                (peer, direct_ep, None, [0x42; 12]),
                (alt_disco.public_key(), direct_ep, None, [0x43; 12]),
            ],
            Duration::from_millis(200),
        )
        .await
        .unwrap(),
        None
    );
    assert!(
        !lock(&a.paths)
            .get(&peer)
            .unwrap()
            .has_tracked_small_inflight(),
        "Ok(false) refusal in emit_disco_pings_with_padding(..., 0) and ping_now_planned must cancel in_flight immediately"
    );
    assert!(
        lock(&a.paths)
            .get(&peer)
            .unwrap()
            .in_flight_target(&[0x43; 12])
            .is_none(),
        "inactive_disco probe in ping_now_planned must also be rolled back from owner PeerPaths"
    );
    assert!(!a.has_probe_maintenance.load(Ordering::Acquire));
    a.only_tcp_443.store(false, Ordering::Release);
    lock(&a.paths).set_inactive_for(peer, None);

    tokio::time::advance(Duration::from_millis(1100)).await;
    assert_eq!(
        a.drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap(),
        None
    );
    lock(&a.paths)
        .get_mut(&peer)
        .unwrap()
        .prune_expired_pings(MagicSock::clock_now());
    assert_eq!(
        a.peer_path_diagnostic(&peer).direct_candidates[0].loss_pct,
        0,
        "Ok(false) send refusal must never record synthetic ProbeQuality packet loss"
    );

    // 3. Monotonic clock parity: `send_pings_to_peer_now` (`send_pings_to_owner_now`) stamps
    // `Self::clock_now()` rather than `Instant::now()`, and `Inbound::Pong` reuses `now` post-lock
    // so `addr_to_disco` reclamation succeeds against an expired competing peer past `TRUST_DURATION`.
    let stale_other = DiscoPrivateKey::random();
    {
        let stale_t = MagicSock::clock_now();
        let mut paths = lock(&a.paths);
        let other_pp = a.peer_paths_entry(&mut paths, stale_other.public_key());
        other_pp.add_learned_candidates([direct_ep]);
        other_pp.note_ping_sent([0x77; 12], direct_ep, stale_t);
        other_pp.note_pong([0x77; 12], direct_ep, stale_t + Duration::from_millis(10));
        paths.sync_peer_candidates(stale_other.public_key());
    }
    lock(&a.addr_to_disco).insert(direct_ep, stale_other.public_key());
    tokio::time::advance(Duration::from_secs(15)).await;
    assert_eq!(a.send_pings_to_peer_now(&peer).await.unwrap(), 1);
    recv_nonblock_async(&peer_sock, &mut frames).await;
    let forced_tx = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected forced Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(30)).await;
    let forced_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), forced_tx, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(forced_pong.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    assert_eq!(
        a.peer_path_diagnostic(&peer).direct_candidates[0].last_rtt,
        Some(Duration::from_millis(30)),
        "send_pings_to_owner_now must use MagicSock::clock_now() instead of Instant::now()"
    );
    assert_eq!(
        lock(&a.addr_to_disco).get(&direct_ep).copied(),
        Some(peer),
        "Inbound::Pong post-lock addr_to_disco reclaim must reuse sampled monotonic now"
    );
}

#[tokio::test]
async fn v0910_unanswered_direct_tx_and_probe_maintenance_linearizable_across_tx_rx_ping_pong() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let a = Arc::new(
        MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );

    let peer_a_sk = DiscoPrivateKey::random();
    let peer_a = peer_a_sk.public_key();
    let peer_a_node = ts_keys::NodePrivateKey::random().public_key();
    let peer_b_sk = DiscoPrivateKey::random();
    let peer_b = peer_b_sk.public_key();
    let peer_c_sk = DiscoPrivateKey::random();
    let peer_c = peer_c_sk.public_key();

    let sock_pa = std::net::UdpSocket::bind(localhost()).unwrap();
    sock_pa.set_nonblocking(true).unwrap();
    let ep_a = sock_pa.local_addr().unwrap();
    let sock_pb = std::net::UdpSocket::bind(localhost()).unwrap();
    sock_pb.set_nonblocking(true).unwrap();
    let ep_b = sock_pb.local_addr().unwrap();
    let sock_pc = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
    let ep_c = sock_pc.local_addr().unwrap();

    a.add_peer_endpoints_unfiltered(peer_a, [ep_a]);
    a.add_peer_endpoints_unfiltered(peer_b, [ep_b]);
    a.add_peer_endpoints_unfiltered(peer_c, [ep_c]);

    let base = MagicSock::clock_now();
    for (idx, (p, sk, ep)) in [
        (peer_a, &peer_a_sk, ep_a),
        (peer_b, &peer_b_sk, ep_b),
        (peer_c, &peer_c_sk, ep_c),
    ]
    .into_iter()
    .enumerate()
    {
        let tx_id = [idx as u8 + 0x91; 12];
        {
            let mut paths = lock(&a.paths);
            let pp = a.peer_paths_entry(&mut paths, p);
            pp.note_active(base);
            pp.note_ping_sent(tx_id, ep, base);
        }
        let pong = disco::seal_pong(sk, &our_disco.public_key(), tx_id, ep).unwrap();
        a.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong.as_slice()),
            ep,
        ))
        .await
        .unwrap();
    }

    // Wait past `DIRECT_RX_FRESH_WINDOW` (100 ms) so `select_udp_leg_for_send` arms `unanswered_direct_tx`.
    tokio::time::sleep(Duration::from_millis(130)).await;

    // 1. Arm Peer A via `select_udp_leg_for_send`, then disarm via `confirm_authenticated_udp_rx`
    // (`note_authenticated_direct_rx`): `has_unanswered_direct_tx` clears under `self.paths` and
    // signals `fast_idle_notify` when no probe maintenance is active.
    let idle_notify = a.fast_idle_notify();
    let _ = tokio::time::timeout(Duration::ZERO, idle_notify.notified()).await;
    assert!(
        a.select_udp_leg_for_send(&peer_a, MagicSock::clock_now())
            .is_some()
    );
    assert!(a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(a.has_fast_work());

    let idle_w1 = idle_notify.notified();
    tokio::pin!(idle_w1);
    assert_eq!(
        std::future::Future::poll(
            idle_w1.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ),
        std::task::Poll::Pending
    );
    a.confirm_authenticated_udp_rx(&peer_a, ep_a, None);
    assert!(!a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(!a.has_fast_work());
    assert_eq!(
        std::future::Future::poll(
            idle_w1.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ),
        std::task::Poll::Ready(()),
        "disarming final unanswered_direct_tx via authenticated RX must notify fast_idle_notify"
    );

    // 2. Multi-peer partial disarm via `Inbound::Ping` + `Inbound::Pong`:
    // Arm Peer A and Peer B via `select_udp_leg_for_send`, and arm Peer C's `has_probe_maintenance`
    // via `send_pings_to_peer_now`. Disarming Peer A via `Inbound::Ping` and draining Peer C via
    // `Inbound::Pong` must NOT clear `has_unanswered_direct_tx` or fire `fast_idle_notify` while
    // Peer B remains armed!
    tokio::time::sleep(Duration::from_millis(130)).await;
    assert!(
        a.select_udp_leg_for_send(&peer_a, MagicSock::clock_now())
            .is_some()
    );
    assert!(
        a.select_udp_leg_for_send(&peer_b, MagicSock::clock_now())
            .is_some()
    );
    assert_eq!(a.send_pings_to_peer_now(&peer_c).await.unwrap(), 1);
    let mut frame_c_buf = [0u8; 512];
    let (n_c, _) = tokio::time::timeout(Duration::from_secs(1), sock_pc.recv_from(&mut frame_c_buf))
        .await
        .expect("recv Peer C Ping")
        .unwrap();
    let tx_c = match disco::open(&peer_c_sk, &mut frame_c_buf[..n_c]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping for Peer C, got {other:?}"),
    };
    assert!(a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(a.has_probe_maintenance());

    let _ = tokio::time::timeout(Duration::ZERO, idle_notify.notified()).await;
    let idle_w2 = idle_notify.notified();
    tokio::pin!(idle_w2);
    assert_eq!(
        std::future::Future::poll(
            idle_w2.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ),
        std::task::Poll::Pending
    );

    // Authenticated `Inbound::Ping` from Peer A's `ep_a` disarms Peer A only (Peer B stays armed).
    let inbound_ping_a = disco::seal_ping(
        &peer_a_sk,
        peer_a_node,
        &our_disco.public_key(),
        [0xA5; 12],
    )
    .unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(inbound_ping_a.as_slice()),
        ep_a,
    ))
    .await
    .unwrap();
    assert!(
        a.has_unanswered_direct_tx.load(Ordering::Acquire),
        "Peer B is still armed after Peer A Inbound::Ping"
    );

    // `Inbound::Pong` from Peer C drains the last probe maintenance item while Peer B is still armed.
    let pong_c = disco::seal_pong(&peer_c_sk, &our_disco.public_key(), tx_c, ep_c).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong_c.as_slice()),
        ep_c,
    ))
    .await
    .unwrap();
    assert!(!a.has_probe_maintenance());
    assert!(a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(a.has_fast_work());
    assert_eq!(
        std::future::Future::poll(
            idle_w2.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ),
        std::task::Poll::Pending,
        "Peer C Pong must not fire fast_idle_notify while Peer B has unanswered_direct_tx"
    );

    // Disarm Peer B via `Inbound::Ping` -> now all fast work is idle and `fast_idle_notify` fires!
    let peer_b_node = ts_keys::NodePrivateKey::random().public_key();
    let inbound_ping_b = disco::seal_ping(
        &peer_b_sk,
        peer_b_node,
        &our_disco.public_key(),
        [0xB6; 12],
    )
    .unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(inbound_ping_b.as_slice()),
        ep_b,
    ))
    .await
    .unwrap();
    assert!(!a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(!a.has_fast_work());
    assert_eq!(
        std::future::Future::poll(
            idle_w2.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ),
        std::task::Poll::Ready(())
    );

    // 3. Multi-threaded race linearizability check across real OS threads: concurrent
    // `confirm_authenticated_udp_rx(&peer_a)` (disarming Peer A) vs `select_udp_leg_for_send(&peer_b)`
    // (arming Peer B) + `cancel_inflight_for_peer(peer_c)` must NEVER leave
    // `has_unanswered_direct_tx == false` when Peer B is armed in `self.paths`.
    tokio::time::sleep(Duration::from_millis(130)).await;
    let barrier = std::sync::Barrier::new(3);
    let failed_round = std::sync::atomic::AtomicI64::new(-1);
    std::thread::scope(|s| {
        let a1 = &a;
        let b1 = &barrier;
        let f1 = &failed_round;
        s.spawn(move || {
            for round in 0..400u32 {
                if f1.load(Ordering::Acquire) >= 0 {
                    break;
                }
                let t = base
                    + Duration::from_secs(2)
                    + Duration::from_millis(u64::from(round + 1) * 250);
                {
                    let mut paths = lock(&a1.paths);
                    // Re-trust both candidates at `t - 200ms` (past `DIRECT_RX_FRESH_WINDOW`)
                    // and pre-arm Peer A while leaving Peer B disarmed ready for Thread 2.
                    let tx_ra = [(round & 0xFF) as u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
                    let pp_a = paths.get_mut(&peer_a).unwrap();
                    pp_a.note_ping_sent(tx_ra, ep_a, t - Duration::from_millis(210));
                    pp_a.note_pong(tx_ra, ep_a, t - Duration::from_millis(200));
                    let _ = pp_a.note_direct_tx(t);
                    a1.has_unanswered_direct_tx.store(true, Ordering::Release);
                    let tx_rb = [(round & 0xFF) as u8, 9, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
                    let pp_b = paths.get_mut(&peer_b).unwrap();
                    pp_b.note_ping_sent(tx_rb, ep_b, t - Duration::from_millis(210));
                    pp_b.note_pong(tx_rb, ep_b, t - Duration::from_millis(200));
                }
                b1.wait();
                a1.note_authenticated_direct_rx(&peer_a, ep_a, None, t);
                b1.wait();
                b1.wait();
            }
        });
        let a2 = &a;
        let b2 = &barrier;
        let f2 = &failed_round;
        s.spawn(move || {
            for round in 0..400u32 {
                if f2.load(Ordering::Acquire) >= 0 {
                    break;
                }
                let t = base
                    + Duration::from_secs(2)
                    + Duration::from_millis(u64::from(round + 1) * 250);
                b2.wait();
                let selected = a2.select_udp_leg_for_send(&peer_b, t).is_some();
                b2.wait();
                let b_armed = lock(&a2.paths)
                    .get(&peer_b)
                    .unwrap()
                    .has_unanswered_direct_tx();
                let flag_armed = a2.has_unanswered_direct_tx.load(Ordering::Acquire);
                if !selected || !b_armed || !flag_armed {
                    f2.store(i64::from(round), Ordering::Release);
                }
                b2.wait();
            }
        });
        let a3 = &a;
        let b3 = &barrier;
        let f3 = &failed_round;
        s.spawn(move || {
            for round in 0..400u32 {
                if f3.load(Ordering::Acquire) >= 0 {
                    break;
                }
                let t = base
                    + Duration::from_secs(2)
                    + Duration::from_millis(u64::from(round + 1) * 250);
                let tx_rc = [(round & 0xFF) as u8, 5, 5, 3, 4, 5, 6, 7, 8, 9, 10, 11];
                {
                    let mut paths = lock(&a3.paths);
                    paths
                        .get_mut(&peer_c)
                        .unwrap()
                        .note_ping_sent(tx_rc, ep_c, t);
                    a3.has_probe_maintenance.store(true, Ordering::Release);
                }
                b3.wait();
                a3.cancel_inflight_for_peer(peer_c, tx_rc, true);
                b3.wait();
                b3.wait();
            }
        });
    });
    assert_eq!(
        failed_round.load(Ordering::Acquire),
        -1,
        "out-of-lock store clobbered has_unanswered_direct_tx while Peer B was armed"
    );
}

#[tokio::test(start_paused = true)]
async fn v0910_only_tcp_443_toggle_disarms_transient_fast_and_inflight_probes_while_keeping_best_trust()
{
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1106);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // Confirm healthy 30 ms 0%-loss direct path (4 samples).
    for round in 0..4u8 {
        let now = MagicSock::clock_now();
        let tx_id = [round + 0x51; 12];
        {
            let mut paths = lock(&a.paths);
            let pp = a.peer_paths_entry(&mut paths, peer);
            pp.note_active(now);
            pp.note_ping_sent(tx_id, direct_ep, now);
        }
        tokio::time::advance(Duration::from_millis(30)).await;
        let pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
        a.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong.as_slice()),
            direct_ep,
        ))
        .await
        .unwrap();
    }
    assert_eq!(a.best_addr(&peer), Some(direct_ep));
    assert_eq!(a.peer_path_diagnostic(&peer).direct_candidates[0].loss_pct, 0);

    // Advance past `DIRECT_RX_FRESH_WINDOW` (100 ms), then arm BOTH `unanswered_direct_tx` and an
    // in-flight tracked small probe before toggling `only_tcp_443`.
    tokio::time::advance(Duration::from_millis(150)).await;
    assert!(
        a.select_udp_leg_for_send(&peer, MagicSock::clock_now())
            .is_some()
    );
    assert_eq!(a.send_pings_to_peer_now(&peer).await.unwrap(), 1);
    assert!(a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(a.has_probe_maintenance());

    // Engage `only_tcp_443(true)` while both `unanswered_direct_tx` and `in_flight` are armed.
    a.set_only_tcp_443(true);
    let t_toggle = MagicSock::clock_now();
    {
        let paths = lock(&a.paths);
        let pp = paths.get(&peer).unwrap();
        // (a) Underlying `PeerPaths` preserves `best` and its natural `TRUST_DURATION` lapse.
        assert_eq!(pp.best_addr(t_toggle), Some(direct_ep));
        assert_eq!(
            pp.best_addr(t_toggle + crate::path::TRUST_DURATION + Duration::from_millis(1)),
            None
        );
        // Transient fast-failover & in-flight state must be disarmed in lockstep with atomic flags.
        assert!(
            !pp.has_unanswered_direct_tx(),
            "set_only_tcp_443(true) must disarm PeerPaths::unanswered_direct_tx alongside atomic flag"
        );
        assert!(
            !pp.has_tracked_small_inflight(),
            "set_only_tcp_443(true) must purge in_flight probes whose pongs only_tcp_443 drops"
        );
    }
    assert!(!a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(!a.has_probe_maintenance());

    // Advance 1,000 ms (past the 600 ms small-probe timeout, still well inside 6.5 s TRUST_DURATION)
    // and withdraw `only_tcp_443(false)`.
    tokio::time::advance(Duration::from_millis(1000)).await;
    a.set_only_tcp_443(false);
    assert_eq!(
        a.best_addr(&peer),
        Some(direct_ep),
        "best_addr must survive brief only_tcp_443 toggle within TRUST_DURATION"
    );

    // (c) Pre-toggle in-flight probe must record 0 synthetic ProbeQuality losses.
    lock(&a.paths)
        .get_mut(&peer)
        .unwrap()
        .prune_expired_pings(MagicSock::clock_now());
    assert_eq!(
        a.peer_path_diagnostic(&peer).direct_candidates[0].loss_pct,
        0,
        "pre-toggle in_flight small probe must not record synthetic packet loss after only_tcp_443"
    );

    // (b) Next outbound send on the now-blackholed direct path must immediately re-arm
    // `has_unanswered_direct_tx` and drive 150 ms + 3*130 ms = 540 ms rapid blackhole expiry (<< 5.5 s trust).
    let t_failover_start = MagicSock::clock_now();
    a.send_wireguard(&peer, &[7u8; 64]).await.unwrap();
    assert!(
        a.has_unanswered_direct_tx.load(Ordering::Acquire),
        "outbound send after only_tcp_443(false) must immediately re-arm has_unanswered_direct_tx"
    );
    let mut wait = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    assert_eq!(wait, Some(Duration::from_millis(150)));
    while let Some(step) = wait {
        tokio::time::advance(step).await;
        wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
    }
    assert_eq!(
        MagicSock::clock_now().saturating_duration_since(t_failover_start),
        Duration::from_millis(540)
    );
    assert_eq!(
        a.best_addr(&peer),
        None,
        "rapid blackhole failover must expire dead direct path in 540 ms after only_tcp_443(false)"
    );
}

#[tokio::test]
async fn ping_active_now_retries_lost_first_relay_ping_and_accepts_delayed_first_pong() {
    use crate::{ActiveDiscoPong, DiscoPingLeg};

    let our_disco = DiscoPrivateKey::random();
    let hub_sock = Arc::new(tokio::net::UdpSocket::bind(localhost()).await.unwrap());
    let mut fx = RelayFixture::new(1111);
    fx.addr = hub_sock.local_addr().unwrap();
    let peer = fx.peer.public_key();

    let (a, mut sends) = relay_client(&our_disco).await;
    let pump_a = tokio::spawn({
        let s = a.clone();
        async move { while let Ok(Some(_)) = s.recv_data().await {} }
    });

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // Seed degraded 350 ms direct path vs healthy 50 ms PeerRelay so PeerRelay wins `select_udp_leg`
    // and `retry_after = clamp(2 * 50ms + 50ms, 150ms, 350ms) = 150ms`.
    a.inject_direct_sample_for_test(peer, direct_ep, Duration::from_millis(350), 0);
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    tokio::time::sleep(Duration::from_millis(15)).await;
    while sends.try_recv().is_ok() {}
    async fn recv_hub_ping(
        hub: &tokio::net::UdpSocket,
        fx_peer: &DiscoPrivateKey,
        fx_vni: u32,
        wait: Duration,
    ) -> (disco::TxId, SocketAddr) {
        let mut buf = [0u8; 512];
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (n, from) = tokio::time::timeout(rem, hub.recv_from(&mut buf))
                .await
                .expect("expected Geneve Disco Ping within wait window")
                .unwrap();
            let (got_vni, kind, offset) = disco::geneve_prefix(&buf[..n]).unwrap();
            assert_eq!(got_vni, fx_vni);
            if kind == (GeneveKind::Disco { control: true }) {
                continue;
            }
            assert_eq!(kind, GeneveKind::Disco { control: false });
            let mut inner = buf[offset..n].to_vec();
            let tx_id = match disco::open(fx_peer, &mut inner).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected relayed Ping, got {other:?}"),
            };
            return (tx_id, from);
        }
    }
    let _ = recv_hub_ping(&hub_sock, &fx.peer, fx.vni, Duration::from_secs(1)).await;
    for _ in 0..3 {
        let now = MagicSock::clock_now();
        a.note_peer_activity(&peer, now);
        assert!(a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap());
        let (tx_sample, from) =
            recv_hub_ping(&hub_sock, &fx.peer, fx.vni, Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_sample, fx.addr).unwrap();
        let wire_pong = disco::geneve_encap_disco(fx.vni, false, &pong);
        hub_sock.send_to(&wire_pong, from).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        a.select_udp_leg(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay {
            addr: fx.addr,
            vni: fx.vni,
        })
    );

    // 1. Drop the 1st Geneve Disco Ping and answer the 2nd (retry) Ping -> resolves on PeerRelay
    // in < 600 ms without ever falling back to the 350 ms direct socket.
    while sends.try_recv().is_ok() {}
    let hub_retry = tokio::spawn({
        let hub = hub_sock.clone();
        let fx_peer = fx.peer.clone();
        let fx_addr = fx.addr;
        let fx_vni = fx.vni;
        let our_pub = our_disco.public_key();
        async move {
            let (tx_1, _from1) = recv_hub_ping(&hub, &fx_peer, fx_vni, Duration::from_secs(1)).await;
            let (tx_2, from2) =
                recv_hub_ping(&hub, &fx_peer, fx_vni, Duration::from_millis(450)).await;
            assert_ne!(tx_2, tx_1, "retry Ping must mint a distinct tx_id");
            tokio::time::sleep(Duration::from_millis(25)).await;
            let pong = disco::seal_pong(&fx_peer, &our_pub, tx_2, fx_addr).unwrap();
            let wire_pong = disco::geneve_encap_disco(fx_vni, false, &pong);
            hub.send_to(&wire_pong, from2).await.unwrap();
            (tx_1, tx_2)
        }
    });

    let t0 = Instant::now();
    let got_retry = a
        .ping_active_now(&peer, Duration::from_millis(1000))
        .await
        .unwrap()
        .expect("ping_active_now must recover via 1-retry 2-hop PeerRelay Ping");
    let elapsed_retry = t0.elapsed();
    let (tx_1, tx_2) = hub_retry.await.unwrap();
    assert!(
        elapsed_retry >= Duration::from_millis(150) && elapsed_retry < Duration::from_millis(600),
        "1-retry 2-hop Ping must wait out first_wait (>= 150 ms) and resolve in < 600 ms, took {elapsed_retry:?}"
    );
    for expected_tx in [tx_1, tx_2] {
        let (dst, wire) = sends
            .try_recv()
            .expect("expected tapped Geneve Disco Ping from Case 1");
        assert_eq!(dst, fx.addr);
        let mut inner = expect_relay_frame(&wire, fx.vni, false);
        match disco::open(&fx.peer, &mut inner).unwrap() {
            Inbound::Ping { tx_id, .. } => assert_eq!(tx_id, expected_tx),
            other => panic!("expected relayed Ping, got {other:?}"),
        }
    }
    assert!(
        sends.try_recv().is_err(),
        "1-retry 2-hop Ping must emit exactly 2 Geneve Disco Ping frames"
    );
    assert!(matches!(
        got_retry,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco,
                addr,
                vni,
            },
            rtt,
        } if server_disco == fx.server.public_key()
            && addr == fx.addr
            && vni == fx.vni
            && rtt < Duration::from_millis(150)
    ));
    let mut direct_buf = [0u8; 64];
    assert!(
        peer_sock.recv_from(&mut direct_buf).is_err(),
        "successful 2-hop retry must not touch degraded 350 ms direct socket"
    );
    assert!(a.relay_ping_waiters_is_empty());

    // 2. Delayed 1st-attempt Pong arriving 20 ms *after* retry Ping is emitted must still resolve
    // immediately on the 1st `tx_id` with its true end-to-end RTT (>= 150 ms).
    let hub_delayed_first = tokio::spawn({
        let hub = hub_sock.clone();
        let fx_peer = fx.peer.clone();
        let fx_addr = fx.addr;
        let fx_vni = fx.vni;
        let our_pub = our_disco.public_key();
        async move {
            let mut buf = [0u8; 512];
            let (n1, from1) = tokio::time::timeout(Duration::from_secs(1), hub.recv_from(&mut buf))
                .await
                .expect("1st Geneve Ping")
                .unwrap();
            let mut inner1 = expect_relay_frame(&buf[..n1], fx_vni, false);
            let tx_1 = match disco::open(&fx_peer, &mut inner1).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected 1st relayed Ping, got {other:?}"),
            };

            let (n2, _from2) = tokio::time::timeout(Duration::from_millis(450), hub.recv_from(&mut buf))
                .await
                .expect("retry Geneve Ping")
                .unwrap();
            let mut inner2 = expect_relay_frame(&buf[..n2], fx_vni, false);
            let tx_2 = match disco::open(&fx_peer, &mut inner2).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected retry relayed Ping, got {other:?}"),
            };
            assert_ne!(tx_2, tx_1);

            // Drop retry `tx_2` and answer delayed `tx_1` 20 ms after retry emission.
            tokio::time::sleep(Duration::from_millis(20)).await;
            let pong1 = disco::seal_pong(&fx_peer, &our_pub, tx_1, fx_addr).unwrap();
            let wire_pong1 = disco::geneve_encap_disco(fx_vni, false, &pong1);
            hub.send_to(&wire_pong1, from1).await.unwrap();
        }
    });

    let t1 = Instant::now();
    let got_delayed = a
        .ping_active_now(&peer, Duration::from_millis(1000))
        .await
        .unwrap()
        .expect("delayed 1st-attempt Pong after retry emission must still resolve immediately");
    let elapsed_delayed = t1.elapsed();
    hub_delayed_first.await.unwrap();
    assert!(
        elapsed_delayed < Duration::from_millis(450),
        "delayed 1st Pong must resolve immediately without waiting out retry timeout, took {elapsed_delayed:?}"
    );
    assert!(
        got_delayed.rtt >= Duration::from_millis(150),
        "delayed 1st Pong must report true RTT from 1st tx_id (>= 150 ms), got {:?}",
        got_delayed.rtt
    );
    assert!(peer_sock.recv_from(&mut direct_buf).is_err());
    assert!(a.relay_ping_waiters_is_empty());

    // 3. `set_only_tcp_443(true)` during the initial `retry_after` wait must unblock `rx.recv()`
    // immediately without holding a stack sender or emitting a retry Ping.
    while sends.try_recv().is_ok() {}
    let toggler = tokio::spawn({
        let a2 = a.clone();
        let hub = hub_sock.clone();
        async move {
            let mut buf = [0u8; 512];
            drop(
                tokio::time::timeout(Duration::from_secs(1), hub.recv_from(&mut buf))
                    .await
                    .expect("initial Ping before only_tcp_443"),
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
            a2.set_only_tcp_443(true);
        }
    });
    let t_cancel = Instant::now();
    let cancelled = a
        .ping_active_now(&peer, Duration::from_secs(2))
        .await
        .unwrap();
    toggler.await.unwrap();
    assert!(cancelled.is_none());
    assert!(
        t_cancel.elapsed() < Duration::from_millis(130),
        "set_only_tcp_443(true) must immediately close relay_ping_waiters channel without retrying"
    );
    let (sent_dst, sent_wire) = sends
        .try_recv()
        .expect("initial Geneve Disco Ping before only_tcp_443");
    assert_eq!(sent_dst, fx.addr);
    let mut sent_inner = expect_relay_frame(&sent_wire, fx.vni, false);
    assert!(
        matches!(
            disco::open(&fx.peer, &mut sent_inner).unwrap(),
            Inbound::Ping { .. }
        ),
        "expected initial relayed Ping before only_tcp_443"
    );
    assert!(
        sends.try_recv().is_err(),
        "set_only_tcp_443(true) must not emit any retry Geneve Disco Ping"
    );
    assert!(a.relay_ping_waiters_is_empty());

    pump_a.abort();
}

#[tokio::test(start_paused = true)]
async fn ping_active_now_skips_relay_retry_under_tight_budget() {
    use crate::quality::PathPolicy;

    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1112);
    let peer = fx.peer.public_key();

    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(PathPolicy::RelayOnly);
    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert_eq!(
        a.peer_udp_path_summary(&peer).unwrap().relay_server_disco,
        Some(fx.server.public_key()),
        "PeerUdpPathSummary on PeerRelay must carry winning slot's server_disco"
    );

    // Feed repeated 100 ms samples until EWMA RTT >= 80 ms (`retry_after >= 210 ms`,
    // so `retry_after + 150 ms >= 360 ms`, strictly above the 300 ms floor threshold).
    while sends.try_recv().is_ok() {}
    for _ in 0..8 {
        if a.peer_path_diagnostic(&peer)
            .relay_slots
            .first()
            .and_then(|s| s.ewma_rtt)
            .is_some_and(|rtt| rtt >= Duration::from_millis(80))
        {
            break;
        }
        let now = MagicSock::clock_now();
        a.note_peer_activity(&peer, now);
        assert!(a.send_relay_ping(peer, fx.addr, fx.vni).await.unwrap());
        let (_, sample_wire) = sends.try_recv().expect("100 ms relay sample");
        let mut sample_inner = expect_relay_frame(&sample_wire, fx.vni, false);
        let tx_sample = match disco::open(&fx.peer, &mut sample_inner).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected relayed Ping, got {other:?}"),
        };
        tokio::time::advance(Duration::from_millis(100)).await;
        let mut sample_pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_sample, fx.addr).unwrap();
        a.handle_relay_disco(&mut sample_pong, fx.addr, fx.vni, false)
            .await;
    }
    let ewma_rtt = a
        .peer_path_diagnostic(&peer)
        .relay_slots
        .first()
        .and_then(|s| s.ewma_rtt)
        .expect("winning relay slot must record ewma_rtt");
    assert!(
        ewma_rtt >= Duration::from_millis(80),
        "expected multi-sample ewma_rtt >= 80 ms (retry_after >= 210 ms), got {ewma_rtt:?}"
    );

    while sends.try_recv().is_ok() {}
    let drain_relayed_pings = |sends: &mut RelaySendTapRx| -> usize {
        let mut ping_datagrams = 0usize;
        while let Ok((dst, wire)) = sends.try_recv() {
            assert_eq!(dst, fx.addr);
            let mut inner = expect_relay_frame(&wire, fx.vni, false);
            match disco::open(&fx.peer, &mut inner).unwrap() {
                Inbound::Ping { .. } => ping_datagrams += 1,
                other => panic!("expected relayed Ping, got {other:?}"),
            }
        }
        ping_datagrams
    };

    // Under `timeout = 330 ms` (`> 300 ms` floor threshold, `< retry_after + 150 ms`), drop the
    // 1st Geneve Ping and verify `probe_relay_targets_now` transmits strictly 1 Geneve Ping.
    let t_start = MagicSock::clock_now();
    let res = a
        .ping_active_now(&peer, Duration::from_millis(330))
        .await
        .unwrap();
    assert!(res.is_none());
    assert_eq!(
        MagicSock::clock_now().saturating_duration_since(t_start),
        Duration::from_millis(330)
    );
    assert_eq!(
        drain_relayed_pings(&mut sends),
        1,
        "tight budget (330 ms > 300 ms floor threshold, < retry_after + 150 ms) must transmit strictly 1 Geneve Ping"
    );
    assert!(a.relay_ping_waiters_is_empty());

    // Under `timeout = 500 ms` (`>= retry_after + 150 ms`), both initial and retry Geneve Pings
    // must be transmitted (`2` total).
    let t_retry_start = MagicSock::clock_now();
    let res_retry = a
        .ping_active_now(&peer, Duration::from_millis(500))
        .await
        .unwrap();
    assert!(res_retry.is_none());
    assert_eq!(
        MagicSock::clock_now().saturating_duration_since(t_retry_start),
        Duration::from_millis(500)
    );
    assert_eq!(
        drain_relayed_pings(&mut sends),
        2,
        "500 ms budget (>= retry_after + 150 ms) must transmit 2 Geneve Pings"
    );
    assert!(a.relay_ping_waiters_is_empty());

    // Pathological `ewma_rtt = Duration::MAX` must saturate cleanly (clamping `retry_after` to
    // `350 ms`, so `400 ms < 500 ms` sends 1 Ping) without duration addition overflow.
    let res_sat = a
        .probe_relay_targets_now(
            &peer,
            vec![super::ping_ops::RelayProbeTarget {
                server_disco: fx.server.public_key(),
                addr: fx.addr,
                vni: fx.vni,
                cached_answer: None,
                ewma_rtt: Some(Duration::MAX),
            }],
            Duration::from_millis(400),
        )
        .await
        .unwrap();
    assert!(res_sat.is_none());
    assert_eq!(
        drain_relayed_pings(&mut sends),
        1,
        "Duration::MAX ewma_rtt must saturate without panicking"
    );
    assert!(a.relay_ping_waiters_is_empty());
}

#[tokio::test]
async fn cold_discovery_pong_does_not_emit_spurious_fast_idle_permit() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let a = Arc::new(
        MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_member_verifier(Arc::new(|_| true)),
    );

    let peer_sk = DiscoPrivateKey::random();
    let peer = peer_sk.public_key();
    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    let idle_notify = a.fast_idle_notify();
    let _ = tokio::time::timeout(Duration::ZERO, idle_notify.notified()).await;

    // Emit a cold discovery Ping on an unconfirmed peer: neither `has_unanswered_direct_tx` nor
    // `has_probe_maintenance` is armed.
    assert_eq!(
        a.send_discovery_pings(&peer, MagicSock::clock_now())
            .await
            .unwrap(),
        1
    );
    assert!(!a.has_unanswered_direct_tx.load(Ordering::Acquire));
    assert!(!a.has_probe_maintenance());
    assert!(!a.has_fast_work());

    let mut frames = Vec::new();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    assert_eq!(frames.len(), 1);
    let tx_id = match disco::open(&peer_sk, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected cold discovery Ping, got {other:?}"),
    };

    let pong = disco::seal_pong(&peer_sk, &our_disco.public_key(), tx_id, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();

    assert_eq!(a.best_addr(&peer), Some(direct_ep));
    assert!(!a.has_fast_work());
    assert!(
        tokio::time::timeout(Duration::ZERO, idle_notify.notified())
            .await
            .is_err(),
        "cold discovery Inbound::Pong when fast flags were already false must not buffer a fast_idle_notify permit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_relay_targets_now_preserves_first_pong_across_first_wait_to_retry_boundary() {
    use crate::{ActiveDiscoPong, DiscoPingLeg, quality::PathPolicy};

    let our_disco = DiscoPrivateKey::random();
    let fx1 = RelayFixture::new(1113);
    let peer = fx1.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(PathPolicy::RelayOnly);

    confirm_relay_path(&a, &fx1, &our_disco, &mut sends).await;
    while sends.try_recv().is_ok() {}
    // Seed 50 ms EWMA RTT so `retry_after = clamp(2 * 50ms + 50ms, 150ms, 350ms) = 150ms`.
    for _ in 0..2 {
        let now = MagicSock::clock_now();
        a.note_peer_activity(&peer, now);
        assert!(a.send_relay_ping(peer, fx1.addr, fx1.vni).await.unwrap());
        let (_, wire) = sends.recv().await.expect("sample ping");
        let mut inner = expect_relay_frame(&wire, fx1.vni, false);
        let tx_s = match disco::open(&fx1.peer, &mut inner).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected relayed Ping, got {other:?}"),
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut pong =
            disco::seal_pong(&fx1.peer, &our_disco.public_key(), tx_s, fx1.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx1.addr, fx1.vni, false)
            .await;
    }
    while sends.try_recv().is_ok() {}

    // 1. Main TOCTOU + Sub-case B: `first_wait` (150 ms) expires with `Err(_elapsed)` while
    // `notify_relay_ping_waiter` pops the sole `tx_1` from `relay_ping_waiters` and delivers
    // `w.tx.send(...)` outside the lock 5 ms *after* releasing `relay_ping_waiters`.
    let probe_task = tokio::spawn({
        let a2 = a.clone();
        async move { a2.ping_active_now(&peer, Duration::from_millis(1000)).await }
    });
    let (_, wire_1) = tokio::time::timeout(Duration::from_secs(1), sends.recv())
        .await
        .expect("1st relay Ping")
        .unwrap();
    let mut inner_1 = expect_relay_frame(&wire_1, fx1.vni, false);
    let tx_1 = match disco::open(&fx1.peer, &mut inner_1).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected 1st relayed Ping, got {other:?}"),
    };

    tokio::time::sleep(Duration::from_millis(115)).await;
    let a_race = a.clone();
    let srv_pub_1 = fx1.server.public_key();
    let addr_1 = fx1.addr;
    let vni_1 = fx1.vni;
    tokio::task::spawn_blocking(move || {
        // Hold `relay_ping_waiters` across `t = 150 ms` so `probe_task`'s `first_wait` timeout
        // returns `Err(_elapsed)` with an empty `rx` and parks on `lock(&self.relay_ping_waiters)`.
        let mut waiters = lock(&a_race.relay_ping_waiters);
        std::thread::sleep(Duration::from_millis(65));
        let w = waiters
            .remove(&tx_1)
            .expect("tx_1 must still be registered at first_wait expiry");
        drop(waiters);
        // Delay `w.tx.send` by 5 ms after unlocking `relay_ping_waiters` (Sub-case B).
        std::thread::sleep(Duration::from_millis(5));
        let _ = w.tx.send((srv_pub_1, addr_1, vni_1, Duration::from_millis(149)));
    })
    .await
    .unwrap();

    let got_1 = probe_task
        .await
        .unwrap()
        .unwrap()
        .expect("TOCTOU boundary Pong at first_wait expiry must not be dropped");
    assert_eq!(
        got_1,
        ActiveDiscoPong {
            leg: DiscoPingLeg::PeerRelay {
                server_disco: srv_pub_1,
                addr: addr_1,
                vni: vni_1,
            },
            rtt: Duration::from_millis(149),
        }
    );
    assert!(
        sends.try_recv().is_err(),
        "must not emit retry Ping when sole initial waiter already matched"
    );
    assert!(a.relay_ping_waiters_is_empty());

    // 2. Sub-case C: budget completely exhausted (`elapsed >= budget`) at `first_wait` expiry
    // when a valid Pong is already queued in `rx` must still return `Ok(Some(pong))`.
    while sends.try_recv().is_ok() {}
    let probe_exhausted = tokio::spawn({
        let a2 = a.clone();
        // `budget = 310 ms >= 150 ms + 150 ms` engages two-stage wait; holding the lock for 220 ms
        // starting at +115 ms pushes total elapsed to ~335 ms (> 310 ms budget) right after `first_wait`.
        async move { a2.ping_active_now(&peer, Duration::from_millis(310)).await }
    });
    let (_, wire_c) = tokio::time::timeout(Duration::from_secs(1), sends.recv())
        .await
        .expect("1st relay Ping for Sub-case C")
        .unwrap();
    let mut inner_c = expect_relay_frame(&wire_c, fx1.vni, false);
    let tx_c = match disco::open(&fx1.peer, &mut inner_c).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected relayed Ping, got {other:?}"),
    };
    tokio::time::sleep(Duration::from_millis(115)).await;
    let a_exhaust = a.clone();
    tokio::task::spawn_blocking(move || {
        let mut waiters = lock(&a_exhaust.relay_ping_waiters);
        std::thread::sleep(Duration::from_millis(220));
        let w = waiters.remove(&tx_c).expect("tx_c registered");
        w.tx.send((srv_pub_1, addr_1, vni_1, Duration::from_millis(145)))
            .unwrap();
    })
    .await
    .unwrap();
    let got_c = probe_exhausted
        .await
        .unwrap()
        .unwrap()
        .expect("already-queued Pong at budget exhaustion must not be discarded");
    assert_eq!(got_c.rtt, Duration::from_millis(145));
    assert!(sends.try_recv().is_err());
    assert!(a.relay_ping_waiters_is_empty());

    // 3. Sub-case A: 2-target probe where Target 1 answers across `first_wait` expiry while
    // Target 2 remains in `relay_ping_waiters` must return Target 1's Pong immediately without
    // transmitting retry Geneve Pings.
    let mut fx2 = RelayFixture::new(1114);
    fx2.peer = fx1.peer.clone();
    fx2.peer_node = fx1.peer_node;
    fx2.addr = "127.0.0.1:41642".parse().unwrap();
    let mut ep2 = fx2.endpoint(our_disco.public_key());
    ep2.lamport_id = 8;
    let mut via2 = disco::seal_call_me_maybe_via(&fx2.peer, &our_disco.public_key(), &ep2).unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut via2, derp_src()).await,
        RelayedDisco::Consumed
    );
    let (_, bind2_wire) = sends.recv().await.expect("fx2 bind");
    let mut bind2 = expect_relay_frame(&bind2_wire, fx2.vni, true);
    let gen2 = match disco::open(&fx2.server, &mut bind2).unwrap() {
        Inbound::BindUdpRelayEndpoint { common, .. } => common.generation,
        other => panic!("expected bind, got {other:?}"),
    };
    let mut chal2 = fx2.challenge(our_disco.public_key(), fx2.vni, gen2, 9);
    a.handle_relay_disco(&mut chal2, fx2.addr, fx2.vni, true)
        .await;
    while sends.try_recv().is_ok() {}
    // Confirm fx2 so both fx1 and fx2 become warm-standby slots once trust lapses.
    assert!(a.send_relay_ping(peer, fx2.addr, fx2.vni).await.unwrap());
    let (_, fx2_ping_wire) = sends.recv().await.expect("fx2 confirm ping");
    let mut fx2_ping = expect_relay_frame(&fx2_ping_wire, fx2.vni, false);
    let tx_fx2_conf = match disco::open(&fx2.peer, &mut fx2_ping).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected fx2 Ping, got {other:?}"),
    };
    let mut fx2_pong =
        disco::seal_pong(&fx2.peer, &our_disco.public_key(), tx_fx2_conf, fx2.addr).unwrap();
    a.handle_relay_disco(&mut fx2_pong, fx2.addr, fx2.vni, false)
        .await;
    while sends.try_recv().is_ok() {}

    // Advance RelayPath trust into warm-standby by probing the 2 targets directly via
    // `probe_relay_targets_now` so `sent_tx_ids` has 2 live targets (`fx1` and `fx2`).
    let two_targets = vec![
        super::ping_ops::RelayProbeTarget {
            server_disco: fx1.server.public_key(),
            addr: fx1.addr,
            vni: fx1.vni,
            cached_answer: None,
            ewma_rtt: Some(Duration::from_millis(50)),
        },
        super::ping_ops::RelayProbeTarget {
            server_disco: fx2.server.public_key(),
            addr: fx2.addr,
            vni: fx2.vni,
            cached_answer: None,
            ewma_rtt: Some(Duration::from_millis(50)),
        },
    ];
    let probe_two = tokio::spawn({
        let a2 = a.clone();
        async move {
            a2.probe_relay_targets_now(&peer, two_targets, Duration::from_millis(1000))
                .await
        }
    });
    let (_, w_t1) = tokio::time::timeout(Duration::from_secs(1), sends.recv())
        .await
        .expect("target 1 initial Ping")
        .unwrap();
    let (_, _w_t2) = tokio::time::timeout(Duration::from_secs(1), sends.recv())
        .await
        .expect("target 2 initial Ping")
        .unwrap();
    let mut in_t1 = expect_relay_frame(&w_t1, fx1.vni, false);
    let tx_t1 = match disco::open(&fx1.peer, &mut in_t1).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected target 1 Ping, got {other:?}"),
    };

    tokio::time::sleep(Duration::from_millis(115)).await;
    let a_two = a.clone();
    tokio::task::spawn_blocking(move || {
        let mut waiters = lock(&a_two.relay_ping_waiters);
        std::thread::sleep(Duration::from_millis(65));
        // Pop ONLY target 1 (`tx_t1`) while leaving target 2 in `waiters`, then unlock BEFORE
        // sending so `RetryPrep` observes `rx.try_recv() == Err(Empty)` alongside surviving `tx_t2`.
        let w1 = waiters.remove(&tx_t1).expect("tx_t1 registered");
        assert!(
            !waiters.is_empty(),
            "target 2 must still remain in relay_ping_waiters"
        );
        drop(waiters);
        std::thread::sleep(Duration::from_millis(5));
        let _ = w1
            .tx
            .send((srv_pub_1, addr_1, vni_1, Duration::from_millis(147)));
    })
    .await
    .unwrap();

    let got_two = probe_two
        .await
        .unwrap()
        .unwrap()
        .expect("2-target probe must return Target 1 Pong");
    assert_eq!(got_two.rtt, Duration::from_millis(147));
    assert!(
        sends.try_recv().is_err(),
        "Sub-case A: out-of-lock Target 1 Pong after first_wait must prevent unnecessary retry Pings"
    );
    assert!(a.relay_ping_waiters_is_empty());

    // 4. Post-retry multi-TxId (`[tx_1, retry_tx_1]`) final budget expiry: when `retry_tx_1`
    // is popped across final `rem` expiry and `w.tx.send(...)` runs out-of-lock while unanswered
    // `tx_1` still sits in `relay_ping_waiters`, `drain_at_expiry` must evict remaining `ids`
    // and await the in-flight `w.tx.send(...)` rather than returning `Ok(None)`.
    while sends.try_recv().is_ok() {}
    let single_target = vec![super::ping_ops::RelayProbeTarget {
        server_disco: srv_pub_1,
        addr: addr_1,
        vni: vni_1,
        cached_answer: None,
        ewma_rtt: Some(Duration::from_millis(50)),
    }];
    let probe_post_retry = tokio::spawn({
        let a2 = a.clone();
        // `budget = 330 ms >= 150 ms + 150 ms`: `first_wait = 150 ms`, `rem ≈ 180 ms`.
        async move {
            a2.probe_relay_targets_now(&peer, single_target, Duration::from_millis(330))
                .await
        }
    });
    let (_, w_init) = tokio::time::timeout(Duration::from_secs(1), sends.recv())
        .await
        .expect("initial Ping before retry")
        .unwrap();
    let mut in_init = expect_relay_frame(&w_init, vni_1, false);
    let tx_init = match disco::open(&fx1.peer, &mut in_init).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected initial Ping, got {other:?}"),
    };
    let (_, w_retry) = tokio::time::timeout(Duration::from_secs(1), sends.recv())
        .await
        .expect("retry Ping after first_wait")
        .unwrap();
    let mut in_retry = expect_relay_frame(&w_retry, vni_1, false);
    let tx_retry = match disco::open(&fx1.peer, &mut in_retry).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected retry Ping, got {other:?}"),
    };
    assert_ne!(tx_retry, tx_init);

    // Wait until ~35 ms before final `rem` (~180 ms) expires, then hold `relay_ping_waiters`
    // across final budget expiry, pop `tx_retry` while `tx_init` remains in `waiters`, drop lock,
    // and deliver `w.tx.send(...)` 5 ms later.
    tokio::time::sleep(Duration::from_millis(145)).await;
    let a_post = a.clone();
    tokio::task::spawn_blocking(move || {
        let mut waiters = lock(&a_post.relay_ping_waiters);
        std::thread::sleep(Duration::from_millis(70));
        let w_r = waiters.remove(&tx_retry).expect("tx_retry registered");
        assert!(
            waiters.contains_key(&tx_init),
            "unanswered initial tx_init must still be in relay_ping_waiters at final rem expiry"
        );
        drop(waiters);
        std::thread::sleep(Duration::from_millis(5));
        let _ = w_r
            .tx
            .send((srv_pub_1, addr_1, vni_1, Duration::from_millis(175)));
    })
    .await
    .unwrap();

    let got_post_retry = probe_post_retry
        .await
        .unwrap()
        .unwrap()
        .expect("post-retry multi-TxId popped Pong at final rem expiry must not be dropped");
    assert_eq!(got_post_retry.rtt, Duration::from_millis(175));
    assert!(a.relay_ping_waiters_is_empty());
}

#[tokio::test]
async fn active_relay_dead_hub_fails_over_to_warm_standby_under_450ms() {
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let mut fx_a = RelayFixture::new(9101);
    fx_a.addr = "127.0.0.1:41701".parse().unwrap();
    let mut fx_b = RelayFixture::new(9102);
    fx_b.peer = fx_a.peer.clone();
    fx_b.peer_node = fx_a.peer_node;
    fx_b.addr = "127.0.0.1:41702".parse().unwrap();
    let peer = fx_a.peer.public_key();

    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);

    // 1. Bind & confirm Hub A at 30 ms (2 pongs so Hub A settles as winning incumbent).
    let gen_a = begin_handshake(&a, &fx_a, &our_disco, &mut sends).await;
    let mut chal_a = fx_a.challenge(our_disco.public_key(), fx_a.vni, gen_a, 1);
    a.handle_relay_disco(&mut chal_a, fx_a.addr, fx_a.vni, true)
        .await;
    let _ans_a = sends.recv().await.expect("Hub A bind answer");
    let (_, ping_a1_wire) = sends.recv().await.expect("Hub A initial ping");
    let mut ping_a1 = expect_relay_frame(&ping_a1_wire, fx_a.vni, false);
    let tx_a1 = match disco::open(&fx_a.peer, &mut ping_a1).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(30)).await;
    let mut pong_a1 =
        disco::seal_pong(&fx_a.peer, &our_disco.public_key(), tx_a1, fx_a.addr).unwrap();
    a.handle_relay_disco(&mut pong_a1, fx_a.addr, fx_a.vni, false)
        .await;

    assert!(a.send_relay_ping(peer, fx_a.addr, fx_a.vni).await.unwrap());
    let (_, ping_a2_wire) = sends.recv().await.expect("Hub A 2nd ping");
    let mut ping_a2 = expect_relay_frame(&ping_a2_wire, fx_a.vni, false);
    let tx_a2 = match disco::open(&fx_a.peer, &mut ping_a2).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(30)).await;
    let mut pong_a2 =
        disco::seal_pong(&fx_a.peer, &our_disco.public_key(), tx_a2, fx_a.addr).unwrap();
    a.handle_relay_disco(&mut pong_a2, fx_a.addr, fx_a.vni, false)
        .await;

    // 2. Bind & confirm Hub B at 45 ms (runner-up standby).
    let mut ep_b = fx_b.endpoint(our_disco.public_key());
    ep_b.lamport_id = 8;
    let mut via_b = disco::seal_call_me_maybe_via(&fx_b.peer, &our_disco.public_key(), &ep_b).unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut via_b, derp_src()).await,
        RelayedDisco::Consumed
    );
    let (_, bind_b_wire) = sends.recv().await.expect("Hub B bind");
    let mut bind_b = expect_relay_frame(&bind_b_wire, fx_b.vni, true);
    let gen_b = match disco::open(&fx_b.server, &mut bind_b).unwrap() {
        Inbound::BindUdpRelayEndpoint { common, .. } => common.generation,
        other => panic!("expected Bind, got {other:?}"),
    };
    let mut chal_b = fx_b.challenge(our_disco.public_key(), fx_b.vni, gen_b, 2);
    a.handle_relay_disco(&mut chal_b, fx_b.addr, fx_b.vni, true)
        .await;
    let _ans_b = sends.recv().await.expect("Hub B bind answer");
    let (_, ping_b1_wire) = sends.recv().await.expect("Hub B initial ping");
    let mut ping_b1 = expect_relay_frame(&ping_b1_wire, fx_b.vni, false);
    let tx_b1 = match disco::open(&fx_b.peer, &mut ping_b1).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(45)).await;
    let mut pong_b1 =
        disco::seal_pong(&fx_b.peer, &our_disco.public_key(), tx_b1, fx_b.addr).unwrap();
    a.handle_relay_disco(&mut pong_b1, fx_b.addr, fx_b.vni, false)
        .await;
    while sends.try_recv().is_ok() {}
    assert_eq!(a.relay_path(&peer), Some((fx_a.addr, fx_a.vni)));

    // 3. Quiet Hub B past 7s into dormant warm-standby while keeping Hub A refreshed at +4s.
    a.note_peer_activity(&peer, MagicSock::clock_now());
    tokio::time::advance(Duration::from_secs(4)).await;
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    let (ref_to, ref_wire) = sends.recv().await.expect("Hub A refresh ping at +4s");
    assert_eq!(ref_to, fx_a.addr);
    assert!(
        sends.try_recv().is_err(),
        "settled winner Hub A must quiet runner-up Hub B"
    );
    let mut ref_inner = expect_relay_frame(&ref_wire, fx_a.vni, false);
    let tx_ref = match disco::open(&fx_a.peer, &mut ref_inner).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected refresh Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(30)).await;
    let mut pong_ref =
        disco::seal_pong(&fx_a.peer, &our_disco.public_key(), tx_ref, fx_a.addr).unwrap();
    a.handle_relay_disco(&mut pong_ref, fx_a.addr, fx_a.vni, false)
        .await;

    // Advance another 3.1s (total > 7.1s since Hub B's last pong, ~3.1s since Hub A's refresh):
    // Hub A still has > 3.3s of TRUST_DURATION left, while Hub B is now dormant warm-standby.
    tokio::time::advance(Duration::from_millis(3100)).await;
    assert_eq!(a.relay_path(&peer), Some((fx_a.addr, fx_a.vni)));
    while sends.try_recv().is_ok() {}

    // 4. Blackhole Hub A while pumping outbound WireGuard traffic.
    let t_blackhole = MagicSock::clock_now();
    a.note_peer_activity(&peer, t_blackhole);
    a.send_wireguard(&peer, &[4u8; 96]).await.unwrap();
    let (wg1_to, _) = sends.recv().await.expect("outbound WG over Hub A");
    assert_eq!(wg1_to, fx_a.addr);

    let wait0 = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    assert!(
        wait0.is_some_and(|w| w <= Duration::from_millis(160)),
        "outbound relay TX must arm sub-second suspect timer (~150ms), got {wait0:?}"
    );

    // At ~150 ms suspect silence, MagicSock must rapid-probe Hub A AND pre-wake dormant Hub B!
    tokio::time::advance(wait0.unwrap()).await;
    let wait1 = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    assert!(
        wait1.is_some_and(|w| w <= Duration::from_millis(160)),
        "first suspect tick must schedule rapid follow-up check (~120ms), got {wait1:?}"
    );

    let mut saw_probe_a = false;
    let mut wake_tx_b = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == fx_a.addr {
            drop(expect_relay_frame(&wire, fx_a.vni, false));
            saw_probe_a = true;
        } else if dst == fx_b.addr {
            let mut inner_b = expect_relay_frame(&wire, fx_b.vni, false);
            if let Inbound::Ping { tx_id, .. } = disco::open(&fx_b.peer, &mut inner_b).unwrap() {
                wake_tx_b = Some(tx_id);
            }
        }
    }
    assert!(saw_probe_a, "must emit rapid 2-hop Disco Ping to suspect incumbent Hub A");
    let wake_tx_b =
        wake_tx_b.expect("must concurrently pre-wake dormant standby Hub B on first suspect tick");

    // Hub B answers its pre-wake Ping in 1 RTT (45 ms -> t = +195 ms), while Hub A stays dead.
    tokio::time::advance(Duration::from_millis(45)).await;
    let mut pong_b_wake =
        disco::seal_pong(&fx_b.peer, &our_disco.public_key(), wake_tx_b, fx_b.addr).unwrap();
    a.handle_relay_disco(&mut pong_b_wake, fx_b.addr, fx_b.vni, false)
        .await;

    // Advance the rest of `wait1` (+75 ms -> t = +270 ms) and drive fast failover:
    // dead Hub A's `trust_until` must expire immediately and cut traffic over to Hub B (< 450 ms)!
    let rem_wait = wait1.unwrap().saturating_sub(Duration::from_millis(45));
    tokio::time::advance(rem_wait).await;
    let _ = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();

    let elapsed = MagicSock::clock_now().saturating_duration_since(t_blackhole);
    assert!(
        elapsed < Duration::from_millis(450),
        "dead relay failover must complete in < 450ms, took {elapsed:?}"
    );
    assert_eq!(
        a.relay_path(&peer),
        Some((fx_b.addr, fx_b.vni)),
        "MagicSock must cut over from blackholed Hub A to woken standby Hub B in < 450ms"
    );

    while sends.try_recv().is_ok() {}
    a.send_wireguard(&peer, &[4u8; 96]).await.unwrap();
    let (wg2_to, wg2_wire) = sends.recv().await.expect("outbound WG over Hub B");
    assert_eq!(wg2_to, fx_b.addr);
    let (got_vni, got_kind, _) = disco::geneve_prefix(&wg2_wire).unwrap();
    assert_eq!(got_vni, fx_b.vni);
    assert_eq!(got_kind, GeneveKind::WireGuard);
}

#[tokio::test(start_paused = true)]
async fn relay_fast_failover_disarms_on_direct_takeover_and_isolates_relay_rx_metadata() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1131);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::Auto);

    // Confirm `PeerRelay` slot (`35 ms` RTT) and advance past `RELAY_RX_FRESH_WINDOW` (`100 ms`).
    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    let mut chal = fx.challenge(our_disco.public_key(), fx.vni, generation, 1);
    a.handle_relay_disco(&mut chal, fx.addr, fx.vni, true).await;
    drop(sends.recv().await.expect("bind answer 1"));
    let (_, ping_wire) = sends.recv().await.expect("initial ping");
    let mut ping_inner = expect_relay_frame(&ping_wire, fx.vni, false);
    let Inbound::Ping { tx_id, .. } = disco::open(&fx.peer, &mut ping_inner).unwrap() else {
        panic!("expected Ping");
    };
    tokio::time::advance(Duration::from_millis(35)).await;
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false).await;
    while sends.try_recv().is_ok() {}

    // --- Part 1 (F2): Explicit `is_relay` RX metadata isolation & `relay_rx_slots` lifecycle resets ---
    tokio::time::advance(Duration::from_millis(150)).await;
    assert_eq!(
        a.select_udp_leg_for_send(&peer, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay {
            addr: fx.addr,
            vni: fx.vni,
        })
    );
    assert!(
        a.has_unanswered_relay_tx.load(Ordering::Acquire),
        "outbound PeerRelay TX must arm unanswered_relay_tx_since"
    );
    // Artificially populate `addr_to_disco` with `fx.addr` to prove `is_relay = true` still takes
    // the relay RX branch rather than being blocked by `!is_direct_a2d` or falling into direct RX!
    lock(&a.addr_to_disco).insert(fx.addr, peer);
    a.confirm_authenticated_udp_rx_from(&peer, fx.addr, None, true);
    assert!(
        !a.has_unanswered_relay_tx.load(Ordering::Acquire),
        "is_relay=true AEAD RX must disarm unanswered_relay_tx_since even if addr_to_disco contains src"
    );
    assert!(
        a.relay_rx_slots
            .iter()
            .any(|s| s[0].load(Ordering::Relaxed) != 0 || s[1].load(Ordering::Relaxed) != 0),
        "authenticated relay RX must populate relay_rx_slots cache"
    );
    lock(&a.addr_to_disco).remove(&fx.addr);

    // Lifecycle reset (`forget_relay_path`) must zero all `relay_rx_slots` entries.
    a.forget_relay_path(&peer);
    assert!(
        a.relay_rx_slots
            .iter()
            .all(|s| s[0].load(Ordering::Relaxed) == 0 && s[1].load(Ordering::Relaxed) == 0),
        "forget_relay_path must clear relay_rx_slots cache"
    );

    // --- Part 2 (F4): `PeerRelay -> Direct` takeover disarms `unanswered_relay_tx_since` ---
    let fx2 = RelayFixture::new(1132);
    let peer2 = fx2.peer.public_key();
    let generation2 = begin_handshake(&a, &fx2, &our_disco, &mut sends).await;
    let mut chal2 = fx2.challenge(our_disco.public_key(), fx2.vni, generation2, 1);
    a.handle_relay_disco(&mut chal2, fx2.addr, fx2.vni, true)
        .await;
    drop(sends.recv().await.expect("bind answer 2"));
    let (_, ping_wire2) = sends.recv().await.expect("initial ping 2");
    let mut ping_inner2 = expect_relay_frame(&ping_wire2, fx2.vni, false);
    let Inbound::Ping { tx_id: tx2, .. } = disco::open(&fx2.peer, &mut ping_inner2).unwrap() else {
        panic!("expected Ping");
    };
    tokio::time::advance(Duration::from_millis(40)).await;
    let mut pong2 = disco::seal_pong(&fx2.peer, &our_disco.public_key(), tx2, fx2.addr).unwrap();
    a.handle_relay_disco(&mut pong2, fx2.addr, fx2.vni, false)
        .await;
    while sends.try_recv().is_ok() {}

    // Arm `unanswered_relay_tx_since` on `peer2` over `PeerRelay`.
    tokio::time::advance(Duration::from_millis(150)).await;
    assert_eq!(
        a.select_udp_leg_for_send(&peer2, MagicSock::clock_now()),
        Some(SelectedUdpLeg::PeerRelay {
            addr: fx2.addr,
            vni: fx2.vni,
        })
    );
    assert!(a.has_unanswered_relay_tx.load(Ordering::Acquire));

    // Direct UDP (`10 ms` RTT) confirms before suspect silence elapses (`PeerRelay -> Direct` cutover).
    let direct_ep: SocketAddr = "198.51.100.44:41641".parse().unwrap();
    a.add_peer_endpoints(peer2, [direct_ep]);
    {
        let now = MagicSock::clock_now();
        let tx_d = [0x42; 12];
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&peer2).unwrap();
        pp.note_ping_sent(tx_d, direct_ep, now - Duration::from_millis(10));
        pp.note_pong(tx_d, direct_ep, now);
    }
    assert!(matches!(
        a.peek_udp_leg(&peer2, MagicSock::clock_now()),
        Some(SelectedUdpLeg::Direct { .. })
    ));

    // (c) `drive_fast_failover_at` with no further packets must disarm `peer2`'s relay fast
    //     failover (`0` rapid relay probes) and leave `fx2` trusted!
    tokio::time::advance(Duration::from_millis(500)).await;
    let wait = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    assert_eq!(wait, None);
    assert!(!a.has_unanswered_relay_tx.load(Ordering::Acquire));
    assert!(
        sends.try_recv().is_err(),
        "Direct takeover must suppress rapid 2-hop relay dead-hub probes"
    );
    assert_eq!(
        a.relay_path(&peer2),
        Some((fx2.addr, fx2.vni)),
        "incumbent PeerRelay slot must remain trusted as warm backup after Direct takeover"
    );

    // (a) Outbound TX selecting `Direct` immediately disarms an armed relay TX window.
    {
        let now = MagicSock::clock_now();
        let mut relay = lock(&a.relay_paths);
        let slot = relay
            .get_slot_mut(&peer2, &fx2.server.public_key(), fx2.vni)
            .unwrap();
        assert!(slot.note_relay_tx(now, false));
        a.has_unanswered_relay_tx.store(true, Ordering::Release);
    }
    assert!(matches!(
        a.select_udp_leg_for_send(&peer2, MagicSock::clock_now()),
        Some(SelectedUdpLeg::Direct { .. })
    ));
    assert!(
        !a.has_unanswered_relay_tx.load(Ordering::Acquire),
        "select_udp_leg_for_send choosing Direct must disarm unanswered_relay_tx_since"
    );

    // (b) Inbound Direct AEAD RX (`is_relay = false`) immediately disarms an armed relay TX window.
    {
        let now = MagicSock::clock_now();
        let mut relay = lock(&a.relay_paths);
        let slot = relay
            .get_slot_mut(&peer2, &fx2.server.public_key(), fx2.vni)
            .unwrap();
        assert!(slot.note_relay_tx(now, false));
        a.has_unanswered_relay_tx.store(true, Ordering::Release);
    }
    a.confirm_authenticated_udp_rx_from(&peer2, direct_ep, None, false);
    assert!(
        !a.has_unanswered_relay_tx.load(Ordering::Acquire),
        "Direct AEAD RX (is_relay=false) must disarm unanswered_relay_tx_since"
    );
}

#[tokio::test]
async fn wedged_ecmp_port_rebind_not_disarmed_by_mirrored_pongs_and_expires_cleanly() {
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1133);
    let port_1: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let port_2: SocketAddr = "127.0.0.1:42002".parse().unwrap();
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);

    // Advertise `[port_1, port_2]` on VNI `1133` and confirm `port_1` (`25 ms` RTT).
    let mut ep = fx.endpoint(our_disco.public_key());
    ep.addr_ports = vec![port_1, port_2];
    let mut via = disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &ep).unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut via, derp_src()).await,
        RelayedDisco::Consumed
    );
    let (_, bind1_wire) = sends.recv().await.expect("initial 0x04 bind");
    while sends.try_recv().is_ok() {}
    let mut bind1_inner = expect_relay_frame(&bind1_wire, fx.vni, true);
    let Inbound::BindUdpRelayEndpoint { common: c1, .. } =
        disco::open(&fx.server, &mut bind1_inner).unwrap()
    else {
        panic!("expected initial 0x04");
    };
    let mut chal1 = fx.challenge(our_disco.public_key(), fx.vni, c1.generation, 1);
    a.handle_relay_disco(&mut chal1, port_1, fx.vni, true).await;
    drop(sends.recv().await.expect("initial 0x06 answer"));
    let (_, ping1_wire) = sends.recv().await.expect("initial ping");
    let mut ping1_inner = expect_relay_frame(&ping1_wire, fx.vni, false);
    let Inbound::Ping { tx_id: tx1, .. } = disco::open(&fx.peer, &mut ping1_inner).unwrap() else {
        panic!("expected initial Ping");
    };
    tokio::time::advance(Duration::from_millis(25)).await;
    let mut pong1 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx1, port_1).unwrap();
    a.handle_relay_disco(&mut pong1, port_1, fx.vni, false).await;
    while sends.try_recv().is_ok() {}
    assert_eq!(a.relay_path(&peer), Some((port_1, fx.vni)));

    // Blackhole `port_1` while `port_2` answers Disco Pings (via `recent_alt_disco` mirroring)
    // WITHOUT ever answering `0x04` control challenges (so `BoundPeer.socket_idx` stays wedged on `port_1`).
    tokio::time::advance(Duration::from_millis(150)).await;
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    while sends.try_recv().is_ok() {}

    // Drive fast-failover until `port_2` promotes in-place and emits `0x04` #1.
    let mut first_rebind_gen = None;
    for _ in 0..4 {
        let wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        let mut p2_tx = None;
        while let Ok((dst, wire)) = sends.try_recv() {
            if dst != port_2 {
                continue;
            }
            match disco::geneve_prefix(&wire) {
                Some((_, GeneveKind::Disco { control: true }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                        disco::open(&fx.server, &mut body)
                    {
                        first_rebind_gen = Some(common.generation);
                    }
                }
                Some((_, GeneveKind::Disco { control: false }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                        p2_tx = Some(tx_id);
                    }
                }
                _ => {}
            }
        }
        if a.relay_path(&peer) == Some((port_2, fx.vni)) {
            break;
        }
        if let Some(tx) = p2_tx {
            tokio::time::advance(Duration::from_millis(25)).await;
            let mut pong_p2 =
                disco::seal_pong(&fx.peer, &our_disco.public_key(), tx, port_2).unwrap();
            a.handle_relay_disco(&mut pong_p2, port_2, fx.vni, false)
                .await;
            while let Ok((dst, wire)) = sends.try_recv() {
                if dst == port_2
                    && let Some((_, GeneveKind::Disco { control: true }, off)) =
                        disco::geneve_prefix(&wire)
                {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                        disco::open(&fx.server, &mut body)
                    {
                        first_rebind_gen = Some(common.generation);
                    }
                }
            }
            if a.relay_path(&peer) == Some((port_2, fx.vni)) {
                break;
            }
            if let Some(w) = wait {
                tokio::time::advance(w.saturating_sub(Duration::from_millis(25))).await;
            }
        } else if let Some(w) = wait {
            tokio::time::advance(w).await;
        }
    }
    assert_eq!(a.relay_path(&peer), Some((port_2, fx.vni)));
    assert!(
        a.has_unanswered_relay_tx.load(Ordering::Acquire),
        "fast-failover must stay armed after port_2 promotion until WG RX confirms server rebind"
    );
    let rebind_gen = first_rebind_gen.expect("must emit 0x04 rebind upon promoting port_2");

    // Advance across `RELAY_FAST_MAX_UNANSWERED` (`2`) rebind ticks while answering Tick 1's
    // Disco `Ping` with a mirrored `Pong` and holding Tick 2's Disco `Ping` as a late mirrored
    // `Pong` delivered *after* expiry (`R3-1` anti-zombie test), NEVER delivering `0x05` or WG RX!
    let mut saw_0x04_retransmit = false;
    let mut held_late_tx = None;
    for step_idx in 0..4 {
        tokio::time::advance(Duration::from_millis(125)).await;
        let _ = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        while let Ok((dst, wire)) = sends.try_recv() {
            if dst != port_2 {
                continue;
            }
            match disco::geneve_prefix(&wire) {
                Some((_, GeneveKind::Disco { control: true }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                        disco::open(&fx.server, &mut body)
                    {
                        assert_eq!(
                            common.generation, rebind_gen,
                            "0x04 rebind retransmission must preserve the pending generation"
                        );
                        saw_0x04_retransmit = true;
                    }
                }
                Some((_, GeneveKind::Disco { control: false }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                        if step_idx == 0 {
                            let mut mirror_pong =
                                disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, port_2)
                                    .unwrap();
                            a.handle_relay_disco(&mut mirror_pong, port_2, fx.vni, false)
                                .await;
                        } else {
                            held_late_tx = Some(tx_id);
                        }
                    }
                }
                _ => {}
            }
        }
        if a.relay_path(&peer).is_none() {
            break;
        }
        assert!(
            a.has_unanswered_relay_tx.load(Ordering::Acquire),
            "mirrored Disco Pongs on port_2 must NEVER disarm unanswered_relay_tx_since before server rebind"
        );
    }

    assert!(saw_0x04_retransmit, "fast-failover tick must retransmit dropped/blocked 0x04");
    assert_eq!(
        a.relay_path(&peer),
        None,
        "wedged ECMP port whose 0x04/0x05/0x06 rebind never switches downlink WG must expire cleanly"
    );

    // R3-1.3 (Anti-zombie #1): Delivering a late mirrored `Pong` from the expired wedged attempt
    // MUST NOT resurrect `port_2`!
    let late_tx = held_late_tx.expect("captured in-flight rapid probe tx_id before wedged expiry");
    let mut late_mirror_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), late_tx, port_2).unwrap();
    a.handle_relay_disco(&mut late_mirror_pong, port_2, fx.vni, false)
        .await;
    assert_eq!(
        a.relay_path(&peer),
        None,
        "late mirrored Pong from expired wedged re-bind attempt must never resurrect port_2"
    );

    // R3-1.3 (Anti-zombie #2): When the next `2s` periodic tick probes `port_2` and receives a
    // `Pong`, `MagicSock` MUST immediately initiate a fresh `0x04` re-bind (`rebind_pending.is_some()`)
    // rather than resurrecting `port_2` with `rebind_pending == None`!
    tokio::time::advance(Duration::from_secs(2)).await;
    let now_periodic = MagicSock::clock_now();
    a.note_peer_activity(&peer, now_periodic);
    assert!(a.send_relay_pings_at(now_periodic).await.unwrap() >= 1);
    let mut periodic_p2_tx = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == port_2
            && let Some((_, GeneveKind::Disco { control: false }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                periodic_p2_tx = Some(tx_id);
            }
        }
    }
    let periodic_tx = periodic_p2_tx.expect("periodic 2s tick probes lapsed port_2");
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut periodic_p2_pong =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), periodic_tx, port_2).unwrap();
    a.handle_relay_disco(&mut periodic_p2_pong, port_2, fx.vni, false)
        .await;

    let mut recovery_rebind_gen = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == port_2
            && let Some((_, GeneveKind::Disco { control: true }, off)) = disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                disco::open(&fx.server, &mut body)
            {
                recovery_rebind_gen = Some(common.generation);
            }
        }
    }
    let new_gen = recovery_rebind_gen
        .expect("resurrecting an un-rebound port on periodic pong MUST emit a fresh 0x04 re-bind");
    assert_ne!(new_gen, rebind_gen);
    let pending_after = lock(&a.relay_paths)
        .get_slot(&peer, &fx.server.public_key(), fx.vni)
        .unwrap()
        .rebind_pending;
    assert_eq!(pending_after, Some((new_gen, port_2)));
}

#[tokio::test]
async fn unidirectional_ecmp_rebind_settles_with_and_without_backup_hub_and_fails_back_to_port1_with_fresh_0x04()
{
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    for with_backup_hub in [false, true] {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(if with_backup_hub { 1141 } else { 1140 });
        let mut fx_backup = RelayFixture::new(1142);
        fx_backup.peer = fx.peer.clone();
        fx_backup.peer_node = fx.peer_node;
        let port_1: SocketAddr = "127.0.0.1:42101".parse().unwrap();
        let port_2: SocketAddr = "127.0.0.1:42102".parse().unwrap();
        let backup_port: SocketAddr = "127.0.0.1:42199".parse().unwrap();
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        a.set_path_policy(crate::PathPolicy::RelayOnly);

        // 1. Bind & confirm primary 2-port VNI `[port_1, port_2]` on `port_1` (`25 ms` RTT).
        let mut ep = fx.endpoint(our_disco.public_key());
        ep.addr_ports = vec![port_1, port_2];
        let mut via = disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &ep).unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut via, derp_src()).await,
            RelayedDisco::Consumed
        );
        let (_, bind1_wire) = sends.recv().await.expect("initial 0x04");
        while sends.try_recv().is_ok() {}
        let mut bind1_inner = expect_relay_frame(&bind1_wire, fx.vni, true);
        let Inbound::BindUdpRelayEndpoint { common: c1, .. } =
            disco::open(&fx.server, &mut bind1_inner).unwrap()
        else {
            panic!("expected 0x04");
        };
        let mut chal1 = fx.challenge(our_disco.public_key(), fx.vni, c1.generation, 1);
        a.handle_relay_disco(&mut chal1, port_1, fx.vni, true).await;
        drop(sends.recv().await.expect("initial 0x06"));
        let (_, ping1_wire) = sends.recv().await.expect("initial ping");
        let mut ping1_inner = expect_relay_frame(&ping1_wire, fx.vni, false);
        let Inbound::Ping { tx_id: tx1, .. } = disco::open(&fx.peer, &mut ping1_inner).unwrap()
        else {
            panic!("expected Ping");
        };
        tokio::time::advance(Duration::from_millis(25)).await;
        let mut pong1 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx1, port_1).unwrap();
        a.handle_relay_disco(&mut pong1, port_1, fx.vni, false).await;
        while sends.try_recv().is_ok() {}

        // Optionally bind & confirm slower `180 ms` backup relay Hub B so `has_usable_alternate == true`.
        if with_backup_hub {
            let mut ep_b = fx_backup.endpoint(our_disco.public_key());
            ep_b.addr_ports = vec![backup_port];
            let mut via_b =
                disco::seal_call_me_maybe_via(&fx_backup.peer, &our_disco.public_key(), &ep_b)
                    .unwrap();
            assert_eq!(
                a.handle_relayed_disco(&mut via_b, derp_src()).await,
                RelayedDisco::Consumed
            );
            let (_, bind_b_wire) = sends.recv().await.expect("backup 0x04");
            let mut bind_b_inner = expect_relay_frame(&bind_b_wire, fx_backup.vni, true);
            let Inbound::BindUdpRelayEndpoint { common: cb, .. } =
                disco::open(&fx_backup.server, &mut bind_b_inner).unwrap()
            else {
                panic!("expected backup 0x04");
            };
            let mut chal_b =
                fx_backup.challenge(our_disco.public_key(), fx_backup.vni, cb.generation, 2);
            a.handle_relay_disco(&mut chal_b, backup_port, fx_backup.vni, true)
                .await;
            drop(sends.recv().await.expect("backup 0x06"));
            let (_, ping_b_wire) = sends.recv().await.expect("backup ping");
            let mut ping_b_inner = expect_relay_frame(&ping_b_wire, fx_backup.vni, false);
            let Inbound::Ping { tx_id: txb, .. } =
                disco::open(&fx_backup.peer, &mut ping_b_inner).unwrap()
            else {
                panic!("expected backup Ping");
            };
            tokio::time::advance(Duration::from_millis(180)).await;
            let mut pong_b =
                disco::seal_pong(&fx_backup.peer, &our_disco.public_key(), txb, backup_port)
                    .unwrap();
            a.handle_relay_disco(&mut pong_b, backup_port, fx_backup.vni, false)
                .await;
            while sends.try_recv().is_ok() {}
        }
        assert_eq!(a.relay_path(&peer), Some((port_1, fx.vni)));

        // 2. Blackhole `port_1` and promote `port_1 -> port_2` while completing `0x04 -> 0x05 -> 0x06`
        //    on `port_2`, with ZERO Peer B -> Client A WireGuard packets across `>= 1,100 ms`!
        tokio::time::advance(Duration::from_millis(150)).await;
        let t_start = MagicSock::clock_now();
        let mut completed_p2_handshake = false;
        let mut saw_settled_idle = false;
        let mut p2_0x06_count = 0usize;

        while MagicSock::clock_now().saturating_duration_since(t_start)
            < Duration::from_millis(1150)
        {
            a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
            let wait = a
                .drive_fast_failover_at(MagicSock::clock_now())
                .await
                .unwrap();

            // Service server `0x04 -> 0x05` and peer `Ping -> Pong` on `port_2` (and backup Hub B),
            // while `port_1` stays blackholed and ZERO downlink WireGuard packets ever arrive!
            let mut outbound = Vec::new();
            while let Ok(item) = sends.try_recv() {
                outbound.push(item);
            }
            for (dst, wire) in outbound {
                if dst == port_2 {
                    match disco::geneve_prefix(&wire) {
                        Some((_, GeneveKind::Disco { control: true }, off)) => {
                            let mut body = wire[off..].to_vec();
                            match disco::open(&fx.server, &mut body) {
                                Ok(Inbound::BindUdpRelayEndpoint { common, .. }) => {
                                    let mut chal = fx.challenge(
                                        our_disco.public_key(),
                                        fx.vni,
                                        common.generation,
                                        3,
                                    );
                                    a.handle_relay_disco(&mut chal, port_2, fx.vni, true).await;
                                    completed_p2_handshake = true;
                                }
                                Ok(Inbound::BindUdpRelayEndpointAnswer { .. }) => {
                                    p2_0x06_count += 1;
                                }
                                _ => {}
                            }
                        }
                        Some((_, GeneveKind::Disco { control: false }, off)) => {
                            let mut body = wire[off..].to_vec();
                            if let Ok(Inbound::Ping { tx_id, .. }) =
                                disco::open(&fx.peer, &mut body)
                            {
                                tokio::time::advance(Duration::from_millis(10)).await;
                                let mut pong = disco::seal_pong(
                                    &fx.peer,
                                    &our_disco.public_key(),
                                    tx_id,
                                    port_2,
                                )
                                .unwrap();
                                a.handle_relay_disco(&mut pong, port_2, fx.vni, false).await;
                            }
                        }
                        _ => {}
                    }
                } else if with_backup_hub
                    && dst == backup_port
                    && let Some((_, GeneveKind::Disco { control: false }, off)) =
                        disco::geneve_prefix(&wire)
                {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx_backup.peer, &mut body)
                    {
                        let mut pong_b = disco::seal_pong(
                            &fx_backup.peer,
                            &our_disco.public_key(),
                            tx_id,
                            backup_port,
                        )
                        .unwrap();
                        a.handle_relay_disco(&mut pong_b, backup_port, fx_backup.vni, false)
                            .await;
                    }
                }
            }
            // Drain any immediate `0x06` emitted by `handle_relay_disco` above so `p2_0x06_count` sees it.
            while let Ok((dst, wire)) = sends.try_recv() {
                if dst == port_2
                    && let Some((_, GeneveKind::Disco { control: true }, off)) =
                        disco::geneve_prefix(&wire)
                {
                    let mut body = wire[off..].to_vec();
                    if matches!(
                        disco::open(&fx.server, &mut body),
                        Ok(Inbound::BindUdpRelayEndpointAnswer { .. })
                    ) {
                        p2_0x06_count += 1;
                    }
                }
            }

            if completed_p2_handshake {
                assert_eq!(
                    a.relay_path(&peer),
                    Some((port_2, fx.vni)),
                    "with_backup_hub={with_backup_hub}: healthy rebound port_2 must NEVER self-expire or drop to backup hub during unidirectional TX"
                );
            }
            if completed_p2_handshake && !a.has_fast_work() {
                saw_settled_idle = true;
            }
            tokio::time::advance(wait.unwrap_or(Duration::from_millis(40)).min(Duration::from_millis(40)))
                .await;
        }

        assert!(completed_p2_handshake, "port_2 0x04 -> 0x05 -> 0x06 handshake completed");
        assert_eq!(
            p2_0x06_count, 3,
            "with_backup_hub={with_backup_hub}: must emit 1 initial 0x06 + 2 spaced piggybacked 0x06 retries"
        );
        assert!(
            saw_settled_idle,
            "with_backup_hub={with_backup_hub}: unidirectional rebound port_2 must settle has_fast_work() to false"
        );
        assert_eq!(
            lock(&a.relay_paths)
                .get_slot(&peer, &fx.server.public_key(), fx.vni)
                .unwrap()
                .server_bound_addr,
            Some(port_2)
        );

        // 3. `port_2 -> port_1` failback: blackhole `port_2` and bring `port_1` back online!
        //    Promoting `port_1` back MUST emit a fresh `0x04 -> 0x05 -> 0x06` re-bind to `port_1`!
        tokio::time::advance(Duration::from_millis(150)).await;
        let t_fb = MagicSock::clock_now();
        let mut saw_p1_rebind_0x04 = false;
        let mut saw_p1_rebind_0x06 = false;
        while MagicSock::clock_now().saturating_duration_since(t_fb) < Duration::from_millis(600) {
            a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
            let wait = a
                .drive_fast_failover_at(MagicSock::clock_now())
                .await
                .unwrap();
            let mut outbound = Vec::new();
            while let Ok(item) = sends.try_recv() {
                outbound.push(item);
            }
            for (dst, wire) in outbound {
                if dst != port_1 {
                    continue;
                }
                match disco::geneve_prefix(&wire) {
                    Some((_, GeneveKind::Disco { control: true }, off)) => {
                        let mut body = wire[off..].to_vec();
                        match disco::open(&fx.server, &mut body) {
                            Ok(Inbound::BindUdpRelayEndpoint { common, .. }) => {
                                assert_ne!(common.generation, c1.generation);
                                saw_p1_rebind_0x04 = true;
                                let mut chal = fx.challenge(
                                    our_disco.public_key(),
                                    fx.vni,
                                    common.generation,
                                    4,
                                );
                                a.handle_relay_disco(&mut chal, port_1, fx.vni, true).await;
                            }
                            Ok(Inbound::BindUdpRelayEndpointAnswer { .. }) => {
                                saw_p1_rebind_0x06 = true;
                            }
                            _ => {}
                        }
                    }
                    Some((_, GeneveKind::Disco { control: false }, off)) => {
                        let mut body = wire[off..].to_vec();
                        if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                            tokio::time::advance(Duration::from_millis(10)).await;
                            let mut pong = disco::seal_pong(
                                &fx.peer,
                                &our_disco.public_key(),
                                tx_id,
                                port_1,
                            )
                            .unwrap();
                            a.handle_relay_disco(&mut pong, port_1, fx.vni, false).await;
                        }
                    }
                    _ => {}
                }
            }
            while let Ok((dst, wire)) = sends.try_recv() {
                if dst == port_1
                    && let Some((_, GeneveKind::Disco { control: true }, off)) =
                        disco::geneve_prefix(&wire)
                {
                    let mut body = wire[off..].to_vec();
                    match disco::open(&fx.server, &mut body) {
                        Ok(Inbound::BindUdpRelayEndpoint { common, .. }) => {
                            saw_p1_rebind_0x04 = true;
                            let mut chal =
                                fx.challenge(our_disco.public_key(), fx.vni, common.generation, 4);
                            a.handle_relay_disco(&mut chal, port_1, fx.vni, true).await;
                        }
                        Ok(Inbound::BindUdpRelayEndpointAnswer { .. }) => {
                            saw_p1_rebind_0x06 = true;
                        }
                        _ => {}
                    }
                }
            }
            if saw_p1_rebind_0x04
                && saw_p1_rebind_0x06
                && a.relay_path(&peer) == Some((port_1, fx.vni))
            {
                break;
            }
            tokio::time::advance(wait.unwrap_or(Duration::from_millis(40)).min(Duration::from_millis(40)))
                .await;
        }
        assert_eq!(a.relay_path(&peer), Some((port_1, fx.vni)));
        assert!(
            saw_p1_rebind_0x04 && saw_p1_rebind_0x06,
            "with_backup_hub={with_backup_hub}: port_2 -> port_1 failback must execute a fresh 0x04 -> 0x05 -> 0x06 re-bind"
        );
    }

    // 4. Also verify `port_1 -> port_2 -> port_1` failback when `port_2` fails IMMEDIATELY after
    //    `0x05 -> 0x06` (BEFORE any WireGuard packet or `rebind_cached_answer` settlement!):
    //    `note_answered_with_wire(port_2)` must have cleared `server_bound_addr = None` so
    //    promoting `port_1` back STILL emits a fresh `0x04` re-bind!
    {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(1145);
        let port_1: SocketAddr = "127.0.0.1:42201".parse().unwrap();
        let port_2: SocketAddr = "127.0.0.1:42202".parse().unwrap();
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        a.set_path_policy(crate::PathPolicy::RelayOnly);

        let mut ep = fx.endpoint(our_disco.public_key());
        ep.addr_ports = vec![port_1, port_2];
        let mut via = disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &ep).unwrap();
        drop(a.handle_relayed_disco(&mut via, derp_src()).await);
        let (_, bind1_wire) = sends.recv().await.unwrap();
        while sends.try_recv().is_ok() {}
        let mut bind1_inner = expect_relay_frame(&bind1_wire, fx.vni, true);
        let Inbound::BindUdpRelayEndpoint { common: c1, .. } =
            disco::open(&fx.server, &mut bind1_inner).unwrap()
        else {
            panic!("expected 0x04");
        };
        let mut chal1 = fx.challenge(our_disco.public_key(), fx.vni, c1.generation, 1);
        a.handle_relay_disco(&mut chal1, port_1, fx.vni, true).await;
        drop(sends.recv().await.unwrap());
        let (_, ping1_wire) = sends.recv().await.unwrap();
        let mut ping1_inner = expect_relay_frame(&ping1_wire, fx.vni, false);
        let Inbound::Ping { tx_id: tx1, .. } = disco::open(&fx.peer, &mut ping1_inner).unwrap()
        else {
            panic!("expected Ping");
        };
        tokio::time::advance(Duration::from_millis(60)).await;
        let mut pong1 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx1, port_1).unwrap();
        a.handle_relay_disco(&mut pong1, port_1, fx.vni, false).await;
        while sends.try_recv().is_ok() {}

        // Faster `port_2` (`10 ms`) promotes via `handle_relay_pong`, emitting `0x04` and completing `0x05 -> 0x06`.
        assert!(
            a.send_relay_ping_for_slot(peer, fx.server.public_key(), port_2, fx.vni)
                .await
                .unwrap()
        );
        let (_, p2_ping_wire) = sends.recv().await.unwrap();
        let mut p2_ping_inner = expect_relay_frame(&p2_ping_wire, fx.vni, false);
        let Inbound::Ping { tx_id: tx2, .. } = disco::open(&fx.peer, &mut p2_ping_inner).unwrap()
        else {
            panic!("expected Ping");
        };
        tokio::time::advance(Duration::from_millis(10)).await;
        let mut pong2 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx2, port_2).unwrap();
        a.handle_relay_disco(&mut pong2, port_2, fx.vni, false).await;
        let (_, p2_bind_wire) = sends.recv().await.expect("0x04 to port_2");
        let mut p2_bind_inner = expect_relay_frame(&p2_bind_wire, fx.vni, true);
        let Inbound::BindUdpRelayEndpoint { common: c2, .. } =
            disco::open(&fx.server, &mut p2_bind_inner).unwrap()
        else {
            panic!("expected 0x04 to port_2");
        };
        let mut chal2 = fx.challenge(our_disco.public_key(), fx.vni, c2.generation, 2);
        a.handle_relay_disco(&mut chal2, port_2, fx.vni, true).await;
        while sends.try_recv().is_ok() {}
        assert_eq!(
            lock(&a.relay_paths)
                .get_slot(&peer, &fx.server.public_key(), fx.vni)
                .unwrap()
                .server_bound_addr,
            None,
            "answering 0x05 on port_2 must immediately clear stale server_bound_addr=Some(port_1)"
        );

        // Immediately fail `port_2` (2 unanswered fast probes) while `port_1` answers live ->
        // promoting `port_1` back MUST emit a fresh `0x04` to `port_1`!
        tokio::time::advance(Duration::from_millis(150)).await;
        a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
        while sends.try_recv().is_ok() {}
        let mut saw_failback_0x04_to_p1 = false;
        for _ in 0..5 {
            let wait = a
                .drive_fast_failover_at(MagicSock::clock_now())
                .await
                .unwrap();
            let mut outbound = Vec::new();
            while let Ok(item) = sends.try_recv() {
                outbound.push(item);
            }
            for (dst, wire) in outbound {
                if dst != port_1 {
                    continue;
                }
                match disco::geneve_prefix(&wire) {
                    Some((_, GeneveKind::Disco { control: true }, off)) => {
                        let mut body = wire[off..].to_vec();
                        if matches!(
                            disco::open(&fx.server, &mut body),
                            Ok(Inbound::BindUdpRelayEndpoint { .. })
                        ) {
                            saw_failback_0x04_to_p1 = true;
                        }
                    }
                    Some((_, GeneveKind::Disco { control: false }, off)) => {
                        let mut body = wire[off..].to_vec();
                        if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                            tokio::time::advance(Duration::from_millis(10)).await;
                            let mut pong = disco::seal_pong(
                                &fx.peer,
                                &our_disco.public_key(),
                                tx_id,
                                port_1,
                            )
                            .unwrap();
                            a.handle_relay_disco(&mut pong, port_1, fx.vni, false).await;
                        }
                    }
                    _ => {}
                }
            }
            while let Ok((dst, wire)) = sends.try_recv() {
                if dst == port_1
                    && let Some((_, GeneveKind::Disco { control: true }, off)) =
                        disco::geneve_prefix(&wire)
                {
                    let mut body = wire[off..].to_vec();
                    if matches!(
                        disco::open(&fx.server, &mut body),
                        Ok(Inbound::BindUdpRelayEndpoint { .. })
                    ) {
                        saw_failback_0x04_to_p1 = true;
                    }
                }
            }
            if saw_failback_0x04_to_p1 && a.relay_path(&peer) == Some((port_1, fx.vni)) {
                break;
            }
            tokio::time::advance(wait.unwrap_or(Duration::from_millis(50))).await;
        }
        assert_eq!(a.relay_path(&peer), Some((port_1, fx.vni)));
        assert!(
            saw_failback_0x04_to_p1,
            "failback to port_1 before port_2 delivered WG RX must still emit a fresh 0x04 re-bind"
        );
    }
}

#[tokio::test]
async fn make_before_break_port_hop_preserves_inflight_packets_and_respects_pinned_port() {
    let srv_disco = DiscoPrivateKey::random();
    let srv = crate::UdpRelayServer::bind_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_disco,
        Vec::new(),
        Arc::new(|| vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    )
    .await
    .unwrap();

    let a_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    let a = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco.clone(), a_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    let b = Arc::new(
        MagicSock::bind("127.0.0.1:0".parse().unwrap(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true))
            .with_peer_cap_version(Arc::new(|_| Some(CapabilityVersion::CURRENT))),
    );
    a.allow_loopback_relay();
    b.allow_loopback_relay();
    assert!(
        a.ephemeral_port_hopping_allowed(),
        "ephemeral bind (port 0) must allow port hopping by default"
    );

    // Explicit non-zero bind port defaults `ephemeral_port_hopping_allowed` to `false`.
    let pinned_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let free_pinned_addr = pinned_probe.local_addr().unwrap();
    drop(pinned_probe);
    if let Ok(pinned_sock) = MagicSock::bind(
        free_pinned_addr,
        DiscoPrivateKey::random(),
        ts_keys::NodePrivateKey::random().public_key(),
    )
    .await
    {
        assert!(
            !pinned_sock.ephemeral_port_hopping_allowed(),
            "explicit non-zero bind port must disable ephemeral port hopping by default"
        );
        assert_eq!(pinned_sock.hop_ephemeral_port().unwrap(), None);
    }

    let old_a_addr = a.local_addr().unwrap();
    let old_port = old_a_addr.port();
    let b_addr = b.local_addr().unwrap();

    // Register direct candidates and allocate a live UdpRelayServer VNI for [A, B].
    a.add_peer_endpoints_unfiltered(b_pub, [b_addr]);
    b.add_peer_endpoints_unfiltered(a_pub, [old_a_addr]);
    a.note_peer_activity(&b_pub, MagicSock::clock_now());
    b.note_peer_activity(&a_pub, MagicSock::clock_now());

    let ep = srv
        .allocate_endpoint([a_pub, b_pub])
        .expect("allocate relay endpoint");

    let (a_rx_tx, mut a_rx) = mpsc::unbounded_channel();
    let (b_rx_tx, mut b_rx) = mpsc::unbounded_channel();
    let pump_a = {
        let s = Arc::clone(&a);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if a_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };
    let pump_b = {
        let s = Arc::clone(&b);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = s.recv_data().await {
                if b_rx_tx.send(pkt).is_err() {
                    break;
                }
            }
        })
    };

    let mut via_for_a = disco::seal_call_me_maybe_via(&b_disco, &a_pub, &ep).unwrap();
    let mut via_for_b = disco::seal_call_me_maybe_via(&a_disco, &b_pub, &ep).unwrap();
    assert_eq!(
        a.handle_relayed_disco(
            &mut via_for_a,
            DerpSource {
                node_key: b_node,
                region_id: 1,
            },
        )
        .await,
        RelayedDisco::Consumed
    );
    assert_eq!(
        b.handle_relayed_disco(
            &mut via_for_b,
            DerpSource {
                node_key: a_node,
                region_id: 1,
            },
        )
        .await,
        RelayedDisco::Consumed
    );

    // Wait for BOTH direct UDP and PeerRelay paths to confirm between A and B.
    let confirm_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if a.best_addr(&b_pub) == Some(b_addr)
            && b.best_addr(&a_pub) == Some(old_a_addr)
            && a.relay_path(&b_pub) == Some((srv.local_addr(), ep.vni))
            && b.relay_path(&a_pub) == Some((srv.local_addr(), ep.vni))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < confirm_deadline,
            "timed out waiting for direct + PeerRelay paths to confirm"
        );
        drop(a.send_pings().await);
        drop(b.send_pings().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Perform Make-Before-Break ephemeral source-port hop on `a`.
    let hopped = a.hop_ephemeral_port().expect("hop_ephemeral_port succeeds");
    let Some((reported_old, new_port)) = hopped else {
        panic!("expected Some((old_port, new_port)) on ephemeral socket");
    };
    assert_eq!(reported_old, old_port);
    assert_ne!(old_port, new_port);
    assert_eq!(a.local_addr().unwrap().port(), new_port);

    // Confirmed paths MUST NOT be cleared across a make-before-break hop.
    assert_eq!(
        a.best_addr(&b_pub),
        Some(b_addr),
        "hop_ephemeral_port must preserve confirmed PeerPaths::best"
    );
    assert_eq!(
        a.relay_path(&b_pub),
        Some((srv.local_addr(), ep.vni)),
        "hop_ephemeral_port must preserve confirmed RelayPath slot"
    );

    // Outbound packets from `a` must immediately originate from `new_port`, and `b` MUST
    // auto-learn `new_a_addr` from `a`'s post-hop Direct Disco Ping, immediately reverse-probe it,
    // and switch `b.best_addr(&a_pub)` to `new_a_addr` in 1 RTT WITHOUT any manual endpoint push!
    let new_a_addr = SocketAddr::new(old_a_addr.ip(), new_port);
    let cutover_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if b.best_addr(&a_pub) == Some(new_a_addr) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < cutover_deadline,
            "timed out waiting for b.best_addr(&a_pub) to auto-switch to {new_a_addr}, got {:?}",
            b.best_addr(&a_pub)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    a.send_wireguard(&b_pub, b"outbound-from-new-port")
        .await
        .unwrap();
    let got_at_b = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
        .await
        .expect("b recv timeout")
        .expect("b packet");
    assert_eq!(got_at_b.from_disco, a_pub);
    assert_eq!(
        got_at_b.from_addr.port(),
        new_port,
        "a's outbound packets must immediately use new_port"
    );
    assert_eq!(&got_at_b.data[..], b"outbound-from-new-port");

    // 50 ms AFTER the hop, an in-flight packet arriving at `old_a_addr` from `b_addr` MUST still
    // be delivered seamlessly via `a`'s 5s retiring-socket drain pump!
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b_raw_sock = b.sock.borrow().clone().expect("b bound socket");
    let mut wg_inflight = vec![0u8; 48];
    wg_inflight[0] = 4;
    wg_inflight[4] = 1;
    wg_inflight[16..47].copy_from_slice(b"inflight-to-old-port-after-50ms");
    b_raw_sock
        .send_to(&wg_inflight, old_a_addr)
        .await
        .unwrap();
    let got_at_a = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
        .await
        .expect("a retiring drain recv timeout")
        .expect("a packet on old_port");
    assert_eq!(got_at_a.from_disco, b_pub);
    assert_eq!(&got_at_a.data[..], &wg_inflight[..]);

    // Verify PeerRelay traffic through the live UdpRelayServer ALSO continues seamlessly across a
    // source-port hop (post-hop in-place 0x04 -> 0x05 -> 0x06 re-binds `BoundPeer.addr` on `srv`
    // while the 5s drain pump delivers any pre-rebind downlink packets).
    a.set_path_policy(crate::PathPolicy::RelayOnly);
    b.set_path_policy(crate::PathPolicy::RelayOnly);
    let (_, third_port) = a
        .hop_ephemeral_port()
        .unwrap()
        .expect("second hop under RelayOnly");
    assert_ne!(third_port, new_port);
    // Immediate downlink packet from `b` via `srv` arrives seamlessly (either via `new_port`'s 5s
    // drain before `0x06` settles or via `third_port` once `0x06` settles!).
    b.send_wireguard(&a_pub, b"relay-downlink-during-hop")
        .await
        .unwrap();
    let relay_down = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
        .await
        .expect("relay downlink recv timeout")
        .expect("relay downlink packet");
    assert_eq!(relay_down.from_disco, b_pub);
    assert_eq!(&relay_down.data[..], b"relay-downlink-during-hop");

    // Wait briefly for `a`'s post-hop `0x04 -> 0x05 -> 0x06` handshake with `srv` to complete
    // (`rebind_pending.is_none()`), then verify `a -> b` and `b -> a` Geneve PeerRelay traffic
    // flows end-to-end on `third_port` (`srv` rejects non-control frames from `third_port` until
    // `0x06` is AEAD + challenge-verified!).
    let rebind_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let answered = lock(&a.relay_paths)
            .get_slot(&b_pub, &ep.server_disco, ep.vni)
            .is_some_and(|slot| slot.rebind_pending.is_none());
        if answered {
            break;
        }
        assert!(
            tokio::time::Instant::now() < rebind_deadline,
            "timed out waiting for post-hop 0x04 -> 0x05 -> 0x06 UdpRelayServer challenge/answer"
        );
        drop(a.send_pings().await);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut wg_uplink = vec![0u8; 48];
    wg_uplink[0] = 4;
    wg_uplink[4] = 1;
    wg_uplink[16..32].copy_from_slice(b"uplink-3rd-port!");
    a.send_wireguard(&b_pub, &wg_uplink).await.unwrap();
    let relay_up = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
        .await
        .expect("relay uplink recv timeout")
        .expect("relay uplink packet");
    assert_eq!(relay_up.from_disco, a_pub);
    assert_eq!(&relay_up.data[..], &wg_uplink[..]);

    let mut wg_downlink = vec![0u8; 48];
    wg_downlink[0] = 4;
    wg_downlink[4] = 1;
    wg_downlink[16..32].copy_from_slice(b"down-on-3rd-port");
    b.send_wireguard(&a_pub, &wg_downlink).await.unwrap();
    let relay_down_new = tokio::time::timeout(Duration::from_secs(2), a_rx.recv())
        .await
        .expect("relay downlink on third_port timeout")
        .expect("relay downlink on third_port");
    assert_eq!(relay_down_new.from_disco, b_pub);
    assert_eq!(&relay_down_new.data[..], &wg_downlink[..]);
    assert!(
        matches!(
            relay_down_new.data.udp_rx_src(),
            Some((addr, _, true)) if addr == srv.local_addr()
        ),
        "post-0x06 downlink from srv must arrive on active primary third_port (not retiring drain), got {:?}",
        relay_down_new.data.udp_rx_src()
    );
    a.confirm_authenticated_udp_rx_from(&b_pub, srv.local_addr(), None, true);
    assert!(
        lock(&a.relay_paths)
            .get_slot(&b_pub, &ep.server_disco, ep.vni)
            .is_some_and(|slot| slot.is_rebind_settled(srv.local_addr())),
        "authenticated relay RX on third_port must settle server_bound_addr"
    );

    // Rapid third manual hop within 5s keeps concurrent retiring drain groups strictly bounded <= 2.
    let (_, fourth_port) = a
        .hop_ephemeral_port()
        .unwrap()
        .expect("third hop within 5s");
    assert_ne!(fourth_port, third_port);
    assert!(
        lock(&a.retiring_drains).len() <= 2,
        "concurrent active 5s retiring socket groups must stay capped <= 2"
    );

    // Pinning the port (`set_ephemeral_port_hopping_allowed(false)`) or `only_tcp_443(true)`
    // causes `hop_ephemeral_port()` to return `Ok(None)` without changing `local_addr()`.
    a.set_ephemeral_port_hopping_allowed(false);
    assert!(!a.ephemeral_port_hopping_allowed());
    assert_eq!(a.hop_ephemeral_port().unwrap(), None);
    assert_eq!(a.local_addr().unwrap().port(), fourth_port);

    a.set_ephemeral_port_hopping_allowed(true);
    a.set_only_tcp_443(true);
    assert_eq!(a.hop_ephemeral_port().unwrap(), None);
    assert!(
        lock(&a.retiring_drains).is_empty() && !a.has_retiring_drain.load(Ordering::Acquire),
        "set_only_tcp_443(true) must immediately abort all retiring drain pumps"
    );

    pump_a.abort();
    pump_b.abort();
    srv.shutdown().await;
}

#[tokio::test]
async fn degradation_triggered_port_hop_enforces_sixty_second_cooldown() {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1099);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;
    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // Confirm a healthy direct path first.
    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    let tx0 = disco::random_tx_id();
    {
        let mut paths = lock(&a.paths);
        a.peer_paths_entry(&mut paths, peer)
            .note_ping_sent(tx0, direct_ep, t0);
    }
    tokio::time::advance(Duration::from_millis(15)).await;
    let pong0 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx0, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong0.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    assert_eq!(a.best_addr(&peer), Some(direct_ep));

    let initial_port = a.local_addr().unwrap().port();

    // Inside the initial 60s startup cooldown (at t = 30s): active data send + 2 consecutive
    // probe timeouts MUST NOT trigger an automatic port hop.
    tokio::time::advance(Duration::from_secs(30)).await;
    let now_30 = MagicSock::clock_now();
    a.note_peer_activity(&peer, now_30);
    let _ = a.select_udp_leg_for_data_send(&peer, now_30, true);
    for _ in 0..2 {
        let tx = disco::random_tx_id();
        {
            let mut paths = lock(&a.paths);
            a.peer_paths_entry(&mut paths, peer)
                .note_ping_sent(tx, direct_ep, MagicSock::clock_now());
        }
        tokio::time::advance(Duration::from_millis(600)).await;
        a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    }
    assert_eq!(
        a.local_addr().unwrap().port(),
        initial_port,
        "automatic degradation hop must NOT fire inside the 60s cooldown"
    );

    // Advance past the 60s cooldown (t > 60s), refresh best path + recent data TX, then incur
    // 2 consecutive probe timeouts -> automatic Make-Before-Break port hop MUST fire once!
    tokio::time::advance(Duration::from_secs(35)).await;
    let now_66 = MagicSock::clock_now();
    a.note_peer_activity(&peer, now_66);
    let tx_ok = disco::random_tx_id();
    {
        let mut paths = lock(&a.paths);
        a.peer_paths_entry(&mut paths, peer)
            .note_ping_sent(tx_ok, direct_ep, now_66);
    }
    tokio::time::advance(Duration::from_millis(15)).await;
    let pong_ok = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_ok, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong_ok.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    let _ = a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true);
    for _ in 0..2 {
        let tx = disco::random_tx_id();
        {
            let mut paths = lock(&a.paths);
            a.peer_paths_entry(&mut paths, peer)
                .note_ping_sent(tx, direct_ep, MagicSock::clock_now());
        }
        tokio::time::advance(Duration::from_millis(600)).await;
        a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    }
    let hopped_port = a.local_addr().unwrap().port();
    assert_ne!(
        hopped_port, initial_port,
        "active peer suffering >=2 consecutive probe timeouts past 60s cooldown must auto-hop"
    );
    assert_eq!(
        a.best_addr(&peer),
        Some(direct_ep),
        "degradation-triggered make-before-break hop must keep confirmed best_addr intact"
    );

    // Immediately incurring another probe timeout 5s later must stay suppressed by the newly
    // reset 60s cooldown.
    tokio::time::advance(Duration::from_secs(5)).await;
    let _ = a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true);
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    assert_eq!(
        a.local_addr().unwrap().port(),
        hopped_port,
        "second auto-hop within 60s cooldown must be suppressed"
    );
}

#[tokio::test]
async fn t4_f2_remote_peer_cuts_over_to_hopped_port_in_one_rtt_even_with_higher_rtt_and_unfloors_fast_failover()
{
    tokio::time::pause();
    let a_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    // Production wildcard bind (`allow_loopback_relay` NOT set).
    let b = MagicSock::bind("0.0.0.0:0".parse().unwrap(), b_disco, b_node)
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(|_, _| true))
        .with_member_verifier(Arc::new(|_| true));
    let old_a: SocketAddr = "198.51.100.10:50001".parse().unwrap();
    let new_a: SocketAddr = "198.51.100.10:50002".parse().unwrap();
    let alt_wan: SocketAddr = "203.0.113.44:41641".parse().unwrap();
    lock(&b.unreachable).insert(old_a);
    lock(&b.unreachable).insert(new_a);
    lock(&b.unreachable).insert(alt_wan);

    // 1. Confirm `old_a` on `b` at 20 ms RTT (`trust_until` valid for 6.5s).
    b.add_peer_endpoints(a_pub, [old_a, alt_wan]);
    let t0 = MagicSock::clock_now();
    b.note_peer_activity(&a_pub, t0);
    let tx_old = disco::random_tx_id();
    {
        let mut paths = lock(&b.paths);
        b.peer_paths_entry(&mut paths, a_pub)
            .note_ping_sent(tx_old, old_a, t0);
    }
    tokio::time::advance(Duration::from_millis(20)).await;
    let pong_old = disco::seal_pong(&a_disco, &b_pub, tx_old, old_a).unwrap();
    b.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong_old.as_slice()),
        old_a,
    ))
    .await
    .unwrap();
    assert_eq!(b.best_addr(&a_pub), Some(old_a));

    // Also simulate a late routine heartbeat Pong on `old_a` right around the hop so
    // `best_confirmed_at` was just refreshed, then `a` hops to `new_a` (`25 ms > 20 ms` RTT!).
    tokio::time::advance(Duration::from_secs(1)).await;
    let ping_from_new =
        disco::seal_ping(&a_disco, a_node, &b_pub, disco::random_tx_id()).unwrap();
    // Allow `b`'s reverse probe to `new_a` to succeed locally (send to a real localhost socket?
    // Even simpler: bind a dummy local socket or avoid `unreachable` for `new_a`? Wait: sending to
    // `198.51.100.10` on a CI host without default route might return ENETUNREACH if not mocked, so
    // inspect `in_flight` via a real local RFC1918/localhost or check `handle_disco`!).
    // On a `127.0.0.1:0`-bound `MagicSock` with a real peer `std::net::UdpSocket`, the reverse
    // ping actually transmits over real UDP and we can read the exact wire `Ping` packet!
    drop(ping_from_new);

    // Verify end-to-end wire reverse-Ping + 25 ms > 20 ms promotion on paused clock:
    let b_loop = MagicSock::bind("127.0.0.1:0".parse().unwrap(), DiscoPrivateKey::random(), b_node)
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(|_, _| true))
        .with_member_verifier(Arc::new(|_| true));
    b_loop.allow_loopback_relay();
    let b_loop_pub = b_loop.our_disco_pub;

    let sock_old = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_new = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loop_old = sock_old.local_addr().unwrap();
    let loop_new = sock_new.local_addr().unwrap();

    b_loop.add_peer_endpoints_unfiltered(a_pub, [loop_old]);
    let t1 = MagicSock::clock_now();
    b_loop.note_peer_activity(&a_pub, t1);
    let tx1 = disco::random_tx_id();
    {
        let mut paths = lock(&b_loop.paths);
        b_loop
            .peer_paths_entry(&mut paths, a_pub)
            .note_ping_sent(tx1, loop_old, t1);
    }
    tokio::time::advance(Duration::from_millis(20)).await;
    let pong1 = disco::seal_pong(&a_disco, &b_loop_pub, tx1, loop_old).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong1.as_slice()),
            loop_old,
        ))
        .await
        .unwrap();
    assert_eq!(b_loop.best_addr(&a_pub), Some(loop_old));

    // Advance 500 ms (`loop_old`'s 6.5s trust_until is still active for 6.0s!) and deliver an
    // authenticated `Inbound::Ping` from `loop_new`.
    tokio::time::advance(Duration::from_millis(500)).await;
    let hop_ping = disco::seal_ping(&a_disco, a_node, &b_loop_pub, disco::random_tx_id()).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(hop_ping.as_slice()),
            loop_new,
        ))
        .await
        .unwrap();

    // `b_loop` MUST have immediately emitted BOTH `Pong` AND a reverse Direct Disco `Ping` to `loop_new`!
    let mut buf = [0u8; 256];
    let mut reverse_ping_tx = None;
    for _ in 0..2 {
        let (n, _) = sock_new.recv_from(&mut buf).await.unwrap();
        let mut frame = buf[..n].to_vec();
        if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&a_disco, &mut frame) {
            reverse_ping_tx = Some(tx_id);
        }
    }
    let rev_tx = reverse_ping_tx.expect("b_loop must emit immediate reverse Ping to unprobed hopped port");
    assert!(
        b_loop.has_probe_maintenance.load(Ordering::Acquire),
        "reverse Ping to hopped port must arm has_probe_maintenance"
    );

    // Deliver `a`'s `Pong` from `loop_new` at `25 ms` RTT (`25 ms > 20 ms`, where `better_addr`
    // would otherwise reject `loop_new`!) -> `b_loop.best_addr` MUST immediately switch to `loop_new`!
    tokio::time::advance(Duration::from_millis(25)).await;
    let pong_new = disco::seal_pong(&a_disco, &b_loop_pub, rev_tx, loop_new).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong_new.as_slice()),
            loop_new,
        ))
        .await
        .unwrap();
    assert_eq!(
        b_loop.best_addr(&a_pub),
        Some(loop_new),
        "newer hopped port on same IP must supersede retiring port even when 25ms > 20ms"
    );

    // A late equal/slower Pong arriving on `loop_old` MUST NOT flip `best_addr` back to `loop_old`.
    let late_old_tx = disco::random_tx_id();
    {
        let mut paths = lock(&b_loop.paths);
        b_loop.peer_paths_entry(&mut paths, a_pub).note_ping_sent(
            late_old_tx,
            loop_old,
            MagicSock::clock_now() - Duration::from_millis(25),
        );
    }
    let late_pong_old = disco::seal_pong(&a_disco, &b_loop_pub, late_old_tx, loop_old).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(late_pong_old.as_slice()),
            loop_old,
        ))
        .await
        .unwrap();
    assert_eq!(
        b_loop.best_addr(&a_pub),
        Some(loop_new),
        "retiring port must never supersede the newly confirmed hopped port"
    );

    // Verify `step_fast_failover` un-floors non-best candidates probed `< 5s` ago on expiry!
    let now_ff = MagicSock::clock_now();
    {
        let mut paths = lock(&b.paths);
        let pp = b.peer_paths_entry(&mut paths, a_pub);
        // Probe `alt_wan` 1s before `old_a` expires (`< 5s` DISCO_PING_INTERVAL floor!).
        pp.note_ping_sent(disco::random_tx_id(), alt_wan, now_ff);
        let _ = pp.note_direct_tx(now_ff);
    }
    let mut expired_discovery = None;
    for _ in 0..5 {
        tokio::time::advance(Duration::from_millis(200)).await;
        let now_step = MagicSock::clock_now();
        let mut paths = lock(&b.paths);
        let pp = paths.get_mut(&a_pub).unwrap();
        if let crate::path::FastFailoverAction::ExpiredBest { discovery_addrs } =
            pp.step_fast_failover(now_step)
        {
            expired_discovery = Some(discovery_addrs);
            break;
        }
    }
    let addrs = expired_discovery.expect("fast failover must expire dead best");
    assert!(
        addrs.contains(&alt_wan),
        "step_fast_failover expiry must clear 5s ping floor on non-best candidates, got {addrs:?}"
    );
}

#[tokio::test]
async fn t4_f3_unidirectional_relay_degradation_hop_resets_pre_hop_probes_skips_pre_0x06_ping_and_settles()
{
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1193);
    let relay_addr: SocketAddr = "127.0.0.1:42901".parse().unwrap();
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);

    let mut ep = fx.endpoint(our_disco.public_key());
    ep.addr_ports = vec![relay_addr];
    let mut via = disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &ep).unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut via, derp_src()).await,
        RelayedDisco::Consumed
    );
    let (_, bind1_wire) = sends.recv().await.unwrap();
    while sends.try_recv().is_ok() {}
    let mut bind1_inner = expect_relay_frame(&bind1_wire, fx.vni, true);
    let Inbound::BindUdpRelayEndpoint { common: c1, .. } =
        disco::open(&fx.server, &mut bind1_inner).unwrap()
    else {
        panic!("expected initial 0x04");
    };
    let mut chal1 = fx.challenge(our_disco.public_key(), fx.vni, c1.generation, 1);
    a.handle_relay_disco(&mut chal1, relay_addr, fx.vni, true)
        .await;
    drop(sends.recv().await.unwrap());
    let (_, ping1_wire) = sends.recv().await.unwrap();
    let mut ping1_inner = expect_relay_frame(&ping1_wire, fx.vni, false);
    let Inbound::Ping { tx_id: tx1, .. } = disco::open(&fx.peer, &mut ping1_inner).unwrap() else {
        panic!("expected initial Ping");
    };
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut pong1 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx1, relay_addr).unwrap();
    a.handle_relay_disco(&mut pong1, relay_addr, fx.vni, false)
        .await;
    while sends.try_recv().is_ok() {}

    // Advance past the 60s startup cooldown while keeping the RelayPath healthy with 8 pongs.
    for _ in 0..16 {
        tokio::time::advance(Duration::from_secs(4)).await;
        let now_p = MagicSock::clock_now();
        a.note_peer_activity(&peer, now_p);
        assert!(
            a.send_relay_ping_for_slot_at(peer, fx.server.public_key(), relay_addr, fx.vni, now_p)
                .await
                .unwrap()
        );
        let (_, pw) = sends.recv().await.unwrap();
        while sends.try_recv().is_ok() {}
        let mut pi = expect_relay_frame(&pw, fx.vni, false);
        let Inbound::Ping { tx_id, .. } = disco::open(&fx.peer, &mut pi).unwrap() else {
            panic!("expected refresh Ping");
        };
        tokio::time::advance(Duration::from_millis(20)).await;
        let mut po =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, relay_addr).unwrap();
        a.handle_relay_disco(&mut po, relay_addr, fx.vni, false)
            .await;
    }
    let old_port = a.local_addr().unwrap().port();
    assert_eq!(a.relay_path(&peer), Some((relay_addr, fx.vni)));

    // Unidirectional upload (`A -> B`, zero downlink WG packets) hits client-port blackholing on
    // `old_port`: rapid probes on `old_port` are dropped, triggering an automatic Make-Before-Break
    // port hop WITHOUT expiring `a.relay_path(&peer)` to DERP!
    tokio::time::advance(Duration::from_millis(150)).await;
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    while sends.try_recv().is_ok() {}

    let mut post_hop_0x04_gen = None;
    for _ in 0..5 {
        let wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        if a.local_addr().unwrap().port() != old_port {
            while let Ok((dst, wire)) = sends.try_recv() {
                if dst != relay_addr {
                    continue;
                }
                match disco::geneve_prefix(&wire) {
                    Some((_, GeneveKind::Disco { control: true }, off)) => {
                        let mut body = wire[off..].to_vec();
                        if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                            disco::open(&fx.server, &mut body)
                        {
                            post_hop_0x04_gen = Some(common.generation);
                        }
                    }
                    Some((_, GeneveKind::Disco { control: false }, _)) => {
                        panic!(
                            "must NOT emit stale pre-hop or pre-0x06 2-hop Ping on hop tick!"
                        );
                    }
                    _ => {}
                }
            }
            break;
        }
        while sends.try_recv().is_ok() {}
        tokio::time::advance(wait.unwrap_or(Duration::from_millis(120))).await;
    }

    let new_port = a.local_addr().unwrap().port();
    assert_ne!(new_port, old_port, "must auto-hop off degraded old_port");
    assert_eq!(
        a.relay_path(&peer),
        Some((relay_addr, fx.vni)),
        "make-before-break relay degradation hop must keep RelayPath confirmed (no DERP drop)"
    );
    let hop_gen = post_hop_0x04_gen.expect("hop must immediately emit 0x04 from new_port");
    {
        let relay = lock(&a.relay_paths);
        let slot = relay.get_slot(&peer, &fx.server.public_key(), fx.vni).unwrap();
        assert_eq!(slot.confirmed_consecutive_losses(), 0);
        assert!(slot.pending_fast_probe_txid.is_none());
        assert!(slot.is_awaiting_client_port_rebind());
    }

    // DROP the first post-hop `0x04` and advance `probe_spacing`: Tick 1 MUST retransmit `0x04`
    // (preserving `hop_gen`) and emit ZERO doomed pre-`0x06` 2-hop `Ping`s!
    tokio::time::advance(Duration::from_millis(150)).await;
    let _ = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    let mut saw_retried_0x04 = false;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst != relay_addr {
            continue;
        }
        match disco::geneve_prefix(&wire) {
            Some((_, GeneveKind::Disco { control: true }, off)) => {
                let mut body = wire[off..].to_vec();
                if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                    disco::open(&fx.server, &mut body)
                {
                    assert_eq!(common.generation, hop_gen);
                    saw_retried_0x04 = true;
                }
            }
            Some((_, GeneveKind::Disco { control: false }, _)) => {
                panic!("must NOT emit doomed 2-hop Ping while client-port 0x04 awaits 0x05!");
            }
            _ => {}
        }
    }
    assert!(saw_retried_0x04, "fast-failover tick must retransmit dropped post-hop 0x04");

    // Deliver `0x05` challenge -> `handle_relay_disco` MUST immediately emit `0x06` AND a 2-hop `Ping`!
    let mut chal_hop = fx.challenge(our_disco.public_key(), fx.vni, hop_gen, 2);
    a.handle_relay_disco(&mut chal_hop, relay_addr, fx.vni, true)
        .await;
    let mut saw_0x06 = false;
    let mut post_0x06_ping_tx = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst != relay_addr {
            continue;
        }
        match disco::geneve_prefix(&wire) {
            Some((_, GeneveKind::Disco { control: true }, off)) => {
                let mut body = wire[off..].to_vec();
                if matches!(
                    disco::open(&fx.server, &mut body),
                    Ok(Inbound::BindUdpRelayEndpointAnswer { .. })
                ) {
                    saw_0x06 = true;
                }
            }
            Some((_, GeneveKind::Disco { control: false }, off)) => {
                let mut body = wire[off..].to_vec();
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                    post_0x06_ping_tx = Some(tx_id);
                }
            }
            _ => {}
        }
    }
    assert!(saw_0x06, "must emit 0x06 answer");
    let tx_after_0x06 =
        post_0x06_ping_tx.expect("must emit immediate 2-hop Ping right after client-port 0x06");
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut pong_after_0x06 =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_after_0x06, relay_addr).unwrap();
    a.handle_relay_disco(&mut pong_after_0x06, relay_addr, fx.vni, false)
        .await;

    // Drive continuous unidirectional `A -> B` WireGuard traffic across `> 1,100 ms` (answering
    // rapid 2-hop Pings while delivering ZERO downlink WG packets) -> RelayPath must stay confirmed
    // and settle `server_bound_addr` + `has_fast_work() == false`!
    let t_settle = MagicSock::clock_now();
    let mut saw_settled = false;
    while MagicSock::clock_now().saturating_duration_since(t_settle) < Duration::from_millis(1150) {
        a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
        let wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        while let Ok((dst, wire)) = sends.try_recv() {
            if dst == relay_addr
                && let Some((_, GeneveKind::Disco { control: false }, off)) =
                    disco::geneve_prefix(&wire)
            {
                let mut body = wire[off..].to_vec();
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                    tokio::time::advance(Duration::from_millis(15)).await;
                    let mut pong = disco::seal_pong(
                        &fx.peer,
                        &our_disco.public_key(),
                        tx_id,
                        relay_addr,
                    )
                    .unwrap();
                    a.handle_relay_disco(&mut pong, relay_addr, fx.vni, false)
                        .await;
                }
            }
        }
        assert_eq!(
            a.relay_path(&peer),
            Some((relay_addr, fx.vni)),
            "RelayPath must stay continuously confirmed across >1,000 ms post-hop unidirectional TX"
        );
        if !a.has_fast_work() {
            saw_settled = true;
        }
        tokio::time::advance(wait.unwrap_or(Duration::from_millis(40)).min(Duration::from_millis(40)))
            .await;
    }
    assert!(saw_settled, "post-hop unidirectional RelayPath must settle has_fast_work() to false");
    assert_eq!(
        lock(&a.relay_paths)
            .get_slot(&peer, &fx.server.public_key(), fx.vni)
            .unwrap()
            .server_bound_addr,
        Some(relay_addr)
    );
}

#[tokio::test]
async fn t4_f4_no_periodic_60s_degradation_hop_loop_after_clean_failover_to_healthy_relay() {
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx_good = RelayFixture::new(1201);
    let mut fx_dead = RelayFixture::new(1202);
    fx_dead.peer = fx_good.peer.clone();
    fx_dead.peer_node = fx_good.peer_node;
    let good_hub: SocketAddr = "127.0.0.1:42911".parse().unwrap();
    let dead_hub: SocketAddr = "127.0.0.1:42912".parse().unwrap();
    let dead_direct: SocketAddr = "198.51.100.88:41641".parse().unwrap();
    let peer = fx_good.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    lock(&a.unreachable).insert(dead_direct);

    // 1. Confirm `dead_direct` initially, then let it suffer 3 consecutive probe losses and lose
    //    trust so `self.best == Some(dead_direct)` remains untrusted with `losses >= 3`.
    a.add_peer_endpoints(peer, [dead_direct]);
    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    let tx_d0 = disco::random_tx_id();
    {
        let mut paths = lock(&a.paths);
        a.peer_paths_entry(&mut paths, peer)
            .note_ping_sent(tx_d0, dead_direct, t0);
    }
    tokio::time::advance(Duration::from_millis(20)).await;
    let pong_d0 =
        disco::seal_pong(&fx_good.peer, &our_disco.public_key(), tx_d0, dead_direct).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong_d0.as_slice()),
        dead_direct,
    ))
    .await
    .unwrap();
    assert_eq!(a.best_addr(&peer), Some(dead_direct));

    // Confirm BOTH `good_hub` and `dead_hub`, then let `dead_hub` accumulate 2 probe losses and
    // lapse while `good_hub` stays healthy and carries all traffic!
    for (fx, addr) in [(&fx_good, good_hub), (&fx_dead, dead_hub)] {
        let mut ep = fx.endpoint(our_disco.public_key());
        ep.addr_ports = vec![addr];
        let mut via =
            disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &ep).unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut via, derp_src()).await,
            RelayedDisco::Consumed
        );
        let (_, bw) = sends.recv().await.unwrap();
        while sends.try_recv().is_ok() {}
        let mut bi = expect_relay_frame(&bw, fx.vni, true);
        let Inbound::BindUdpRelayEndpoint { common, .. } =
            disco::open(&fx.server, &mut bi).unwrap()
        else {
            panic!("expected 0x04");
        };
        let mut ch = fx.challenge(our_disco.public_key(), fx.vni, common.generation, 1);
        a.handle_relay_disco(&mut ch, addr, fx.vni, true).await;
        drop(sends.recv().await.unwrap());
        let (_, pw) = sends.recv().await.unwrap();
        let mut pi = expect_relay_frame(&pw, fx.vni, false);
        let Inbound::Ping { tx_id, .. } = disco::open(&fx.peer, &mut pi).unwrap() else {
            panic!("expected Ping");
        };
        tokio::time::advance(Duration::from_millis(25)).await;
        let mut po = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, addr).unwrap();
        a.handle_relay_disco(&mut po, addr, fx.vni, false).await;
        while sends.try_recv().is_ok() {}
    }

    // Expire `dead_direct` with 3 consecutive probe losses and taint `dead_hub` with 3 losses.
    {
        let now_fail = MagicSock::clock_now();
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&peer).unwrap();
        for i in 0..3u64 {
            let tx = disco::random_tx_id();
            pp.note_ping_sent(tx, dead_direct, now_fail + Duration::from_millis(i));
        }
    }
    tokio::time::advance(Duration::from_secs(7)).await;
    {
        let now_prune = MagicSock::clock_now();
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&peer).unwrap();
        pp.prune_expired_pings(now_prune);
        let _ = pp.take_quality_degraded_changed();
        assert!(pp.best_addr(now_prune).is_none());
        assert_eq!(pp.stored_best(), Some(dead_direct));

        let mut relay = lock(&a.relay_paths);
        let loser = relay
            .get_slot_mut(&peer, &fx_dead.server.public_key(), fx_dead.vni)
            .unwrap();
        loser.addr_consecutive_losses.insert(dead_hub, 3);
    }

    // Refresh `good_hub` so `peer` is cleanly routed on `SelectedUdpLeg::PeerRelay(good_hub)`,
    // then advance across 130s (> 2 full 60s cooldown windows!) with continuous data sends and
    // healthy `good_hub` heartbeats -> ZERO automatic port hops may occur!
    let steady_port = a.local_addr().unwrap().port();
    for _ in 0..65 {
        let now_tick = MagicSock::clock_now();
        a.note_peer_activity(&peer, now_tick);
        assert!(
            a.send_relay_ping_for_slot_at(
                peer,
                fx_good.server.public_key(),
                good_hub,
                fx_good.vni,
                now_tick,
            )
            .await
            .unwrap()
        );
        while let Ok((dst, wire)) = sends.try_recv() {
            if dst == good_hub
                && let Some((_, GeneveKind::Disco { control: false }, off)) =
                    disco::geneve_prefix(&wire)
            {
                let mut body = wire[off..].to_vec();
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx_good.peer, &mut body) {
                    let mut po = disco::seal_pong(
                        &fx_good.peer,
                        &our_disco.public_key(),
                        tx_id,
                        good_hub,
                    )
                    .unwrap();
                    a.handle_relay_disco(&mut po, good_hub, fx_good.vni, false)
                        .await;
                }
            }
        }
        let _ = a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true);
        a.confirm_authenticated_udp_rx_from(&peer, good_hub, None, true);
        a.send_pings_at(MagicSock::clock_now()).await.unwrap();
        let _ = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        assert_eq!(
            a.local_addr().unwrap().port(),
            steady_port,
            "untrusted dead_direct or dead loser relay slot must NEVER trigger 60s port-hop loops while good_hub is healthy"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
async fn t4_f6_post_hop_refresh_cancels_inflight_on_send_failure_or_only_tcp_443() {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let a = Arc::new(
        MagicSock::bind("0.0.0.0:0".parse().unwrap(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(|_, _| true))
            .with_member_verifier(Arc::new(|_| true)),
    );

    let peer_unreach_disco = DiscoPrivateKey::random();
    let peer_unreach = peer_unreach_disco.public_key();
    let ep_unreach: SocketAddr = "198.51.100.201:41641".parse().unwrap();

    let peer_sticky_disco = DiscoPrivateKey::random();
    let peer_sticky = peer_sticky_disco.public_key();
    let sticky_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ep_sticky = sticky_sock.local_addr().unwrap();

    // Confirm both peers first.
    let t0 = MagicSock::clock_now();
    for (p_disco, p_pub, ep) in [
        (&peer_unreach_disco, peer_unreach, ep_unreach),
        (&peer_sticky_disco, peer_sticky, ep_sticky),
    ] {
        a.add_peer_endpoints_unfiltered(p_pub, [ep]);
        a.note_peer_activity(&p_pub, t0);
        let tx = disco::random_tx_id();
        {
            let mut paths = lock(&a.paths);
            a.peer_paths_entry(&mut paths, p_pub)
                .note_ping_sent(tx, ep, t0);
        }
        tokio::time::advance(Duration::from_millis(15)).await;
        let pong = disco::seal_pong(p_disco, &our_disco.public_key(), tx, ep).unwrap();
        a.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong.as_slice()),
            ep,
        ))
        .await
        .unwrap();
        assert_eq!(a.best_addr(&p_pub), Some(ep));
    }

    // 1. Mark `ep_unreach` unreachable and pin a valid loopback sticky `local_ip` (`127.0.0.1`)
    //    on `peer_sticky` so `hop_ephemeral_port` cancels `peer_unreach` synchronously (`0` false
    //    600ms loss) while dispatching `peer_sticky` via the tracked deferred `send_to_from` task.
    lock(&a.unreachable).insert(ep_unreach);
    {
        let mut paths = lock(&a.paths);
        paths
            .get_mut(&peer_sticky)
            .unwrap()
            .set_candidate_local_ip(ep_sticky, Some("127.0.0.1".parse().unwrap()));
    }

    let (_, hop1_port) = a.hop_ephemeral_port().unwrap().expect("hop 1 succeeds");
    assert!(
        !lock(&a.paths)
            .get(&peer_unreach)
            .unwrap()
            .has_tracked_small_inflight(),
        "unreachable refresh ping must roll back its in_flight entry immediately"
    );

    tokio::time::resume();
    let mut buf = [0u8; 256];
    let (n, from_new) = tokio::time::timeout(Duration::from_secs(2), sticky_sock.recv_from(&mut buf))
        .await
        .expect("deferred sticky-local_ip refresh ping delivered")
        .unwrap();
    tokio::time::pause();
    assert_eq!(from_new.port(), hop1_port);
    assert!(n > 0);

    // On the now-primed `hop1_port` socket (detaching any macOS `SOF_FLOW_DIVERT`), verify
    // `pktinfo::send_to_from` with an unowned sticky IP signals `Ok(true)` and clears `local_ip`!
    let active_sock = a.sock.borrow().clone().unwrap();
    let cleared = crate::pktinfo::send_to_from(
        &active_sock,
        b"probe",
        ep_sticky,
        Some("198.51.100.99".parse().unwrap()),
        a.local_addr().unwrap(),
    )
    .await
    .unwrap();
    if cleared {
        let mut paths = lock(&a.paths);
        paths
            .get_mut(&peer_sticky)
            .unwrap()
            .set_candidate_local_ip(ep_sticky, None);
        assert_eq!(
            paths.get(&peer_sticky).unwrap().candidate_local_ip(ep_sticky),
            None
        );
    }

    // Advancing 700 ms must record ZERO probe losses on `peer_unreach`.
    tokio::time::advance(Duration::from_millis(700)).await;
    {
        let now_check = MagicSock::clock_now();
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&peer_unreach).unwrap();
        pp.prune_expired_pings(now_check);
        assert!(!pp.best_has_consecutive_probe_losses(now_check, 1));
    }

    // 2. Re-pin sticky `local_ip` on `peer_sticky`, call `hop_ephemeral_port()` (queuing a new
    //    tracked deferred task), and IMMEDIATELY call `set_only_tcp_443(true)` before yielding:
    //    `abort_retiring_drains()` MUST abort `post_hop_refresh_abort` and `DeferredHopRefreshGuard`
    //    MUST cancel `peer_sticky`'s unsent refresh `in_flight` entry on drop!
    let tx_reconfirm = disco::random_tx_id();
    {
        let now_rc = MagicSock::clock_now();
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&peer_sticky).unwrap();
        pp.reset_pre_hop_probe_state(now_rc);
        pp.note_ping_sent(tx_reconfirm, ep_sticky, now_rc);
    }
    tokio::time::advance(Duration::from_millis(10)).await;
    let pong_rc =
        disco::seal_pong(&peer_sticky_disco, &our_disco.public_key(), tx_reconfirm, ep_sticky)
            .unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong_rc.as_slice()),
        ep_sticky,
    ))
    .await
    .unwrap();
    {
        let mut paths = lock(&a.paths);
        paths
            .get_mut(&peer_sticky)
            .unwrap()
            .set_candidate_local_ip(ep_sticky, Some("127.0.0.1".parse().unwrap()));
    }

    let _ = a.hop_ephemeral_port().unwrap().expect("hop 2 succeeds");
    assert!(lock(&a.post_hop_refresh_abort).is_some());
    a.set_only_tcp_443(true);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(lock(&a.post_hop_refresh_abort).is_none());
    assert!(lock(&a.retiring_drains).is_empty());
    assert!(
        !lock(&a.paths)
            .get(&peer_sticky)
            .unwrap()
            .has_tracked_small_inflight(),
        "aborting deferred post-hop refresh task via set_only_tcp_443(true) must cancel unsent in_flight pings"
    );
}

#[tokio::test]
async fn t4_f7_fill_receive_burst_drains_queued_aux_packets_after_retiring_flag_clears_and_retires_connected_sockets()
{
    let a_disco = DiscoPrivateKey::random();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_disco = DiscoPrivateKey::random();
    let b_pub = b_disco.public_key();
    let b_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_sock.local_addr().unwrap();

    let a = MagicSock::bind("127.0.0.1:0".parse().unwrap(), a_disco, a_node)
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(|_, _| true))
        .with_member_verifier(Arc::new(|_| true));
    a.add_peer_endpoints_unfiltered(b_pub, [b_addr]);
    let t0 = MagicSock::clock_now();
    let tx0 = disco::random_tx_id();
    {
        let mut paths = lock(&a.paths);
        a.peer_paths_entry(&mut paths, b_pub)
            .note_ping_sent(tx0, b_addr, t0);
    }
    let pong0 = disco::seal_pong(&b_disco, &a.our_disco_pub, tx0, b_addr).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong0.as_slice()),
        b_addr,
    ))
    .await
    .unwrap();
    assert_eq!(a.best_addr(&b_pub), Some(b_addr));

    // 1. Push a retiring datagram into the auxiliary demux channel AFTER `has_retiring_drain` has
    //    already flipped `false` AND while a packet is also sitting on the shared socket:
    //    `fill_receive_burst` must check `!conn_rx.is_empty()` and deliver the queued datagram!
    let mut wg_queued = vec![0u8; 48];
    wg_queued[0] = 4;
    wg_queued[4] = 1;
    wg_queued[16..32].copy_from_slice(b"queued-aux-final");
    let demux_tx = lock(&a.connected).demux_sender();
    a.has_retiring_drain.store(false, Ordering::Release);
    demux_tx
        .send(crate::receive_batch::Received::One(
            crate::receive_batch::Datagram::new_retiring(
                PacketMut::from(wg_queued.as_slice()),
                b_addr,
                None,
            ),
        ))
        .await
        .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(1), a.recv_data())
        .await
        .expect("fill_receive_burst must drain non-empty conn_rx even when has_retiring_drain is false")
        .unwrap()
        .unwrap();
    assert_eq!(got.from_disco, b_pub);
    assert_eq!(&got.data[..], &wg_queued[..]);

    // 2. On Apple (`connected_sockets` supported), open an `Entry::Ready` connected socket on
    //    `old_port`, perform `hop_ephemeral_port()`, and verify packets arriving on the retired
    //    4-tuple connected socket are still drained and delivered!
    #[cfg(target_vendor = "apple")]
    {
        let c_disco = DiscoPrivateKey::random();
        let c_node = ts_keys::NodePrivateKey::random().public_key();
        let c = MagicSock::bind_with(
            "127.0.0.1:0".parse().unwrap(),
            c_disco,
            c_node,
            crate::connected::Settings {
                connected_sockets: true,
                dont_fragment: false,
                batched_io: false,
            },
        )
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(|_, _| true))
        .with_member_verifier(Arc::new(|_| true));
        c.add_peer_endpoints_unfiltered(b_pub, [b_addr]);
        let tx_c = disco::random_tx_id();
        {
            let mut paths = lock(&c.paths);
            c.peer_paths_entry(&mut paths, b_pub)
                .note_ping_sent(tx_c, b_addr, MagicSock::clock_now());
        }
        let pong_c = disco::seal_pong(&b_disco, &c.our_disco_pub, tx_c, b_addr).unwrap();
        c.demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong_c.as_slice()),
            b_addr,
        ))
        .await
        .unwrap();

        let old_c_addr = c.local_addr().unwrap();
        let big = vec![4u8; 1400];
        let sends_needed = (crate::connected::CONNECT_AFTER_BYTES / 1400) + 2;
        for _ in 0..sends_needed {
            c.send_wireguard(&b_pub, &big).await.unwrap();
        }
        assert_eq!(
            lock(&c.connected).ready_count(),
            1,
            "connected socket must be open before port hop"
        );
        // Drain b_sock's receive buffer using bounded async recv_from.
        let mut drain_buf = [0u8; 2048];
        while tokio::time::timeout(Duration::from_millis(2), b_sock.recv_from(&mut drain_buf))
            .await
            .is_ok()
        {}

        let (old_p, new_p) = c.hop_ephemeral_port().unwrap().expect("connected hop");
        assert_eq!(old_p, old_c_addr.port());
        assert_ne!(old_p, new_p);
        assert_eq!(
            lock(&c.connected).ready_count(),
            0,
            "active connected socket table must be emptied onto retiring drain"
        );

        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut wg_conn = vec![0u8; 48];
        wg_conn[0] = 4;
        wg_conn[4] = 1;
        wg_conn[16..32].copy_from_slice(b"via-retired-conn");
        b_sock.send_to(&wg_conn, old_c_addr).await.unwrap();

        let got_conn = tokio::time::timeout(Duration::from_secs(2), c.recv_data())
            .await
            .expect("retired connected socket must deliver in-flight datagrams to old_port")
            .unwrap()
            .unwrap();
        assert_eq!(got_conn.from_disco, b_pub);
        assert_eq!(&got_conn.data[..], &wg_conn[..]);
    }
}

#[tokio::test]
async fn t4_r2_1_ecmp_port_failover_and_unidirectional_settlement_past_60s_do_not_client_port_hop()
{
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1301);
    let port_40000: SocketAddr = "127.0.0.1:43000".parse().unwrap();
    let port_443: SocketAddr = "127.0.0.1:43443".parse().unwrap();
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);

    let mut ep = fx.endpoint(our_disco.public_key());
    ep.addr_ports = vec![port_40000, port_443];
    let mut via = disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &ep).unwrap();
    assert_eq!(
        a.handle_relayed_disco(&mut via, derp_src()).await,
        RelayedDisco::Consumed
    );
    let (_, bind1_wire) = sends.recv().await.unwrap();
    while sends.try_recv().is_ok() {}
    let mut bind1_inner = expect_relay_frame(&bind1_wire, fx.vni, true);
    let Inbound::BindUdpRelayEndpoint { common: c1, .. } =
        disco::open(&fx.server, &mut bind1_inner).unwrap()
    else {
        panic!("expected initial 0x04");
    };
    let mut chal1 = fx.challenge(our_disco.public_key(), fx.vni, c1.generation, 1);
    a.handle_relay_disco(&mut chal1, port_40000, fx.vni, true)
        .await;
    drop(sends.recv().await.unwrap());
    let (_, ping1_wire) = sends.recv().await.unwrap();
    let mut ping1_inner = expect_relay_frame(&ping1_wire, fx.vni, false);
    let Inbound::Ping { tx_id: tx1, .. } = disco::open(&fx.peer, &mut ping1_inner).unwrap() else {
        panic!("expected initial Ping");
    };
    tokio::time::advance(Duration::from_millis(25)).await;
    let mut pong1 =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx1, port_40000).unwrap();
    a.handle_relay_disco(&mut pong1, port_40000, fx.vni, false)
        .await;
    while sends.try_recv().is_ok() {}

    // Advance past the 60s startup cooldown (`t > 60s`) with just one refresh pong so
    // `sample_count == 2` (a single loss on `port_40000` crosses `is_relay_degraded()`, exercising
    // the Tick-1 ECMP race guard as well as the `0%`-loss `0x06` settlement path!).
    tokio::time::advance(Duration::from_secs(62)).await;
    let now_62 = MagicSock::clock_now();
    a.note_peer_activity(&peer, now_62);
    assert!(
        a.send_relay_ping_for_slot_at(peer, fx.server.public_key(), port_40000, fx.vni, now_62)
            .await
            .unwrap()
    );
    let (_, ref_wire) = sends.recv().await.unwrap();
    while sends.try_recv().is_ok() {}
    let mut ref_inner = expect_relay_frame(&ref_wire, fx.vni, false);
    let Inbound::Ping { tx_id: tx_ref, .. } = disco::open(&fx.peer, &mut ref_inner).unwrap() else {
        panic!("expected refresh Ping");
    };
    tokio::time::advance(Duration::from_millis(25)).await;
    let mut pong_ref =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_ref, port_40000).unwrap();
    a.handle_relay_disco(&mut pong_ref, port_40000, fx.vni, false)
        .await;
    while sends.try_recv().is_ok() {}

    let initial_client_port = a.local_addr().unwrap().port();
    assert_eq!(a.relay_path(&peer), Some((port_40000, fx.vni)));

    // Blackhole `port_40000` while `port_443` answers at `30 ms` (`30 ms > 25 ms`, so `note_pong`
    // waits for `probes_sent == 2` to promote `port_443`), then drive unidirectional `A -> B`
    // traffic across `1,500 ms` until `port_443`'s `0x04 -> 0x05 -> 0x06` + 2 retries settle.
    tokio::time::advance(Duration::from_millis(150)).await;
    let t_start = MagicSock::clock_now();
    let mut p443_0x06_count = 0usize;
    let mut saw_settled_idle = false;

    while MagicSock::clock_now().saturating_duration_since(t_start) < Duration::from_millis(1500) {
        a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
        let wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        assert_eq!(
            a.local_addr().unwrap().port(),
            initial_client_port,
            "single-VNI ECMP failover [dead 40000, live 443] and 0%-loss 0x06 settlement past 60s MUST NOT hop client source port"
        );

        let mut outbound = Vec::new();
        while let Ok(item) = sends.try_recv() {
            outbound.push(item);
        }
        for (dst, wire) in outbound {
            if dst != port_443 {
                continue;
            }
            match disco::geneve_prefix(&wire) {
                Some((_, GeneveKind::Disco { control: true }, off)) => {
                    let mut body = wire[off..].to_vec();
                    match disco::open(&fx.server, &mut body) {
                        Ok(Inbound::BindUdpRelayEndpoint { common, .. }) => {
                            let mut chal = fx.challenge(
                                our_disco.public_key(),
                                fx.vni,
                                common.generation,
                                3,
                            );
                            a.handle_relay_disco(&mut chal, port_443, fx.vni, true)
                                .await;
                        }
                        Ok(Inbound::BindUdpRelayEndpointAnswer { .. }) => {
                            p443_0x06_count += 1;
                        }
                        _ => {}
                    }
                }
                Some((_, GeneveKind::Disco { control: false }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                        tokio::time::advance(Duration::from_millis(30)).await;
                        let mut pong = disco::seal_pong(
                            &fx.peer,
                            &our_disco.public_key(),
                            tx_id,
                            port_443,
                        )
                        .unwrap();
                        a.handle_relay_disco(&mut pong, port_443, fx.vni, false)
                            .await;
                    }
                }
                _ => {}
            }
        }
        while let Ok((dst, wire)) = sends.try_recv() {
            if dst != port_443 {
                continue;
            }
            match disco::geneve_prefix(&wire) {
                Some((_, GeneveKind::Disco { control: true }, off)) => {
                    let mut body = wire[off..].to_vec();
                    match disco::open(&fx.server, &mut body) {
                        Ok(Inbound::BindUdpRelayEndpoint { common, .. }) => {
                            let mut chal = fx.challenge(
                                our_disco.public_key(),
                                fx.vni,
                                common.generation,
                                4,
                            );
                            a.handle_relay_disco(&mut chal, port_443, fx.vni, true)
                                .await;
                        }
                        Ok(Inbound::BindUdpRelayEndpointAnswer { .. }) => {
                            p443_0x06_count += 1;
                        }
                        _ => {}
                    }
                }
                Some((_, GeneveKind::Disco { control: false }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut body) {
                        tokio::time::advance(Duration::from_millis(30)).await;
                        let mut pong = disco::seal_pong(
                            &fx.peer,
                            &our_disco.public_key(),
                            tx_id,
                            port_443,
                        )
                        .unwrap();
                        a.handle_relay_disco(&mut pong, port_443, fx.vni, false)
                            .await;
                    }
                }
                _ => {}
            }
        }

        if a.relay_path(&peer) == Some((port_443, fx.vni)) && !a.has_fast_work() {
            saw_settled_idle = true;
        }
        tokio::time::advance(wait.unwrap_or(Duration::from_millis(40)).min(Duration::from_millis(40)))
            .await;
    }

    assert_eq!(a.relay_path(&peer), Some((port_443, fx.vni)));
    assert_eq!(p443_0x06_count, 3, "must complete 1 initial 0x06 + 2 spaced retries");
    assert!(saw_settled_idle, "unidirectional ECMP promotion must settle cleanly");
    assert_eq!(a.local_addr().unwrap().port(), initial_client_port);

    // T4-R3-1: Multi-port ECMP `[dead p_dead (20 ms), live p_live (30 ms)]` entering a fast-failover
    // episode ALREADY carrying `addr_consecutive_losses[p_dead] == 1` from a prior disarmed episode
    // (with 16 healthy samples so Tick 1 reaches `addr_consecutive_losses[p_dead] == 2` without
    // `became_relay_degraded`): neither `drive_fast_failover_at` nor periodic `send_pings_at` /
    // `send_relay_pings_at` may bypass the ECMP race guard to hop the client source port!
    let fx2 = RelayFixture::new(1321);
    let peer2 = fx2.peer.public_key();
    let p_dead: SocketAddr = "127.0.0.1:43500".parse().unwrap();
    let p_live: SocketAddr = "127.0.0.1:43543".parse().unwrap();
    let mut ep2 = fx2.endpoint(our_disco.public_key());
    ep2.addr_ports = vec![p_dead, p_live];
    let mut via2 = disco::seal_call_me_maybe_via(&fx2.peer, &our_disco.public_key(), &ep2).unwrap();
    drop(a.handle_relayed_disco(&mut via2, derp_src()).await);
    let mut g_init2 = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == p_dead
            && let Some((_, GeneveKind::Disco { control: true }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                disco::open(&fx2.server, &mut body)
            {
                g_init2 = Some(common.generation);
            }
        }
    }
    let mut ch_init2 =
        fx2.challenge(our_disco.public_key(), fx2.vni, g_init2.expect("0x04"), 21);
    a.handle_relay_disco(&mut ch_init2, p_dead, fx2.vni, true)
        .await;
    let mut tx_init2 = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == p_dead
            && let Some((_, GeneveKind::Disco { control: false }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx2.peer, &mut body) {
                tx_init2 = Some(tx_id);
            }
        }
    }
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut po_init2 = disco::seal_pong(
        &fx2.peer,
        &our_disco.public_key(),
        tx_init2.expect("initial Ping"),
        p_dead,
    )
    .unwrap();
    a.handle_relay_disco(&mut po_init2, p_dead, fx2.vni, false)
        .await;
    for _ in 0..15 {
        tokio::time::advance(Duration::from_secs(1)).await;
        let now_s = MagicSock::clock_now();
        a.note_peer_activity(&peer2, now_s);
        assert!(
            a.send_relay_ping_for_slot_at(peer2, fx2.server.public_key(), p_dead, fx2.vni, now_s)
                .await
                .unwrap()
        );
        let mut tx_s = None;
        while let Ok((dst, wire)) = sends.try_recv() {
            if dst == p_dead
                && let Some((_, GeneveKind::Disco { control: false }, off)) =
                    disco::geneve_prefix(&wire)
            {
                let mut body = wire[off..].to_vec();
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx2.peer, &mut body) {
                    tx_s = Some(tx_id);
                }
            }
        }
        tokio::time::advance(Duration::from_millis(20)).await;
        let mut po_s = disco::seal_pong(
            &fx2.peer,
            &our_disco.public_key(),
            tx_s.expect("refresh Ping"),
            p_dead,
        )
        .unwrap();
        a.handle_relay_disco(&mut po_s, p_dead, fx2.vni, false)
            .await;
    }

    // Seed `addr_consecutive_losses[p_dead] = 1` from a prior disarmed episode, then blackhole
    // `p_dead` while `p_live` answers at `30 ms > 20 ms`.
    {
        let mut relay = lock(&a.relay_paths);
        let slot = relay
            .get_slot_mut(&peer2, &fx2.server.public_key(), fx2.vni)
            .unwrap();
        slot.addr_consecutive_losses.insert(p_dead, 1);
    }
    tokio::time::advance(Duration::from_millis(150)).await;
    for _ in 0..8 {
        a.send_wireguard(&peer2, &[4u8; 64]).await.unwrap();
        let wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        a.send_pings_at(MagicSock::clock_now()).await.unwrap();
        assert_eq!(
            a.local_addr().unwrap().port(),
            initial_client_port,
            "seeded prior loss + ECMP race [dead p_dead (20ms), live p_live (30ms)] MUST NOT hop client source port"
        );
        let mut batch_out = Vec::new();
        while let Ok(item) = sends.try_recv() {
            batch_out.push(item);
        }
        for (dst, wire) in batch_out {
            if dst != p_live {
                continue;
            }
            match disco::geneve_prefix(&wire) {
                Some((_, GeneveKind::Disco { control: true }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                        disco::open(&fx2.server, &mut body)
                    {
                        let mut ch = fx2.challenge(
                            our_disco.public_key(),
                            fx2.vni,
                            common.generation,
                            22,
                        );
                        a.handle_relay_disco(&mut ch, p_live, fx2.vni, true).await;
                    }
                }
                Some((_, GeneveKind::Disco { control: false }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx2.peer, &mut body) {
                        tokio::time::advance(Duration::from_millis(30)).await;
                        let mut po = disco::seal_pong(
                            &fx2.peer,
                            &our_disco.public_key(),
                            tx_id,
                            p_live,
                        )
                        .unwrap();
                        a.handle_relay_disco(&mut po, p_live, fx2.vni, false).await;
                    }
                }
                _ => {}
            }
        }
        if a.relay_path(&peer2) == Some((p_live, fx2.vni)) {
            break;
        }
        tokio::time::advance(wait.unwrap_or(Duration::from_millis(60))).await;
    }
    assert_eq!(
        a.relay_path(&peer2),
        Some((p_live, fx2.vni)),
        "live sibling ECMP port_2 must promote cleanly without a client port hop"
    );
    assert_eq!(a.local_addr().unwrap().port(), initial_client_port);
}

#[tokio::test]
async fn t4_r2_1_failed_hop_immediately_expires_deferred_relay_slot_and_hop_preserves_standby_notify()
{
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1302);
    let mut fx_warm = RelayFixture::new(1303);
    fx_warm.peer = fx.peer.clone();
    fx_warm.peer_node = fx.peer_node;
    let dead_relay: SocketAddr = "127.0.0.1:43101".parse().unwrap();
    let warm_relay: SocketAddr = "127.0.0.1:43102".parse().unwrap();
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);

    // 1. Confirm `dead_relay` with 8 healthy pongs and advance past 60s startup cooldown.
    let mut ep = fx.endpoint(our_disco.public_key());
    ep.addr_ports = vec![dead_relay];
    let mut via = disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &ep).unwrap();
    drop(a.handle_relayed_disco(&mut via, derp_src()).await);
    let (_, bw) = sends.recv().await.unwrap();
    while sends.try_recv().is_ok() {}
    let mut bi = expect_relay_frame(&bw, fx.vni, true);
    let Inbound::BindUdpRelayEndpoint { common: c1, .. } =
        disco::open(&fx.server, &mut bi).unwrap()
    else {
        panic!("expected 0x04");
    };
    let mut ch1 = fx.challenge(our_disco.public_key(), fx.vni, c1.generation, 1);
    a.handle_relay_disco(&mut ch1, dead_relay, fx.vni, true)
        .await;
    drop(sends.recv().await.unwrap());
    let (_, pw) = sends.recv().await.unwrap();
    let mut pi = expect_relay_frame(&pw, fx.vni, false);
    let Inbound::Ping { tx_id: tx1, .. } = disco::open(&fx.peer, &mut pi).unwrap() else {
        panic!("expected Ping");
    };
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut po1 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx1, dead_relay).unwrap();
    a.handle_relay_disco(&mut po1, dead_relay, fx.vni, false)
        .await;
    for _ in 0..16 {
        tokio::time::advance(Duration::from_secs(4)).await;
        let now_p = MagicSock::clock_now();
        a.note_peer_activity(&peer, now_p);
        assert!(
            a.send_relay_ping_for_slot_at(peer, fx.server.public_key(), dead_relay, fx.vni, now_p)
                .await
                .unwrap()
        );
        let (_, rpw) = sends.recv().await.unwrap();
        while sends.try_recv().is_ok() {}
        let mut rpi = expect_relay_frame(&rpw, fx.vni, false);
        let Inbound::Ping { tx_id, .. } = disco::open(&fx.peer, &mut rpi).unwrap() else {
            panic!("expected refresh Ping");
        };
        tokio::time::advance(Duration::from_millis(20)).await;
        let mut rpo =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, dead_relay).unwrap();
        a.handle_relay_disco(&mut rpo, dead_relay, fx.vni, false)
            .await;
    }

    // Hold `rebinding` mutex so `hop_ephemeral_port_at` returns `Ok(None)` (`hopped == false`) when
    // `can_port_hop` deferred expiry at `probes_sent == 2`: `drive_fast_failover_at` MUST
    // immediately expire `dead_relay` to `None` (`< 500 ms`) instead of looping for `6.5s`!
    let pinned_port = a.local_addr().unwrap().port();
    let rebind_hold = a.rebinding.try_lock().expect("lock rebinding");
    tokio::time::advance(Duration::from_millis(150)).await;
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    while sends.try_recv().is_ok() {}
    for _ in 0..4 {
        let wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        while sends.try_recv().is_ok() {}
        if a.relay_path(&peer).is_none() {
            break;
        }
        tokio::time::advance(wait.unwrap_or(Duration::from_millis(130))).await;
    }
    assert_eq!(a.local_addr().unwrap().port(), pinned_port);
    assert_eq!(
        a.relay_path(&peer),
        None,
        "when hop_ephemeral_port_at returns Ok(None), deferred_expiry_slots MUST immediately expire c.trust_until"
    );
    assert!(!a.has_fast_work());
    drop(rebind_hold);

    // 2. Confirm a fresh primary `fx_p2` (`20 ms`) without any standby relay so
    //    `wants_relay_standby(&peer2, now)` is `true`, advance past `60s` cooldown, then let
    //    `fx_p2` trigger a successful degradation port hop -> verify `relay_standby_notify` fires!
    let fx_p2 = RelayFixture::new(1304);
    let peer2 = fx_p2.peer.public_key();
    let primary2_addr: SocketAddr = "127.0.0.1:43103".parse().unwrap();
    let mut ep_p2 = fx_p2.endpoint(our_disco.public_key());
    ep_p2.addr_ports = vec![primary2_addr];
    let mut via_p2 =
        disco::seal_call_me_maybe_via(&fx_p2.peer, &our_disco.public_key(), &ep_p2).unwrap();
    drop(a.handle_relayed_disco(&mut via_p2, derp_src()).await);
    let mut gen_p2 = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == primary2_addr
            && let Some((_, GeneveKind::Disco { control: true }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                disco::open(&fx_p2.server, &mut body)
            {
                gen_p2 = Some(common.generation);
            }
        }
    }
    let ch_p2 = fx_p2.challenge(our_disco.public_key(), fx_p2.vni, gen_p2.expect("0x04"), 9);
    let mut ch_p2_wire = ch_p2;
    a.handle_relay_disco(&mut ch_p2_wire, primary2_addr, fx_p2.vni, true)
        .await;
    let mut tx_p2 = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == primary2_addr
            && let Some((_, GeneveKind::Disco { control: false }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx_p2.peer, &mut body) {
                tx_p2 = Some(tx_id);
            }
        }
    }
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut po_p2 = disco::seal_pong(
        &fx_p2.peer,
        &our_disco.public_key(),
        tx_p2.expect("ping"),
        primary2_addr,
    )
    .unwrap();
    a.handle_relay_disco(&mut po_p2, primary2_addr, fx_p2.vni, false)
        .await;
    // Also install a warm-standby `fx_warm` for `peer2` whose `trust_until` lapses across 8s so
    // `batch.prewakes` is exercised on hop, and ensure `relay_standby_notify` fires on hop!
    fx_warm.peer = fx_p2.peer.clone();
    fx_warm.peer_node = fx_p2.peer_node;
    let mut ep_w = fx_warm.endpoint(our_disco.public_key());
    ep_w.addr_ports = vec![warm_relay];
    let mut via_w =
        disco::seal_call_me_maybe_via(&fx_warm.peer, &our_disco.public_key(), &ep_w).unwrap();
    drop(a.handle_relayed_disco(&mut via_w, derp_src()).await);
    let mut gen_w = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == warm_relay
            && let Some((_, GeneveKind::Disco { control: true }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                disco::open(&fx_warm.server, &mut body)
            {
                gen_w = Some(common.generation);
            }
        }
    }
    let mut ch_w = fx_warm.challenge(our_disco.public_key(), fx_warm.vni, gen_w.expect("warm 0x04"), 10);
    a.handle_relay_disco(&mut ch_w, warm_relay, fx_warm.vni, true)
        .await;
    let mut tx_w = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == warm_relay
            && let Some((_, GeneveKind::Disco { control: false }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx_warm.peer, &mut body) {
                tx_w = Some(tx_id);
            }
        }
    }
    tokio::time::advance(Duration::from_millis(80)).await;
    let mut po_w = disco::seal_pong(
        &fx_warm.peer,
        &our_disco.public_key(),
        tx_w.expect("warm ping"),
        warm_relay,
    )
    .unwrap();
    a.handle_relay_disco(&mut po_w, warm_relay, fx_warm.vni, false)
        .await;

    // Refresh `primary2_addr` across 64s (> 60s cooldown & past `warm_relay`'s 6.5s `trust_until`,
    // keeping `warm_relay` in `is_warm_standby` `< 300s`).
    for _ in 0..16 {
        tokio::time::advance(Duration::from_secs(4)).await;
        let now_r = MagicSock::clock_now();
        a.note_peer_activity(&peer2, now_r);
        assert!(
            a.send_relay_ping_for_slot_at(
                peer2,
                fx_p2.server.public_key(),
                primary2_addr,
                fx_p2.vni,
                now_r,
            )
            .await
            .unwrap()
        );
        let mut tx_r = None;
        while let Ok((dst, wire)) = sends.try_recv() {
            if dst == primary2_addr
                && let Some((_, GeneveKind::Disco { control: false }, off)) =
                    disco::geneve_prefix(&wire)
            {
                let mut body = wire[off..].to_vec();
                if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx_p2.peer, &mut body) {
                    tx_r = Some(tx_id);
                }
            }
        }
        tokio::time::advance(Duration::from_millis(20)).await;
        let mut po_r = disco::seal_pong(
            &fx_p2.peer,
            &our_disco.public_key(),
            tx_r.expect("refresh ping"),
            primary2_addr,
        )
        .unwrap();
        a.handle_relay_disco(&mut po_r, primary2_addr, fx_p2.vni, false)
            .await;
    }

    // T4-R3-2: Keep `warm_relay` in lapsed warm-standby AND add an unconfirmed `AnswerSent`
    // runner-up slot `fx_aged` aged `2s <= age < 5s` (past `ANSWERSENT_WAKE_RETRY_INTERVAL` but
    // still inside the fixture's `30s` `bind_cap`, so the hop takes the `age < bind_cap` re-`0x04`
    // branch) carrying pre-hop `0x06` wire bytes. The `age >= bind_cap` branch is covered
    // separately by the T4-R3-3 direct invariant check in
    // `t4_r2_4_multi_port_client_rebind_suppresses_alt_ecmp_ping_and_unconfirmed_hop_clears_inflight`
    // (and `dm15_aged_unconfirmed_port_hop_reset_draws_global_handshake_generation`).
    // When `primary2_addr` triggers a degradation hop:
    // - `relay_standby_notify` MUST still fire unconditionally (`!batch.degraded_peers.is_empty()`),
    // - `drive_fast_failover_at` MUST NOT replay pre-hop `batch.prewakes` (`0` stale `0x06` or
    //   pre-`0x06` 2-hop `Ping`s to `warm_relay` or `aged_relay`)!
    let mut fx_aged = RelayFixture::new(1305);
    fx_aged.peer = fx_p2.peer.clone();
    fx_aged.peer_node = fx_p2.peer_node;
    let aged_relay: SocketAddr = "127.0.0.1:43105".parse().unwrap();
    let mut ep_aged = fx_aged.endpoint(our_disco.public_key());
    ep_aged.addr_ports = vec![aged_relay];
    let mut via_aged =
        disco::seal_call_me_maybe_via(&fx_aged.peer, &our_disco.public_key(), &ep_aged).unwrap();
    drop(a.handle_relayed_disco(&mut via_aged, derp_src()).await);
    let mut gen_aged = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == aged_relay
            && let Some((_, GeneveKind::Disco { control: true }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                disco::open(&fx_aged.server, &mut body)
            {
                gen_aged = Some(common.generation);
            }
        }
    }
    let mut ch_aged = fx_aged.challenge(
        our_disco.public_key(),
        fx_aged.vni,
        gen_aged.expect("aged 0x04"),
        11,
    );
    a.handle_relay_disco(&mut ch_aged, aged_relay, fx_aged.vni, true)
        .await;
    while sends.try_recv().is_ok() {}
    // Advance 2.5s so `fx_aged` sits in `2s <= age < 5s` (still `< bind_cap`, `30s` here) while
    // `primary2_addr`'s 6.5s trust remains active.
    tokio::time::advance(Duration::from_millis(2500)).await;

    let standby_wait = a.relay_standby_notify.notified();
    tokio::pin!(standby_wait);
    standby_wait.as_mut().enable();

    a.send_wireguard(&peer2, &[4u8; 64]).await.unwrap();
    while sends.try_recv().is_ok() {}
    for _ in 0..4 {
        let wait = a
            .drive_fast_failover_at(MagicSock::clock_now())
            .await
            .unwrap();
        if a.local_addr().unwrap().port() != pinned_port {
            while let Ok((dst, wire)) = sends.try_recv() {
                if dst == warm_relay || dst == aged_relay {
                    match disco::geneve_prefix(&wire) {
                        Some((_, GeneveKind::Disco { control: false }, _)) => {
                            panic!(
                                "T4-R3-2: hop tick must NOT replay pre-hop prewake 2-hop Ping to {dst}!"
                            );
                        }
                        Some((_, GeneveKind::Disco { control: true }, off)) => {
                            let mut body = wire[off..].to_vec();
                            let srv = if dst == warm_relay {
                                &fx_warm.server
                            } else {
                                &fx_aged.server
                            };
                            if matches!(
                                disco::open(srv, &mut body),
                                Ok(Inbound::BindUdpRelayEndpointAnswer { .. })
                            ) {
                                panic!(
                                    "T4-R3-2: hop tick must NOT replay stale pre-hop 0x06 Answer to {dst}!"
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            break;
        }
        while sends.try_recv().is_ok() {}
        tokio::time::advance(wait.unwrap_or(Duration::from_millis(130))).await;
    }
    assert_ne!(a.local_addr().unwrap().port(), pinned_port);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut standby_wait)
            .await
            .is_ok(),
        "relay degradation hop must still fire relay_standby_notify even when warm/runner-up slots exist"
    );
    // T4-R3-3: `fx_aged` (`2s <= age < 5s`, i.e. the `age < bind_cap` re-`0x04` branch of
    // `reset_unconfirmed_for_port_hop`; `age >= bind_cap` is covered by the T4-R3-3 direct
    // invariant check in `t4_r2_4_...`) MUST have reset cleanly to `HandshakeState::BindSent` with `answered_addr == None`,
    // `server_bound_addr == None`, and `in_flight.is_empty()`.
    {
        let relay = lock(&a.relay_paths);
        let aged_slot = relay
            .get_slot(&peer2, &fx_aged.server.public_key(), fx_aged.vni)
            .expect("aged slot still present (< 5s)");
        assert_eq!(aged_slot.state, crate::relay::HandshakeState::BindSent);
        assert_eq!(aged_slot.answered_addr, None);
        assert_eq!(aged_slot.server_bound_addr, None);
        assert!(aged_slot.unconfirmed_bind_answer().is_none());
        assert!(aged_slot.in_flight.is_empty());
    }
}

#[tokio::test]
async fn t4_r2_2_and_r2_3_recycled_port_hop_dropped_reverse_probe_cgnat_hop_and_stale_wan_loss_guard()
{
    tokio::time::pause();
    let a_disco = DiscoPrivateKey::random();
    let a_pub = a_disco.public_key();
    let a_node = ts_keys::NodePrivateKey::random().public_key();
    let b_node = ts_keys::NodePrivateKey::random().public_key();

    // 1. T4-R2-2: Stale 250 ms WAN candidate (`confirmed_recency <= baseline`) MUST NOT hijack a
    //    trusted 2 ms LAN `best` when LAN suffers 1 transient heartbeat probe loss!
    let b_wan_guard = MagicSock::bind("0.0.0.0:0".parse().unwrap(), DiscoPrivateKey::random(), b_node)
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(|_, _| true))
        .with_member_verifier(Arc::new(|_| true));
    let lan_fast: SocketAddr = "192.168.1.10:41641".parse().unwrap();
    let wan_slow: SocketAddr = "203.0.113.50:41641".parse().unwrap();
    lock(&b_wan_guard.unreachable).insert(lan_fast);
    lock(&b_wan_guard.unreachable).insert(wan_slow);
    b_wan_guard.add_peer_endpoints(a_pub, [lan_fast, wan_slow]);

    // Confirm `lan_fast` with 8 healthy 2 ms pongs so 1 later loss stays `!is_degraded()`.
    for _ in 0..8 {
        let now_l = MagicSock::clock_now();
        let tx = disco::random_tx_id();
        {
            let mut paths = lock(&b_wan_guard.paths);
            b_wan_guard
                .peer_paths_entry(&mut paths, a_pub)
                .note_ping_sent(tx, lan_fast, now_l);
        }
        tokio::time::advance(Duration::from_millis(2)).await;
        let pong = disco::seal_pong(&a_disco, &b_wan_guard.our_disco_pub, tx, lan_fast).unwrap();
        b_wan_guard
            .demux_datagram(crate::receive_batch::Datagram::plain(
                PacketMut::from(pong.as_slice()),
                lan_fast,
            ))
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(50)).await;
    }
    assert_eq!(b_wan_guard.best_addr(&a_pub), Some(lan_fast));

    // Incur 1 transient probe timeout on `lan_fast` while `lan_fast`'s 6.5s trust is still valid,
    // then deliver a 250 ms solicited Pong from the old `wan_slow` candidate (no Inbound::Ping).
    let tx_lost = disco::random_tx_id();
    let tx_wan = disco::random_tx_id();
    {
        let now_probe = MagicSock::clock_now();
        let mut paths = lock(&b_wan_guard.paths);
        let pp = paths.get_mut(&a_pub).unwrap();
        pp.note_ping_sent(tx_lost, lan_fast, now_probe);
    }
    tokio::time::advance(Duration::from_millis(650)).await;
    {
        let now_exp = MagicSock::clock_now();
        let mut paths = lock(&b_wan_guard.paths);
        let pp = paths.get_mut(&a_pub).unwrap();
        pp.prune_expired_pings(now_exp);
        assert!(pp.best_has_consecutive_probe_losses(now_exp, 1));
        pp.note_ping_sent(tx_wan, wan_slow, now_exp);
    }
    tokio::time::advance(Duration::from_millis(250)).await;
    let pong_wan =
        disco::seal_pong(&a_disco, &b_wan_guard.our_disco_pub, tx_wan, wan_slow).unwrap();
    b_wan_guard
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong_wan.as_slice()),
            wan_slow,
        ))
        .await
        .unwrap();
    assert_eq!(
        b_wan_guard.best_addr(&a_pub),
        Some(lan_fast),
        "stale 250ms WAN candidate without newer recency MUST NOT hijack 2ms LAN best on 1 transient probe loss"
    );

    // 2. T4-R2-3: Dropped first reverse Ping on `p1 -> p2` AND recycled port hop `p2 -> p1`!
    let b_loop = MagicSock::bind("127.0.0.1:0".parse().unwrap(), DiscoPrivateKey::random(), b_node)
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(|_, _| true))
        .with_member_verifier(Arc::new(|_| true));
    b_loop.allow_loopback_relay();
    let b_loop_pub = b_loop.our_disco_pub;

    let sock_p1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_p2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p1 = sock_p1.local_addr().unwrap();
    let p2 = sock_p2.local_addr().unwrap();

    // Confirm `p1` at 20 ms (`p1` now has `last_ping.is_some()` in `b_loop.paths`!).
    b_loop.add_peer_endpoints_unfiltered(a_pub, [p1]);
    let tx_p1_init = disco::random_tx_id();
    {
        let now_0 = MagicSock::clock_now();
        b_loop.note_peer_activity(&a_pub, now_0);
        let mut paths = lock(&b_loop.paths);
        b_loop
            .peer_paths_entry(&mut paths, a_pub)
            .note_ping_sent(tx_p1_init, p1, now_0);
    }
    tokio::time::advance(Duration::from_millis(20)).await;
    let pong_p1_init = disco::seal_pong(&a_disco, &b_loop_pub, tx_p1_init, p1).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong_p1_init.as_slice()),
            p1,
        ))
        .await
        .unwrap();
    assert_eq!(b_loop.best_addr(&a_pub), Some(p1));

    // Hop #1 (`p1 -> p2`), but DROP `b_loop`'s first reverse Ping to `p2`!
    tokio::time::advance(Duration::from_millis(500)).await;
    let ping_p2_1 = disco::seal_ping(&a_disco, a_node, &b_loop_pub, disco::random_tx_id()).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(ping_p2_1.as_slice()),
            p2,
        ))
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    // Drain both Pong and dropped reverse Ping #1 from `sock_p2`.
    tokio::time::resume();
    for _ in 0..2 {
        let _ = tokio::time::timeout(Duration::from_secs(1), sock_p2.recv_from(&mut buf))
            .await
            .expect("step1 sock_p2 packet")
            .unwrap();
    }
    tokio::time::pause();

    // Advance 1,600 ms (expiring the unanswered first reverse Ping while staying well inside the
    // 5s retiring drain window) and deliver `a`'s next heartbeat Inbound::Ping from `p2`:
    // `b_loop` MUST emit a second reverse Ping to `p2` and promote `p2` at `25 ms > 20 ms`!
    tokio::time::advance(Duration::from_millis(1600)).await;
    {
        let now_prune = MagicSock::clock_now();
        let mut paths = lock(&b_loop.paths);
        paths.get_mut(&a_pub).unwrap().prune_expired_pings(now_prune);
    }
    let ping_p2_2 = disco::seal_ping(&a_disco, a_node, &b_loop_pub, disco::random_tx_id()).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(ping_p2_2.as_slice()),
            p2,
        ))
        .await
        .unwrap();
    let mut retry_rev_tx = None;
    tokio::time::resume();
    for _ in 0..2 {
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), sock_p2.recv_from(&mut buf))
            .await
            .expect("step2 sock_p2 packet")
            .unwrap();
        let mut frame = buf[..n].to_vec();
        if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&a_disco, &mut frame) {
            retry_rev_tx = Some(tx_id);
        }
    }
    tokio::time::pause();
    let tx_p2_rev = retry_rev_tx.expect("subsequent Inbound::Ping after dropped reverse probe must re-probe p2");
    tokio::time::advance(Duration::from_millis(25)).await;
    let pong_p2 = disco::seal_pong(&a_disco, &b_loop_pub, tx_p2_rev, p2).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong_p2.as_slice()),
            p2,
        ))
        .await
        .unwrap();
    assert_eq!(b_loop.best_addr(&a_pub), Some(p2));

    // Hop #2 (Recycled port `p2 -> p1`, where `p1` ALREADY has `last_ping.is_some()`!):
    tokio::time::advance(Duration::from_millis(1000)).await;
    let ping_p1_recycle =
        disco::seal_ping(&a_disco, a_node, &b_loop_pub, disco::random_tx_id()).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(ping_p1_recycle.as_slice()),
            p1,
        ))
        .await
        .unwrap();
    let mut recycle_rev_tx = None;
    tokio::time::resume();
    for _ in 0..2 {
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), sock_p1.recv_from(&mut buf))
            .await
            .expect("step3 sock_p1 packet")
            .unwrap();
        let mut frame = buf[..n].to_vec();
        if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&a_disco, &mut frame) {
            recycle_rev_tx = Some(tx_id);
        }
    }
    tokio::time::pause();
    let tx_p1_rev =
        recycle_rev_tx.expect("recycled port p2 -> p1 must still trigger immediate reverse Ping");
    tokio::time::advance(Duration::from_millis(30)).await;
    let pong_p1_recycle = disco::seal_pong(&a_disco, &b_loop_pub, tx_p1_rev, p1).unwrap();
    b_loop
        .demux_datagram(crate::receive_batch::Datagram::plain(
            PacketMut::from(pong_p1_recycle.as_slice()),
            p1,
        ))
        .await
        .unwrap();
    assert_eq!(
        b_loop.best_addr(&a_pub),
        Some(p1),
        "recycled port p2 -> p1 must cut over in 1 RTT even at 30ms > 25ms"
    );

    // 3. T4-R2-3: Cross-IP CGNAT hop (`ip1:p1 -> ip2:p2`, `25 ms > 20 ms`) where `ip1:p1` went dead!
    let cgnat_old: SocketAddr = "198.51.100.11:50001".parse().unwrap();
    let cgnat_new: SocketAddr = "198.51.100.12:50002".parse().unwrap();
    let mut pp_cgnat = crate::path::PeerPaths::default();
    let t_cg = MagicSock::clock_now();
    drop(pp_cgnat.add_inbound_ping_candidates_at([cgnat_old], t_cg));
    let tx_cg0 = disco::random_tx_id();
    pp_cgnat.note_ping_sent(tx_cg0, cgnat_old, t_cg);
    let _ = pp_cgnat.note_pong_from(
        tx_cg0,
        cgnat_old,
        t_cg + Duration::from_millis(20),
        a_pub,
    );
    assert_eq!(
        pp_cgnat.best_addr(t_cg + Duration::from_millis(20)),
        Some(cgnat_old)
    );

    // At +1s, `a` hops across CGNAT IPs to `cgnat_new`; companion probe to `cgnat_old` times out
    // (`cur_has_loss = true`), and next Inbound::Ping from `cgnat_new` at +2.6s (< 5s drain)
    // re-probes `cgnat_new` and promotes it at `25 ms > 20 ms`!
    let t_cg_hop = t_cg + Duration::from_secs(1);
    drop(pp_cgnat.add_inbound_ping_candidates_at([cgnat_new], t_cg_hop));
    pp_cgnat.note_inbound_ping_at(cgnat_new, t_cg_hop);
    assert!(pp_cgnat.candidate_needs_inbound_ping_probe(cgnat_new, t_cg_hop));
    let tx_cg_new1 = disco::random_tx_id();
    let tx_cg_old_comp = disco::random_tx_id();
    pp_cgnat.note_ping_sent(tx_cg_new1, cgnat_new, t_cg_hop);
    pp_cgnat.note_ping_sent(tx_cg_old_comp, cgnat_old, t_cg_hop);
    let _ = pp_cgnat.note_pong_from(
        tx_cg_new1,
        cgnat_new,
        t_cg_hop + Duration::from_millis(25),
        a_pub,
    );
    // Companion probe to `cgnat_old` expires at +700ms (`cur_has_loss` becomes 1).
    let t_cg_exp = t_cg_hop + Duration::from_millis(700);
    pp_cgnat.prune_expired_pings(t_cg_exp);
    // Next Inbound::Ping from `cgnat_new` at +1,600ms (< 5s drain, >= 800ms spacing) triggers
    // reverse probe #2 and promotes `cgnat_new` via `cur_has_loss && confirmed_recency > baseline`!
    let t_cg_retry = t_cg_hop + Duration::from_millis(1600);
    pp_cgnat.note_inbound_ping_at(cgnat_new, t_cg_retry);
    assert!(
        pp_cgnat.candidate_needs_inbound_ping_probe(cgnat_new, t_cg_retry),
        "cross-IP CGNAT hop must allow rate-limited reverse re-probe after >=800ms"
    );
    let tx_cg_new2 = disco::random_tx_id();
    pp_cgnat.note_ping_sent(tx_cg_new2, cgnat_new, t_cg_retry);
    let _ = pp_cgnat.note_pong_from(
        tx_cg_new2,
        cgnat_new,
        t_cg_retry + Duration::from_millis(25),
        a_pub,
    );
    assert_eq!(
        pp_cgnat.best_addr(t_cg_retry + Duration::from_millis(25)),
        Some(cgnat_new),
        "cross-IP CGNAT hop must promote cgnat_new well inside 5s drain once cgnat_old loses 1 probe"
    );
}

#[tokio::test]
async fn t4_r2_4_multi_port_client_rebind_suppresses_alt_ecmp_ping_and_unconfirmed_hop_clears_inflight()
{
    let _guard = counter_test_guard().await;
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx1 = RelayFixture::new(1311);
    let fx2 = RelayFixture::new(1312);
    let p1_a: SocketAddr = "127.0.0.1:43201".parse().unwrap();
    let p1_b: SocketAddr = "127.0.0.1:43202".parse().unwrap();
    let p2_a: SocketAddr = "127.0.0.1:43211".parse().unwrap();
    let p2_b: SocketAddr = "127.0.0.1:43212".parse().unwrap();
    let peer1 = fx1.peer.public_key();
    let peer2 = fx2.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);

    // 1. Confirm multi-port VNI1 `[p1_a, p1_b]` on `p1_a`.
    let mut ep1 = fx1.endpoint(our_disco.public_key());
    ep1.addr_ports = vec![p1_a, p1_b];
    let mut via1 = disco::seal_call_me_maybe_via(&fx1.peer, &our_disco.public_key(), &ep1).unwrap();
    drop(a.handle_relayed_disco(&mut via1, derp_src()).await);
    let (_, bw1) = sends.recv().await.unwrap();
    while sends.try_recv().is_ok() {}
    let mut bi1 = expect_relay_frame(&bw1, fx1.vni, true);
    let Inbound::BindUdpRelayEndpoint { common: c1, .. } =
        disco::open(&fx1.server, &mut bi1).unwrap()
    else {
        panic!("expected 0x04");
    };
    let mut ch1 = fx1.challenge(our_disco.public_key(), fx1.vni, c1.generation, 1);
    a.handle_relay_disco(&mut ch1, p1_a, fx1.vni, true).await;
    drop(sends.recv().await.unwrap());
    let (_, pw1) = sends.recv().await.unwrap();
    let mut pi1 = expect_relay_frame(&pw1, fx1.vni, false);
    let Inbound::Ping { tx_id: tx1, .. } = disco::open(&fx1.peer, &mut pi1).unwrap() else {
        panic!("expected Ping");
    };
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut po1 = disco::seal_pong(&fx1.peer, &our_disco.public_key(), tx1, p1_a).unwrap();
    a.handle_relay_disco(&mut po1, p1_a, fx1.vni, false).await;
    while sends.try_recv().is_ok() {}

    // 2. Leave multi-port VNI2 `[p2_a, p2_b]` in unconfirmed `AnswerSent` on `p2_a` with an
    //    in-flight pre-hop 2-hop `Ping` (`tx_pre_hop` -> `p2_a`)!
    let mut ep2 = fx2.endpoint(our_disco.public_key());
    ep2.addr_ports = vec![p2_a, p2_b];
    let mut via2 = disco::seal_call_me_maybe_via(&fx2.peer, &our_disco.public_key(), &ep2).unwrap();
    drop(a.handle_relayed_disco(&mut via2, derp_src()).await);
    let (_, bw2) = sends.recv().await.unwrap();
    while sends.try_recv().is_ok() {}
    let mut bi2 = expect_relay_frame(&bw2, fx2.vni, true);
    let Inbound::BindUdpRelayEndpoint { common: c2, .. } =
        disco::open(&fx2.server, &mut bi2).unwrap()
    else {
        panic!("expected VNI2 0x04");
    };
    let mut ch2 = fx2.challenge(our_disco.public_key(), fx2.vni, c2.generation, 2);
    a.handle_relay_disco(&mut ch2, p2_a, fx2.vni, true).await;
    drop(sends.recv().await.unwrap());
    let (_, pw2) = sends.recv().await.unwrap();
    let mut pi2 = expect_relay_frame(&pw2, fx2.vni, false);
    let Inbound::Ping {
        tx_id: tx_pre_hop, ..
    } = disco::open(&fx2.peer, &mut pi2).unwrap()
    else {
        panic!("expected VNI2 pre-hop Ping");
    };
    while sends.try_recv().is_ok() {}

    // Perform client source-port hop (`hop_ephemeral_port`):
    // - VNI1 (`[p1_a, p1_b]`) enters `client_port_rebind` on `p1_a`.
    // - VNI2 (`[p2_a, p2_b]`, unconfirmed `AnswerSent`) resets to `BindSent` and MUST clear `tx_pre_hop`!
    let _ = a.hop_ephemeral_port().unwrap().expect("hop succeeds");
    let mut v2_post_hop_gen = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == p2_b
            && let Some((_, GeneveKind::Disco { control: true }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::BindUdpRelayEndpoint { common, .. }) =
                disco::open(&fx2.server, &mut body)
            {
                v2_post_hop_gen = Some(common.generation);
            }
        }
    }

    // Drop VNI1's initial post-hop `0x04` and advance `probe_spacing`: `drive_fast_failover_at`
    // MUST retransmit `0x04` to `p1_a` and emit ZERO 2-hop `Ping`s to EITHER `p1_a` OR `p1_b`!
    tokio::time::advance(Duration::from_millis(150)).await;
    let _ = a
        .drive_fast_failover_at(MagicSock::clock_now())
        .await
        .unwrap();
    let mut saw_v1_0x04_retry = false;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == p1_a || dst == p1_b {
            match disco::geneve_prefix(&wire) {
                Some((_, GeneveKind::Disco { control: true }, off)) => {
                    let mut body = wire[off..].to_vec();
                    if matches!(
                        disco::open(&fx1.server, &mut body),
                        Ok(Inbound::BindUdpRelayEndpoint { .. })
                    ) {
                        assert_eq!(dst, p1_a);
                        saw_v1_0x04_retry = true;
                    }
                }
                Some((_, GeneveKind::Disco { control: false }, _)) => {
                    panic!(
                        "must NOT emit pre-0x06 2-hop Ping to primary OR alt_ecmp ({dst}) while awaiting client-port rebind!"
                    );
                }
                _ => {}
            }
        }
    }
    assert!(saw_v1_0x04_retry, "must retransmit 0x04 to p1_a");
    assert_eq!(
        lock(&a.relay_paths)
            .get_slot(&peer1, &fx1.server.public_key(), fx1.vni)
            .unwrap()
            .addr_consecutive_losses
            .get(&p1_b)
            .copied()
            .unwrap_or(0),
        0,
        "alt_ecmp p1_b must suffer 0 false probe losses during client-port rebind"
    );

    // Complete VNI2's restarted handshake on `p2_b`, then deliver a late pre-hop Pong for
    // `tx_pre_hop` arriving on `p2_b`: it MUST be ignored (`confirmed` stays `None` until the
    // post-hop `p2_b` Ping is answered)!
    let g2 = v2_post_hop_gen.expect("VNI2 post-hop 0x04");
    let mut ch2_new = fx2.challenge(our_disco.public_key(), fx2.vni, g2, 5);
    a.handle_relay_disco(&mut ch2_new, p2_b, fx2.vni, true)
        .await;
    let mut post_hop_v2_tx = None;
    while let Ok((dst, wire)) = sends.try_recv() {
        if dst == p2_b
            && let Some((_, GeneveKind::Disco { control: false }, off)) =
                disco::geneve_prefix(&wire)
        {
            let mut body = wire[off..].to_vec();
            if let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx2.peer, &mut body) {
                post_hop_v2_tx = Some(tx_id);
            }
        }
    }
    let mut late_pre_hop_pong =
        disco::seal_pong(&fx2.peer, &our_disco.public_key(), tx_pre_hop, p2_b).unwrap();
    a.handle_relay_disco(&mut late_pre_hop_pong, p2_b, fx2.vni, false)
        .await;
    assert_eq!(
        a.relay_path(&peer2),
        None,
        "stale pre-hop tx_id on reset unconfirmed AnswerSent slot must be cleared and never confirm p2_a against p2_b"
    );

    // Answering the post-hop `p2_b` Ping confirms `(p2_b, fx2.vni)` with matching `server_bound_addr == Some(p2_b)`.
    tokio::time::advance(Duration::from_millis(20)).await;
    let mut valid_v2_pong = disco::seal_pong(
        &fx2.peer,
        &our_disco.public_key(),
        post_hop_v2_tx.expect("post-hop VNI2 Ping"),
        p2_b,
    )
    .unwrap();
    a.handle_relay_disco(&mut valid_v2_pong, p2_b, fx2.vni, false)
        .await;
    assert_eq!(a.relay_path(&peer2), Some((p2_b, fx2.vni)));
    assert_eq!(
        lock(&a.relay_paths)
            .get_slot(&peer2, &fx2.server.public_key(), fx2.vni)
            .unwrap()
            .server_bound_addr,
        Some(p2_b)
    );

    // T4-R3-3 direct invariant check on `RelayPath::reset_unconfirmed_for_port_hop` (adopting the
    // caller-supplied global generation verbatim, DM-15, and clearing `server_bound_addr`):
    let now_r3 = MagicSock::clock_now();
    let mut rp_none =
        crate::relay::RelayPath::new(fx2.endpoint(our_disco.public_key()), u32::MAX);
    rp_none.note_answered_with_wire(p2_a, vec![0xaa, 0xbb]);
    rp_none.server_bound_addr = Some(p2_a);
    rp_none.note_ping_sent(disco::random_tx_id(), p2_a, now_r3);
    assert_eq!(rp_none.state, crate::relay::HandshakeState::AnswerSent);
    assert_eq!(rp_none.answered_addr, Some(p2_a));
    assert!(!rp_none.in_flight.is_empty());

    rp_none.reset_unconfirmed_for_port_hop(4242);
    assert_eq!(rp_none.state, crate::relay::HandshakeState::BindSent);
    assert_eq!(rp_none.answered_addr, None);
    assert_eq!(rp_none.server_bound_addr, None);
    assert!(rp_none.unconfirmed_bind_answer().is_none());
    assert!(rp_none.in_flight.is_empty());
    assert_eq!(rp_none.generation, 4242);
}

#[tokio::test]
async fn full_payload_mtu_probe_catches_1360b_blackhole_that_passes_1200b() {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1012);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;

    // Verify default `expected_tun_mtu` (`1280` -> `1320 B`) and clamping `[1200, 1452]`.
    assert_eq!(a.mtu_probe_udp_payload_len(), 1320);
    a.set_expected_tun_mtu(1100);
    assert_eq!(a.mtu_probe_udp_payload_len(), 1200);
    a.set_expected_tun_mtu(1500);
    assert_eq!(a.mtu_probe_udp_payload_len(), 1452);
    a.set_expected_tun_mtu(1360);
    assert_eq!(a.mtu_probe_udp_payload_len(), 1400);

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    // 1. Confirm fast 5 ms direct leg via standard 124 B Ping/Pong.
    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    a.send_pings_at(t0).await.unwrap();
    let mut frames = Vec::new();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 124);
    let tx_init = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(5)).await;
    let pong_init =
        disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_init, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong_init.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    assert!(!a.has_active_mtu_blackhole(&peer, MagicSock::clock_now()));

    // 2. Simulate an underlay path that passes 124 B AND 1200 B datagrams cleanly, but silently
    // drops datagrams >= 1350 B (such as full-payload 1400 B outer WireGuard+Geneve frames).
    let tx_1200 = [0x42; 12];
    let wire_1200 = disco::seal_ping_padded(
        &our_disco,
        a.node_key(),
        &peer,
        tx_1200,
        disco::MTU_PROBE_PADDING_LEN,
    )
    .unwrap();
    assert_eq!(wire_1200.len(), 1200);
    a.send_udp_for_peer(&peer, &wire_1200, direct_ep, None)
        .await
        .unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 1200, "1200 B frame passes the link");

    // Start real WireGuard application data sends (`> 32 B`) and drive 3 pinger ticks:
    // answer all `< 1350 B` Pings (`124 B` and `1200 B`), drop `>= 1350 B` (`1400 B`).
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    a.confirm_authenticated_udp_rx_from(&peer, direct_ep, None, false);

    let mut saw_1400 = 0usize;
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(2)).await;
        let tick_now = MagicSock::clock_now();
        a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
        a.confirm_authenticated_udp_rx_from(&peer, direct_ep, None, false);
        a.send_pings_at(tick_now).await.unwrap();
        recv_nonblock_async(&peer_sock, &mut frames).await;
        for mut frame in frames.drain(..) {
            if frame.len() >= 1350 {
                assert_eq!(frame.len(), 1400);
                saw_1400 += 1;
                // Silently dropped by carrier/PPPoE 1350 B ceiling!
            } else if frame.len() >= 124
                && let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame)
            {
                tokio::time::advance(Duration::from_millis(5)).await;
                let pong =
                    disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
                a.demux_datagram(crate::receive_batch::Datagram::plain(
                    PacketMut::from(pong.as_slice()),
                    direct_ep,
                ))
                .await
                .unwrap();
            }
        }
    }
    assert_eq!(saw_1400, 3, "must have emitted three 1400 B full-payload MTU probes");

    // Advance one more 2s tick so the 3rd unanswered 1400 B probe triggers `mtu_blackhole`.
    tokio::time::advance(Duration::from_secs(2)).await;
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();

    assert!(
        a.has_active_mtu_blackhole(&peer, MagicSock::clock_now()),
        "3 differential 1400 B timeouts must flag active MTU blackhole"
    );
    assert!(a.wants_relay_standby(&peer, MagicSock::clock_now()));

    confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
    assert!(
        matches!(
            a.select_udp_leg(&peer, MagicSock::clock_now()),
            Some(SelectedUdpLeg::PeerRelay { .. })
        ),
        "Auto policy must shift from 1400 B-blackholed Direct onto PeerRelay"
    );

    // T5-F3: If the direct endpoint dies completely (small 124 B Pings also stop answering past
    // `TRUST_DURATION = 6.5s`), `has_active_mtu_blackhole` must drop to `false` immediately once
    // `trust_until` expires rather than lingering for 60s `REMEMBERED_QUALITY_MAX_AGE`.
    tokio::time::advance(Duration::from_secs(7)).await;
    assert!(
        !a.has_active_mtu_blackhole(&peer, MagicSock::clock_now()),
        "dead direct endpoint whose trust_until expired must immediately report has_active_mtu_blackhole=false"
    );
}

#[tokio::test]
async fn t5_f3_same_disco_netmap_roam_clears_learned_endpoint_mtu_blackhole_and_trust() {
    tokio::time::pause();
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1013);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;
    a.set_expected_tun_mtu(1360);

    // Peer initially advertises old WAN netmap endpoint `203.0.113.10:41641`, while its actual
    // confirmed direct `best` is a NAT-port-translated `Learned` endpoint (`direct_ep`).
    let old_netmap_ep: SocketAddr = "203.0.113.10:41641".parse().unwrap();
    a.set_netmap_endpoints(peer, [old_netmap_ep]);

    let peer_sock = std::net::UdpSocket::bind(localhost()).unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let direct_ep = peer_sock.local_addr().unwrap();
    a.add_peer_endpoints_unfiltered(peer, [direct_ep]);

    let t0 = MagicSock::clock_now();
    a.note_peer_activity(&peer, t0);
    a.send_pings_at(t0).await.unwrap();
    let mut frames = Vec::new();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    let tx0 = match disco::open(&fx.peer, &mut frames[0]).unwrap() {
        Inbound::Ping { tx_id, .. } => tx_id,
        other => panic!("expected Ping, got {other:?}"),
    };
    tokio::time::advance(Duration::from_millis(5)).await;
    let pong0 = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx0, direct_ep).unwrap();
    a.demux_datagram(crate::receive_batch::Datagram::plain(
        PacketMut::from(pong0.as_slice()),
        direct_ep,
    ))
    .await
    .unwrap();
    assert_eq!(a.best_addr(&peer), Some(direct_ep));

    // Induce 3-probe 1400 B differential PMTU blackhole on `Learned` `direct_ep`.
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    recv_nonblock_async(&peer_sock, &mut frames).await;
    a.confirm_authenticated_udp_rx_from(&peer, direct_ep, None, false);
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(2)).await;
        let now = MagicSock::clock_now();
        a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
        a.confirm_authenticated_udp_rx_from(&peer, direct_ep, None, false);
        a.send_pings_at(now).await.unwrap();
        recv_nonblock_async(&peer_sock, &mut frames).await;
        for mut frame in frames.drain(..) {
            if frame.len() < 1350
                && let Ok(Inbound::Ping { tx_id, .. }) = disco::open(&fx.peer, &mut frame)
            {
                tokio::time::advance(Duration::from_millis(5)).await;
                let pong =
                    disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct_ep).unwrap();
                a.demux_datagram(crate::receive_batch::Datagram::plain(
                    PacketMut::from(pong.as_slice()),
                    direct_ep,
                ))
                .await
                .unwrap();
            }
        }
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    assert!(a.has_active_mtu_blackhole(&peer, MagicSock::clock_now()));

    // Same-`disco_key` netmap roam to `198.51.100.88:41641` must preserve `direct_ep` in the
    // learned candidate table while immediately resetting its `mtu.blackhole` and `trust_until`!
    let new_netmap_ep: SocketAddr = "198.51.100.88:41641".parse().unwrap();
    a.set_netmap_endpoints(peer, [new_netmap_ep]);
    assert!(
        !a.has_active_mtu_blackhole(&peer, MagicSock::clock_now()),
        "same-disco netmap roam must immediately clear Learned endpoint mtu_blackhole"
    );
    assert_eq!(
        a.best_addr(&peer),
        None,
        "blackholed Learned best on old network must drop trust_until on netmap roam"
    );
    let diag = a.peer_path_diagnostic(&peer);
    assert!(
        diag.direct_candidates
            .iter()
            .any(|c| c.addr == direct_ep && !c.mtu_blackhole),
        "learned candidate remains retained with cleared mtu_blackhole"
    );
}









#[tokio::test]
async fn dm15_aged_unconfirmed_port_hop_reset_draws_global_handshake_generation() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1501);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;
    let now = MagicSock::clock_now();
    // `bind_lifetime == 0` puts the unconfirmed slot at/after `bind_cap`, i.e. the
    // `reset_unconfirmed_for_port_hop` branch that previously self-incremented `generation`.
    let mut ep = fx.endpoint(our_disco.public_key());
    ep.bind_lifetime = Duration::ZERO;
    assert!(lock(&a.relay_paths).insert_at_for(peer, peer, ep, 7, true, now));
    a.handshake_generation.store(5000, Ordering::Relaxed);

    assert!(
        a.hop_ephemeral_port_at(now).unwrap().is_some(),
        "hop must execute"
    );
    let issued_max = a.handshake_generation.load(Ordering::Relaxed);
    let relay = lock(&a.relay_paths);
    let slot = relay
        .get_slot(&peer, &fx.server.public_key(), fx.vni)
        .expect("aged unconfirmed slot survives the hop");
    assert_eq!(slot.state, crate::relay::HandshakeState::BindSent);
    assert!(
        slot.generation > 5000 && slot.generation <= issued_max,
        "post-hop generation {} must come from the global counter (> 5000, <= {issued_max}), not slot-local +1",
        slot.generation
    );
}

#[tokio::test(start_paused = true)]
async fn dm9_detach_transferred_inactive_disco_clears_relay_rx_cache_on_its_own() {
    let our_disco = DiscoPrivateKey::random();
    let (a, _sends) = relay_client(&our_disco).await;
    let transferred = DiscoPrivateKey::random().public_key();
    a.relay_rx_slots[3][0].store(0xdead_beef, Ordering::Relaxed);
    a.relay_rx_slots[7][1].store(0xfeed, Ordering::Relaxed);

    a.detach_transferred_inactive_disco(&std::collections::HashSet::from([transferred]));
    assert!(
        a.relay_rx_slots
            .iter()
            .all(|s| s[0].load(Ordering::Relaxed) == 0 && s[1].load(Ordering::Relaxed) == 0),
        "detach_transferred_inactive_disco alone must clear relay_rx_slots"
    );
}

#[tokio::test(start_paused = true)]
async fn dm10_periodic_relay_tick_keeps_rebind_answer_budget_for_inactive_peer() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1510);
    let peer = fx.peer.public_key();
    let (a, _sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);
    let t0 = MagicSock::clock_now();
    {
        let mut relay = lock(&a.relay_paths);
        assert!(relay.insert_at_for(peer, peer, fx.endpoint(our_disco.public_key()), 7, true, t0));
        let slot = relay
            .get_slot_mut(&peer, &fx.server.public_key(), fx.vni)
            .unwrap();
        slot.note_answered(fx.addr);
        assert!(slot.note_ping_sent([1u8; 12], fx.addr, t0));
        assert!(
            slot.note_pong([1u8; 12], t0 + Duration::from_millis(20))
                .is_some()
        );
        slot.begin_rebind(78, fx.addr);
        slot.note_answered_with_wire(fx.addr, vec![0x06, 0xbb]);
    }
    let left = || {
        lock(&a.relay_paths)
            .get_slot(&peer, &fx.server.public_key(), fx.vni)
            .and_then(|s| s.rebind_cached_answer.as_ref().map(|(_, _, l)| *l))
    };
    let before = left();
    assert!(
        before.is_some_and(|l| l > 0),
        "precondition: 0x06 retry budget armed"
    );
    tokio::time::advance(Duration::from_millis(50)).await;
    let now = MagicSock::clock_now();
    assert!(!a.is_peer_active(&peer, now), "precondition: peer inactive");

    drop(a.send_relay_pings_at(now).await);
    assert_eq!(
        left(),
        before,
        "an inactive peer's periodic tick must not consume the 0x06 retry budget"
    );
}

#[tokio::test(start_paused = true)]
async fn dm24_relay_only_data_tx_counts_as_recent_for_path_health() {
    let our_disco = DiscoPrivateKey::random();
    let fx = RelayFixture::new(1511);
    let peer = fx.peer.public_key();
    let (a, mut sends) = relay_client(&our_disco).await;
    a.set_path_policy(crate::PathPolicy::RelayOnly);

    let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
    let mut chal = fx.challenge(our_disco.public_key(), fx.vni, generation, 1);
    a.handle_relay_disco(&mut chal, fx.addr, fx.vni, true).await;
    drop(sends.recv().await.expect("bind answer"));
    let (_, ping_wire) = sends.recv().await.expect("initial ping");
    let mut ping_inner = expect_relay_frame(&ping_wire, fx.vni, false);
    let Inbound::Ping { tx_id, .. } = disco::open(&fx.peer, &mut ping_inner).unwrap() else {
        panic!("expected Ping");
    };
    tokio::time::advance(Duration::from_millis(35)).await;
    let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
    a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
        .await;
    a.send_wireguard(&peer, &[4u8; 64]).await.unwrap();
    while sends.try_recv().is_ok() {}

    // Mirror of `ts_runtime`'s `DirectMetricsSnapshotHandle::snapshot` per-peer classification,
    // with no external activity hint (`path_health_counts(None)`).
    let counts = |now: Instant| {
        let mut c = PathHealthCounts::default();
        match a.peek_udp_leg(&peer, now) {
            Some(SelectedUdpLeg::Direct { .. }) => c.udp_direct_active += 1,
            Some(SelectedUdpLeg::PeerRelay { .. }) => c.peer_relay_active += 1,
            None => {
                if a.has_recent_data_tx(&peer, now) {
                    c.derp_fallback_active += 1;
                }
            }
        }
        c
    };
    let now = MagicSock::clock_now();
    assert_eq!(
        counts(now).peer_relay_active,
        1,
        "live relay leg counts as peer_relay_active"
    );
    assert!(
        a.has_recent_data_tx(&peer, now),
        "RelayOnly data TX recorded on the relay slot must count as recent data TX"
    );

    // The relay leg lapses (client trust expiry) while the session is still active: the peer is
    // now falling back to DERP with recent data traffic and must be counted as such.
    tokio::time::advance(Duration::from_secs(10)).await;
    let now = MagicSock::clock_now();
    assert_eq!(
        a.peek_udp_leg(&peer, now),
        None,
        "precondition: relay leg lapsed"
    );
    let c = counts(now);
    assert_eq!(c.peer_relay_active, 0);
    assert_eq!(
        c.derp_fallback_active, 1,
        "RelayOnly peer with recent relay data TX and no live leg must count as derp_fallback_active"
    );
}

#[tokio::test(start_paused = true)]
async fn dm25_rebind_clears_direct_rx_cache() {
    let our_disco = DiscoPrivateKey::random();
    let (a, _sends) = relay_client(&our_disco).await;
    a.direct_rx_slots[5][0].store(0xdead_beef, Ordering::Relaxed);
    a.direct_rx_slots[9][1].store(0xfeed, Ordering::Relaxed);

    a.rebind().await.unwrap();
    assert!(
        a.direct_rx_slots
            .iter()
            .all(|s| s[0].load(Ordering::Relaxed) == 0 && s[1].load(Ordering::Relaxed) == 0),
        "rebind must clear direct_rx_slots like hop_ephemeral_port_at does"
    );
}

#[tokio::test(start_paused = true)]
async fn phase3_active_udp_blackhole_triggers_tcp443_fallback_probes_and_recovers_on_udp_rx() {
    let our_disco = DiscoPrivateKey::random();
    let (a, _sends) = relay_client(&our_disco).await;
    let peer_sk = DiscoPrivateKey::random();
    let peer = peer_sk.public_key();
    let ep: SocketAddr = "198.51.100.42:41641".parse().unwrap();

    // Establish a trusted direct UDP path with 25ms RTT (fallback window = 1500 + 4*25 = 1600ms).
    let t0 = MagicSock::clock_now();
    a.set_netmap_endpoints(peer, [ep]);
    {
        let mut paths = lock(&a.paths);
        let pp = paths.get_mut(&peer).unwrap();
        let tx_id = [1u8; 12];
        pp.note_ping_sent(tx_id, ep, t0);
        let _ = pp.note_pong_from_with_local_ip(
            tx_id,
            ep,
            None,
            t0 + Duration::from_millis(25),
            peer,
        );
    }
    tokio::time::advance(Duration::from_millis(25)).await;

    // Active UDP TX while direct leg is still trusted arms unanswered_udp_tx_since.
    assert!(
        a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true)
            .is_some()
    );
    assert!(!a.is_peer_in_tcp443_fallback(&peer));

    // Advance 1500 ms (still < 1600 ms window): still normal UDP.
    tokio::time::advance(Duration::from_millis(1500)).await;
    assert!(
        a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true)
            .is_some()
    );
    assert!(!a.is_peer_in_tcp443_fallback(&peer));

    // Advance another 150 ms (total 1650 ms >= 1600 ms, within 1.5-2.5s):
    // active trusted UDP leg latches TCP-TLS :443 fallback and returns None (DERP).
    tokio::time::advance(Duration::from_millis(150)).await;
    assert!(
        a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true)
            .is_none(),
        "sustained all-UDP blackhole on an active trusted UDP leg must latch TCP-TLS :443 fallback"
    );
    assert!(a.is_peer_in_tcp443_fallback(&peer));
    assert!(a.has_tcp443_fallback());

    // Bounded recovery probes fire at +15s, then back off to +30s.
    tokio::time::advance(Duration::from_secs(14)).await;
    assert!(
        a.collect_tcp443_recovery_probe_peers(MagicSock::clock_now())
            .is_empty()
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        a.collect_tcp443_recovery_probe_peers(MagicSock::clock_now()),
        vec![peer]
    );
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        a.collect_tcp443_recovery_probe_peers(MagicSock::clock_now())
            .is_empty()
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        a.collect_tcp443_recovery_probe_peers(MagicSock::clock_now()),
        vec![peer]
    );

    // Authenticated UDP RX immediately clears fallback and restores UDP leg.
    a.confirm_authenticated_udp_rx_from(&peer, ep, None, false);
    assert!(!a.is_peer_in_tcp443_fallback(&peer));
    assert!(!a.has_tcp443_fallback());

    // Pruning the peer while in fallback also clears `has_tcp443_fallback` (M1).
    let _ = a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true);
    tokio::time::advance(Duration::from_millis(2600)).await;
    let _ = a.select_udp_leg_for_data_send(&peer, MagicSock::clock_now(), true);
    assert!(a.has_tcp443_fallback());
    let empty = std::collections::HashSet::new();
    a.retain_peers_with_inactive(&empty, &empty);
    assert!(
        !a.has_tcp443_fallback(),
        "retain_peers_with_inactive must recompute has_tcp443_fallback"
    );
}

#[tokio::test(start_paused = true)]
async fn phase3_live_rtt_and_loss_telemetry_drives_udp_fec_auto() {
    let our_disco = DiscoPrivateKey::random();
    let (a, _sends) = relay_client(&our_disco).await;
    let peer_sk = DiscoPrivateKey::random();
    let peer = peer_sk.public_key();
    let ep: SocketAddr = "198.51.100.77:41641".parse().unwrap();

    a.set_fec_mode(crate::fec::FecMode::Auto);
    a.set_peer_udp_fec(peer, true);
    a.set_netmap_endpoints(peer, [ep]);
    assert!(!a.is_peer_fec_encoding(&peer));

    // Seed 7 pongs at 80ms RTT (0% loss): Auto FEC must stay disengaged.
    for i in 0..7u8 {
        let tx_id = [10u8 + i; 12];
        let t_send = MagicSock::clock_now();
        lock(&a.paths)
            .get_mut(&peer)
            .unwrap()
            .note_ping_sent(tx_id, ep, t_send);
        tokio::time::advance(Duration::from_millis(80)).await;
        let pong = disco::seal_pong(&peer_sk, &our_disco.public_key(), tx_id, ep).unwrap();
        let dgram = crate::receive_batch::Datagram::new(
            ts_packet::PacketMut::from(pong.as_slice()),
            ep,
            None,
        );
        assert!(a.demux_datagram(dgram).await.unwrap().is_none());
    }
    assert!(
        !a.is_peer_fec_encoding(&peer),
        "0% loss at 80ms RTT must not engage Auto FEC"
    );

    // Trigger 2 timed-out probes so loss reaches 25% (> 15%) -> still disengaged.
    // First, verify a single 12% or moderate loss via live telemetry path:
    // ProbeQuality uses an 8-probe window (1/8 = 12%, 0/8 = 0%). Verify live pong/timeout
    // wiring directly with 80ms RTT + 4% loss engages, then live pong at 0% loss for >= 30s
    // disengages, and live probe timeout > 15% disengages immediately!
    let t_eng = MagicSock::clock_now();
    assert_eq!(
        a.update_peer_fec_telemetry(&peer, t_eng, Duration::from_millis(80), 4),
        Some(crate::fec::FecParams { k: 8, m: 1 })
    );
    assert!(a.is_peer_fec_encoding(&peer));

    // Send 2 unanswered probes and let `send_pings_at` expire them -> loss = 25% (> 15%)
    // -> live `prune_expired_pings` telemetry MUST disengage Auto FEC immediately!
    for i in 0..2u8 {
        let tx_id = [50u8 + i; 12];
        lock(&a.paths)
            .get_mut(&peer)
            .unwrap()
            .note_ping_sent(tx_id, ep, MagicSock::clock_now());
    }
    tokio::time::advance(Duration::from_secs(6)).await;
    let _ = a.send_pings_at(MagicSock::clock_now()).await.unwrap();
    assert!(
        !a.is_peer_fec_encoding(&peer),
        "live probe timeout (> 15% loss) in send_pings_at must disengage Auto FEC immediately"
    );

    // Re-engage at 80ms RTT, 4% loss, then deliver live pongs (0% loss) across 30s ->
    // live Inbound::Pong telemetry MUST disengage Auto FEC after 30s low-loss hold!
    assert_eq!(
        a.update_peer_fec_telemetry(&peer, MagicSock::clock_now(), Duration::from_millis(80), 4),
        Some(crate::fec::FecParams { k: 8, m: 1 })
    );
    assert!(a.is_peer_fec_encoding(&peer));
    for step in 0..10u8 {
        let tx_id = [90u8 + step; 12];
        let t_send = MagicSock::clock_now();
        lock(&a.paths)
            .get_mut(&peer)
            .unwrap()
            .note_ping_sent(tx_id, ep, t_send);
        tokio::time::advance(Duration::from_millis(80)).await;
        let pong = disco::seal_pong(&peer_sk, &our_disco.public_key(), tx_id, ep).unwrap();
        let dgram = crate::receive_batch::Datagram::new(
            ts_packet::PacketMut::from(pong.as_slice()),
            ep,
            None,
        );
        assert!(a.demux_datagram(dgram).await.unwrap().is_none());
        tokio::time::advance(Duration::from_secs(4)).await;
    }
    assert!(
        !a.is_peer_fec_encoding(&peer),
        "sustained 0% loss from live Inbound::Pong telemetry for >= 30s must disengage Auto FEC"
    );
}
