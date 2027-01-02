    use super::*;

    fn make_payload(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_mul(31).wrapping_add((i % 251) as u8))
            .collect()
    }

    #[test]
    fn gf256_systematic_fec_recovers_single_and_double_erasures_across_variable_lengths() {
        // 1) m = 1 (k = 4, m = 1): variable-length packets, drop each single data shard in turn.
        let lengths_k4 = [60usize, 1400, 128, 513];
        let packets_k4: Vec<Vec<u8>> = lengths_k4
            .iter()
            .enumerate()
            .map(|(i, &len)| make_payload((i + 1) as u8, len))
            .collect();

        for drop_idx in 0..4usize {
            let mut enc = FecEncoder::new(4, 1).expect("valid 4+1 encoder");
            let mut wire: Vec<Vec<u8>> = Vec::new();
            let parity_before = fec_parity_tx_total();
            for pkt in &packets_k4 {
                enc.encode(pkt, |frame| wire.push(frame.to_vec()))
                    .expect("encode succeeds");
            }
            assert_eq!(wire.len(), 5, "4 data + 1 parity shard");
            assert!(fec_parity_tx_total() > parity_before);

            let mut dec = FecDecoder::new();
            let rec_before = fec_recovered_packets_total();
            let mut recovered: Vec<(u8, Vec<u8>, bool)> = Vec::new();
            for (idx, frame) in wire.iter().enumerate() {
                if idx == drop_idx {
                    continue;
                }
                dec.decode(frame, |meta, payload| {
                    recovered.push((meta.shard_idx, payload.to_vec(), meta.recovered));
                })
                .expect("decode succeeds");
            }

            assert_eq!(recovered.len(), 4);
            assert!(fec_recovered_packets_total() > rec_before);
            let rec_entry = recovered
                .iter()
                .find(|(idx, _, is_rec)| *idx == drop_idx as u8 && *is_rec)
                .expect("dropped shard must be recovered");
            assert_eq!(
                rec_entry.1, packets_k4[drop_idx],
                "recovered shard {drop_idx} must match exact original bytes and length"
            );
        }

        // 2) m = 2 (k = 6, m = 2): variable-length packets including edge sizes (1B and 1500B),
        //    drop every pair (a, b) of data shards simultaneously.
        let lengths_k6 = [1usize, 64, 1500, 333, 999, 17];
        let packets_k6: Vec<Vec<u8>> = lengths_k6
            .iter()
            .enumerate()
            .map(|(i, &len)| make_payload((i + 11) as u8, len))
            .collect();

        let mut enc = FecEncoder::new(6, 2).expect("valid 6+2 encoder");
        let mut wire: Vec<Vec<u8>> = Vec::new();
        for pkt in &packets_k6 {
            enc.encode(pkt, |frame| wire.push(frame.to_vec()))
                .expect("encode succeeds");
        }
        assert_eq!(wire.len(), 8, "6 data + 2 parity shards");

        for a in 0..6usize {
            for b in (a + 1)..6usize {
                let mut dec = FecDecoder::new();
                let rec_before = fec_recovered_packets_total();
                let mut got = vec![None; 6];
                let mut rec_count = 0usize;
                for (idx, frame) in wire.iter().enumerate() {
                    if idx == a || idx == b {
                        continue;
                    }
                    dec.decode(frame, |meta, payload| {
                        got[meta.shard_idx as usize] = Some(payload.to_vec());
                        if meta.recovered {
                            rec_count += 1;
                        }
                    })
                    .expect("decode succeeds");
                }
                assert_eq!(rec_count, 2);
                assert!(fec_recovered_packets_total() >= rec_before + 2);
                assert_eq!(got[a].as_deref(), Some(packets_k6[a].as_slice()));
                assert_eq!(got[b].as_deref(), Some(packets_k6[b].as_slice()));
            }
        }

        // 3) m = 2 with parity 0 lost and 1 data shard lost -> recovers using parity 1 alone.
        let mut dec = FecDecoder::new();
        let mut got = vec![None; 6];
        for (idx, frame) in wire.iter().enumerate() {
            if idx == 2 || idx == 6 {
                // Drop data shard 2 and parity 0 (idx 6); keep parity 1 (idx 7).
                continue;
            }
            dec.decode(frame, |meta, payload| {
                got[meta.shard_idx as usize] = Some(payload.to_vec());
            })
            .expect("decode succeeds");
        }
        assert_eq!(got[2].as_deref(), Some(packets_k6[2].as_slice()));
    }

    #[test]
    fn fec_decoder_rejects_malformed_and_oversized_headers_without_panic() {
        let mut dec = FecDecoder::new();
        let mut emitted = 0usize;

        let bad_frames: Vec<Vec<u8>> = vec![
            // Empty / truncated header
            vec![],
            vec![0x4B],
            vec![0x4B, 0x46, 0, 1, 0, 0x41, 0],
            // Wrong magic
            vec![0x00, 0x00, 0, 1, 0, 0x41, 0, 4, 1, 2, 3, 4],
            // k == 0
            vec![0x4B, 0x46, 0, 1, 0, 0x01, 0, 4, 1, 2, 3, 4],
            // k == 1 (< MIN_FEC_K)
            vec![0x4B, 0x46, 0, 1, 0, 0x11, 0, 4, 1, 2, 3, 4],
            // k == 9 (> MAX_FEC_K)
            vec![0x4B, 0x46, 0, 1, 0, 0x91, 0, 4, 1, 2, 3, 4],
            // m == 0
            vec![0x4B, 0x46, 0, 1, 0, 0x40, 0, 4, 1, 2, 3, 4],
            // m == 3 (> MAX_FEC_M)
            vec![0x4B, 0x46, 0, 1, 0, 0x43, 0, 4, 1, 2, 3, 4],
            // shard_idx >= k + m (k=4, m=1 -> valid 0..5, idx=5 invalid)
            vec![0x4B, 0x46, 0, 1, 5, 0x41, 0, 4, 1, 2, 3, 4],
            // orig_len == 0
            vec![0x4B, 0x46, 0, 1, 0, 0x41, 0, 0],
            // orig_len == 1501 (> MAX_FEC_SHARD_LEN)
            {
                let mut v = vec![0x4B, 0x46, 0, 1, 0, 0x41, 0x05, 0xDD];
                v.resize(FEC_HEADER_LEN + 1501, 0xAA);
                v
            },
            // Truncated data payload (claims orig_len=10, only 3 bytes follow)
            vec![0x4B, 0x46, 0, 1, 0, 0x41, 0, 10, 1, 2, 3],
            // Truncated parity payload (claims orig_len=10 -> needs 12 bytes, only 10 follow)
            vec![0x4B, 0x46, 0, 1, 4, 0x41, 0, 10, 0, 10, 1, 2, 3, 4, 5, 6, 7, 8],
        ];

        for bad in &bad_frames {
            assert!(FecHeader::parse(bad).is_none(), "expected None for {bad:?}");
            assert!(
                dec.decode(bad, |_, _| emitted += 1).is_err(),
                "expected Err for {bad:?}"
            );
        }
        assert_eq!(emitted, 0);

        // Conflicting (k, m) for an already-active block_id is rejected cleanly.
        let valid_k4 = vec![0x4B, 0x46, 0, 7, 0, 0x41, 0, 4, 1, 2, 3, 4];
        let conflict_k8 = vec![0x4B, 0x46, 0, 7, 1, 0x81, 0, 4, 5, 6, 7, 8];
        assert!(dec.decode(&valid_k4, |_, _| emitted += 1).is_ok());
        assert_eq!(emitted, 1);
        assert_eq!(
            dec.decode(&conflict_k8, |_, _| emitted += 1),
            Err(FecError::ConflictingBlockParams)
        );
        // Duplicate shard is idempotent (no double delivery).
        assert!(dec.decode(&valid_k4, |_, _| emitted += 1).is_ok());
        assert_eq!(emitted, 1);

        // Encoder also rejects invalid params and invalid payload lengths.
        assert_eq!(FecEncoder::new(1, 1).err(), Some(FecError::InvalidParams));
        assert_eq!(FecEncoder::new(9, 1).err(), Some(FecError::InvalidParams));
        assert_eq!(FecEncoder::new(4, 0).err(), Some(FecError::InvalidParams));
        assert_eq!(FecEncoder::new(4, 3).err(), Some(FecError::InvalidParams));
        let mut enc = FecEncoder::new(4, 1).expect("valid");
        assert_eq!(enc.encode(&[], |_| {}), Err(FecError::InvalidPayloadLen));
        assert_eq!(
            enc.encode(&vec![0u8; MAX_FEC_SHARD_LEN + 1], |_| {}),
            Err(FecError::InvalidPayloadLen)
        );
    }

    #[test]
    fn fec_auto_controller_engages_2_to_8_pct_and_disengages_below_1_or_above_15_pct() {
        let t0 = Instant::now();

        // Off mode always stays off.
        let mut off = FecAutoController::new(FecMode::Off);
        assert_eq!(off.update(t0, Duration::from_millis(120), 5), None);

        // On mode always uses fixed 4+1.
        let mut on = FecAutoController::new(FecMode::On);
        assert_eq!(
            on.update(t0, Duration::from_millis(10), 0),
            Some(FecParams { k: 4, m: 1 })
        );

        // Auto mode:
        let mut auto = FecAutoController::new(FecMode::Auto);
        // Low RTT (< 60 ms) even with 5% loss -> must NOT engage.
        assert_eq!(auto.update(t0, Duration::from_millis(59), 5), None);
        // High RTT (>= 60 ms) with 1% loss -> must NOT engage.
        assert_eq!(auto.update(t0, Duration::from_millis(60), 1), None);
        // High RTT (>= 60 ms) with 9% loss (> 8%) while inactive -> must NOT engage.
        assert_eq!(auto.update(t0, Duration::from_millis(60), 9), None);
        // High RTT (>= 60 ms) with 2%..=4% loss -> engages 8+1.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(1), Duration::from_millis(60), 3),
            Some(FecParams { k: 8, m: 1 })
        );
        // Loss rises to 5%..=8% -> adapts to 4+1.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(2), Duration::from_millis(80), 6),
            Some(FecParams { k: 4, m: 1 })
        );
        // Severe congestion (> 15% loss) -> disengages IMMEDIATELY.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(3), Duration::from_millis(80), 16),
            None
        );
        // Re-engage at 4% loss.
        assert_eq!(
            auto.update(t0 + Duration::from_secs(4), Duration::from_millis(90), 4),
            Some(FecParams { k: 8, m: 1 })
        );
        // Drop below 1% loss (0%): stays active for < 30s, then disengages at >= 30s.
        let t_low = t0 + Duration::from_secs(10);
        assert_eq!(
            auto.update(t_low, Duration::from_millis(90), 0),
            Some(FecParams { k: 8, m: 1 })
        );
        assert_eq!(
            auto.update(t_low + Duration::from_secs(29), Duration::from_millis(90), 0),
            Some(FecParams { k: 8, m: 1 })
        );
        assert_eq!(
            auto.update(t_low + Duration::from_secs(30), Duration::from_millis(90), 0),
            None
        );
    }

    #[test]
    fn fec_mode_parse_display_and_encoder_reconfigure_at_block_boundary() {
        for mode in [FecMode::Off, FecMode::Auto, FecMode::On] {
            assert_eq!(FecMode::from_str(mode.as_str()), Ok(mode));
            assert_eq!(FecMode::from_u8(mode.to_u8()), mode);
            assert_eq!(mode.to_string(), mode.as_str());
        }
        assert!(FecMode::from_str("bogus").is_err());

        // Reconfiguring mid-block completes the active 4+1 block, then switches to 2+1 cleanly.
        let mut enc = FecEncoder::new(4, 1).expect("valid");
        let mut frames = Vec::new();
        enc.encode(b"a", |f| frames.push(f.to_vec())).expect("ok");
        enc.reconfigure(2, 1).expect("valid reconfigure");
        assert_eq!(enc.params(), FecParams { k: 4, m: 1 });
        for p in [b"bb".as_slice(), b"ccc", b"dddd"] {
            enc.encode(p, |f| frames.push(f.to_vec())).expect("ok");
        }
        assert_eq!(frames.len(), 5, "first block completed as 4+1");
        assert_eq!(enc.params(), FecParams { k: 2, m: 1 });

        frames.clear();
        enc.encode(b"e", |f| frames.push(f.to_vec())).expect("ok");
        enc.encode(b"ff", |f| frames.push(f.to_vec())).expect("ok");
        assert_eq!(frames.len(), 3, "second block emitted as 2+1");
    }

    #[tokio::test]
    async fn magicsock_fec_v0912_peer_never_receives_fec_frames() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));

        // Raw UDP receiver acting as a v0.9.12 peer (no CAP_UDP_FEC).
        let raw_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_b_addr = raw_b.local_addr().unwrap();

        // Enable FecMode::On locally, but do NOT mark pub_b as CAP_UDP_FEC capable!
        sock_a.set_fec_mode(FecMode::On);
        assert_eq!(sock_a.fec_mode(), FecMode::On);
        assert_eq!(sock_a.fec_peers_capable(), 0);

        sock_a.set_netmap_endpoints(pub_b, [raw_b_addr]);
        // Confirm direct path to raw_b by answering Disco Ping with a valid Disco Pong.
        sock_a.note_peer_activity(&pub_b, Instant::now());
        assert!(sock_a.send_pings().await.unwrap() >= 1);
        let mut ping_buf = [0u8; 2048];
        let (n, from_a) =
            tokio::time::timeout(Duration::from_secs(2), raw_b.recv_from(&mut ping_buf))
                .await
                .unwrap()
                .unwrap();
        let crate::Inbound::Ping { tx_id, .. } =
            crate::open(&disco_b, &mut ping_buf[..n]).expect("valid disco ping")
        else {
            panic!("expected disco ping");
        };
        let pong = crate::seal_pong(&disco_b, &pub_a, tx_id, from_a).unwrap();
        raw_b.send_to(&pong, from_a).await.unwrap();
        drop(tokio::time::timeout(Duration::from_millis(150), sock_a.recv_data()).await);
        assert_eq!(sock_a.best_addr(&pub_b), Some(raw_b_addr));

        // Send a WireGuard Type 4 packet; raw_b MUST see plain WG (no FEC_MAGIC prefix).
        let mut wg_pkt = vec![0u8; 96];
        wg_pkt[0] = 4;
        wg_pkt[16..32].fill(0x5A);
        sock_a.send_wireguard(&pub_b, &wg_pkt).await.unwrap();

        let mut rx_buf = [0u8; 2048];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), raw_b.recv_from(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            !looks_like_fec(&rx_buf[..rn]),
            "v0.9.12 peer without CAP_UDP_FEC must NEVER receive FEC-framed packets"
        );
        assert_eq!(&rx_buf[..rn], wg_pkt.as_slice());

        // Lifecycle hygiene: set_peer_udp_fec + retain_peers_with_inactive prunes stale peers.
        sock_a.set_peer_udp_fec(pub_b, true);
        assert_eq!(sock_a.fec_peers_capable(), 1);
        let empty = std::collections::HashSet::new();
        sock_a.retain_peers_with_inactive(&empty, &empty);
        assert_eq!(sock_a.fec_peers_capable(), 0);
    }

    async fn run_magicsock_fec_recovery_scenario(with_header_mask: bool) {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));

        let sock_b = Arc::new(
            crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
                .await
                .unwrap()
                .with_binding_verifier(allow_bind)
                .with_member_verifier(allow_mem),
        );

        // Loss-injecting UDP proxy between sock_a and sock_b so we can deterministically drop
        // FEC data shard #1 while passing Disco pings/pongs and all other shards transparently.
        let proxy = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy.local_addr().unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        if with_header_mask {
            sock_a.set_local_header_mask(true);
            sock_a.set_peer_header_mask(pub_b, true);
            sock_b.set_local_header_mask(true);
            sock_b.set_peer_header_mask(pub_a, true);
        }

        // Negotiate CAP_UDP_FEC: A enables FecMode::On; B enables FecMode::Auto (RX enabled).
        sock_a.set_fec_mode(FecMode::On);
        sock_b.set_fec_mode(FecMode::Auto);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_b.set_peer_udp_fec(pub_a, true);

        sock_a.set_netmap_endpoints(pub_b, [proxy_addr]);
        sock_b.set_netmap_endpoints(pub_a, [proxy_addr]);

        let proxy_c = Arc::clone(&proxy);
        let data_phase = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let data_phase_c = Arc::clone(&data_phase);
        let dropped_shard = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped_c = Arc::clone(&dropped_shard);
        let saw_cleartext_kf = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_kf_c = Arc::clone(&saw_cleartext_kf);
        let proxy_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut data_idx = 0usize;
            while let Ok((n, src)) = proxy_c.recv_from(&mut buf).await {
                if src == addr_a {
                    if data_phase_c.load(Ordering::SeqCst) {
                        if looks_like_fec(&buf[..n]) {
                            saw_kf_c.store(true, Ordering::SeqCst);
                        }
                        let cur = data_idx;
                        data_idx += 1;
                        // Drop FEC data shard #1 of block 0 exactly once.
                        if cur == 1 && !dropped_c.swap(true, Ordering::SeqCst) {
                            continue;
                        }
                    }
                    drop(proxy_c.send_to(&buf[..n], addr_b).await);
                } else if src == addr_b {
                    drop(proxy_c.send_to(&buf[..n], addr_a).await);
                }
            }
        });

        // Confirm direct path through proxy via Disco Ping/Pong.
        sock_a.note_peer_activity(&pub_b, Instant::now());
        assert!(sock_a.send_pings().await.unwrap() >= 1);
        let sb_c = Arc::clone(&sock_b);
        let b_ping = tokio::spawn(async move {
            drop(tokio::time::timeout(Duration::from_millis(200), sb_c.recv_data()).await);
        });
        drop(tokio::time::timeout(Duration::from_millis(200), sock_a.recv_data()).await);
        drop(b_ping.await);
        assert_eq!(sock_a.best_addr(&pub_b), Some(proxy_addr));
        data_phase.store(true, Ordering::SeqCst);

        // Send a 4-packet WG block (k=4, m=1): proxy drops shard #1, parity shard #4 recovers it!
        let mut expected = Vec::new();
        for idx in 0..4u8 {
            let mut pkt = vec![0u8; 64 + usize::from(idx) * 16];
            pkt[0] = 4; // WG Type 4 Data
            pkt[16..32].fill(0xA0 + idx);
            for (j, b) in pkt[32..].iter_mut().enumerate() {
                *b = idx.wrapping_mul(29).wrapping_add((j & 0xFF) as u8);
            }
            expected.push(pkt);
        }

        let before_recovered = fec_recovered_packets_total();
        for pkt in &expected {
            sock_a.send_wireguard(&pub_b, pkt).await.unwrap();
        }

        let mut received = Vec::new();
        for _ in 0..4 {
            let got = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_data())
                .await
                .expect("timed out waiting for FEC-decoded WG packet")
                .unwrap()
                .unwrap();
            assert_eq!(got.from_disco, pub_a);
            received.push(got.data.as_ref().to_vec());
        }

        proxy_task.abort();
        assert!(
            dropped_shard.load(Ordering::SeqCst),
            "proxy must have intercepted and dropped FEC shard #1"
        );
        if with_header_mask {
            assert!(
                !saw_cleartext_kf.load(Ordering::SeqCst),
                "masked FEC wire frames must NEVER start with cleartext 0x4B, 0x46 ('KF')"
            );
        } else {
            assert!(
                saw_cleartext_kf.load(Ordering::SeqCst),
                "unmasked FEC wire frames start with 'KF'"
            );
        }
        assert_eq!(
            received, expected,
            "all 4 WG packets must arrive in exact order with shard #1 recovered (mask={with_header_mask})"
        );
        assert!(
            fec_recovered_packets_total() > before_recovered,
            "fec_recovered_packets_total must increment on recovery"
        );
    }

    #[tokio::test]
    async fn magicsock_fec_negotiated_recovers_dropped_wg_packet_plain_and_masked() {
        run_magicsock_fec_recovery_scenario(false).await;
        run_magicsock_fec_recovery_scenario(true).await;
    }

    #[tokio::test]
    async fn magicsock_fec_batch_recv_and_auto_mode_telemetry() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));

        let sock_b = Arc::new(
            crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
                .await
                .unwrap()
                .with_binding_verifier(allow_bind)
                .with_member_verifier(allow_mem),
        );

        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        sock_a.set_local_header_mask(true);
        sock_a.set_peer_header_mask(pub_b, true);
        sock_b.set_local_header_mask(true);
        sock_b.set_peer_header_mask(pub_a, true);

        sock_a.set_fec_mode(FecMode::Auto);
        sock_b.set_fec_mode(FecMode::Auto);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_b.set_peer_udp_fec(pub_a, true);

        // Auto mode stays disengaged at low RTT, then engages 4+1 at 80ms RTT & 6% loss.
        let now = Instant::now();
        assert_eq!(
            sock_a.update_peer_fec_telemetry(&pub_b, now, Duration::from_millis(20), 6),
            None
        );
        assert_eq!(
            sock_a.update_peer_fec_telemetry(&pub_b, now, Duration::from_millis(80), 6),
            Some(FecParams { k: 4, m: 1 })
        );

        sock_a.set_netmap_endpoints(pub_b, [addr_b]);
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);
        sock_a.note_peer_activity(&pub_b, Instant::now());
        assert!(sock_a.send_pings().await.unwrap() >= 1);
        let sb_c = Arc::clone(&sock_b);
        let b_ping = tokio::spawn(async move {
            drop(tokio::time::timeout(Duration::from_millis(200), sb_c.recv_data()).await);
        });
        drop(tokio::time::timeout(Duration::from_millis(200), sock_a.recv_data()).await);
        drop(b_ping.await);
        assert_eq!(sock_a.best_addr(&pub_b), Some(addr_b));

        // Send a batch of 4 WG packets via send_wireguard_batch and receive via recv_data_batch_into.
        let mut expected = Vec::new();
        for idx in 0..4u8 {
            let mut pkt = vec![0u8; 80];
            pkt[0] = 4;
            pkt[16..32].fill(0xB0 + idx);
            expected.push(pkt);
        }
        sock_a.send_wireguard_batch(&pub_b, &expected).await.unwrap();

        let mut received = Vec::new();
        let mut batch = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while received.len() < 4 && Instant::now() < deadline {
            tokio::time::timeout(
                Duration::from_millis(500),
                sock_b.recv_data_batch_into(&mut batch),
            )
            .await
            .expect("batch recv timeout")
            .unwrap();
            for item in batch.drain(..) {
                assert_eq!(item.from_disco, pub_a);
                received.push(item.data.as_ref().to_vec());
            }
        }
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn fec_spoofed_kf_rejected_before_alloc_and_off_mode_drops_buffers() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_b = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));
        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(allow_bind)
            .with_member_verifier(allow_mem);

        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);
        sock_b.set_peer_udp_fec(pub_a, true);

        // Build a forged "KF" envelope with an invalid 8-byte HMAC tag.
        let mut forged = vec![0x4B, 0x46, 0, 1, 0, 0x41, 0, 32];
        forged.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
        forged.extend_from_slice(&[0x55; 32]);

        // 1) Under FecMode::Off, inbound "KF" allocates 0 decoder/reorder buffers.
        let dgram = crate::receive_batch::Datagram::new(
            ts_packet::PacketMut::from(forged.as_slice()),
            addr_a,
            None,
        );
        let got = sock_b.demux_datagram(dgram).await.unwrap().unwrap();
        assert_eq!(got.data.as_ref(), forged.as_slice());
        assert!(
            !sock_b.peer_fec_has_allocated_buffers(&pub_a),
            "FecMode::Off must allocate 0 decoder/reorder buffers"
        );

        // 2) Under FecMode::On, spoofed "KF" with wrong tag is rejected BEFORE allocating
        //    FecDecoder/JitterReorderBuffer and falls through untouched.
        sock_b.set_fec_mode(FecMode::On);
        let dgram2 = crate::receive_batch::Datagram::new(
            ts_packet::PacketMut::from(forged.as_slice()),
            addr_a,
            None,
        );
        let got2 = sock_b.demux_datagram(dgram2).await.unwrap().unwrap();
        assert_eq!(got2.data.as_ref(), forged.as_slice());
        assert!(
            !sock_b.peer_fec_has_allocated_buffers(&pub_a),
            "forged tag must be rejected BEFORE allocating FecDecoder/JitterReorderBuffer"
        );

        // 3) Valid authenticated FEC packet allocates decoder/reorder, and set_fec_mode(Off)
        //    immediately drops all buffers.
        sock_a.set_fec_mode(FecMode::On);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_a.set_netmap_endpoints(pub_b, [addr_b]);
        let mut wg = vec![0u8; 64];
        wg[0] = 4;
        wg[16..32].fill(0x77);
        let (mut shards, count) = sock_a.encode_peer_fec(&pub_b, &wg, None).unwrap();
        assert_eq!(count, 1);
        let valid_env = shards[0].take().unwrap();
        let dgram3 = crate::receive_batch::Datagram::new(valid_env, addr_a, None);
        let got3 = sock_b.demux_datagram(dgram3).await.unwrap().unwrap();
        assert_eq!(got3.data.as_ref(), wg.as_slice());
        assert!(sock_b.peer_fec_has_allocated_buffers(&pub_a));

        sock_b.set_fec_mode(FecMode::Off);
        assert!(
            !sock_b.peer_fec_has_allocated_buffers(&pub_a),
            "set_fec_mode(Off) must immediately drop encoder/decoder/reorder buffers"
        );
    }

    #[test]
    fn fec_seq_ring_exact_across_k_transitions() {
        let mut ring = FecSeqRing::default();
        // Block 0 has k=8 -> seq 0..=7.
        for s in 0..8u8 {
            assert_eq!(ring.map(0, s, 8), u32::from(s));
        }
        // Block 1 transitions to k=4 -> must start at exact seq 8 (NOT 4!).
        assert_eq!(ring.map(1, 0, 4), 8);
        assert_eq!(ring.map(1, 2, 4), 10);
        // Late out-of-order shard from block 0 still maps to its exact original seq 7.
        assert_eq!(ring.map(0, 7, 8), 7);
        // Block 2 transitions back to k=8 -> must start at exact seq 12 (= 8 + 4).
        assert_eq!(ring.map(2, 0, 8), 12);
        assert_eq!(ring.map(2, 3, 8), 15);
    }

    #[tokio::test]
    async fn fec_tail_out_of_order_flushes_automatically_within_12ms_without_further_rx() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        let allow_bind: crate::BindingVerifier = Arc::new(|_, _| true);
        let allow_mem: crate::MemberVerifier = Arc::new(|_| true);

        let sock_a = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a, node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::clone(&allow_bind))
            .with_member_verifier(Arc::clone(&allow_mem));
        let sock_b = crate::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b, node_b)
            .await
            .unwrap()
            .with_binding_verifier(allow_bind)
            .with_member_verifier(allow_mem);

        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        sock_a.set_fec_mode(FecMode::On);
        sock_b.set_fec_mode(FecMode::Auto);
        sock_a.set_peer_udp_fec(pub_b, true);
        sock_b.set_peer_udp_fec(pub_a, true);
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);

        // Encode 3 data shards of a 4+1 block (no parity yet). Deliver shard #0, drop shard #1,
        // deliver shard #2 over real UDP socket, then stop sending completely.
        let mut pkts = Vec::new();
        let mut env_shards = Vec::new();
        for i in 0..3u8 {
            let mut p = vec![0u8; 64];
            p[0] = 4;
            p[16..32].fill(0xC0 + i);
            let (mut shards, cnt) = sock_a.encode_peer_fec(&pub_b, &p, None).unwrap();
            assert_eq!(cnt, 1);
            env_shards.push(shards[0].take().unwrap());
            pkts.push(p);
        }

        // Send shard #0 and shard #2 (skipping shard #1) directly to sock_b's UDP port.
        let raw_tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock_b.set_netmap_endpoints(pub_a, [raw_tx.local_addr().unwrap()]);
        raw_tx.send_to(env_shards[0].as_ref(), addr_b).await.unwrap();
        raw_tx.send_to(env_shards[2].as_ref(), addr_b).await.unwrap();

        // Shard #0 arrives immediately (0 ms delay).
        let got0 = tokio::time::timeout(Duration::from_millis(200), sock_b.recv_data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got0.data.as_ref(), pkts[0].as_slice());

        // Shard #2 is held in JitterReorderBuffer waiting for missing shard #1, and MUST flush
        // automatically within <= 12 ms (+ scheduling margin) with ZERO subsequent inbound packets!
        let t_wait = Instant::now();
        let got2 = tokio::time::timeout(Duration::from_millis(150), sock_b.recv_data())
            .await
            .expect("tail out-of-order shard #2 must flush automatically on 12ms timer")
            .unwrap()
            .unwrap();
        assert_eq!(got2.data.as_ref(), pkts[2].as_slice());
        assert!(
            t_wait.elapsed() < Duration::from_millis(120),
            "flush must occur promptly after 12ms hold, took {:?}",
            t_wait.elapsed()
        );
    }

    #[test]
    fn fec_directional_auth_keys_reject_reflected_outbound_packets() {
        let priv_a = ts_keys::DiscoPrivateKey::random();
        let pub_a = priv_a.public_key();
        let priv_b = ts_keys::DiscoPrivateKey::random();
        let pub_b = priv_b.public_key();

        let keys_a = FecAuthKey::derive_directional(&priv_a, &pub_b).unwrap();
        let keys_b = FecAuthKey::derive_directional(&priv_b, &pub_a).unwrap();

        let hdr = [b'K', b'F', 0, 42, 0, (4 << 4) | 1, 0, 16];
        let payload = [0xAAu8; 16];
        let tag_from_a = keys_a.tx.compute_tag8(&hdr, &payload);

        // Peer B accepts A's outbound packet under B's RX key.
        assert!(keys_b.rx.verify_tag8(&hdr, &payload, &tag_from_a));
        // Reflecting A's own outbound packet back to A MUST be rejected by A's RX key.
        assert!(!keys_a.rx.verify_tag8(&hdr, &payload, &tag_from_a));
    }

    #[test]
    fn fec_decoder_rejects_stale_replay_and_single_packet_far_jump() {
        let mut dec = FecDecoder::new();
        let mut seen: Vec<u16> = Vec::new();
        let mk_hdr = |block_id: u16, shard_idx: u8, len: usize| FecHeader {
            block_id,
            shard_idx,
            k: 2,
            m: 1,
            orig_len: len as u16,
        };

        // Advance active window across blocks 0..12.
        for b in 0..12u16 {
            let p = b"hello";
            dec.decode_parsed(mk_hdr(b, 0, p.len()), p, |m, _| seen.push(m.block_id))
                .unwrap();
        }
        assert_eq!(seen.len(), 12);
        seen.clear();

        // Stale replay (block 0, > 8 blocks behind max_block_id=11) must be ignored.
        let p = b"stale";
        dec.decode_parsed(mk_hdr(0, 1, p.len()), p, |m, _| seen.push(m.block_id))
            .unwrap();
        assert!(seen.is_empty());

        // Single far-future jump (block 5000) must NOT evict active window or emit.
        let p = b"spoof";
        dec.decode_parsed(mk_hdr(5000, 0, p.len()), p, |m, _| seen.push(m.block_id))
            .unwrap();
        assert!(seen.is_empty());

        // Active stream continues unaffected (block 12).
        let p = b"ok";
        dec.decode_parsed(mk_hdr(12, 0, p.len()), p, |m, _| seen.push(m.block_id))
            .unwrap();
        assert_eq!(seen, vec![12]);
        seen.clear();

        // Legitimate two-block consecutive epoch jump resyncs on the second block.
        let p0 = b"r0";
        let p1 = b"r1";
        dec.decode_parsed(mk_hdr(8000, 0, p0.len()), p0, |m, _| seen.push(m.block_id))
            .unwrap();
        assert!(seen.is_empty());
        dec.decode_parsed(mk_hdr(8001, 0, p1.len()), p1, |m, _| seen.push(m.block_id))
            .unwrap();
        assert_eq!(seen, vec![8001]);
    }

    #[test]
    fn fec_peer_state_reclaims_idle_buffers_after_60s_disengage() {
        assert_eq!(FecMode::default(), FecMode::Auto);
        let priv_a = ts_keys::DiscoPrivateKey::random();
        let pub_a = priv_a.public_key();
        let priv_b = ts_keys::DiscoPrivateKey::random();
        let pub_b = priv_b.public_key();

        let keys_a = FecAuthKey::derive_directional(&priv_a, &pub_b).unwrap();
        let keys_b = FecAuthKey::derive_directional(&priv_b, &pub_a).unwrap();

        let mut st_a = FecPeerState::new(FecMode::default(), Some(keys_a));
        let mut st_b = FecPeerState::new(FecMode::default(), Some(keys_b));
        assert!(!st_a.has_allocated_buffers());
        assert!(!st_b.has_allocated_buffers());

        let t0 = Instant::now();
        // Low-RTT / zero-loss link keeps Auto completely dormant (0 buffer memory).
        assert_eq!(st_a.update_telemetry(t0, Duration::from_millis(20), 0), None);
        assert!(!st_a.has_allocated_buffers());

        // Engage Auto on lossy high-RTT link (`80 ms`, `3%` loss -> `8+1`).
        assert_eq!(
            st_a.update_telemetry(t0, Duration::from_millis(80), 3),
            Some(FecParams { k: 8, m: 1 })
        );
        let (mut shards, cnt) = st_a.encode_into_packets(b"payload-0", None).unwrap();
        assert_eq!(cnt, 1);
        assert!(st_a.has_allocated_buffers());

        let wire0 = shards[0].take().unwrap();
        let mut rx_out = Vec::new();
        assert!(
            st_b.try_decode_and_reorder(
                wire0.as_ref(),
                None,
                ("127.0.0.1:41641".parse().unwrap(), None, false),
                t0,
                |p| rx_out.push(p.to_vec()),
            )
            .unwrap()
        );
        assert_eq!(rx_out, vec![b"payload-0".to_vec()]);
        assert!(st_b.has_allocated_buffers());

        // Disengage TX immediately via congestion guard (`20%` loss > `15%`), then wait < 60s:
        // buffers are still retained during the 60s grace window.
        assert_eq!(
            st_a.update_telemetry(t0 + Duration::from_secs(1), Duration::from_millis(80), 20),
            None
        );
        assert_eq!(
            st_a.update_telemetry(t0 + Duration::from_secs(30), Duration::from_millis(25), 0),
            None
        );
        assert!(st_a.has_allocated_buffers());

        // Once disengaged / RX-idle for >= 60s, both TX encoder and RX decoder/reorder buffers
        // are reclaimed back to 0 B.
        let t_reclaim = t0 + Duration::from_secs(1) + FEC_IDLE_BUFFER_RECLAIM;
        assert_eq!(
            st_a.update_telemetry(t_reclaim, Duration::from_millis(25), 0),
            None
        );
        assert!(!st_a.has_allocated_buffers());

        assert_eq!(
            st_b.update_telemetry(t_reclaim, Duration::from_millis(25), 0),
            None
        );
        assert!(!st_b.has_allocated_buffers());
    }

    #[test]
    fn syndrome_decoder_clears_dirty_tail_across_slot_eviction_and_matches_reference_proptest() {
        // 1. Memory footprint assertions: m=1 <= 16 KiB, m=2 lazy `s1_ring` <= 30 KiB.
        let mut dec = FecDecoder::new();
        assert!(
            dec.heap_bytes_for_test() <= 16 * 1024,
            "m=1 FecDecoder heap footprint must be <= 16 KiB, got {} B",
            dec.heap_bytes_for_test()
        );

        // 2. Dirty-tail slot eviction regression (`Review Focus #3`):
        // Fill all 8 ring slots with 1,350-byte `0xAA` blocks (`m = 2` so both `s0` and `s1` are dirtied).
        let mut enc_warm = FecEncoder::new(4, 2).unwrap();
        for blk in 0..8u8 {
            for s in 0..4u8 {
                let big = vec![0xAA ^ blk ^ s; 1_350];
                let mut wire_shards = Vec::new();
                enc_warm
                    .encode(&big, |w| wire_shards.push(w.to_vec()))
                    .unwrap();
                for (wi, w) in wire_shards.into_iter().enumerate() {
                    if !(s == 1 && wi == 0) {
                        dec.decode(&w, |_, _| {}).unwrap();
                    }
                }
            }
        }
        assert!(
            dec.heap_bytes_for_test() <= 30 * 1024,
            "m=2 FecDecoder heap footprint with lazy s1_ring must be <= 30 KiB, got {} B",
            dec.heap_bytes_for_test()
        );

        // Now evict slots with variable-length `m = 1` AND `m = 2` blocks where a short shard
        // (`64 B`) arrives before a long lost shard (`1,200 B`). Stale `[66..1352]` tail residue
        // from evicted 1,350B blocks MUST NOT corrupt recovered bytes `[64..1200]`!
        for &m in &[1u8, 2u8] {
            let mut enc_var = FecEncoder::new(4, m).unwrap();
            enc_var.block_id = if m == 1 { 8 } else { 9 };
            let inputs = [
                vec![0x11u8; 64],
                (0..1200usize)
                    .map(|i| ((i * 7 + 3) & 0xff) as u8)
                    .collect::<Vec<u8>>(),
                (0..900usize)
                    .map(|i| ((i * 13 + 5) & 0xff) as u8)
                    .collect::<Vec<u8>>(),
                vec![0x44u8; 120],
            ];
            let mut wires: Vec<(u8, Vec<u8>)> = Vec::new();
            for inp in &inputs {
                enc_var
                    .encode(inp, |w| {
                        let (h, _) = FecHeader::parse(w).unwrap();
                        wires.push((h.shard_idx, w.to_vec()));
                    })
                    .unwrap();
            }
            let mut got: std::collections::BTreeMap<u8, (bool, Vec<u8>)> =
                std::collections::BTreeMap::new();
            for (sidx, w) in wires {
                if sidx == 1 || (m == 2 && sidx == 2) {
                    continue;
                }
                dec.decode(&w, |meta, data| {
                    assert!(
                        got.insert(meta.shard_idx, (meta.recovered, data.to_vec()))
                            .is_none()
                    );
                })
                .unwrap();
            }
            assert_eq!(got.len(), 4);
            for (si, expected) in inputs.iter().enumerate() {
                let (rec, ref data) = got[&(si as u8)];
                let expected_rec = si == 1 || (m == 2 && si == 2);
                assert_eq!(rec, expected_rec);
                assert_eq!(
                    data, expected,
                    "variable-length recovery mismatch for m={m}, shard={si}"
                );
            }
        }

        // 3. Differential randomized check (250 trials across k in 2..=8, m in 1..=2, variable
        //    lengths 1..=1400, random drops 0..=3, permutations, and duplicate deliveries).
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let mut stream_dec = FecDecoder::new();
        for blk_id in 0..250u16 {
            let k = 2 + (next_u64() % 7) as u8;
            let m = 1 + (next_u64() % 2) as u8;
            let mut enc = FecEncoder::new(k, m).unwrap();
            enc.block_id = blk_id;

            let mut orig_data: Vec<Vec<u8>> = Vec::with_capacity(usize::from(k));
            let mut block_wires: Vec<Vec<u8>> = Vec::new();
            for s in 0..k {
                let len = 1 + (next_u64() as usize % 1400);
                let payload: Vec<u8> = (0..len)
                    .map(|i| ((next_u64() as usize + i + usize::from(s)) & 0xff) as u8)
                    .collect();
                enc.encode(&payload, |w| block_wires.push(w.to_vec()))
                    .unwrap();
                orig_data.push(payload);
            }
            assert_eq!(block_wires.len(), usize::from(k + m));

            let drop_cnt = (next_u64() % 4) as usize;
            let mut indices: Vec<usize> = (0..block_wires.len()).collect();
            for i in (1..indices.len()).rev() {
                let j = (next_u64() as usize) % (i + 1);
                indices.swap(i, j);
            }
            indices.truncate(indices.len().saturating_sub(drop_cnt));
            let surviving_set: std::collections::BTreeSet<usize> = indices.iter().copied().collect();
            if !indices.is_empty() && (next_u64() & 1) == 1 {
                let dup = indices[0];
                indices.push(dup);
            }
            for i in (1..indices.len()).rev() {
                let j = (next_u64() as usize) % (i + 1);
                indices.swap(i, j);
            }

            let missing_data = (0..usize::from(k))
                .filter(|i| !surviving_set.contains(i))
                .count();
            let surviving_parity = (usize::from(k)..usize::from(k + m))
                .filter(|i| surviving_set.contains(i))
                .count();
            let recoverable = missing_data > 0 && missing_data <= surviving_parity;

            let mut delivered: std::collections::BTreeMap<u8, (bool, Vec<u8>)> =
                std::collections::BTreeMap::new();
            for wi in indices {
                stream_dec
                    .decode(&block_wires[wi], |meta, bytes| {
                        assert_eq!(meta.block_id, blk_id);
                        assert!(
                            delivered
                                .insert(meta.shard_idx, (meta.recovered, bytes.to_vec()))
                                .is_none(),
                            "duplicate emission for block {blk_id} shard {}",
                            meta.shard_idx
                        );
                    })
                    .unwrap();
            }

            if missing_data == 0 || recoverable {
                assert_eq!(delivered.len(), usize::from(k), "block {blk_id} k={k} m={m}");
                for s in 0..k {
                    let (was_rec, ref got_bytes) = delivered[&s];
                    if !surviving_set.contains(&usize::from(s)) {
                        assert!(was_rec, "dropped shard {s} must report recovered=true");
                    }
                    assert_eq!(got_bytes, &orig_data[usize::from(s)]);
                }
            } else {
                for s in 0..k {
                    if surviving_set.contains(&usize::from(s)) {
                        assert_eq!(&delivered[&s].1, &orig_data[usize::from(s)]);
                    } else {
                        assert!(!delivered.contains_key(&s));
                    }
                }
            }
        }
    }

#[test]
fn conflicting_m2_shard_on_active_m1_block_skips_s1_alloc_and_corrupt_dual_parity_is_atomic() {
    // 1. Conflicting `m == 2` packet targeting an active `m == 1` block MUST fail with
    //    `ConflictingBlockParams` BEFORE lazily allocating the `~11.5 KiB` `s1_ring`.
    let mut enc_m1 = FecEncoder::new(4, 1).unwrap();
    let mut wires_m1 = Vec::new();
    enc_m1
        .encode(&[0x33u8; 64], |w| wires_m1.push(w.to_vec()))
        .unwrap();
    let mut dec = FecDecoder::new();
    let heap_before = dec.heap_bytes_for_test();
    assert!(heap_before <= 16 * 1024);
    dec.decode(&wires_m1[0], |_, _| {}).unwrap();
    assert_eq!(dec.heap_bytes_for_test(), heap_before);

    // Craft a conflicting `m = 2, k = 4` shard for the SAME active `block_id = 0`.
    let mut bad_m2 = vec![FEC_MAGIC[0], FEC_MAGIC[1], 0, 0, 1, (4 << 4) | 2, 0, 64];
    bad_m2.extend_from_slice(&[0x44u8; 64]);
    assert_eq!(
        dec.decode(&bad_m2, |_, _| {}),
        Err(FecError::ConflictingBlockParams)
    );
    assert_eq!(
        dec.heap_bytes_for_test(),
        heap_before,
        "conflicting m=2 shard on active m=1 block must not allocate lazy s1_ring"
    );

    // 2. Dual erasure (`missing_count == 2`) where corrupted parity bytes solve `rec_a` to a
    //    valid `orig_len = 64` and `rec_b` to an out-of-range `orig_len = 0xFF40`:
    //    `try_recover` MUST pre-validate both headers and emit 0 shards rather than partially
    //    committing/emitting `rec_a`.
    let mut enc_m2 = FecEncoder::new(4, 2).unwrap();
    let mut wires_m2 = Vec::new();
    for s in 0..4u8 {
        enc_m2
            .encode(&[0x10 + s; 64], |w| wires_m2.push(w.to_vec()))
            .unwrap();
    }
    assert_eq!(wires_m2.len(), 6);
    let mut p0_corrupt = wires_m2[4].clone();
    let mut p1_corrupt = wires_m2[5].clone();
    // Perturb `rec_b`'s high `orig_len` byte by `0xFF` while leaving `rec_a`'s `orig_len` untouched (`64`).
    p0_corrupt[8] ^= 0xFF;
    p1_corrupt[8] ^= gf_mul(0xFF, PARITY1_COEFF[1]);

    let mut dec2 = FecDecoder::new();
    let mut recovered_emitted = 0usize;
    for w in [&wires_m2[2], &wires_m2[3], &p0_corrupt, &p1_corrupt] {
        dec2.decode(w, |meta, _| {
            if meta.recovered {
                recovered_emitted += 1;
            }
        })
        .unwrap();
    }
    assert_eq!(
        recovered_emitted, 0,
        "corrupted dual-erasure parity pair must reject atomically without emitting rec_a"
    );
}
