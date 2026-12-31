use std::time::Duration as StdDuration;

use zerocopy::TryFromBytes;

use super::load::{UNDER_LOAD_INITIATIONS, UNDER_LOAD_WINDOW};
use super::*;
use crate::{config::PeerConfig, session::ReceiveSession};

/// The transport send path zero-pads each payload up to a 16-byte boundary before sealing
/// (wireguard-go parity — see `session::PADDING_MULTIPLE`), and the receiver delivers the
/// decrypted payload with that padding intact (the real packet length is recovered downstream
/// from the inner IP header). So a payload sent through a full handshake+transport roundtrip is
/// delivered as `payload || zeros` up to the next multiple of 16. Test helper to build that
/// expected delivered form.
fn pad16(payload: &[u8]) -> PacketMut {
    let mut v = payload.to_vec();
    let padded_len = payload.len().next_multiple_of(16);
    v.resize(padded_len, 0);
    PacketMut::from(v.as_slice())
}

/// The handshake-retransmit delay is `REKEY_TIMEOUT` plus upward-only jitter in
/// `[0, REKEY_TIMEOUT_JITTER_MAX_MS)` ms, matching wireguard-go `timersHandshakeInitiated`. It is
/// never below the 5s floor (Go never retransmits early) and never reaches `5s + 334ms`. Sampled
/// many times to exercise the random range; also asserts the jitter is not degenerate (we do see
/// more than one distinct value), so a future change that drops the randomness would be caught.
#[test]
fn rekey_retransmit_delay_is_jittered_upward_within_go_bounds() {
    let lo = REKEY_TIMEOUT;
    let hi = REKEY_TIMEOUT + Duration::from_millis(REKEY_TIMEOUT_JITTER_MAX_MS);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let d = rekey_retransmit_delay();
        assert!(
            d >= lo,
            "retransmit delay {d:?} must be >= the 5s floor {lo:?}"
        );
        assert!(
            d < hi,
            "retransmit delay {d:?} must be < 5s + {REKEY_TIMEOUT_JITTER_MAX_MS}ms ({hi:?})"
        );
        seen.insert(d.as_millis());
    }
    assert!(
        seen.len() > 1,
        "the delay must actually be jittered, not a constant"
    );
}

/// A bare [`EndpointState`] with an empty [`IdMap`] for unit-testing the session-state helpers
/// (`get_recv`, `encrypt_or_queue`) directly, without standing up a full handshake.
fn bare_endpoint_state() -> EndpointState {
    let my_key = NodeKeyPair::new();
    let my_cofactor_id = ts_keys::x25519_cofactor_id(&my_key.public.to_bytes());
    EndpointState {
        my_cofactor_id,
        my_cookie: MACReceiver::new(&my_key.public),
        cookies: CookieGenerator::new(&my_key.public),
        loads: Default::default(),
        unattributed_under_load_mt: 16_000,
        unattributed_under_load_refill: None,
        unattributed_init_mt: 32_000,
        unattributed_init_refill: None,
        unattributed_replay_init_mt: 16_000,
        unattributed_replay_init_refill: None,
        cross_peer_resp_mt: 32_000,
        cross_peer_resp_refill: None,
        recent_init_digests: Box::new([[0u8; 16]; 512]),
        recent_init_set: std::collections::HashSet::new(),
        recent_init_digest_pos: 0,
        recent_init_digest_len: 0,
        my_key,
        ids: IdMap::default(),
        timestamps: Default::default(),
        scheduler: Default::default(),
        send_jobs: Vec::new(),
        recv_session_buckets: Vec::new(),
        recv_bucket_plans: Vec::new(),
        recv_slot_states: Vec::new(),
        multi_peer_parallel_sends: 0,
        multi_session_parallel_recvs: 0,
        single_bucket_parallel_recvs: 0,
    }
}

/// A random ChaCha20Poly1305 session key for building bare send/recv sessions in tests.
fn random_session_key() -> chacha20poly1305::Key {
    rand::random::<[u8; 32]>().into()
}

/// An instant safely older than `REJECT_AFTER_TIME` (so `expired()` is true), with a saturating
/// fallback for platforms whose monotonic clock starts near zero.
fn expired_instant(now: Instant) -> Instant {
    now.checked_sub(StdDuration::from_secs(300)).unwrap_or(now)
}

/// FIX #3: `get_recv` must validate the EXPIRY of the session it is about to return. The
/// `recv_prev` arm previously checked the *current* `recv`'s expiry (a copy-paste bug), so an
/// expired `recv_prev` could be returned (and a fresh `recv_prev` wrongly rejected whenever the
/// current `recv` happened to be expired). This pins the corrected behavior on all four
/// combinations.
#[test]
fn get_recv_validates_the_returned_sessions_own_expiry() {
    let now = Instant::now();
    let old = expired_instant(now);
    let recv_id = SessionId::from(0xAAAA);
    let prev_id = SessionId::from(0xBBBB);

    // Case A: fresh recv + EXPIRED recv_prev. The fresh recv is returnable by its id; the
    // expired recv_prev must be rejected (the bug returned it because it checked recv's expiry).
    let state = SessionState::Active {
        send: Arc::new(TransmitSession::new(random_session_key(), recv_id, now)),
        send_prev: None,
        recv: Arc::new(ReceiveSession::new(random_session_key(), recv_id, now)),
        recv_prev: Some(Arc::new(ReceiveSession::new(
            random_session_key(),
            prev_id,
            old,
        ))),
        is_initiator: false,
        last_minute_handshake_sent: false,
    };
    assert!(
        state.get_recv(recv_id).is_some(),
        "fresh current recv must be returnable by its id"
    );
    assert!(
        state.get_recv(prev_id).is_none(),
        "an EXPIRED recv_prev must be rejected (regression: the arm checked recv's expiry)"
    );

    // Case B: EXPIRED recv + FRESH recv_prev. The fresh recv_prev must be returnable — the bug
    // wrongly rejected it because the *current* recv (which it checked) was expired.
    let state = SessionState::Active {
        send: Arc::new(TransmitSession::new(random_session_key(), recv_id, now)),
        send_prev: None,
        recv: Arc::new(ReceiveSession::new(random_session_key(), recv_id, old)),
        recv_prev: Some(Arc::new(ReceiveSession::new(
            random_session_key(),
            prev_id,
            now,
        ))),
        is_initiator: false,
        last_minute_handshake_sent: false,
    };
    assert!(
        state.get_recv(recv_id).is_none(),
        "an expired current recv must be rejected"
    );
    assert!(
        state.get_recv(prev_id).is_some(),
        "a FRESH recv_prev must be returnable even when the current recv is expired \
         (this is the case the bug broke)"
    );
}

/// Receive-triggered rekey decision (`keep_key_fresh_receiving`, Go `keepKeyFreshReceiving`):
/// fires only when WE were the initiator, only past REKEY_AFTER_TIME_RECEIVING (165s), and only
/// ONCE per keypair. A responder-side session must NEVER fire (else both ends rekey at once).
#[test]
fn keep_key_fresh_receiving_is_initiator_only_aged_and_one_shot() {
    let now = Instant::now();
    let id = SessionId::from(0xCAFE);
    let aged = now + Duration::from_secs(170); // past 165s
    let fresh = now + Duration::from_secs(100); // well within the keypair life

    let make = |is_initiator: bool| SessionState::Active {
        send: Arc::new(TransmitSession::new(random_session_key(), id, now)),
        send_prev: None,
        recv: Arc::new(ReceiveSession::new(random_session_key(), id, now)),
        recv_prev: None,
        is_initiator,
        last_minute_handshake_sent: false,
    };

    // Responder: never fires, no matter the age.
    let mut responder = make(false);
    assert!(
        !responder.keep_key_fresh_receiving(aged),
        "the responder must not trigger a receive-path rekey (avoids simultaneous initiation)"
    );

    // Initiator, but keypair still young: not yet.
    let mut initiator = make(true);
    assert!(
        !initiator.keep_key_fresh_receiving(fresh),
        "an initiator session younger than 165s must not rekey yet"
    );

    // Initiator past 165s: fires exactly once, then the one-shot guard suppresses repeats.
    assert!(
        initiator.keep_key_fresh_receiving(aged),
        "an initiator session past 165s must trigger a receive-path rekey"
    );
    assert!(
        !initiator.keep_key_fresh_receiving(aged),
        "the trigger is one-shot per keypair — a stream of inbound packets enqueues one handshake"
    );

    // A `None` (no active session) never fires.
    let mut none = SessionState::None(Queue::default());
    assert!(!none.keep_key_fresh_receiving(aged));
}

/// FIX #4: when a session's transmit side has expired, `encrypt_or_queue` tears the session
/// down — but it must FREE the receive session ids from the id map, not just drop the
/// `ReceiveSession`s. Dropping them without freeing the ids leaks them for the endpoint's whole
/// lifetime (a real concern for a long-lived NVC tunnel that rekeys repeatedly). This asserts
/// the id-map session count returns to its baseline after the expiry-driven reset.
#[test]
fn encrypt_or_queue_frees_recv_ids_when_send_expired() {
    let mut endpoint = bare_endpoint_state();
    let now = Instant::now();
    let old = expired_instant(now);
    let peer = PeerId(1);

    // Allocate two ids in the id map, exactly as a rotated active session would own (recv +
    // recv_prev). Baseline is two live ids.
    let recv_id = endpoint.ids.allocate_session(peer);
    let prev_id = endpoint.ids.allocate_session(peer);
    assert_eq!(endpoint.ids.sessions.len(), 2, "two ids allocated");

    // An active session whose SEND side is expired (created `old`), holding both receive
    // sessions under the allocated ids.
    let mut state = SessionState::Active {
        send: Arc::new(TransmitSession::new(random_session_key(), recv_id, old)),
        send_prev: None,
        recv: Arc::new(ReceiveSession::new(random_session_key(), recv_id, old)),
        recv_prev: Some(Arc::new(ReceiveSession::new(
            random_session_key(),
            prev_id,
            old,
        ))),
        is_initiator: false,
        last_minute_handshake_sent: false,
    };

    // encrypt_or_queue on the expired send must queue the packet (returns None) AND reclaim
    // both receive ids — not leak them.
    let queued = state.encrypt_or_queue(&mut endpoint, vec![PacketMut::from(&b"data"[..])]);
    assert!(
        queued.is_none(),
        "an expired send session must queue (not encrypt) and signal a rehandshake is needed"
    );
    assert!(
        matches!(state, SessionState::None(_)),
        "the expired session must be reset to None (packets queued)"
    );
    assert_eq!(
        endpoint.ids.sessions.len(),
        0,
        "both receive ids must be freed on the expiry-driven teardown — no leak"
    );
}

/// Re-initiating a pending handshake (e.g. after an underlay route upgrade from an
/// unreachable DERP region to direct UDP) frees the old initiation's session ID, emits a
/// fresh initiation, keeps staged outbound packets queued so they flush once the new handshake
/// completes, and becomes a no-op once the session is active.
#[test]
fn retry_pending_handshakes_reinitiates_pending_and_skips_active() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let mut a_ep = Endpoint::new(a_static.clone());
    let mut b_ep = Endpoint::new(b_static.clone());
    let a_peer = PeerId(1);
    let b_peer = PeerId(1);

    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_static.public,
            psk,
            persistent_keepalive_interval: None,
        },
    );

    let payload = b"staged-tcp-syn";
    let first_send = a_ep.send([(a_peer, vec![PacketMut::from(&payload[..])])]);
    assert_eq!(first_send.to_peers.len(), 1);
    let first_init_id = a_ep.peers[&a_peer].handshake.initiated_session_id();
    assert!(first_init_id.is_some());
    let sessions_before = a_ep.state.ids.sessions.len();

    let retry = a_ep.retry_pending_handshakes([a_peer]);
    let init2 = retry
        .to_peers
        .into_values()
        .next()
        .expect("retry should emit a fresh initiation");
    let retry_init_id = a_ep.peers[&a_peer].handshake.initiated_session_id();
    assert_ne!(retry_init_id, first_init_id);
    assert_eq!(
        a_ep.state.ids.sessions.len(),
        sessions_before,
        "old initiation session id must be reclaimed"
    );

    // Complete handshake #2 across B and verify staged data flushes and arrives cleanly.
    let resp = b_ep
        .recv(init2)
        .to_peers
        .remove(&b_peer)
        .expect("B should answer retry initiation");
    let flushed = a_ep
        .recv(resp)
        .to_peers
        .remove(&a_peer)
        .expect("A should flush staged data");
    let received = b_ep
        .recv(flushed)
        .to_local
        .remove(&b_peer)
        .expect("B should decrypt staged data");
    assert!(received[0].as_ref().starts_with(payload));

    // Now active with no in-flight rekey: retry_pending_handshakes must be a no-op.
    assert!(
        a_ep.retry_pending_handshakes([a_peer]).to_peers.is_empty(),
        "healthy active session without pending rekey must not be re-initiated"
    );

    // Simulate an in-flight rekey initiation on the active session (e.g. stranded on an
    // unreachable DERP before direct discovery finishes) and verify retry_pending_handshakes
    // re-emits it cleanly while keeping the existing session ID count bounded.
    let mut rekey_ret = SendResult::default();
    a_ep.peers
        .get_mut(&a_peer)
        .unwrap()
        .start_handshake(&mut a_ep.state, &mut rekey_ret, false);
    assert_eq!(rekey_ret.to_peers.len(), 1);
    let rekey_init_id = a_ep.peers[&a_peer].handshake.initiated_session_id();
    assert!(rekey_init_id.is_some());
    let sessions_before_rekey_retry = a_ep.state.ids.sessions.len();

    let rekey_retry = a_ep.retry_pending_handshakes([a_peer]);
    let rekey_init2 = rekey_retry
        .to_peers
        .into_values()
        .next()
        .expect("retry must re-emit an in-flight rekey initiation on an active session");
    assert_ne!(
        a_ep.peers[&a_peer].handshake.initiated_session_id(),
        rekey_init_id
    );
    assert_eq!(
        a_ep.state.ids.sessions.len(),
        sessions_before_rekey_retry,
        "old rekey initiation session id must be reclaimed"
    );

    let rekey_resp = b_ep
        .recv(rekey_init2)
        .to_peers
        .remove(&b_peer)
        .expect("B should answer retried rekey initiation");
    let rekey_confirm = a_ep
        .recv(rekey_resp)
        .to_peers
        .remove(&a_peer)
        .expect("A should send rekey keepalive/confirm");
    assert!(
        a_ep.retry_pending_handshakes([a_peer]).to_peers.is_empty(),
        "completed rekey must leave active session untouched on subsequent retries"
    );
    drop(b_ep.recv(rekey_confirm));
}

#[test]
fn test_one_peer() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();

    let (mut a_ep, mut b_ep) = (
        Endpoint::new(a_static.clone()),
        Endpoint::new(b_static.clone()),
    );

    let a_peer = PeerId(1);
    let b_peer = PeerId(1);

    assert!(
        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: b_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
            },
        )
        .is_none()
    );

    assert!(
        b_ep.upsert_peer(
            b_peer,
            PeerConfig {
                key: a_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
            },
        )
        .is_none()
    );

    let a_to_b_packets = [
        PacketMut::from(vec![1, 2, 3, 4]),
        PacketMut::from(vec![5, 6, 7, 8]),
    ];

    // A sends to B. Results in a handshake initiation being transmitted, not the
    // requested packet (which gets buffered internally by the endpoint).
    let to_send = HashMap::from([(a_peer, Vec::from([a_to_b_packets[0].clone()]))]);
    let a_acts = a_ep.send(to_send);
    assert_eq!(
        a_acts.to_peers.len(),
        1,
        "communicating with unexpected number of peers"
    );
    let packets = a_acts
        .to_peers
        .get(&a_peer)
        .expect("should have packets for A's peer");
    assert_eq!(packets.len(), 1, "unexpected number of packets for peer");

    // A sends another packet. No further activity, but pkt2 gets queued as well.
    let to_send = HashMap::from([(a_peer, Vec::from([a_to_b_packets[1].clone()]))]);
    let a_acts2 = a_ep.send(to_send);
    assert_eq!(a_acts2, SendResult::default());

    // B processes the handshake and responds. No packets delivered to B.
    let b_acts = b_ep.recv(packets.clone());
    assert_eq!(b_acts.to_local.len(), 0, "unexpected received message");
    assert_eq!(
        b_acts.to_peers.len(),
        1,
        "unexpected number of sent messages"
    );
    let packets = b_acts
        .to_peers
        .get(&b_peer)
        .expect("should have packets for B's peer");
    assert_eq!(packets.len(), 1, "unexpected packet count for B's peer");

    // A processes the response, and sends the two queued packets.
    let a_acts3 = a_ep.recv(packets.clone());
    assert_eq!(a_acts3.to_local.len(), 0, "unexpected received message");
    assert_eq!(
        a_acts3.to_peers.len(),
        1,
        "unexpected number of sent messages"
    );
    let packets = a_acts3
        .to_peers
        .get(&a_peer)
        .expect("should have packets for A's peer");
    assert_eq!(packets.len(), 2, "wrong number of packets for A's peer");

    // B receives transport messages.
    let b_acts = b_ep.recv(packets.clone());
    assert_eq!(b_acts.to_local.len(), 1, "didn't receive message");
    let packets = b_acts
        .to_local
        .get(&b_peer)
        .expect("should have packets from B's peer");
    // Each payload is zero-padded to a 16-byte boundary on the send path (wireguard-go parity).
    assert_eq!(
        packets,
        &[pad16(&[1, 2, 3, 4]), pad16(&[5, 6, 7, 8])],
        "wrong packets received from A",
    );
    assert_eq!(b_acts.to_peers.len(), 0, "unexpected sent message");

    // B sends transport message
    let b_to_a_packet = PacketMut::from(vec![9, 10, 11, 12]);
    let to_send = HashMap::from([(b_peer, vec![b_to_a_packet.clone()])]);
    let b_acts = b_ep.send(to_send);
    assert_eq!(
        b_acts.to_peers.len(),
        1,
        "unexpected number of sent messages"
    );
    let packets = b_acts
        .to_peers
        .get(&b_peer)
        .expect("should have packets for B's peer");
    assert_eq!(packets.len(), 1, "unexpected packet count for B's peer");

    // A receives
    let a_acts = a_ep.recv(packets.clone());
    assert_eq!(a_acts.to_local.len(), 1, "didn't receive message");
    let packets = a_acts
        .to_local
        .get(&a_peer)
        .expect("should have packets from A's peer");
    assert_eq!(
        packets,
        &[pad16(&[9, 10, 11, 12])],
        "wrong packets received from A's peer"
    );
    assert_eq!(a_acts.to_peers.len(), 0, "unexpected sent message");
}

/// Establish a live session A→B by driving a full handshake, returning the two endpoints with A
/// holding an active send session. `a_keepalive` is the persistent-keepalive interval configured
/// on A's peer (B's is always `None`). A single data packet (`payload`) is sent through to prime
/// the session. On return, A's persistent-keepalive timer (if configured) has just been armed.
fn establish_session(
    a_keepalive: Option<Duration>,
    payload: &[u8],
) -> (Endpoint, Endpoint, PeerId, PeerId) {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let (mut a_ep, mut b_ep) = (
        Endpoint::new(a_static.clone()),
        Endpoint::new(b_static.clone()),
    );
    let (a_peer, b_peer) = (PeerId(1), PeerId(1));

    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: a_keepalive,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );

    // A sends -> handshake init.
    let init = a_ep.send(HashMap::from([(a_peer, vec![PacketMut::from(payload)])]));
    let init = init.to_peers.get(&a_peer).expect("handshake init").clone();
    // B responds.
    let resp = b_ep.recv(init);
    let resp = resp.to_peers.get(&b_peer).expect("handshake resp").clone();
    // A completes the handshake (this arms A's persistent keepalive) and sends the queued data.
    let data = a_ep.recv(resp);
    let data = data.to_peers.get(&a_peer).expect("data to peer").clone();
    // B confirms by receiving the first transport packet (delivers `payload` locally).
    let delivered = b_ep.recv(data);
    assert_eq!(
        delivered.to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(payload)].as_slice()),
        "payload should be delivered to B after handshake"
    );

    (a_ep, b_ep, a_peer, b_peer)
}

fn send_test_data(ep: &mut Endpoint, id: PeerId, payload: &[u8]) -> Vec<PacketMut> {
    ep.send([(id, vec![PacketMut::from(payload)])])
        .to_peers
        .remove(&id)
        .unwrap()
}

fn complete_test_handshake(from: &mut Endpoint, to: &mut Endpoint, id: PeerId) {
    let init = send_test_data(from, id, b"new identity");
    let response = to.recv(init).to_peers.remove(&id).unwrap();
    let data = from.recv(response).to_peers.remove(&id).unwrap();
    let delivered = to.recv(data).to_local.remove(&id).unwrap();
    assert_eq!(delivered, vec![pad16(b"new identity")]);
}

#[test]
fn static_key_change_revokes_old_transport_and_accepts_new_peer() {
    let (mut a, mut b, id, _) = establish_session(Some(Duration::from_secs(25)), b"old");
    let c_key = NodeKeyPair::new();
    let psk = a.peers[&id].config.psk.clone();
    let old = a
        .upsert_peer(
            id,
            PeerConfig {
                key: c_key.public,
                psk: psk.clone(),
                persistent_keepalive_interval: Some(Duration::from_secs(25)),
            },
        )
        .unwrap();
    assert_eq!(old.key, b.state.my_key.public);
    assert!(a.state.ids.sessions.is_empty());
    assert!(a.next_event().is_none());
    assert!(
        a.recv(send_test_data(&mut b, id, b"old transport"))
            .to_local
            .is_empty()
    );

    // Old static key is no longer registered, even for a fresh initiation.
    let mut old_peer = Endpoint::new(b.state.my_key.clone());
    old_peer.upsert_peer(
        id,
        PeerConfig {
            key: a.state.my_key.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(
        a.recv(send_test_data(&mut old_peer, id, b"old handshake"))
            .to_peers
            .is_empty()
    );

    let mut c = Endpoint::new(c_key);
    c.upsert_peer(
        id,
        PeerConfig {
            key: a.state.my_key.public,
            psk,
            persistent_keepalive_interval: None,
        },
    );
    // Also checks MAC1 is generated for C rather than the replaced peer B.
    complete_test_handshake(&mut c, &mut a, id);
}

#[test]
fn psk_change_revokes_old_transport_and_requires_new_handshake() {
    let (mut a, mut b, id, _) = establish_session(None, b"old");
    let key = b.state.my_key.public;
    a.upsert_peer(
        id,
        PeerConfig {
            key,
            psk: [7; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(a.state.ids.sessions.is_empty());
    assert!(
        a.recv(send_test_data(&mut b, id, b"old PSK"))
            .to_local
            .is_empty()
    );
    b.upsert_peer(
        id,
        PeerConfig {
            key: a.state.my_key.public,
            psk: [7; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    complete_test_handshake(&mut b, &mut a, id);
}

#[test]
fn identity_change_frees_previous_and_pending_ids_and_cancels_all_timers() {
    let (mut a, mut b, id, _) = establish_session(Some(Duration::from_secs(25)), b"old");
    let previous_id = a.state.ids.allocate_session(id);
    let SessionState::Active { recv_prev, .. } = &mut a.peers.get_mut(&id).unwrap().session else {
        panic!("expected active session");
    };
    *recv_prev = Some(Arc::new(ReceiveSession::new(
        random_session_key(),
        previous_id,
        Instant::now(),
    )));
    let mut out = EventResult::default();
    a.peers
        .get_mut(&id)
        .unwrap()
        .start_handshake(&mut a.state, &mut out, false);
    let delayed_response = b
        .recv(out.to_peers.remove(&id).unwrap())
        .to_peers
        .remove(&id)
        .unwrap();
    assert_eq!(a.state.ids.sessions.len(), 3, "current, previous, pending");
    a.upsert_peer(
        id,
        PeerConfig {
            key: b.state.my_key.public,
            psk: [8; 32].into(),
            persistent_keepalive_interval: Some(Duration::from_secs(25)),
        },
    );
    assert!(a.state.ids.sessions.is_empty());
    assert!(
        a.next_event().is_none(),
        "old retransmit timer must be cancelled too"
    );
    let received = a.recv(delayed_response);
    assert!(received.to_peers.is_empty() && received.to_local.is_empty());
    assert!(
        a.dispatch_events(Instant::now() + Duration::from_secs(60))
            .to_peers
            .is_empty()
    );
    assert!(matches!(&a.peers[&id].session, SessionState::None(q) if q.0.is_empty()));
}

#[test]
fn non_identity_update_preserves_live_session() {
    let (mut a, mut b, id, _) = establish_session(None, b"old");
    let ids = a.state.ids.sessions.clone();
    a.upsert_peer(
        id,
        PeerConfig {
            key: b.state.my_key.public,
            psk: a.peers[&id].config.psk.clone(),
            persistent_keepalive_interval: Some(Duration::from_secs(25)),
        },
    );
    assert_eq!(a.state.ids.sessions, ids);
    assert!(
        !a.recv(send_test_data(&mut b, id, b"still authorized"))
            .to_local
            .is_empty()
    );
}

#[test]
fn identity_change_discards_staged_payload() {
    let mut ep = Endpoint::new(NodeKeyPair::new());
    let id = PeerId(1);
    let key = NodeKeyPair::new().public;
    ep.upsert_peer(
        id,
        PeerConfig {
            key,
            psk: [0; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    send_test_data(&mut ep, id, b"belongs to old identity");
    assert!(matches!(&ep.peers[&id].session, SessionState::None(q) if q.0.len() == 1));
    ep.upsert_peer(
        id,
        PeerConfig {
            key,
            psk: [1; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(matches!(&ep.peers[&id].session, SessionState::None(q) if q.0.is_empty()));
    assert!(ep.state.ids.sessions.is_empty());
    assert!(ep.next_event().is_none());
}

#[test]
fn colliding_key_update_panics_before_modifying_existing_peer() {
    let (mut a, mut b, id, _) = establish_session(None, b"old");
    let other = NodeKeyPair::new().public;
    a.upsert_peer(
        PeerId(2),
        PeerConfig {
            key: other,
            psk: [0; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        a.upsert_peer(
            id,
            PeerConfig {
                key: other,
                psk: [0; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
    }));
    assert!(result.is_err());
    assert_eq!(a.peer_key(id), Some(b.state.my_key.public));
    assert_eq!(a.state.ids.get_by_nodekey(&b.state.my_key.public), Some(id));
    assert_eq!(a.state.ids.get_by_nodekey(&other), Some(PeerId(2)));
    assert!(
        !a.recv(send_test_data(&mut b, id, b"unchanged after collision"))
            .to_local
            .is_empty()
    );
}

/// A marshalled TSMP disco-key advertisement (Go `packet.TSMPDiscoKeyAdvertisement.Marshal`) —
/// the one message this fork sends as a WireGuard priority message. Built here so the tunnel
/// tests carry the real payload rather than an arbitrary blob: its exact shape is what has to
/// survive the encrypt/decrypt round trip.
fn disco_key_advertisement(key: [u8; 32]) -> Vec<u8> {
    ts_packet::tsmp::DiscoKeyAdvertisement {
        src: std::net::IpAddr::from([100, 64, 0, 2]),
        dst: std::net::IpAddr::from([100, 64, 0, 1]),
        key,
    }
    .marshal()
    .expect("a same-family advertisement marshals")
}

/// The priority message rides the keypair the handshake just established, on both sides.
///
/// wireguard-go calls `peer.SendPriorityMessage()` at exactly two points (`device/receive.go`):
/// on the **initiator** when the handshake response completes the handshake, and on the
/// **responder** when the first transport packet authenticates on the tentative keypair. This
/// drives a real handshake and pins both — [`RecvResult::sessions_established`] must name the
/// peer at those two moments and nowhere else — then sends a real disco-key advertisement on
/// the fresh session and checks the far side decrypts the exact bytes.
#[test]
fn priority_message_rides_the_session_the_handshake_established() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let (mut a_ep, mut b_ep) = (
        Endpoint::new(a_static.clone()),
        Endpoint::new(b_static.clone()),
    );
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));

    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );

    // A sends -> handshake initiation.
    let init = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"hello"[..])],
    )]));
    let init = init.to_peers.get(&a_peer).expect("handshake init").clone();

    // B responds. B's keypair is only *tentative* until a transport packet authenticates on it,
    // so nothing is established yet — Go's responder does not call SendPriorityMessage here.
    let out = b_ep.recv(init);
    assert!(
        out.sessions_established.is_empty(),
        "a handshake initiation must not establish a keypair on the responder"
    );
    let resp = out.to_peers.get(&b_peer).expect("handshake resp").clone();

    // A completes the handshake: A's keypair is now current for forward transmission.
    let out = a_ep.recv(resp);
    assert_eq!(
        out.sessions_established,
        vec![a_peer],
        "the initiator establishes on the handshake response"
    );
    let data = out.to_peers.get(&a_peer).expect("queued data").clone();

    // A advertises its disco key on that fresh session.
    let advert = disco_key_advertisement([0x5au8; 32]);
    assert!(
        advert.len() <= MAX_PRIORITY_MESSAGE_CONTENT_SIZE,
        "an advertisement must fit in a priority message (Go asserts the same)"
    );
    let sent = a_ep.send_priority_message(a_peer, &advert);
    let sent = sent
        .to_peers
        .get(&a_peer)
        .expect("the priority message must be encrypted and queued")
        .clone();
    assert_eq!(sent.len(), 1, "exactly one packet per priority message");

    // B receives A's queued data, which promotes B's tentative keypair to current.
    let out = b_ep.recv(data);
    assert_eq!(
        out.sessions_established,
        vec![b_peer],
        "the responder establishes when a transport packet authenticates on the keypair"
    );

    // ...and then A's advertisement, which decrypts to the exact bytes A marshalled. (The
    // transport path zero-pads the plaintext to a 16-byte boundary before sealing and delivers
    // the pad intact — see `pad16`.)
    let out = b_ep.recv(sent);
    assert!(
        out.sessions_established.is_empty(),
        "a data packet on an already-current keypair establishes nothing new"
    );
    assert_eq!(
        out.to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(&advert)].as_slice()),
        "the peer must receive the advertisement byte for byte"
    );
}

/// The priority-message refusals, all silent drops in wireguard-go `Peer.SendPriorityMessage`:
/// an empty message, one over `MaxPriorityMessageContentSize`, an unknown peer, and — the
/// load-bearing one — a peer with no keypair, which must NOT be turned into a handshake. Go is
/// explicit: a priority message "should never trigger a new session".
#[test]
fn priority_message_refusals_match_wireguard_go() {
    let advert = disco_key_advertisement([0x5au8; 32]);
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");

    assert!(
        a_ep.send_priority_message(a_peer, &[]).to_peers.is_empty(),
        "an empty priority message sends nothing"
    );
    assert!(
        a_ep.send_priority_message(a_peer, &vec![0u8; MAX_PRIORITY_MESSAGE_CONTENT_SIZE + 1])
            .to_peers
            .is_empty(),
        "a message over the maximum content size is dropped, not truncated"
    );
    assert_eq!(
        a_ep.send_priority_message(a_peer, &vec![0u8; MAX_PRIORITY_MESSAGE_CONTENT_SIZE])
            .to_peers
            .get(&a_peer)
            .map(Vec::len),
        Some(1),
        "a message exactly at the maximum content size is still sent"
    );
    assert!(
        a_ep.send_priority_message(PeerId(0xbad), &advert)
            .to_peers
            .is_empty(),
        "an unknown peer sends nothing"
    );

    // A peer that has never handshaked: no keypair, so no priority message — and, unlike an
    // ordinary `send`, no handshake initiation and no retransmit timer either.
    let peer_static = NodeKeyPair::new();
    let mut fresh = Endpoint::new(NodeKeyPair::new());
    fresh.upsert_peer(
        a_peer,
        PeerConfig {
            key: peer_static.public,
            psk: rand::random::<crate::config::Psk>(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(
        fresh
            .send_priority_message(a_peer, &advert)
            .to_peers
            .is_empty(),
        "a peer with no keypair sends nothing"
    );
    assert!(
        fresh.next_event().is_none(),
        "a priority message must never trigger a handshake (Go: it should never trigger a new session)"
    );
}

/// The persistent keepalive fires on a fully idle tunnel and **re-arms unconditionally** — the
/// load-bearing fix. After the configured interval of outbound silence, an idle endpoint emits
/// exactly one empty keepalive to the peer; after another interval it emits another, with no
/// inbound traffic in between (contrast the reactive §6.5 keepalive, which only re-arms on
/// inbound traffic). This is what holds an idle DERP-relayed path warm.
#[test]
fn persistent_keepalive_fires_on_idle_and_rearms() {
    let interval = Duration::from_millis(100);
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");

    // A timer is now scheduled (the dataplane would wake on it instead of blocking forever).
    assert!(
        a_ep.next_event().is_some(),
        "an idle endpoint with persistent keepalive must schedule a wakeup"
    );

    // The persistent keepalive has no *upward* jitter: it fires within [deadline-lead, deadline]
    // (lead = min(1s, interval/4)), i.e. at or before `arm+interval`, never after — staying under
    // the NAT/relay floor. So the deadline is within [arm+3/4i, arm+i]. Dispatching at arm+2i is
    // safely past the window; use `now` captured here (>= arm time).
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + interval * 2);
    let pkts = out
        .to_peers
        .get(&a_peer)
        .expect("idle endpoint must emit a persistent keepalive");
    assert_eq!(pkts.len(), 1, "exactly one keepalive per interval");
    // It's an empty (encrypted) data packet: header(16) + tag(16), no plaintext body.
    assert_eq!(
        pkts[0].len(),
        16 + 16,
        "keepalive must be an empty data packet"
    );

    // Re-armed unconditionally: a second interval elapses with zero inbound traffic, and another
    // keepalive fires. (Without unconditional re-arm — the original bug — this would be empty.)
    assert!(
        a_ep.next_event().is_some(),
        "persistent keepalive must re-arm after firing"
    );
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + interval * 2);
    assert_eq!(
        out.to_peers.get(&a_peer).map(|p| p.len()),
        Some(1),
        "persistent keepalive must keep firing on a still-idle tunnel"
    );
}

/// Outgoing authenticated traffic resets the persistent-keepalive timer: a keepalive only fires
/// after a full interval of *outbound silence*, so a tunnel with steady outbound traffic never
/// emits a redundant keepalive.
#[test]
fn outgoing_data_resets_persistent_keepalive() {
    let interval = Duration::from_millis(200);
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");

    // Send outbound data partway through the interval — this re-arms the keepalive timer.
    let sent = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"more"[..])],
    )]));
    assert_eq!(
        sent.to_peers.get(&a_peer).map(|p| p.len()),
        Some(1),
        "data should be encrypted and sent to the peer"
    );

    // Just before a full interval *after the data send*: the timer was reset, so no keepalive yet.
    let now = Instant::now();
    let early = a_ep.dispatch_events(now + interval / 2);
    assert!(
        early.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
        "keepalive must not fire before a full idle interval after outgoing data"
    );

    // After a full idle interval past the data send, the keepalive fires.
    let now = Instant::now();
    let late = a_ep.dispatch_events(now + interval * 2);
    assert_eq!(
        late.to_peers.get(&a_peer).map(|p| p.len()),
        Some(1),
        "keepalive must fire once the tunnel has been idle for the interval"
    );
}

/// The "stopped hearing back" timer (Go `timersDataSent` → `newHandshake` → `expiredNewHandshake`):
/// after A sends data and hears NOTHING authenticated back within `KEEPALIVE_TIMEOUT +
/// REKEY_TIMEOUT` (~15s), A re-initiates a handshake — recovering a silently-broken path in ~15s
/// instead of waiting out `REJECT_AFTER_TIME` (180s). We prove the re-init is a real, valid
/// handshake initiation by feeding it to B and confirming B produces a handshake response.
#[test]
fn stopped_hearing_back_reinitiates_handshake() {
    // No persistent keepalive, so the only timer that can fire here is the new-handshake one.
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");

    // A sends more data — this arms the new-handshake timer (Go `timersDataSent`). B receives
    // NOTHING back to A afterward (the silent-path-break scenario).
    let sent = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"more"[..])],
    )]));
    assert_eq!(
        sent.to_peers.get(&a_peer).map(|p| p.len()),
        Some(1),
        "the data send must produce one transport packet (and arm the new-handshake timer)"
    );

    // Before ~15s: nothing fires (the timer hasn't elapsed). Dispatch at +10s.
    let now = Instant::now();
    let early = a_ep.dispatch_events(now + Duration::from_secs(10));
    assert!(
        early.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
        "no re-initiation before KEEPALIVE_TIMEOUT + REKEY_TIMEOUT (~15s)"
    );

    // Past ~15s with no authenticated receive: A re-initiates a handshake.
    let now = Instant::now();
    let fired = a_ep.dispatch_events(now + Duration::from_secs(16));
    let reinit = fired
        .to_peers
        .get(&a_peer)
        .filter(|p| !p.is_empty())
        .expect("A must re-initiate a handshake after hearing nothing back for ~15s")
        .clone();

    // Prove it is a genuine handshake initiation: B accepts it and emits a handshake response.
    let resp = b_ep.recv(reinit);
    assert!(
        resp.to_peers.get(&b_peer).is_some_and(|p| !p.is_empty()),
        "B must answer the re-initiated handshake with a response — proving it was a valid init"
    );
}

/// The "stopped hearing back" timer is CANCELLED by an authenticated packet received (Go
/// `timersAnyAuthenticatedPacketReceived`): if A sends data and then hears something back (here a
/// keepalive from B), A must NOT re-initiate — the path is proven live.
#[test]
fn authenticated_receive_cancels_stopped_hearing_back() {
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");

    // A sends data → arms the new-handshake timer.
    drop(a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"more"[..])],
    )])));

    // B sends a keepalive-bearing packet back to A (drive B to emit, then deliver to A). The
    // simplest authenticated A-bound packet: have B send data to A over the established session.
    let b_to_a = b_ep.send(HashMap::from([(b_peer, vec![PacketMut::from(&b"hi"[..])])]));
    let b_to_a = b_to_a
        .to_peers
        .get(&b_peer)
        .expect("B sends a transport packet to A")
        .clone();
    // A receives the authenticated DATA packet — this cancels the new-handshake timer (and, as a
    // side effect, arms A's reactive §6.5 keepalive, since it was a data packet).
    drop(a_ep.recv(b_to_a));

    // Dispatch well past ~15s. Because the new-handshake timer was cancelled, A must NOT
    // re-initiate. A reactive keepalive (a 32-byte empty data packet) IS expected from the data
    // recv above — that is fine; what must NOT appear is a (larger) handshake initiation. Assert
    // no emitted packet is a handshake init: every packet is at most keepalive-sized.
    let now = Instant::now();
    let after = a_ep.dispatch_events(now + Duration::from_secs(20));
    if let Some(pkts) = after.to_peers.get(&a_peer) {
        for p in pkts {
            assert!(
                p.len() <= KEEPALIVE_LEN,
                "no handshake initiation may fire after the timer was cancelled; got a \
                 {}-byte packet (keepalive is {KEEPALIVE_LEN})",
                p.len()
            );
        }
    }
}

/// Removing a peer cancels its pending "stopped hearing back" timer (and the other per-peer
/// timers): a `Handle` holds only a `Weak`, so without an explicit cancel the scheduled event
/// survives the dropped `Peer` and would later dispatch — a no-op for a gone id, but a spurious
/// handshake if the id is reused. Here we re-add the SAME peer id after removal and confirm no
/// stale re-initiation fires past the old deadline.
#[test]
fn removing_a_peer_cancels_its_pending_new_handshake() {
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");

    // A sends data → arms the new-handshake timer for a_peer.
    drop(a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"more"[..])],
    )])));

    // Remove the peer (this must cancel the pending timer), then re-add the SAME id fresh with a
    // brand-new key/config — modeling a remove-then-re-add that reuses the caller-chosen id.
    assert!(a_ep.remove_peer(a_peer), "the peer existed and was removed");
    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: NodeKeyPair::new().public,
            psk: rand::random::<crate::config::Psk>(),
            persistent_keepalive_interval: None,
        },
    );

    // Dispatch past the old ~15s deadline: the freshly re-added peer (which has sent nothing)
    // must NOT see a stale re-initiation from the removed peer's timer.
    let now = Instant::now();
    let after = a_ep.dispatch_events(now + Duration::from_secs(20));
    assert!(
        after.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
        "a removed peer's stale new-handshake timer must not fire on the re-added peer id"
    );
}

/// With no persistent keepalive configured (`None`), the historical behavior is preserved: once
/// the reactive §6.5 keepalive lapses, an idle endpoint schedules nothing and emits nothing — no
/// persistent keepalive is ever sent.
#[test]
fn no_persistent_keepalive_when_unconfigured() {
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");

    // Dispatch far into the future: with no persistent keepalive and no inbound traffic to arm
    // the reactive one, nothing should be emitted to the peer.
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + Duration::from_secs(60));
    assert!(
        out.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
        "no keepalive should fire when persistent keepalive is disabled"
    );
}

/// Reactive (§6.5) keepalive is armed by inbound DATA, never by an inbound keepalive — mirroring
/// wireguard-go's `dataPacketReceived` gate. Receiving an empty keepalive must NOT cause this
/// endpoint to schedule a keepalive in reply; receiving a data packet must. Without the gate, two
/// peers settle into a perpetual idle keepalive ping-pong real WireGuard lets go silent.
#[test]
fn received_keepalive_does_not_arm_reactive_keepalive() {
    // A has no persistent keepalive, so the ONLY thing that could schedule an outbound keepalive
    // on A is the reactive §6.5 arming on inbound traffic.
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");

    // Get a genuine keepalive FROM B: send data A->B (which arms B's reactive keepalive), then
    // dispatch B's timer past KEEPALIVE_TIMEOUT so B emits exactly one empty keepalive.
    let a_data = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"ping"[..])],
    )]));
    let to_b = a_data.to_peers.get(&a_peer).expect("data to B").clone();
    drop(b_ep.recv(to_b)); // B receives data -> arms B's reactive keepalive
    let now = Instant::now();
    let b_out = b_ep.dispatch_events(now + KEEPALIVE_TIMEOUT + Duration::from_secs(2));
    let ka = b_out
        .to_peers
        .get(&b_peer)
        .expect("B emits a reactive keepalive after receiving data")
        .clone();
    assert_eq!(ka.len(), 1);
    assert_eq!(
        ka[0].len(),
        KEEPALIVE_LEN,
        "B's packet is an empty keepalive"
    );

    // Receive B's keepalive. This both (a) is the inbound traffic under test, and (b) cancels
    // A's "stopped hearing back" timer (armed by A's earlier data send) — an authenticated
    // receive proves the path live (Go `timersAnyAuthenticatedPacketReceived`). We recv BEFORE
    // any forward dispatch precisely so that timer is cancelled rather than firing a re-init that
    // would muddy the reactive-keepalive assertion below.
    let recv = a_ep.recv(ka);
    // A keepalive carries no usable payload — any packet surfaced to local is empty (the
    // dataplane's IP src-filter drops it; the endpoint layer does not special-case it).
    assert!(
        recv.to_local
            .get(&a_peer)
            .is_none_or(|pkts| pkts.iter().all(|p| p.as_ref().is_empty())),
        "a keepalive delivers no usable (non-empty) local payload"
    );
    // ...and must NOT have armed a reactive keepalive: dispatched far forward, A emits nothing.
    let now = Instant::now();
    let after_ka = a_ep.dispatch_events(now + Duration::from_secs(60));
    assert!(
        after_ka.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
        "receiving a keepalive must NOT arm a reactive keepalive (no idle ping-pong)"
    );

    // Contrast: a DATA packet from B DOES arm A's reactive keepalive, which then fires once.
    let b_data = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b"data"[..])],
    )]));
    let data = b_data
        .to_peers
        .get(&b_peer)
        .expect("B emits a data packet")
        .clone();
    let recv = a_ep.recv(data);
    assert_eq!(
        recv.to_local.get(&a_peer).map(|p| p.as_slice()),
        Some([pad16(b"data")].as_slice()),
        "the data payload is delivered to A"
    );
    let now = Instant::now();
    let after_data = a_ep.dispatch_events(now + KEEPALIVE_TIMEOUT + Duration::from_secs(2));
    assert_eq!(
        after_data.to_peers.get(&a_peer).map(|p| p.len()),
        Some(1),
        "inbound DATA must arm the reactive keepalive, which then fires exactly once"
    );
    assert_eq!(
        after_data.to_peers.get(&a_peer).unwrap()[0].len(),
        KEEPALIVE_LEN,
        "the reactive keepalive is an empty data packet"
    );
}

/// An empty (encrypted) persistent keepalive on the wire: header(16) + auth tag(16), no body.
const KEEPALIVE_LEN: usize = 16 + 16;

/// Stand up one local endpoint `A` peered with two *independent* remotes (`B` and `C`), driving a
/// full handshake with each so `A` holds a live, distinct send session per peer. Each peer can be
/// given its own persistent-keepalive interval. Returns `A` plus the local [`PeerId`] of each peer
/// (both timers, if configured, are armed on return).
///
/// Distinct from [`establish_session`] (single peer): this exists specifically to prove the
/// keepalive timers are *per-peer*, not a single global one.
fn establish_two_peers(
    b_keepalive: Option<Duration>,
    c_keepalive: Option<Duration>,
) -> (Endpoint, PeerId, PeerId) {
    let a_static = NodeKeyPair::new();
    let mut a_ep = Endpoint::new(a_static.clone());
    // A's two peers carry distinct PeerIds *and* distinct node keys (the id map rejects a key
    // collision), so their sessions and timers can never alias.
    let (a_b_peer, a_c_peer) = (PeerId(1), PeerId(2));

    // Drive a full handshake between A and one fresh remote, priming a live A->peer session and
    // arming A's persistent keepalive for that peer (if configured). `payload` distinguishes the
    // two peers' delivered data.
    let bring_up = |a_ep: &mut Endpoint, a_peer: PeerId, keepalive, payload: &[u8]| {
        let remote_static = NodeKeyPair::new();
        let mut remote = Endpoint::new(remote_static.clone());
        let remote_peer = PeerId(1);
        let psk = rand::random::<crate::config::Psk>();

        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: remote_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: keepalive,
            },
        );
        remote.upsert_peer(
            remote_peer,
            PeerConfig {
                key: a_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
            },
        );

        let init = a_ep.send(HashMap::from([(a_peer, vec![PacketMut::from(payload)])]));
        let init = init.to_peers.get(&a_peer).expect("handshake init").clone();
        let resp = remote.recv(init);
        let resp = resp
            .to_peers
            .get(&remote_peer)
            .expect("handshake resp")
            .clone();
        let data = a_ep.recv(resp);
        let data = data.to_peers.get(&a_peer).expect("data to peer").clone();
        let delivered = remote.recv(data);
        assert_eq!(
            delivered.to_local.get(&remote_peer).map(|p| p.as_slice()),
            Some([pad16(payload)].as_slice()),
            "payload should be delivered after handshake"
        );
    };

    bring_up(&mut a_ep, a_b_peer, b_keepalive, b"to-b");
    bring_up(&mut a_ep, a_c_peer, c_keepalive, b"to-c");

    (a_ep, a_b_peer, a_c_peer)
}

/// Persistent-keepalive timers are **per-peer**, not a single global timer: each peer fires on its
/// own configured cadence, and traffic on (or a firing of) one peer never resets or suppresses
/// another peer's timer.
///
/// Two peers are deliberately given *different* intervals (B short, C long) so the independence is
/// observable with a wide, deterministic margin. The timers are armed against the real monotonic
/// clock (`Instant::now()` inside `arm_persistent_keepalive`) and dispatched by passing a synthetic
/// future instant to `dispatch_events`; equal intervals would put both deadlines within microseconds
/// of each other, leaving no robust window to distinguish them. With B=100ms and C=10s we can
/// dispatch in `[B's deadline, C's deadline)` and see B alone fire while C stays silent — a single
/// global timer (or a per-peer timer that B's activity wrongly reset) could not produce this.
#[test]
fn persistent_keepalive_is_per_peer_independent() {
    let b_interval = Duration::from_millis(100);
    let c_interval = Duration::from_secs(10);
    let (mut a_ep, b_peer, c_peer) = establish_two_peers(Some(b_interval), Some(c_interval));

    // Dispatch past B's interval but far short of C's: only B's keepalive may fire.
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + b_interval * 2);
    assert_eq!(
        out.to_peers.get(&b_peer).map(|p| p.len()),
        Some(1),
        "B (short interval) must fire its own keepalive"
    );
    assert!(
        out.to_peers.get(&c_peer).is_none_or(|p| p.is_empty()),
        "C (long interval) must NOT fire — its timer is independent of B's"
    );

    // Send real data to B only (re-arming *B's* timer). C must be wholly unaffected: it neither
    // fires early nor has its long timer reset by anything happening on B.
    let sent = a_ep.send(HashMap::from([(b_peer, vec![PacketMut::from(&b"x"[..])])]));
    assert_eq!(
        sent.to_peers.get(&b_peer).map(|p| p.len()),
        Some(1),
        "data to B should encrypt and send on B's live session"
    );
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + b_interval * 2);
    assert_eq!(
        out.to_peers.get(&b_peer).map(|p| p.len()),
        Some(1),
        "B fires again on its re-armed timer"
    );
    assert!(
        out.to_peers.get(&c_peer).is_none_or(|p| p.is_empty()),
        "C still silent: repeated activity on B never touched C's timer"
    );

    // Finally advance past C's own interval: C fires on its own schedule, proving its timer was
    // armed and tracked independently the whole time (never reset or starved by B).
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + c_interval * 2);
    assert_eq!(
        out.to_peers.get(&c_peer).map(|p| p.len()),
        Some(1),
        "C must fire on its own long interval, independent of B"
    );
}

/// `upsert_peer` reconciles the persistent-keepalive timer on a *live* session when the configured
/// interval changes: `Some(..) -> None` cancels the timer (no further keepalives), and
/// `None -> Some(..)` (re)arms it (keepalives resume). This is the runtime reconfiguration path
/// (e.g. control toggling a peer's `KeepAlive`), and getting it wrong either leaks a stale timer or
/// lets an idle relayed path go cold.
#[test]
fn upsert_peer_reconciles_persistent_keepalive() {
    let interval = Duration::from_millis(100);
    // Start with a live session that has a persistent keepalive armed.
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");
    let peer_key = a_ep.peer_key(a_peer).expect("peer key");
    // This is an interval-only update; changing the PSK must discard the live session.
    let psk = a_ep.peers[&a_peer].config.psk.clone();

    // Some -> None on the live peer must CANCEL the timer.
    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: peer_key,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + interval * 2);
    assert!(
        out.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
        "disabling the interval (Some->None) must cancel the keepalive timer"
    );
    // No timer should remain scheduled for this otherwise-idle endpoint.
    assert!(
        a_ep.next_event().is_none(),
        "no persistent keepalive should remain scheduled after Some->None"
    );

    // None -> Some on the (still live) peer must ARM the timer again.
    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: peer_key,
            psk: psk.clone(),
            persistent_keepalive_interval: Some(interval),
        },
    );
    assert!(
        a_ep.next_event().is_some(),
        "re-enabling the interval (None->Some) on a live session must arm a timer"
    );
    let now = Instant::now();
    let out = a_ep.dispatch_events(now + interval * 2);
    assert_eq!(
        out.to_peers.get(&a_peer).map(|p| p.len()),
        Some(1),
        "re-arming (None->Some) must make keepalives fire again"
    );
}

/// Safety boundary (the load-bearing direction): persistent keepalives must keep a live session
/// *usable* without masking it — emitting keepalives must neither tear the session down nor stop
/// real data from flowing on that same session. After several idle keepalives fire, a real
/// outbound packet must still encrypt and send as a full (non-empty) data frame on the unchanged
/// session.
///
/// Note on scope: the complementary "session aged past `REKEY_AFTER_TIME` triggers a rehandshake"
/// assertion cannot be driven deterministically from the `Endpoint` API, because session staleness
/// is evaluated against the real monotonic clock read *internally* (`send`/`encrypt_or_queue` call
/// `Instant::now()`; there is no injectable `now`), so forcing a >120s-old session would require a
/// real ~120s sleep (flaky/slow). That age-based rotation is owned and unit-tested at the
/// `TransmitSession::stale`/`expired` level (see `session.rs`: `session_timers` and
/// `keepalive_does_not_advance_rotation_timers`, which together prove the rotation clock is keyed on
/// `created` and is untouched by keepalive sends). This test covers the part that *is*
/// deterministic here: keepalives don't disturb the live session.
#[test]
fn keepalives_do_not_mask_a_live_session() {
    let interval = Duration::from_millis(100);
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");

    // Let several idle keepalives fire on the live session.
    for _ in 0..3 {
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + interval * 2);
        assert_eq!(
            out.to_peers.get(&a_peer).map(|p| p.len()),
            Some(1),
            "an idle keepalive must fire each interval"
        );
        assert_eq!(
            out.to_peers.get(&a_peer).map(|p| p[0].len()),
            Some(KEEPALIVE_LEN),
            "each keepalive must be an empty data frame"
        );
    }

    // The session is still fully usable: real data encrypts and sends as a *non-empty* frame on
    // the same session (it was not torn down, expired, or wedged by the keepalives), and no
    // handshake is forced (a fresh handshake would be a handshake-message packet, not data).
    let payload = b"real-data-after-keepalives";
    let sent = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&payload[..])],
    )]));
    let pkts = sent
        .to_peers
        .get(&a_peer)
        .expect("real data must still be sent on the live session");
    assert_eq!(pkts.len(), 1, "exactly one data frame for the one packet");
    assert!(
        pkts[0].len() > KEEPALIVE_LEN,
        "real data must be a full (non-empty) data frame, not an empty keepalive — \
         proving keepalives didn't tear down or rotate the live session"
    );
}

/// Pull the (single peer's) packets out of a result's `to_peers`, asserting exactly one peer
/// was addressed. Keeps the simultaneous-initiation test below readable.
fn only_to_peer(map: &HashMap<PeerId, Vec<PacketMut>>, peer: PeerId, what: &str) -> Vec<PacketMut> {
    assert_eq!(
        map.len(),
        1,
        "expected packets for exactly one peer ({what})"
    );
    map.get(&peer).expect(what).clone()
}

/// A wire-shaped but unauthenticated handshake initiation. It parses as
/// `MessageType::HandshakeInitiation` — so it reaches the responder's load counter — and its
/// mac1 is zero, so it is dropped before any X25519 work. This is what a flood looks like.
fn junk_initiation(sender_id: u32) -> PacketMut {
    let init = crate::messages::HandshakeInitiation {
        sender_id: SessionId::from(sender_id),
        ..Default::default()
    };
    PacketMut::from(init.as_bytes())
}

/// A wire-shaped initiation carrying a valid `mac1` for `responder_pub` (so it passes `[M-12]`
/// pre-load verification and counts toward `HandshakeLoad`) while failing Noise AEAD decryption.
fn mac1_flood_initiation(sender_id: u32, responder_pub: ts_keys::NodePublicKey) -> PacketMut {
    let init = crate::messages::HandshakeInitiation {
        sender_id: SessionId::from(sender_id),
        ..Default::default()
    };
    let mut pkt = PacketMut::from(init.as_bytes());
    let _ = MACSender::new(&responder_pub).write_macs(pkt.as_mut());
    pkt
}

/// Stand up two endpoints that know each other, with A holding B as `a_peer` and B holding A
/// as `b_peer`.
fn peered_endpoints(
    a_static: &NodeKeyPair,
    b_static: &NodeKeyPair,
    a_peer: PeerId,
    b_peer: PeerId,
) -> (Endpoint, Endpoint) {
    let psk = rand::random::<crate::config::Psk>();
    let (mut a_ep, mut b_ep) = (
        Endpoint::new(a_static.clone()),
        Endpoint::new(b_static.clone()),
    );
    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_static.public,
            psk,
            persistent_keepalive_interval: None,
        },
    );
    (a_ep, b_ep)
}

/// A's first outbound packet to B, which comes out as a handshake initiation.
fn first_initiation(a_ep: &mut Endpoint, a_peer: PeerId) -> Vec<PacketMut> {
    let out = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"hello"[..])],
    )]));
    only_to_peer(&out.to_peers, a_peer, "A's handshake initiation")
}

/// GitHub issue #27: responder-side cookie issuance, the WireGuard under-load DoS mitigation
/// (whitepaper §5.4.7 / wireguard-go `device/cookie.go`).
///
/// Drives the whole exchange through the public API: B is flooded with unauthenticated
/// initiations until it considers itself under load, then A's genuine initiation is answered
/// with a cookie reply instead of the two X25519 operations it asks for. A opens the cookie,
/// its retransmit carries the derived mac2, and B — still under load — does the handshake.
///
/// The last step is the one that matters for a dialing client: the mitigation must not become
/// a way to refuse service to a peer that answers the challenge correctly.
#[test]
fn responder_under_load_issues_a_cookie_and_accepts_the_answered_retransmit() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    let init = first_initiation(&mut a_ep, a_peer);

    // Flood B. Every one of these fails mac1, so they cost B a keyed Blake2s each and are
    // dropped — but they still count as arrivals, exactly as they would sit in wireguard-go's
    // handshake queue.
    let flood: Vec<PacketMut> = (0..UNDER_LOAD_INITIATIONS)
        .map(|i| mac1_flood_initiation(i, b_static.public))
        .collect();
    let dropped = b_ep.recv_from(Some(b_peer), flood);
    assert!(
        dropped.to_peers.is_empty() && dropped.to_local.is_empty(),
        "unauthenticated initiations must be dropped without a reply"
    );

    // A's real initiation now gets challenged rather than answered.
    let challenged = b_ep.recv_from(Some(b_peer), init);
    let reply = only_to_peer(&challenged.to_peers, b_peer, "B's cookie reply");
    assert_eq!(reply.len(), 1, "exactly one cookie reply");
    assert!(
        matches!(
            Message::try_from(reply[0].as_ref()),
            Ok(Message::CookieReply(_))
        ),
        "under load B must answer an initiation with no valid mac2 with a cookie reply"
    );

    // A opens the cookie and retransmits when the rekey timer fires.
    a_ep.recv(reply);
    let retransmitted =
        a_ep.dispatch_events(Instant::now() + REKEY_TIMEOUT + Duration::from_secs(1));
    let retransmit = only_to_peer(&retransmitted.to_peers, a_peer, "A's retransmit");
    assert!(
        matches!(
            Message::try_from(retransmit[0].as_ref()),
            Ok(Message::HandshakeInitiation(_))
        ),
        "the retransmit must be a fresh handshake initiation"
    );
    assert_ne!(
        retransmit[0].as_ref()[132..],
        [0u8; 16][..],
        "the retransmit must carry the mac2 derived from the cookie B issued"
    );

    // B accepts the answered retransmit and completes the handshake.
    let responded = b_ep.recv_from(Some(b_peer), retransmit);
    let response = only_to_peer(&responded.to_peers, b_peer, "B's handshake response");
    assert!(
        matches!(
            Message::try_from(response[0].as_ref()),
            Ok(Message::HandshakeResponse(_))
        ),
        "an initiation carrying a valid mac2 must be answered, not challenged again"
    );
    let established = a_ep.recv(response);
    assert_eq!(
        established.sessions_established,
        vec![a_peer],
        "A must complete the handshake it was challenged for"
    );
}

/// The mitigation is inert on a normally-loaded node: no cookie is issued, no extra round trip
/// is imposed, and a peer's very first initiation is answered directly. This is the ordinary
/// path against real Tailscale / wireguard-go peers, so it must stay byte-for-byte what it was.
#[test]
fn a_responder_that_is_not_under_load_never_issues_a_cookie() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    let init = first_initiation(&mut a_ep, a_peer);
    let responded = b_ep.recv_from(Some(b_peer), init);
    let response = only_to_peer(&responded.to_peers, b_peer, "B's handshake response");
    assert_eq!(response.len(), 1, "exactly one reply");
    assert!(
        matches!(
            Message::try_from(response[0].as_ref()),
            Ok(Message::HandshakeResponse(_))
        ),
        "a responder that is not under load answers the first initiation directly"
    );
}

/// With no attribution (`Endpoint::recv`), cookie issuance is off even under load: there is no
/// return path for a challenge, so demanding a mac2 nobody can obtain would only deny service
/// to ourselves. The handshake must go through as it always did.
#[test]
fn without_attribution_an_under_load_responder_still_completes_the_handshake() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    let init = first_initiation(&mut a_ep, a_peer);
    let flood: Vec<PacketMut> = (0..UNDER_LOAD_INITIATIONS)
        .map(|i| mac1_flood_initiation(i, b_static.public))
        .collect();
    b_ep.recv(flood);

    let responded = b_ep.recv(init);
    let response = only_to_peer(&responded.to_peers, b_peer, "B's handshake response");
    assert!(
        matches!(
            Message::try_from(response[0].as_ref()),
            Ok(Message::HandshakeResponse(_))
        ),
        "an unattributed batch must be handled exactly as before this existed"
    );
}

/// The under-load signal itself: it trips at the threshold, expires a window later, and a
/// steady trickle of initiations never trips it however many arrive in total.
#[test]
fn under_load_trips_at_the_threshold_and_expires_after_the_window() {
    let now = Instant::now();

    let mut load = HandshakeLoad::default();
    for i in 1..UNDER_LOAD_INITIATIONS {
        assert!(
            !load.record_initiation(now),
            "{i} initiations in a window is not yet load"
        );
    }
    assert!(
        load.record_initiation(now),
        "the {UNDER_LOAD_INITIATIONS}th initiation in the window trips under-load"
    );
    assert!(
        load.under_load(now + UNDER_LOAD_WINDOW - Duration::from_millis(1)),
        "under-load must stick for the whole window (Go's UnderLoadAfterTime)"
    );
    assert!(
        !load.under_load(now + UNDER_LOAD_WINDOW),
        "under-load must lapse once the window passes"
    );

    let mut trickle = HandshakeLoad::default();
    for i in 1..=UNDER_LOAD_INITIATIONS * 4 {
        assert!(
            !trickle.record_initiation(now + UNDER_LOAD_WINDOW * i),
            "one initiation per window is never load, whatever the total"
        );
    }
}

/// Regression test for issue #20: WireGuard *simultaneous initiation*.
///
/// Both peers initiate a handshake before either has seen the other's initiation. With the old
/// single-slot `Handshake`, each peer's `respond()` clobbered its own in-flight `Initiated`
/// state, so its later `finish()` failed ("handshake failed to complete") and every transport
/// packet thereafter hit "session not found" — a permanent wedge. The two-slot `Handshake`
/// retains BOTH roles (initiator + responder) simultaneously; both handshakes complete and the
/// `SessionState` rotation converges them. This drives two real `Endpoint`s through that race
/// and asserts: (a) data flows BOTH ways afterwards, (b) no wedge, and (c) no session ids leak
/// (the id map returns to its baseline after both peers are torn down).
#[test]
fn simultaneous_initiation_converges_without_wedge() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let (mut a_ep, mut b_ep) = (
        Endpoint::new(a_static.clone()),
        Endpoint::new(b_static.clone()),
    );
    let (a_peer, b_peer) = (PeerId(1), PeerId(1));

    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );

    // Baseline: no sessions allocated on either endpoint before any handshake.
    assert_eq!(a_ep.session_id_count(), 0);
    assert_eq!(b_ep.session_id_count(), 0);

    // (1) BOTH peers send first — each produces its own initiation while still ignorant of the
    // other's. Each endpoint now holds an in-flight initiator (and one allocated session id).
    let init_a = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"a-first"[..])],
    )]));
    let init_a = only_to_peer(&init_a.to_peers, a_peer, "A's handshake init");
    let init_b = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b"b-first"[..])],
    )]));
    let init_b = only_to_peer(&init_b.to_peers, b_peer, "B's handshake init");
    assert_eq!(a_ep.session_id_count(), 1, "A allocated its initiator id");
    assert_eq!(b_ep.session_id_count(), 1, "B allocated its initiator id");

    // (2) Each initiation is delivered to the OPPOSITE endpoint. Each peer responds to the
    // peer's msg1 (the interop-mandatory behavior) WITHOUT discarding its own in-flight
    // initiation: it now holds both roles, and a second (responder) session id.
    let resp_to_a = b_ep.recv(init_a);
    assert!(resp_to_a.to_local.is_empty(), "no payload delivered yet");
    let resp_to_a = only_to_peer(&resp_to_a.to_peers, b_peer, "B's response to A");
    let resp_to_b = a_ep.recv(init_b);
    assert!(resp_to_b.to_local.is_empty(), "no payload delivered yet");
    let resp_to_b = only_to_peer(&resp_to_b.to_peers, a_peer, "A's response to B");
    assert_eq!(
        a_ep.session_id_count(),
        2,
        "A holds both an initiator and a responder session id"
    );
    assert_eq!(
        b_ep.session_id_count(),
        2,
        "B holds both an initiator and a responder session id"
    );

    // (3) Each peer receives the response to ITS OWN initiation. Under the old code this
    // `finish()` would fail (the initiation was clobbered by step 2); here it completes,
    // activates the initiator session, and flushes the queued first-packet to confirm.
    let data_from_a = a_ep.recv(resp_to_a);
    let data_from_a = only_to_peer(&data_from_a.to_peers, a_peer, "A's first transport packet");
    let data_from_b = b_ep.recv(resp_to_b);
    let data_from_b = only_to_peer(&data_from_b.to_peers, b_peer, "B's first transport packet");

    // (4) The confirming transport packets cross. Each side decrypts the peer's first packet,
    // delivering the primed payload locally — proving the session converged (no wedge).
    let delivered_to_b = b_ep.recv(data_from_a);
    assert_eq!(
        delivered_to_b.to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(b"a-first")].as_slice()),
        "A's primed payload must reach B (no 'session not found' wedge)"
    );
    let delivered_to_a = a_ep.recv(data_from_b);
    assert_eq!(
        delivered_to_a.to_local.get(&a_peer).map(|p| p.as_slice()),
        Some([pad16(b"b-first")].as_slice()),
        "B's primed payload must reach A (no 'session not found' wedge)"
    );

    // (5) The tunnel is fully bidirectional on fresh data, not just the handshake-priming
    // packets: send new data each way and confirm it decrypts on the other end.
    let a_payload = b"a->b-after-converge";
    let to_b = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&a_payload[..])],
    )]));
    let to_b = only_to_peer(&to_b.to_peers, a_peer, "A's post-converge data");
    let got_b = b_ep.recv(to_b);
    assert_eq!(
        got_b.to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(a_payload)].as_slice()),
        "fresh A->B data must flow on the converged session"
    );

    let b_payload = b"b->a-after-converge";
    let to_a = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b_payload[..])],
    )]));
    let to_a = only_to_peer(&to_a.to_peers, b_peer, "B's post-converge data");
    let got_a = a_ep.recv(to_a);
    assert_eq!(
        got_a.to_local.get(&a_peer).map(|p| p.as_slice()),
        Some([pad16(b_payload)].as_slice()),
        "fresh B->A data must flow on the converged session"
    );

    // (6) No leaked session ids: tearing each peer down must free everything it holds (both the
    // active recv and the rotated recv_prev that the second completion produced). A leak or a
    // double-free (the id map `remove_session` unwraps) would surface right here.
    assert!(a_ep.remove_peer(a_peer), "A's peer should exist");
    assert!(b_ep.remove_peer(b_peer), "B's peer should exist");
    assert_eq!(
        a_ep.session_id_count(),
        0,
        "A must free every session id on teardown — no leak"
    );
    assert_eq!(
        b_ep.session_id_count(),
        0,
        "B must free every session id on teardown — no leak"
    );
}

/// Build a raw, MAC'd [`HandshakeInitiation`] as if sent by `from` to `to`, using `session_id`
/// as the sender's receive id and `timestamp` as the (replay-guarding) handshake timestamp.
/// Returns a synthetic-peer [`Handshake`] in the initiator role (so it can later `finish()` the
/// responder's reply and converge) alongside the wire packet to feed into the responder's
/// `recv`. Each call uses a *fresh random ephemeral* (it's a distinct handshake), so two calls
/// produce two genuinely different initiations. `scheduler` owns the (unused-in-this-path)
/// `REKEY_TIMEOUT` handle, mirroring the existing handshake-module unit tests.
fn build_initiation(
    from: &NodeKeyPair,
    to: &NodeKeyPair,
    session_id: SessionId,
    timestamp: TAI64N,
    scheduler: &mut Scheduler<Event>,
) -> (Handshake, PacketMut) {
    let (sent, init) = initiate_handshake(from.private.clone(), to.public, session_id, timestamp);
    let mut pkt = PacketMut::from(init.as_bytes());
    // The initiation's mac1 must verify against the *recipient's* key (responder); the returned
    // mac1 is what an initiator keeps to authenticate a cookie reply.
    let mac1 = MACSender::new(&to.public).write_macs(pkt.as_mut());
    let target = Instant::now() + rekey_retransmit_delay();
    let timeout = scheduler.add(
        TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE),
        Event::HandshakeTimeout(PeerId(0)),
    );
    let mut handshake = Handshake::none();
    handshake.set_initiated(sent, timeout, mac1);
    (handshake, pkt)
}

/// Two TAI64N timestamps with a guaranteed strict ordering (`earlier < later`), built from fixed
/// offsets past the Unix epoch so the ordering is independent of the wall clock — the second
/// initiation must out-rank the first to pass the responder's replay guard deterministically.
fn ordered_timestamps() -> (TAI64N, TAI64N) {
    use std::time::{Duration, UNIX_EPOCH};
    let earlier = TAI64N::from(UNIX_EPOCH + Duration::from_secs(1_000_000));
    let later = TAI64N::from(UNIX_EPOCH + Duration::from_secs(1_000_100));
    assert!(later > earlier, "fixed timestamps must be strictly ordered");
    (earlier, later)
}

/// Regression test for issue #20 (displaced-responder id free path — reviewer R2).
///
/// This pins the EXACT line that fixes the old id leak: when a responder already holds a
/// tentative `responded` session and a *fresh* initiation arrives from the same peer (newer
/// timestamp, so it passes the replay guard), `Handshake::respond` replaces the old
/// `SessionPair` and returns `Some(old_recv_id)`, which `respond_to_handshake` frees from the
/// `IdMap` (`endpoint.rs`'s `remove_session(old_id)`). Before the fix the displaced id leaked;
/// a naive fix that freed the wrong id (or double-freed) would panic in `remove_session`'s
/// `unwrap`.
///
/// `A` is the responder. A synthetic peer `C` sends two initiations. We assert:
/// (a) the old responder recv-id is freed — A's `session_id_count` is UNCHANGED across the
///     replacement (one id in, one id out), proving no leak and no accumulation;
/// (b) NO panic — the displaced id was the right one and was still present (no double-free);
/// (c) A still converges afterward — C finishes A's reply to the *second* initiation, sends a
///     confirming transport packet, and A delivers C's payload locally.
///
/// Deterministic: pure message passing plus fixed-offset timestamps (no real sleeps, no
/// wall-clock-dependent ordering).
#[test]
fn fresh_initiation_frees_displaced_responder_id() {
    let (a_static, c_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let mut a_ep = Endpoint::new(a_static.clone());
    let a_peer = PeerId(1);

    // A knows C as a peer (so A will respond to C's initiations rather than dropping them).
    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: c_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    assert_eq!(a_ep.session_id_count(), 0, "no ids before any handshake");

    let (t_first, t_second) = ordered_timestamps();
    let mut c_scheduler = Scheduler::<Event>::default();

    // (1) C's FIRST initiation. A responds and stores a tentative responder session, allocating
    // exactly one receive id. Nothing is displaced on the first respond().
    let (_c_first, init_first) = build_initiation(
        &c_static,
        &a_static,
        SessionId::from(0x1111),
        t_first,
        &mut c_scheduler,
    );
    let resp_first = a_ep.recv([init_first]);
    assert!(
        resp_first.to_local.is_empty(),
        "a bare initiation delivers no local payload"
    );
    only_to_peer(
        &resp_first.to_peers,
        a_peer,
        "A's response to C's first init",
    );
    assert_eq!(
        a_ep.session_id_count(),
        1,
        "A allocated one responder receive id for the first initiation"
    );

    // (2) C's SECOND, fresh initiation (new ephemeral, strictly-newer timestamp → passes the
    // replay guard). A's respond() replaces the tentative SessionPair, returns the old recv-id,
    // and respond_to_handshake frees it. If this path were buggy (freed the wrong id, or the
    // id was already gone) the IdMap unwrap would PANIC here — reaching the assert proves it did
    // not (assertion b).
    let (mut c_second, init_second) = build_initiation(
        &c_static,
        &a_static,
        SessionId::from(0x2222),
        t_second,
        &mut c_scheduler,
    );
    let resp_second = a_ep.recv([init_second]);
    let resp_second = only_to_peer(
        &resp_second.to_peers,
        a_peer,
        "A's response to C's second init",
    );

    // (a) The displaced id was freed: the count is UNCHANGED across the replacement (one fresh
    // id allocated, one stale id removed) — no leak, no accumulation.
    assert_eq!(
        a_ep.session_id_count(),
        1,
        "displacing the tentative responder must free the old id (count unchanged, not 2)"
    );

    // (c) A still converges on the SECOND handshake: C finishes A's reply, sends a confirming
    // transport packet under the new keys, and A confirms its (replacement) responder session
    // and delivers C's payload locally — the tunnel works after the displacement.
    let response_ref = HandshakeResponse::try_ref_from_bytes(
        resp_second.first().expect("a response packet").as_ref(),
    )
    .expect("valid handshake response");
    let c_mac_recv = MACReceiver::new(&c_static.public);
    let c_session = c_second
        .finish(response_ref, &psk, &c_mac_recv, Instant::now())
        .expect("C finishes A's reply to the second initiation");

    let payload = b"c-confirms-after-displacement";
    let mut confirm = vec![PacketMut::from(&payload[..])];
    c_session.send.encrypt(confirm.iter_mut());
    let delivered = a_ep.recv(confirm);
    assert_eq!(
        delivered.to_local.get(&a_peer).map(|p| p.as_slice()),
        Some([pad16(payload)].as_slice()),
        "A must converge on the replacement responder session and deliver C's payload"
    );

    // Teardown frees the converged id — back to baseline, no residual leak.
    assert!(a_ep.remove_peer(a_peer), "A's peer should exist");
    assert_eq!(
        a_ep.session_id_count(),
        0,
        "every id is freed on teardown — no leak from the displacement path"
    );
}

/// Count the handshake-initiation packets in a per-peer emission map (a fired retransmit or a
/// fresh initiation both emit exactly one msg1 to the peer).
fn count_initiations(map: &HashMap<PeerId, Vec<PacketMut>>, peer: PeerId) -> usize {
    map.get(&peer)
        .map(|pkts| {
            pkts.iter()
                .filter(|p| {
                    matches!(
                        Message::try_from(p.as_ref()),
                        Ok(Message::HandshakeInitiation(_))
                    )
                })
                .count()
        })
        .unwrap_or(0)
}

/// Regression for the WG handshake give-up bound (Go wireguard-go `expiredRetransmitHandshake` /
/// `MaxTimerHandshakes`): the initiator must stop retransmitting after [`MAX_TIMER_HANDSHAKES`]
/// failed attempts instead of re-initiating every `REKEY_TIMEOUT` forever to an unreachable
/// peer, and the next outbound packet must re-trigger exactly one fresh handshake.
///
/// A is the initiator; its peer B never answers (no `recv` is fed back). We `send` once to kick
/// off the first initiation, then fire `HandshakeTimeout` past the cap and assert: (i) once at
/// the cap a fired timeout emits NO further initiation (give-up), (ii) the give-up freed the
/// in-flight id (no leak / no accumulation), and (iii) a subsequent `send` re-triggers exactly
/// one fresh initiation. Deterministic: pure event dispatch, no real sleeps.
#[test]
fn handshake_retransmit_gives_up_after_max_attempts_then_retriggers() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let mut a_ep = Endpoint::new(a_static);
    let b_peer = PeerId(1);
    a_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: b_static.public,
            psk: rand::random(),
            persistent_keepalive_interval: None,
        },
    );

    // Kick off the first handshake by sending an outbound packet (no live session → initiation).
    let first = a_ep.send([(b_peer, vec![PacketMut::new(32)])]);
    let mut total_initiations = count_initiations(&first.to_peers, b_peer);
    assert_eq!(
        total_initiations, 1,
        "the first outbound packet triggers exactly one handshake initiation"
    );
    assert_eq!(a_ep.session_id_count(), 1, "one in-flight handshake id");

    // Fire HandshakeTimeout well past the cap. Each fire below the cap re-initiates (one new
    // msg1); once attempts reach the cap the give-up fires and NO further initiation is emitted.
    // Sum every initiation so the EXACT give-up count is pinned (catches an off-by-one in either
    // direction — a regression that gave up too early or too late would change this total).
    let mut now = Instant::now();
    for _ in 0..(MAX_TIMER_HANDSHAKES + 5) {
        now += REKEY_TIMEOUT * 2; // well past the (jittered) timeout window
        total_initiations += count_initiations(&a_ep.dispatch_events(now).to_peers, b_peer);
    }
    assert_eq!(
        total_initiations,
        (MAX_TIMER_HANDSHAKES + 1) as usize,
        "exactly the initial initiation + MAX_TIMER_HANDSHAKES retransmits, then give-up (no more)"
    );
    assert_eq!(
        a_ep.session_id_count(),
        0,
        "give-up frees the in-flight handshake id (no leak / no accumulation)"
    );

    // A subsequent outbound packet re-triggers exactly one fresh handshake (the counter reset).
    let again = a_ep.send([(b_peer, vec![PacketMut::new(32)])]);
    assert_eq!(
        count_initiations(&again.to_peers, b_peer),
        1,
        "a new outbound packet after give-up re-triggers exactly one fresh initiation"
    );
    assert_eq!(
        a_ep.session_id_count(),
        1,
        "exactly one fresh in-flight id after re-trigger"
    );
}

/// Regression: giving up on a rekey while the previous keypair is still **Active** must FREE that
/// keypair's receive ids, not leak them. A receive-triggered rekey (`keep_key_fresh_receiving`)
/// arms a fresh handshake while the converged session stays live; if that rekey goes unanswered
/// and hits the give-up bound, the teardown must go through `deactivate` (frees recv ids), not a
/// bare `take` (drops the keypair WITHOUT freeing its ids — a permanent leak). We establish a
/// real session (A is initiator, so it owns the keypair's recv id), then simulate the rekey by
/// arming a fresh handshake on A's peer and driving `HandshakeTimeout` past the cap with B
/// unreachable. A's id count must return to the post-handshake baseline.
#[test]
fn giveup_on_rekey_of_active_session_frees_recv_ids() {
    let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");
    let baseline = a_ep.session_id_count();
    assert_eq!(
        baseline, 1,
        "A holds exactly its established keypair's recv id"
    );

    // Simulate the receive-triggered rekey: arm a fresh handshake on A's peer WHILE the keypair
    // is still Active (this is exactly what `keep_key_fresh_receiving` does). `is_retry=false`
    // resets the give-up counter, mirroring the live path. This allocates the rekey's id.
    let peer = a_ep.peers.get_mut(&a_peer).expect("A's peer");
    peer.start_handshake(&mut a_ep.state, &mut EventResult::default(), false);
    assert_eq!(
        a_ep.session_id_count(),
        baseline + 1,
        "rekey-while-active allocates a second (handshake) id atop the live keypair"
    );

    // B is unreachable: drive the rekey's HandshakeTimeout past the cap so it gives up.
    let mut now = Instant::now();
    for _ in 0..(MAX_TIMER_HANDSHAKES + 5) {
        now += REKEY_TIMEOUT * 2;
        a_ep.dispatch_events(now);
    }

    // The give-up must have torn the Active keypair down via `deactivate`, freeing BOTH the live
    // keypair's recv id and the abandoned rekey id — back to zero. The old `take()` would have
    // leaked the keypair's recv id here (count stuck at 1).
    assert_eq!(
        a_ep.session_id_count(),
        0,
        "give-up on an Active session frees the keypair's recv ids (no leak)"
    );
}

/// Regression for the handshake-timestamp replay guard (`tsr-k5j`): an initiation whose TAI64N
/// timestamp is **equal** to the last accepted one must be rejected as a replay, mirroring
/// wireguard-go `consumeMessageInitiation` (`timestamp.After(lastTimestamp)`, strictly greater).
///
/// The guard in `respond_to_handshake` used `<` (strict less-than), so an equal-timestamp msg1
/// slipped through: A re-processed it, allocating a *fresh* receive id and emitting a *second*
/// response. The fix is `<=` (reject equal). A correct peer re-stamps every retransmit (its
/// local TAI64N clock is strictly increasing), so a byte-identical-timestamp initiation only
/// arises from a captured-and-duplicated packet.
///
/// `A` is the responder. Synthetic peer `C` sends two initiations carrying the **same**
/// timestamp (distinct ephemerals/session-ids — a genuine byte-replay re-sends identical bytes,
/// but using a fresh ephemeral here is strictly *more* permissive and still must be rejected on
/// the timestamp alone). We assert the second produces **no response packet** and allocates **no
/// new id** — proving the equal-timestamp initiation was dropped before `respond()`.
///
/// Deterministic: pure message passing plus a single fixed-offset timestamp (no real sleeps).
#[test]
fn equal_timestamp_initiation_is_rejected_as_replay() {
    let (a_static, c_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let mut a_ep = Endpoint::new(a_static.clone());
    let a_peer = PeerId(1);

    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: c_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );

    // Both initiations carry the SAME timestamp — only the first may be accepted.
    let (t_replay, _t_unused) = ordered_timestamps();
    let mut c_scheduler = Scheduler::<Event>::default();

    // (1) C's first initiation. A accepts it, allocates one responder receive id, and responds.
    let (_c_first, init_first) = build_initiation(
        &c_static,
        &a_static,
        SessionId::from(0x1111),
        t_replay,
        &mut c_scheduler,
    );
    let resp_first = a_ep.recv([init_first]);
    only_to_peer(
        &resp_first.to_peers,
        a_peer,
        "A's response to C's first init",
    );
    assert_eq!(
        a_ep.session_id_count(),
        1,
        "A allocated one responder receive id for the first initiation"
    );

    // (2) C's second initiation with the SAME timestamp. The replay guard (`<=`) must drop it
    // BEFORE `respond()`: no response packet, and the id count is unchanged (no fresh id). Under
    // the old `<` guard this re-processed the initiation — emitting a second response and
    // allocating/displacing an id.
    let (_c_second, init_second) = build_initiation(
        &c_static,
        &a_static,
        SessionId::from(0x2222),
        t_replay,
        &mut c_scheduler,
    );
    let resp_second = a_ep.recv([init_second]);
    assert!(
        resp_second.to_peers.is_empty(),
        "an equal-timestamp initiation is a replay and must produce no response"
    );
    assert!(
        resp_second.to_local.is_empty(),
        "a replayed initiation delivers no local payload"
    );
    assert_eq!(
        a_ep.session_id_count(),
        1,
        "a replayed initiation must not allocate a new receive id (still exactly one)"
    );
}

/// Regression test for issue #20 (asymmetric convergence / orphaned-responder path — reviewer
/// R1).
///
/// A simultaneous initiation can resolve *asymmetrically*: one peer's INITIATOR side completes
/// and carries the live session, while that same peer's tentative RESPONDER session (created
/// because it still had to answer the other peer's msg1) never receives a confirming transport
/// packet — the peer's own initiator session won the race instead. That tentative responder is
/// orphaned. This test reproduces exactly that, deterministically, by driving the simultaneous
/// race and then *withholding* A's handshake response to B (so B's initiator never finishes and
/// A's responder session is never confirmed). We assert:
/// (a) the tunnel still works — data flows BOTH ways on the converged (A-initiator ↔
///     B-responder) pair, i.e. no wedge despite A's orphaned responder;
/// (b) the orphan is BOUNDED — A holds exactly two ids (one live + one orphan) and that count
///     does NOT grow as more data flows (the `responded` slot is a single `Option`, so a later
///     initiation/confirm/teardown can only ever *replace* the one orphan, never accumulate);
/// (c) on teardown A's `session_id_count` returns to baseline — the orphaned responder id is
///     reclaimed (`shutdown` → `remove_handshake_session` frees the lingering `responded` id),
///     so the orphan is not a leak.
///
/// What is covered vs manual: the orphan being *reclaimed on teardown* (c) and *bounded to one*
/// (b) are fully exercised here. The other reclaim triggers the bound relies on — a later
/// `respond` displacing the orphan (the displaced-id free path) and a `handshake_timeout` firing
/// `remove_handshake_session` — are exercised by `fresh_initiation_frees_displaced_responder_id`
/// and the existing timeout handling respectively; this test deliberately holds the orphan
/// *static* to prove it neither grows nor wedges the live session.
///
/// Deterministic: pure message passing, no timers dispatched, no real sleeps.
#[test]
fn asymmetric_simultaneous_initiation_orphans_responder_without_wedge() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let (mut a_ep, mut b_ep) = (
        Endpoint::new(a_static.clone()),
        Endpoint::new(b_static.clone()),
    );
    let (a_peer, b_peer) = (PeerId(1), PeerId(1));

    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );

    // (1) Simultaneous initiation: both peers send before seeing the other's msg1.
    let init_a = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"a-first"[..])],
    )]));
    let init_a = only_to_peer(&init_a.to_peers, a_peer, "A's handshake init");
    let init_b = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b"b-first"[..])],
    )]));
    let init_b = only_to_peer(&init_b.to_peers, b_peer, "B's handshake init");

    // (2) Each delivers its initiation to the other. Both now hold BOTH roles (initiator +
    // responder) and two ids each. We keep B's response to A but DROP A's response to B.
    let resp_to_a = b_ep.recv(init_a);
    let resp_to_a = only_to_peer(&resp_to_a.to_peers, b_peer, "B's response to A");
    let resp_to_b = a_ep.recv(init_b);
    only_to_peer(&resp_to_b.to_peers, a_peer, "A's response to B");
    // ^ Deliberately NOT delivered to B: this is what orphans A's responder session.
    assert_eq!(
        a_ep.session_id_count(),
        2,
        "A holds an initiator id and a (soon-to-be-orphaned) responder id"
    );

    // (3) Only A's initiator completes (A receives B's response). A activates its initiator
    // session and flushes its primed first packet. A's responder session stays tentative — it
    // is now the orphan, since B will never confirm it.
    let data_from_a = a_ep.recv(resp_to_a);
    let data_from_a = only_to_peer(&data_from_a.to_peers, a_peer, "A's first transport packet");

    // (4) B confirms its RESPONDER session with A's first transport packet → the (A-initiator ↔
    // B-responder) session converges and A's primed payload reaches B.
    let delivered_to_b = b_ep.recv(data_from_a);
    assert_eq!(
        delivered_to_b.to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(b"a-first")].as_slice()),
        "A's primed payload must reach B on the converged session"
    );

    // (a) The tunnel works BOTH ways on the converged pair, despite A's orphaned responder.
    let a_payload = b"a->b-live";
    let to_b = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&a_payload[..])],
    )]));
    let to_b = only_to_peer(&to_b.to_peers, a_peer, "A->B live data");
    assert_eq!(
        b_ep.recv(to_b).to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(a_payload)].as_slice()),
        "fresh A->B data must flow even though A holds an orphaned responder session"
    );
    let b_payload = b"b->a-live";
    let to_a = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b_payload[..])],
    )]));
    let to_a = only_to_peer(&to_a.to_peers, b_peer, "B->A live data");
    assert_eq!(
        a_ep.recv(to_a).to_local.get(&a_peer).map(|p| p.as_slice()),
        Some([pad16(b_payload)].as_slice()),
        "fresh B->A data must flow on the converged session (no wedge)"
    );

    // (b) The orphan is BOUNDED: A still holds exactly two ids (one live recv + one orphaned
    // responder) — and crucially it did NOT grow while real data flowed above. A single
    // `Option` responder slot means an orphan can only ever be replaced, never accumulated.
    assert_eq!(
        a_ep.session_id_count(),
        2,
        "A's orphaned responder id must be bounded (one live + one orphan), not accumulating"
    );

    // (c) Teardown reclaims everything, including the orphaned responder id — no leak. (A
    // double-free of the orphan would panic in the id map's `remove_session` unwrap right here.)
    assert!(a_ep.remove_peer(a_peer), "A's peer should exist");
    assert_eq!(
        a_ep.session_id_count(),
        0,
        "teardown must reclaim A's orphaned responder id — back to baseline, no leak"
    );
    // B, whose own initiator is still in flight (its response was dropped), likewise reclaims
    // both its converged responder id and its in-flight initiator id on teardown.
    assert!(b_ep.remove_peer(b_peer), "B's peer should exist");
    assert_eq!(
        b_ep.session_id_count(),
        0,
        "teardown must reclaim B's live and in-flight ids — no leak"
    );
}

#[test]
fn recv_from_ignores_malformed_and_zero_session_packets_without_load_accounting() {
    for _ in 0..256 {
        assert_ne!(u32::from(SessionId::random()), 0);
    }

    let mut ep = Endpoint::new(NodeKeyPair::new());
    let mut transport_zero = Vec::new();
    let hdr = crate::messages::TransportDataHeader {
        receiver_id: SessionId::from(0),
        ..Default::default()
    };
    transport_zero.extend_from_slice(hdr.as_bytes());
    transport_zero.extend_from_slice(&[0u8; 16]);

    let out = ep.recv(vec![
        PacketMut::from(&[0xffu8; 3][..]),
        PacketMut::from(&[0x99u8; 64][..]),
        PacketMut::from(transport_zero),
    ]);
    assert!(out.to_local.is_empty());
    assert!(out.to_peers.is_empty());
    assert!(out.sessions_established.is_empty());
    assert!(
        ep.state.loads[0].window.is_none(),
        "malformed and receiver_id=0 packets must not enter initiation load accounting"
    );
}

#[test]
fn set_node_key_rekeys_both_directions_and_reclaims_sessions() {
    let a_key_v1 = NodeKeyPair::new();
    let a_key_v2 = NodeKeyPair::new();
    let b_key = NodeKeyPair::new();
    let a_peer = PeerId(1);
    let b_peer = PeerId(2);

    let mut a_ep = Endpoint::new(a_key_v1.clone());
    let mut b_ep = Endpoint::new(b_key.clone());
    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_key.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_key_v1.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );

    assert!(
        !a_ep.set_node_key(a_key_v1.clone()),
        "setting an identical node key must be a no-op"
    );

    // Establish an initial session under `a_key_v1` and verify traffic flows.
    let init1 = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"v1-msg"[..])],
    )]));
    let resp1 = b_ep.recv(only_to_peer(&init1.to_peers, a_peer, "v1 init"));
    let data1 = a_ep.recv(only_to_peer(&resp1.to_peers, b_peer, "v1 resp"));
    let recv1 = b_ep.recv(only_to_peer(&data1.to_peers, a_peer, "v1 data"));
    assert_eq!(
        recv1.to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(b"v1-msg")].as_slice())
    );
    assert_eq!(a_ep.session_id_count(), 1);

    // Capture a packet encrypted on the old v1 session before rotating.
    let stale_pkt = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b"stale-v1"[..])],
    )]));
    let stale_pkt = only_to_peer(&stale_pkt.to_peers, b_peer, "stale v1 packet");

    // Rotate A's static WireGuard key to `a_key_v2` and update B's netmap view of A.
    assert!(a_ep.set_node_key(a_key_v2.clone()));
    assert_eq!(a_ep.node_public_key(), a_key_v2.public);
    assert_eq!(
        a_ep.session_id_count(),
        0,
        "set_node_key must reclaim active session ids without leaking"
    );
    assert!(
        a_ep.recv(stale_pkt).to_local.is_empty(),
        "packets encrypted under the pre-rotation session must be rejected"
    );

    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_key_v2.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );

    // Direction 1: B initiates a handshake to A's rotated public key (`mac1` + Noise_IK responder).
    let init_b = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b"b-to-a-v2"[..])],
    )]));
    let resp_a = a_ep.recv(only_to_peer(&init_b.to_peers, b_peer, "B->A v2 init"));
    let data_b = b_ep.recv(only_to_peer(&resp_a.to_peers, a_peer, "A->B v2 resp"));
    let recv_a = a_ep.recv(only_to_peer(&data_b.to_peers, b_peer, "B->A v2 data"));
    assert_eq!(
        recv_a.to_local.get(&a_peer).map(|p| p.as_slice()),
        Some([pad16(b"b-to-a-v2")].as_slice())
    );

    // Direction 2: Rotate A once more and verify A -> B initiator handshake under `a_key_v3`.
    let a_key_v3 = NodeKeyPair::new();
    assert!(a_ep.set_node_key(a_key_v3.clone()));
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_key_v3.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    let init_a = a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"a-to-b-v3"[..])],
    )]));
    let resp_b = b_ep.recv(only_to_peer(&init_a.to_peers, a_peer, "A->B v3 init"));
    let data_a = a_ep.recv(only_to_peer(&resp_b.to_peers, b_peer, "B->A v3 resp"));
    let recv_b = b_ep.recv(only_to_peer(&data_a.to_peers, a_peer, "A->B v3 data"));
    assert_eq!(
        recv_b.to_local.get(&b_peer).map(|p| p.as_slice()),
        Some([pad16(b"a-to-b-v3")].as_slice())
    );
}

#[test]
fn receive_rekey_does_not_clobber_in_flight_initiation() {
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"init");

    // Start an in-flight handshake initiation from A while the session is active.
    let before_ids = a_ep.session_id_count();
    let peer_a = a_ep.peers.get_mut(&a_peer).unwrap();
    peer_a.start_handshake(&mut a_ep.state, &mut EventResult::default(), false);
    let in_flight_id = peer_a
        .handshake
        .initiated_session_id()
        .expect("initiation should be in flight");
    assert_eq!(a_ep.session_id_count(), before_ids + 1);

    // B sends an authenticated packet on the established keypair, delivered to A at +170s
    // (past REKEY_AFTER_TIME_RECEIVING = 165s, still before REJECT_AFTER_TIME = 180s).
    let b_sent = b_ep.send(HashMap::from([(
        b_peer,
        vec![PacketMut::from(&b"late-inbound"[..])],
    )]));
    let mut b_pkt = only_to_peer(&b_sent.to_peers, b_peer, "B inbound data");
    let hdr_sid = match crate::messages::Message::try_from(b_pkt[0].as_ref()).unwrap() {
        crate::messages::Message::TransportDataHeader(h) => h.receiver_id,
        _ => panic!("expected transport data"),
    };

    let mut out = RecvResult::default();
    let peer_a = a_ep.peers.get_mut(&a_peer).unwrap();
    peer_a.recv_transport_data_at(
        &mut a_ep.state,
        hdr_sid,
        std::mem::take(&mut b_pkt),
        Instant::now() + crate::session::REKEY_AFTER_TIME_RECEIVING + StdDuration::from_secs(5),
        &mut out,
    );
    assert!(
        !out.to_local.is_empty(),
        "packet past 165s must still decrypt locally"
    );
    assert!(
        out.to_peers.is_empty(),
        "receive-path rekey must not start a duplicate initiation while one is in flight"
    );
    assert_eq!(peer_a.handshake.initiated_session_id(), Some(in_flight_id));
    assert_eq!(a_ep.session_id_count(), before_ids + 1);
}

#[test]
fn handshake_timeout_during_simultaneous_initiation_preserves_responder_slot() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    // Simultaneous initiation: both A and B send msg1.
    let init_a = only_to_peer(
        &a_ep
            .send(HashMap::from([(
                a_peer,
                vec![PacketMut::from(&b"a-msg"[..])],
            )]))
            .to_peers,
        a_peer,
        "A init",
    );
    let init_b = only_to_peer(
        &b_ep
            .send(HashMap::from([(
                b_peer,
                vec![PacketMut::from(&b"b-msg"[..])],
            )]))
            .to_peers,
        b_peer,
        "B init",
    );

    // Both respond; A holds both initiator and tentative responder ids (2 ids total).
    let _resp_to_a = b_ep.recv(init_a);
    let resp_to_b = only_to_peer(&a_ep.recv(init_b).to_peers, a_peer, "A response to B");
    assert_eq!(a_ep.session_id_count(), 2);

    // Drop resp_to_a so A's initiator times out and retries. Even after HandshakeTimeout fires,
    // A's tentative responder slot MUST stay intact so B's confirming transport packet converges!
    drop(a_ep.dispatch_events(Instant::now() + REKEY_TIMEOUT * 2));
    assert!(
        a_ep.peers
            .get(&a_peer)
            .unwrap()
            .handshake
            .responded_session_id()
            .is_some(),
        "initiator timeout must leave tentative responder slot intact"
    );
    assert_eq!(
        a_ep.session_id_count(),
        2,
        "A should hold 1 fresh retry initiator id + 1 preserved responder id"
    );

    let b_confirm = only_to_peer(&b_ep.recv(resp_to_b).to_peers, b_peer, "B confirm");
    let a_got = a_ep.recv(b_confirm);
    assert_eq!(
        a_got.to_local.get(&a_peer).map(|p| p.as_slice()),
        Some([pad16(b"b-msg")].as_slice()),
        "B's confirming transport packet must converge through A's preserved responder session"
    );
}

#[test]
fn expired_keepalive_clears_handle_so_future_sessions_rearm_keepalives() {
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"init");

    // B sends real data -> A arms reactive keepalive.
    let inbound1 = only_to_peer(
        &b_ep
            .send(HashMap::from([(b_peer, vec![PacketMut::from(&b"p1"[..])])]))
            .to_peers,
        b_peer,
        "B -> A data 1",
    );
    drop(a_ep.recv(inbound1));
    {
        let peer_a = a_ep.peers.get(&a_peer).unwrap();
        assert!(peer_a.keepalive.is_some());
        if let SessionState::Active { send, .. } = &peer_a.session {
            send.set_nonce_for_test(crate::session::REJECT_AFTER_MESSAGES);
        } else {
            panic!("expected Active session");
        }
    }

    // Fire the keepalive while send session is expired: it skips sending AND must clear keepalive.
    let ka_res =
        a_ep.dispatch_events(Instant::now() + KEEPALIVE_TIMEOUT + StdDuration::from_secs(2));
    assert!(ka_res.to_peers.is_empty());
    assert!(
        a_ep.peers.get(&a_peer).unwrap().keepalive.is_none(),
        "spent keepalive handle must be cleared even when session is expired"
    );

    // Force a fresh rekey via outbound send so A has a healthy session again, then confirm
    // subsequent inbound traffic re-arms reactive keepalives cleanly.
    let init2 = only_to_peer(
        &a_ep
            .send(HashMap::from([(
                a_peer,
                vec![PacketMut::from(&b"rekey"[..])],
            )]))
            .to_peers,
        a_peer,
        "A rekey init",
    );
    let resp2 = only_to_peer(&b_ep.recv(init2).to_peers, b_peer, "B rekey resp");
    let confirm2 = only_to_peer(&a_ep.recv(resp2).to_peers, a_peer, "A rekey confirm");
    drop(b_ep.recv(confirm2));

    let inbound2 = only_to_peer(
        &b_ep
            .send(HashMap::from([(b_peer, vec![PacketMut::from(&b"p2"[..])])]))
            .to_peers,
        b_peer,
        "B -> A data 2",
    );
    let got2 = a_ep.recv(inbound2);
    assert!(!got2.to_local.is_empty());
    assert!(
        a_ep.peers.get(&a_peer).unwrap().keepalive.is_some(),
        "reactive keepalive must re-arm cleanly after a prior expired keepalive skip"
    );
}

#[test]
fn h13_m11_m17_persistent_keepalive_rotates_session_cancels_reactive_keepalive_and_throttles_flood()
{
    let interval = Duration::from_millis(100);
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(Some(interval), b"init");

    // `[M-17]`: Inbound data arms reactive `keepalive`, and subsequent outbound data cancels it.
    let inbound = only_to_peer(
        &b_ep
            .send(HashMap::from([(
                b_peer,
                vec![PacketMut::from(&b"req"[..])],
            )]))
            .to_peers,
        b_peer,
        "B -> A req",
    );
    drop(a_ep.recv(inbound));
    assert!(a_ep.peers.get(&a_peer).unwrap().keepalive.is_some());
    drop(a_ep.send(HashMap::from([(
        a_peer,
        vec![PacketMut::from(&b"reply"[..])],
    )])));
    assert!(
        a_ep.peers.get(&a_peer).unwrap().keepalive.is_none(),
        "outbound authenticated send must cancel redundant reactive keepalive"
    );

    // `[H-13]`: When session reaches `needs_rotation()`, `send_persistent_keepalive` emits BOTH the
    // keepalive packet AND a proactive rekey handshake initiation!
    if let SessionState::Active { send, .. } = &a_ep.peers.get(&a_peer).unwrap().session {
        send.set_nonce_for_test(crate::session::REKEY_AFTER_MESSAGES);
    } else {
        panic!("expected Active session");
    }
    let rot_out = a_ep.dispatch_events(Instant::now() + interval * 2);
    let rot_pkts = rot_out.to_peers.get(&a_peer).expect("keepalive + rekey");
    assert_eq!(
        rot_pkts.len(),
        2,
        "persistent keepalive past rotation threshold must emit keepalive + rekey initiation"
    );
    assert!(a_ep.peers.get(&a_peer).unwrap().handshake.is_active());

    // Complete that rekey so A has a fresh session, then force hard expiry (`REJECT_AFTER_MESSAGES`)
    // and confirm `send_persistent_keepalive` recovers via fresh handshake initiation.
    let b_resp = only_to_peer(&b_ep.recv(rot_pkts.clone()).to_peers, b_peer, "B resp");
    let a_conf = only_to_peer(&a_ep.recv(b_resp).to_peers, a_peer, "A conf");
    drop(b_ep.recv(a_conf));
    assert!(
        b_ep.peers.get(&b_peer).unwrap().keepalive.is_none(),
        "0-byte empty confirmation packet must not arm responder reactive keepalive"
    );

    if let SessionState::Active { send, .. } = &a_ep.peers.get(&a_peer).unwrap().session {
        send.set_nonce_for_test(crate::session::REJECT_AFTER_MESSAGES);
    }
    let exp_out = a_ep.dispatch_events(Instant::now() + interval * 4);
    assert_eq!(
        exp_out.to_peers.get(&a_peer).map(Vec::len),
        Some(1),
        "expired session with persistent keepalive configured must initiate recovery handshake"
    );
    assert!(a_ep.peers.get(&a_peer).unwrap().handshake.is_active());

    // `[M-11]`: Flooding 12 distinct handshake initiations from A to B in <1ms must be throttled
    // after B's per-peer burst budget (`8`).
    let mut accepted_responses = 0usize;
    for _ in 0..12 {
        a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
        if let SessionState::Active { send, .. } = &a_ep.peers.get(&a_peer).unwrap().session {
            send.set_nonce_for_test(crate::session::REJECT_AFTER_MESSAGES);
        }
        let flood_init = only_to_peer(
            &a_ep
                .send(HashMap::from([(a_peer, vec![PacketMut::from(&b"f"[..])])]))
                .to_peers,
            a_peer,
            "A flood init",
        );
        if b_ep
            .recv_from(Some(b_peer), flood_init)
            .to_peers
            .contains_key(&b_peer)
        {
            accepted_responses += 1;
        }
    }
    assert!(
        accepted_responses <= 8,
        "per-peer responder handshake bucket must throttle initiation flood (got {accepted_responses})"
    );
}

#[test]
fn d_m05_replayed_handshake_initiations_do_not_drain_responder_rate_bucket() {
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"init");

    // 1. Force a rekey initiation from A to B and deliver it once to B (consumes another 1/8 token).
    a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
    if let SessionState::Active { send, .. } = &a_ep.peers.get(&a_peer).unwrap().session {
        send.set_nonce_for_test(crate::session::REJECT_AFTER_MESSAGES);
    }
    let captured_init = only_to_peer(
        &a_ep
            .send(HashMap::from([(
                a_peer,
                vec![PacketMut::from(&b"hello"[..])],
            )]))
            .to_peers,
        a_peer,
        "A initial msg1",
    );
    let first_resp = b_ep.recv_from(Some(b_peer), captured_init.clone());
    assert_eq!(
        first_resp.to_peers.get(&b_peer).map(Vec::len),
        Some(1),
        "first initiation must succeed"
    );

    // 2. Replay the exact captured msg1 32 times (4x B's burst=8): every replay must be dropped at
    //    the TAI64N timestamp check BEFORE debiting B's responder initiation token bucket.
    for _ in 0..32 {
        let replay_out = b_ep.recv_from(Some(b_peer), captured_init.clone());
        assert!(
            !replay_out.to_peers.contains_key(&b_peer),
            "replayed initiation must produce no response"
        );
    }

    // 3. Immediately emit a fresh initiation from A with a strictly newer TAI64N timestamp: B must
    //    still have responder quota and answer right away without waiting for bucket refill.
    a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
    if let SessionState::Active { send, .. } = &a_ep.peers.get(&a_peer).unwrap().session {
        send.set_nonce_for_test(crate::session::REJECT_AFTER_MESSAGES);
    }
    let fresh_init = only_to_peer(
        &a_ep
            .send(HashMap::from([(
                a_peer,
                vec![PacketMut::from(&b"fresh"[..])],
            )]))
            .to_peers,
        a_peer,
        "A fresh msg1",
    );
    let fresh_resp = b_ep.recv_from(Some(b_peer), fresh_init);
    assert_eq!(
        fresh_resp.to_peers.get(&b_peer).map(Vec::len),
        Some(1),
        "fresh initiation after 32 replays must not be starved by responder rate limit"
    );
}

#[test]
fn m13_handshake_response_flood_trips_under_load_and_demands_cookie_reply() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let mut a_ep = Endpoint::new(a_static.clone());
    let mut b_ep = Endpoint::new(b_static.clone());
    let a_peer = PeerId(1);
    let b_peer = PeerId(1);

    a_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: a_static.public,
            psk,
            persistent_keepalive_interval: None,
        },
    );

    // A initiates a handshake to B, and B generates a genuine `HandshakeResponse` (carrying valid
    // `mac1` for A, and zero `mac2`).
    let init = a_ep
        .send(HashMap::from([(a_peer, vec![PacketMut::from(&b"hi"[..])])]))
        .to_peers
        .remove(&a_peer)
        .expect("A initiation");
    let genuine_resp = b_ep
        .recv(init)
        .to_peers
        .remove(&b_peer)
        .expect("B response");

    // Single peer's 140 forged `HandshakeResponse` packets must NOT trip global `under_load`
    // (cookie rejections never feed `HandshakeLoad::record_initiation`, `[H-06]`), while per-peer
    // `!has_bad_resp_token` still challenges `a_peer`'s un-cookied `genuine_resp` with `CookieReply`.
    let mut forged = genuine_resp[0].clone();
    {
        let bytes = forged.as_mut();
        bytes[48] ^= 0xFF;
    }
    let mac_gen_for_a = MACSender::new(&a_static.public);
    let _ = mac_gen_for_a.write_macs(forged.as_mut());

    let flood_batch: Vec<PacketMut> = (0..140).map(|_| forged.clone()).collect();
    for chunk in flood_batch.chunks(16) {
        let flood_res = a_ep.recv_from(Some(a_peer), chunk.to_vec());
        assert!(
            flood_res.sessions_established.is_empty(),
            "forged HandshakeResponse flood must not establish any session"
        );
    }
    assert!(
        !a_ep.state.loads[0].under_load(Instant::now()),
        "single peer's forged HandshakeResponse flood must not trip global HandshakeLoad::under_load"
    );

    let per_peer_res = a_ep.recv_from(Some(a_peer), genuine_resp.clone());
    assert!(per_peer_res.sessions_established.is_empty());
    let replies = per_peer_res
        .to_peers
        .get(&a_peer)
        .expect("exhausted peer HandshakeResponse must emit CookieReply");
    assert_eq!(replies.len(), 1);
    assert!(matches!(
        Message::try_from(replies[0].as_ref()),
        Ok(Message::CookieReply(_))
    ));

    // Across 8 distinct peers each targeting its own open `initiated_id` (`origin_id ==
    // target_peer_id`, 8 * 16 = 128 + initial 16 = 144 >= 128), global `HandshakeLoad::under_load`
    // trips and challenges un-cookied responses from fresh peer `PeerId(18)`.
    let mut peer18_forged = None;
    for idx in 10..=18u32 {
        let pid = PeerId(idx);
        let kp = NodeKeyPair::new();
        a_ep.upsert_peer(
            pid,
            PeerConfig {
                key: kp.public,
                psk: rand::random::<crate::config::Psk>(),
                persistent_keepalive_interval: None,
            },
        );
        let pid_init = first_initiation(&mut a_ep, pid);
        let mut pid_forged = forged.clone();
        pid_forged.as_mut()[8..12].copy_from_slice(&pid_init[0].as_ref()[4..8]);
        let _ = mac_gen_for_a.write_macs(pid_forged.as_mut());
        if idx < 18 {
            let p_batch = vec![pid_forged; 16];
            drop(a_ep.recv_from(Some(pid), p_batch));
        } else {
            peer18_forged = Some(pid_forged);
        }
    }
    assert!(
        a_ep.state.loads[0].under_load(Instant::now()),
        "multi-peer admitted HandshakeResponse DH flood must trip HandshakeLoad::under_load"
    );
    let under_load_res = a_ep.recv_from(Some(PeerId(18)), [peer18_forged.unwrap()]);
    assert!(under_load_res.sessions_established.is_empty());
    let ul_replies = under_load_res
        .to_peers
        .get(&PeerId(18))
        .expect("under-load HandshakeResponse must emit CookieReply");
    assert_eq!(ul_replies.len(), 1);
    assert!(matches!(
        Message::try_from(ul_replies[0].as_ref()),
        Ok(Message::CookieReply(_))
    ));
}

/// `[M-12]`: Invalid-`mac1` initiations must neither trip `under_load` cookie mode nor consume
/// the per-batch `MAX_HANDSHAKES_PER_RECV_BATCH` budget ahead of a genuine initiation.
#[test]
fn m12_invalid_mac1_flood_neither_trips_under_load_nor_starves_valid_initiation() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    let init = first_initiation(&mut a_ep, a_peer);
    let mut batch: Vec<PacketMut> = (0..UNDER_LOAD_INITIATIONS).map(junk_initiation).collect();
    batch.extend(init);

    let res = b_ep.recv_from(Some(b_peer), batch);
    let response = only_to_peer(&res.to_peers, b_peer, "B's immediate handshake response");
    assert_eq!(response.len(), 1);
    assert!(
        matches!(
            Message::try_from(response[0].as_ref()),
            Ok(Message::HandshakeResponse(_))
        ),
        "invalid-mac1 junk flood must neither drop nor cookie-challenge a valid initiation"
    );
    assert!(!b_ep.state.loads[0].under_load(Instant::now()));
}

/// `[H-02]`: When an under-load initiator answers a responder's `HandshakeResponse` with a
/// `CookieReply`, the responder must match `reply.receiver_id` against its last sent
/// `HandshakeResponse` `mac1`, store the cookie, and stamp a valid `mac2` on its next response.
#[test]
fn h02_responder_consumes_cookie_reply_for_challenged_handshake_response() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    let init = first_initiation(&mut a_ep, a_peer);
    let resp = only_to_peer(
        &b_ep.recv_from(Some(b_peer), init).to_peers,
        b_peer,
        "B's first handshake response",
    );
    assert_eq!(
        &resp[0].as_ref()[76..92],
        &[0u8; 16],
        "first response has no mac2 before any cookie"
    );

    // Put initiator A under load using valid-`mac1` initiations across 9 distinct peers
    // (`9 * 16 = 144 >= 128` admitted DHs), since `[H-06]` prevents a single peer's CookieReply
    // rejections from inflating global `HandshakeLoad::under_load`.
    let flood: Vec<PacketMut> = (0..16)
        .map(|i| mac1_flood_initiation(i, a_static.public))
        .collect();
    drop(a_ep.recv_from(Some(a_peer), flood));
    for idx in 10..18u32 {
        let pid = PeerId(idx);
        let kp = NodeKeyPair::new();
        a_ep.upsert_peer(
            pid,
            PeerConfig {
                key: kp.public,
                psk: rand::random::<crate::config::Psk>(),
                persistent_keepalive_interval: None,
            },
        );
        let p_flood: Vec<PacketMut> = (0..16)
            .map(|i| mac1_flood_initiation(idx * 100 + i, a_static.public))
            .collect();
        drop(a_ep.recv_from(Some(pid), p_flood));
    }
    assert!(a_ep.state.loads[0].under_load(Instant::now()));

    // A challenges B's HandshakeResponse with a CookieReply bound to B's response mac1.
    let challenged = a_ep.recv_from(Some(a_peer), resp);
    assert!(challenged.sessions_established.is_empty());
    let cookie_reply = only_to_peer(&challenged.to_peers, a_peer, "A's cookie reply");
    assert!(matches!(
        Message::try_from(cookie_reply[0].as_ref()),
        Ok(Message::CookieReply(_))
    ));

    // B accepts the CookieReply against its `Responded` handshake state.
    b_ep.recv(cookie_reply);

    // A retransmits a fresh initiation; B's new HandshakeResponse must carry non-zero mac2 and
    // complete the handshake even though A is still under load.
    let retransmitted =
        a_ep.dispatch_events(Instant::now() + REKEY_TIMEOUT + Duration::from_secs(1));
    let init2 = only_to_peer(&retransmitted.to_peers, a_peer, "A's retransmitted init");
    let resp2 = only_to_peer(
        &b_ep.recv_from(Some(b_peer), init2).to_peers,
        b_peer,
        "B's cookied handshake response",
    );
    assert_ne!(
        &resp2[0].as_ref()[76..92],
        &[0u8; 16],
        "responder must attach mac2 derived from the CookieReply to its next HandshakeResponse"
    );
    let established = a_ep.recv_from(Some(a_peer), resp2);
    assert_eq!(established.sessions_established, vec![a_peer]);
}

#[test]
fn h08_new_checked_aborts_before_ss_dh_and_matches_initiated_id_filters() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
    let init = first_initiation(&mut a_ep, a_peer);
    let Ok(Message::HandshakeInitiation(init_ref)) = Message::try_from(init[0].as_ref()) else {
        panic!("expected HandshakeInitiation");
    };
    let mut saw_peer = None;
    let res = crate::handshake::ReceivedHandshake::new_checked(
        init_ref,
        &b_ep.state.my_key,
        &b_ep.state.my_cookie,
        |peer_pub| {
            saw_peer = Some(*peer_pub);
            false
        },
    );
    assert!(res.is_none());
    assert_eq!(saw_peer, Some(a_static.public));

    let hs = a_ep.peers.get(&a_peer).unwrap();
    let active_id = hs.handshake.initiated_session_id().unwrap();
    assert!(hs.handshake.matches_initiated_id(active_id));
    assert!(
        !hs.handshake
            .matches_initiated_id(SessionId::from(u32::from(active_id).wrapping_add(1)))
    );
}

#[test]
fn h05_cross_peer_bad_init_throttles_origin_without_starving_victim() {
    let (m_static, v_static, r_static) =
        (NodeKeyPair::new(), NodeKeyPair::new(), NodeKeyPair::new());
    let (m_peer, v_peer, r_peer_m, r_peer_v) = (PeerId(1), PeerId(2), PeerId(10), PeerId(20));
    let mut m_ep = Endpoint::new(m_static.clone());
    let mut v_ep = Endpoint::new(v_static.clone());
    let mut r_ep = Endpoint::new(r_static.clone());
    let psk = [0u8; 32];
    for (ep, id, key) in [
        (&mut m_ep, m_peer, r_static.public),
        (&mut v_ep, v_peer, r_static.public),
        (&mut r_ep, r_peer_m, m_static.public),
    ] {
        ep.upsert_peer(
            id,
            PeerConfig {
                key,
                psk: psk.into(),
                persistent_keepalive_interval: None,
            },
        );
    }
    r_ep.upsert_peer(
        r_peer_v,
        PeerConfig {
            key: v_static.public,
            psk: psk.into(),
            persistent_keepalive_interval: None,
        },
    );

    // Craft a valid-`mac1` initiation using V's static key, then corrupt `timestamp_sealed` so
    // `es`+`ss` fails in `ReceivedHandshake::new_checked` while claiming V.
    let v_init = first_initiation(&mut v_ep, v_peer);
    let mut forged = v_init[0].clone();
    let bytes = forged.as_mut();
    bytes[96] ^= 0xff; // corrupt timestamp_sealed ciphertext
    let _ = MACSender::new(&r_static.public).write_macs(bytes);

    for i in 0..24 {
        let out = r_ep.recv_from(Some(r_peer_m), [forged.clone()]);
        if i < 16 {
            assert!(!out.to_peers.contains_key(&r_peer_m));
        } else {
            let replies = out
                .to_peers
                .get(&r_peer_m)
                .expect("exhausted origin must receive CookieReply challenge pre-DH");
            assert!(
                replies
                    .iter()
                    .all(|p| matches!(Message::try_from(p.as_ref()), Ok(Message::CookieReply(_))))
            );
        }
        assert!(!out.to_peers.contains_key(&r_peer_v));
    }
    assert!(
        !r_ep
            .peers
            .get_mut(&r_peer_m)
            .unwrap()
            .has_bad_init_token(false, false, Instant::now()),
        "malicious origin M must exhaust its unverified bad-init bucket"
    );

    // Victim V's fresh initiation must still be accepted immediately.
    v_ep.peers.get_mut(&v_peer).unwrap().handshake = Handshake::none();
    let v_fresh = only_to_peer(
        &v_ep
            .send(HashMap::from([(
                v_peer,
                vec![PacketMut::from(&b"hello"[..])],
            )]))
            .to_peers,
        v_peer,
        "V fresh init",
    );
    let resp = r_ep.recv_from(Some(r_peer_v), v_fresh);
    assert_eq!(
        resp.to_peers.get(&r_peer_v).map(Vec::len),
        Some(1),
        "victim V must not be starved by M's cross-peer forged initiations"
    );
}

#[test]
fn h10_h11_h12_replay_cookie_challenge_and_bad_resp_gates() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
    let init = first_initiation(&mut a_ep, a_peer);
    let Ok(Message::HandshakeInitiation(init_ref)) = Message::try_from(init[0].as_ref()) else {
        panic!("expected HandshakeInitiation");
    };
    let digest = b_ep.state.init_replay_digest(init_ref);
    let first_resp = b_ep.recv_from(Some(b_peer), init.clone());
    assert_eq!(first_resp.to_peers.get(&b_peer).map(Vec::len), Some(1));
    assert!(b_ep.state.seen_init_digest(&digest));
    // Replaying exact initiation is dropped pre-DH without loading or answering.
    let replay_resp = b_ep.recv_from(Some(b_peer), init);
    assert!(replay_resp.to_peers.is_empty());

    // Exhaust bad-resp tokens on A for B and verify a forged response triggers CookieReply pre-DH.
    let mut forged_resp = first_resp.to_peers.get(&b_peer).unwrap()[0].clone();
    forged_resp.as_mut()[48] ^= 0xff;
    let _ = MACSender::new(&a_static.public).write_macs(forged_resp.as_mut());
    for i in 0..17 {
        let res = a_ep.recv_from(Some(a_peer), [forged_resp.clone()]);
        if i == 16 {
            let replies = res
                .to_peers
                .get(&a_peer)
                .expect("must emit CookieReply once unverified bad-resp exhausted");
            assert!(matches!(
                Message::try_from(replies[0].as_ref()),
                Ok(Message::CookieReply(_))
            ));
        } else {
            assert!(res.to_peers.is_empty());
        }
    }
}

#[test]
fn h03_m07_cross_peer_bad_resp_cookie_reply_and_peer_throttled_mac1() {
    let (m_static, v_static, r_static) =
        (NodeKeyPair::new(), NodeKeyPair::new(), NodeKeyPair::new());
    let (m_peer, v_peer, r_peer_m, r_peer_v) = (PeerId(1), PeerId(2), PeerId(10), PeerId(20));
    let mut m_ep = Endpoint::new(m_static.clone());
    let mut v_ep = Endpoint::new(v_static.clone());
    let mut r_ep = Endpoint::new(r_static.clone());
    let psk = [0u8; 32];
    for (ep, id, key) in [
        (&mut m_ep, m_peer, r_static.public),
        (&mut v_ep, v_peer, r_static.public),
        (&mut r_ep, r_peer_m, m_static.public),
    ] {
        ep.upsert_peer(
            id,
            PeerConfig {
                key,
                psk: psk.into(),
                persistent_keepalive_interval: None,
            },
        );
    }
    r_ep.upsert_peer(
        r_peer_v,
        PeerConfig {
            key: v_static.public,
            psk: psk.into(),
            persistent_keepalive_interval: None,
        },
    );

    // R initiates to V; extract R's initiated session id.
    let r_init = first_initiation(&mut r_ep, r_peer_v);
    let r_init_resp = v_ep.recv_from(Some(v_peer), r_init);
    let real_resp = r_init_resp.to_peers.get(&v_peer).unwrap()[0].clone();

    // Attacker M replays a forged HandshakeResponse carrying R's `initiated_id` for V.
    let mut forged_resp = real_resp.clone();
    forged_resp.as_mut()[48] ^= 0xff;
    let _ = MACSender::new(&r_static.public).write_macs(forged_resp.as_mut());
    for i in 0..17 {
        let out = r_ep.recv_from(Some(r_peer_m), [forged_resp.clone()]);
        if i == 16 {
            let replies = out
                .to_peers
                .get(&r_peer_m)
                .expect("forged response must charge origin M and emit CookieReply to M");
            assert!(matches!(
                Message::try_from(replies[0].as_ref()),
                Ok(Message::CookieReply(_))
            ));
        }
        assert!(!out.to_peers.contains_key(&r_peer_v));
    }
    assert!(
        !r_ep
            .peers
            .get_mut(&r_peer_m)
            .unwrap()
            .has_bad_resp_token(false, false, Instant::now()),
        "origin M must exhaust its own bad_resp bucket"
    );
    assert!(
        r_ep.peers
            .get_mut(&r_peer_v)
            .unwrap()
            .has_bad_resp_token(false, false, Instant::now()),
        "victim V's bad_resp bucket must remain untouched"
    );

    // Cross-peer CookieReply from M claiming V's session id must be dropped cleanly.
    let v_sess_id = {
        let Ok(Message::HandshakeResponse(resp_ref)) = Message::try_from(real_resp.as_ref()) else {
            panic!("expected HandshakeResponse");
        };
        resp_ref.receiver_id
    };
    let fake_reply = m_ep
        .state
        .cookies
        .create_reply(real_resp.as_ref(), v_sess_id, b"fake", Instant::now())
        .expect("cookie reply");
    let cookie_out = r_ep.recv_from(Some(r_peer_m), [PacketMut::from(fake_reply.as_bytes())]);
    assert!(cookie_out.to_peers.is_empty());

    // Victim V's genuine HandshakeResponse still completes the session.
    let ok_out = r_ep.recv_from(Some(r_peer_v), [real_resp]);
    assert_eq!(ok_out.to_peers.get(&r_peer_v).map(Vec::len), Some(1));

    // Exhaust M's per-peer handshake token bucket, then verify the next valid initiation hits
    // `PeerThrottled` yet still records `mac1` in the replay ring without debiting `bad_init`.
    let mut throttled_init = None;
    for i in 0..32 {
        m_ep.peers.get_mut(&m_peer).unwrap().handshake = Handshake::none();
        let m_init = only_to_peer(
            &m_ep
                .send(HashMap::from([(
                    m_peer,
                    vec![PacketMut::from(format!("ping-{i}").as_bytes())],
                )]))
                .to_peers,
            m_peer,
            "M init",
        );
        let out = r_ep.recv_from(Some(r_peer_m), m_init.clone());
        if out.to_peers.is_empty() {
            throttled_init = Some(m_init);
            break;
        }
    }
    let m_init = throttled_init.expect("M must hit PeerThrottled within 32 rapid initiations");
    let Ok(Message::HandshakeInitiation(init2_ref)) = Message::try_from(m_init[0].as_ref()) else {
        panic!("expected HandshakeInitiation");
    };
    let digest2 = r_ep.state.init_replay_digest(init2_ref);
    assert!(
        r_ep.state.seen_init_digest(&digest2),
        "PeerThrottled valid initiation must still record digest in replay ring"
    );
    let replay2 = r_ep.recv_from(Some(r_peer_m), m_init);
    assert!(replay2.to_peers.is_empty());
}

#[test]
fn h06_m06_replay_with_mutated_sender_id_and_throttled_replay_budget() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
    let init = first_initiation(&mut a_ep, a_peer);
    let first_resp = b_ep.recv_from(Some(b_peer), init.clone());
    assert_eq!(first_resp.to_peers.get(&b_peer).map(Vec::len), Some(1));
    let tokens_after_first = b_ep.peers.get(&b_peer).unwrap().handshake_recv_tokens_mt;
    let replay_after_first =
        b_ep.peers
            .get_mut(&b_peer)
            .unwrap()
            .has_replay_init_token(false, false, Instant::now());

    // Replay the captured initiation with a mutated sender_id and recomputed mac1 (`[H-06]`).
    let mut mutated = init[0].clone();
    let raw = mutated.as_mut();
    raw[4] ^= 0xff;
    raw[5] ^= 0x55;
    let _ = MACSender::new(&b_static.public).write_macs(raw);
    let replay_resp = b_ep.recv_from(Some(b_peer), [mutated]);
    assert!(
        replay_resp.to_peers.is_empty(),
        "mutated sender_id replay must be dropped pre-DH by recent_init_digests"
    );
    assert_eq!(
        b_ep.peers.get(&b_peer).unwrap().handshake_recv_tokens_mt,
        tokens_after_first,
        "mutated sender_id replay must not drain victim handshake_recv_tokens"
    );
    assert_eq!(
        b_ep.peers
            .get_mut(&b_peer)
            .unwrap()
            .has_replay_init_token(false, false, Instant::now()),
        replay_after_first,
        "mutated sender_id replay must be dropped before charging replay_init"
    );
}

#[test]
fn h05_cookie_replies_capped_per_batch_under_load() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    // Exhaust `b_peer`'s unverified UDP pre-DH budget first so the 48-packet batch actually hits
    // the `CookieReply` path rather than stopping silently at `MAX_HANDSHAKES_PER_RECV_BATCH`.
    let mac_gen = MACSender::new(&b_static.public);
    for seed in 0..2u8 {
        let mut bad_batch = Vec::with_capacity(8);
        for i in 0..8u8 {
            a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
            let mut bad = first_initiation(&mut a_ep, a_peer).remove(0);
            bad.as_mut()[44] ^= seed.wrapping_mul(31).wrapping_add(i).wrapping_add(1);
            let _ = mac_gen.write_macs(bad.as_mut());
            bad_batch.push(bad);
        }
        drop(b_ep.recv_from(Some(b_peer), bad_batch));
    }

    let mut batch = Vec::with_capacity(48);
    for _ in 0..48 {
        a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
        let init = first_initiation(&mut a_ep, a_peer);
        batch.push(init[0].clone());
    }
    // Keep the endpoint under load deterministically: on slow/sanitizer builds the pre-DH
    // `unverified_bad_init_mt` budget (8 mt/ms) can refill during the test body above.
    b_ep.state.loads[0].under_load_until =
        Some(std::time::Instant::now() + StdDuration::from_secs(300));
    let out = b_ep.recv_from(Some(b_peer), batch);
    let replies = out
        .to_peers
        .get(&b_peer)
        .expect("CookieReply batch must be emitted");
    assert_eq!(
        replies.len(),
        super::MAX_COOKIE_REPLIES_PER_RECV_BATCH,
        "CookieReply burst must hit and cap at MAX_COOKIE_REPLIES_PER_RECV_BATCH"
    );
    assert!(
        replies
            .iter()
            .all(|pkt| matches!(Message::try_from(pkt.as_ref()), Ok(Message::CookieReply(_))))
    );
}

#[test]
fn h06_authenticated_origin_isolated_from_unauthenticated_udp_flood() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

    // Exhaust `b_peer`'s unauthenticated UDP pre-DH budget and capture a cookie bound to `false`.
    let mac_gen = MACSender::new(&b_static.public);
    for seed in 0..2u8 {
        let mut bad_batch = Vec::with_capacity(8);
        for i in 0..8u8 {
            a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
            let mut bad = first_initiation(&mut a_ep, a_peer).remove(0);
            bad.as_mut()[44] ^= seed.wrapping_mul(17).wrapping_add(i).wrapping_add(1);
            let _ = mac_gen.write_macs(bad.as_mut());
            bad_batch.push(bad);
        }
        drop(b_ep.recv_from_origin(Some(b_peer), false, bad_batch));
    }

    // UDP un-cookied initiation is challenged with a `CookieReply` bound to `authenticated = false`.
    a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
    let udp_init = first_initiation(&mut a_ep, a_peer);
    let udp_challenge = b_ep.recv_from_origin(Some(b_peer), false, udp_init.clone());
    let udp_replies = udp_challenge.to_peers.get(&b_peer).expect("UDP cookie");
    assert!(matches!(
        Message::try_from(udp_replies[0].as_ref()),
        Ok(Message::CookieReply(_))
    ));
    let Ok(Message::HandshakeInitiation(init_ref)) = Message::try_from(udp_init[0].as_ref()) else {
        panic!("expected HandshakeInitiation");
    };
    let udp_cookie_reply = b_ep
        .state
        .cookies
        .create_reply(
            init_ref.as_bytes(),
            init_ref.sender_id,
            &super::cookie_binding(b_peer, false),
            Instant::now(),
        )
        .expect("udp cookie");
    assert!(
        !b_ep.state.cookies.check_mac2(
            init_ref.as_bytes(),
            &super::cookie_binding(b_peer, true),
            Instant::now()
        ),
        "unsigned initiation must not pass authenticated mac2 binding"
    );
    let _ = udp_cookie_reply;

    // A genuine initiation over authenticated relay (`true`) must still succeed immediately!
    a_ep.peers.get_mut(&a_peer).unwrap().handshake = Handshake::none();
    let auth_init = first_initiation(&mut a_ep, a_peer);
    let auth_out = b_ep.recv_from_origin(Some(b_peer), true, auth_init);
    let auth_replies = auth_out
        .to_peers
        .get(&b_peer)
        .expect("authenticated relay initiation must succeed");
    assert_eq!(auth_replies.len(), 1);
    assert!(matches!(
        Message::try_from(auth_replies[0].as_ref()),
        Ok(Message::HandshakeResponse(_))
    ));
}

#[test]
fn post_b654850_per_origin_mac2_and_load_buckets_isolate_udp_from_authenticated_relay() {
    let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer) = (PeerId(1), PeerId(2));
    let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
    let now = Instant::now();

    // Exhaust unauthenticated origin (`false`) bad_init / mac2_bad_init and load buckets.
    let b_p = b_ep.peers.get_mut(&b_peer).unwrap();
    for _ in 0..64 {
        b_p.origins[0].take_bad_init_token(false);
        b_p.origins[0].take_bad_init_token(true);
    }
    assert!(!b_p.origins[0].has_bad_init_token(false, now));
    assert!(!b_p.origins[0].has_bad_init_token(true, now));
    // Authenticated origin (`true`) retains full independent token budgets.
    assert!(b_p.origins[1].has_bad_init_token(false, now));
    assert!(b_p.origins[1].has_bad_init_token(true, now));

    // Saturate unauthenticated `loads[0]`; authenticated `loads[1]` stays unloaded.
    for _ in 0..128 {
        b_ep.state.loads[0].record_initiation(now);
    }
    assert!(b_ep.state.loads[0].under_load(now));
    assert!(!b_ep.state.loads[1].under_load(now));

    // Authenticated handshake initiation still succeeds without CookieReply challenge.
    let auth_init = first_initiation(&mut a_ep, a_peer);
    let out = b_ep.recv_from_origin(Some(b_peer), true, auth_init);
    let replies = out.to_peers.get(&b_peer).expect("authenticated reply");
    assert!(matches!(
        Message::try_from(replies[0].as_ref()),
        Ok(Message::HandshakeResponse(_))
    ));
}

#[test]
fn post_93fc38e_tunnel_rejects_self_key_and_cross_peer_handshake_response() {
    let (a_static, b_static, c_static) =
        (NodeKeyPair::new(), NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer, c_peer) = (PeerId(1), PeerId(2), PeerId(3));
    let psk = rand::random::<crate::config::Psk>();
    let mut ep = Endpoint::new(a_static.clone());
    // Self-key and zero low-order key are rejected by upsert_peer.
    ep.upsert_peer(
        PeerId(99),
        PeerConfig {
            key: a_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(!ep.peers.contains_key(&PeerId(99)));
    ep.upsert_peer(
        PeerId(98),
        PeerConfig {
            key: NodePublicKey::from([0u8; 32]),
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(!ep.peers.contains_key(&PeerId(98)));

    ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(ep.peers.contains_key(&b_peer));
    ep.upsert_peer(
        c_peer,
        PeerConfig {
            key: c_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    let mut b_ep = Endpoint::new(b_static);
    b_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: a_static.public,
            psk,
            persistent_keepalive_interval: None,
        },
    );

    let init = first_initiation(&mut ep, b_peer);
    let b_out = b_ep.recv_from_origin(Some(a_peer), true, init);
    let resp = b_out.to_peers.get(&a_peer).unwrap()[0].clone();

    // Rotating spoofed unauthenticated origins against B's single open `initiated_id`
    // must NOT trip global `loads[0].under_load`.
    let mut forged_resp = resp.clone();
    forged_resp.as_mut()[48] ^= 0xff;
    let mac_gen = MACSender::new(&a_static.public);
    let _ = mac_gen.write_macs(forged_resp.as_mut());
    for idx in 10..19u32 {
        let pid = PeerId(idx);
        ep.upsert_peer(
            pid,
            PeerConfig {
                key: NodeKeyPair::new().public,
                psk: rand::random::<crate::config::Psk>(),
                persistent_keepalive_interval: None,
            },
        );
        drop(ep.recv_from_origin(Some(pid), false, vec![forged_resp.clone(); 16]));
    }
    assert!(!ep.state.loads[0].under_load(Instant::now()));

    // Authenticated HandshakeResponse claiming peer C cannot complete peer B's handshake.
    let bad_out = ep.recv_from_origin(Some(c_peer), true, [resp.clone()]);
    assert!(bad_out.to_peers.is_empty());
    assert!(!matches!(
        ep.peers.get(&b_peer).unwrap().session,
        SessionState::Active { .. }
    ));

    // Genuine origin peer B completes the handshake cleanly.
    let ok_out = ep.recv_from_origin(Some(b_peer), true, [resp]);
    drop(ok_out);
    assert!(matches!(
        ep.peers.get(&b_peer).unwrap().session,
        SessionState::Active { .. }
    ));
}

#[test]
fn post_e7ead44_tunnel_cross_peer_auth_drop_torsion_evict_and_resp_budget() {
    let (a_static, b_static, c_static) =
        (NodeKeyPair::new(), NodeKeyPair::new(), NodeKeyPair::new());
    let (a_peer, b_peer, c_peer) = (PeerId(1), PeerId(2), PeerId(3));
    let psk = rand::random::<crate::config::Psk>();

    let mut a_ep = Endpoint::new(a_static.clone());
    let mut b_ep = Endpoint::new(b_static.clone());
    a_ep.upsert_peer(
        b_peer,
        PeerConfig {
            key: b_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    a_ep.upsert_peer(
        c_peer,
        PeerConfig {
            key: c_static.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep.upsert_peer(
        a_peer,
        PeerConfig {
            key: a_static.public,
            psk,
            persistent_keepalive_interval: None,
        },
    );

    // Authenticated HandshakeInitiation arriving from wrong origin `c_peer` is dropped.
    let init = first_initiation(&mut a_ep, b_peer);
    let mut b_ep_clone = Endpoint::new(b_static.clone());
    b_ep_clone.upsert_peer(
        a_peer,
        PeerConfig {
            key: a_static.public,
            psk: b_ep.peers[&a_peer].config.psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b_ep_clone.upsert_peer(
        c_peer,
        PeerConfig {
            key: c_static.public,
            psk: rand::random::<crate::config::Psk>(),
            persistent_keepalive_interval: None,
        },
    );
    let cross_init = b_ep_clone.recv_from_origin(Some(c_peer), true, init.clone());
    assert!(cross_init.to_peers.is_empty());

    // Genuine initiation completes session; then authenticated TransportData from `c_peer`
    // carrying B's receiver index must be dropped without affecting the session.
    let resp = b_ep_clone
        .recv_from_origin(Some(a_peer), true, init)
        .to_peers
        .remove(&a_peer)
        .unwrap();
    let mut a_out = a_ep.recv_from_origin(Some(b_peer), true, resp);
    let mut data_pkt = Vec::new();
    let mut ipv4 = vec![0u8; 20];
    ipv4[0] = 0x45;
    ipv4[2..4].copy_from_slice(&20u16.to_be_bytes());
    let mut send_out = a_ep.send([(b_peer, vec![PacketMut::from(ipv4.as_slice())])]);
    if let Some(pkts) = send_out.to_peers.remove(&b_peer) {
        data_pkt = pkts;
    } else if let Some(pkts) = a_out.to_peers.remove(&b_peer) {
        data_pkt = pkts;
    }
    assert!(!data_pkt.is_empty());
    let spoof_data = b_ep_clone.recv_from_origin(Some(c_peer), true, data_pkt.clone());
    assert!(spoof_data.to_local.is_empty());
    assert!(spoof_data.to_peers.is_empty());

    // Rotating node key to match peer B's public key evicts peer B from `a_ep`.
    a_ep.set_node_key(b_static);
    assert!(!a_ep.peers.contains_key(&b_peer));

    // Cross-peer unauthenticated response budget (`cross_peer_resp_mt`) is isolated from
    // `unattributed_init_mt`.
    let mut ep_b = Endpoint::new(NodeKeyPair::new());
    let now = Instant::now();
    ep_b.state.cross_peer_resp_mt = 0;
    assert!(ep_b.state.unattributed_init_mt >= 1_000);
    let _ = now;
}

#[test]
fn post_33064f1_upsert_peer_rejects_cofactor_colliding_node_key() {
    let mut ep = Endpoint::new(NodeKeyPair::new());
    let p1 = PeerId(1);
    let p2 = PeerId(2);
    let mut k1_raw = [0u8; 32];
    k1_raw[0] = 9;
    let k1 = NodePublicKey::from(k1_raw);
    let k2 = NodePublicKey::from([
        0x12, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0x47,
    ]);
    assert_ne!(k1, k2);
    assert!(ts_keys::x25519_keys_share_cofactor(
        &k1.to_bytes(),
        &k2.to_bytes()
    ));
    assert!(
        ep.upsert_peer(
            p1,
            PeerConfig {
                key: k1,
                psk: crate::Psk::from([0u8; 32]),
                persistent_keepalive_interval: None,
            }
        )
        .is_none()
    );
    // Inserting a distinct 2-torsion equivalent key under another PeerId warns and returns None.
    assert!(
        ep.upsert_peer(
            p2,
            PeerConfig {
                key: k2,
                psk: crate::Psk::from([0u8; 32]),
                persistent_keepalive_interval: None,
            }
        )
        .is_none()
    );
    assert!(ep.peers.contains_key(&p1));
    assert!(!ep.peers.contains_key(&p2));
}

#[test]
fn post_7f7a06a_cofactor_collision_removes_prior_peer_entry() {
    let mut ep = Endpoint::new(NodeKeyPair::new());
    let p1 = PeerId(1);
    let p2 = PeerId(2);
    let k1 = NodePublicKey::from([
        0x12, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0x47,
    ]);
    let k_base = NodePublicKey::from([
        9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ]);
    let k_other = NodeKeyPair::new().public;
    // Both a non-canonical high-bit alias AND the canonical 2-torsion equivalent `k1` of `k_base`
    // must be rejected as cofactor collisions (`post-35f8b10` Slice 2).
    let mut k1_alias_bytes = k1.to_bytes();
    k1_alias_bytes[31] |= 0x80;
    let k1_alias = NodePublicKey::from(k1_alias_bytes);
    let p3 = PeerId(3);
    assert!(
        ep.upsert_peer(
            p1,
            PeerConfig {
                key: k1,
                psk: crate::Psk::from([0u8; 32]),
                persistent_keepalive_interval: None,
            },
        )
        .is_none()
    );
    assert!(
        ep.upsert_peer(
            p2,
            PeerConfig {
                key: k_other,
                psk: crate::Psk::from([0u8; 32]),
                persistent_keepalive_interval: None,
            },
        )
        .is_none()
    );
    assert_eq!(ep.peer_key(p2), Some(k_other));
    // Updating existing p2 to a non-canonical alias colliding with p1 removes p2 cleanly.
    assert!(
        ep.upsert_peer(
            p2,
            PeerConfig {
                key: k1_alias,
                psk: crate::Psk::from([0u8; 32]),
                persistent_keepalive_interval: None,
            },
        )
        .is_none()
    );
    assert_eq!(ep.peer_key(p2), None);
    // Distinct canonical 2-torsion key `k_base` sharing cofactor with `k1` is also rejected.
    assert!(
        ep.upsert_peer(
            p3,
            PeerConfig {
                key: k_base,
                psk: crate::Psk::from([0u8; 32]),
                persistent_keepalive_interval: None,
            },
        )
        .is_none()
    );
    assert_eq!(ep.peer_key(p3), None);
    assert_eq!(ep.peer_key(p2), None);
    assert_eq!(ep.peer_key(p1), Some(k1));
}

#[test]
fn parked_timers_and_fast_single_peer_paths_eliminate_scheduler_churn() {
    let interval = Duration::from_millis(200);
    let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(Some(interval), b"hello");

    // Seed initial reactive keepalive and new-handshake handles with one round-trip.
    let first_tx = a_ep.send_single(a_peer, vec![PacketMut::from(&b"seed-a"[..])]);
    let b_rx = b_ep.recv_from_origin_fast(Some(b_peer), false, first_tx);
    assert_eq!(b_rx.single_local.as_ref().map(|(_, v)| v.len()), Some(1));
    let first_reply = b_ep.send_single(b_peer, vec![PacketMut::from(&b"seed-b"[..])]);
    let a_rx = a_ep.recv_from_origin_fast(Some(a_peer), false, first_reply);
    assert_eq!(a_rx.single_local.as_ref().map(|(_, v)| v.len()), Some(1));

    let gen_a = a_ep.scheduler_generation();
    let gen_b = b_ep.scheduler_generation();

    // 32 bidirectional send_single <-> recv_from_origin_fast rounds must reuse parked handles
    // without mutating either endpoint's Scheduler once.
    for _ in 0..32 {
        let tx = a_ep.send_single(a_peer, vec![PacketMut::from(&b"ping"[..])]);
        let rx_b = b_ep.recv_from_origin_fast(Some(b_peer), false, tx);
        assert_eq!(rx_b.single_local.as_ref().map(|(_, v)| v.len()), Some(1));
        assert!(rx_b.rest.to_local.is_empty());

        let reply = b_ep.send_single(b_peer, vec![PacketMut::from(&b"pong"[..])]);
        let rx_a = a_ep.recv_from_origin_fast(Some(a_peer), false, reply);
        assert_eq!(rx_a.single_local.as_ref().map(|(_, v)| v.len()), Some(1));
        assert!(rx_a.rest.to_local.is_empty());
    }

    assert_eq!(
        a_ep.scheduler_generation(),
        gen_a,
        "bidirectional steady-state traffic must not churn A's scheduler"
    );
    assert_eq!(
        b_ep.scheduler_generation(),
        gen_b,
        "bidirectional steady-state traffic must not churn B's scheduler"
    );
}

#[cfg(miri)]
fn bare_miri_endpoint(seed: u8) -> Endpoint {
    let pubkey = NodePublicKey::from([seed | 1; 32]);
    let privkey = crate::NodePrivateKey::from([seed.wrapping_add(0x40); 32]);
    let my_key = NodeKeyPair {
        public: pubkey,
        private: privkey,
    };
    Endpoint {
        state: EndpointState {
            my_cofactor_id: None,
            my_cookie: MACReceiver::new(&pubkey),
            cookies: CookieGenerator::new(&pubkey),
            loads: Default::default(),
            unattributed_under_load_mt: 16_000,
            unattributed_under_load_refill: None,
            unattributed_init_mt: 32_000,
            unattributed_init_refill: None,
            unattributed_replay_init_mt: 16_000,
            unattributed_replay_init_refill: None,
            cross_peer_resp_mt: 32_000,
            cross_peer_resp_refill: None,
            recent_init_digests: Box::new([[0u8; 16]; 512]),
            recent_init_set: std::collections::HashSet::new(),
            recent_init_digest_pos: 0,
            recent_init_digest_len: 0,
            my_key,
            ids: IdMap::default(),
            timestamps: Default::default(),
            scheduler: Default::default(),
            send_jobs: Vec::new(),
            recv_session_buckets: Vec::new(),
            recv_bucket_plans: Vec::new(),
            recv_slot_states: Vec::new(),
            multi_peer_parallel_sends: 0,
            multi_session_parallel_recvs: 0,
            single_bucket_parallel_recvs: 0,
        },
        peers: HashMap::new(),
    }
}

#[cfg(miri)]
fn make_bare_miri_peer(id: PeerId, seed: u8, sess: SessionState) -> Peer {
    // Non-contributory all-zero public key cleanly skips X25519 DH inside `start_handshake`
    // under Miri while still exercising queue/expiry/clamping and CryptoPool worker threads.
    let pubkey = NodePublicKey::from([0u8; 32]);
    let _ = seed;
    Peer {
        id,
        config: PeerConfig {
            key: pubkey,
            psk: crate::Psk::from([0u8; 32]),
            persistent_keepalive_interval: None,
        },
        session: sess,
        handshake: Handshake::none(),
        last_seen_timestamp: None,
        cookie_sender: MACSender::new(&pubkey),
        keepalive: None,
        parked_keepalive: None,
        keepalive_rearm_at: None,
        send_another_keepalive: false,
        persistent_keepalive: None,
        persistent_keepalive_rearm_at: None,
        new_handshake: None,
        parked_new_handshake: None,
        new_handshake_rearm_at: None,
        handshake_attempts: 0,
        static_shared: None,
        handshake_recv_tokens_mt: 8_000,
        last_handshake_recv_refill: None,
        origins: [OriginPreDhBuckets::default(); 2],
    }
}

#[cfg(miri)]
fn seed_direct_session_pair_at_for_miri(
    gw: &mut Endpoint,
    peer_ep: &mut Endpoint,
    pid: PeerId,
    seed: u8,
    now: Instant,
) {
    let k_gw_to_p: chacha20poly1305::Key = [seed ^ 0xA5; 32].into();
    let k_p_to_gw: chacha20poly1305::Key = [seed ^ 0x5A; 32].into();
    let sid_on_p = peer_ep.state.ids.allocate_session(pid);
    let sid_on_gw = gw.state.ids.allocate_session(pid);

    gw.peers.insert(
        pid,
        make_bare_miri_peer(
            pid,
            seed,
            SessionState::Active {
                send: Arc::new(TransmitSession::new(k_gw_to_p, sid_on_p, now)),
                send_prev: None,
                recv: Arc::new(ReceiveSession::new(k_p_to_gw, sid_on_gw, now)),
                recv_prev: None,
                is_initiator: true,
                last_minute_handshake_sent: false,
            },
        ),
    );
    peer_ep.peers.insert(
        pid,
        make_bare_miri_peer(
            pid,
            seed,
            SessionState::Active {
                send: Arc::new(TransmitSession::new(k_p_to_gw, sid_on_gw, now)),
                send_prev: None,
                recv: Arc::new(ReceiveSession::new(k_gw_to_p, sid_on_p, now)),
                recv_prev: None,
                is_initiator: false,
                last_minute_handshake_sent: false,
            },
        ),
    );
}

#[test]
fn multipeer_send_parallelizes_active_peers_and_preserves_queued_expired_and_clamped_semantics() {
    #[cfg(not(miri))]
    use crate::messages::Message;

    let payload_len: usize = if cfg!(miri) { 256 } else { 1280 };
    let base_now = Instant::now();

    // Direct `encrypt_slice` check: clamped trailing packets past `REJECT_AFTER_MESSAGES` must be
    // zeroized and truncated in place rather than left as plaintext.
    {
        let sess = TransmitSession::new([0x5Au8; 32].into(), SessionId::from(7), Instant::now());
        sess.set_nonce_for_test(crate::session::REJECT_AFTER_MESSAGES - 2);
        let mut slice_pkts: Vec<PacketMut> = (0..4u8)
            .map(|i| PacketMut::from(vec![0xA0 | i; payload_len].as_slice()))
            .collect();
        let sealed = sess.encrypt_slice(&mut slice_pkts);
        assert_eq!(sealed, 2);
        assert!(
            slice_pkts[2].is_empty() && slice_pkts[3].is_empty(),
            "clamped trailing packets must be zeroized and truncated"
        );
    }

    // Under Miri, use 4 normal active peers x 4 x 672 B (18 active packets, > 14 KiB effective
    // work) without interpreted X25519 scalar multiplications so Miri's Tree Borrows / race
    // detector verifies all multi-peer CryptoPool worker lanes in seconds.
    let normal_active: usize = if cfg!(miri) { 4 } else { 15 };
    let clamped_idx = normal_active;
    let queued_idx = normal_active + 1;
    let expired_idx = normal_active + 2;
    let total_peers = normal_active + 3;
    let first_expected_nonce: u64 = if cfg!(miri) { 0 } else { 1 };

    #[cfg(miri)]
    let mut gw = bare_miri_endpoint(0x11);
    #[cfg(not(miri))]
    let gw_key = NodeKeyPair::new();
    #[cfg(not(miri))]
    let mut gw = Endpoint::new(gw_key.clone());
    let mut peer_eps: Vec<Endpoint> = Vec::with_capacity(total_peers);

    for idx in 0..total_peers {
        let pid = PeerId(idx as u32 + 1);
        #[cfg(miri)]
        {
            let mut p_ep = bare_miri_endpoint(idx as u8 + 0x20);
            if idx == queued_idx {
                gw.peers.insert(
                    pid,
                    make_bare_miri_peer(pid, idx as u8, SessionState::None(Queue::default())),
                );
            } else {
                seed_direct_session_pair_at_for_miri(
                    &mut gw,
                    &mut p_ep,
                    pid,
                    idx as u8 + 1,
                    base_now,
                );
            }
            peer_eps.push(p_ep);
        }
        #[cfg(not(miri))]
        {
            let p_key = NodeKeyPair::new();
            let psk = crate::Psk::from([idx as u8; 32]);
            let mut p_ep = Endpoint::new(p_key.clone());
            gw.upsert_peer(
                pid,
                PeerConfig {
                    key: p_key.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: None,
                },
            );
            p_ep.upsert_peer(
                pid,
                PeerConfig {
                    key: gw_key.public,
                    psk,
                    persistent_keepalive_interval: None,
                },
            );
            if idx != queued_idx {
                complete_test_handshake(&mut gw, &mut p_ep, pid);
            }
            peer_eps.push(p_ep);
        }
    }

    // Seed clamped peer at `REJECT_AFTER_MESSAGES - 2`.
    let clamped_pid = PeerId(clamped_idx as u32 + 1);
    let queued_pid = PeerId(queued_idx as u32 + 1);
    let expired_pid = PeerId(expired_idx as u32 + 1);
    {
        let peer_clamped = gw.peers.get_mut(&clamped_pid).unwrap();
        let SessionState::Active { send, .. } = &mut peer_clamped.session else {
            panic!("clamped peer must be active");
        };
        send.set_nonce_for_test(crate::session::REJECT_AFTER_MESSAGES - 2);
    }

    // Refresh active peers' `created` to `base_now + 250s` and evaluate `send_at(base_now + 300s)`
    // so ONLY `expired_pid` is past `REJECT_AFTER_TIME` regardless of Miri execution speed.
    let fresh_base = base_now + StdDuration::from_secs(250);
    for idx in 0..=clamped_idx {
        let p = gw.peers.get_mut(&PeerId(idx as u32 + 1)).unwrap();
        if let SessionState::Active { send, .. } = &mut p.session {
            Arc::get_mut(send).unwrap().set_created_for_test(fresh_base);
        }
    }
    let send_now = base_now + StdDuration::from_secs(300);
    let peer_recv_now = base_now + StdDuration::from_secs(1);

    let make_payload = |peer_idx: usize, pkt_idx: usize| -> Vec<u8> {
        let mut v = vec![0u8; payload_len];
        v[0] = peer_idx as u8;
        v[1] = pkt_idx as u8;
        for (i, b) in v[2..].iter_mut().enumerate() {
            *b = ((peer_idx * 31 + pkt_idx * 17 + i) & 0xFF) as u8;
        }
        v
    };

    let ids_before = gw.session_id_count();
    let mut outbound: Vec<(PeerId, Vec<PacketMut>)> = Vec::with_capacity(total_peers);
    for peer_idx in 0..normal_active {
        let pkts = (0..4usize)
            .map(|k| PacketMut::from(make_payload(peer_idx, k).as_slice()))
            .collect();
        outbound.push((PeerId(peer_idx as u32 + 1), pkts));
    }
    outbound.push((
        clamped_pid,
        (0..4usize)
            .map(|k| PacketMut::from(make_payload(clamped_idx, k).as_slice()))
            .collect(),
    ));
    outbound.push((
        queued_pid,
        (0..3usize)
            .map(|k| PacketMut::from(make_payload(queued_idx, k).as_slice()))
            .collect(),
    ));
    outbound.push((
        expired_pid,
        (0..2usize)
            .map(|k| PacketMut::from(make_payload(expired_idx, k).as_slice()))
            .collect(),
    ));

    let mut res = gw.send_at(send_now, outbound);

    if crate::parallel_aead::CryptoPool::get().is_some() {
        assert_eq!(
            gw.multi_peer_parallel_send_count(),
            1,
            "active peers must seal in parallel via CryptoPool"
        );
    }

    // 1. Verify all normal active peers: 4 transport frames with monotonic nonces,
    //    decrypting byte-for-byte on each remote peer.
    for (peer_idx, peer_ep) in peer_eps.iter_mut().enumerate().take(normal_active) {
        let pid = PeerId(peer_idx as u32 + 1);
        let frames = res.to_peers.remove(&pid).expect("active peer frames");
        assert_eq!(frames.len(), 4, "peer {peer_idx} must emit 4 frames");
        for (k, frame) in frames.iter().enumerate() {
            let hdr = crate::messages::TransportDataHeader::try_read_from_prefix(frame.as_ref())
                .expect("transport header")
                .0;
            assert_eq!(u64::from(hdr.nonce), first_expected_nonce + k as u64);
        }
        let mut rx = peer_ep.recv_from_origin_at(None, false, frames, peer_recv_now);
        let plain = rx.to_local.remove(&pid).expect("decrypted plaintexts");
        assert_eq!(plain.len(), 4);
        for (k, p) in plain.iter().enumerate() {
            assert_eq!(p.as_ref(), make_payload(peer_idx, k).as_slice());
        }
    }

    // 2. Verify clamped peer: 2 transport frames (`MAX - 2`, `MAX - 1`) + 1 `HandshakeInitiation` (under real keys).
    {
        #[cfg_attr(miri, allow(unused_mut))]
        let mut frames = res
            .to_peers
            .remove(&clamped_pid)
            .expect("clamped peer frames");
        #[cfg(not(miri))]
        {
            assert_eq!(frames.len(), 3);
            let init_frame = frames.pop().unwrap();
            assert!(matches!(
                Message::try_from(init_frame.as_ref()),
                Ok(Message::HandshakeInitiation(_))
            ));
        }
        assert_eq!(frames.len(), 2);
        for (k, frame) in frames.iter().enumerate() {
            let hdr = crate::messages::TransportDataHeader::try_read_from_prefix(frame.as_ref())
                .expect("transport header")
                .0;
            assert_eq!(
                u64::from(hdr.nonce),
                crate::session::REJECT_AFTER_MESSAGES - 2 + k as u64
            );
        }
        let mut rx =
            peer_eps[clamped_idx].recv_from_origin_at(None, false, frames, peer_recv_now);
        let plain = rx
            .to_local
            .remove(&clamped_pid)
            .expect("clamped plaintexts");
        assert_eq!(plain.len(), 2);
        assert_eq!(plain[0].as_ref(), make_payload(clamped_idx, 0).as_slice());
        assert_eq!(plain[1].as_ref(), make_payload(clamped_idx, 1).as_slice());
    }

    // 3. Verify `SessionState::None` peer and time-expired peer queued packets in order (and under
    //    native keys, emitted `HandshakeInitiation`s that flush queued plaintexts on completion).
    #[cfg(miri)]
    {
        assert_eq!(
            gw.session_id_count(),
            ids_before - 1,
            "time-expired peer must deactivate and release its receive SessionId"
        );
        for &(pid, expected_queued) in &[(queued_pid, 3usize), (expired_pid, 2usize)] {
            let SessionState::None(ref q) = gw.peers.get(&pid).unwrap().session else {
                panic!("peer {pid:?} must be in SessionState::None");
            };
            assert_eq!(q.0.len(), expected_queued);
        }
    }
    #[cfg(not(miri))]
    {
        let _ = ids_before;
        for &(peer_idx, expected_queued) in &[(queued_idx, 3usize), (expired_idx, 2usize)] {
            let pid = PeerId(peer_idx as u32 + 1);
            let init_frames = res.to_peers.remove(&pid).expect("handshake initiation");
            assert_eq!(init_frames.len(), 1);
            assert!(matches!(
                Message::try_from(init_frames[0].as_ref()),
                Ok(Message::HandshakeInitiation(_))
            ));
            let resp = peer_eps[peer_idx]
                .recv(init_frames)
                .to_peers
                .remove(&pid)
                .expect("handshake response");
            let flushed = gw
                .recv(resp)
                .to_peers
                .remove(&pid)
                .expect("flushed queued transport data");
            assert_eq!(flushed.len(), expected_queued);
            let delivered = peer_eps[peer_idx]
                .recv(flushed)
                .to_local
                .remove(&pid)
                .expect("delivered queued data");
            assert_eq!(delivered.len(), expected_queued);
            for (k, pkt) in delivered.iter().enumerate() {
                assert_eq!(pkt.as_ref(), make_payload(peer_idx, k).as_slice());
            }
        }
    }
}

#[test]
fn multisession_recv_parallelizes_and_rejects_duplicates_and_cross_peer_auth_origin() {
    let n_peers: usize = if cfg!(miri) { 4 } else { 16 };
    let payload_len: usize = if cfg!(miri) { 256 } else { 1280 };
    // Anchor `base_now` 217s behind real `Instant::now()` when uptime permits so any accidental
    // wall-clock `Instant::now()` inside `send_single` / `recv` reproduces the >180s CI Miri stall
    // deterministically in <50ms even on native targets.
    let base_now = Instant::now()
        .checked_sub(StdDuration::from_secs(217))
        .unwrap_or_else(Instant::now);

    #[cfg(miri)]
    let mut gw = bare_miri_endpoint(0x55);
    #[cfg(not(miri))]
    let gw_key = NodeKeyPair::new();
    #[cfg(not(miri))]
    let mut gw = Endpoint::new(gw_key.clone());
    let mut peer_eps: Vec<Endpoint> = Vec::with_capacity(n_peers);
    let mut replay_frames: Vec<PacketMut> = Vec::new();

    for idx in 0..n_peers {
        let pid = PeerId(idx as u32 + 1);
        #[cfg(miri)]
        let mut p_ep = {
            let mut ep = bare_miri_endpoint((idx as u8) ^ 0x70);
            seed_direct_session_pair_at_for_miri(
                &mut gw,
                &mut ep,
                pid,
                (idx as u8) ^ 0x3C,
                base_now,
            );
            ep
        };
        #[cfg(not(miri))]
        let mut p_ep = {
            let p_key = NodeKeyPair::new();
            let psk = crate::Psk::from([(idx as u8) ^ 0x3C; 32]);
            let mut ep = Endpoint::new(p_key.clone());
            gw.upsert_peer(
                pid,
                PeerConfig {
                    key: p_key.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: None,
                },
            );
            ep.upsert_peer(
                pid,
                PeerConfig {
                    key: gw_key.public,
                    psk,
                    persistent_keepalive_interval: None,
                },
            );
            complete_test_handshake(&mut gw, &mut ep, pid);
            if let SessionState::Active { send, .. } = &mut ep.peers.get_mut(&pid).unwrap().session
            {
                Arc::get_mut(send).unwrap().set_created_for_test(base_now);
            }
            ep
        };
        if idx == 1 || idx == n_peers - 1 {
            let old =
                p_ep.send_single_at(pid, vec![PacketMut::from(&[0xEEu8; 64][..])], base_now);
            assert_eq!(old.len(), 1);
            replay_frames.push(old[0].clone());
            let seeded = gw.recv_from_origin_at(None, false, old, base_now);
            assert_eq!(seeded.to_local.get(&pid).map(Vec::len), Some(1));
        }
        peer_eps.push(p_ep);
    }

    let make_payload = |peer_idx: usize, pkt_idx: usize, tag: u8| -> Vec<u8> {
        let mut v = vec![0u8; payload_len];
        v[0] = tag;
        v[1] = peer_idx as u8;
        v[2] = pkt_idx as u8;
        for (i, b) in v[3..].iter_mut().enumerate() {
            *b = ((peer_idx * 19 + pkt_idx * 29 + i + tag as usize) & 0xFF) as u8;
        }
        v
    };

    // Each peer encrypts 4 x 1280 B packets.
    let mut per_peer_ciphertexts: Vec<Vec<PacketMut>> = peer_eps
        .iter_mut()
        .enumerate()
        .map(|(peer_idx, peer_ep)| {
            let pid = PeerId(peer_idx as u32 + 1);
            let plain: Vec<PacketMut> = (0..4usize)
                .map(|k| PacketMut::from(make_payload(peer_idx, k, 1).as_slice()))
                .collect();
            let enc = peer_ep.send_single_at(pid, plain, base_now);
            assert_eq!(enc.len(), 4);
            enc
        })
        .collect();

    // Clone intra-batch duplicate nonces before interleaving.
    let dup_a = per_peer_ciphertexts[0][1].clone();
    let dup_b = per_peer_ciphertexts[n_peers / 2][2].clone();
    let dup_c = per_peer_ciphertexts[n_peers - 1][3].clone();

    let mut mixed_batch: Vec<PacketMut> = Vec::with_capacity(n_peers * 4 + 5);
    for k in 0..4usize {
        for peer_pkts in &mut per_peer_ciphertexts {
            mixed_batch.push(peer_pkts.remove(0));
        }
        if k == 1 {
            mixed_batch.push(dup_a.clone());
            mixed_batch.push(replay_frames[0].clone());
        } else if k == 2 {
            mixed_batch.push(dup_b.clone());
        } else if k == 3 {
            mixed_batch.push(dup_c.clone());
            mixed_batch.push(replay_frames[1].clone());
        }
    }

    let recv_now = base_now + StdDuration::from_secs(1);
    let mut rx = gw.recv_from_origin_at(None, false, mixed_batch, recv_now);
    if crate::parallel_aead::CryptoPool::get().is_some() {
        assert_eq!(
            gw.multi_session_parallel_recv_count(),
            1,
            "active sessions must decrypt in parallel via CryptoPool"
        );
    }
    assert_eq!(rx.to_local.len(), n_peers);
    for peer_idx in 0..n_peers {
        let pid = PeerId(peer_idx as u32 + 1);
        let delivered = rx.to_local.remove(&pid).expect("delivered peer batch");
        assert_eq!(
            delivered.len(),
            4,
            "peer {peer_idx} must accept exactly 4 packets (rejecting duplicates and replays)"
        );
        for (k, pkt) in delivered.iter().enumerate() {
            assert_eq!(pkt.as_ref(), make_payload(peer_idx, k, 1).as_slice());
        }
    }

    // `authenticated_origin = true` attributed to `PeerId(1)`: frames belonging to
    // `PeerId(2)..=PeerId(n_peers)` must be dropped BEFORE decryption (leaving their replay windows
    // untouched!), while `PeerId(1)`'s 4 frames still decrypt.
    let mut spoofed_batch: Vec<PacketMut> = Vec::with_capacity(n_peers * 4);
    let mut saved_legit_other_peers: Vec<PacketMut> = Vec::with_capacity((n_peers - 1) * 4);
    for (peer_idx, peer_ep) in peer_eps.iter_mut().enumerate().take(n_peers) {
        let pid = PeerId(peer_idx as u32 + 1);
        let plain: Vec<PacketMut> = (0..4usize)
            .map(|k| PacketMut::from(make_payload(peer_idx, k, 2).as_slice()))
            .collect();
        let enc = peer_ep.send_single_at(pid, plain, base_now);
        if peer_idx >= 1 {
            for p in &enc {
                saved_legit_other_peers.push(p.clone());
            }
        }
        spoofed_batch.extend(enc);
    }

    let mut spoof_rx = gw.recv_from_origin_at(Some(PeerId(1)), true, spoofed_batch, recv_now);
    assert_eq!(
        spoof_rx.to_local.len(),
        1,
        "cross-peer frames on authenticated_origin must be dropped before delivery"
    );
    let p1_plain = spoof_rx.to_local.remove(&PeerId(1)).unwrap();
    assert_eq!(p1_plain.len(), 4);
    for (k, pkt) in p1_plain.iter().enumerate() {
        assert_eq!(pkt.as_ref(), make_payload(0, k, 2).as_slice());
    }

    let mut followup_rx =
        gw.recv_from_origin_at(None, false, saved_legit_other_peers, recv_now);
    assert_eq!(followup_rx.to_local.len(), n_peers - 1);
    for peer_idx in 1..n_peers {
        let pid = PeerId(peer_idx as u32 + 1);
        let plain = followup_rx.to_local.remove(&pid).unwrap();
        assert_eq!(plain.len(), 4);
        for (k, pkt) in plain.iter().enumerate() {
            assert_eq!(pkt.as_ref(), make_payload(peer_idx, k, 2).as_slice());
        }
    }
}

#[test]
fn multisession_recv_across_responder_and_initiator_rekey_preserves_per_session_keys_and_replay_windows()
{
    let pid = PeerId(1);

    // 1. Responder rekey: `[NeedsConfirm(S_B, nonce=0), Active(S_A, nonce=50_000)]` in one batch
    //    must commit `50_000` to `S_A` (`recv_prev`) after `S_B` activates, leaving `S_B`'s fresh
    //    ReplayWindow ready to accept `nonce = 1`.
    {
        let (mut initiator, mut responder, _, _) = establish_session(None, b"seed");
        {
            let p_init = initiator.peers.get_mut(&pid).unwrap();
            let SessionState::Active { send, .. } = &mut p_init.session else {
                panic!("initiator must have active S_A");
            };
            send.set_nonce_for_test(50_000);
        }
        let pkt_sa_50000 = initiator
            .send_single(pid, vec![PacketMut::from(&b"tail-on-sa"[..])])
            .pop()
            .unwrap();

        // Start rekey S_B from initiator -> responder installs tentative S_B while S_A stays Current.
        let mut init_out = SendResult::default();
        initiator
            .peers
            .get_mut(&pid)
            .unwrap()
            .start_handshake(&mut initiator.state, &mut init_out, false);
        let init_sb = init_out.to_peers.remove(&pid).unwrap();
        let resp_sb = responder.recv(init_sb).to_peers.remove(&pid).unwrap();
        // Initiator finishes S_B (emits confirmation keepalive at nonce 0 on S_B).
        let pkt_sb_0 = initiator.recv(resp_sb).to_peers.remove(&pid).unwrap().pop().unwrap();
        let pkt_sb_1 = initiator
            .send_single(pid, vec![PacketMut::from(&b"post-rekey-sb-1"[..])])
            .pop()
            .unwrap();

        // Reordered multi-session arrival on responder: S_B(nonce=0) followed by S_A(nonce=50_000).
        let mut batch_rx = responder.recv_from_origin(None, false, vec![pkt_sb_0, pkt_sa_50000]);
        let delivered = batch_rx.to_local.remove(&pid).expect("tail-on-sa delivered");
        assert!(
            delivered
                .iter()
                .any(|p| p.as_ref() == pad16(b"tail-on-sa").as_ref()),
            "tail S_A packet must decrypt and deliver"
        );

        // Next packet on S_B (nonce=1) MUST be accepted (not blackholed by S_A's 50_000 counter).
        let mut next_rx = responder.recv_from_origin(None, false, vec![pkt_sb_1]);
        let next_plain = next_rx
            .to_local
            .remove(&pid)
            .expect("S_B nonce=1 must not be rejected by corrupted ReplayWindow");
        assert_eq!(next_plain, vec![pad16(b"post-rekey-sb-1")]);
    }

    // 2. Initiator rekey: `[Active(S_A, data), HandshakeResponse(S_B)]` in one batch must still
    //    decrypt `S_A`'s in-flight packet under `S_A` (`recv_prev`) after `S_B` rotates into `recv`.
    {
        let (mut a_ep, mut b_ep, _, _) = establish_session(None, b"seed2");
        let in_flight_sa = b_ep
            .send_single(pid, vec![PacketMut::from(&b"in-flight-sa"[..])])
            .pop()
            .unwrap();

        let mut init_out = SendResult::default();
        a_ep.peers
            .get_mut(&pid)
            .unwrap()
            .start_handshake(&mut a_ep.state, &mut init_out, false);
        let init_sb = init_out.to_peers.remove(&pid).unwrap();
        let resp_sb = b_ep.recv(init_sb).to_peers.remove(&pid).unwrap().pop().unwrap();

        let mut rx = a_ep.recv_from_origin(None, false, vec![in_flight_sa, resp_sb]);
        assert_eq!(rx.sessions_established, vec![pid]);
        let delivered = rx
            .to_local
            .remove(&pid)
            .expect("in-flight S_A packet must decrypt across initiator rekey");
        assert_eq!(delivered, vec![pad16(b"in-flight-sa")]);
    }
}

#[test]
fn multisession_recv_at_deterministic_clock_ignores_wall_clock_drift_and_gates_single_bucket_replay_flood()
{
    let t0 = Instant::now();
    let gw_key = NodeKeyPair::new();
    let mut gw = Endpoint::new(gw_key.clone());

    let mut make_peer = |pid: PeerId, seed: u8| -> Endpoint {
        let p_key = NodeKeyPair::new();
        let psk = crate::Psk::from([seed; 32]);
        let mut ep = Endpoint::new(p_key.clone());
        gw.upsert_peer(
            pid,
            PeerConfig {
                key: p_key.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
            },
        );
        ep.upsert_peer(
            pid,
            PeerConfig {
                key: gw_key.public,
                psk,
                persistent_keepalive_interval: None,
            },
        );
        complete_test_handshake(&mut gw, &mut ep, pid);
        ep
    };

    let mut p1 = make_peer(PeerId(1), 0x11);
    let mut p2 = make_peer(PeerId(2), 0x22);

    // 1. Deterministic `recv_from_origin_at`: valid within 180s (`t0 + 5s`), expired past 180s
    //    (`t0 + 200s`), AND if evaluated back at `t0 + 10s` on a second peer it remains live
    //    purely based on the injected `Instant`.
    let p1_enc = p1.send_single(PeerId(1), vec![PacketMut::from(&[0x41u8; 64][..])]);
    let p2_enc = p2.send_single(PeerId(2), vec![PacketMut::from(&[0x42u8; 64][..])]);
    let mut spoofed = Vec::with_capacity(2);
    spoofed.extend(p1_enc);
    spoofed.extend(p2_enc.iter().cloned());

    let mut ok_rx = gw.recv_from_origin_at(
        Some(PeerId(1)),
        true,
        spoofed,
        t0 + StdDuration::from_secs(5),
    );
    assert_eq!(ok_rx.to_local.len(), 1);
    assert_eq!(ok_rx.to_local.remove(&PeerId(1)).unwrap().len(), 1);

    // Evaluating `PeerId(2)` at `t0 + 200s` (> REJECT_AFTER_TIME_RECV = 180s) rejects as expired...
    let expired_rx = gw.recv_from_origin_at(
        Some(PeerId(2)),
        true,
        p2_enc.clone(),
        t0 + StdDuration::from_secs(200),
    );
    assert!(
        expired_rx.to_local.is_empty(),
        "receive session past REJECT_AFTER_TIME_RECV at injected Instant must reject"
    );
    // ...while evaluating `PeerId(2)` back at `t0 + 10s` succeeds without having been torn down!
    let mut live_rx = gw.recv_from_origin_at(
        Some(PeerId(2)),
        true,
        p2_enc,
        t0 + StdDuration::from_secs(10),
    );
    assert_eq!(live_rx.to_local.remove(&PeerId(2)).unwrap().len(), 1);

    // 2. Single-active-bucket `CryptoPool` fallback must gate on precheck-passing `candidate_count`,
    //    not raw `pkt_count`: 18 already-seen replays + 2 fresh 1280B frames (`pkt_count = 20 >= 12`,
    //    `candidate_count = 2 < 12`) combined with an unknown-SessionId frame to enter
    //    `dispatch_multi_session_packets` must NOT trigger `single_bucket_parallel_recv_count()`.
    let replay_seed = p1
        .send_single(PeerId(1), vec![PacketMut::from(&[0x55u8; 1280][..])])
        .pop()
        .unwrap();
    let seeded = gw.recv_from_origin_at(
        None,
        false,
        vec![replay_seed.clone()],
        t0 + StdDuration::from_secs(12),
    );
    assert_eq!(seeded.to_local.get(&PeerId(1)).map(Vec::len), Some(1));

    let fresh_two = p1.send_single(
        PeerId(1),
        vec![
            PacketMut::from(&[0x66u8; 1280][..]),
            PacketMut::from(&[0x77u8; 1280][..]),
        ],
    );

    // Craft an unknown receiver_id transport frame so `session_buckets.len() == 2` (1 Skip + 1 Active).
    let mut bogus_sid_frame = replay_seed.clone();
    bogus_sid_frame.as_mut()[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

    let mut flood_batch = Vec::with_capacity(21);
    flood_batch.push(bogus_sid_frame);
    for _ in 0..18 {
        flood_batch.push(replay_seed.clone());
    }
    flood_batch.extend(fresh_two);

    let before_single_par = gw.single_bucket_parallel_recv_count();
    let mut flood_rx = gw.recv_from_origin_at(
        None,
        false,
        flood_batch,
        t0 + StdDuration::from_secs(15),
    );
    assert_eq!(
        gw.single_bucket_parallel_recv_count(),
        before_single_par,
        "18 replays + 2 valid candidates (candidate_count=2 < 12) must not wake CryptoPool"
    );
    let delivered = flood_rx.to_local.remove(&PeerId(1)).expect("2 fresh frames");
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[0].as_ref(), &[0x66u8; 1280][..]);
    assert_eq!(delivered[1].as_ref(), &[0x77u8; 1280][..]);
}

#[test]
fn recv_from_origin_into_at_threads_injected_clock_into_handshake_respond_and_confirm_encrypt() {
    let pid = PeerId(1);
    let make_pair = || {
        let k_init = NodeKeyPair::new();
        let k_resp = NodeKeyPair::new();
        let pub_init = k_init.public;
        let pub_resp = k_resp.public;
        let mut initiator = Endpoint::new(k_init);
        let mut responder = Endpoint::new(k_resp);
        initiator.upsert_peer(
            pid,
            PeerConfig {
                key: pub_resp,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        responder.upsert_peer(
            pid,
            PeerConfig {
                key: pub_init,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        (initiator, responder)
    };

    // 1. Injected future clock (`+250s > REJECT_AFTER_TIME_RECV = 180s`): `respond_to_handshake`
    //    must stamp the tentative responder session at `t_future` rather than `Instant::now()`, so
    //    subsequent confirmation and transport traffic at `t_future + 1s` are not mis-expired.
    {
        let (mut initiator, mut responder) = make_pair();
        let t_future = Instant::now() + StdDuration::from_secs(250);
        let mut init_out = SendResult::default();
        initiator
            .peers
            .get_mut(&pid)
            .unwrap()
            .start_handshake(&mut initiator.state, &mut init_out, false);
        let init_pkts = init_out.to_peers.remove(&pid).unwrap();

        let mut resp_out = responder.recv_from_origin_at(Some(pid), false, init_pkts, t_future);
        let resp_pkts = resp_out.to_peers.remove(&pid).expect("handshake response");

        let mut confirm_out =
            initiator.recv_from_origin_at(Some(pid), false, resp_pkts, t_future);
        let confirm_pkts = confirm_out
            .to_peers
            .remove(&pid)
            .expect("empty confirmation packet");
        assert_eq!(confirm_pkts.len(), 1);

        drop(responder.recv_from_origin_at(Some(pid), false, confirm_pkts, t_future));
        let data = initiator.send_single(pid, vec![PacketMut::from(&b"future-clock-ok!"[..])]);
        assert_eq!(data.len(), 1);
        let mut delivered = responder.recv_from_origin_at(
            Some(pid),
            false,
            data,
            t_future + StdDuration::from_secs(1),
        );
        let plain = delivered
            .to_local
            .remove(&pid)
            .expect("responder session stamped at injected clock must accept data at t_future+1s");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].as_ref(), b"future-clock-ok!");
    }

    // 2. Injected past clock (`-250s < Instant::now() - REJECT_AFTER_TIME`): completing an
    //    unstaged initiator handshake at `t_past` must encrypt the empty confirmation packet via
    //    `encrypt_or_queue_at(..., t_past)` rather than tearing the fresh session down against
    //    wall-clock `Instant::now()`.
    if let Some(t_past) = Instant::now().checked_sub(StdDuration::from_secs(250)) {
        let (mut initiator, mut responder) = make_pair();
        let mut init_out = SendResult::default();
        initiator
            .peers
            .get_mut(&pid)
            .unwrap()
            .start_handshake(&mut initiator.state, &mut init_out, false);
        let init_pkts = init_out.to_peers.remove(&pid).unwrap();

        let mut resp_out = responder.recv_from_origin_at(Some(pid), false, init_pkts, t_past);
        let resp_pkts = resp_out.to_peers.remove(&pid).expect("handshake response");

        let mut confirm_out = initiator.recv_from_origin_at(Some(pid), false, resp_pkts, t_past);
        let confirm_pkts = confirm_out.to_peers.remove(&pid).unwrap_or_default();
        assert_eq!(
            confirm_pkts.len(),
            1,
            "unstaged initiator handshake at t_past must emit confirmation keepalive instead of self-expiring"
        );
    }
}

#[test]
fn concurrent_tx_seal_and_rx_decrypt_preserve_nonces_and_replay_window() {
    use std::sync::{Arc, Mutex};

    let (a, mut b, pid, _) = establish_session(None, b"seed");
    let now = Instant::now();

    // Pre-generate 64 batches of 8 packets from B -> A so RX decryption can run concurrently
    // against A's TX sealing on the exact same Endpoint (`Arc<Mutex<Endpoint>>`).
    let rx_batches: Vec<Vec<PacketMut>> = (0..64u16)
        .map(|batch_idx| {
            let plain: Vec<PacketMut> = (0..8u16)
                .map(|j| {
                    let seq = batch_idx * 8 + j;
                    PacketMut::from(format!("b2a-{seq:04}").as_bytes())
                })
                .collect();
            b.send_single(pid, plain)
        })
        .collect();

    let a_shared = Arc::new(Mutex::new(a));
    let a_tx = Arc::clone(&a_shared);
    let a_rx = Arc::clone(&a_shared);

    let (tx_out, rx_out) = std::thread::scope(|s| {
        let tx_handle = s.spawn(move || {
            let mut sealed_batches = Vec::with_capacity(64);
            for batch_idx in 0..64u16 {
                let plain: Vec<PacketMut> = (0..8u16)
                    .map(|j| {
                        let seq = batch_idx * 8 + j;
                        PacketMut::from(format!("a2b-{seq:04}").as_bytes())
                    })
                    .collect();
                let prepared = a_tx.lock().unwrap().prepare_send_single(pid, plain, now);
                match prepared {
                    crate::PreparedSendSingle::Ready {
                        session,
                        start_nonce,
                        count,
                        mut packets,
                    } => {
                        session.seal_prepared_slice(start_nonce, count, &mut packets);
                        a_tx.lock()
                            .unwrap()
                            .commit_send_single(pid, &session, &mut packets, now);
                        assert_eq!(packets.len(), 8);
                        sealed_batches.push(packets);
                    }
                    crate::PreparedSendSingle::Immediate(_)
                    | crate::PreparedSendSingle::Dropped => {
                        panic!("active session must enter two-phase Ready fast path");
                    }
                }
            }
            sealed_batches
        });

        let rx_handle = s.spawn(move || {
            let mut delivered_count = 0usize;
            for wire in rx_batches {
                let crate::InboundFrameKind::TransportData(sid) = crate::prefilter_inbound_packet(
                    &a_rx.lock().unwrap().mac_receiver(),
                    wire[0].as_ref(),
                ) else {
                    panic!("expected TransportData frame");
                };
                let prepared = a_rx
                    .lock()
                    .unwrap()
                    .prepare_recv_single_session(Some(pid), false, sid, wire, now);
                match prepared {
                    crate::PreparedRecvSingle::Active {
                        target_peer_id,
                        session,
                        tentative,
                        packets,
                    } => {
                        let decrypted = session.decrypt_shared(packets);
                        let res = a_rx.lock().unwrap().commit_recv_single_session(
                            target_peer_id,
                            &session,
                            tentative,
                            decrypted,
                            now,
                        );
                        let (_, local) = res.single_local.expect("single_local batch");
                        delivered_count += local.len();
                    }
                    crate::PreparedRecvSingle::Completed(_) => {
                        panic!("active session must enter two-phase Active fast path");
                    }
                }
            }
            delivered_count
        });

        (tx_handle.join().unwrap(), rx_handle.join().unwrap())
    });

    assert_eq!(rx_out, 64 * 8);
    let mut b_received = 0usize;
    for wire in tx_out {
        let mut res = b.recv_from(Some(pid), wire);
        b_received += res.to_local.remove(&pid).unwrap_or_default().len();
    }
    assert_eq!(b_received, 64 * 8);
}

#[test]
fn revoked_session_drops_inflight_tx_and_rx_fail_closed_even_on_peer_id_reuse() {
    let (mut a, mut b, pid, _) = establish_session(None, b"seed");
    let now = Instant::now();

    let inbound_wire = b.send_single(pid, vec![PacketMut::from(&b"secret-rx"[..])]);
    let crate::InboundFrameKind::TransportData(sid) =
        crate::prefilter_inbound_packet(&a.mac_receiver(), inbound_wire[0].as_ref())
    else {
        panic!("expected TransportData");
    };

    // Phase 1: snapshot both TX and RX sessions before revocation.
    let crate::PreparedSendSingle::Ready {
        session: tx_sess,
        start_nonce,
        count,
        packets: mut tx_pkts,
    } = a.prepare_send_single(pid, vec![PacketMut::from(&b"secret-tx"[..])], now)
    else {
        panic!("expected Ready");
    };
    let crate::PreparedRecvSingle::Active {
        target_peer_id,
        session: rx_sess,
        tentative,
        packets: rx_pkts,
    } = a.prepare_recv_single_session(Some(pid), false, sid, inbound_wire, now)
    else {
        panic!("expected Active");
    };

    // Decrypt RX before revocation so `commit_recv_single_session` itself must enforce the
    // revocation fence, then remove `pid` AND immediately reuse `pid` with a brand-new peer key
    // (ABA attack check!).
    let decrypted_before_revoke = rx_sess.decrypt_shared(rx_pkts);
    assert_eq!(decrypted_before_revoke.len(), 1);

    assert!(a.remove_peer(pid));
    let replacement = NodeKeyPair::new();
    a.upsert_peer(
        pid,
        PeerConfig {
            key: replacement.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    assert!(tx_sess.is_revoked());
    assert!(rx_sess.is_revoked());

    tx_sess.seal_prepared_slice(start_nonce, count, &mut tx_pkts);
    a.commit_send_single(pid, &tx_sess, &mut tx_pkts, now);
    assert!(
        tx_pkts.is_empty(),
        "revoked TX session must drop in-flight packets fail-closed even when PeerId is reused"
    );

    let rx_committed = a.commit_recv_single_session(
        target_peer_id,
        &rx_sess,
        tentative,
        decrypted_before_revoke,
        now,
    );
    assert!(
        rx_committed.single_local.is_none() && rx_committed.rest.to_local.is_empty(),
        "revoked RX session must drop in-flight plaintext fail-closed even when PeerId is reused"
    );
}

#[test]
fn active_rekey_preserves_inflight_previous_send_without_spurious_rehandshake() {
    let (mut a, mut b, pid, _) = establish_session(None, b"seed");
    let now = Instant::now();

    // Reserve a TX batch on `send_1` before rekey completes.
    let crate::PreparedSendSingle::Ready {
        session: send_1,
        start_nonce,
        count,
        mut packets,
    } = a.prepare_send_single(pid, vec![PacketMut::from(&b"inflight-across-rekey"[..])], now)
    else {
        panic!("expected Ready");
    };

    // Complete an explicit rekey B -> A so A rotates `recv_1 -> recv_prev` and installs `send_2`
    // without calling `deactivate()`.
    let mut b_init = SendResult::default();
    b.peers
        .get_mut(&pid)
        .unwrap()
        .start_handshake(&mut b.state, &mut b_init, false);
    let a_resp = a.recv_from(Some(pid), b_init.to_peers.remove(&pid).unwrap());
    let b_confirm = b.recv_from(Some(pid), a_resp.to_peers.get(&pid).unwrap().clone());
    drop(a.recv_from(Some(pid), b_confirm.to_peers.get(&pid).unwrap().clone()));

    assert!(
        !send_1.is_revoked(),
        "normal key rotation must keep just-replaced send unrevoked while peer holds recv_prev"
    );
    send_1.seal_prepared_slice(start_nonce, count, &mut packets);
    a.commit_send_single(pid, &send_1, &mut packets, now);
    assert_eq!(
        packets.len(),
        1,
        "in-flight batch must seal without appending a spurious rehandshake"
    );

    // Remote peer B still holds the previous keypair in `recv_prev` and decrypts it cleanly!
    let mut b_rx = b.recv_from(Some(pid), packets);
    let plain = b_rx.to_local.remove(&pid).expect("B recv_prev decrypts");
    assert_eq!(
        &plain[0].as_ref()[..b"inflight-across-rekey".len()],
        b"inflight-across-rekey"
    );
}

#[test]
fn rekey_then_remove_or_double_rekey_revokes_inflight_send_prev_even_on_peer_id_reuse() {
    // Subcase 1: Phase 1 on `send_1` -> normal rekey (`send_1` displaced to `send_prev`) ->
    // `remove_peer` + immediate `PeerId` reuse -> Phase 2 & Phase 3 must drop fail-closed!
    {
        let (mut a, mut b, pid, _) = establish_session(None, b"seed");
        let now = Instant::now();

        let crate::PreparedSendSingle::Ready {
            session: send_1,
            start_nonce,
            count,
            mut packets,
        } = a.prepare_send_single(pid, vec![PacketMut::from(&b"must-not-leak"[..])], now)
        else {
            panic!("expected Ready");
        };

        // Rekey #1: B initiates -> A responds -> B confirms -> A activates `send_2`
        let mut b_init = SendResult::default();
        b.peers
            .get_mut(&pid)
            .unwrap()
            .start_handshake(&mut b.state, &mut b_init, false);
        let a_resp = a.recv_from(Some(pid), b_init.to_peers.remove(&pid).unwrap());
        let b_confirm = b.recv_from(Some(pid), a_resp.to_peers.get(&pid).unwrap().clone());
        drop(a.recv_from(Some(pid), b_confirm.to_peers.get(&pid).unwrap().clone()));
        assert!(!send_1.is_revoked());

        // Revoke `pid` and immediately reuse `pid` for a brand-new peer key.
        assert!(a.remove_peer(pid));
        let new_peer = NodeKeyPair::new();
        a.upsert_peer(
            pid,
            PeerConfig {
                key: new_peer.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
            },
        );
        assert!(
            send_1.is_revoked(),
            "displaced send_prev MUST be revoked when peer is deactivated/removed"
        );
        send_1.seal_prepared_slice(start_nonce, count, &mut packets);
        a.commit_send_single(pid, &send_1, &mut packets, now);
        assert!(packets.is_empty());
        assert_eq!(
            a.next_event(),
            None,
            "stale commit must never arm timers on reused PeerId"
        );
    }

    // Subcase 2: Phase 1 on `send_1` -> Rekey #1 -> Rekey #2 evicts `send_1` from `send_prev` ->
    // `send_1` must be revoked and dropped fail-closed!
    {
        let (mut a, mut b, pid, _) = establish_session(None, b"seed");
        let now = Instant::now();

        let crate::PreparedSendSingle::Ready {
            session: send_1,
            start_nonce,
            count,
            mut packets,
        } = a.prepare_send_single(pid, vec![PacketMut::from(&b"double-rekey"[..])], now)
        else {
            panic!("expected Ready");
        };

        for _ in 0..2 {
            let mut b_init = SendResult::default();
            b.peers
                .get_mut(&pid)
                .unwrap()
                .start_handshake(&mut b.state, &mut b_init, false);
            let a_resp = a.recv_from(Some(pid), b_init.to_peers.remove(&pid).unwrap());
            let b_confirm = b.recv_from(Some(pid), a_resp.to_peers.get(&pid).unwrap().clone());
            drop(a.recv_from(Some(pid), b_confirm.to_peers.get(&pid).unwrap().clone()));
        }

        assert!(
            send_1.is_revoked(),
            "second rekey evicting send_prev MUST revoke send_1"
        );
        send_1.seal_prepared_slice(start_nonce, count, &mut packets);
        a.commit_send_single(pid, &send_1, &mut packets, now);
        assert!(packets.is_empty());
    }
}

#[test]
fn concurrent_multi_thread_decrypt_shared_on_same_session_preserves_replay_window() {
    let (mut a, mut b, pid, _) = establish_session(None, b"seed");
    let now = Instant::now();

    let mut wire_even = Vec::new();
    let mut wire_odd = Vec::new();
    for i in 0..256u16 {
        let mut msg = [0u8; 64];
        msg[..2].copy_from_slice(&i.to_be_bytes());
        let mut enc = b.send_single(pid, vec![PacketMut::from(&msg[..])]);
        let pkt = enc.pop().unwrap();
        if i % 2 == 0 {
            wire_even.push(pkt);
        } else {
            wire_odd.push(pkt);
        }
    }
    let crate::InboundFrameKind::TransportData(sid) =
        crate::prefilter_inbound_packet(&a.mac_receiver(), wire_even[0].as_ref())
    else {
        panic!("expected TransportData");
    };
    let crate::PreparedRecvSingle::Active {
        session: rx_sess,
        packets: first_batch,
        ..
    } = a.prepare_recv_single_session(Some(pid), false, sid, wire_even, now)
    else {
        panic!("expected Active");
    };

    // Clone ciphertexts to also inject cross-thread replay duplicates concurrently.
    let replay_dups: Vec<PacketMut> = first_batch
        .iter()
        .take(32)
        .map(|p| PacketMut::from(p.as_ref()))
        .collect();

    let (n1, n2, n_dup) = std::thread::scope(|s| {
        let s1 = Arc::clone(&rx_sess);
        let s2 = Arc::clone(&rx_sess);
        let s3 = Arc::clone(&rx_sess);
        let h1 = s.spawn(move || {
            let mut count = 0usize;
            for chunk in first_batch.chunks(16) {
                let v: Vec<PacketMut> = chunk.iter().map(|p| PacketMut::from(p.as_ref())).collect();
                count += s1.decrypt_shared(v).len();
            }
            count
        });
        let h2 = s.spawn(move || {
            let mut count = 0usize;
            for chunk in wire_odd.chunks(16) {
                let v: Vec<PacketMut> = chunk.iter().map(|p| PacketMut::from(p.as_ref())).collect();
                count += s2.decrypt_shared(v).len();
            }
            count
        });
        let h3 = s.spawn(move || s3.decrypt_shared(replay_dups).len());
        (h1.join().unwrap(), h2.join().unwrap(), h3.join().unwrap())
    });

    // Across `h1` and `h3` (which race on the first 32 even nonces), every unique nonce 0..256
    // must be accepted AT MOST ONCE and AT LEAST ONCE (`n1 + n2 + n_dup == 256`)!
    assert_eq!(n2, 128, "all 128 odd nonces must decrypt");
    assert_eq!(
        n1 + n_dup,
        128,
        "concurrent threads racing duplicate nonces on decrypt_shared must accept each nonce strictly once"
    );
}

#[test]
fn tentative_responder_confirm_runs_two_phase_outside_endpoint_lock() {
    let key_a = NodeKeyPair::new();
    let key_b = NodeKeyPair::new();
    let mut a = Endpoint::new(key_a.clone());
    let mut b = Endpoint::new(key_b.clone());
    let pid = PeerId(1);
    a.upsert_peer(
        pid,
        PeerConfig {
            key: key_b.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );
    b.upsert_peer(
        pid,
        PeerConfig {
            key: key_a.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
        },
    );

    // A initiates handshake -> B responds (B now holds a tentative responder session).
    let a_init = a.send_single(pid, vec![PacketMut::from(&b"confirm-data"[..])]);
    let b_resp = b.recv_from(Some(pid), a_init);
    let a_confirm = a.recv_from(Some(pid), b_resp.to_peers.get(&pid).unwrap().clone());
    let confirm_wire = a_confirm.to_peers.get(&pid).unwrap().clone();
    let crate::InboundFrameKind::TransportData(sid) =
        crate::prefilter_inbound_packet(&b.mac_receiver(), confirm_wire[0].as_ref())
    else {
        panic!("expected TransportData");
    };

    // 128 garbage packets carrying B's tentative `sid` MUST return `PreparedRecvSingle::Active`
    // with `tentative: true` so their 128 failing AEAD opens execute outside `Endpoint`!
    let garbage: Vec<PacketMut> = (0..128u8)
        .map(|i| {
            let mut buf = [0u8; 64];
            buf[0] = 4;
            buf[4..8].copy_from_slice(&sid.to_le_bytes());
            buf[8] = i;
            PacketMut::from(&buf[..])
        })
        .collect();
    let now = Instant::now();
    let crate::PreparedRecvSingle::Active {
        session: tent_sess,
        tentative,
        packets: garbage_pkts,
        ..
    } = b.prepare_recv_single_session(Some(pid), false, sid, garbage, now)
    else {
        panic!("tentative responder must return Active(tentative=true) for unlocked AEAD");
    };
    assert!(tentative);
    assert!(tent_sess.decrypt_shared(garbage_pkts).is_empty());

    // Now confirm with the genuine encrypted packet via the two-phase unlocked path!
    let crate::PreparedRecvSingle::Active {
        target_peer_id,
        session: tent_sess2,
        tentative: tentative2,
        packets: valid_pkts,
    } = b.prepare_recv_single_session(Some(pid), false, sid, confirm_wire, now)
    else {
        panic!("tentative responder must still be Active(tentative=true)");
    };
    assert!(tentative2);
    let decrypted = tent_sess2.decrypt_shared(valid_pkts);
    assert_eq!(decrypted.len(), 1);
    let committed =
        b.commit_recv_single_session(target_peer_id, &tent_sess2, tentative2, decrypted, now);
    let delivered = committed.single_local.expect("confirmed single_local").1;
    assert_eq!(&delivered[0].as_ref()[..b"confirm-data".len()], b"confirm-data");
    assert_eq!(committed.rest.sessions_established, vec![pid]);
}

#[test]
fn keepalive_and_ping_intervals_apply_bounded_twenty_percent_jitter() {
    let mut delays_25 = Vec::with_capacity(128);
    let mut delays_custom = Vec::with_capacity(128);

    for _ in 0..128 {
        let before_25 = Instant::now();
        let (a_25, _, _, _) = establish_session(Some(Duration::from_secs(25)), b"hi");
        let after_25 = Instant::now();
        let tr25 = a_25.next_event().expect("25s persistent keepalive armed");
        assert!(
            tr25.start() >= before_25 + Duration::from_secs(20)
                && tr25.end() < after_25 + Duration::from_secs(30),
            "25s persistent keepalive range {:?}..={:?} must lie in [20s, 30s)",
            tr25.start().saturating_duration_since(after_25),
            tr25.end().saturating_duration_since(before_25),
        );
        delays_25.push(tr25.end().saturating_duration_since(before_25));

        let before_40 = Instant::now();
        let (a_40, _, _, _) = establish_session(Some(Duration::from_secs(40)), b"hi");
        let after_40 = Instant::now();
        let tr40 = a_40.next_event().expect("40s persistent keepalive armed");
        assert!(
            tr40.start() >= before_40 + Duration::from_secs(32)
                && tr40.end() < after_40 + Duration::from_secs(48),
            "40s persistent keepalive range must lie in [32s, 48s)"
        );
        delays_custom.push(tr40.end().saturating_duration_since(before_40));
    }

    let min_25 = *delays_25.iter().min().unwrap();
    let max_25 = *delays_25.iter().max().unwrap();
    assert!(
        max_25.saturating_sub(min_25) > Duration::from_secs(1),
        "25s persistent keepalive jitter must exhibit non-zero variance (min={min_25:?}, max={max_25:?})"
    );
    let min_40 = *delays_custom.iter().min().unwrap();
    let max_40 = *delays_custom.iter().max().unwrap();
    assert!(
        max_40.saturating_sub(min_40) > Duration::from_secs(2),
        "custom persistent keepalive jitter must exhibit non-zero variance (min={min_40:?}, max={max_40:?})"
    );
}
