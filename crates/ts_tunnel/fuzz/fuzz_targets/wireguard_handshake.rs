//! WireGuard handshake & data receive fuzz target: drives raw unauthenticated packets,
//! MAC1-authenticated fuzzed initiations (148 B), responses (92 B) and cookie replies (64 B)
//! matching an active initiation's `sender_index`, and ciphertext packets into an active session.
#![no_main]

use std::sync::LazyLock;

use aead::consts::U16;
use blake2::{Blake2s256, Blake2sMac, Digest, digest::Mac as _};
use libfuzzer_sys::fuzz_target;
use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId, Psk};

static INIT_KP: LazyLock<NodeKeyPair> = LazyLock::new(|| {
    let priv_key = NodePrivateKey::from([0x12u8; 32]);
    NodeKeyPair {
        public: priv_key.public_key(),
        private: priv_key,
    }
});

static RESP_KP: LazyLock<NodeKeyPair> = LazyLock::new(|| {
    let priv_key = NodePrivateKey::from([0x34u8; 32]);
    NodeKeyPair {
        public: priv_key.public_key(),
        private: priv_key,
    }
});

static INIT_MAC1_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| compute_mac1_key(&INIT_KP.public));
static RESP_MAC1_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| compute_mac1_key(&RESP_KP.public));

fn compute_mac1_key(pub_key: &NodePublicKey) -> [u8; 32] {
    let mut h = Blake2s256::new_with_prefix(b"mac1----");
    h.update(pub_key.to_bytes());
    h.finalize().into()
}

fn stamp_mac1(mac1_key: &[u8; 32], pkt: &mut [u8]) {
    if pkt.len() < 32 {
        return;
    }
    let split = pkt.len() - 32;
    let mut m: Blake2sMac<U16> = Blake2sMac::new(&(*mac1_key).into());
    m.update(&pkt[..split]);
    let tag = m.finalize().into_bytes();
    pkt[split..split + 16].copy_from_slice(&tag);
}

fn fresh_pair() -> (Endpoint, Endpoint) {
    let psk = Psk::from([0x56u8; 32]);
    let mut a = Endpoint::new(INIT_KP.clone());
    let mut b = Endpoint::new(RESP_KP.clone());
    a.upsert_peer(
        PeerId(1),
        PeerConfig {
            key: RESP_KP.public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
        },
    );
    b.upsert_peer(
        PeerId(1),
        PeerConfig {
            key: INIT_KP.public,
            psk,
            persistent_keepalive_interval: None,
        },
    );
    (a, b)
}

fuzz_target!(|data: &[u8]| {
    let (mut init_ep, mut resp_ep) = fresh_pair();

    // 1. Raw untrusted byte batches directly into responder `recv_from` / `recv`.
    let raw_batch: Vec<PacketMut> = data
        .chunks(data.first().map(|&b| usize::from(b).max(1)).unwrap_or(64))
        .take(4)
        .map(PacketMut::from)
        .collect();
    let _ = resp_ep.recv_from(Some(PeerId(1)), raw_batch);
    let _ = resp_ep.recv([PacketMut::from(data)]);

    // 2. MAC1-stamped fuzzed 148-byte HandshakeInitiation into responder.
    let mut init_buf = [0u8; 148];
    let copy_len = data.len().min(init_buf.len());
    init_buf[..copy_len].copy_from_slice(&data[..copy_len]);
    init_buf[0..4].copy_from_slice(&[1, 0, 0, 0]);
    stamp_mac1(&RESP_MAC1_KEY, &mut init_buf);
    let _ = resp_ep.recv_from(Some(PeerId(1)), [PacketMut::from(&init_buf[..])]);

    // 3. Initiate a real handshake on `init_ep` to grab its real `sender_index`, then feed both a
    // MAC1-stamped fuzzed 92-byte HandshakeResponse and a 64-byte CookieReply for that index.
    let send_res = init_ep.send([(PeerId(1), vec![PacketMut::from(&[0x45u8; 20][..])])]);
    if let Some(inits) = send_res.to_peers.get(&PeerId(1))
        && let Some(real_init) = inits.first()
        && let Some(init_sender_idx) = real_init.as_ref().get(4..8)
    {
        let mut resp_buf = [0u8; 92];
        let rlen = data.len().min(resp_buf.len());
        resp_buf[..rlen].copy_from_slice(&data[..rlen]);
        resp_buf[0..4].copy_from_slice(&[2, 0, 0, 0]);
        resp_buf[8..12].copy_from_slice(init_sender_idx);
        stamp_mac1(&INIT_MAC1_KEY, &mut resp_buf);
        let _ = init_ep.recv_from(Some(PeerId(1)), [PacketMut::from(&resp_buf[..])]);

        let mut cookie_buf = [0u8; 64];
        let clen = data.len().min(cookie_buf.len());
        cookie_buf[..clen].copy_from_slice(&data[..clen]);
        cookie_buf[0..4].copy_from_slice(&[3, 0, 0, 0]);
        cookie_buf[4..8].copy_from_slice(init_sender_idx);
        let _ = init_ep.recv_from(Some(PeerId(1)), [PacketMut::from(&cookie_buf[..])]);
    }

    // 4. Complete a real session once per non-trivial input and fuzz session-indexed Data frames.
    if data.len() >= 32 {
        let (mut a, mut b) = fresh_pair();
        let s1 = a.send([(PeerId(1), vec![PacketMut::from(&[0x45u8; 20][..])])]);
        if let Some(inits) = s1.to_peers.into_values().next()
            && let Some(resps) = b.recv(inits).to_peers.into_values().next()
            && let Some(data_pkts) = a.recv(resps).to_peers.into_values().next()
            && let Some(first_data) = data_pkts.first()
            && let Some(resp_recv_idx) = first_data.as_ref().get(4..8)
        {
            let mut pkt = vec![0u8; data.len().max(32)];
            pkt[..data.len()].copy_from_slice(data);
            pkt[0..4].copy_from_slice(&[4, 0, 0, 0]);
            pkt[4..8].copy_from_slice(resp_recv_idx);
            let _ = b.recv_from(Some(PeerId(1)), [PacketMut::from(pkt.as_slice())]);
        }
    }
});
