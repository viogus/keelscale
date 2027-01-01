use std::{sync::Arc, time::Instant};

use crate::scheduler::Handle;
#[cfg(not(feature = "ring-aead"))]
use aead::AeadInPlace;
use blake2::{Blake2s256, Digest};
#[cfg(not(feature = "ring-aead"))]
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::SimpleHkdf;
#[cfg(feature = "ring-aead")]
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};
use ts_packet::PacketMut;
use zerocopy::{FromZeros, IntoBytes};
#[cfg(feature = "ring-aead")]
use zeroize::Zeroizing;

use crate::{
    config::Psk,
    endpoint::Event,
    macs::{MACReceiver, MACSender, Mac},
    messages::*,
    session::{ReceiveSession, TransmitSession},
    time::TAI64N,
};

/// The symmetric session keys produced by a WireGuard handshake.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct SessionKeys {
    initiator_to_responder: [u8; 32],
    responder_to_initiator: [u8; 32],
}

/// The state of a partially processed handshake.
///
/// Has to be cloneable because we may have to attempt finalization of the handshake
/// as the initiator multiple times, if rogue invalid responses are received. It's
/// deliberately not Copy, because cloning and allowing potential reuse of the cipher
/// state is risky and needs to be a deliberate act.
///
/// Wipes its secret key-derivation material on drop: each `mix_*` step consumes `self` and produces
/// a fresh state, so the superseded `chaining_key` (a live HKDF chaining secret) is dropped — and
/// now zeroized — every step rather than lingering in freed stack memory. `cipher` is skipped
/// because `ChaCha20Poly1305` / `Zeroizing<[u8; 32]>` is itself `ZeroizeOnDrop`; it wipes its own
/// key via drop-glue. `hash` is not secret (it is a public transcript hash) but zeroizes for free
/// as a fixed array. No `Debug` is derived, so none of this can leak through `{:?}`.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
struct HandshakeState {
    hash: [u8; 32],
    chaining_key: [u8; 32],
    #[cfg(feature = "ring-aead")]
    #[zeroize(skip)]
    cipher: Option<Zeroizing<[u8; 32]>>,
    #[cfg(not(feature = "ring-aead"))]
    #[zeroize(skip)]
    cipher: Option<ChaCha20Poly1305>,
}

/// Initialize a handshake AEAD key/cipher with the given 32-byte key.
#[cfg(feature = "ring-aead")]
fn must_cipher(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(*key)
}

/// Initialize a ChaCha20Poly1305 cipher with the given key.
#[cfg(not(feature = "ring-aead"))]
fn must_cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

/// Use HKDF to derive two 32-byte values.
fn must_hkdf2(chaining_key: &[u8; 32], key: &[u8]) -> ([u8; 32], [u8; 32]) {
    let kdf = SimpleHkdf::<Blake2s256>::new(Some(chaining_key), key);
    // `Zeroizing` wipes the derived key material (the next chaining key + an AEAD key) when this
    // buffer drops, rather than leaving it in freed stack memory. The returned halves flow into a
    // `ZeroizeOnDrop` `HandshakeState.chaining_key` or a `ZeroizeOnDrop` cipher, which wipe in turn.
    let mut expanded = zeroize::Zeroizing::new([0u8; 64]);
    // Expansion only fails if you request more bytes than the KDF can provide. This KDF can always
    // provide 64 bytes (<= 255 * 32B).
    let Ok(()) = kdf.expand(&[], expanded.as_mut_slice()) else {
        unreachable!("HKDF-BLAKE2s expand of 64 bytes cannot exceed max output length");
    };
    let ([a, b], _) = expanded.as_chunks::<32>() else {
        unreachable!("64-byte buffer splits into two 32-byte chunks");
    };
    (*a, *b)
}

/// Use HKDF to derive three 32-byte values.
fn must_hkdf3(chaining_key: &[u8; 32], key: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let kdf = SimpleHkdf::<Blake2s256>::new(Some(chaining_key), key);
    // Zeroized on drop — see `must_hkdf2`.
    let mut expanded = zeroize::Zeroizing::new([0u8; 96]);
    // Expansion only fails if you request more bytes than the KDF can provide. This KDF can always
    // provide 96 bytes (<= 255 * 32B).
    let Ok(()) = kdf.expand(&[], expanded.as_mut_slice()) else {
        unreachable!("HKDF-BLAKE2s expand of 96 bytes cannot exceed max output length");
    };
    let ([a, b, c], _) = expanded.as_chunks::<32>() else {
        unreachable!("96-byte buffer splits into three 32-byte chunks");
    };
    (*a, *b, *c)
}

impl HandshakeState {
    fn new(responder_static: NodePublicKey) -> HandshakeState {
        // TODO: precompute initial hash and chaining key, unless the compiler
        // is clever enough to figure it out by itself?
        let init = Blake2s256::digest("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
        HandshakeState {
            hash: init.into(),
            chaining_key: init.into(),
            cipher: None,
        }
        .mix_hash(b"WireGuard v1 zx2c4 Jason@zx2c4.com")
        .mix_hash(responder_static.as_bytes())
    }

    /// Mix data into the handshake state.
    ///
    /// This is the MixHash() operation in the Noise spec.
    fn mix_hash(mut self, data: &[u8]) -> Self {
        let mut h = Blake2s256::new_with_prefix(self.hash);
        h.update(data);
        h.finalize_into(self.hash.as_mut_bytes().into());
        self
    }

    /// Mix a symmetric key into the handshake state, producing a single-use AEAD
    /// cipher able to encrypt/decrypt the next portion of the handshake.
    ///
    /// This is the MixKey() operation in the Noise spec.
    fn mix_key(self, key: &[u8; 32]) -> HandshakeState {
        let (ck, k) = must_hkdf2(&self.chaining_key, key);
        HandshakeState {
            hash: self.hash,
            chaining_key: ck,
            cipher: Some(must_cipher(&k)),
        }
    }

    /// Derive a one-time AEAD from the pre-shared symmetric key.
    ///
    /// This is the `psk` handshake step.
    fn mix_psk(self, psk: &Psk) -> HandshakeState {
        let (ck, h, k) = must_hkdf3(&self.chaining_key, psk.as_ref());
        HandshakeState {
            hash: self.hash,
            chaining_key: ck,
            cipher: Some(must_cipher(&k)),
        }
        .mix_hash(&h)
    }

    /// Finalize the handshake and return a pair of symmetric session keys.
    ///
    /// This is the Split() operation in the Noise spec.
    fn finish(self) -> SessionKeys {
        let (k1, k2) = must_hkdf2(&self.chaining_key, &[]);
        let k1 = zeroize::Zeroizing::new(k1);
        let k2 = zeroize::Zeroizing::new(k2);
        SessionKeys {
            initiator_to_responder: *k1,
            responder_to_initiator: *k2,
        }
    }

    /// Encrypt cleartext into dst.
    ///
    /// dst must be 16 bytes longer than cleartext, and is overwritten.
    ///
    /// This is the EncryptAndHash() operation in the Noise spec.
    ///
    /// # Panics
    /// Panics if dst is not exactly 16 bytes longer than cleartext, or if called at an
    /// incorrect stage of the handshake where encryption is forbidden.
    fn encrypt(mut self, cleartext: &[u8], dst: &mut [u8]) -> HandshakeState {
        assert_eq!(
            dst.len(),
            cleartext.len() + 16,
            "output slice provided to encrypt must be 16 bytes longer than the input"
        );
        let cipher = self
            .cipher
            .take()
            .expect("HandshakeState::encrypt requires an active cipher");
        // The cipher API here is awkward: we can either encrypt into a fresh Vec (causing an alloc), or we
        // can encrypt in place. The operation we want, encrypting into a provided slice of the right size,
        // isn't available.
        //
        // So, we do a little dance of copying the cleartext to the destination slice, then encrypt in place
        // and add the authentication tag to the end. This is unwieldy, but being able to pass in a destination
        // slice plays much nicer with zerocopy's transmutations.
        let (dst_body, dst_tag) = dst.split_at_mut(cleartext.len());
        dst_body.copy_from_slice(cleartext);
        let nonce = [0; 12];
        #[cfg(feature = "ring-aead")]
        {
            let ring_cipher = LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, cipher.as_ref())
                    .expect("fixed-size ChaCha20-Poly1305 key"),
            );
            // ChaCha20Poly1305 only fails if you try to encrypt more than ~274GiB in a single call.
            // Handshake messages are fixed-size tiny buffers.
            let Ok(tag) = ring_cipher.seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&self.hash),
                dst_body,
            ) else {
                unreachable!("Noise handshake payload cannot overflow ChaCha20 counter");
            };
            dst_tag.copy_from_slice(tag.as_ref());
        }
        #[cfg(not(feature = "ring-aead"))]
        {
            // ChaCha20Poly1305 only fails if you try to encrypt more than ~274GiB in a single call.
            // Handshake messages are fixed-size tiny buffers.
            let Ok(tag) = cipher.encrypt_in_place_detached(&nonce.into(), &self.hash, dst_body)
            else {
                unreachable!("Noise handshake payload cannot overflow ChaCha20 counter");
            };
            dst_tag.copy_from_slice(tag.as_slice());
        }
        self.mix_hash(dst)
    }

    /// Decrypt ciphertext and return the cleartext.
    ///
    /// This is the DecryptAndHash() operation in the Noise spec.
    fn decrypt(mut self, ciphertext: &[u8], dst: &mut [u8]) -> Option<HandshakeState> {
        let (ct_body, ct_tag) = ciphertext.split_last_chunk::<16>()?;
        if dst.len() != ct_body.len() {
            return None;
        }
        let cipher = self.cipher.take()?;
        let nonce = [0; 12];
        #[cfg(feature = "ring-aead")]
        {
            let _ = ct_tag;
            let ring_cipher = LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, cipher.as_ref())
                    .expect("fixed-size ChaCha20-Poly1305 key"),
            );
            let mut stack_buf = Zeroizing::new([0u8; 64]);
            let mut heap_buf = Zeroizing::new(Vec::new());
            let buf: &mut [u8] = if ciphertext.len() <= stack_buf.len() {
                let s = &mut stack_buf[..ciphertext.len()];
                s.copy_from_slice(ciphertext);
                s
            } else {
                heap_buf.extend_from_slice(ciphertext);
                heap_buf.as_mut_slice()
            };
            let plaintext = ring_cipher
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&self.hash),
                    buf,
                )
                .inspect_err(|_| {
                    tracing::warn!("decryption failed");
                })
                .ok()?;
            dst.copy_from_slice(plaintext);
        }
        #[cfg(not(feature = "ring-aead"))]
        {
            // Awkward API, see the longer comment in encrypt() for details.
            dst.copy_from_slice(ct_body);
            cipher
                .decrypt_in_place_detached(&nonce.into(), &self.hash, dst, ct_tag.into())
                .inspect_err(|e| {
                    tracing::warn!(error = %e, "decryption failed");
                })
                .ok()?;
        }
        Some(self.mix_hash(ciphertext))
    }
}

/// A partially completed incoming handshake.
pub struct ReceivedHandshake {
    send_id: SessionId,

    // Info decrypted from the HandshakeInitiation
    peer_ephemeral: x25519_dalek::PublicKey,
    peer_static: NodePublicKey,
    pub timestamp: TAI64N,

    // State needed to complete the handshake
    handshake: HandshakeState,
}

/// Pre-`ss` lookup result supplied to [`ReceivedHandshake::new_checked_result`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreSsLookup {
    /// Unknown peer public key or invalid/low-order static shared secret (`BadCrypto`).
    UnknownOrInvalid,
    /// Known peer with precomputed static-static shared secret `ss` and current throttle decision.
    Known {
        static_shared: [u8; 32],
        has_tokens: bool,
    },
}

/// Failure reason returned by [`ReceivedHandshake::new_checked_result`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandshakeParseError {
    BadCrypto,
    PeerThrottled,
}

impl ReceivedHandshake {
    /// Process a peer's handshake initiation message.
    #[cfg(test)]
    pub fn new(
        pkt: &HandshakeInitiation,
        my_static: &NodeKeyPair,
        macs: &MACReceiver,
    ) -> Option<ReceivedHandshake> {
        Self::new_checked(pkt, my_static, macs, |_| true)
    }

    /// Process a peer's handshake initiation message, running `allow_peer_pre_ss_dh` on the
    /// decrypted static peer public key strictly before performing the second (`ss`) X25519 DH.
    #[cfg(test)]
    pub(crate) fn new_checked(
        pkt: &HandshakeInitiation,
        my_static: &NodeKeyPair,
        macs: &MACReceiver,
        mut allow_peer_pre_ss_dh: impl FnMut(&NodePublicKey) -> bool,
    ) -> Option<ReceivedHandshake> {
        let my_priv = x25519_dalek::StaticSecret::from(&my_static.private);
        Self::new_checked_result(pkt, my_static, macs, |peer_static| {
            let ss = my_priv.diffie_hellman(&x25519_dalek::PublicKey::from(peer_static.to_bytes()));
            if !ss.was_contributory() {
                return PreSsLookup::UnknownOrInvalid;
            }
            PreSsLookup::Known {
                static_shared: *ss.as_bytes(),
                has_tokens: allow_peer_pre_ss_dh(peer_static),
            }
        })
        .ok()
    }

    /// Variant of `new_checked` that rejects unknown peer keys and verifies `timestamp_sealed`
    /// symmetrically with the precomputed static-static shared secret `ss` strictly before
    /// classifying a known peer as [`HandshakeParseError::PeerThrottled`] (`[M-08]`, `[H-05]`).
    pub(crate) fn new_checked_result(
        pkt: &HandshakeInitiation,
        my_static: &NodeKeyPair,
        macs: &MACReceiver,
        mut lookup_peer_pre_ss: impl FnMut(&NodePublicKey) -> PreSsLookup,
    ) -> Result<ReceivedHandshake, HandshakeParseError> {
        if !macs.verify_macs(pkt.as_bytes()) {
            return Err(HandshakeParseError::BadCrypto);
        };

        let peer_ephemeral = x25519_dalek::PublicKey::from(pkt.ephemeral_pub);
        let my_static_dalek = x25519_dalek::StaticSecret::from(&my_static.private);
        let es = my_static_dalek.diffie_hellman(&peer_ephemeral);
        if !es.was_contributory() {
            return Err(HandshakeParseError::BadCrypto);
        }
        let mut peer_static_bytes = [0; 32];
        let mut timestamp = TAI64N::new_zeroed();
        let handshake = HandshakeState::new(my_static.public)
            .mix_hash(&pkt.ephemeral_pub) // e
            .mix_key(&pkt.ephemeral_pub) // e (extra mixing required by psk variant)
            .mix_key(es.as_bytes()) // es (reversed because this is the responder)
            .decrypt(&pkt.static_pub_sealed, &mut peer_static_bytes)
            .ok_or(HandshakeParseError::BadCrypto)?; // s
        let peer_static = NodePublicKey::from(peer_static_bytes);
        if !ts_keys::is_contributory_x25519_public(&peer_static_bytes) {
            return Err(HandshakeParseError::BadCrypto);
        }
        let PreSsLookup::Known {
            mut static_shared,
            has_tokens,
        } = lookup_peer_pre_ss(&peer_static)
        else {
            return Err(HandshakeParseError::BadCrypto);
        };
        let handshake = handshake
            .mix_key(&static_shared) // ss (precomputed per-peer static shared secret)
            .decrypt(&pkt.timestamp_sealed, timestamp.as_mut_bytes())
            .ok_or_else(|| {
                zeroize::Zeroize::zeroize(&mut static_shared);
                HandshakeParseError::BadCrypto
            })?; // payload
        zeroize::Zeroize::zeroize(&mut static_shared);
        if !has_tokens {
            return Err(HandshakeParseError::PeerThrottled);
        }

        Ok(ReceivedHandshake {
            handshake,
            timestamp,
            peer_static,
            peer_ephemeral: x25519_dalek::PublicKey::from(pkt.ephemeral_pub),
            send_id: pkt.sender_id,
        })
    }

    /// Finalize the handshake, producing a HandshakeResponse.
    #[cfg(test)]
    pub fn respond(
        self,
        session_id: SessionId,
        psk: &Psk,
        macs: &MACSender,
        now: Instant,
    ) -> (SessionPair, PacketMut) {
        let (pair, pkt, _) = self.respond_with_mac(session_id, psk, macs, now);
        (pair, pkt)
    }

    pub(crate) fn respond_with_mac(
        self,
        session_id: SessionId,
        psk: &Psk,
        macs: &MACSender,
        now: Instant,
    ) -> (SessionPair, PacketMut, Mac) {
        let my_ephemeral = x25519_dalek::ReusableSecret::random();
        let my_ephemeral_pub = x25519_dalek::PublicKey::from(&my_ephemeral);
        let mut response = HandshakeResponse {
            sender_id: session_id,
            receiver_id: self.send_id,
            ephemeral_pub: my_ephemeral_pub.to_bytes(),
            ..Default::default()
        };

        let session_keys = self
            .handshake
            .mix_hash(&my_ephemeral_pub.to_bytes()) // e
            .mix_key(&my_ephemeral_pub.to_bytes()) // e (extra mixing required by psk variant)
            .mix_key(my_ephemeral.diffie_hellman(&self.peer_ephemeral).as_bytes()) // ee
            .mix_key(
                my_ephemeral
                    .diffie_hellman(&self.peer_static.into())
                    .as_bytes(),
            ) // se (reversed because this is the responder)
            .mix_psk(psk) // psk
            .encrypt(&[], &mut response.auth_tag) // payload (empty, but must encrypt to generate an auth tag)
            .finish();

        let send = TransmitSession::new(session_keys.responder_to_initiator, self.send_id, now);
        let recv = ReceiveSession::new(session_keys.initiator_to_responder, session_id, now);
        let mut pkt = PacketMut::from(response.as_bytes());
        let mac1 = macs.write_macs(pkt.as_mut());
        (SessionPair { send, recv }, pkt, mac1)
    }

    pub fn peer_static(&self) -> NodePublicKey {
        self.peer_static
    }
}

/// Generate a handshake initiation message for a peer.
pub fn initiate_handshake(
    endpoint_static: NodePrivateKey,
    peer_static: NodePublicKey,
    session_id: SessionId,
    timestamp: TAI64N,
) -> (SentHandshake, HandshakeInitiation) {
    let ephemeral = x25519_dalek::ReusableSecret::random();
    let ephemeral_pub = x25519_dalek::PublicKey::from(&ephemeral);
    // Derive from borrows: `endpoint_static` is moved into `SentHandshake.my_static` below and is
    // no longer `Copy`, so the public-key and DH derivations must not consume it here.
    let endpoint_static_pub = NodePublicKey::from(&endpoint_static);

    let mut pkt = HandshakeInitiation {
        sender_id: session_id,
        ephemeral_pub: ephemeral_pub.to_bytes(),
        ..Default::default()
    };

    let handshake = HandshakeState::new(peer_static)
        .mix_hash(ephemeral_pub.as_bytes()) // e
        .mix_key(ephemeral_pub.as_bytes()) // e (extra mixing required by psk variant)
        .mix_key(ephemeral.diffie_hellman(&peer_static.into()).as_bytes()) // es
        .encrypt(endpoint_static_pub.as_bytes(), &mut pkt.static_pub_sealed) // s
        .mix_key(
            x25519_dalek::StaticSecret::from(&endpoint_static)
                .diffie_hellman(&peer_static.into())
                .as_bytes(),
        ) // ss
        .encrypt(timestamp.as_bytes(), &mut pkt.timestamp_sealed); // payload

    let ret = SentHandshake {
        id: session_id,
        my_ephemeral: ephemeral,
        my_static: endpoint_static,
        handshake,
    };

    (ret, pkt)
}

/// A partially completed sent handshake.
pub struct SentHandshake {
    pub id: SessionId,
    my_ephemeral: x25519_dalek::ReusableSecret,
    my_static: NodePrivateKey,
    handshake: HandshakeState,
}

pub struct SessionPair {
    pub send: TransmitSession,
    pub recv: ReceiveSession,
}

pub(crate) struct ArcSessionPair {
    pub(crate) send: Arc<TransmitSession>,
    pub(crate) recv: Arc<ReceiveSession>,
}

/// A handshake with a peer.
///
/// Both roles are tracked simultaneously. WireGuard handshakes are symmetric: either peer may
/// initiate, and a peer that has sent its own initiation must still respond to the other peer's
/// initiation (real wireguard-go / Tailscale / kernel peers expect a response and will not
/// converge otherwise). When both peers initiate at the same time (a "simultaneous initiation"
/// race, common on an idle relay-only path where both ends rekey in lockstep), each peer ends up
/// holding *both* an in-flight initiator state (awaiting the peer's response) and a responder
/// state (awaiting a confirming transport packet). Both handshakes are driven to completion and
/// the session converges on whichever pair's first transport packet arrives — the existing
/// `SessionState` rotation absorbs the second completion as an ordinary rekey overlap. Retaining
/// both roles (rather than a pubkey tie-break, which would be interop-unsafe) is the canonical fix
/// used by boringtun, wireguard-go, and the Linux kernel.
pub(crate) struct Handshake {
    /// Initiator role: we sent a [`HandshakeInitiation`] and are awaiting a [`HandshakeResponse`]
    /// (msg2). Holds the in-progress [`SentHandshake`], the `REKEY_TIMEOUT` handle (on expiry the
    /// stale initiation is abandoned and a *fresh* handshake is started — not a retransmit of this
    /// one), and our mac1 (needed to authenticate a cookie reply).
    initiated: Option<(SentHandshake, Handle<Event>, Mac)>,
    /// Responder role: we responded to the peer's [`HandshakeInitiation`] and are awaiting an
    /// initial transport message to confirm the new session, alongside the `mac1` written onto our
    /// [`HandshakeResponse`] so an under-load [`CookieReply`] targeting `recv.id()` can be opened.
    responded: Option<(ArcSessionPair, Mac)>,
}

impl Handshake {
    /// An idle handshake: neither an initiation in flight nor a tentative responder session.
    pub(crate) const fn none() -> Handshake {
        Handshake {
            initiated: None,
            responded: None,
        }
    }

    /// Discard pending roles, revoke any tentative responder sessions, and cancel the initiation
    /// timer. The caller must free their IDs.
    pub(crate) fn cancel(self) {
        if let Some((_, timeout, _)) = self.initiated {
            timeout.cancel();
        }
        if let Some((tentative, _)) = self.responded {
            tentative.send.revoke();
            tentative.recv.revoke();
        }
    }

    /// Cancel and discard the in-flight initiator role (returning its allocated local receive
    /// session id so the caller can reclaim it), while leaving any tentative responder role intact.
    pub(crate) fn clear_initiated(&mut self) -> Option<SessionId> {
        let (sent, timeout, _) = self.initiated.take()?;
        timeout.cancel();
        Some(sent.id)
    }

    /// Record a freshly-sent initiation as the initiator role, leaving the responder role
    /// untouched.
    ///
    /// Setting (not replacing) the slot is load-bearing: a tentative responder session
    /// (`responded`) may already exist (simultaneous initiation), and it owns an allocated receive
    /// id — clobbering it here would both drop a convergeable session and leak that id. The
    /// caller (`start_handshake`) guarantees no initiator is already in flight, so this never
    /// overwrites a live initiation (which would orphan its timeout handle).
    pub(crate) fn set_initiated(
        &mut self,
        sent: SentHandshake,
        timeout: Handle<Event>,
        mac1: Mac,
    ) -> Option<SessionId> {
        debug_assert!(
            self.initiated.is_none(),
            "start_handshake should only run with no initiation already in flight"
        );
        self.initiated
            .replace((sent, timeout, mac1))
            .map(|(old_sent, old_timeout, _)| {
                old_timeout.cancel();
                old_sent.id
            })
    }

    /// Whether an *initiation* of ours is in flight (awaiting a response).
    ///
    /// Deliberately gates ONLY on the initiator role: callers use this to decide whether to start
    /// a fresh handshake, and a tentative responder session (`responded`) does not represent an
    /// outgoing handshake we're driving — it's the peer's, awaiting confirmation. Suppressing a
    /// fresh initiation because we happen to be a tentative responder would stall rekey.
    pub(crate) fn is_active(&self) -> bool {
        self.initiated.is_some()
    }

    /// The session id we allocated for the in-flight initiation, if any (i.e. the recv id of the
    /// session that completing as initiator will produce).
    pub(crate) fn initiated_session_id(&self) -> Option<SessionId> {
        self.initiated.as_ref().map(|(handshake, ..)| handshake.id)
    }

    /// Returns `true` iff an initiation is currently in flight with `receiver_id`.
    pub(crate) fn matches_initiated_id(&self, receiver_id: SessionId) -> bool {
        self.initiated
            .as_ref()
            .is_some_and(|(sent, ..)| sent.id == receiver_id)
    }

    /// The receive session id of the tentative responder session, if any.
    pub(crate) fn responded_session_id(&self) -> Option<SessionId> {
        self.responded
            .as_ref()
            .map(|(tentative, _)| tentative.recv.id())
    }

    /// Look up the outbound `mac1` matching `receiver_id` (either our in-flight
    /// [`HandshakeInitiation`] or our tentative responder [`HandshakeResponse`]) (`[H-02]`).
    pub(crate) fn mac1_for_cookie_reply(&self, receiver_id: SessionId) -> Option<&Mac> {
        if let Some((sent, _, mac1)) = self.initiated.as_ref()
            && sent.id == receiver_id
        {
            return Some(mac1);
        }
        if let Some((tentative, mac1)) = self.responded.as_ref()
            && tentative.recv.id() == receiver_id
        {
            return Some(mac1);
        }
        None
    }

    /// Respond to a peer's handshake initiation, storing the tentative responder session to await
    /// confirmation.
    ///
    /// This NEVER touches the initiator role: a simultaneous initiation of ours stays in flight so
    /// both handshakes can complete. Responding always happens, matching wireguard-go / the kernel
    /// (a real peer expects a response to its msg1 regardless of our own pending initiation).
    ///
    /// If a previous tentative responder session was displaced, its receive session id is returned
    /// so the caller can free it from the [`crate::endpoint`] id map.
    pub(crate) fn respond(
        &mut self,
        session_id: SessionId,
        handshake: ReceivedHandshake,
        psk: &Psk,
        cookie_sender: &MACSender,
        now: Instant,
    ) -> (PacketMut, Option<SessionId>) {
        let (session, packet, mac1) =
            handshake.respond_with_mac(session_id, psk, cookie_sender, now);
        let arc_pair = ArcSessionPair {
            send: Arc::new(session.send),
            recv: Arc::new(session.recv),
        };
        let displaced = self.responded.replace((arc_pair, mac1)).map(|(old, _)| {
            old.send.revoke();
            old.recv.revoke();
            old.recv.id()
        });
        (packet, displaced)
    }

    /// Finish a handshake as the initiator, returning the newly established sessions.
    ///
    /// Consumes ONLY the initiator role on success (the responder role, if any, is left intact so a
    /// simultaneously-initiated handshake can still confirm). The handshake state is unchanged if
    /// the handshake cannot complete, either because there's no initiation in flight or because the
    /// handshake response isn't a valid completion of it.
    pub(crate) fn finish(
        &mut self,
        packet: &HandshakeResponse,
        psk: &Psk,
        cookies: &MACReceiver,
        now: Instant,
    ) -> Option<SessionPair> {
        let (sent_handshake, ..) = self.initiated.as_ref()?;
        if packet.receiver_id != sent_handshake.id {
            return None;
        }

        if !cookies.verify_macs(packet.as_bytes()) {
            return None;
        };

        let peer_ephemeral = x25519_dalek::PublicKey::from(packet.ephemeral_pub);
        let ee = sent_handshake.my_ephemeral.diffie_hellman(&peer_ephemeral);
        let se = x25519_dalek::StaticSecret::from(&sent_handshake.my_static)
            .diffie_hellman(&peer_ephemeral);
        if !ee.was_contributory() || !se.was_contributory() {
            return None;
        }

        let handshake = sent_handshake.handshake.clone();
        let session_keys = handshake
            .mix_hash(&packet.ephemeral_pub) // e
            .mix_key(&packet.ephemeral_pub) // e (extra mixing required by psk variant)
            .mix_key(ee.as_bytes()) // ee
            .mix_key(se.as_bytes()) // se
            .mix_psk(psk) // psk
            .decrypt(&packet.auth_tag, &mut []) // payload (empty, but must decrypt to verify auth tag)
            .map(|handshake| handshake.finish())?;

        let send = TransmitSession::new(session_keys.initiator_to_responder, packet.sender_id, now);
        let recv = ReceiveSession::new(session_keys.responder_to_initiator, sent_handshake.id, now);

        // Crypto succeeded: consume the initiator role and cancel its handshake-timeout handle (it
        // would otherwise fire and start a fresh handshake). The responder role (if any) is
        // intentionally left untouched.
        let (_, timeout, _) = self.initiated.take()?;
        timeout.cancel();

        Some(SessionPair { send, recv })
    }

    /// Confirm a handshake as responder, using the provided ciphertext packets.
    ///
    /// A tentative session becomes confirmed when it successfully decrypts its first packet.
    ///
    /// Consumes ONLY the responder role on success (the initiator role, if any, is left intact).
    /// The handshake state is unchanged if the handshake cannot be confirmed, either because
    /// there's no tentative responder session, its id doesn't match, the tentative session has
    /// aged past `REJECT_AFTER_TIME`, or no packet decrypted.
    ///
    /// A not-yet-confirmed responder keypair is bounded by `REJECT_AFTER_TIME` on the receive
    /// path, matching canonical WireGuard (wireguard-go `ReceivedWithKeypair`/`counter_validate`
    /// and the kernel's `wg_noise_received_with_keypair`): a delayed-but-valid (or replayed)
    /// transport packet must NOT promote a stale tentative session arbitrarily later. When the
    /// tentative session is expired we leave the `responded` slot in place (rather than clearing
    /// it): the slot is a single `Option`, so the orphan stays bounded and its receive id is
    /// reclaimed on the existing paths (teardown / displacement by a fresh `respond` /
    /// handshake-timeout) — clearing it here would instead orphan that id in the endpoint id map.
    ///
    /// Upon successful confirmation, returns the newly established sessions as well as the one
    /// or more packets that decrypted successfully
    /// Clone the tentative responder [`ReceiveSession`] handle for unlocked two-phase confirmation
    /// iff `session_id` matches and the tentative session has neither expired nor been revoked.
    #[inline]
    pub(crate) fn tentative_recv_arc_at(
        &self,
        session_id: SessionId,
        now: Instant,
    ) -> Option<Arc<ReceiveSession>> {
        let (tentative, _) = self.responded.as_ref()?;
        if tentative.recv.id() != session_id
            || tentative.recv.expired(now)
            || tentative.recv.is_revoked()
        {
            return None;
        }
        Some(Arc::clone(&tentative.recv))
    }

    /// Consume and return the tentative responder [`ArcSessionPair`] after unlocked decryption
    /// succeeded on `expected_recv`, verifying it was not displaced, revoked, or expired.
    #[inline]
    pub(crate) fn take_confirmed_tentative(
        &mut self,
        expected_recv: &Arc<ReceiveSession>,
        now: Instant,
    ) -> Option<ArcSessionPair> {
        let matches = self.responded.as_ref().is_some_and(|(tentative, _)| {
            Arc::ptr_eq(&tentative.recv, expected_recv)
                && !tentative.recv.expired(now)
                && !tentative.recv.is_revoked()
        });
        if !matches {
            return None;
        }
        self.responded.take().map(|(tentative, _)| tentative)
    }

    pub(crate) fn confirm(
        &mut self,
        session_id: SessionId,
        mut packets: Vec<PacketMut>,
        now: Instant,
    ) -> Option<(ArcSessionPair, Vec<PacketMut>)> {
        let (tentative, _) = self.responded.as_ref()?;

        if tentative.recv.id() != session_id {
            return None;
        };

        if tentative.recv.expired(now) || tentative.recv.is_revoked() {
            // Stale tentative responder session: do not promote. Leave the slot intact so the id
            // is reclaimed on teardown/displacement/timeout rather than leaked.
            return None;
        }

        packets = tentative.recv.decrypt_shared(packets);
        if packets.is_empty() {
            return None;
        }

        let (tentative, _) = self.responded.take()?;

        Some((tentative, packets))
    }
}

#[cfg(test)]
mod tests {
    use crate::scheduler::Scheduler;
    use ts_keys::{NodeKeyPair, NodePrivateKey};
    use zerocopy::TryFromBytes;

    use super::*;
    use crate::session::REJECT_AFTER_TIME_RECV;

    #[test]
    fn derived_session_keys_wipe_both_directions() {
        use zeroize::Zeroize;
        let mut keys = SessionKeys {
            initiator_to_responder: [0x42; 32],
            responder_to_initiator: [0x69; 32],
        };
        keys.zeroize();
        assert!(keys.initiator_to_responder.iter().all(|&b| b == 0));
        assert!(keys.responder_to_initiator.iter().all(|&b| b == 0));
        fn assert_drop_wipe<T: zeroize::ZeroizeOnDrop>() {}
        assert_drop_wipe::<SessionKeys>();
    }

    /// The transport send path zero-pads each payload up to a 16-byte boundary before sealing
    /// (wireguard-go parity — see `session::PADDING_MULTIPLE`); the receiver delivers the decrypted
    /// payload with that padding intact. So a payload that round-trips through encrypt/decrypt comes
    /// back as `payload || zeros` up to the next multiple of 16. Helper to build that expected form.
    fn pad16(payload: &[u8]) -> Vec<PacketMut> {
        let mut v = payload.to_vec();
        v.resize(payload.len().next_multiple_of(16), 0);
        vec![PacketMut::from(v.as_slice())]
    }

    fn fixed_static(b: u8) -> x25519_dalek::StaticSecret {
        x25519_dalek::StaticSecret::from([b; 32])
    }

    /// Cross-implementation KAT for the WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`
    /// handshake. We drive the real private [`HandshakeState`] mix sequence — the exact calls
    /// that production [`initiate_handshake`] and [`ReceivedHandshake::respond`] make — but with
    /// FIXED ephemeral and static keys, so the derived transport (split) keys are deterministic.
    /// The reference keys are produced by an independent Go reimplementation of wireguard-go's
    /// `device/noise-protocol.go` construction over `golang.org/x/crypto` v0.52.0 (go1.26.4);
    /// generator `tests/vectors/gen/wg`. Two independent implementations of the same KDF/AEAD/DH
    /// schedule agreeing byte-for-byte on the final transport keys proves our Noise handshake is
    /// wire-compatible with Go Tailscale / wireguard-go. A divergence fails closed (the responder
    /// can never decrypt the initiator's first transport frame) but breaks real interop.
    ///
    /// Fixed inputs (little-endian 32-byte fill): init static = 0x01, resp static = 0x02,
    /// init ephemeral = 0x03, resp ephemeral = 0x04, psk = 0x05, timestamp payload = 0x07×12.
    #[test]
    fn handshake_transport_keys_match_go_kat() {
        fn unhex32(s: &str) -> [u8; 32] {
            let mut out = [0u8; 32];
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex");
            }
            out
        }

        // Fixed keypairs.
        let init_static_priv = NodePrivateKey::from([0x01; 32]);
        let init_static = NodeKeyPair::from(init_static_priv);
        let resp_static = NodeKeyPair::from(NodePrivateKey::from([0x02; 32]));
        let init_ephem = fixed_static(0x03);
        let resp_ephem = fixed_static(0x04);
        let init_ephem_pub = x25519_dalek::PublicKey::from(&init_ephem);
        let resp_ephem_pub = x25519_dalek::PublicKey::from(&resp_ephem);
        let psk = Psk::from([0x05; 32]);
        let timestamp = [0x07u8; 12];

        let init_static_dalek = x25519_dalek::StaticSecret::from(&init_static.private);
        let resp_static_pub_dalek = x25519_dalek::PublicKey::from(resp_static.public);

        // Confirm our clamped public keys match Go's curve25519 output (a guard that the fixed
        // inputs really are what the Go vectors were generated from).
        assert_eq!(
            init_ephem_pub.to_bytes(),
            unhex32("5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22"),
            "init ephemeral public mismatch — fixed inputs diverged from the Go vector"
        );
        assert_eq!(
            resp_ephem_pub.to_bytes(),
            unhex32("ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b"),
            "resp ephemeral public mismatch"
        );
        assert_eq!(
            NodePublicKey::from(&init_static.private).to_bytes(),
            unhex32("a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209"),
            "init static public mismatch"
        );
        assert_eq!(
            resp_static_pub_dalek.to_bytes(),
            unhex32("ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59"),
            "resp static public mismatch"
        );

        // --- Initiator builds the initiation (mirrors `initiate_handshake`). ---
        let mut static_sealed = [0u8; 32 + 16];
        let mut ts_sealed = [0u8; 12 + 16];
        let handshake = HandshakeState::new(resp_static.public)
            .mix_hash(init_ephem_pub.as_bytes()) // e
            .mix_key(init_ephem_pub.as_bytes()) // e (psk double-mix)
            .mix_key(init_ephem.diffie_hellman(&resp_static_pub_dalek).as_bytes()) // es
            .encrypt(
                NodePublicKey::from(&init_static.private).as_bytes(),
                &mut static_sealed,
            ); // s
        let handshake = handshake
            .mix_key(
                init_static_dalek
                    .diffie_hellman(&resp_static_pub_dalek)
                    .as_bytes(),
            ) // ss
            .encrypt(&timestamp, &mut ts_sealed); // payload

        // --- Responder continues from the same running state (mirrors `respond`). The decrypt
        // side on the real responder reconstructs an identical hash/chaining-key, so continuing
        // the initiator's state here is equivalent to the two-party transcript. ---
        let mut auth_tag = [0u8; 16];
        let init_static_pub_dalek = x25519_dalek::PublicKey::from(init_static.public);
        let session_keys = handshake
            .mix_hash(resp_ephem_pub.as_bytes()) // e
            .mix_key(resp_ephem_pub.as_bytes()) // e (psk double-mix)
            .mix_key(resp_ephem.diffie_hellman(&init_ephem_pub).as_bytes()) // ee
            .mix_key(resp_ephem.diffie_hellman(&init_static_pub_dalek).as_bytes()) // se (responder)
            .mix_psk(&psk) // psk
            .encrypt(&[], &mut auth_tag) // empty payload → auth tag
            .finish();

        // Go split: kdf2(ck, empty) → (send_key_i2r, recv_key_r2i), matching `finish()`'s
        // (initiator_to_responder, responder_to_initiator).
        let i2r: [u8; 32] = session_keys.initiator_to_responder;
        let r2i: [u8; 32] = session_keys.responder_to_initiator;
        assert_eq!(
            i2r,
            unhex32("a18cc809fd05b6b5f99644cf506f89dce368c2f54a9dbeb9a384f36c274317ef"),
            "initiator→responder transport key diverges from Go reference"
        );
        assert_eq!(
            r2i,
            unhex32("b1aa1b797d3a45da97552b8084ade493aa767f15af95854bc86557f6dacd851d"),
            "responder→initiator transport key diverges from Go reference"
        );

        // Also pin the three INTERMEDIATE sealed values against the Go vector, not just the final
        // transport keys. The keys transitively cover the chaining-key/hash schedule, but a divergence
        // in an AEAD seal (wrong nonce, wrong AAD = running hash, wrong key) that still happened to
        // land on the same final keys would slip past a keys-only assertion. These are the exact
        // ciphertext+tag bytes that go on the wire in the HandshakeInitiation (`s`, `timestamp`) and
        // HandshakeResponse (`empty`), so pinning them proves the on-wire sealed fields are
        // byte-identical to wireguard-go, closing the gap noted in the crypto-validation audit.
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex"))
                .collect()
        }
        assert_eq!(
            static_sealed.as_slice(),
            unhex("0a26599fb2188bb723276fc173af67616c817fc32fd04d686d87ec152fac10eed2bda3bb3b6f1eded6977684082284d8").as_slice(),
            "initiation `s` (init static, sealed) diverges from Go reference"
        );
        assert_eq!(
            ts_sealed.as_slice(),
            unhex("50fc41b4cbcf9deeba2039d1c21710e7081f158a3f5bb6ceb5c344e3").as_slice(),
            "initiation `timestamp` (sealed) diverges from Go reference"
        );
        assert_eq!(
            auth_tag.as_slice(),
            unhex("dad1dbbeb72c29c492bd43373a62c58b").as_slice(),
            "response `empty` payload auth tag (sealed) diverges from Go reference"
        );

        // Finally, pin the ASSEMBLED on-wire frame byte layout (everything except mac1/mac2) against
        // a Go-emitted frame. The sealed-value asserts above prove each field's *contents*; this
        // proves the `#[repr(C)]` struct serializes to the exact WireGuard wire order + offsets
        // (msg_type, little-endian sender/receiver indices, field sequence) Go produces — catching a
        // layout/endianness/padding divergence that field-content asserts can't. The Go vector uses
        // fixed indices (init sender = 0x11111111, resp sender = 0x22222222, resp receiver = init
        // sender); build the structs with the same and compare `as_bytes()` minus the trailing 32
        // mac bytes (mac1+mac2, a separate keyed-hash concern out of scope here). Closes tsr-dtr.
        use crate::messages::{HandshakeResponse, MessageType};
        const MAC_BYTES: usize = 32; // mac1[16] + mac2[16]

        let init_frame = HandshakeInitiation {
            msg_type: MessageType::HandshakeInitiation,
            _reserved: [0; 3],
            sender_id: SessionId::from(0x1111_1111u32),
            ephemeral_pub: init_ephem_pub.to_bytes(),
            static_pub_sealed: static_sealed,
            timestamp_sealed: ts_sealed,
            mac1: [0; 16],
            mac2: [0; 16],
        };
        let init_bytes = init_frame.as_bytes();
        assert_eq!(
            &init_bytes[..init_bytes.len() - MAC_BYTES],
            unhex("01000000111111115dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef220a26599fb2188bb723276fc173af67616c817fc32fd04d686d87ec152fac10eed2bda3bb3b6f1eded6977684082284d850fc41b4cbcf9deeba2039d1c21710e7081f158a3f5bb6ceb5c344e3").as_slice(),
            "HandshakeInitiation wire layout (pre-mac) diverges from the Go-emitted frame"
        );

        let resp_frame = HandshakeResponse {
            msg_type: MessageType::HandshakeResponse,
            _reserved: [0; 3],
            sender_id: SessionId::from(0x2222_2222u32),
            receiver_id: SessionId::from(0x1111_1111u32),
            ephemeral_pub: resp_ephem_pub.to_bytes(),
            auth_tag,
            mac1: [0; 16],
            mac2: [0; 16],
        };
        let resp_bytes = resp_frame.as_bytes();
        assert_eq!(
            &resp_bytes[..resp_bytes.len() - MAC_BYTES],
            unhex("020000002222222211111111ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10bdad1dbbeb72c29c492bd43373a62c58b").as_slice(),
            "HandshakeResponse wire layout (pre-mac) diverges from the Go-emitted frame"
        );
    }

    /// Key-confirmation conformance (Dowling–Paterson, IACR 2018/080, Theorem 1, eCK-PFS-PSK).
    ///
    /// Their proof shows WireGuard's bare handshake provides NO key confirmation: after sending
    /// its ResponderHello, the responder has not yet seen any evidence the initiator derived the
    /// same keys. Deployed WireGuard (and wireguard-go) therefore treat the responder session as
    /// PROVISIONAL until the first inbound transport message decrypts — only an AEAD-verifying
    /// packet under the new keys confirms the peer.
    ///
    /// This test pins that property in `ts_tunnel`: after `respond()`, the handshake is
    /// `Responded` (tentative) and `confirm()` returns `None` for a packet that fails to decrypt
    /// (here, a bogus transport frame). The session is promoted to live (`Handshake::None` +
    /// returned `SessionPair`) ONLY when `confirm()` is handed a packet that the tentative receive
    /// session actually decrypts. If this ever regresses — e.g. the responder marking itself live
    /// at `respond()` time — an unconfirmed/forged peer could be treated as authenticated.
    #[test]
    fn responder_stays_provisional_until_first_transport_packet() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk: Psk = rand::random();

        // A initiates.
        let a_mac_send = MACSender::new(&b_static.public);
        let a_session = SessionId::random();
        let (a_handshake, init_pkt) = initiate_handshake(
            a_static.private.clone(),
            b_static.public,
            a_session,
            TAI64N::now(),
        );
        let mut init_pkt = PacketMut::from(init_pkt.as_bytes());
        let handshake_mac = a_mac_send.write_macs(init_pkt.as_mut());

        let mut scheduler = Scheduler::default();
        let timeout = scheduler.add(
            crate::scheduler::TimeRange::new_around(
                Instant::now(),
                std::time::Duration::from_secs(1000),
            ),
            crate::Event::HandshakeTimeout(crate::config::PeerId(0)),
        );
        let mut a_handshake = Handshake {
            initiated: Some((a_handshake, timeout, handshake_mac)),
            responded: None,
        };

        // B responds, entering the tentative responder state.
        let init_ref = HandshakeInitiation::try_ref_from_bytes(init_pkt.as_ref()).unwrap();
        let b_mac_send = MACSender::new(&a_static.public);
        let b_mac_recv = MACReceiver::new(&b_static.public);
        let b_received = ReceivedHandshake::new(init_ref, &b_static, &b_mac_recv).unwrap();
        let b_session = SessionId::random();
        let mut b_handshake = Handshake::none();
        let (response_pkt, displaced) =
            b_handshake.respond(b_session, b_received, &psk, &b_mac_send, Instant::now());

        // ASSERT: the responder is provisional, NOT live, and nothing was displaced.
        assert!(displaced.is_none(), "first respond() displaces nothing");
        assert!(
            b_handshake.responded.is_some() && b_handshake.initiated.is_none(),
            "responder must be tentative (responded set) after respond(), not live"
        );
        assert_eq!(b_handshake.responded_session_id(), Some(b_session));

        // A finishes and gets live sessions (the initiator DOES confirm at finish() — it has the
        // responder's authenticated empty payload). This is the initiator side; the responder is
        // still waiting.
        let a_mac_recv = MACReceiver::new(&a_static.public);
        let response_ref = HandshakeResponse::try_ref_from_bytes(response_pkt.as_ref()).unwrap();
        let mut a_sessions = a_handshake
            .finish(response_ref, &psk, &a_mac_recv, Instant::now())
            .expect("initiator finishes");

        // A bogus packet for B's session id must NOT confirm (fails AEAD): responder stays tentative.
        let mut bogus = PacketMut::new(size_of::<TransportDataHeader>() + 5 + 16);
        let bogus_hdr = TransportDataHeader {
            receiver_id: b_session,
            ..Default::default()
        };
        bogus_hdr.write_to_prefix(bogus.as_mut()).unwrap();
        assert!(
            b_handshake
                .confirm(b_session, vec![bogus], Instant::now())
                .is_none(),
            "a packet that fails to decrypt must NOT confirm the responder session"
        );
        assert!(
            b_handshake.responded.is_some(),
            "responder must remain provisional after a non-decrypting packet"
        );

        // A real first transport packet from A under the new keys: NOW the responder confirms.
        let mut first = vec![PacketMut::from("confirm-me".as_bytes())];
        a_sessions.send.encrypt(first.iter_mut());
        let (b_sessions, decrypted) = b_handshake
            .confirm(b_session, first, Instant::now())
            .expect("first AEAD-verifying transport packet confirms the responder");
        assert_eq!(
            decrypted,
            pad16(b"confirm-me"),
            "confirmed packet must decrypt to the (padded) plaintext"
        );

        // ASSERT: confirmation consumed the tentative state — the handshake is now idle/live.
        assert!(
            b_handshake.responded.is_none() && b_handshake.initiated.is_none(),
            "confirm() must consume the tentative state once the session is live"
        );

        // And the now-live responder session round-trips in both directions.
        let mut reply_pkt = vec![PacketMut::from("ack".as_bytes())];
        b_sessions.send.encrypt(&mut reply_pkt);
        assert_eq!(a_sessions.recv.decrypt(reply_pkt), pad16(b"ack"));
    }

    /// Build a tentative responder `Handshake` and the initiator's live [`SessionPair`] from one
    /// real handshake, stamping the responder's receive session with `responder_now` as its
    /// creation instant. Returns `(b_responder_handshake, b_session_id, a_sessions)` where
    /// `a_sessions.send` produces transport packets the responder's recv session decrypts. Passing
    /// a `responder_now` far in the past yields an already-expired tentative responder; passing the
    /// real `now` yields a fresh one.
    fn tentative_responder_with_recv_age(
        a_static: &NodeKeyPair,
        b_static: &NodeKeyPair,
        psk: &Psk,
        responder_now: Instant,
        scheduler: &mut Scheduler<crate::Event>,
    ) -> (Handshake, SessionId, SessionPair) {
        let a_mac_send = MACSender::new(&b_static.public);
        let a_session = SessionId::random();
        let (a_handshake, init_pkt) = initiate_handshake(
            a_static.private.clone(),
            b_static.public,
            a_session,
            TAI64N::now(),
        );
        let mut init_pkt = PacketMut::from(init_pkt.as_bytes());
        let handshake_mac = a_mac_send.write_macs(init_pkt.as_mut());
        let timeout = scheduler.add(
            crate::scheduler::TimeRange::new_around(
                Instant::now(),
                std::time::Duration::from_secs(1000),
            ),
            crate::Event::HandshakeTimeout(crate::config::PeerId(0)),
        );
        let mut a_handshake = Handshake {
            initiated: Some((a_handshake, timeout, handshake_mac)),
            responded: None,
        };

        let init_ref = HandshakeInitiation::try_ref_from_bytes(init_pkt.as_ref()).unwrap();
        let b_mac_send = MACSender::new(&a_static.public);
        let b_mac_recv = MACReceiver::new(&b_static.public);
        let b_received = ReceivedHandshake::new(init_ref, b_static, &b_mac_recv).unwrap();
        let b_session = SessionId::random();
        let mut b_handshake = Handshake::none();
        // `respond`'s `now` becomes the responder recv session's `created` — this is the knob that
        // makes the tentative session fresh or expired.
        let (response_pkt, _) =
            b_handshake.respond(b_session, b_received, psk, &b_mac_send, responder_now);

        let a_mac_recv = MACReceiver::new(&a_static.public);
        let response_ref = HandshakeResponse::try_ref_from_bytes(response_pkt.as_ref()).unwrap();
        let a_sessions = a_handshake
            .finish(response_ref, psk, &a_mac_recv, Instant::now())
            .expect("initiator finishes");

        (b_handshake, b_session, a_sessions)
    }

    /// FIX #2: a not-yet-confirmed responder session is bounded by `REJECT_AFTER_TIME` on the
    /// receive path. `confirm()` must NOT promote a tentative `responded` session whose receive
    /// session has aged past expiry, even when handed an otherwise AEAD-verifying transport packet
    /// (a delayed/replayed-but-valid frame). This mirrors wireguard-go
    /// `ReceivedWithKeypair`/`counter_validate` and the kernel's `wg_noise_received_with_keypair`,
    /// which reject transport packets against a keypair older than `REJECT_AFTER_TIME`.
    ///
    /// Two real handshakes give two valid tentative responders that differ ONLY in recv age: the
    /// fresh one confirms on a valid packet; the expired one rejects the same kind of valid packet
    /// and leaves its `responded` slot intact (so the id is reclaimed later, never leaked).
    #[test]
    fn confirm_rejects_expired_tentative_responder() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk: Psk = rand::random();
        let mut scheduler = Scheduler::default();

        let now = Instant::now();
        // Safely past the RECEIVE expiry bound (REJECT_AFTER_TIME_RECV = 240s — confirm() gates on
        // the tentative recv session's expiry, which is the lenient receive bound, not the 180s
        // transmit bound). Saturating fallback keeps this robust on platforms whose monotonic clock
        // starts near zero.
        let long_ago = now
            .checked_sub(REJECT_AFTER_TIME_RECV + std::time::Duration::from_secs(60))
            .unwrap_or(now);

        // (1) FRESH tentative responder (recv.created == now): a valid first packet confirms it,
        // and confirmation consumes the slot.
        let (mut fresh, fresh_id, fresh_a) =
            tentative_responder_with_recv_age(&a_static, &b_static, &psk, now, &mut scheduler);
        let plaintext = vec![PacketMut::from("confirm-me".as_bytes())];
        let mut first = plaintext.clone();
        fresh_a.send.encrypt(first.iter_mut());
        assert!(
            fresh.confirm(fresh_id, first, now).is_some(),
            "a fresh (non-expired) tentative responder must confirm on a valid packet"
        );
        assert!(
            fresh.responded.is_none(),
            "confirm() consumes the tentative slot on success"
        );

        // (2) EXPIRED tentative responder (recv.created == long_ago): the SAME kind of valid packet
        // must NOT confirm, and the slot is left intact (no id leak).
        let (mut expired, expired_id, expired_a) =
            tentative_responder_with_recv_age(&a_static, &b_static, &psk, long_ago, &mut scheduler);
        let mut late = vec![PacketMut::from("too-late".as_bytes())];
        expired_a.send.encrypt(late.iter_mut());
        assert!(
            expired.confirm(expired_id, late, now).is_none(),
            "an expired tentative responder must NOT confirm, even on a valid packet"
        );
        assert!(
            expired.responded.is_some(),
            "confirm() must leave the expired tentative slot intact (no id leak)"
        );
    }

    #[test]
    fn test_handshake() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random();

        // Peer A sends a handshake initiation...
        let a_mac_send = MACSender::new(&b_static.public);
        let a_mac_recv = MACReceiver::new(&a_static.public);
        let a_session = SessionId::random(); // A wants to receive at this ID
        let a_init_time = TAI64N::now();
        let (a_handshake, init_pkt) =
            initiate_handshake(a_static.private, b_static.public, a_session, a_init_time);

        let mut init_pkt = PacketMut::from(init_pkt.as_bytes());
        let handshake_mac = a_mac_send.write_macs(init_pkt.as_mut());

        let mut scheduler = Scheduler::default();
        let timeout = scheduler.add(
            crate::scheduler::TimeRange::new_around(
                Instant::now(),
                std::time::Duration::from_secs(1000),
            ),
            crate::Event::HandshakeTimeout(crate::config::PeerId(0)),
        );
        let mut a_handshake = Handshake {
            initiated: Some((a_handshake, timeout, handshake_mac)),
            responded: None,
        };

        // Peer B receives it and responds
        let init_pkt = HandshakeInitiation::try_ref_from_bytes(init_pkt.as_ref())
            .expect("init_pkt should be a valid handshake initiation message");
        let b_mac_send = MACSender::new(&a_static.public);
        let b_mac_recv = MACReceiver::new(&b_static.public);
        let b_handshake = ReceivedHandshake::new(init_pkt, &b_static, &b_mac_recv)
            .expect("peer B should successfully process A's handshake initiation");
        assert_eq!(b_handshake.peer_static, a_static.public);
        assert_eq!(b_handshake.timestamp, a_init_time);
        let b_session = SessionId::random(); // B wants to receive at this ID
        let (mut b_session, response_pkt) =
            b_handshake.respond(b_session, &psk, &b_mac_send, Instant::now());

        // Peer A receives response
        let response_pkt = HandshakeResponse::try_ref_from_bytes(response_pkt.as_ref())
            .expect("response_pkt should be a valid handshake response message");
        let Some(mut a_session) =
            a_handshake.finish(response_pkt, &psk, &a_mac_recv, Instant::now())
        else {
            panic!("failed to process handshake response from peer B");
        };

        // They can now communicate
        let mut packets = vec![PacketMut::from("xyzzy".as_bytes())];
        a_session.send.encrypt(packets.iter_mut());
        let b_received = b_session.recv.decrypt(packets);
        assert_eq!(b_received, pad16(b"xyzzy"));

        let mut packets = vec![PacketMut::from("plover".as_bytes())];
        b_session.send.encrypt(&mut packets);
        let a_received = a_session.recv.decrypt(packets);
        assert_eq!(a_received, pad16(b"plover"));
    }

    #[test]
    fn finish_rejects_mismatched_receiver_id_and_low_order_ephemeral() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk: Psk = rand::random();
        let a_mac_send = MACSender::new(&b_static.public);
        let a_mac_recv = MACReceiver::new(&a_static.public);
        let a_session = SessionId::random();
        let (sent, init_pkt) = initiate_handshake(
            a_static.private.clone(),
            b_static.public,
            a_session,
            TAI64N::now(),
        );
        let mut init_pkt = PacketMut::from(init_pkt.as_bytes());
        let mac1 = a_mac_send.write_macs(init_pkt.as_mut());

        let mut scheduler = Scheduler::default();
        let timeout = scheduler.add(
            crate::scheduler::TimeRange::new_around(
                Instant::now(),
                std::time::Duration::from_secs(1000),
            ),
            crate::Event::HandshakeTimeout(crate::config::PeerId(0)),
        );
        let mut a_handshake = Handshake {
            initiated: Some((sent, timeout, mac1)),
            responded: None,
        };

        let init_ref = HandshakeInitiation::try_ref_from_bytes(init_pkt.as_ref()).unwrap();
        let b_mac_send = MACSender::new(&a_static.public);
        let b_mac_recv = MACReceiver::new(&b_static.public);
        let b_handshake = ReceivedHandshake::new(init_ref, &b_static, &b_mac_recv).unwrap();
        let (_, response_pkt) =
            b_handshake.respond(SessionId::random(), &psk, &b_mac_send, Instant::now());

        // Spoof receiver_id != a_session with valid mac1: must fail before DH without consuming state.
        let mut wrong_id_pkt = response_pkt.clone();
        let orig_hdr = HandshakeResponse::try_ref_from_bytes(wrong_id_pkt.as_ref()).unwrap();
        let wrong_hdr = HandshakeResponse {
            msg_type: crate::messages::MessageType::HandshakeResponse,
            _reserved: orig_hdr._reserved,
            sender_id: orig_hdr.sender_id,
            receiver_id: SessionId::from(u32::from(a_session).wrapping_add(1)),
            ephemeral_pub: orig_hdr.ephemeral_pub,
            auth_tag: orig_hdr.auth_tag,
            mac1: orig_hdr.mac1,
            mac2: orig_hdr.mac2,
        };
        wrong_id_pkt.as_mut().copy_from_slice(wrong_hdr.as_bytes());
        b_mac_send.write_macs(wrong_id_pkt.as_mut());
        let wrong_ref = HandshakeResponse::try_ref_from_bytes(wrong_id_pkt.as_ref()).unwrap();
        assert!(
            a_handshake
                .finish(wrong_ref, &psk, &a_mac_recv, Instant::now())
                .is_none()
        );
        assert!(a_handshake.is_active());

        // Low-order all-zero ephemeral_pub in HandshakeResponse must also be rejected.
        let mut low_order_resp = response_pkt;
        let orig_low = HandshakeResponse::try_ref_from_bytes(low_order_resp.as_ref()).unwrap();
        let resp_hdr = HandshakeResponse {
            msg_type: crate::messages::MessageType::HandshakeResponse,
            _reserved: orig_low._reserved,
            sender_id: orig_low.sender_id,
            receiver_id: orig_low.receiver_id,
            ephemeral_pub: [0u8; 32],
            auth_tag: orig_low.auth_tag,
            mac1: orig_low.mac1,
            mac2: orig_low.mac2,
        };
        low_order_resp.as_mut().copy_from_slice(resp_hdr.as_bytes());
        b_mac_send.write_macs(low_order_resp.as_mut());
        let low_ref = HandshakeResponse::try_ref_from_bytes(low_order_resp.as_ref()).unwrap();
        assert!(
            a_handshake
                .finish(low_ref, &psk, &a_mac_recv, Instant::now())
                .is_none()
        );

        // Low-order all-zero ephemeral_pub in HandshakeInitiation must be rejected before decrypt.
        let mut bad_init = PacketMut::from(
            HandshakeInitiation {
                sender_id: SessionId::random(),
                ephemeral_pub: [0u8; 32],
                ..Default::default()
            }
            .as_bytes(),
        );
        a_mac_send.write_macs(bad_init.as_mut());
        let bad_init_ref = HandshakeInitiation::try_ref_from_bytes(bad_init.as_ref()).unwrap();
        assert!(ReceivedHandshake::new(bad_init_ref, &b_static, &b_mac_recv).is_none());
    }
}
