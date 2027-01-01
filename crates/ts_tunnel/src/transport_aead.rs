//! AEAD backend abstraction for WireGuard transport, handshake, and cookie paths.
//!
//! Nonce allocation and replay protection belong to `session`. Neither backend's packet operations
//! copy the packet body or allocate here (appending the tag may grow PacketMut,
//! exactly as RustCrypto's existing AeadInPlace implementation did).

#[cfg(not(feature = "ring-aead"))]
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
// Retained in `[dependencies]` for the `--no-default-features` RustCrypto backend;
// referenced only as a type-less import under `ring-aead` so `cargo::unused_dependencies`
// stays clean while LTO/DCE strips 100% of `chacha20poly1305` from release binaries.
#[cfg(feature = "ring-aead")]
use chacha20poly1305 as _;
#[cfg(feature = "ring-aead")]
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ts_packet::PacketMut;
#[cfg(feature = "ring-aead")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

pub(crate) struct TransportCipher {
    #[cfg(feature = "ring-aead")]
    // ring's algorithm-erased key reserves space for AES schedules too. Box it
    // once at session creation to keep the peer state small; never per packet.
    cipher: Box<LessSafeKey>,
    #[cfg(not(feature = "ring-aead"))]
    cipher: ChaCha20Poly1305,
}

impl TransportCipher {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        // Keep the construction input wiped even if key setup ever panics. Do
        // not retain another raw key alongside ring's opaque internal key.
        let raw = Zeroizing::new(key);
        #[cfg(feature = "ring-aead")]
        let cipher = Box::new(LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, raw.as_ref())
                .expect("fixed-size ChaCha20-Poly1305 key"),
        ));
        #[cfg(not(feature = "ring-aead"))]
        let cipher = ChaCha20Poly1305::new((&*raw).into());
        Self { cipher }
    }

    pub(crate) fn seal(&self, nonce: [u8; 12], packet: &mut PacketMut) -> aead::Result<()> {
        #[cfg(feature = "ring-aead")]
        {
            // The session atomically reserves counters before encrypting. This
            // API supplies that explicit nonce without adding mutable key state.
            let tag = self
                .cipher
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    packet.as_mut(),
                )
                .map_err(|_| aead::Error)?;
            packet.extend_from_slice(tag.as_ref());
            Ok(())
        }
        #[cfg(not(feature = "ring-aead"))]
        self.cipher.encrypt_in_place((&nonce).into(), &[], packet)
    }

    pub(crate) fn open(&self, nonce: [u8; 12], packet: &mut PacketMut) -> aead::Result<()> {
        #[cfg(feature = "ring-aead")]
        {
            // WireGuard already stores ciphertext||tag contiguously. Borrow it
            // directly; truncate only after authenticated plaintext is returned.
            let len = self
                .cipher
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    packet.as_mut(),
                )
                .map(|plaintext| plaintext.len())
                .map_err(|_| aead::Error);
            match len {
                Ok(len) => {
                    packet.truncate(len);
                    Ok(())
                }
                Err(e) => {
                    // ring normally wipes candidate plaintext on tag failure.
                    // Cover every error path explicitly, including short input.
                    packet.as_mut().zeroize();
                    Err(e)
                }
            }
        }
        #[cfg(not(feature = "ring-aead"))]
        self.cipher.decrypt_in_place((&nonce).into(), &[], packet)
    }
}

/// HChaCha20 subkey derivation per draft-irtf-cfrg-xchacha-03 §2.2.
///
/// Pure ARX (20 ChaCha rounds without the final state addition), taking the first 16 bytes
/// of the 24-byte XChaCha20 nonce and producing a 32-byte subkey for IETF ChaCha20-Poly1305.
#[cfg(feature = "ring-aead")]
fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    #[inline(always)]
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);

        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let mut state = Zeroizing::new([
        // "expand 32-byte k" in little-endian u32 words.
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        u32::from_le_bytes([nonce16[0], nonce16[1], nonce16[2], nonce16[3]]),
        u32::from_le_bytes([nonce16[4], nonce16[5], nonce16[6], nonce16[7]]),
        u32::from_le_bytes([nonce16[8], nonce16[9], nonce16[10], nonce16[11]]),
        u32::from_le_bytes([nonce16[12], nonce16[13], nonce16[14], nonce16[15]]),
    ]);

    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }

    let mut out = Zeroizing::new([0u8; 32]);
    for (i, word) in state[0..4].iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    for (i, word) in state[12..16].iter().enumerate() {
        out[16 + i * 4..16 + (i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(feature = "ring-aead")]
fn xchacha20_subkey_and_nonce(key: &[u8; 32], nonce: &[u8; 24]) -> (LessSafeKey, Nonce) {
    let mut nonce16 = [0u8; 16];
    nonce16.copy_from_slice(&nonce[..16]);
    let subkey = hchacha20(key, &nonce16);
    let cipher = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, subkey.as_ref())
            .expect("fixed-size ChaCha20-Poly1305 subkey"),
    );
    let mut sub_nonce = [0u8; 12];
    sub_nonce[4..12].copy_from_slice(&nonce[16..24]);
    (cipher, Nonce::assume_unique_for_key(sub_nonce))
}

/// XChaCha20-Poly1305 detached in-place seal backed by HChaCha20 + `ring::aead::CHACHA20_POLY1305`.
#[cfg(feature = "ring-aead")]
pub fn xchacha20poly1305_seal_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    in_out: &mut [u8],
) -> aead::Result<[u8; 16]> {
    let (cipher, sub_nonce) = xchacha20_subkey_and_nonce(key, nonce);
    let tag = cipher
        .seal_in_place_separate_tag(sub_nonce, Aad::from(aad), in_out)
        .map_err(|_| aead::Error)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

/// XChaCha20-Poly1305 in-place open (`ciphertext || tag` contiguous) backed by
/// HChaCha20 + `ring::aead::CHACHA20_POLY1305`. Returns the authenticated plaintext length.
#[cfg(feature = "ring-aead")]
pub(crate) fn xchacha20poly1305_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    in_out: &mut [u8],
) -> aead::Result<usize> {
    let (cipher, sub_nonce) = xchacha20_subkey_and_nonce(key, nonce);
    let len = cipher
        .open_in_place(sub_nonce, Aad::from(aad), in_out)
        .map(|pt| pt.len())
        .map_err(|_| aead::Error);
    match len {
        Ok(n) => Ok(n),
        Err(e) => {
            in_out.zeroize();
            Err(e)
        }
    }
}

/// XChaCha20-Poly1305 detached in-place open backed by HChaCha20 + `ring::aead::CHACHA20_POLY1305`.
#[cfg(feature = "ring-aead")]
pub fn xchacha20poly1305_open_in_place_detached(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; 16],
) -> aead::Result<()> {
    let mut buf = Zeroizing::new(Vec::with_capacity(in_out.len() + 16));
    buf.extend_from_slice(in_out);
    buf.extend_from_slice(tag);
    match xchacha20poly1305_open_in_place(key, nonce, aad, &mut buf) {
        Ok(len) => {
            in_out.copy_from_slice(&buf[..len]);
            Ok(())
        }
        Err(e) => {
            in_out.zeroize();
            Err(e)
        }
    }
}

#[cfg(all(test, feature = "ring-aead"))]
mod tests {
    use super::*;

    /// Official test vector from draft-irtf-cfrg-xchacha-03 §2.2.1.
    #[test]
    fn hchacha20_matches_rfc_draft_kat() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 16] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let expected: [u8; 32] = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(*hchacha20(&key, &nonce), expected);
    }
}
