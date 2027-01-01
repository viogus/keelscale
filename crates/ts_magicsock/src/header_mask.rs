//! Capability-negotiated lightweight UDP header masking (`keelscale.io/cap/udp-header-mask`).
//!
//! Derives a symmetric per-peer-pair 32-byte [`HeaderMaskKey`] via HKDF-SHA256 from sorted
//! 32-byte public keys and applies zero-allocation, per-packet-unique in-place XOR masking to:
//! - WireGuard Type 1–4 leading 16 bytes (plus bounded `0..=64 B` random padding on Type 1/2
//!   handshakes),
//! - Geneve 8-byte outer headers, and
//! - Disco 6-byte `TS💬` magic prefixes.
//!
//! All RX unmaskers validate strict header invariants before mutating the buffer and return
//! `None`/`false` on mismatch without modifying the input, enabling 100% hitless rolling
//! upgrades with `v0.9.12` cleartext peers.

use rand::{Rng, RngExt};
use ring::{
    digest::{Context, SHA256},
    hkdf::{HKDF_SHA256, KeyType, Salt},
};
use ts_disco_protocol::Header as DiscoHeader;
use ts_keys::DiscoPublicKey;
use ts_packet::geneve::{
    GENEVE_FIXED_HEADER_LEN, GENEVE_PROTOCOL_DISCO, GENEVE_PROTOCOL_WIREGUARD, GeneveHeader,
};

/// HKDF-SHA256 info domain separator for UDP header masking.
pub const HEADER_MASK_HKDF_INFO: &[u8] = b"keelscale-udp-header-mask-v1";

/// Static HKDF-SHA256 salt for UDP header mask key derivation.
const HEADER_MASK_HKDF_SALT: &[u8] = b"keelscale-udp-header-mask-salt-v1";

/// Maximum random trailing padding bytes appended to WireGuard Type 1 (`148 B`) and Type 2
/// (`92 B`) handshake packets.
pub const MAX_HANDSHAKE_PAD_LEN: usize = 64;

/// Standard RFC 8926 Transparent Ethernet Bridging protocol type (accepted alongside Tailscale
/// Geneve protocol IDs `0x7A11` / `0x7A12`).
const GENEVE_PROTOCOL_TEB: u16 = 0x6558;

const WG_TYPE_INIT: u8 = 1;
const WG_TYPE_RESP: u8 = 2;
const WG_TYPE_COOKIE: u8 = 3;
const WG_TYPE_DATA: u8 = 4;

const WG_INIT_LEN: usize = 148;
const WG_RESP_LEN: usize = 92;
const WG_COOKIE_LEN: usize = 64;
const WG_MIN_DATA_LEN: usize = 32;

struct KeyLen32;

impl KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Symmetric 32-byte header-mask key derived for a `(local_pub, remote_pub)` peer pair.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeaderMaskKey([u8; 32]);

impl core::fmt::Debug for HeaderMaskKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HeaderMaskKey([REDACTED])")
    }
}

impl HeaderMaskKey {
    /// Derive a symmetric key from two 32-byte public keys (order-independent).
    pub fn derive(local_pub: &[u8; 32], remote_pub: &[u8; 32]) -> Self {
        let (first, second) = if local_pub <= remote_pub {
            (local_pub, remote_pub)
        } else {
            (remote_pub, local_pub)
        };
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(first);
        ikm[32..].copy_from_slice(second);

        let prk = Salt::new(HKDF_SHA256, HEADER_MASK_HKDF_SALT).extract(&ikm);
        let mut out = [0u8; 32];
        if let Ok(okm) = prk.expand(&[HEADER_MASK_HKDF_INFO], KeyLen32)
            && okm.fill(&mut out).is_ok()
        {
            return Self(out);
        }
        // Unreachable for 32-byte HKDF-SHA256 output, but avoid `unwrap()` under
        // `deny(clippy::unwrap_used)`.
        let mut ctx = Context::new(&SHA256);
        ctx.update(HEADER_MASK_HKDF_INFO);
        ctx.update(&ikm);
        let fallback = ctx.finish();
        out.copy_from_slice(fallback.as_ref());
        Self(out)
    }

    #[inline]
    fn stream_mask_16(&self, domain: u8, sample: &[u8]) -> [u8; 16] {
        let mut ctx = Context::new(&SHA256);
        ctx.update(&self.0);
        ctx.update(&[domain]);
        ctx.update(sample);
        let digest = ctx.finish();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_ref()[..16]);
        out
    }

    /// Derive an 8-byte per-packet XOR mask for the leading 8-byte FEC envelope header using
    /// `SHA256(mask_key || b'F' || tag8)[..8]` so zero cleartext `"KF"` bytes appear on the wire.
    #[inline]
    pub(crate) fn fec_header_mask8(&self, tag8: &[u8; 8]) -> [u8; 8] {
        let m16 = self.stream_mask_16(b'F', tag8);
        let mut out = [0u8; 8];
        out.copy_from_slice(&m16[..8]);
        out
    }

    /// Mask the leading 16 bytes of a WireGuard packet in place and append `pad_len.min(64)`
    /// random bytes to Type 1 (`148 B`) or Type 2 (`92 B`) handshakes.
    pub fn mask_wireguard_in_place(&self, pkt: &mut Vec<u8>, pad_len: usize) {
        if pkt.len() < WG_MIN_DATA_LEN || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
            return;
        }
        let wg_type = pkt[0];
        let valid_type = matches!(
            (wg_type, pkt.len()),
            (WG_TYPE_INIT, WG_INIT_LEN)
                | (WG_TYPE_RESP, WG_RESP_LEN)
                | (WG_TYPE_COOKIE, WG_COOKIE_LEN)
                | (WG_TYPE_DATA, WG_MIN_DATA_LEN..)
        );
        if !valid_type {
            return;
        }
        if matches!(wg_type, WG_TYPE_INIT | WG_TYPE_RESP) {
            let clamped = pad_len.min(MAX_HANDSHAKE_PAD_LEN);
            if clamped > 0 {
                let start = pkt.len();
                pkt.resize(start + clamped, 0);
                rand::rng().fill_bytes(&mut pkt[start..]);
            }
        }
        let _ = self.mask_wireguard_header_in_place(pkt.as_mut_slice());
    }

    /// Mask the leading 16 bytes of a WireGuard packet strictly in place (zero allocations).
    #[inline]
    pub fn mask_wireguard_header_in_place(&self, pkt: &mut [u8]) -> bool {
        if pkt.len() < WG_MIN_DATA_LEN || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
            return false;
        }
        if !matches!(
            pkt[0],
            WG_TYPE_INIT | WG_TYPE_RESP | WG_TYPE_COOKIE | WG_TYPE_DATA
        ) {
            return false;
        }
        let mask = self.stream_mask_16(b'W', &pkt[16..32]);
        for (dst, m) in pkt[..16].iter_mut().zip(mask.iter()) {
            *dst ^= *m;
        }
        true
    }

    /// Attempt to unmask a WireGuard packet in place. Returns `Some(unpadded_len)` iff the
    /// unmasked header matches WG Type 1 (`148..=212 B`), Type 2 (`92..=156 B`), Type 3 (`64 B`),
    /// or Type 4 (`>= 32 B`) with zero reserved bytes `[1..4] == [0, 0, 0]`. Leaves `pkt`
    /// untouched and returns `None` on mismatch for cleartext fallback.
    #[inline]
    pub fn unmask_wireguard_in_place(&self, pkt: &mut [u8]) -> Option<usize> {
        if pkt.len() < WG_MIN_DATA_LEN {
            return None;
        }
        let mask = self.stream_mask_16(b'W', &pkt[16..32]);
        let b0 = pkt[0] ^ mask[0];
        let b1 = pkt[1] ^ mask[1];
        let b2 = pkt[2] ^ mask[2];
        let b3 = pkt[3] ^ mask[3];
        if b1 != 0 || b2 != 0 || b3 != 0 {
            return None;
        }
        let unpadded_len = match b0 {
            WG_TYPE_INIT if (WG_INIT_LEN..=WG_INIT_LEN + MAX_HANDSHAKE_PAD_LEN).contains(&pkt.len()) => {
                WG_INIT_LEN
            }
            WG_TYPE_RESP if (WG_RESP_LEN..=WG_RESP_LEN + MAX_HANDSHAKE_PAD_LEN).contains(&pkt.len()) => {
                WG_RESP_LEN
            }
            WG_TYPE_COOKIE if pkt.len() == WG_COOKIE_LEN => WG_COOKIE_LEN,
            WG_TYPE_DATA if pkt.len() >= WG_MIN_DATA_LEN => pkt.len(),
            _ => return None,
        };
        for (dst, m) in pkt[..16].iter_mut().zip(mask.iter()) {
            *dst ^= *m;
        }
        Some(unpadded_len)
    }

    /// Mask an 8-byte Geneve outer header in place using `inner_sample` as per-packet entropy.
    #[inline]
    pub fn mask_geneve_in_place(&self, hdr: &mut [u8; 8], inner_sample: &[u8]) {
        let sample = &inner_sample[..inner_sample.len().min(32)];
        let mask = self.stream_mask_16(b'G', sample);
        for (dst, m) in hdr.iter_mut().zip(mask[..8].iter()) {
            *dst ^= *m;
        }
    }

    /// Attempt to unmask an 8-byte Geneve outer header in place. Returns `true` iff the unmasked
    /// header has valid version/flags/reserved bits and known protocol (`0x7A11`, `0x7A12`, or
    /// `0x6558`). Leaves `hdr` untouched and returns `false` on mismatch.
    #[inline]
    pub fn unmask_geneve_in_place(&self, hdr: &mut [u8; 8], inner_sample: &[u8]) -> bool {
        let sample = &inner_sample[..inner_sample.len().min(32)];
        let mask = self.stream_mask_16(b'G', sample);
        let u0 = hdr[0] ^ mask[0];
        let u1 = hdr[1] ^ mask[1];
        let u2 = hdr[2] ^ mask[2];
        let u3 = hdr[3] ^ mask[3];
        let u7 = hdr[7] ^ mask[7];
        if u0 != 0 || (u1 & 0x7F) != 0 || u7 != 0 {
            return false;
        }
        let proto = u16::from_be_bytes([u2, u3]);
        let control = (u1 & 0x80) != 0;
        let valid_proto = matches!(
            (proto, control),
            (GENEVE_PROTOCOL_DISCO, _)
                | (GENEVE_PROTOCOL_WIREGUARD, false)
                | (GENEVE_PROTOCOL_TEB, false)
        );
        if !valid_proto {
            return false;
        }
        for (dst, m) in hdr.iter_mut().zip(mask[..8].iter()) {
            *dst ^= *m;
        }
        true
    }

    #[inline]
    fn disco_sample(pkt: &[u8]) -> Option<&[u8]> {
        if pkt.len() >= 62 {
            // Bytes 38..54 are 16 bytes of the random 24-byte Disco nonce.
            Some(&pkt[38..54])
        } else if pkt.len() > DiscoHeader::MAGIC.len() {
            Some(&pkt[DiscoHeader::MAGIC.len()..pkt.len().min(22)])
        } else {
            None
        }
    }

    /// Mask the 6-byte Disco `TS💬` magic prefix in place using per-packet nonce/body entropy.
    #[inline]
    pub fn mask_disco_in_place(&self, pkt: &mut [u8]) {
        if pkt.len() <= DiscoHeader::MAGIC.len() || pkt[..6] != DiscoHeader::MAGIC {
            return;
        }
        let Some(sample) = Self::disco_sample(pkt) else {
            return;
        };
        let mask = self.stream_mask_16(b'D', sample);
        for (dst, m) in pkt[..6].iter_mut().zip(mask[..6].iter()) {
            *dst ^= *m;
        }
    }

    /// Attempt to unmask the 6-byte Disco `TS💬` magic prefix in place. Returns `true` iff the
    /// unmasked prefix equals `TS💬`. Leaves `pkt` untouched and returns `false` on mismatch.
    #[inline]
    pub fn unmask_disco_in_place(&self, pkt: &mut [u8]) -> bool {
        let Some(sample) = Self::disco_sample(pkt) else {
            return false;
        };
        let mask = self.stream_mask_16(b'D', sample);
        for i in 0..6 {
            if (pkt[i] ^ mask[i]) != DiscoHeader::MAGIC[i] {
                return false;
            }
        }
        for (dst, m) in pkt[..6].iter_mut().zip(mask[..6].iter()) {
            *dst ^= *m;
        }
        true
    }
}

/// Returns `true` if `pkt` is a WireGuard Type 3 or Type 4 packet that can be masked strictly
/// in place without adding random handshake padding (preserving zero-alloc batch/GSO TX).
#[inline]
pub(crate) fn is_batch_maskable_wg(pkt: &[u8]) -> bool {
    pkt.len() >= WG_MIN_DATA_LEN
        && pkt[1] == 0
        && pkt[2] == 0
        && pkt[3] == 0
        && matches!(
            (pkt[0], pkt.len()),
            (WG_TYPE_DATA, WG_MIN_DATA_LEN..) | (WG_TYPE_COOKIE, WG_COOKIE_LEN)
        )
}

/// Zero-allocation stack-buffer WireGuard masking for direct UDP TX.
///
/// Copies `data` into `out`, appends bounded `0..=64 B` random padding for Type 1 (`148 B`) /
/// Type 2 (`92 B`) handshakes, and masks the leading 16 bytes in place. Returns `Some(total_len)`
/// on success, or `None` if `data` does not fit in `out` with padding.
pub(crate) fn mask_wireguard_into_stack(
    key: &HeaderMaskKey,
    data: &[u8],
    out: &mut [u8; 2048],
) -> Option<usize> {
    if data.len() < WG_MIN_DATA_LEN || data[1] != 0 || data[2] != 0 || data[3] != 0 {
        return None;
    }
    let pad_len = match (data[0], data.len()) {
        (WG_TYPE_INIT, WG_INIT_LEN) | (WG_TYPE_RESP, WG_RESP_LEN) => {
            rand::rng().random_range(0..=MAX_HANDSHAKE_PAD_LEN)
        }
        (WG_TYPE_COOKIE, WG_COOKIE_LEN) | (WG_TYPE_DATA, WG_MIN_DATA_LEN..) => 0,
        _ => return None,
    };
    let total = data.len().checked_add(pad_len)?;
    if total > out.len() {
        return None;
    }
    out[..data.len()].copy_from_slice(data);
    if pad_len > 0 {
        rand::rng().fill_bytes(&mut out[data.len()..total]);
    }
    if key.mask_wireguard_header_in_place(&mut out[..total]) {
        Some(total)
    } else {
        None
    }
}

/// Zero-allocation stack-buffer Geneve + WireGuard encapsulation and optional masking for
/// PeerRelay TX.
pub(crate) fn mask_geneve_wireguard_into_stack(
    wg_key: Option<&HeaderMaskKey>,
    relay_key: Option<&HeaderMaskKey>,
    vni: u32,
    data: &[u8],
    out: &mut [u8; 2048],
) -> Option<usize> {
    let hdr = GeneveHeader {
        control: false,
        protocol: GENEVE_PROTOCOL_WIREGUARD,
        vni,
    }
    .encode();
    let pad_len = if wg_key.is_some()
        && data.len() >= WG_MIN_DATA_LEN
        && data[1] == 0
        && data[2] == 0
        && data[3] == 0
        && matches!((data[0], data.len()), (WG_TYPE_INIT, WG_INIT_LEN) | (WG_TYPE_RESP, WG_RESP_LEN))
    {
        rand::rng().random_range(0..=MAX_HANDSHAKE_PAD_LEN)
    } else {
        0
    };
    let inner_len = data.len().checked_add(pad_len)?;
    let total = GENEVE_FIXED_HEADER_LEN.checked_add(inner_len)?;
    if total > out.len() {
        return None;
    }
    out[..GENEVE_FIXED_HEADER_LEN].copy_from_slice(&hdr);
    out[GENEVE_FIXED_HEADER_LEN..GENEVE_FIXED_HEADER_LEN + data.len()].copy_from_slice(data);
    if pad_len > 0 {
        rand::rng().fill_bytes(&mut out[GENEVE_FIXED_HEADER_LEN + data.len()..total]);
    }
    if let Some(k) = wg_key {
        let _ = k.mask_wireguard_header_in_place(&mut out[GENEVE_FIXED_HEADER_LEN..total]);
    }
    if let Some(rk) = relay_key {
        mask_geneve_datagram(rk, &mut out[..total]);
    }
    Some(total)
}

/// Mask the 8-byte Geneve header of `datagram` in place using the inner payload as entropy.
#[inline]
pub(crate) fn mask_geneve_datagram(key: &HeaderMaskKey, datagram: &mut [u8]) {
    if datagram.len() <= GENEVE_FIXED_HEADER_LEN {
        return;
    }
    let (hdr_slice, inner) = datagram.split_at_mut(GENEVE_FIXED_HEADER_LEN);
    if let Ok(hdr) = <&mut [u8; GENEVE_FIXED_HEADER_LEN]>::try_from(hdr_slice) {
        key.mask_geneve_in_place(hdr, inner);
    }
}

/// Attempt to unmask the 8-byte Geneve header of `datagram` in place.
#[inline]
pub(crate) fn unmask_geneve_datagram(key: &HeaderMaskKey, datagram: &mut [u8]) -> bool {
    if datagram.len() <= GENEVE_FIXED_HEADER_LEN {
        return false;
    }
    let (hdr_slice, inner) = datagram.split_at_mut(GENEVE_FIXED_HEADER_LEN);
    let Ok(hdr) = <&mut [u8; GENEVE_FIXED_HEADER_LEN]>::try_from(hdr_slice) else {
        return false;
    };
    key.unmask_geneve_in_place(hdr, inner)
}

/// Peek the 32-byte cleartext `sender_pub` at bytes `offset+6..offset+38` of a Disco frame
/// (even when the 6-byte `TS💬` magic prefix at `offset..offset+6` is masked).
#[inline]
pub(crate) fn peek_masked_disco_sender(buf: &[u8], offset: usize) -> Option<DiscoPublicKey> {
    let start = offset.checked_add(DiscoHeader::MAGIC.len())?;
    let end = start.checked_add(32)?;
    if buf.len() < offset.checked_add(62)? {
        return None;
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&buf[start..end]);
    Some(DiscoPublicKey::from(raw))
}

/// Thread-safe per-peer header-mask key table for [`UdpRelayServer`](crate::UdpRelayServer).
pub(crate) struct RelayMaskKeyStore {
    local_enabled: std::sync::atomic::AtomicBool,
    has_keys: std::sync::atomic::AtomicBool,
    keys: std::sync::Mutex<std::collections::HashMap<DiscoPublicKey, HeaderMaskKey>>,
}

impl Default for RelayMaskKeyStore {
    fn default() -> Self {
        Self {
            local_enabled: std::sync::atomic::AtomicBool::new(false),
            has_keys: std::sync::atomic::AtomicBool::new(false),
            keys: std::sync::Mutex::default(),
        }
    }
}

impl RelayMaskKeyStore {
    #[inline]
    pub(crate) fn has_keys(&self) -> bool {
        self.has_keys.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn local_enabled(&self) -> bool {
        self.local_enabled
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn set_local_enabled(&self, enabled: bool) {
        self.local_enabled
            .store(enabled, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn set_peer(&self, our_pub: &[u8; 32], peer: DiscoPublicKey, enabled: bool) {
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if enabled {
            keys.insert(peer, HeaderMaskKey::derive(our_pub, &peer.to_bytes()));
        } else {
            keys.remove(&peer);
        }
        self.has_keys
            .store(!keys.is_empty(), std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn retain(&self, mut keep: impl FnMut(&DiscoPublicKey) -> bool) {
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        keys.retain(|k, _| keep(k));
        self.has_keys
            .store(!keys.is_empty(), std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> (bool, std::collections::HashMap<DiscoPublicKey, HeaderMaskKey>) {
        let enabled = self.local_enabled();
        let keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (enabled, keys)
    }

    pub(crate) fn restore(
        &self,
        enabled: bool,
        saved: std::collections::HashMap<DiscoPublicKey, HeaderMaskKey>,
    ) {
        self.set_local_enabled(enabled);
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *keys = saved;
        self.has_keys
            .store(!keys.is_empty(), std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn tx_key_for(&self, peer: &DiscoPublicKey) -> Option<HeaderMaskKey> {
        if !self.local_enabled() || !self.has_keys() {
            return None;
        }
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer)
            .copied()
    }

    /// Attempt to unmask an inbound Geneve datagram for `UdpRelayServer`:
    /// 1. First tries `peek_masked_disco_sender(datagram, 8)` (covers pre-bind `Bind` frames);
    ///    if that key fails to unmask (e.g. random WireGuard payload bytes >= 70 B), falls through!
    /// 2. Then tries each candidate `DiscoPublicKey` bound to `from` in O(1) via `bound_cands`.
    pub(crate) fn try_unmask_geneve(
        &self,
        datagram: &mut [u8],
        bound_cands: impl FnOnce() -> ([Option<DiscoPublicKey>; 4], usize),
    ) {
        if !self.has_keys() {
            return;
        }
        if let Some(disco) = peek_masked_disco_sender(datagram, 8)
            && let Some(key) = self
                .keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&disco)
                .copied()
            && unmask_geneve_datagram(&key, datagram)
        {
            return;
        }
        let (cands, len) = bound_cands();
        if len == 0 {
            return;
        }
        let keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for disco in cands[..len].iter().flatten() {
            if let Some(key) = keys.get(disco).copied()
                && unmask_geneve_datagram(&key, datagram)
            {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_is_symmetric_and_distinct_per_peer_pair() {
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        let c = [0x33u8; 32];

        let k_ab = HeaderMaskKey::derive(&a, &b);
        let k_ba = HeaderMaskKey::derive(&b, &a);
        let k_ac = HeaderMaskKey::derive(&a, &c);
        let k_bc = HeaderMaskKey::derive(&b, &c);

        assert_eq!(k_ab, k_ba, "derive(a, b) must equal derive(b, a)");
        assert_ne!(k_ab.0, [0u8; 32], "derived key must be non-zero");
        assert_ne!(k_ab, k_ac, "distinct peer pairs must produce distinct keys");
        assert_ne!(k_ab, k_bc);
        assert_ne!(k_ac, k_bc);
    }

    #[test]
    fn wireguard_data_and_padded_handshake_roundtrip_and_cleartext_fallback() {
        let key = HeaderMaskKey::derive(&[0xAA; 32], &[0xBB; 32]);

        // WG Type 1 (148 B) with 0..=64 B padding
        for pad in [0usize, 1, 17, 64] {
            let mut pkt = vec![0u8; 148];
            pkt[0] = 1;
            for (i, b) in pkt[4..].iter_mut().enumerate() {
                *b = ((i * 31 + pad) & 0xFF) as u8;
            }
            let orig = pkt.clone();
            key.mask_wireguard_in_place(&mut pkt, pad);
            assert_eq!(pkt.len(), 148 + pad);
            assert_ne!(&pkt[..16], &orig[..16], "leading 16 bytes must be masked");
            assert_eq!(
                &pkt[16..148],
                &orig[16..148],
                "body bytes 16..148 must be untouched"
            );
            let unpadded = key
                .unmask_wireguard_in_place(&mut pkt)
                .expect("valid masked Type 1 must unmask");
            assert_eq!(unpadded, 148);
            assert_eq!(&pkt[..unpadded], &orig[..]);
        }

        // WG Type 2 (92 B) with padding clamped at 64 B
        {
            let mut pkt = vec![0u8; 92];
            pkt[0] = 2;
            for (i, b) in pkt[4..].iter_mut().enumerate() {
                *b = ((i * 19 + 7) & 0xFF) as u8;
            }
            let orig = pkt.clone();
            key.mask_wireguard_in_place(&mut pkt, 100);
            assert_eq!(pkt.len(), 92 + 64, "padding must be clamped to 64 B");
            assert_ne!(&pkt[..16], &orig[..16]);
            let unpadded = key
                .unmask_wireguard_in_place(&mut pkt)
                .expect("valid masked Type 2 must unmask");
            assert_eq!(unpadded, 92);
            assert_eq!(&pkt[..unpadded], &orig[..]);
        }

        // WG Type 3 (64 B) cookie reply (never padded)
        {
            let mut pkt = vec![0u8; 64];
            pkt[0] = 3;
            for (i, b) in pkt[4..].iter_mut().enumerate() {
                *b = ((i * 13 + 3) & 0xFF) as u8;
            }
            let orig = pkt.clone();
            key.mask_wireguard_in_place(&mut pkt, 32);
            assert_eq!(pkt.len(), 64, "Type 3 must not be padded");
            assert_ne!(&pkt[..16], &orig[..16]);
            let unpadded = key
                .unmask_wireguard_in_place(&mut pkt)
                .expect("valid masked Type 3 must unmask");
            assert_eq!(unpadded, 64);
            assert_eq!(&pkt[..unpadded], &orig[..]);
        }

        // WG Type 4 (>= 32 B): two packets with identical headers but different ciphertexts
        // must produce different masked leading 16 bytes (per-packet unique).
        {
            let mut p1 = vec![0u8; 128];
            p1[0] = 4;
            p1[4..8].copy_from_slice(&0x0102_0304u32.to_le_bytes());
            p1[8..16].copy_from_slice(&42u64.to_le_bytes());
            p1[16..32].fill(0x5A);

            let mut p2 = p1.clone();
            p2[16..32].fill(0xA5);

            let orig1 = p1.clone();
            let orig2 = p2.clone();
            assert!(key.mask_wireguard_header_in_place(&mut p1));
            assert!(key.mask_wireguard_header_in_place(&mut p2));
            assert_ne!(&p1[..16], &orig1[..16]);
            assert_ne!(
                &p1[..16],
                &p2[..16],
                "different ciphertexts must yield distinct per-packet masks"
            );

            assert_eq!(key.unmask_wireguard_in_place(&mut p1), Some(128));
            assert_eq!(p1, orig1);
            assert_eq!(key.unmask_wireguard_in_place(&mut p2), Some(128));
            assert_eq!(p2, orig2);
        }

        // Cleartext fallback: unmasked Type 4 packet must return None and leave bytes untouched.
        {
            let mut cleartext = vec![0u8; 96];
            cleartext[0] = 4;
            cleartext[16..32].copy_from_slice(&[0x77; 16]);
            let before = cleartext.clone();
            assert_eq!(key.unmask_wireguard_in_place(&mut cleartext), None);
            assert_eq!(
                cleartext, before,
                "failed unmask must leave cleartext packet untouched"
            );
        }

        // Oversized Type 1 handshake padding (> 64 B -> 213 B) must be rejected cleanly.
        {
            let mut oversized = vec![0u8; 148];
            oversized[0] = 1;
            oversized[16..32].fill(0x3C);
            key.mask_wireguard_in_place(&mut oversized, 64);
            oversized.push(0xFF); // 148 + 65 = 213 B
            let before = oversized.clone();
            assert_eq!(key.unmask_wireguard_in_place(&mut oversized), None);
            assert_eq!(oversized, before);
        }

        // Malformed reserved bytes ([1..4] != [0,0,0]) must be rejected cleanly.
        {
            let mut bad = vec![0u8; 64];
            bad[0] = 4;
            bad[2] = 0x01; // non-zero reserved byte
            bad[16..32].fill(0x99);
            let before = bad.clone();
            assert_eq!(key.unmask_wireguard_in_place(&mut bad), None);
            assert_eq!(bad, before);
        }
    }

    #[test]
    fn geneve_and_disco_mask_roundtrip_and_cleartext_fallback() {
        let key = HeaderMaskKey::derive(&[0x12; 32], &[0x34; 32]);

        // Geneve WireGuard (0x7A12), Disco (0x7A11, control=true/false), and TEB (0x6558).
        for (proto, control) in [
            (ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD, false),
            (ts_packet::geneve::GENEVE_PROTOCOL_DISCO, false),
            (ts_packet::geneve::GENEVE_PROTOCOL_DISCO, true),
            (0x6558u16, false),
        ] {
            let mut hdr = ts_packet::geneve::GeneveHeader {
                control,
                protocol: proto,
                vni: 0x00AB_CDEF,
            }
            .encode();
            let orig = hdr;
            let sample_a = [0x10u8; 32];
            let sample_b = [0x20u8; 32];

            let mut hdr_b = hdr;
            key.mask_geneve_in_place(&mut hdr, &sample_a);
            key.mask_geneve_in_place(&mut hdr_b, &sample_b);
            assert_ne!(hdr, orig);
            assert_ne!(
                hdr, hdr_b,
                "different inner samples must yield distinct Geneve masks"
            );

            assert!(key.unmask_geneve_in_place(&mut hdr, &sample_a));
            assert_eq!(hdr, orig);

            // Cleartext fallback: unmasked header returns false and stays untouched.
            let mut cleartext = orig;
            assert!(!key.unmask_geneve_in_place(&mut cleartext, &sample_a));
            assert_eq!(cleartext, orig);
        }

        // Disco 6-byte TS💬 magic roundtrip + cleartext fallback
        let mut disco_a = vec![0u8; 96];
        disco_a[..6].copy_from_slice(&ts_disco_protocol::Header::MAGIC);
        disco_a[6..38].fill(0x44); // sender_pub
        disco_a[38..62].fill(0x55); // nonce A

        let mut disco_b = disco_a.clone();
        disco_b[38..62].fill(0x66); // nonce B

        let orig_a = disco_a.clone();
        key.mask_disco_in_place(&mut disco_a);
        key.mask_disco_in_place(&mut disco_b);
        assert_ne!(&disco_a[..6], &orig_a[..6]);
        assert_ne!(
            &disco_a[..6],
            &disco_b[..6],
            "different Disco nonces must yield distinct magic masks"
        );
        // sender_pub and nonce must remain untouched
        assert_eq!(&disco_a[6..], &orig_a[6..]);

        assert!(key.unmask_disco_in_place(&mut disco_a));
        assert_eq!(disco_a, orig_a);

        // Cleartext Disco fallback: untouched on failed unmask
        let mut cleartext_disco = orig_a.clone();
        assert!(!key.unmask_disco_in_place(&mut cleartext_disco));
        assert_eq!(cleartext_disco, orig_a);
    }

    #[tokio::test]
    async fn magicsock_masked_wg_and_rolling_upgrade_cleartext_fallback() {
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

        let sock_a = crate::MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            disco_a,
            node_a,
        )
        .await
        .unwrap()
        .with_binding_verifier(Arc::clone(&allow_bind))
        .with_member_verifier(Arc::clone(&allow_mem));

        let sock_b = crate::MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            disco_b,
            node_b,
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_bind)
        .with_member_verifier(allow_mem);

        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        // Both sides enable `keelscale.io/cap/udp-header-mask` for each other.
        sock_a.set_local_header_mask(true);
        sock_a.set_peer_header_mask(pub_b, true);
        sock_b.set_local_header_mask(true);
        sock_b.set_peer_header_mask(pub_a, true);
        assert_eq!(sock_a.header_mask_peers_active(), 1);
        assert_eq!(sock_b.header_mask_peers_active(), 1);

        sock_a.set_netmap_endpoints(pub_b, [addr_b]);
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);
        sock_a.note_peer_activity(&pub_b, std::time::Instant::now());

        // Confirm direct path via masked Disco Ping/Pong!
        assert!(sock_a.send_pings().await.unwrap() >= 1);
        // Drive sock_b recv to answer the masked Disco Ping with a masked Pong.
        let sock_b = Arc::new(sock_b);
        let sb_c = Arc::clone(&sock_b);
        let b_task = tokio::spawn(async move {
            drop(
                tokio::time::timeout(core::time::Duration::from_millis(200), sb_c.recv_data())
                    .await,
            );
        });
        // Drive sock_a recv briefly so it processes the masked Pong and confirms addr_b.
        drop(
            tokio::time::timeout(core::time::Duration::from_millis(200), sock_a.recv_data()).await,
        );
        assert_eq!(
            sock_a.best_addr(&pub_b),
            Some(addr_b),
            "masked Disco Ping/Pong must confirm direct path"
        );

        // Wait for helper task before sending WG data.
        drop(b_task.await);

        // 1. Send masked WG Type 1 handshake (148 B + 0..=64 B random padding) from A -> B.
        let mut wg_init = vec![0u8; 148];
        wg_init[0] = 1;
        for (i, b) in wg_init[4..].iter_mut().enumerate() {
            *b = ((i * 7 + 1) & 0xFF) as u8;
        }
        sock_a.send_wireguard(&pub_b, &wg_init).await.unwrap();
        let got_init = tokio::time::timeout(
            core::time::Duration::from_secs(2),
            sock_b.recv_data(),
        )
        .await
        .expect("recv masked WG Type 1")
        .unwrap()
        .unwrap();
        assert_eq!(got_init.from_disco, pub_a);
        assert_eq!(
            got_init.data.as_ref(),
            wg_init.as_slice(),
            "padded masked WG Type 1 must unmask and strip padding cleanly"
        );

        // 2. Send masked WG Type 4 data packet from A -> B.
        let mut wg_data = vec![0u8; 96];
        wg_data[0] = 4;
        wg_data[16..32].fill(0xCD);
        sock_a.send_wireguard(&pub_b, &wg_data).await.unwrap();
        let got_data = tokio::time::timeout(
            core::time::Duration::from_secs(2),
            sock_b.recv_data(),
        )
        .await
        .expect("recv masked WG Type 4")
        .unwrap()
        .unwrap();
        assert_eq!(got_data.data.as_ref(), wg_data.as_slice());

        // 3. Rolling-upgrade cleartext fallback: A disables masking (simulating v0.9.12 peer)
        //    while B still has HeaderMaskKey active for A; B must accept cleartext WG seamlessly!
        sock_a.set_peer_header_mask(pub_b, false);
        assert_eq!(sock_a.header_mask_peers_active(), 0);
        let mut wg_clear = vec![0u8; 80];
        wg_clear[0] = 4;
        wg_clear[16..32].fill(0xEF);
        sock_a.send_wireguard(&pub_b, &wg_clear).await.unwrap();
        let got_clear = tokio::time::timeout(
            core::time::Duration::from_secs(2),
            sock_b.recv_data(),
        )
        .await
        .expect("recv cleartext WG fallback")
        .unwrap()
        .unwrap();
        assert_eq!(
            got_clear.data.as_ref(),
            wg_clear.as_slice(),
            "v0.9.13 receiver with active mask key must accept cleartext v0.9.12 WG packets"
        );
    }
}
