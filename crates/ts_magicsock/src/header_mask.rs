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

/// HKDF-SHA256 info domain separator for legacy v1 UDP header masking.
pub const HEADER_MASK_HKDF_INFO: &[u8] = b"keelscale-udp-header-mask-v1";

/// Static HKDF-SHA256 salt for legacy v1 UDP header mask key derivation.
const HEADER_MASK_HKDF_SALT: &[u8] = b"keelscale-udp-header-mask-salt-v1";

/// HKDF-SHA256 info domain separator for v2 DH-keyed directional UDP header masking.
pub const HEADER_MASK_V2_HKDF_INFO: &[u8] = b"keelscale-udp-header-mask-v2";

/// Static HKDF-SHA256 salt for v2 DH-keyed directional UDP header mask key derivation.
const HEADER_MASK_V2_HKDF_SALT: &[u8] = b"keelscale-udp-header-mask-salt-v2";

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

/// 32-byte header-mask key derived for a peer pair (zeroized on drop, `!Copy`).
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct HeaderMaskKey([u8; 32]);

impl core::fmt::Debug for HeaderMaskKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HeaderMaskKey([REDACTED])")
    }
}

/// Directional `(tx, rx)` DH-keyed header-mask keys for `keelscale.io/cap/udp-header-mask-v2`.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct HeaderMaskKeyPair {
    pub tx: HeaderMaskKey,
    pub rx: HeaderMaskKey,
}

impl core::fmt::Debug for HeaderMaskKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HeaderMaskKeyPair([REDACTED])")
    }
}

/// Per-peer RX header-mask keys supporting hitless `v2 -> v1 -> cleartext` fallback.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RxHeaderMaskKeys {
    pub v2_rx: Option<HeaderMaskKey>,
    pub v1: Option<HeaderMaskKey>,
}

impl RxHeaderMaskKeys {
    #[inline]
    pub fn unmask_wireguard_in_place(&self, pkt: &mut [u8]) -> Option<usize> {
        if let Some(ref k2) = self.v2_rx
            && let Some(n) = k2.unmask_wireguard_in_place(pkt)
        {
            return Some(n);
        }
        self.v1
            .as_ref()
            .and_then(|k1| k1.unmask_wireguard_in_place(pkt))
    }

    #[inline]
    pub fn unmask_geneve_datagram(&self, datagram: &mut [u8]) -> bool {
        if let Some(ref k2) = self.v2_rx
            && unmask_geneve_datagram(k2, datagram)
        {
            return true;
        }
        self.v1
            .as_ref()
            .is_some_and(|k1| unmask_geneve_datagram(k1, datagram))
    }

    #[inline]
    pub fn unmask_disco_in_place(&self, pkt: &mut [u8]) -> bool {
        if let Some(ref k2) = self.v2_rx
            && k2.unmask_disco_in_place(pkt)
        {
            return true;
        }
        self.v1
            .as_ref()
            .is_some_and(|k1| k1.unmask_disco_in_place(pkt))
    }
}

/// Per-peer negotiated header-mask key bundle (`v2` DH directional + optional `v1` rolling-upgrade
/// fallback).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct PeerHeaderMaskKeys {
    pub(crate) v2: Option<HeaderMaskKeyPair>,
    pub(crate) v1: Option<HeaderMaskKey>,
}

impl PeerHeaderMaskKeys {
    pub(crate) fn derive(
        our_disco: &ts_keys::DiscoPrivateKey,
        our_pub: &[u8; 32],
        peer: &DiscoPublicKey,
        v1: bool,
        v2: bool,
    ) -> Option<Self> {
        let v2_pair = if v2 {
            HeaderMaskKey::derive_directional_with_pub(our_disco, our_pub, peer)
        } else {
            None
        };
        let v1_key = if v1 {
            Some(HeaderMaskKey::derive(our_pub, &peer.to_bytes()))
        } else {
            None
        };
        if v2_pair.is_none() && v1_key.is_none() {
            return None;
        }
        Some(Self {
            v2: v2_pair,
            v1: v1_key,
        })
    }

    #[inline]
    pub(crate) fn matches_version(&self, v1: bool, v2: bool) -> bool {
        self.v1.is_some() == v1 && self.v2.is_some() == v2
    }

    #[inline]
    pub(crate) fn unmask_geneve_datagram(&self, datagram: &mut [u8]) -> bool {
        if let Some(ref pair) = self.v2
            && unmask_geneve_datagram(&pair.rx, datagram)
        {
            return true;
        }
        self.v1
            .as_ref()
            .is_some_and(|k1| unmask_geneve_datagram(k1, datagram))
    }

    #[inline]
    pub(crate) fn tx_key(&self, local_v1: bool, local_v2: bool) -> Option<HeaderMaskKey> {
        if local_v2
            && let Some(ref pair) = self.v2
        {
            return Some(pair.tx.clone());
        }
        if local_v1
            && let Some(ref k1) = self.v1
        {
            return Some(k1.clone());
        }
        None
    }

    #[inline]
    pub(crate) fn rx_keys(&self) -> RxHeaderMaskKeys {
        RxHeaderMaskKeys {
            v2_rx: self.v2.as_ref().map(|p| p.rx.clone()),
            v1: self.v1.clone(),
        }
    }
}

impl HeaderMaskKey {
    fn derive_v2_with_direction(
        shared: &[u8; 32],
        sender_pub: &[u8; 32],
        receiver_pub: &[u8; 32],
    ) -> Self {
        let prk = Salt::new(HKDF_SHA256, HEADER_MASK_V2_HKDF_SALT).extract(shared);
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        let info: [&[u8]; 3] = [HEADER_MASK_V2_HKDF_INFO, sender_pub, receiver_pub];
        if let Ok(okm) = prk.expand(&info, KeyLen32)
            && okm.fill(out.as_mut()).is_ok()
        {
            return Self(*out);
        }
        let mut ctx = Context::new(&SHA256);
        ctx.update(HEADER_MASK_V2_HKDF_INFO);
        ctx.update(sender_pub);
        ctx.update(receiver_pub);
        ctx.update(shared);
        let fallback = ctx.finish();
        out.copy_from_slice(fallback.as_ref());
        Self(*out)
    }

    /// Derive directional `(tx, rx)` DH-keyed header-mask keys using a precomputed `our_pub`
    /// to avoid repeating the X25519 basepoint scalar multiplication on every peer.
    pub(crate) fn derive_directional_with_pub(
        local_disco: &ts_keys::DiscoPrivateKey,
        our_pub: &[u8; 32],
        remote_disco: &ts_keys::DiscoPublicKey,
    ) -> Option<HeaderMaskKeyPair> {
        let local_bytes = zeroize::Zeroizing::new(local_disco.to_bytes());
        let remote_pub = remote_disco.to_bytes();
        let shared = zeroize::Zeroizing::new(ts_keys::x25519_shared_secret(
            &local_bytes,
            &remote_pub,
        )?);
        Some(HeaderMaskKeyPair {
            tx: Self::derive_v2_with_direction(&shared, our_pub, &remote_pub),
            rx: Self::derive_v2_with_direction(&shared, &remote_pub, our_pub),
        })
    }

    /// Derive directional `(tx, rx)` DH-keyed header-mask keys from the local Disco private key
    /// and remote Disco public key (`keelscale.io/cap/udp-header-mask-v2`).
    ///
    /// Returns `None` if `remote_disco` is non-contributory (low-order / all-zero).
    pub fn derive_directional(
        local_disco: &ts_keys::DiscoPrivateKey,
        remote_disco: &ts_keys::DiscoPublicKey,
    ) -> Option<HeaderMaskKeyPair> {
        let local_pub = local_disco.public_key().to_bytes();
        Self::derive_directional_with_pub(local_disco, &local_pub, remote_disco)
    }

    /// Derive a legacy symmetric v1 key from two 32-byte public keys (order-independent).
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
        let mut out = zeroize::Zeroizing::new([0u8; 32]);
        if let Ok(okm) = prk.expand(&[HEADER_MASK_HKDF_INFO], KeyLen32)
            && okm.fill(out.as_mut()).is_ok()
        {
            return Self(*out);
        }
        // Unreachable for 32-byte HKDF-SHA256 output, but avoid `unwrap()` under
        // `deny(clippy::unwrap_used)`.
        let mut ctx = Context::new(&SHA256);
        ctx.update(HEADER_MASK_HKDF_INFO);
        ctx.update(&ikm);
        let fallback = ctx.finish();
        out.copy_from_slice(fallback.as_ref());
        Self(*out)
    }

    #[inline]
    fn stream_mask_16(&self, domain: u8, sample: &[u8]) -> [u8; 16] {
        let s = &sample[..sample.len().min(32)];
        let mut buf = [0u8; 65];
        buf[..32].copy_from_slice(&self.0);
        buf[32] = domain;
        buf[33..33 + s.len()].copy_from_slice(s);
        let digest = ring::digest::digest(&SHA256, &buf[..33 + s.len()]);
        zeroize::Zeroize::zeroize(&mut buf[..32]);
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

/// Pooled-buffer WireGuard masking for direct UDP TX (`PERF-09`).
///
/// Acquires a recycled [`ts_packet::PacketMut`] from `ts_packet::pool` (zero heap allocation in
/// steady state, zero `[u8; 2048]` embedded in async `Future` frames), appends bounded
/// `0..=64 B` random padding for Type 1 (`148 B`) / Type 2 (`92 B`) handshakes, and masks the
/// leading 16 bytes in place.
pub(crate) fn mask_wireguard_into_pooled(
    key: &HeaderMaskKey,
    data: &[u8],
) -> Option<ts_packet::PacketMut> {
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
    if total > 2048 {
        return None;
    }
    let mut pkt = ts_packet::pool::acquire_with_headroom_from_slice(0, data, pad_len);
    if pad_len > 0 {
        let mut pad = [0u8; MAX_HANDSHAKE_PAD_LEN];
        rand::rng().fill_bytes(&mut pad[..pad_len]);
        pkt.extend_from_slice(&pad[..pad_len]);
    }
    if key.mask_wireguard_header_in_place(pkt.as_mut()) {
        Some(pkt)
    } else {
        ts_packet::pool::recycle_packet(pkt);
        None
    }
}

/// Pooled-buffer Geneve + WireGuard encapsulation and optional masking for PeerRelay TX
/// (`PERF-09`). Replaces both `[u8; 2048]` stack buffers across `.await` and `Vec<u8>` heap
/// allocations in `disco::geneve_encap_wireguard`.
pub(crate) fn encap_geneve_wireguard_into_pooled(
    wg_key: Option<&HeaderMaskKey>,
    relay_key: Option<&HeaderMaskKey>,
    vni: u32,
    data: &[u8],
) -> ts_packet::PacketMut {
    let hdr = GeneveHeader {
        control: false,
        protocol: GENEVE_PROTOCOL_WIREGUARD,
        vni,
    }
    .encode();
    let can_mask_inner = wg_key.is_some()
        && data.len() >= WG_MIN_DATA_LEN
        && data[1] == 0
        && data[2] == 0
        && data[3] == 0
        && matches!(
            (data[0], data.len()),
            (WG_TYPE_INIT, WG_INIT_LEN)
                | (WG_TYPE_RESP, WG_RESP_LEN)
                | (WG_TYPE_COOKIE, WG_COOKIE_LEN)
                | (WG_TYPE_DATA, WG_MIN_DATA_LEN..)
        );
    let pad_len = if can_mask_inner
        && matches!(
            (data[0], data.len()),
            (WG_TYPE_INIT, WG_INIT_LEN) | (WG_TYPE_RESP, WG_RESP_LEN)
        ) {
        rand::rng().random_range(0..=MAX_HANDSHAKE_PAD_LEN)
    } else {
        0
    };
    let fits_mask_cap = GENEVE_FIXED_HEADER_LEN
        .saturating_add(data.len())
        .saturating_add(pad_len)
        <= 2048;
    let eff_pad = if fits_mask_cap { pad_len } else { 0 };
    let mut pkt =
        ts_packet::pool::acquire_with_headroom_from_slice(GENEVE_FIXED_HEADER_LEN, data, eff_pad);
    if fits_mask_cap {
        if eff_pad > 0 {
            let mut pad = [0u8; MAX_HANDSHAKE_PAD_LEN];
            rand::rng().fill_bytes(&mut pad[..eff_pad]);
            pkt.extend_from_slice(&pad[..eff_pad]);
        }
        if let Some(k) = wg_key
            && can_mask_inner
        {
            let _ = k.mask_wireguard_header_in_place(pkt.as_mut());
        }
    }
    pkt.extend_front_from_slice(&hdr);
    if fits_mask_cap
        && let Some(rk) = relay_key
    {
        mask_geneve_datagram(rk, pkt.as_mut());
    }
    pkt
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
    local_v1: std::sync::atomic::AtomicBool,
    local_v2: std::sync::atomic::AtomicBool,
    has_keys: std::sync::atomic::AtomicBool,
    keys: std::sync::Mutex<std::collections::HashMap<DiscoPublicKey, PeerHeaderMaskKeys>>,
}

impl Default for RelayMaskKeyStore {
    fn default() -> Self {
        Self {
            local_v1: std::sync::atomic::AtomicBool::new(false),
            local_v2: std::sync::atomic::AtomicBool::new(false),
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
        self.local_v1.load(std::sync::atomic::Ordering::Acquire)
            || self.local_v2.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn set_local_version(&self, v1: bool, v2: bool) {
        self.local_v1
            .store(v1, std::sync::atomic::Ordering::Release);
        self.local_v2
            .store(v2, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn set_peer_version(
        &self,
        our_disco: &ts_keys::DiscoPrivateKey,
        our_pub: &[u8; 32],
        peer: DiscoPublicKey,
        v1: bool,
        v2: bool,
    ) {
        {
            let mut keys = self
                .keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !v1 && !v2 {
                if keys.remove(&peer).is_some() {
                    self.has_keys
                        .store(!keys.is_empty(), std::sync::atomic::Ordering::Relaxed);
                }
                return;
            }
            if keys
                .get(&peer)
                .is_some_and(|entry| entry.matches_version(v1, v2))
            {
                return;
            }
        }
        let derived = PeerHeaderMaskKeys::derive(our_disco, our_pub, &peer, v1, v2);
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = derived {
            keys.insert(peer, entry);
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

    pub(crate) fn snapshot(
        &self,
    ) -> (
        (bool, bool),
        std::collections::HashMap<DiscoPublicKey, PeerHeaderMaskKeys>,
    ) {
        let flags = (
            self.local_v1.load(std::sync::atomic::Ordering::Acquire),
            self.local_v2.load(std::sync::atomic::Ordering::Acquire),
        );
        let keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (flags, keys)
    }

    pub(crate) fn restore(
        &self,
        (v1, v2): (bool, bool),
        saved: std::collections::HashMap<DiscoPublicKey, PeerHeaderMaskKeys>,
    ) {
        self.set_local_version(v1, v2);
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
        let v1 = self.local_v1.load(std::sync::atomic::Ordering::Acquire);
        let v2 = self.local_v2.load(std::sync::atomic::Ordering::Acquire);
        if (!v1 && !v2) || !self.has_keys() {
            return None;
        }
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer)
            .and_then(|entry| entry.tx_key(v1, v2))
    }

    /// Attempt to unmask an inbound Geneve datagram for `UdpRelayServer`:
    /// 1. First tries `peek_masked_disco_sender(datagram, 8)` (covers pre-bind `Bind` frames);
    ///    if that key fails to unmask (e.g. random WireGuard payload bytes >= 70 B), falls through!
    /// 2. Then tries each candidate `DiscoPublicKey` bound to `from` in O(1) via `bound_cands`.
    ///
    /// Returns the matched `RxHeaderMaskKeys` on unmask hit so batch callers can cache it per
    /// source address without re-locking `self.keys` or `RelayServerState` on subsequent packets.
    pub(crate) fn try_unmask_geneve(
        &self,
        datagram: &mut [u8],
        bound_cands: impl FnOnce() -> ([Option<DiscoPublicKey>; 4], usize),
    ) -> Option<RxHeaderMaskKeys> {
        if !self.has_keys() {
            return None;
        }
        if let Some(disco) = peek_masked_disco_sender(datagram, 8)
            && let Some(rx_keys) = self
                .keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&disco)
                .and_then(|entry| {
                    entry
                        .unmask_geneve_datagram(datagram)
                        .then(|| entry.rx_keys())
                })
        {
            return Some(rx_keys);
        }
        let (cands, len) = bound_cands();
        if len == 0 {
            return None;
        }
        let keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for disco in cands[..len].iter().flatten() {
            if let Some(entry) = keys.get(disco)
                && entry.unmask_geneve_datagram(datagram)
            {
                return Some(entry.rx_keys());
            }
        }
        None
    }

    /// Unmask an inbound Geneve datagram using an optional batch-local
    /// `(SocketAddr, Option<RxHeaderMaskKeys>)` cache, falling back to [`Self::try_unmask_geneve`]
    /// only on source change or unmask miss.
    pub(crate) fn unmask_geneve_cached(
        &self,
        from: core::net::SocketAddr,
        datagram: &mut [u8],
        cache: Option<&mut Option<(core::net::SocketAddr, Option<RxHeaderMaskKeys>)>>,
        bound_cands: impl FnOnce() -> ([Option<DiscoPublicKey>; 4], usize),
    ) {
        if !self.has_keys() || crate::disco::geneve_prefix(datagram).is_some() {
            if let Some(c) = cache
                && !matches!(c, Some((cached_from, _)) if *cached_from == from)
            {
                *c = Some((from, None));
            }
            return;
        }
        if let Some(c) = cache {
            if let Some((cached_from, Some(rx_keys))) = c.as_ref()
                && *cached_from == from
                && rx_keys.unmask_geneve_datagram(datagram)
            {
                return;
            }
            let matched = self.try_unmask_geneve(datagram, bound_cands);
            if matched.is_some()
                || !matches!(c, Some((cached_from, Some(_))) if *cached_from == from)
            {
                *c = Some((from, matched));
            }
        } else {
            drop(self.try_unmask_geneve(datagram, bound_cands));
        }
    }
}

/// Copy and mask a batch of WireGuard packets into recycled `PacketMut` buffers using a single
/// `ts_packet::pool::acquire_raw_batch` lock instead of locking per packet.
pub(crate) fn mask_wg_batch_into_pooled<P: AsRef<[u8]>>(
    key: &HeaderMaskKey,
    pkts: &[P],
) -> Vec<ts_packet::PacketMut> {
    let mut masked = ts_packet::pool::acquire_packet_vec(pkts.len());
    if pkts.is_empty() {
        return masked;
    }
    let max_len = pkts.iter().map(|p| p.as_ref().len()).max().unwrap_or(0);
    let mut raw_bufs = Vec::with_capacity(pkts.len());
    ts_packet::pool::acquire_raw_batch(&mut raw_bufs, pkts.len(), max_len);
    for (p, mut buf) in pkts.iter().zip(raw_bufs) {
        buf.extend_from_slice(p.as_ref());
        let _ = key.mask_wireguard_header_in_place(buf.as_mut());
        masked.push(ts_packet::PacketMut::from_bytes_mut(buf));
    }
    masked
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

    #[test]
    fn header_mask_v2_dh_directional_rejects_public_only_observer_and_reflection() {
        use ts_keys::{DiscoPrivateKey, DiscoPublicKey};

        let priv_a = DiscoPrivateKey::random();
        let pub_a = priv_a.public_key();
        let priv_b = DiscoPrivateKey::random();
        let pub_b = priv_b.public_key();

        let keys_a = HeaderMaskKey::derive_directional(&priv_a, &pub_b)
            .expect("valid X25519 keys must derive directional v2 pair");
        let keys_b = HeaderMaskKey::derive_directional(&priv_b, &pub_a)
            .expect("valid X25519 keys must derive directional v2 pair");

        assert_eq!(keys_a.tx, keys_b.rx, "A->B tx must match B's rx");
        assert_eq!(keys_b.tx, keys_a.rx, "B->A tx must match A's rx");
        assert_ne!(
            keys_a.tx, keys_a.rx,
            "directional keys must differ between TX and RX"
        );

        // Non-contributory all-zero remote key must be rejected.
        assert!(
            HeaderMaskKey::derive_directional(&priv_a, &DiscoPublicKey::from([0u8; 32])).is_none(),
            "low-order remote public key must return None"
        );

        // Public-key-only legacy v1 key (computable by a passive DPI observer).
        let public_only_v1 = HeaderMaskKey::derive(&pub_a.to_bytes(), &pub_b.to_bytes());
        assert_ne!(public_only_v1, keys_a.tx);
        assert_ne!(public_only_v1, keys_a.rx);

        // Mask WG Type 4 packet with A's TX key.
        let mut wg = vec![0u8; 96];
        wg[0] = 4;
        wg[4..8].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        wg[16..32].fill(0xAB);
        let orig = wg.clone();

        assert!(keys_a.tx.mask_wireguard_header_in_place(&mut wg));
        assert_ne!(&wg[..16], &orig[..16]);

        // Reflection rejection: A's RX key must NOT unmask A's own TX output.
        let masked_snapshot = wg.clone();
        assert_eq!(
            keys_a.rx.unmask_wireguard_in_place(&mut wg),
            None,
            "reflected A->B packet must be rejected by A's rx key"
        );
        assert_eq!(wg, masked_snapshot, "rejected unmask must leave bytes untouched");

        // Passive observer rejection: public-key-only v1 key must NOT unmask v2 output.
        assert_eq!(
            public_only_v1.unmask_wireguard_in_place(&mut wg),
            None,
            "public-key-only observer must not unmask v2 DH-keyed packet"
        );
        assert_eq!(wg, masked_snapshot);

        // Legitimate receiver B unmasks cleanly with keys_b.rx.
        assert_eq!(keys_b.rx.unmask_wireguard_in_place(&mut wg), Some(96));
        assert_eq!(wg, orig);
    }

    #[tokio::test]
    async fn header_mask_v2_falls_back_to_v1_and_cleartext_during_rolling_upgrade() {
        use std::sync::Arc;
        use ts_keys::{DiscoPrivateKey, NodePrivateKey};

        let disco_a = DiscoPrivateKey::random();
        let pub_a = disco_a.public_key();
        let node_a = NodePrivateKey::random().public_key();
        let disco_b = DiscoPrivateKey::random();
        let pub_b = disco_b.public_key();
        let node_b = NodePrivateKey::random().public_key();

        // Direct RxHeaderMaskKeys fallback verification (v2 -> v1 -> cleartext).
        let keys_a = HeaderMaskKey::derive_directional(&disco_a, &pub_b).unwrap();
        let keys_b = HeaderMaskKey::derive_directional(&disco_b, &pub_a).unwrap();
        let v1_key = HeaderMaskKey::derive(&pub_a.to_bytes(), &pub_b.to_bytes());
        let rx_b = RxHeaderMaskKeys {
            v2_rx: Some(keys_b.rx.clone()),
            v1: Some(v1_key.clone()),
        };

        let mut wg_v2 = vec![0u8; 96];
        wg_v2[0] = 4;
        wg_v2[16..32].fill(0x21);
        let wg_v2_orig = wg_v2.clone();
        assert!(keys_a.tx.mask_wireguard_header_in_place(&mut wg_v2));
        assert_eq!(rx_b.unmask_wireguard_in_place(&mut wg_v2), Some(96));
        assert_eq!(wg_v2, wg_v2_orig);

        let mut wg_v1 = vec![0u8; 96];
        wg_v1[0] = 4;
        wg_v1[16..32].fill(0x32);
        let wg_v1_orig = wg_v1.clone();
        assert!(v1_key.mask_wireguard_header_in_place(&mut wg_v1));
        assert_eq!(rx_b.unmask_wireguard_in_place(&mut wg_v1), Some(96));
        assert_eq!(wg_v1, wg_v1_orig);

        let mut wg_clear = vec![0u8; 96];
        wg_clear[0] = 4;
        wg_clear[16..32].fill(0x43);
        let wg_clear_orig = wg_clear.clone();
        assert_eq!(rx_b.unmask_wireguard_in_place(&mut wg_clear), None);
        assert_eq!(wg_clear, wg_clear_orig);

        // End-to-end MagicSock rolling upgrade: v2 -> v1 -> cleartext.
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

        // Both v0.9.14: advertise v1 + v2.
        sock_a.set_local_header_mask_version(true, true);
        sock_a.set_peer_header_mask_version(pub_b, true, true);
        sock_b.set_local_header_mask_version(true, true);
        sock_b.set_peer_header_mask_version(pub_a, true, true);

        // Verify TX to v1-only peer selects v1, while TX to v2 peer selects v2.tx.
        assert_eq!(sock_a.peer_header_mask_key(&pub_b), Some(keys_a.tx.clone()));
        sock_a.set_peer_header_mask_version(pub_b, true, false);
        assert_eq!(sock_a.peer_header_mask_key(&pub_b), Some(v1_key.clone()));
        sock_a.set_peer_header_mask_version(pub_b, true, true);

        sock_a.set_netmap_endpoints(pub_b, [addr_b]);
        sock_b.set_netmap_endpoints(pub_a, [addr_a]);
        sock_a.note_peer_activity(&pub_b, std::time::Instant::now());

        assert!(sock_a.send_pings().await.unwrap() >= 1);
        let sock_b = Arc::new(sock_b);
        let sb_c = Arc::clone(&sock_b);
        let b_task = tokio::spawn(async move {
            drop(
                tokio::time::timeout(core::time::Duration::from_millis(200), sb_c.recv_data())
                    .await,
            );
        });
        drop(
            tokio::time::timeout(core::time::Duration::from_millis(200), sock_a.recv_data()).await,
        );
        assert_eq!(sock_a.best_addr(&pub_b), Some(addr_b));
        drop(b_task.await);

        // 1. v2 TX -> v2 RX.
        let mut p_v2 = vec![0u8; 96];
        p_v2[0] = 4;
        p_v2[16..32].fill(0x55);
        sock_a.send_wireguard(&pub_b, &p_v2).await.unwrap();
        let got_v2 = tokio::time::timeout(core::time::Duration::from_secs(2), sock_b.recv_data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got_v2.data.as_ref(), p_v2.as_slice());

        // 2. Rolling upgrade: A emits v1 (simulating v0.9.13) while B has v2+v1 active.
        sock_a.set_peer_header_mask_version(pub_b, true, false);
        let mut p_v1 = vec![0u8; 96];
        p_v1[0] = 4;
        p_v1[16..32].fill(0x66);
        sock_a.send_wireguard(&pub_b, &p_v1).await.unwrap();
        let got_v1 = tokio::time::timeout(core::time::Duration::from_secs(2), sock_b.recv_data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            got_v1.data.as_ref(),
            p_v1.as_slice(),
            "v0.9.14 receiver must seamlessly unmask v0.9.13 v1 frames"
        );

        // 3. Rolling upgrade: A emits cleartext (simulating v0.9.12) while B has v2+v1 active.
        sock_a.set_peer_header_mask_version(pub_b, false, false);
        let mut p_clear = vec![0u8; 96];
        p_clear[0] = 4;
        p_clear[16..32].fill(0x77);
        sock_a.send_wireguard(&pub_b, &p_clear).await.unwrap();
        let got_clear =
            tokio::time::timeout(core::time::Duration::from_secs(2), sock_b.recv_data())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(
            got_clear.data.as_ref(),
            p_clear.as_slice(),
            "v0.9.14 receiver must seamlessly accept v0.9.12 cleartext frames"
        );
    }
}
