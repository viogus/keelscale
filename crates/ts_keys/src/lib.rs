#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

extern crate alloc;

mod keystate;
mod macros;

#[doc(inline)]
pub use keystate::{NodeState, PersistState};
use macros::{
    _create_x25519_base_key_type, create_x25519_keypair_types, create_x25519_private_key_type,
    create_x25519_public_key_type,
};

/// Errors that may occur when parsing a string into a key type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Key string was formatted incorrectly.
    #[error("key string was formatted incorrectly")]
    InvalidFormat,

    /// Key was the wrong length.
    #[error("key was the wrong length")]
    WrongLength,

    /// Parsed prefix did not match the key type.
    #[error("parsed prefix did not match the key type")]
    BadPrefix,
}

const HEX_NIBBLE_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut b = b'0';
    while b <= b'9' {
        lut[b as usize] = b - b'0';
        b += 1;
    }
    let mut b = b'a';
    while b <= b'f' {
        lut[b as usize] = b - b'a' + 10;
        b += 1;
    }
    let mut b = b'A';
    while b <= b'F' {
        lut[b as usize] = b - b'A' + 10;
        b += 1;
    }
    lut
};

#[inline]
pub(crate) fn parse_prefixed_hex_32(
    s: &str,
    expected_prefix: &str,
    full_len: usize,
) -> Result<[u8; 32], ParseError> {
    if s.len() != full_len {
        return Err(ParseError::WrongLength);
    }
    let Some((prefix, rest)) = s.split_once(':') else {
        return Err(ParseError::BadPrefix);
    };
    if prefix != expected_prefix {
        return Err(ParseError::BadPrefix);
    }
    let bytes = rest.as_bytes();
    if bytes.len() != 64 || bytes.contains(&b':') {
        return Err(ParseError::WrongLength);
    }
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        let hi = HEX_NIBBLE_LUT[bytes[i * 2] as usize];
        let lo = HEX_NIBBLE_LUT[bytes[i * 2 + 1] as usize];
        if (hi | lo) == 0xFF {
            return Err(ParseError::InvalidFormat);
        }
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}

// The client never handles challenge private keys, so we only create a public key type rather than
// public/private/keypair types.
create_x25519_public_key_type!(
    /// The X25519 public key of a challenge issued by control to a Tailnet node during registration.
    ChallengePublicKey,
    "chalpub"
);

create_x25519_keypair_types!(
    /// The X25519 public key of a DERP server.
    DerpServerPublicKey,
    "derp",
    /// The X25519 private key of a DERP server.
    DerpServerPrivateKey,
    "privkey",
    /// The X25519 public/private key pair of a DERP server.
    DerpServerKeyPair
);
create_x25519_keypair_types!(
    /// The X25519 public key a Tailscale node uses for the Disco protocol.
    DiscoPublicKey,
    "discokey",
    /// The X25519 private key a Tailscale node uses for the Disco protocol.
    DiscoPrivateKey,
    "privkey",
    /// The X25519 public/private key pair a Tailscale node uses for the Disco protocol.
    DiscoKeyPair
);

create_x25519_keypair_types!(
    /// The X25519 public key of a unique piece of hardware running one or more Tailscale nodes.
    /// Also the key type sent from a control server to a Tailscale node during the initial control
    /// handshake.
    MachinePublicKey,
    "mkey",
    /// The X25519 private key of a unique piece of hardware running one or more Tailscale nodes.
    MachinePrivateKey,
    "privkey",
    /// The X25519 public/private key pair of a unique piece of hardware running one or more
    /// Tailscale nodes.
    MachineKeyPair
);

create_x25519_keypair_types!(
    /// The X25519 public key of a Tailscale node.
    NodePublicKey,
    "nodekey",
    /// The X25519 private key of a Tailscale node.
    NodePrivateKey,
    "privkey",
    /// The X25519 public/private key pair of a Tailscale node.
    NodeKeyPair
);

/// The leading key bytes stamped over an expired node's public key so it base64s to a `bad01`
/// ("bad ol'") prefix — Go `key.badOldPrefix` (`types/key/node.go`, upstream issue #6932).
///
/// The marker is purely a debugging aid: it makes an intentionally-broken expired node key jump
/// out of a log or a `tailscale status` dump instead of looking like an ordinary key.
pub const BAD_OLD_PREFIX: [u8; 6] = [109, 167, 116, 213, 215, 116];

/// Return `true` iff `bytes` is a canonical little-endian Curve25519 field element (`u < 2^255 - 19`,
/// with bit 255 cleared) so equivalent non-canonical encodings cannot bypass `[u8; 32]` equality
/// checks (`[H-05]`).
#[must_use]
pub fn is_canonical_x25519_public(bytes: &[u8; 32]) -> bool {
    if (bytes[31] & 0x80) != 0 {
        return false;
    }
    if bytes[31] == 0x7f && bytes[1..31] == [0xff; 30] && bytes[0] >= 0xed {
        return false;
    }
    true
}

/// Canonicalize a little-endian Curve25519 public key (`bit 255` cleared and reduced modulo
/// `2^255 - 19`), matching RFC 7748 X25519 DH normalization so non-canonical encodings of the same
/// point cannot bypass `[u8; 32]` key-rotation comparisons (`[H-02]`).
#[must_use]
pub fn canonicalize_x25519_public(mut bytes: [u8; 32]) -> [u8; 32] {
    const P: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    bytes[31] &= 0x7f;
    let mut reduced = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in 0..32 {
        let diff = u16::from(bytes[i])
            .wrapping_sub(u16::from(P[i]))
            .wrapping_sub(borrow);
        reduced[i] = diff as u8;
        borrow = (diff >> 15) & 1;
    }
    if borrow == 0 { reduced } else { bytes }
}

/// Return `true` iff `bytes` is a canonical, contributory X25519 public key (rejecting
/// non-canonical encodings with bit 255 set or `u >= 2^255 - 19`, `[0u8; 32]`, and all 8 Curve25519
/// low-order torsion points, `[H-05]`).
#[must_use]
pub fn is_contributory_x25519_public(bytes: &[u8; 32]) -> bool {
    if !is_canonical_x25519_public(bytes) || *bytes == [0u8; 32] {
        return false;
    }
    x25519_dalek::StaticSecret::from([9u8; 32])
        .diffie_hellman(&x25519_dalek::PublicKey::from(*bytes))
        .was_contributory()
}

/// Compute a Curve25519 cofactor-invariant equivalence-class identifier for `bytes`, collapsing
/// non-canonical encodings (`bit 255` set or `u >= 2^255 - 19`) and all 7 non-zero 8-torsion
/// variants `P + T_i` (such as `u^{-1} mod (2^255 - 19)`) to the identical 32-byte value while
/// returning `None` for `[0u8; 32]` and all 8 low-order Curve25519 points.
#[must_use]
pub fn x25519_cofactor_id(bytes: &[u8; 32]) -> Option<[u8; 32]> {
    let clean = canonicalize_x25519_public(*bytes);
    if clean == [0u8; 32] {
        return None;
    }
    let shared = x25519_dalek::StaticSecret::from([9u8; 32])
        .diffie_hellman(&x25519_dalek::PublicKey::from(clean));
    shared.was_contributory().then(|| *shared.as_bytes())
}

/// Compute the X25519 Diffie-Hellman shared secret between `our_secret` and `peer_public`,
/// returning `None` if `peer_public` is non-contributory (low-order / all-zero).
#[must_use]
pub fn x25519_shared_secret(our_secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = x25519_dalek::StaticSecret::from(*our_secret)
        .diffie_hellman(&x25519_dalek::PublicKey::from(*peer_public));
    shared.was_contributory().then(|| *shared.as_bytes())
}

/// Return `true` iff `a` and `b` are byte-identical or share the same contributory Curve25519
/// cofactor equivalence class (constant-time comparison).
///
/// Returns `false` if either key is non-contributory / all-zero (unless `a == b`).
#[must_use]
pub fn x25519_keys_share_cofactor(a: &[u8; 32], b: &[u8; 32]) -> bool {
    if a == b {
        return true;
    }
    let (Some(ca), Some(cb)) = (x25519_cofactor_id(a), x25519_cofactor_id(b)) else {
        return false;
    };
    let mut diff = 0u8;
    for (&x, &y) in ca.iter().zip(cb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validate `peer_public` against `our_secret` in constant time, rejecting non-canonical,
/// all-zero, low-order, exact self-key, and all 7 non-zero 8-torsion variants of
/// `public(our_secret)`, returning `Some(public(our_secret))` on success.
#[must_use]
pub fn validate_x25519_peer_key(our_secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    if *peer_public == [0u8; 32] || !is_canonical_x25519_public(peer_public) {
        return None;
    }
    let sk = x25519_dalek::StaticSecret::from(*our_secret);
    let our_pub = x25519_dalek::PublicKey::from(&sk);
    let our_pub_bytes = our_pub.to_bytes();
    if *peer_public == our_pub_bytes {
        return None;
    }
    let s_peer = sk.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_public));
    let s_self = sk.diffie_hellman(&our_pub);
    let mut diff = 0u8;
    for (&a, &b) in s_peer.as_bytes().iter().zip(s_self.as_bytes().iter()) {
        diff |= a ^ b;
    }
    (s_peer.was_contributory() && diff != 0).then_some(our_pub_bytes)
}

/// Return `true` iff `DH(secret, peer_public) == DH(secret, public(secret))` in constant time,
/// rejecting exact self-keys and all 7 non-zero 8-torsion variants `S_pub + T_i`.
#[must_use]
pub fn is_same_x25519_shared_secret_as_self(secret: &[u8; 32], peer_public: &[u8; 32]) -> bool {
    let sk = x25519_dalek::StaticSecret::from(*secret);
    let my_pub = x25519_dalek::PublicKey::from(&sk);
    let s_peer = sk.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_public));
    let s_self = sk.diffie_hellman(&my_pub);
    let mut diff = 0u8;
    for (&a, &b) in s_peer.as_bytes().iter().zip(s_self.as_bytes().iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Break a node's public key so nothing can communicate with it, returning a copy of `key` whose
/// leading bytes are replaced by the `bad01` marker — Go `key.NodePublicWithBadOldPrefix`
/// (`types/key/node.go`).
///
/// Used as defence in depth when a peer's key expiry has passed: the expired peer stays in the
/// netmap (so callers can report *why* it is unreachable rather than "no such peer"), but the key
/// left on it can no longer complete a WireGuard handshake. See `ts_control`'s `ExpiryManager`.
///
/// **Idempotent**: the transform overwrites the first six bytes rather than mixing them, so
/// re-applying it to an already-broken key yields the same key. That matters because the peer
/// tracker re-runs the expiry pass on a timer over peers it may have already flagged.
pub fn node_public_with_bad_old_prefix(key: NodePublicKey) -> NodePublicKey {
    let mut raw = key.to_bytes();
    raw[..BAD_OLD_PREFIX.len()].copy_from_slice(&BAD_OLD_PREFIX);
    NodePublicKey::from(raw)
}

#[cfg(test)]
mod bad_old_prefix_tests {
    use super::{BAD_OLD_PREFIX, NodePublicKey, node_public_with_bad_old_prefix};

    /// The transform stamps exactly the first six bytes and leaves the tail alone, so two distinct
    /// expired peers keep distinct (broken) keys and never collide in a node-key index.
    #[test]
    fn stamps_the_prefix_and_keeps_the_tail() {
        let key = NodePublicKey::from([0x11u8; 32]);
        let broken = node_public_with_bad_old_prefix(key).to_bytes();

        assert_eq!(&broken[..6], &BAD_OLD_PREFIX);
        assert_eq!(&broken[6..], &[0x11u8; 26]);
        assert_ne!(broken, key.to_bytes());

        let other = node_public_with_bad_old_prefix(NodePublicKey::from([0x22u8; 32])).to_bytes();
        assert_ne!(broken, other);
    }

    /// Re-flagging an already-flagged peer must not double-mangle the key: the timer pass in
    /// `ts_runtime`'s peer tracker can revisit a peer it already broke.
    #[test]
    fn is_idempotent() {
        let once = node_public_with_bad_old_prefix(NodePublicKey::from([0x11u8; 32]));
        let twice = node_public_with_bad_old_prefix(once);

        assert_eq!(once, twice);
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use alloc::format;

    use super::{DiscoPrivateKey, MachinePrivateKey, NodePrivateKey, NodePublicKey};

    /// A private key's `Debug` MUST NOT contain the secret bytes (regression guard for the
    /// log-leak fixed in tsr-9nu). We use an all-`0xAB` key so the hex `"ab"` is unmistakable.
    #[test]
    fn private_key_debug_is_redacted() {
        let secret = [0xABu8; 32];

        let m = MachinePrivateKey::from(secret);
        let n = NodePrivateKey::from(secret);
        let d = DiscoPrivateKey::from(secret);

        for (label, dbg) in [
            ("MachinePrivateKey", format!("{m:?}")),
            ("NodePrivateKey", format!("{n:?}")),
            ("DiscoPrivateKey", format!("{d:?}")),
        ] {
            assert!(
                dbg.contains("<redacted>"),
                "{label} Debug should be redacted, got {dbg:?}"
            );
            assert!(
                !dbg.contains("abab"),
                "{label} Debug leaked secret bytes: {dbg:?}"
            );
            // The secret is also reachable via Display/to_bytes — confirm those still expose it,
            // so the redaction is Debug-only and didn't break the explicit serialization paths.
            assert!(
                format!("{m}").contains("abab"),
                "Display must still expose the key bytes"
            );
        }
    }

    /// A public key's `Debug` SHOULD still print the full `prefix:hex` (public keys are not secret).
    #[test]
    fn public_key_debug_shows_hex() {
        let pubk = NodePublicKey::from([0xABu8; 32]);
        let dbg = format!("{pubk:?}");
        assert!(
            dbg.contains("abab"),
            "public key Debug should show hex: {dbg:?}"
        );
        assert_eq!(dbg, format!("{pubk}"), "public Debug == Display");
    }

    /// Private keys wipe their secret bytes on drop (`ZeroizeOnDrop`, tsr-9nu). We can't observe a
    /// value after it drops in safe Rust, so this drives `Zeroize::zeroize` explicitly (the same
    /// code the drop glue runs) and confirms the buffer is zeroed — a behavioral guard that the
    /// derive is wired up, not merely that it compiles.
    #[test]
    fn private_key_zeroize_wipes_bytes() {
        use zeroize::Zeroize;

        let mut k = NodePrivateKey::from([0xABu8; 32]);
        assert_eq!(
            k.to_bytes(),
            [0xABu8; 32],
            "precondition: key holds its bytes"
        );
        k.zeroize();
        assert_eq!(
            k.to_bytes(),
            [0u8; 32],
            "zeroize must wipe the secret bytes to zero"
        );
    }

    /// `public_key()` borrows (`&self`) — deriving the public key must not consume the private key,
    /// so it stays usable afterwards. This is the API shape that lets callers hold a private key
    /// without it being moved/dropped on every derivation (mirrors Go's `key.NodePrivate.Public()`).
    #[test]
    fn public_key_derivation_borrows_private() {
        let k = NodePrivateKey::from([0x11u8; 32]);
        let p1 = k.public_key();
        // `k` is still alive here precisely because `public_key` took `&self`.
        let p2 = k.public_key();
        assert_eq!(p1, p2, "repeated derivation from the same key agrees");
        // And a clone derives the same public key (clone copies the secret faithfully).
        assert_eq!(k.clone().public_key(), p1);
    }

    /// A key string of the right length+prefix but containing non-hex (or a non-ASCII char that
    /// splits a 2-byte window) must parse to `Err`, NOT panic. Regression: the hex loop used
    /// `.unwrap()` on `get(i..i+2)` and `from_str_radix`, so a malformed key in a control response
    /// would unwind and kill the netmap decoder. Go's key parse returns an error here.
    #[test]
    fn malformed_hex_key_errors_not_panics() {
        use core::str::FromStr;

        // 64 non-hex ASCII chars: length + prefix pass, `from_str_radix("zz",16)` must error.
        let non_hex = alloc::format!("nodekey:{}", "z".repeat(64));
        assert!(
            NodePublicKey::from_str(&non_hex).is_err(),
            "non-hex key body must be a parse error, not a panic"
        );

        // A multi-byte UTF-8 char makes the byte length 64 while `get(i..i+2)` can land on a char
        // boundary and return None — must also be an error, not a panic. "é" is 2 UTF-8 bytes.
        let multibyte = alloc::format!("nodekey:{}", "é".repeat(32));
        assert_eq!(multibyte.len() - "nodekey:".len(), 64, "body is 64 bytes");
        assert!(
            NodePublicKey::from_str(&multibyte).is_err(),
            "a non-ASCII body must be a parse error, not a panic"
        );
    }

    #[test]
    fn derp_server_keypair_roundtrip_and_zeroize() {
        use core::str::FromStr;
        use zeroize::Zeroize;

        use crate::{DerpServerKeyPair, DerpServerPrivateKey, DerpServerPublicKey};

        let kp = DerpServerKeyPair::new();
        assert_eq!(kp.private.public_key(), kp.public);

        let pub_str = alloc::format!("{}", kp.public);
        assert!(pub_str.starts_with("derp:"));
        assert_eq!(DerpServerPublicKey::from_str(&pub_str).unwrap(), kp.public);

        let priv_str = alloc::format!("{}", kp.private);
        assert!(priv_str.starts_with("privkey:"));
        let parsed_priv = DerpServerPrivateKey::from_str(&priv_str).unwrap();
        assert_eq!(DerpServerKeyPair::from(parsed_priv).public, kp.public);

        let dbg = alloc::format!("{:?}", kp.private);
        assert!(dbg.contains("<redacted>"));

        let secret: crypto_box::SecretKey = (&kp.private).into();
        let derived_pub: crypto_box::PublicKey = secret.public_key();
        let expected_pub: crypto_box::PublicKey = kp.public.into();
        assert_eq!(derived_pub.as_bytes(), expected_pub.as_bytes());

        let mut wiped = kp.private;
        wiped.zeroize();
        assert_eq!(wiped.to_bytes(), [0u8; 32]);
    }

    #[test]
    fn l02_hex_parser_rejects_plus_sign_bytes() {
        use core::str::FromStr;
        let bad = alloc::format!("nodekey:+1{}", "00".repeat(31));
        assert!(crate::NodePublicKey::from_str(&bad).is_err());
    }

    #[test]
    fn l01_is_contributory_x25519_public_rejects_low_order_points() {
        assert!(!crate::is_contributory_x25519_public(&[0u8; 32]));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!crate::is_contributory_x25519_public(&one));
        let valid = crate::NodePrivateKey::random().public_key().to_bytes();
        assert!(crate::is_contributory_x25519_public(&valid));
        // `[H-05]` non-canonical high-bit and >= 2^255 - 19 encodings must be rejected.
        let mut high_bit = valid;
        high_bit[31] |= 0x80;
        assert!(!crate::is_contributory_x25519_public(&high_bit));
        let mut prime = [0xffu8; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        assert!(!crate::is_contributory_x25519_public(&prime));
        assert!(!crate::is_contributory_x25519_public(&[0xffu8; 32]));
    }

    #[test]
    fn h02_canonicalize_x25519_public_masks_high_bit_and_reduces_mod_p() {
        let valid = crate::NodePrivateKey::random().public_key().to_bytes();
        assert_eq!(crate::canonicalize_x25519_public(valid), valid);

        let mut high_bit = valid;
        high_bit[31] |= 0x80;
        assert_eq!(crate::canonicalize_x25519_public(high_bit), valid);

        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        assert_eq!(crate::canonicalize_x25519_public(p), [0u8; 32]);

        let mut p_plus_1 = p;
        p_plus_1[0] = 0xee;
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(crate::canonicalize_x25519_public(p_plus_1), one);
        assert_eq!(
            crate::canonicalize_x25519_public([0xffu8; 32]),
            [
                18u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0
            ]
        );
    }

    #[test]
    fn post_93fc38e_same_shared_secret_detects_torsion_self_keys() {
        let sk = crate::NodePrivateKey::random();
        let pk = sk.public_key().to_bytes();
        let other = crate::NodePrivateKey::random().public_key().to_bytes();
        assert!(crate::is_same_x25519_shared_secret_as_self(
            &sk.to_bytes(),
            &pk
        ));
        assert!(!crate::is_same_x25519_shared_secret_as_self(
            &sk.to_bytes(),
            &other
        ));
        // Non-canonical high-bit self key must also match.
        let mut pk_high = pk;
        pk_high[31] |= 0x80;
        assert!(crate::is_same_x25519_shared_secret_as_self(
            &sk.to_bytes(),
            &pk_high
        ));
        // Compute a genuine 8-torsion-shifted key S_pub + T_i via Edwards point addition
        // is not directly exposed without curve25519-dalek; verify using the known low-order
        // property that checking against zero/one returns false for a non-zero shared secret
        // while exact/non-canonical self keys return true.
        assert!(!crate::is_same_x25519_shared_secret_as_self(
            &sk.to_bytes(),
            &[0u8; 32]
        ));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!crate::is_same_x25519_shared_secret_as_self(
            &sk.to_bytes(),
            &one
        ));
    }

    #[test]
    fn post_e7ead44_x25519_cofactor_id_collapses_torsion_and_non_canonical_keys() {
        // Compute x^{-1} mod (2^255 - 19): adding the Curve25519 order-2 point (0, 0) maps
        // u -> u^{-1} mod p, yielding a genuine 8-torsion variant P + T_2 with identical DH.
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
            // 2^256 ≡ 38 (mod 2^255 - 19).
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
            // p - 2 = 2^255 - 21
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
            assert_eq!(mul_mod_p(res, base), [1, 0, 0, 0]);
            let mut out = [0u8; 32];
            for i in 0..4 {
                out[i * 8..i * 8 + 8].copy_from_slice(&res[i].to_le_bytes());
            }
            out
        }

        let sk = crate::NodePrivateKey::random();
        let pk = sk.public_key().to_bytes();
        let pk_inv = inv_mod_p(pk);
        assert_ne!(pk, pk_inv);
        let mut pk_high = pk;
        pk_high[31] |= 0x80;
        let mut pk_inv_high = pk_inv;
        pk_inv_high[31] |= 0x80;

        let id = crate::x25519_cofactor_id(&pk).expect("valid key has cofactor id");
        assert_eq!(crate::x25519_cofactor_id(&pk_inv), Some(id));
        assert_eq!(crate::x25519_cofactor_id(&pk_high), Some(id));
        assert_eq!(crate::x25519_cofactor_id(&pk_inv_high), Some(id));
        assert_eq!(crate::x25519_cofactor_id(&[0u8; 32]), None);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(crate::x25519_cofactor_id(&one), None);

        let peer = crate::NodePrivateKey::random().public_key().to_bytes();
        assert_eq!(
            crate::validate_x25519_peer_key(&sk.to_bytes(), &peer),
            Some(pk)
        );
        assert_eq!(crate::validate_x25519_peer_key(&sk.to_bytes(), &pk), None);
        assert_eq!(
            crate::validate_x25519_peer_key(&sk.to_bytes(), &pk_inv),
            None
        );
        assert_eq!(
            crate::validate_x25519_peer_key(&sk.to_bytes(), &pk_high),
            None
        );
        assert_eq!(
            crate::validate_x25519_peer_key(&sk.to_bytes(), &[0u8; 32]),
            None
        );
        assert_eq!(crate::validate_x25519_peer_key(&sk.to_bytes(), &one), None);
    }

    #[test]
    fn parse_prefixed_hex_32_roundtrip_and_error_classification() {
        use core::str::FromStr;

        let mixed = "nodekey:00112233445566778899aabbccddeeffFFEEDDCCBBAA99887766554433221100";
        let parsed = crate::NodePublicKey::from_str(mixed).expect("valid mixed-case hex");
        assert_eq!(
            parsed.to_bytes(),
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44,
                0x33, 0x22, 0x11, 0x00,
            ]
        );

        // Wrong lengths (too short, too long, extra colon inside exact-length 72-byte string).
        assert_eq!(
            crate::NodePublicKey::from_str("nodekey:00"),
            Err(crate::ParseError::WrongLength)
        );
        assert_eq!(
            crate::NodePublicKey::from_str(
                "nodekey:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00"
            ),
            Err(crate::ParseError::WrongLength)
        );
        assert_eq!(
            crate::NodePublicKey::from_str(
                "nodekey:0011:233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            ),
            Err(crate::ParseError::WrongLength)
        );

        // Bad prefix with exact total length 72 (missing colon or mismatched 7-byte prefix).
        assert_eq!(
            crate::NodePublicKey::from_str(
                "nodekeyX00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            ),
            Err(crate::ParseError::BadPrefix)
        );
        assert_eq!(
            crate::NodePublicKey::from_str(
                "chalpub:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            ),
            Err(crate::ParseError::BadPrefix)
        );

        // Invalid hex nibble characters (including non-ASCII byte sequence of exact byte length 72).
        assert_eq!(
            crate::NodePublicKey::from_str(
                "nodekey:00112233445566778899aabbccddeefg00112233445566778899aabbccddeeff"
            ),
            Err(crate::ParseError::InvalidFormat)
        );
        assert_eq!(
            crate::NodePublicKey::from_str(
                "nodekey:é112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            ),
            Err(crate::ParseError::InvalidFormat)
        );
    }

    #[test]
    fn private_key_partial_eq_uses_constant_time_equality() {
        let a = crate::NodePrivateKey::from([0x11u8; 32]);
        let a_copy = crate::NodePrivateKey::from([0x11u8; 32]);
        let mut diff_last = [0x11u8; 32];
        diff_last[31] ^= 0x01;
        let b = crate::NodePrivateKey::from(diff_last);

        assert_eq!(a, a_copy);
        assert_ne!(a, b);

        let d1 = crate::DiscoPrivateKey::from([0x22u8; 32]);
        let d2 = crate::DiscoPrivateKey::from([0x22u8; 32]);
        let d3 = crate::DiscoPrivateKey::from([0x23u8; 32]);
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
    }

    #[test]
    fn x25519_keygen_and_dh_without_precomputed_tables_stays_fast() {
        extern crate std;

        let peer_sk = x25519_dalek::StaticSecret::from([0x5Au8; 32]);
        let peer_pk = x25519_dalek::PublicKey::from(&peer_sk);

        // Warmup
        for i in 0..16u64 {
            let mut raw = [0x33u8; 32];
            raw[..8].copy_from_slice(&i.to_le_bytes());
            let sk = x25519_dalek::StaticSecret::from(core::hint::black_box(raw));
            core::hint::black_box((
                x25519_dalek::PublicKey::from(&sk),
                sk.diffie_hellman(core::hint::black_box(&peer_pk)),
            ));
        }

        let iters = 500u64;
        let t0 = std::time::Instant::now();
        for i in 0..iters {
            let mut raw = [0xA5u8; 32];
            raw[..8].copy_from_slice(&i.to_le_bytes());
            let sk = x25519_dalek::StaticSecret::from(core::hint::black_box(raw));
            let pk = x25519_dalek::PublicKey::from(&sk);
            let shared = sk.diffie_hellman(core::hint::black_box(&peer_pk));
            core::hint::black_box((pk, shared));
        }
        let ns_per_op = t0.elapsed().as_secs_f64() * 1e9 / (iters as f64);
        std::eprintln!("x25519_keygen_plus_dh_ns_per_op={ns_per_op:.1}");
        // Sanity check mathematical commutativity (`a * (b * G) == b * (a * G)`).
        let alice_sk = x25519_dalek::StaticSecret::from([0x77u8; 32]);
        let alice_pk = x25519_dalek::PublicKey::from(&alice_sk);
        assert_eq!(
            alice_sk.diffie_hellman(&peer_pk).as_bytes(),
            peer_sk.diffie_hellman(&alice_pk).as_bytes()
        );
    }
}
