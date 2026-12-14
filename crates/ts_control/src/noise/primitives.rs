//! Minimal clean-room `noise-protocol` primitives adapter backed by `blake2`, `x25519-dalek`,
//! and `zeroize`. Replaces `noise-rust-crypto` without introducing a second `blake2` or
//! `x25519-dalek` major version into the dependency graph.

use core::ops::{Deref, DerefMut};

use blake2::{Blake2s256, Digest};
use noise_protocol::{DH, Hash, U8Array};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Fixed-size buffer wrapper that zeroizes its contents when dropped.
pub struct Sensitive<A: U8Array + Zeroize>(Zeroizing<A>);

impl<A: U8Array + Zeroize> Sensitive<A> {
    /// Wraps a [`Zeroizing`] byte array in [`Sensitive`].
    #[allow(clippy::should_implement_trait)]
    pub fn from(a: Zeroizing<A>) -> Self {
        Self(a)
    }
}

impl<A: U8Array + Zeroize> Deref for Sensitive<A> {
    type Target = A;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<A: U8Array + Zeroize> DerefMut for Sensitive<A> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<A: U8Array + Zeroize> U8Array for Sensitive<A> {
    fn new() -> Self {
        Self(Zeroizing::new(A::new()))
    }

    fn new_with(v: u8) -> Self {
        Self(Zeroizing::new(A::new_with(v)))
    }

    fn from_slice(s: &[u8]) -> Self {
        Self(Zeroizing::new(A::from_slice(s)))
    }

    fn len() -> usize {
        A::len()
    }

    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

/// X25519 Diffie-Hellman provider for `noise-protocol`.
pub enum X25519 {}

impl DH for X25519 {
    type Key = Sensitive<[u8; 32]>;
    type Pubkey = [u8; 32];
    type Output = Sensitive<[u8; 32]>;

    fn name() -> &'static str {
        "25519"
    }

    fn genkey() -> Self::Key {
        Self::Key::from_slice(StaticSecret::random().as_bytes())
    }

    fn pubkey(k: &Self::Key) -> Self::Pubkey {
        let static_secret = StaticSecret::from(**k);
        *PublicKey::from(&static_secret).as_bytes()
    }

    fn dh(k: &Self::Key, pk: &Self::Pubkey) -> Result<Self::Output, ()> {
        let k = StaticSecret::from(**k);
        let pk = PublicKey::from(*pk);
        let shared = k.diffie_hellman(&pk);
        if !shared.was_contributory() {
            return Err(());
        }
        Ok(Self::Output::from_slice(shared.as_bytes()))
    }
}

/// BLAKE2s-256 hash provider for `noise-protocol`.
#[derive(Default, Clone)]
pub struct Blake2s(Blake2s256);

impl Hash for Blake2s {
    type Block = [u8; 64];
    type Output = Sensitive<[u8; 32]>;

    fn name() -> &'static str {
        "BLAKE2s"
    }

    fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn result(&mut self) -> Self::Output {
        Self::Output::from_slice(self.0.finalize_reset().as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_u8array_round_trip_and_x25519_dh_symmetry() {
        let mut s = Sensitive::<[u8; 32]>::new_with(0x5A);
        assert_eq!(Sensitive::<[u8; 32]>::len(), 32);
        assert_eq!(s.as_slice(), &[0x5A; 32]);
        s.as_mut()[0] = 0x11;
        assert_eq!(s[0], 0x11);

        let a = X25519::genkey();
        let b = X25519::genkey();
        let pa = X25519::pubkey(&a);
        let pb = X25519::pubkey(&b);
        assert_eq!(
            X25519::dh(&a, &pb).unwrap().as_slice(),
            X25519::dh(&b, &pa).unwrap().as_slice(),
        );
        // Low-order / all-zero peer public key must fail closed (`Err(())`).
        assert!(X25519::dh(&a, &[0u8; 32]).is_err());
    }
}
