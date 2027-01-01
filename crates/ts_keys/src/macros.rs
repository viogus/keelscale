/// Generates a struct that implements all the fields/methods needed by both public and private
/// X25519 keys. Used by `create_x25519_{public_key, private_key, keypair}_type{s}` macros, not
/// intended to be used by itself.
macro_rules! _create_x25519_base_key_type {
    ($(#[$attr:meta])* $key_name:ident, $key_prefix:literal) => {
        // NOTE: this base macro derives ONLY the traits common to both public and private keys
        // (`Clone`, `Eq`). Everything that DIFFERS between them is supplied by the caller via
        // `$attr` or explicit impls: public keys add `Copy`, `PartialEq`, and the `zerocopy` wire
        // traits (they are not secret), while private keys add `Zeroize` + `ZeroizeOnDrop`,
        // constant-time `PartialEq` via `subtle::ConstantTimeEq`, and deliberately drop `Copy`.
        // `Copy` and `Drop` are mutually exclusive in Rust (E0184) and `ZeroizeOnDrop` *is* a `Drop`
        // impl, so a private key cannot be both freely bit-copied and wiped on drop — we choose
        // wipe-on-drop. `Clone` is fine alongside `ZeroizeOnDrop` (it is not `Drop`).
        $(#[$attr])*
        #[derive(Clone, Eq)]
        pub struct $key_name(
            [u8; $key_name::KEY_LEN_BYTES]
        );

        impl $key_name {
            /// The length of this key type, in bytes.
            pub const KEY_LEN_BYTES: usize = 32;
            /// The length of a hexidecimal string representation of this key, excluding the
            /// prefix and colon.
            pub const KEY_LEN_HEX_STR: usize = $key_name::KEY_LEN_BYTES * 2;
            /// The length of a hexidecimal string representation of this key, including the
            /// prefix and colon.
            pub const KEY_LEN_FULL_STR: usize = $key_name::KEY_LEN_HEX_STR + $key_name::KEY_PREFIX.len() + 1;
            /// The prefix placed in front of string representations of this key type, such
            /// as "$key_prefix:abcd..."
            pub const KEY_PREFIX: &'static str = $key_prefix;

            /// Return this key as a `u8` byte array.
            pub fn to_bytes(&self) -> [u8; $key_name::KEY_LEN_BYTES] {
                self.0
            }
        }

        impl ::core::fmt::Display for $key_name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                ::core::write!(f, "{}:", $key_name::KEY_PREFIX)?;
                for b in self.0.iter() {
                    ::core::write!(f, "{b:02x}")?;
                }
                Ok(())
            }
        }

        impl ::core::str::FromStr for $key_name {
            type Err = $crate::ParseError;

            #[inline]
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $crate::parse_prefixed_hex_32(
                    s,
                    $key_name::KEY_PREFIX,
                    $key_name::KEY_LEN_FULL_STR,
                )
                .map($key_name)
            }
        }

        impl From<[u8; $key_name::KEY_LEN_BYTES]> for $key_name {
            fn from(v: [u8; $key_name::KEY_LEN_BYTES]) -> Self {
                $key_name(v)
            }
        }

        impl From<$key_name> for [u8; $key_name::KEY_LEN_BYTES] {
            fn from(v: $key_name) -> [u8; $key_name::KEY_LEN_BYTES] {
                v.0
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> ::serde::Deserialize<'de> for $key_name {
            fn deserialize<D>(deserializer: D) -> ::core::result::Result<$key_name, D::Error> where D: ::serde::Deserializer<'de> {
                use ::core::str::FromStr;

                struct KeyVisitor;

                impl<'a> ::serde::de::Visitor<'a> for KeyVisitor {
                    type Value = $key_name;

                    fn expecting(&self, formatter: &mut ::core::fmt::Formatter) -> ::core::fmt::Result {
                        ::core::write!(
                            formatter,
                            "a {}-character string with the prefix '{}:' followed by {} hex characters",
                            $key_name::KEY_LEN_FULL_STR, $key_name::KEY_PREFIX, $key_name::KEY_LEN_HEX_STR
                        )
                    }

                    fn visit_str<E>(self, value: &str) -> ::core::result::Result<Self::Value, E> where E: ::serde::de::Error {
                        $key_name::from_str(value).map_err(|e| ::serde::de::Error::custom(e))
                    }
                }

                deserializer.deserialize_str(KeyVisitor)
            }
        }
    }
}

/// Generates a struct that implements all the fields/methods needed by X25519 public keys.
macro_rules! create_x25519_public_key_type {
    ($(#[$attr:meta])* $public_name:ident, $key_prefix:literal) => {
        // Public keys are not secret, so they keep `Copy`, derived `PartialEq`, and the full
        // `zerocopy` wire surface (`FromBytes`/`IntoBytes`/`Immutable`/`KnownLayout`) for cheap,
        // allocation-free wire (de)serialization — unchanged from before the private/public derive
        // split.
        _create_x25519_base_key_type!(
            $(#[$attr])*
            #[derive(Copy, Default, Hash, PartialEq, PartialOrd, Ord, ::zerocopy::FromBytes, ::zerocopy::Immutable, ::zerocopy::IntoBytes, ::zerocopy::KnownLayout)]
            $public_name, $key_prefix
        );

        #[cfg(feature = "serde")]
        impl ::serde::Serialize for $public_name {
            fn serialize<S>(&self, serializer: S) -> ::core::result::Result<S::Ok, S::Error> where S: ::serde::Serializer {
                serializer.serialize_str(&::alloc::format!("{self}"))
            }
        }

        // Public keys are not secret: `Debug` prints the full `prefix:hex` form (== `Display`).
        impl ::core::fmt::Debug for $public_name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                ::core::write!(f, "{self}")
            }
        }

        impl From<$public_name> for ::x25519_dalek::PublicKey {
            fn from(v: $public_name) -> Self {
                v.0.into()
            }
        }

        impl From<$public_name> for ::crypto_box::PublicKey {
            fn from(v: $public_name) -> Self {
                v.0.into()
            }
        }

        impl From<&$public_name> for ::x25519_dalek::PublicKey {
            fn from(v: &$public_name) -> Self {
                v.0.into()
            }
        }

        impl From<&$public_name> for ::crypto_box::PublicKey {
            fn from(v: &$public_name) -> Self {
                v.0.into()
            }
        }
    }
}

/// Generates a struct that implements all the fields/methods needed by X25519 private keys.
macro_rules! create_x25519_private_key_type {
    ($(#[$attr:meta])* $private_name:ident, $public_name:ident, $key_prefix:literal) => {
        // SECURITY: private keys are `Copy`-free and zeroize their 32-byte secret on drop.
        // Dropping `Copy` stops the secret being silently bit-copied to scattered stack/heap
        // locations the zeroizer can never reach; `ZeroizeOnDrop` wipes the in-place `[u8; 32]`
        // buffer when the last owner drops. They are intentionally NOT `zerocopy` wire types — a
        // private key is never (de)serialized straight off the wire (only public keys are).
        _create_x25519_base_key_type!(
            $(#[$attr])*
            #[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]
            $private_name, $key_prefix
        );

        // SECURITY: compare private key bytes in constant time to avoid timing side channels.
        impl ::core::cmp::PartialEq for $private_name {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                ::core::convert::Into::<bool>::into(::subtle::ConstantTimeEq::ct_eq(
                    &self.0[..],
                    &other.0[..],
                ))
            }
        }

        // SECURITY: wipe the temporary formatted hex string after serializing a private key,
        // pre-allocating exact capacity so no intermediate unzeroized heap reallocations occur.
        #[cfg(feature = "serde")]
        impl ::serde::Serialize for $private_name {
            fn serialize<S>(&self, serializer: S) -> ::core::result::Result<S::Ok, S::Error> where S: ::serde::Serializer {
                let mut formatted = ::zeroize::Zeroizing::new(
                    ::alloc::string::String::with_capacity($private_name::KEY_LEN_FULL_STR),
                );
                let _ = ::core::fmt::write(&mut *formatted, ::core::format_args!("{self}"));
                serializer.serialize_str(formatted.as_str())
            }
        }

        // SECURITY: private keys must NEVER print their bytes. `Debug` is redacted so a stray
        // `{:?}`/`tracing` of a key (or any struct containing one) cannot leak the secret to logs.
        // The raw bytes remain reachable only via the explicit `to_bytes()`/`Display` paths.
        impl ::core::fmt::Debug for $private_name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                ::core::write!(f, "{}(<redacted>)", ::core::stringify!($private_name))
            }
        }

        impl $private_name {
            /// Generate a new X25519 private key.
            pub fn random() -> Self {
                $private_name(::x25519_dalek::StaticSecret::random().to_bytes())
            }

            /// Calculate the corresponding public key for this private key.
            ///
            /// Takes `&self` (not `self`): deriving the public key must not consume — and thus
            /// drop/zeroize — the private key now that it is not `Copy`. Mirrors Go's
            /// `key.NodePrivate.Public()` pointer receiver.
            pub fn public_key(&self) -> $public_name {
                ::crypto_box::SecretKey::from(self).public_key().to_bytes().into()
            }
        }

        impl From<$private_name> for ::x25519_dalek::StaticSecret {
            fn from(v: $private_name) -> Self {
                v.0.into()
            }
        }

        impl From<&$private_name> for ::x25519_dalek::StaticSecret {
            fn from(v: &$private_name) -> Self {
                v.0.into()
            }
        }

        impl From<$private_name> for ::crypto_box::SecretKey {
            fn from(v: $private_name) -> Self {
                v.0.into()
            }
        }

        impl From<&$private_name> for ::crypto_box::SecretKey {
            fn from(v: &$private_name) -> Self {
                v.0.into()
            }
        }
    }
}

/// Generates the public key, private key, and key pair structs with all the fields/methods needed
/// to work with X25519 keys.
macro_rules! create_x25519_keypair_types {
    ($(#[$public_attr:meta])* $public_name:ident, $public_prefix:literal, $(#[$private_attr:meta])* $private_name:ident, $private_prefix:literal, $(#[$pair_attr:meta])* $keypair_name:ident) => {
        create_x25519_public_key_type! { $(#[$public_attr])* $public_name, $public_prefix }
        create_x25519_private_key_type! { $(#[$private_attr])* $private_name, $public_name, $private_prefix }

        // Derive the public key from a BORROW of the private key. The owned `From<$private_name>`
        // below delegates here. Taking `&self` matters now that the private key is not `Copy`:
        // callers (and the keypair constructors) can derive the public key without consuming —
        // and thus dropping/zeroizing — the private key (mirrors Go's `key.NodePrivate.Public()`
        // pointer receiver). Reading the `[u8; 32]` field through the reference is a copy of those
        // bytes (the array is `Copy`), not a move out of the secret.
        impl From<&$private_name> for $public_name {
            fn from(v: &$private_name) -> Self {
                let private = ::x25519_dalek::StaticSecret::from(v.0);
                let public = ::x25519_dalek::PublicKey::from(&private);
                $public_name(public.to_bytes())
            }
        }

        impl From<$private_name> for $public_name {
            fn from(v: $private_name) -> Self {
                $public_name::from(&v)
            }
        }

        // The keypair holds a secret (the private key), so it is deliberately NOT `Copy` and NOT a
        // `zerocopy` wire type. It needs no explicit `ZeroizeOnDrop`: when the keypair drops, its
        // `private` field — a `ZeroizeOnDrop` type — wipes itself by drop-glue composition. `Debug`
        // is safe to derive because the private field's own `Debug` is redacted.
        $(#[$pair_attr])*
        #[cfg_attr(feature = "serde", derive(::serde::Deserialize, ::serde::Serialize))]
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub struct $keypair_name {
            /// This keypair's public key.
            pub public: $public_name,
            /// This keypair's private key.
            pub private: $private_name,
        }

        impl $keypair_name {
            /// Generate a new X25519 public/private key pair.
            pub fn new() -> Self {
                let private = $private_name::random();
                let public = $public_name::from(&private);
                Self { private, public }
            }
        }

        impl Default for $keypair_name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl From<$private_name> for $keypair_name {
            fn from(private: $private_name) -> Self {
                let public = $public_name::from(&private);
                Self { private, public }
            }
        }
    }
}

pub(crate) use _create_x25519_base_key_type;
pub(crate) use create_x25519_keypair_types;
pub(crate) use create_x25519_private_key_type;
pub(crate) use create_x25519_public_key_type;
