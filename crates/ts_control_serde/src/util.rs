//! Serde helpers for control types.

use alloc::{borrow::Cow, string::ToString, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Deserializer,
    de::{
        DeserializeOwned,
        value::{BytesDeserializer, SeqDeserializer, StrDeserializer},
    },
};

/// Deserialize from a string field containing base64 by first decoding the base64, then
/// invoking a [`BytesDeserializer`] to produce a `T`.
pub fn deserialize_base64_string<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let Some(str) = Option::<Cow<'de, str>>::deserialize(deserializer)? else {
        return Ok(None);
    };

    if str.is_empty() {
        Ok(None)
    } else {
        let bytes = STANDARD
            .decode(str.as_bytes())
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        Ok(Some(T::deserialize(BytesDeserializer::new(&bytes))?))
    }
}

/// Deserialize a comma-delimited string field as `Vec<T>`.
pub fn deserialize_string_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let Some(str) = Option::<Cow<'de, str>>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    if str.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(Vec::<T>::deserialize(SeqDeserializer::new(str.split(',')))?)
    }
}

/// Deserialize a string field as `Option<T>` by treating `null` or the empty string as `None`.
pub fn deserialize_string_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let Some(str) = Option::<Cow<'de, str>>::deserialize(deserializer)? else {
        return Ok(None);
    };
    if str.is_empty() {
        Ok(None)
    } else {
        Ok(Some(T::deserialize(StrDeserializer::new(&str))?))
    }
}

/// Deserialize a Go `tka.MarshaledSignature` (`[]byte`) accepting `null`, base64-encoded JSON
/// strings (Go `encoding/json` default for `[]byte`), or raw JSON byte arrays (`[H-15]`).
pub fn deserialize_marshaled_signature<'de, D>(deserializer: D) -> Result<Cow<'de, [u8]>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(deserialize_opt_marshaled_signature(deserializer)?.unwrap_or(Cow::Borrowed(&[])))
}

/// Optional counterpart to [`deserialize_marshaled_signature`] for `PeerChange.KeySignature`.
pub fn deserialize_opt_marshaled_signature<'de, D>(
    deserializer: D,
) -> Result<Option<Cow<'de, [u8]>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct SigVisitor;

    impl<'de> serde::de::Visitor<'de> for SigVisitor {
        type Value = Option<Cow<'de, [u8]>>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null, a base64 signature string, or a byte array")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            d.deserialize_any(self)
        }

        fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E> {
            Ok(Some(Cow::Borrowed(v)))
        }

        fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E> {
            Ok(Some(Cow::Owned(v.to_vec())))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v.is_empty() {
                return Ok(Some(Cow::Borrowed(&[])));
            }
            STANDARD
                .decode(v.as_bytes())
                .map(|b| Some(Cow::Owned(b)))
                .map_err(|e| E::custom(e.to_string()))
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(Some(Cow::Owned(out)))
        }
    }

    deserializer.deserialize_option(SigVisitor)
}

/// Produce a deserializer for an optional value of type `$value`. The deserializer for the
/// `$repr` type is run first, then the `$filter_map` fn is used to produce an optional
/// value for the inner `$value` type.
///
/// Intended to be used with types where some range of values is used to indicate
/// optionality, e.g. the empty string, zero, negative numbers, or an explicit sentinel.
///
/// # Examples
///
/// ```rust
/// # use ts_control_serde::mk_option_deserializer;
///
/// mk_option_deserializer!(usize_gt_2, usize, Inner, |val| (val > 2).then_some(Inner(val)));
///
/// #[derive(serde::Deserialize)]
/// struct MyStruct {
///     #[serde(deserialize_with = "usize_gt_2")]
///     value: Option<Inner>
/// }
///
/// #[derive(Debug, PartialEq, serde::Deserialize)]
/// struct Inner(usize);
///
/// let deserialized = serde_json::from_str::<MyStruct>(r#"{"value": 1}"#).unwrap();
/// assert_eq!(deserialized.value, None);
///
/// let deserialized = serde_json::from_str::<MyStruct>(r#"{"value": 4}"#).unwrap();
/// assert_eq!(deserialized.value, Some(Inner(4)));
/// ```
#[macro_export]
macro_rules! mk_option_deserializer {
    ($(#[$meta:meta])* $vis:vis $name:ident, $repr:ty, $value:ty, $filter_map:expr) => {
        $(#[$meta])*
        $vis fn $name<'de, D>(d: D) -> core::result::Result<core::option::Option<$value>, D::Error>
        where
            D: ::serde::Deserializer<'de>,
        {
            use ::serde::Deserialize;

            let v = <$repr>::deserialize(d)?;
            Ok($filter_map(v))
        }
    }
}

crate::mk_option_deserializer!(
    /// Deserialize a derp region id into an optional
    /// [`DerpRegionId`][crate::DerpRegionId]. Zero values are treated as `None`.
    pub derp_region_id, u32, crate::DerpRegionId, |id| {
    core::num::NonZeroU32::new(id).map(crate::DerpRegionId::from)
});

crate::mk_option_deserializer!(
    /// Deserialize a `PeerChange.Cap` capability version into an optional
    /// [`CapabilityVersion`][ts_capability::CapabilityVersion]. A zero value is treated as
    /// `None` ("no change"), mirroring Go's `if pc.Cap != 0` guard in
    /// `control/controlclient/map.go` — without this, a wire `"Cap":0` would deserialize to
    /// `Some(CapabilityVersion(0))` and clobber the peer's real capability version. Reusing
    /// [`CapabilityVersion::new`][ts_capability::CapabilityVersion::new] also folds the other
    /// undefined versions (1, 2, 35) to `None`, which `new` already rejects.
    pub cap_version, u16, ts_capability::CapabilityVersion, |v| {
    ts_capability::CapabilityVersion::new(v)
});

/// Report whether the value is the default for its type.
///
/// Avoid using this function to check large types, as it must actually construct the empty
/// value to perform the check.
pub fn is_default<T>(t: &T) -> bool
where
    T: Default + PartialEq,
{
    t == &T::default()
}

/// Deserialize a field as `T`, treating a wire `null` as `T::default()`.
///
/// Go marshals empty slices/maps as JSON `null` (not `[]`/`{}`) for `omitempty`-tagged fields, and
/// control planes vary in whether they send `null`, `[]`, or omit the field entirely. A plain
/// `#[serde(default)]` covers an *omitted* field but NOT an explicit `null` — serde still tries to
/// deserialize `null` as a sequence/map and fails (`invalid type: null, expected a sequence`). This
/// helper deserializes through `Option<T>` (so `null` → `None`) and unwraps to the default,
/// accepting `null`, the empty container, or a populated one interchangeably.
///
/// Generic over `Deserialize<'de>` (not `DeserializeOwned`) so it works for borrow-bound fields
/// (e.g. `Vec<NodeCap<'a>>`, `ts_capability::node::Map<'a>`) as well as owned ones. Pair with
/// `#[serde(default, deserialize_with = "crate::util::null_to_default")]` so an omitted field also
/// defaults.
pub fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
