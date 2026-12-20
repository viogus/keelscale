mod cap_grant;
mod dst_port;
mod filter_rule;
mod ip_proto;
mod ip_range;
mod srcip;

pub use cap_grant::CapGrant;
pub use dst_port::DstPort;
pub use filter_rule::{AppRule, FilterRule, NetworkRule};
pub use ip_proto::IpProto;
pub use ip_range::IpRange;
pub use srcip::SrcIp;

/// A set of packet filtering rules that is named by a specific key.
pub type Ruleset<'a> = alloc::vec::Vec<FilterRule<'a>>;

/// A map of named rulesets, typically transmitted in a `MapResponse`.
pub type Map<'a> = alloc::collections::BTreeMap<&'a str, Option<Ruleset<'a>>>;

/// Deserialize a field as `T`, treating a wire `null` as `T::default()`.
///
/// Go marshals empty slices/maps as JSON `null` (not `[]`/`{}`) for `omitempty`-tagged fields, so a
/// control plane (notably an IPv6-off Headscale) sends `null` for `SrcIPs`/`Dsts` — fields modeled
/// here as required sequences. A plain `#[serde(default)]` covers an *omitted* field but NOT an
/// explicit `null`. This mirrors `ts_control_serde::util::null_to_default`, duplicated locally so
/// this crate keeps its minimal dependency set (no `ts_control_serde` / `serde_with`).
pub(crate) fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    use serde::Deserialize as _;
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub(crate) const MAX_FILTER_SRC_IPS: usize = 4_096;
pub(crate) const MAX_FILTER_IP_PROTOS: usize = 256;
pub(crate) const MAX_FILTER_DST_PORTS: usize = 4_096;
pub(crate) const MAX_FILTER_CAP_GRANTS: usize = 1_024;
pub(crate) const MAX_CAP_GRANT_DSTS: usize = 4_096;
pub(crate) const MAX_CAP_GRANT_CAPS: usize = 256;
pub(crate) const MAX_CAP_GRANT_VALUES: usize = 256;

fn bounded_vec_null_to_default<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> Result<alloc::vec::Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct BoundedVecVisitor<T, const MAX: usize>(core::marker::PhantomData<T>);

    impl<'de, T, const MAX: usize> serde::de::Visitor<'de> for BoundedVecVisitor<T, MAX>
    where
        T: serde::Deserialize<'de>,
    {
        type Value = alloc::vec::Vec<T>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded sequence")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(alloc::vec::Vec::new())
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(alloc::vec::Vec::new())
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_seq(self)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut out =
                alloc::vec::Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX).min(64));
            while let Some(item) = seq.next_element::<T>()? {
                if out.len() >= MAX {
                    return Err(serde::de::Error::custom(
                        "packet filter sequence exceeds maximum permitted length",
                    ));
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_option(BoundedVecVisitor::<T, MAX>(core::marker::PhantomData))
}

fn bounded_opt_vec<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> Result<Option<alloc::vec::Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct OptBoundedVecVisitor<T, const MAX: usize>(core::marker::PhantomData<T>);

    impl<'de, T, const MAX: usize> serde::de::Visitor<'de> for OptBoundedVecVisitor<T, MAX>
    where
        T: serde::Deserialize<'de>,
    {
        type Value = Option<alloc::vec::Vec<T>>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded sequence")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_seq(self)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut out =
                alloc::vec::Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX).min(64));
            while let Some(item) = seq.next_element::<T>()? {
                if out.len() >= MAX {
                    return Err(serde::de::Error::custom(
                        "packet filter sequence exceeds maximum permitted length",
                    ));
                }
                out.push(item);
            }
            Ok(Some(out))
        }
    }

    deserializer.deserialize_option(OptBoundedVecVisitor::<T, MAX>(core::marker::PhantomData))
}

pub(crate) fn bounded_filter_src_ips<'de, D, T>(d: D) -> Result<alloc::vec::Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_vec_null_to_default::<D, T, MAX_FILTER_SRC_IPS>(d)
}

pub(crate) fn bounded_filter_opt_protos<'de, D, T>(
    d: D,
) -> Result<Option<alloc::vec::Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_opt_vec::<D, T, MAX_FILTER_IP_PROTOS>(d)
}

pub(crate) fn bounded_filter_opt_dst_ports<'de, D, T>(
    d: D,
) -> Result<Option<alloc::vec::Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_opt_vec::<D, T, MAX_FILTER_DST_PORTS>(d)
}

pub(crate) fn bounded_filter_opt_cap_grants<'de, D, T>(
    d: D,
) -> Result<Option<alloc::vec::Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_opt_vec::<D, T, MAX_FILTER_CAP_GRANTS>(d)
}

pub(crate) fn bounded_cap_grant_dsts<'de, D, T>(d: D) -> Result<alloc::vec::Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_vec_null_to_default::<D, T, MAX_CAP_GRANT_DSTS>(d)
}

pub(crate) fn bounded_cap_grant_caps<'de, D, T>(d: D) -> Result<alloc::vec::Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_vec_null_to_default::<D, T, MAX_CAP_GRANT_CAPS>(d)
}

pub(crate) fn bounded_cap_map_null_to_default<'a, 'de: 'a, D, K>(
    deserializer: D,
) -> Result<
    alloc::collections::BTreeMap<K, Option<alloc::vec::Vec<&'a serde_json::value::RawValue>>>,
    D::Error,
>
where
    D: serde::Deserializer<'de>,
    K: serde::Deserialize<'de> + Ord,
{
    struct OptRawVec<'a>(Option<alloc::vec::Vec<&'a serde_json::value::RawValue>>);

    impl<'de: 'a, 'a> serde::Deserialize<'de> for OptRawVec<'a> {
        fn deserialize<D2>(d: D2) -> Result<Self, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            bounded_opt_vec::<D2, &'a serde_json::value::RawValue, MAX_CAP_GRANT_VALUES>(d)
                .map(OptRawVec)
        }
    }

    struct CapMapVisitor<'a, K>(core::marker::PhantomData<(&'a (), K)>);

    impl<'de: 'a, 'a, K> serde::de::Visitor<'de> for CapMapVisitor<'a, K>
    where
        K: serde::Deserialize<'de> + Ord,
    {
        type Value = alloc::collections::BTreeMap<
            K,
            Option<alloc::vec::Vec<&'a serde_json::value::RawValue>>,
        >;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("null or a bounded capability map")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(alloc::collections::BTreeMap::new())
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(alloc::collections::BTreeMap::new())
        }

        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_map(self)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut out = alloc::collections::BTreeMap::new();
            let mut visited = 0usize;
            while let Some((k, OptRawVec(v))) = map.next_entry::<K, OptRawVec<'a>>()? {
                visited += 1;
                if visited > MAX_CAP_GRANT_CAPS {
                    return Err(serde::de::Error::custom(
                        "CapMap exceeds maximum permitted entry count",
                    ));
                }
                out.insert(k, v);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_option(CapMapVisitor::<'a, K>(core::marker::PhantomData))
}
