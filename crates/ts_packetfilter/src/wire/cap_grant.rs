use alloc::{collections::BTreeMap, vec::Vec};
use core::marker::PhantomData;

use ipnet::IpNet;
use serde::Deserializer;
use serde::de::DeserializeSeed;
use ts_capability::peer::Name;

use crate::wire::{
    BudgetBucket, BudgetedItemSeed, MAX_CAP_GRANT_CAPS, MAX_CAP_GRANT_DSTS, MAX_CAP_GRANT_VALUES,
    WireFilterBudget, deserialize_seq_with_seed,
};

/// Grants application capabilities for a set of destination IP prefixes in a
/// [`FilterRule`][crate::wire::FilterRule].
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CapGrant<'a> {
    /// The destination prefixes that this grant matches.
    pub dsts: Vec<IpNet>,

    /// The capabilities granted to traffic originating from
    /// [`ApplicationRule::src_ips`][crate::wire::AppRule::src_ips] and destined
    /// for [`dsts`][CapGrant::dsts].
    #[serde(borrow, rename = "CapMap", serialize_with = "cap_map::serialize")]
    pub peer_caps: ts_capability::peer::Map<'a>,
}

pub(crate) struct CapGrantSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'a, 'b> CapGrantSeed<'a, 'b> {
    pub(crate) fn new(budget: &'b WireFilterBudget) -> Self {
        Self {
            budget,
            _marker: PhantomData,
        }
    }
}

impl<'de: 'a, 'a, 'b> serde::de::DeserializeSeed<'de> for CapGrantSeed<'a, 'b> {
    type Value = CapGrant<'a>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.budget
            .charge_bucket(BudgetBucket::CapGrants, 1)
            .map_err(serde::de::Error::custom)?;
        deserializer.deserialize_map(CapGrantMapVisitor {
            budget: self.budget,
            _marker: PhantomData,
        })
    }
}

impl<'a, 'de: 'a> serde::Deserialize<'de> for CapGrant<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let budget = WireFilterBudget::new();
        CapGrantSeed::new(&budget).deserialize(deserializer)
    }
}

enum CapGrantField {
    Dsts,
    Caps,
    CapMap,
    Ignore,
}

impl<'de> serde::Deserialize<'de> for CapGrantField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CapGrantFieldVisitor;

        impl serde::de::Visitor<'_> for CapGrantFieldVisitor {
            type Value = CapGrantField;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a capability grant field name")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(match value {
                    "Dsts" => CapGrantField::Dsts,
                    "Caps" => CapGrantField::Caps,
                    "CapMap" => CapGrantField::CapMap,
                    _ => CapGrantField::Ignore,
                })
            }
        }

        deserializer.deserialize_identifier(CapGrantFieldVisitor)
    }
}

struct CapGrantMapVisitor<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for CapGrantMapVisitor<'a, 'b> {
    type Value = CapGrant<'a>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a capability grant map")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut dsts: Option<Vec<IpNet>> = None;
        let mut caps: Option<Vec<Name<'a>>> = None;
        let mut cap_map: Option<BTreeMap<Name<'a>, Option<Vec<&'a serde_json::value::RawValue>>>> =
            None;

        while let Some(field) = map.next_key::<CapGrantField>()? {
            match field {
                CapGrantField::Dsts => {
                    if dsts.is_some() {
                        return Err(serde::de::Error::custom("duplicate field `Dsts`"));
                    }
                    dsts = Some(map.next_value_seed(CapGrantDstsSeed {
                        budget: self.budget,
                    })?);
                }
                CapGrantField::Caps => {
                    if caps.is_some() {
                        return Err(serde::de::Error::custom("duplicate field `Caps`"));
                    }
                    caps = Some(map.next_value_seed(CapGrantCapsSeed {
                        budget: self.budget,
                        _marker: PhantomData,
                    })?);
                }
                CapGrantField::CapMap => {
                    if cap_map.is_some() {
                        return Err(serde::de::Error::custom("duplicate field `CapMap`"));
                    }
                    cap_map = Some(map.next_value_seed(CapMapSeed {
                        budget: self.budget,
                        _marker: PhantomData,
                    })?);
                }
                CapGrantField::Ignore => {
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }

        // Seed bare legacy `Caps` first so richer `CapMap` entries with the same capability name
        // overwrite the empty argument list rather than being clobbered (`[M-25]`).
        let peer_caps = caps
            .unwrap_or_default()
            .into_iter()
            .map(|cap| (cap, Vec::new()))
            .chain(cap_map.unwrap_or_default().into_iter().map(|(cap, val)| {
                (
                    cap,
                    val.unwrap_or_default()
                        .into_iter()
                        .map(|x| x.get())
                        .collect(),
                )
            }))
            .collect::<BTreeMap<_, _>>();

        Ok(CapGrant {
            dsts: dsts.unwrap_or_default(),
            peer_caps,
        })
    }
}

struct CapGrantDstsSeed<'b> {
    budget: &'b WireFilterBudget,
}

impl<'de, 'b> DeserializeSeed<'de> for CapGrantDstsSeed<'b> {
    type Value = Vec<IpNet>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DstsVisitor<'b> {
            budget: &'b WireFilterBudget,
        }

        impl<'de, 'b> serde::de::Visitor<'de> for DstsVisitor<'b> {
            type Value = Vec<IpNet>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of destination prefixes")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                d.deserialize_seq(self)
            }

            fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let budget = self.budget;
                let cap_limit =
                    MAX_CAP_GRANT_DSTS.min(budget.remaining_bucket(BudgetBucket::CapEntries));
                deserialize_seq_with_seed(
                    seq,
                    MAX_CAP_GRANT_DSTS,
                    cap_limit,
                    budget,
                    BudgetBucket::CapEntries,
                    || BudgetedItemSeed::new(budget, BudgetBucket::CapEntries),
                )
            }
        }

        deserializer.deserialize_option(DstsVisitor {
            budget: self.budget,
        })
    }
}

struct CapGrantCapsSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> DeserializeSeed<'de> for CapGrantCapsSeed<'a, 'b> {
    type Value = Vec<Name<'a>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CapsVisitor<'a, 'b> {
            budget: &'b WireFilterBudget,
            _marker: PhantomData<&'a ()>,
        }

        impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for CapsVisitor<'a, 'b> {
            type Value = Vec<Name<'a>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of capability names")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                d.deserialize_seq(self)
            }

            fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let budget = self.budget;
                let cap_limit =
                    MAX_CAP_GRANT_CAPS.min(budget.remaining_bucket(BudgetBucket::CapEntries));
                deserialize_seq_with_seed(
                    seq,
                    MAX_CAP_GRANT_CAPS,
                    cap_limit,
                    budget,
                    BudgetBucket::CapEntries,
                    || BudgetedItemSeed::<Name<'a>>::new(budget, BudgetBucket::CapEntries),
                )
            }
        }

        deserializer.deserialize_option(CapsVisitor {
            budget: self.budget,
            _marker: PhantomData,
        })
    }
}

struct CapMapSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> DeserializeSeed<'de> for CapMapSeed<'a, 'b> {
    type Value = BTreeMap<Name<'a>, Option<Vec<&'a serde_json::value::RawValue>>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CapMapVisitor<'a, 'b> {
            budget: &'b WireFilterBudget,
            _marker: PhantomData<&'a ()>,
        }

        impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for CapMapVisitor<'a, 'b> {
            type Value = BTreeMap<Name<'a>, Option<Vec<&'a serde_json::value::RawValue>>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded capability map")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(BTreeMap::new())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(BTreeMap::new())
            }

            fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                d.deserialize_map(self)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let budget = self.budget;
                let mut out = BTreeMap::new();
                let mut visited = 0usize;
                while let Some(k) = map.next_key_seed(BudgetedItemSeed::<Name<'a>>::new(
                    budget,
                    BudgetBucket::CapEntries,
                ))? {
                    visited += 1;
                    if visited > MAX_CAP_GRANT_CAPS {
                        return Err(serde::de::Error::custom(
                            "CapMap exceeds maximum permitted entry count",
                        ));
                    }
                    let v = map.next_value_seed(CapMapValueSeed {
                        budget,
                        _marker: PhantomData,
                    })?;
                    out.insert(k, v);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_option(CapMapVisitor {
            budget: self.budget,
            _marker: PhantomData,
        })
    }
}

struct CapMapValueSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> DeserializeSeed<'de> for CapMapValueSeed<'a, 'b> {
    type Value = Option<Vec<&'a serde_json::value::RawValue>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CapMapValueVisitor<'a, 'b> {
            budget: &'b WireFilterBudget,
            _marker: PhantomData<&'a ()>,
        }

        impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for CapMapValueVisitor<'a, 'b> {
            type Value = Option<Vec<&'a serde_json::value::RawValue>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of capability values")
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
                d.deserialize_seq(self)
            }

            fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let budget = self.budget;
                let cap_limit =
                    MAX_CAP_GRANT_VALUES.min(budget.remaining_bucket(BudgetBucket::CapEntries));
                let values = deserialize_seq_with_seed(
                    seq,
                    MAX_CAP_GRANT_VALUES,
                    cap_limit,
                    budget,
                    BudgetBucket::CapEntries,
                    || {
                        BudgetedItemSeed::<&'a serde_json::value::RawValue>::new(
                            budget,
                            BudgetBucket::CapEntries,
                        )
                    },
                )?;
                Ok(Some(values))
            }
        }

        deserializer.deserialize_option(CapMapValueVisitor {
            budget: self.budget,
            _marker: PhantomData,
        })
    }
}

mod cap_map {
    use serde::ser::{Error, SerializeMap, SerializeSeq};

    pub fn serialize<S>(
        cap_map: &ts_capability::peer::Map,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        struct SeqRawJsonSer<'a, 's>(&'a [&'s str]);

        impl<'a, 's> serde::Serialize for SeqRawJsonSer<'a, 's> {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                let mut ser = serializer.serialize_seq(Some(self.0.len()))?;

                for &s in self.0 {
                    let value = serde_json::from_str::<&serde_json::value::RawValue>(s)
                        .map_err(S::Error::custom)?;

                    ser.serialize_element(value)?;
                }

                ser.end()
            }
        }

        let mut mapser = serializer.serialize_map(Some(cap_map.len()))?;
        for (k, v) in cap_map {
            mapser.serialize_entry(k, &SeqRawJsonSer(v))?;
        }

        mapser.end()
    }
}

#[cfg(test)]
mod test {
    use alloc::collections::BTreeMap;

    use super::*;

    const TEST_CAP_MAP: &str = r#"
    {
        "Dsts": [],
        "CapMap": {
            "a": null, 
            "b": ["some value", null, 12, 1234.5678, false, {}, []]
        }
    }
    "#;

    const TEST_CAPS: &str = r#"
    {
        "Dsts": [],
        "Caps": ["c", "d"]
    }
    "#;

    const TEST_BOTH: &str = r#"
    {
        "Dsts": [],
        "CapMap": {
            "a": null,
            "b": ["some value"]
        },
        "Caps": ["c", "d"]
    }
    "#;

    fn assert_deserialize(
        test_str: &str,
        caps: impl IntoIterator<Item = (&'static str, &'static [&'static str])>,
    ) {
        let grant = serde_json::from_str::<CapGrant>(test_str).unwrap();

        let expected_peercaps = caps
            .into_iter()
            .map(|(k, v)| (Name::from(k), v.to_vec()))
            .collect::<BTreeMap<_, _>>();

        assert_eq!(
            CapGrant {
                dsts: alloc::vec![],
                peer_caps: expected_peercaps,
            },
            grant
        );
    }

    #[test]
    fn deserialize_cap_map() {
        assert_deserialize(
            TEST_CAP_MAP,
            [
                ("a", &[][..]),
                (
                    "b",
                    &[
                        "\"some value\"",
                        "null",
                        "12",
                        "1234.5678",
                        "false",
                        "{}",
                        "[]",
                    ][..],
                ),
            ],
        );
    }

    #[test]
    fn deserialize_caps() {
        assert_deserialize(TEST_CAPS, [("c", &[][..]), ("d", &[][..])]);
    }

    #[test]
    fn deserialize_caps_and_cap_map() {
        assert_deserialize(
            TEST_BOTH,
            [
                ("a", &[][..]),
                ("b", &["\"some value\""][..]),
                ("c", &[][..]),
                ("d", &[][..]),
            ],
        );
    }

    #[test]
    fn m25_cap_map_wins_over_duplicate_bare_caps_and_empty_filter_rule_decodes() {
        let overlap = r#"{
            "Dsts": ["100.64.0.1/32"],
            "Caps": ["example.com/cap/relay"],
            "CapMap": { "example.com/cap/relay": [{"ports": [443]}] }
        }"#;
        let grant = serde_json::from_str::<CapGrant>(overlap).unwrap();
        assert_eq!(
            grant.peer_caps[&Name::from("example.com/cap/relay")],
            alloc::vec!["{\"ports\": [443]}"]
        );

        let empty_rule = r#"{"SrcIPs": ["*"]}"#;
        let parsed = serde_json::from_str::<crate::wire::FilterRule>(empty_rule).unwrap();
        assert!(matches!(parsed, crate::wire::FilterRule::Network(r) if r.dst_ports.is_empty()));
    }
}
