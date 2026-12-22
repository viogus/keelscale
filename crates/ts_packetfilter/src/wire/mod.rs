mod cap_grant;
mod dst_port;
mod filter_rule;
mod ip_proto;
mod ip_range;
mod srcip;

pub use cap_grant::CapGrant;
pub(crate) use cap_grant::CapGrantSeed;
pub use dst_port::DstPort;
pub(crate) use filter_rule::FilterRuleSeed;
pub use filter_rule::{AppRule, FilterRule, NetworkRule};
pub use ip_proto::IpProto;
pub use ip_range::IpRange;
pub use srcip::SrcIp;

/// A set of packet filtering rules that is named by a specific key.
pub type Ruleset<'a> = alloc::vec::Vec<FilterRule<'a>>;

/// A map of named rulesets, typically transmitted in a `MapResponse`.
pub type Map<'a> = alloc::collections::BTreeMap<&'a str, Option<Ruleset<'a>>>;

/// Maximum number of filter rules accepted across one `MapResponse` field.
pub const MAX_WIRE_FILTER_RULES: usize = 32_768;
/// Maximum number of `SrcIPs` entries accepted across one field.
pub const MAX_WIRE_FILTER_SRC_IPS: usize = 262_144;
/// Maximum number of `DstPorts` entries accepted across one field.
pub const MAX_WIRE_FILTER_DST_PORTS: usize = 131_072;
/// Maximum number of `CapGrant` entries accepted across one field.
pub const MAX_WIRE_FILTER_CAP_GRANTS: usize = 32_768;
/// Maximum number of nested entries inside all `CapGrant`s accepted across one field.
pub const MAX_WIRE_FILTER_CAP_ENTRIES: usize = 131_072;

/// Cumulative deserialization budget for a packet-filter wire payload.
///
/// Per-rule limits alone allow a frame with thousands of rules to amplify into an unbounded
/// number of retained allocations. This budget is charged as serde visits each element so an
/// oversized frame aborts before the offending element (and the rest of the frame) is materialized.
#[derive(Debug, Default)]
pub struct WireFilterBudget {
    rules: core::cell::Cell<usize>,
    src_ips: core::cell::Cell<usize>,
    dst_ports: core::cell::Cell<usize>,
    cap_grants: core::cell::Cell<usize>,
    cap_entries: core::cell::Cell<usize>,
}

#[derive(Clone, Copy)]
pub(crate) enum BudgetBucket {
    Rules,
    SrcIps,
    DstPorts,
    CapGrants,
    CapEntries,
    Unbudgeted,
}

impl WireFilterBudget {
    /// Create a fresh, empty budget.
    pub const fn new() -> Self {
        Self {
            rules: core::cell::Cell::new(0),
            src_ips: core::cell::Cell::new(0),
            dst_ports: core::cell::Cell::new(0),
            cap_grants: core::cell::Cell::new(0),
            cap_entries: core::cell::Cell::new(0),
        }
    }

    fn charge(
        counter: &core::cell::Cell<usize>,
        max: usize,
        n: usize,
        kind: &'static str,
    ) -> Result<(), &'static str> {
        let next = counter.get().checked_add(n).ok_or(kind)?;
        if next > max {
            return Err(kind);
        }
        counter.set(next);
        Ok(())
    }

    pub(crate) fn charge_bucket(&self, bucket: BudgetBucket, n: usize) -> Result<(), &'static str> {
        match bucket {
            BudgetBucket::Rules => Self::charge(
                &self.rules,
                MAX_WIRE_FILTER_RULES,
                n,
                "packet filter wire budget exceeded for rules",
            ),
            BudgetBucket::SrcIps => Self::charge(
                &self.src_ips,
                MAX_WIRE_FILTER_SRC_IPS,
                n,
                "packet filter wire budget exceeded for src_ips",
            ),
            BudgetBucket::DstPorts => Self::charge(
                &self.dst_ports,
                MAX_WIRE_FILTER_DST_PORTS,
                n,
                "packet filter wire budget exceeded for dst_ports",
            ),
            BudgetBucket::CapGrants => Self::charge(
                &self.cap_grants,
                MAX_WIRE_FILTER_CAP_GRANTS,
                n,
                "packet filter wire budget exceeded for cap_grants",
            ),
            BudgetBucket::CapEntries => Self::charge(
                &self.cap_entries,
                MAX_WIRE_FILTER_CAP_ENTRIES,
                n,
                "packet filter wire budget exceeded for cap_entries",
            ),
            BudgetBucket::Unbudgeted => Ok(()),
        }
    }

    pub(crate) fn remaining_bucket(&self, bucket: BudgetBucket) -> usize {
        match bucket {
            BudgetBucket::Rules => MAX_WIRE_FILTER_RULES.saturating_sub(self.rules.get()),
            BudgetBucket::SrcIps => MAX_WIRE_FILTER_SRC_IPS.saturating_sub(self.src_ips.get()),
            BudgetBucket::DstPorts => {
                MAX_WIRE_FILTER_DST_PORTS.saturating_sub(self.dst_ports.get())
            }
            BudgetBucket::CapGrants => {
                MAX_WIRE_FILTER_CAP_GRANTS.saturating_sub(self.cap_grants.get())
            }
            BudgetBucket::CapEntries => {
                MAX_WIRE_FILTER_CAP_ENTRIES.saturating_sub(self.cap_entries.get())
            }
            BudgetBucket::Unbudgeted => usize::MAX,
        }
    }

    /// Deserialize an optional ruleset (`null` -> `None`) while charging this budget.
    pub fn ruleset_seed<'a, 'b>(&'b self) -> RulesetSeed<'a, 'b> {
        RulesetSeed {
            budget: self,
            _marker: core::marker::PhantomData,
        }
    }
}

/// Seed for `Option<Ruleset>` that enforces a shared [`WireFilterBudget`].
pub struct RulesetSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: core::marker::PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> serde::de::DeserializeSeed<'de> for RulesetSeed<'a, 'b> {
    type Value = Option<Ruleset<'a>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RulesetSeedVisitor<'a, 'b> {
            budget: &'b WireFilterBudget,
            _marker: core::marker::PhantomData<&'a ()>,
        }

        impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for RulesetSeedVisitor<'a, 'b> {
            type Value = Option<Ruleset<'a>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of filter rules")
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

            fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let budget = self.budget;
                let cap_limit =
                    MAX_WIRE_FILTER_RULES.min(budget.remaining_bucket(BudgetBucket::Rules));
                let rules =
                    deserialize_seq_with_seed(seq, MAX_WIRE_FILTER_RULES, cap_limit, || {
                        FilterRuleSeed::new(budget)
                    })?;
                Ok(Some(rules))
            }
        }

        deserializer.deserialize_option(RulesetSeedVisitor {
            budget: self.budget,
            _marker: core::marker::PhantomData,
        })
    }
}

pub(crate) struct BudgetedItemSeed<'b, T> {
    budget: &'b WireFilterBudget,
    bucket: BudgetBucket,
    _marker: core::marker::PhantomData<T>,
}

impl<'b, T> BudgetedItemSeed<'b, T> {
    pub(crate) fn new(budget: &'b WireFilterBudget, bucket: BudgetBucket) -> Self {
        Self {
            budget,
            bucket,
            _marker: core::marker::PhantomData,
        }
    }
}

impl<'de, 'b, T> serde::de::DeserializeSeed<'de> for BudgetedItemSeed<'b, T>
where
    T: serde::Deserialize<'de>,
{
    type Value = T;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.budget
            .charge_bucket(self.bucket, 1)
            .map_err(serde::de::Error::custom)?;
        T::deserialize(deserializer)
    }
}

pub(crate) fn deserialize_seq_with_seed<'de, A, S>(
    mut seq: A,
    limit: usize,
    cap_limit: usize,
    make_seed: impl Fn() -> S,
) -> Result<alloc::vec::Vec<S::Value>, A::Error>
where
    A: serde::de::SeqAccess<'de>,
    S: serde::de::DeserializeSeed<'de>,
{
    let mut out = alloc::vec::Vec::with_capacity(
        seq.size_hint()
            .unwrap_or(0)
            .min(limit)
            .min(cap_limit)
            .min(64),
    );
    while let Some(item) = seq.next_element_seed(make_seed())? {
        if out.len() >= limit {
            return Err(serde::de::Error::custom(
                "packet filter sequence exceeds maximum permitted length",
            ));
        }
        push_bounded(&mut out, item, limit);
    }
    Ok(out)
}

fn push_bounded<T>(out: &mut alloc::vec::Vec<T>, item: T, limit: usize) {
    if out.len() == out.capacity() {
        let remaining = limit.saturating_sub(out.len());
        if remaining > 0 {
            let grow = out.capacity().max(1).min(remaining);
            out.reserve_exact(grow);
        }
    }
    out.push(item);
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

pub(crate) fn bounded_filter_dst_ports<'de, D, T>(d: D) -> Result<alloc::vec::Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_vec_null_to_default::<D, T, MAX_FILTER_DST_PORTS>(d)
}

pub(crate) fn bounded_filter_cap_grants<'de, D, T>(d: D) -> Result<alloc::vec::Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    bounded_vec_null_to_default::<D, T, MAX_FILTER_CAP_GRANTS>(d)
}
