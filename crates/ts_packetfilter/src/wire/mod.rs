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
pub use ip_range::{IpRange, WireParseError};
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
/// Maximum number of `IpProtos` entries accepted across one field.
pub const MAX_WIRE_FILTER_IP_PROTOS: usize = 131_072;
/// Maximum number of `CapGrant` entries accepted across one field.
///
/// Aligned with `MAX_RETAINED_CAP_GRANTS` (16 384): a larger wire limit only lets a
/// 4x-amplified `CapGrant` map reach the control plane before the retained-side budget
/// rejects it.
pub const MAX_WIRE_FILTER_CAP_GRANTS: usize = 16_384;
/// Maximum number of nested entries inside all `CapGrant`s accepted across one field.
pub const MAX_WIRE_FILTER_CAP_ENTRIES: usize = 131_072;

/// Cumulative deserialization budget for a packet-filter wire payload.
///
/// Per-rule limits alone allow a frame with thousands of rules to amplify into an unbounded
/// number of retained allocations. This budget is charged as serde visits each element so an
/// oversized frame aborts before the offending element (and the rest of the frame) is materialized.
///
/// The counters are atomic so one budget can be shared by every bounded collection inside a
/// single `MapResponse` (the two `PacketFilter`/`PacketFilters` fields must not stack separate
/// budgets). The ambient instance is armed while such a response is being deserialized; outside
/// an armed scope every field falls back to its own local budget.
#[derive(Debug, Default)]
pub struct WireFilterBudget {
    rules: core::sync::atomic::AtomicUsize,
    src_ips: core::sync::atomic::AtomicUsize,
    dst_ports: core::sync::atomic::AtomicUsize,
    ip_protos: core::sync::atomic::AtomicUsize,
    cap_grants: core::sync::atomic::AtomicUsize,
    cap_entries: core::sync::atomic::AtomicUsize,
    overflow: core::sync::atomic::AtomicBool,
}

#[derive(Clone, Copy)]
pub(crate) enum BudgetBucket {
    Rules,
    SrcIps,
    DstPorts,
    IpProtos,
    CapGrants,
    CapEntries,
}

/// Ambient budget armed while a `MapResponse` is being deserialized.
///
/// Arming is blocking: a concurrent parse spins until the active scope drops, so every parse is
/// budgeted and the ambient overflow flag always belongs to the parse that set it. Map decodes are
/// single-flight in practice; the spin exists to keep the guarantee under test parallelism.
static AMBIENT_BUDGET: WireFilterBudget = WireFilterBudget::new();
static AMBIENT_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// RAII guard arming the ambient [`WireFilterBudget`] for one `MapResponse` deserialization.
pub struct WireFilterBudgetScope {
    armed: bool,
}

impl Drop for WireFilterBudgetScope {
    fn drop(&mut self) {
        if self.armed {
            AMBIENT_ARMED.store(false, core::sync::atomic::Ordering::Release);
        }
    }
}

/// Arm the ambient budget with fresh counters; returns a guard that disarms on drop.
///
/// If another scope is already active, this waits for it (spinning) — every parse gets a fresh,
/// armed budget; a parse that reported the ambient overflow flag is the one that exceeded it.
pub fn begin_wire_filter_budget_scope() -> WireFilterBudgetScope {
    while AMBIENT_ARMED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        core::hint::spin_loop();
    }
    AMBIENT_BUDGET.reset();
    WireFilterBudgetScope { armed: true }
}

/// The ambient budget when a scope is armed.
pub fn ambient_wire_filter_budget() -> Option<&'static WireFilterBudget> {
    AMBIENT_ARMED
        .load(core::sync::atomic::Ordering::Acquire)
        .then_some(&AMBIENT_BUDGET)
}

/// Whether the most recent ambient parse exceeded its packet-filter wire budget.
pub fn ambient_wire_filter_overflow() -> bool {
    AMBIENT_BUDGET.overflow_message().is_some()
}

/// Whether a deserialization error message was produced by a packet-filter wire budget
/// rejection. Unlike [`ambient_wire_filter_overflow`], this is deterministic: every budget
/// rejection aborts the parse with one of these messages, so callers can classify the error
/// without racing another parse that resets the ambient flag.
pub fn is_wire_filter_budget_overflow_error(msg: &str) -> bool {
    msg.contains("packet filter wire budget exceeded")
}

impl WireFilterBudget {
    /// Create a fresh, empty budget.
    pub const fn new() -> Self {
        Self {
            rules: core::sync::atomic::AtomicUsize::new(0),
            src_ips: core::sync::atomic::AtomicUsize::new(0),
            dst_ports: core::sync::atomic::AtomicUsize::new(0),
            ip_protos: core::sync::atomic::AtomicUsize::new(0),
            cap_grants: core::sync::atomic::AtomicUsize::new(0),
            cap_entries: core::sync::atomic::AtomicUsize::new(0),
            overflow: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Reset every counter, e.g. before reusing this budget for a new payload.
    pub fn reset(&self) {
        self.rules.store(0, core::sync::atomic::Ordering::Relaxed);
        self.src_ips.store(0, core::sync::atomic::Ordering::Relaxed);
        self.dst_ports
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.ip_protos
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.cap_grants
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.cap_entries
            .store(0, core::sync::atomic::Ordering::Relaxed);
        self.overflow
            .store(false, core::sync::atomic::Ordering::Relaxed);
    }

    fn charge(
        counter: &core::sync::atomic::AtomicUsize,
        max: usize,
        n: usize,
        kind: &'static str,
    ) -> Result<(), &'static str> {
        counter
            .try_update(
                core::sync::atomic::Ordering::Relaxed,
                core::sync::atomic::Ordering::Relaxed,
                |cur| cur.checked_add(n).filter(|next| *next <= max),
            )
            .map(|_| ())
            .map_err(|_| kind)
    }

    pub(crate) fn bucket_kind(&self, bucket: BudgetBucket) -> &'static str {
        let _ = self;
        match bucket {
            BudgetBucket::Rules => "packet filter wire budget exceeded for rules",
            BudgetBucket::SrcIps => "packet filter wire budget exceeded for src_ips",
            BudgetBucket::DstPorts => "packet filter wire budget exceeded for dst_ports",
            BudgetBucket::IpProtos => "packet filter wire budget exceeded for ip_protos",
            BudgetBucket::CapGrants => "packet filter wire budget exceeded for cap_grants",
            BudgetBucket::CapEntries => "packet filter wire budget exceeded for cap_entries",
        }
    }

    pub(crate) fn charge_bucket(&self, bucket: BudgetBucket, n: usize) -> Result<(), &'static str> {
        let (counter, max) = match bucket {
            BudgetBucket::Rules => (&self.rules, MAX_WIRE_FILTER_RULES),
            BudgetBucket::SrcIps => (&self.src_ips, MAX_WIRE_FILTER_SRC_IPS),
            BudgetBucket::DstPorts => (&self.dst_ports, MAX_WIRE_FILTER_DST_PORTS),
            BudgetBucket::IpProtos => (&self.ip_protos, MAX_WIRE_FILTER_IP_PROTOS),
            BudgetBucket::CapGrants => (&self.cap_grants, MAX_WIRE_FILTER_CAP_GRANTS),
            BudgetBucket::CapEntries => (&self.cap_entries, MAX_WIRE_FILTER_CAP_ENTRIES),
        };
        let kind = self.bucket_kind(bucket);
        match Self::charge(counter, max, n, kind) {
            Ok(()) => Ok(()),
            Err(k) => {
                self.overflow
                    .store(true, core::sync::atomic::Ordering::Relaxed);
                Err(k)
            }
        }
    }

    /// Human-readable overflow indicator, set once a charge fails or a sequence probe
    /// exhausts the remaining budget.
    pub fn overflow_message(&self) -> Option<&'static str> {
        self.overflow
            .load(core::sync::atomic::Ordering::Relaxed)
            .then_some("packet filter wire budget exceeded")
    }

    pub(crate) fn mark_overflow(&self) {
        self.overflow
            .store(true, core::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn remaining_bucket(&self, bucket: BudgetBucket) -> usize {
        let counter = match bucket {
            BudgetBucket::Rules => &self.rules,
            BudgetBucket::SrcIps => &self.src_ips,
            BudgetBucket::DstPorts => &self.dst_ports,
            BudgetBucket::IpProtos => &self.ip_protos,
            BudgetBucket::CapGrants => &self.cap_grants,
            BudgetBucket::CapEntries => &self.cap_entries,
        };
        let max = match bucket {
            BudgetBucket::Rules => MAX_WIRE_FILTER_RULES,
            BudgetBucket::SrcIps => MAX_WIRE_FILTER_SRC_IPS,
            BudgetBucket::DstPorts => MAX_WIRE_FILTER_DST_PORTS,
            BudgetBucket::IpProtos => MAX_WIRE_FILTER_IP_PROTOS,
            BudgetBucket::CapGrants => MAX_WIRE_FILTER_CAP_GRANTS,
            BudgetBucket::CapEntries => MAX_WIRE_FILTER_CAP_ENTRIES,
        };
        max.saturating_sub(counter.load(core::sync::atomic::Ordering::Relaxed))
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
                // Each `FilterRuleSeed` charges one `Rules` slot, and `cap_limit` is the
                // remaining shared budget for this ruleset (`PacketFilter` + `PacketFilters`
                // share one `WireFilterBudget`). Charging `rules.len()` again here would count
                // every rule twice and halve the effective 32_768-rule cap.
                let rules = deserialize_seq_with_seed(
                    seq,
                    MAX_WIRE_FILTER_RULES,
                    cap_limit,
                    budget,
                    BudgetBucket::Rules,
                    || FilterRuleSeed::new(budget),
                )?;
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
    budget: &WireFilterBudget,
    bucket: BudgetBucket,
    make_seed: impl Fn() -> S,
) -> Result<alloc::vec::Vec<S::Value>, A::Error>
where
    A: serde::de::SeqAccess<'de>,
    S: serde::de::DeserializeSeed<'de>,
{
    debug_assert!(cap_limit <= limit);
    let mut out = alloc::vec::Vec::with_capacity(
        seq.size_hint()
            .unwrap_or(0)
            .min(limit)
            .min(cap_limit)
            .min(64),
    );
    while out.len() < cap_limit {
        let Some(item) = seq.next_element_seed(make_seed())? else {
            break;
        };
        push_bounded(&mut out, item, cap_limit);
    }
    // We stopped because the cap was reached, not because the sequence ended. If it continues,
    // reject it — probing with `IgnoredAny` so the offending element is never materialized.
    if out.len() >= cap_limit && seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
        // Either way this is budget exhaustion at the wire cap: flag it so the caller can fail
        // closed instead of keeping a stale filter.
        budget.mark_overflow();
        return Err(serde::de::Error::custom(budget.bucket_kind(bucket)));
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
