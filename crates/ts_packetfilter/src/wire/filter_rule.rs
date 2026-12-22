use alloc::vec::Vec;
use core::marker::PhantomData;

use serde::Deserializer;
use serde::de::DeserializeSeed;

use crate::wire::{
    BudgetBucket, BudgetedItemSeed, CapGrant, CapGrantSeed, DstPort, IpProto,
    MAX_FILTER_CAP_GRANTS, MAX_FILTER_DST_PORTS, MAX_FILTER_IP_PROTOS, MAX_FILTER_SRC_IPS, SrcIp,
    WireFilterBudget, deserialize_seq_with_seed,
};

/// A filter rule delivered in `MapResponse::packet_filters`.
///
/// The type name is somewhat of a misnomer because application-level capabilities (peer
/// caps) are shoved into this type as well, which have nothing to do with _packets_ (at
/// L3) or filtering, necessarily.
///
/// This implementation deviates from the Go codebase by categorically separating the two
/// kinds at parse time.
#[derive(Debug, Clone, PartialEq, Hash, serde::Serialize)]
#[serde(untagged)]
pub enum FilterRule<'a> {
    /// A rule that grants network access from certain IPs and node caps to a set of
    /// IPs and ports on selected IP protocol numbers.
    Network(NetworkRule<'a>),

    /// A separate kind of rule that indicates that application traffic from the specified
    /// sources should be granted an arbitrary set of user-defined capabilities (peercaps).
    /// Has no impact on layer 3 or 4 networking operation.
    #[serde(borrow)]
    Application(AppRule<'a>),
}

pub(crate) struct FilterRuleSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'a, 'b> FilterRuleSeed<'a, 'b> {
    pub(crate) fn new(budget: &'b WireFilterBudget) -> Self {
        Self {
            budget,
            _marker: PhantomData,
        }
    }
}

// Provide a custom deserialize to avoid the hard-to-predict guessing behavior from
// #[serde(untagged)]
impl<'de: 'a, 'a, 'b> DeserializeSeed<'de> for FilterRuleSeed<'a, 'b> {
    type Value = FilterRule<'a>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.budget
            .charge_bucket(BudgetBucket::Rules, 1)
            .map_err(serde::de::Error::custom)?;
        deserializer.deserialize_map(FilterRuleMapVisitor {
            budget: self.budget,
            _marker: PhantomData,
        })
    }
}

impl<'a, 'de: 'a> serde::Deserialize<'de> for FilterRule<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let budget = WireFilterBudget::new();
        FilterRuleSeed::new(&budget).deserialize(deserializer)
    }
}

enum FilterRuleField {
    SrcIps,
    IpProto,
    DstPorts,
    CapGrant,
    Ignore,
}

impl<'de> serde::Deserialize<'de> for FilterRuleField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FilterRuleFieldVisitor;

        impl serde::de::Visitor<'_> for FilterRuleFieldVisitor {
            type Value = FilterRuleField;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a filter rule field name")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(match value {
                    "SrcIPs" => FilterRuleField::SrcIps,
                    "IPProto" => FilterRuleField::IpProto,
                    "DstPorts" => FilterRuleField::DstPorts,
                    "CapGrant" => FilterRuleField::CapGrant,
                    _ => FilterRuleField::Ignore,
                })
            }
        }

        deserializer.deserialize_identifier(FilterRuleFieldVisitor)
    }
}

struct FilterRuleMapVisitor<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for FilterRuleMapVisitor<'a, 'b> {
    type Value = FilterRule<'a>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a filter rule map")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut src_ips: Option<Vec<SrcIp<'a>>> = None;
        let mut ip_proto: Option<Option<Vec<IpProto>>> = None;
        let mut dst_ports: Option<Option<Vec<DstPort>>> = None;
        let mut cap_grant: Option<Option<Vec<CapGrant<'a>>>> = None;

        while let Some(field) = map.next_key::<FilterRuleField>()? {
            match field {
                FilterRuleField::SrcIps => {
                    if src_ips.is_some() {
                        return Err(serde::de::Error::custom("duplicate field `SrcIPs`"));
                    }
                    src_ips = Some(map.next_value_seed(SrcIpsSeed {
                        budget: self.budget,
                        _marker: PhantomData,
                    })?);
                }
                FilterRuleField::IpProto => {
                    if ip_proto.is_some() {
                        return Err(serde::de::Error::custom("duplicate field `IPProto`"));
                    }
                    ip_proto = Some(map.next_value_seed(OptIpProtoSeed {
                        budget: self.budget,
                    })?);
                }
                FilterRuleField::DstPorts => {
                    if dst_ports.is_some() {
                        return Err(serde::de::Error::custom("duplicate field `DstPorts`"));
                    }
                    dst_ports = Some(map.next_value_seed(OptDstPortsSeed {
                        budget: self.budget,
                    })?);
                }
                FilterRuleField::CapGrant => {
                    if cap_grant.is_some() {
                        return Err(serde::de::Error::custom("duplicate field `CapGrant`"));
                    }
                    cap_grant = Some(map.next_value_seed(OptCapGrantsSeed {
                        budget: self.budget,
                        _marker: PhantomData,
                    })?);
                }
                FilterRuleField::Ignore => {
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }

        let src_ips = src_ips.unwrap_or_default();
        match (cap_grant.flatten(), dst_ports.flatten(), ip_proto.flatten()) {
            (Some(cap_grant), None, None) => {
                Ok(FilterRule::Application(AppRule { src_ips, cap_grant }))
            }

            (None, dst_ports, ip_proto) => {
                let mut ip_proto = ip_proto.unwrap_or_else(IpProto::null_defaults);
                if ip_proto.is_empty() {
                    ip_proto = IpProto::null_defaults();
                }

                Ok(FilterRule::Network(NetworkRule {
                    src_ips,
                    ip_proto,
                    dst_ports: dst_ports.unwrap_or_default(),
                }))
            }

            (Some(_), _, _) => Err(serde::de::Error::custom("ambiguous filter rule")),
        }
    }
}

struct SrcIpsSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> DeserializeSeed<'de> for SrcIpsSeed<'a, 'b> {
    type Value = Vec<SrcIp<'a>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SrcIpsVisitor<'a, 'b> {
            budget: &'b WireFilterBudget,
            _marker: PhantomData<&'a ()>,
        }

        impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for SrcIpsVisitor<'a, 'b> {
            type Value = Vec<SrcIp<'a>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of source IPs")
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
                    MAX_FILTER_SRC_IPS.min(budget.remaining_bucket(BudgetBucket::SrcIps));
                deserialize_seq_with_seed(
                    seq,
                    MAX_FILTER_SRC_IPS,
                    cap_limit,
                    budget,
                    BudgetBucket::SrcIps,
                    || BudgetedItemSeed::<SrcIp<'a>>::new(budget, BudgetBucket::SrcIps),
                )
            }
        }

        deserializer.deserialize_option(SrcIpsVisitor {
            budget: self.budget,
            _marker: PhantomData,
        })
    }
}

struct OptIpProtoSeed<'b> {
    budget: &'b WireFilterBudget,
}

impl<'de, 'b> DeserializeSeed<'de> for OptIpProtoSeed<'b> {
    type Value = Option<Vec<IpProto>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptIpProtoVisitor<'b> {
            budget: &'b WireFilterBudget,
        }

        impl<'de, 'b> serde::de::Visitor<'de> for OptIpProtoVisitor<'b> {
            type Value = Option<Vec<IpProto>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of IP protocols")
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
                    MAX_FILTER_IP_PROTOS.min(budget.remaining_bucket(BudgetBucket::IpProtos));
                let values = deserialize_seq_with_seed(
                    seq,
                    MAX_FILTER_IP_PROTOS,
                    cap_limit,
                    budget,
                    BudgetBucket::IpProtos,
                    || BudgetedItemSeed::new(budget, BudgetBucket::IpProtos),
                )?;
                Ok(Some(values))
            }
        }

        deserializer.deserialize_option(OptIpProtoVisitor {
            budget: self.budget,
        })
    }
}

struct OptDstPortsSeed<'b> {
    budget: &'b WireFilterBudget,
}

impl<'de, 'b> DeserializeSeed<'de> for OptDstPortsSeed<'b> {
    type Value = Option<Vec<DstPort>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptDstPortsVisitor<'b> {
            budget: &'b WireFilterBudget,
        }

        impl<'de, 'b> serde::de::Visitor<'de> for OptDstPortsVisitor<'b> {
            type Value = Option<Vec<DstPort>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of destination ports")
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
                    MAX_FILTER_DST_PORTS.min(budget.remaining_bucket(BudgetBucket::DstPorts));
                let values = deserialize_seq_with_seed(
                    seq,
                    MAX_FILTER_DST_PORTS,
                    cap_limit,
                    budget,
                    BudgetBucket::DstPorts,
                    || BudgetedItemSeed::new(budget, BudgetBucket::DstPorts),
                )?;
                Ok(Some(values))
            }
        }

        deserializer.deserialize_option(OptDstPortsVisitor {
            budget: self.budget,
        })
    }
}

struct OptCapGrantsSeed<'a, 'b> {
    budget: &'b WireFilterBudget,
    _marker: PhantomData<&'a ()>,
}

impl<'de: 'a, 'a, 'b> DeserializeSeed<'de> for OptCapGrantsSeed<'a, 'b> {
    type Value = Option<Vec<CapGrant<'a>>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptCapGrantsVisitor<'a, 'b> {
            budget: &'b WireFilterBudget,
            _marker: PhantomData<&'a ()>,
        }

        impl<'de: 'a, 'a, 'b> serde::de::Visitor<'de> for OptCapGrantsVisitor<'a, 'b> {
            type Value = Option<Vec<CapGrant<'a>>>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("null or a bounded sequence of capability grants")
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
                    MAX_FILTER_CAP_GRANTS.min(budget.remaining_bucket(BudgetBucket::CapGrants));
                let values = deserialize_seq_with_seed(
                    seq,
                    MAX_FILTER_CAP_GRANTS,
                    cap_limit,
                    budget,
                    BudgetBucket::CapGrants,
                    || CapGrantSeed::<'a, 'b>::new(budget),
                )?;
                Ok(Some(values))
            }
        }

        deserializer.deserialize_option(OptCapGrantsVisitor {
            budget: self.budget,
            _marker: PhantomData,
        })
    }
}

impl<'a> From<AppRule<'a>> for FilterRule<'a> {
    #[inline]
    fn from(value: AppRule<'a>) -> Self {
        FilterRule::Application(value)
    }
}

impl<'a> From<NetworkRule<'a>> for FilterRule<'a> {
    #[inline]
    fn from(value: NetworkRule<'a>) -> Self {
        FilterRule::Network(value)
    }
}

/// A network packet filter rule. Permits tailnet peers to access specific IPs and ports.
#[derive(Debug, Clone, PartialEq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkRule<'a> {
    /// The traffic sources which match for this rule.
    #[serde(
        rename = "SrcIPs",
        borrow,
        default,
        deserialize_with = "crate::wire::bounded_filter_src_ips"
    )]
    pub src_ips: Vec<SrcIp<'a>>,

    /// The [`IpProto`]s that match for this rule.
    #[serde(
        rename = "IPProto",
        skip_serializing_if = "IpProto::is_default_set",
        deserialize_with = "IpProto::deserialize_vec",
        default = "IpProto::null_defaults"
    )]
    pub ip_proto: Vec<IpProto>,

    /// IP ranges and ports that match for this rule.
    #[serde(default, deserialize_with = "crate::wire::bounded_filter_dst_ports")]
    pub dst_ports: Vec<DstPort>,
}

impl Default for NetworkRule<'_> {
    #[inline]
    fn default() -> Self {
        Self {
            src_ips: Default::default(),
            ip_proto: IpProto::NULL_DEFAULTS.to_vec(),
            dst_ports: Default::default(),
        }
    }
}

/// A packet filter rule that describes application capabilities between Tailscale-aware
/// peers.
///
/// No effect at the network layer, does not affect routing or packet filtering.
#[derive(Debug, Clone, PartialEq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AppRule<'a> {
    /// Principals to which to grant the caps in `cap_grant`.
    #[serde(
        rename = "SrcIPs",
        borrow,
        default,
        deserialize_with = "crate::wire::bounded_filter_src_ips"
    )]
    pub src_ips: Vec<SrcIp<'a>>,

    /// Capability names and values
    #[serde(
        borrow,
        default,
        deserialize_with = "crate::wire::bounded_filter_cap_grants"
    )]
    pub cap_grant: Vec<CapGrant<'a>>,
}

impl<'a> FilterRule<'a> {
    /// Get a reference to the contained [`NetworkRule`] if this is one.
    #[inline]
    pub const fn as_network(&self) -> Option<&NetworkRule<'a>> {
        match self {
            FilterRule::Network(r) => Some(r),
            _ => None,
        }
    }

    /// Convert this into a [`NetworkRule`] if it is one.
    #[inline]
    pub fn into_network(self) -> Option<NetworkRule<'a>> {
        match self {
            FilterRule::Network(r) => Some(r),
            _ => None,
        }
    }

    /// Get a reference to the contained [`AppRule`] if this is one.
    #[inline]
    pub const fn as_app(&self) -> Option<&AppRule<'a>> {
        match self {
            FilterRule::Application(r) => Some(r),
            _ => None,
        }
    }

    /// Convert this into an [`AppRule`] if it is one.
    #[inline]
    pub fn into_app(self) -> Option<AppRule<'a>> {
        match self {
            FilterRule::Application(r) => Some(r),
            _ => None,
        }
    }

    /// Report whether this is a [`NetworkRule`].
    #[inline]
    pub const fn is_network(&self) -> bool {
        matches!(self, FilterRule::Network(_))
    }

    /// Report whether this is an [`AppRule`].
    #[inline]
    pub const fn is_app(&self) -> bool {
        matches!(self, FilterRule::Application(_))
    }
}

#[cfg(test)]
mod test {
    use core::net::IpAddr;

    use ipnet::IpNet;

    use crate::wire::{
        CapGrant, DstPort, IpProto, IpRange, SrcIp,
        filter_rule::{AppRule, FilterRule, NetworkRule},
    };

    type BoxResult<T> = Result<T, alloc::boxed::Box<dyn core::error::Error>>;

    const TEST_EMPTY_CAPGRANT: &str = r#"{
        "SrcIPs": [],
        "CapGrant": []
    }"#;

    const TEST_EMPTY_DST_PORTS: &str = r#"{
        "SrcIPs": [],
        "DstPorts": []
    }"#;

    const TEST_CAP_GRANT: &str = r#"{
        "SrcIPs": [
            "*",
            "100.100.100.100",
            "ffff::",
            "100.0.0.0/8",
            "ffff::/16",
            "ffef::-ffff::",
            "100.100.100.100-100.100.100.101",
            "cap:tailscale.com/zzz"
        ],
        "CapGrant": [
            {
                "Dsts": [
                    "123.123.0.0/16",
                    "ffef::/24"
                ],
                "CapMap": {
                    "tailscale.com/abc": [{}, [], "abc"]
                }
            },
            {
                "Dsts": [
                    "123.123.0.0/16",
                    "ffef::/24"
                ],
                "CapMap": {
                    "tailscale.com/xyz": []
                }
            }
        ]
    }"#;

    const TEST_DST_PORTS: &str = r#"{
        "SrcIPs": [
            "*",
            "100.100.100.100",
            "ffff::",
            "100.0.0.0/8",
            "ffff::/16",
            "ffef::-ffff::",
            "100.100.100.100-100.100.100.101",
            "cap:tailscale.com/zzz"
        ],
        "IPProto": [
            1, 3, 12, 32, 128, -41239, 103845812, 0
        ],
        "DstPorts": [
            {
                "IP": "1.2.3.4",
                "Ports": {
                    "First": 32,
                    "Last": 128
                }
            },
            {
                "IP": "0.0.0.0/0",
                "Ports": {
                    "First": 80,
                    "Last": 80
                }
            },
            {
                "IP": "1::-2::",
                "Ports": {
                    "First": 1,
                    "Last": 65535
                }
            },
            {
                "IP": "*",
                "Ports": {
                    "First": 312,
                    "Last": 4000
                }
            }
        ]
    }"#;

    fn test_roundtrip<'a, 'j>(json: &'j str, expected: FilterRule<'a>) -> BoxResult<()>
    where
        'j: 'a,
    {
        let raw_json = serde_json::from_str::<serde_json::Value>(json)?;
        let parsed = serde_json::from_str::<FilterRule>(json)?;

        std::println!("parsed: {parsed:#?}");

        assert_eq!(expected, parsed);

        let reencoded = serde_json::to_value(&parsed)?;
        assert_eq!(raw_json, reencoded);

        Ok(())
    }

    #[test]
    fn empty_net_rule() -> BoxResult<()> {
        test_roundtrip(
            TEST_EMPTY_DST_PORTS,
            FilterRule::Network(NetworkRule::default()),
        )
    }

    /// `packet_filter`/`packet_filters` ship on essentially every full `MapResponse`. Go marshals
    /// an empty `omitempty` slice as `null`, so a control plane can send `"SrcIPs": null` (and
    /// `"Dsts": null` inside a cap grant) — which previously failed the decode with `invalid type:
    /// null, expected a sequence`, the highest-probability re-trigger of the map-poll loop.
    #[test]
    fn null_src_ips_and_dsts_decode_as_empty() {
        // Network rule: null SrcIPs.
        let rule = serde_json::from_str::<FilterRule>(r#"{ "SrcIPs": null, "DstPorts": [] }"#)
            .expect("network FilterRule with null SrcIPs must decode");
        assert!(rule.as_network().unwrap().src_ips.is_empty());

        // App rule: null SrcIPs + a cap grant with null Dsts.
        let app = serde_json::from_str::<FilterRule>(
            r#"{ "SrcIPs": null, "CapGrant": [{ "Dsts": null, "CapMap": {} }] }"#,
        )
        .expect("app FilterRule with null SrcIPs and null Dsts must decode");
        let app = app.as_app().unwrap();
        assert!(app.src_ips.is_empty());
        assert_eq!(app.cap_grant.len(), 1);
        assert!(app.cap_grant[0].dsts.is_empty());
    }

    #[test]
    fn empty_app_rule() -> BoxResult<()> {
        test_roundtrip(
            TEST_EMPTY_CAPGRANT,
            FilterRule::Application(AppRule::default()),
        )
    }

    #[test]
    #[allow(deprecated)]
    fn cap_grant() -> BoxResult<()> {
        let expected = FilterRule::Application(AppRule {
            src_ips: alloc::vec![
                IpRange::Wildcard.into(),
                SrcIp::from("100.100.100.100".parse::<IpAddr>()?),
                SrcIp::from("ffff::".parse::<IpAddr>()?),
                SrcIp::from("100.0.0.0/8".parse::<IpNet>()?),
                SrcIp::from("ffff::/16".parse::<IpNet>()?),
                IpRange::Range("ffef::".parse()?..="ffff::".parse()?).into(),
                IpRange::Range("100.100.100.100".parse()?..="100.100.100.101".parse()?).into(),
                SrcIp::NodeCap("tailscale.com/zzz"),
            ],
            cap_grant: alloc::vec![
                CapGrant {
                    dsts: alloc::vec!["123.123.0.0/16".parse()?, "ffef::/24".parse()?],
                    peer_caps: ts_capability::peer::Map::from([(
                        "tailscale.com/abc".into(),
                        (&["{}", "[]", r#""abc""#]).into(),
                    )]),
                },
                CapGrant {
                    dsts: alloc::vec!["123.123.0.0/16".parse()?, "ffef::/24".parse()?],
                    peer_caps: ts_capability::peer::Map::from([(
                        "tailscale.com/xyz".into(),
                        (&[]).into()
                    )]),
                },
            ],
        });

        test_roundtrip(TEST_CAP_GRANT, expected)
    }

    #[test]
    #[allow(deprecated)]
    fn dst_ports() -> BoxResult<()> {
        let expected = FilterRule::Network(NetworkRule {
            src_ips: alloc::vec![
                IpRange::Wildcard.into(),
                SrcIp::from("100.100.100.100".parse::<IpAddr>()?),
                SrcIp::from("ffff::".parse::<IpAddr>()?),
                SrcIp::from("100.0.0.0/8".parse::<IpNet>()?),
                SrcIp::from("ffff::/16".parse::<IpNet>()?),
                IpRange::Range("ffef::".parse()?..="ffff::".parse()?).into(),
                IpRange::Range("100.100.100.100".parse()?..="100.100.100.101".parse()?).into(),
                SrcIp::NodeCap("tailscale.com/zzz"),
            ],

            ip_proto: [1isize, 3, 12, 32, 128, -41239, 103845812, 0]
                .into_iter()
                .map(IpProto::from)
                .collect(),

            dst_ports: alloc::vec![
                DstPort {
                    ip: "1.2.3.4".try_into()?,
                    ports: 32..=128,
                },
                DstPort {
                    ip: "0.0.0.0/0".try_into()?,
                    ports: 80..=80,
                },
                DstPort {
                    ip: "1::-2::".try_into()?,
                    ports: 1..=65535,
                },
                DstPort {
                    ip: "*".try_into()?,
                    ports: 312..=4000,
                },
            ],
        });

        test_roundtrip(TEST_DST_PORTS, expected)
    }

    #[test]
    fn post_d4ccb32_network_rule_ip_proto_bounded() {
        let protos = alloc::vec![6u8; crate::wire::MAX_FILTER_IP_PROTOS + 1];
        let json = alloc::format!(
            r#"{{"SrcIPs":["100.64.0.1"],"IPProto":{},"DstPorts":[]}}"#,
            serde_json::to_string(&protos).unwrap()
        );
        assert!(serde_json::from_str::<NetworkRule<'_>>(&json).is_err());
    }

    #[test]
    fn post_v093_rules_budget_counts_each_rule_once_and_shared_limit_is_32768() {
        use crate::wire::{MAX_WIRE_FILTER_RULES, WireFilterBudget};
        use alloc::string::ToString;
        use serde::de::DeserializeSeed;

        let rule = r#"{"SrcIPs":[]}"#;
        let json = alloc::format!("[{}]", alloc::vec![rule; MAX_WIRE_FILTER_RULES].join(","));
        let budget = WireFilterBudget::new();
        let mut de = serde_json::Deserializer::from_str(&json);
        let parsed = budget
            .ruleset_seed()
            .deserialize(&mut de)
            .expect("exactly MAX_WIRE_FILTER_RULES rules must fit the shared rules budget")
            .expect("ruleset");
        assert_eq!(parsed.len(), MAX_WIRE_FILTER_RULES);
        assert!(budget.overflow_message().is_none());

        // The same shared budget is now exhausted: even one more rule must abort.
        let mut over_de = serde_json::Deserializer::from_str(r#"[{"SrcIPs":[]}]"#);
        let err = budget
            .ruleset_seed()
            .deserialize(&mut over_de)
            .expect_err("rule beyond MAX_WIRE_FILTER_RULES must fail");
        assert!(err.to_string().contains("rules"), "{err}");
        assert!(budget.overflow_message().is_some());
    }

    #[test]
    fn post_644bda6_wire_filter_budget_aborts_across_rules_and_cap_entries() {
        use alloc::string::ToString;
        use serde::de::DeserializeSeed;

        use crate::wire::{BudgetBucket, MAX_WIRE_FILTER_CAP_ENTRIES, MAX_WIRE_FILTER_SRC_IPS};

        // The first rule consumes the last remaining `SrcIPs` slot; the second rule must abort
        // during parsing instead of being materialized.
        let src_budget = crate::wire::WireFilterBudget::new();
        src_budget
            .charge_bucket(BudgetBucket::SrcIps, MAX_WIRE_FILTER_SRC_IPS - 1)
            .unwrap();
        let mut src_de =
            serde_json::Deserializer::from_str(r#"[{"SrcIPs":["*"]},{"SrcIPs":["*"]}]"#);
        let src_err = src_budget
            .ruleset_seed()
            .deserialize(&mut src_de)
            .unwrap_err();
        assert!(src_err.to_string().contains("src_ips"), "{src_err}");

        // Nested cap-grant entries share one cumulative budget across rules and grants.
        let cap_budget = crate::wire::WireFilterBudget::new();
        cap_budget
            .charge_bucket(BudgetBucket::CapEntries, MAX_WIRE_FILTER_CAP_ENTRIES - 1)
            .unwrap();
        let mut cap_de = serde_json::Deserializer::from_str(
            r#"[{"SrcIPs":[],"CapGrant":[{"Dsts":["10.0.0.0/8","10.1.0.0/16"],"CapMap":{"a":[1]}}]}]"#,
        );
        let cap_err = cap_budget
            .ruleset_seed()
            .deserialize(&mut cap_de)
            .unwrap_err();
        assert!(cap_err.to_string().contains("cap_entries"), "{cap_err}");
    }
}
