//! Stateful `MapResponse` update and peer-capability grant logic for packet filters.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::borrow::Borrow;

use crate::wire as pf_serde;

use crate as pf;
#[doc(inline)]
pub use crate::state::{
    apply_update as apply_update_dyn, try_apply_update as try_apply_update_dyn,
};

/// Convert the given `MapResponse`-deserialized rule into [`pf`] format.
///
/// Returns `None` if the rule is not a network rule.
pub fn rule_to_pf(rule: &pf_serde::FilterRule) -> Option<pf::Rule> {
    let rule = rule.as_network()?;

    let mut caps = vec![];
    let mut src_pfxs = vec![];

    for src in &rule.src_ips {
        match src {
            pf_serde::SrcIp::IpRange(r) => src_pfxs.extend(r.iter_prefixes()),
            pf_serde::SrcIp::NodeCap(cap) => caps.push(cap.to_string()),
        }
    }

    let protos = rule
        .ip_proto
        .iter()
        .copied()
        .map(|proto| {
            let proto: isize = proto.into();
            pf::IpProto::from(proto as i64)
        })
        .collect::<Vec<_>>();

    let dsts = rule
        .dst_ports
        .iter()
        .map(|port| pf::DstMatch {
            ips: port.ip.iter_prefixes().collect(),
            ports: port.ports.clone(),
        })
        .collect();

    Some(pf::Rule {
        src: pf::SrcMatch {
            pfxs: src_pfxs,
            caps,
        },
        protos,
        dst: dsts,
    })
}

/// Maximum total network filter rules converted from a single `MapResponse` (`[H-02]`).
pub const MAX_TOTAL_FILTER_RULES: usize = 32_768;
/// Maximum total destination match entries converted from a single `MapResponse` (`[H-02]`).
pub const MAX_TOTAL_DST_MATCHES: usize = 131_072;
/// Maximum total expanded source/destination prefixes converted from a single `MapResponse`
/// (`[H-02]`), bounding heap expansion across `PacketFilter` and all named `PacketFilters`.
pub const MAX_EXPANDED_PF_PREFIXES_TOTAL: usize = 262_144;
/// Maximum expanded source prefixes accepted per application rule in [`retain_cap_grants`].
const MAX_EXPANDED_RULE_SRC_PREFIXES: usize = 8_192;

/// Convert `wire_rules` into [`pf::Rule`] values while debiting shared `MapResponse`-wide budgets
/// (`rem_rules`, `rem_dsts`, `rem_pfxs`). Returns `None` immediately when any budget is exceeded
/// so callers fail closed without allocating unbounded prefix vectors (`[H-02]`).
pub fn rules_to_pf_with_budget<'r, 'f>(
    rules: impl IntoIterator<Item = &'f pf_serde::FilterRule<'r>>,
    rem_rules: &mut usize,
    rem_dsts: &mut usize,
    rem_pfxs: &mut usize,
) -> Option<Vec<pf::Rule>>
where
    'r: 'f,
{
    let mut out = Vec::new();
    for rule in rules {
        let Some(net) = rule.as_network() else {
            continue;
        };
        if *rem_rules == 0 {
            return None;
        }
        *rem_rules -= 1;

        let mut caps = Vec::new();
        let mut src_pfxs = Vec::new();
        for src in &net.src_ips {
            match src {
                pf_serde::SrcIp::IpRange(r) => {
                    for pfx in r.iter_prefixes() {
                        if *rem_pfxs == 0 {
                            return None;
                        }
                        *rem_pfxs -= 1;
                        src_pfxs.push(pfx);
                    }
                }
                pf_serde::SrcIp::NodeCap(cap) => {
                    if *rem_pfxs == 0 {
                        return None;
                    }
                    *rem_pfxs -= 1;
                    caps.push(cap.to_string());
                }
            }
        }

        if *rem_pfxs < net.ip_proto.len() {
            return None;
        }
        *rem_pfxs -= net.ip_proto.len();
        let protos = net
            .ip_proto
            .iter()
            .copied()
            .map(|proto| {
                let proto: isize = proto.into();
                pf::IpProto::from(proto as i64)
            })
            .collect::<Vec<_>>();

        let mut dsts = Vec::with_capacity(net.dst_ports.len().min(*rem_dsts));
        for port in &net.dst_ports {
            if *rem_dsts == 0 {
                return None;
            }
            *rem_dsts -= 1;
            let mut ips = Vec::new();
            for pfx in port.ip.iter_prefixes() {
                if *rem_pfxs == 0 {
                    return None;
                }
                *rem_pfxs -= 1;
                ips.push(pfx);
            }
            dsts.push(pf::DstMatch {
                ips,
                ports: port.ports.clone(),
            });
        }

        out.push(pf::Rule {
            src: pf::SrcMatch {
                pfxs: src_pfxs,
                caps,
            },
            protos,
            dst: dsts,
        });
    }
    Some(out)
}

/// Convert the given `MapResponse`-deserialized rules into [`pf`] format.
#[inline]
pub fn rules_to_pf<'r, 'f>(
    rules: impl IntoIterator<Item = &'f pf_serde::FilterRule<'r>>,
) -> impl Iterator<Item = pf::Rule>
where
    'r: 'f,
{
    rules.into_iter().filter_map(rule_to_pf)
}

/// An owned peer-capability grant retained from a `MapResponse`'s application
/// ([`FilterRule::Application`][pf_serde::FilterRule]) rules — the data the network-rule compile path
/// ([`rule_to_pf`]) discards. Owns its strings (the wire form borrows from the transient netmap
/// buffer). Backs flow-scoped WhoIs (Go `apitype.WhoIsResponse.CapMap` / `Filter.CapsWithValues`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapGrant {
    /// Source IP prefixes the grant applies to (the flow's source must fall in one).
    pub src_pfxs: Vec<ipnet::IpNet>,
    /// Source **node-capability** names the grant applies to (`SrcIp::NodeCap`, e.g.
    /// `tailscale.com/cap/...`): the grant matches a flow whose SOURCE node holds one of these caps,
    /// in addition to (a union with) the IP-prefix `src_pfxs`. For a `Runtime::whois` query the
    /// source is the queried peer (`addr`), so these are matched against that peer's node cap map.
    pub src_node_caps: Vec<String>,
    /// Destination IP prefixes the grant covers (the flow's destination must fall in one).
    pub dst_pfxs: Vec<ipnet::IpNet>,
    /// The granted capabilities: name -> list of raw-JSON values (Go `tailcfg.PeerCapMap`).
    pub caps: BTreeMap<String, Vec<String>>,
}

/// Maximum retained [`CapGrant`] entries produced by [`retain_cap_grants`] (`[C-01]`).
pub const MAX_RETAINED_CAP_GRANTS: usize = 16_384;
/// Maximum cumulative cloned source prefix / node-capability / dst / cap-map entries across
/// retained grants (`[C-01]`, `[H-01]`), preventing `SrcIPs × CapGrant` quadratic amplification.
pub const MAX_CAP_GRANT_SRC_ITEMS_TOTAL: usize = 131_072;
/// Maximum estimated owned heap bytes across all retained [`CapGrant`] entries from one
/// `MapResponse` (`[H-01]`), stopping byte-amplification OOM via cloned `NodeCap` or cap values.
pub const MAX_CAP_GRANT_BYTES_TOTAL: usize = 16 * 1024 * 1024;
/// Maximum `SrcIp::NodeCap` entries accepted per application rule (`[H-01]`).
const MAX_RULE_NODE_CAPS: usize = 256;

/// Estimate owned heap bytes retained by a single [`CapGrant`] for budget enforcement.
#[must_use]
pub fn estimate_cap_grant_bytes(grant: &CapGrant) -> usize {
    let mut bytes = grant
        .src_pfxs
        .len()
        .saturating_mul(core::mem::size_of::<ipnet::IpNet>());
    bytes = bytes.saturating_add(
        grant
            .dst_pfxs
            .len()
            .saturating_mul(core::mem::size_of::<ipnet::IpNet>()),
    );
    for cap in &grant.src_node_caps {
        bytes = bytes.saturating_add(cap.len().saturating_add(core::mem::size_of::<String>()));
    }
    for (k, vals) in &grant.caps {
        bytes = bytes.saturating_add(
            k.len()
                .saturating_add(core::mem::size_of::<String>())
                .saturating_add(core::mem::size_of::<Vec<String>>()),
        );
        for v in vals {
            bytes = bytes.saturating_add(v.len().saturating_add(core::mem::size_of::<String>()));
        }
    }
    bytes
}

/// Retain peer-capability grants from `rules` while debiting shared `MapResponse`-wide item and
/// heap-byte budgets (`rem_grants`, `rem_src_items`, `rem_bytes`). Returns `None` immediately on
/// any cap breach (never silently truncating) so callers fail closed (`[H-01]`, `[H-02]`).
pub fn retain_cap_grants_with_byte_budget<'r, 'f>(
    rules: impl IntoIterator<Item = &'f pf_serde::FilterRule<'r>>,
    rem_grants: &mut usize,
    rem_src_items: &mut usize,
    rem_bytes: &mut usize,
) -> Option<Vec<CapGrant>>
where
    'r: 'f,
{
    let mut out = Vec::new();
    for rule in rules {
        let Some(app) = rule.as_app() else {
            continue;
        };
        if app.cap_grant.is_empty() {
            continue;
        }
        let mut src_pfxs = Vec::new();
        let mut src_node_caps = Vec::new();
        let mut src_bytes = 0usize;
        for src in &app.src_ips {
            match src {
                pf_serde::SrcIp::IpRange(r) => {
                    for pfx in r.iter_prefixes() {
                        if src_pfxs.len() >= MAX_EXPANDED_RULE_SRC_PREFIXES {
                            return None;
                        }
                        src_pfxs.push(pfx);
                        src_bytes = src_bytes.saturating_add(core::mem::size_of::<ipnet::IpNet>());
                    }
                }
                pf_serde::SrcIp::NodeCap(cap) => {
                    if src_node_caps.len() >= MAX_RULE_NODE_CAPS {
                        return None;
                    }
                    src_bytes = src_bytes
                        .saturating_add(cap.len().saturating_add(core::mem::size_of::<String>()));
                    src_node_caps.push(cap.to_string());
                }
            }
        }
        let per_grant_src = src_pfxs.len().saturating_add(src_node_caps.len());
        for grant in &app.cap_grant {
            let grant_items = per_grant_src
                .saturating_add(grant.dsts.len())
                .saturating_add(grant.peer_caps.len());
            if *rem_grants == 0 || grant_items > *rem_src_items {
                return None;
            }
            let mut grant_bytes = src_bytes.saturating_add(
                grant
                    .dsts
                    .len()
                    .saturating_mul(core::mem::size_of::<ipnet::IpNet>()),
            );
            for (name, vals) in &grant.peer_caps {
                grant_bytes = grant_bytes.saturating_add(
                    name.as_ref()
                        .len()
                        .saturating_add(core::mem::size_of::<String>())
                        .saturating_add(core::mem::size_of::<Vec<String>>()),
                );
                for v in vals {
                    grant_bytes = grant_bytes
                        .saturating_add(v.len().saturating_add(core::mem::size_of::<String>()));
                }
            }
            if grant_bytes > *rem_bytes {
                return None;
            }
            *rem_grants -= 1;
            *rem_src_items -= grant_items;
            *rem_bytes -= grant_bytes;
            let caps = grant
                .peer_caps
                .iter()
                .map(|(name, vals)| {
                    (
                        name.as_ref().to_string(),
                        vals.iter().map(|v| v.to_string()).collect::<Vec<String>>(),
                    )
                })
                .collect::<BTreeMap<String, Vec<String>>>();
            out.push(CapGrant {
                src_pfxs: src_pfxs.clone(),
                src_node_caps: src_node_caps.clone(),
                dst_pfxs: grant.dsts.clone(),
                caps,
            });
        }
    }
    Some(out)
}

/// Retain peer-capability grants from `rules` while debiting shared `MapResponse`-wide budgets
/// (`rem_grants`, `rem_src_items`) plus the default [`MAX_CAP_GRANT_BYTES_TOTAL`] ceiling.
pub fn retain_cap_grants_with_budget<'r, 'f>(
    rules: impl IntoIterator<Item = &'f pf_serde::FilterRule<'r>>,
    rem_grants: &mut usize,
    rem_src_items: &mut usize,
) -> Option<Vec<CapGrant>>
where
    'r: 'f,
{
    let mut rem_bytes = MAX_CAP_GRANT_BYTES_TOTAL;
    retain_cap_grants_with_byte_budget(rules, rem_grants, rem_src_items, &mut rem_bytes)
}

/// Retain the peer-capability grants from a set of `MapResponse` filter rules — the application-rule
/// counterpart to [`rules_to_pf`], which keeps exactly what that drops. Network rules are skipped.
/// Both `SrcIp::IpRange` (→ [`CapGrant::src_pfxs`]) and `SrcIp::NodeCap` (→
/// [`CapGrant::src_node_caps`]) sources are captured.
pub fn retain_cap_grants<'r, 'f>(
    rules: impl IntoIterator<Item = &'f pf_serde::FilterRule<'r>>,
) -> Vec<CapGrant>
where
    'r: 'f,
{
    let mut rem_grants = MAX_RETAINED_CAP_GRANTS;
    let mut rem_src_items = MAX_CAP_GRANT_SRC_ITEMS_TOTAL;
    let mut rem_bytes = MAX_CAP_GRANT_BYTES_TOTAL;
    retain_cap_grants_with_byte_budget(rules, &mut rem_grants, &mut rem_src_items, &mut rem_bytes)
        .unwrap_or_default()
}

/// The flow-scoped peer-capability map for a `src -> dst` flow (Go `Filter.CapsWithValues`): union
/// the `caps` of every retained grant whose source matches `src` AND whose `dst_pfxs` contains `dst`,
/// accumulating values per capability name. A grant's source matches when `src` falls in one of its
/// `src_pfxs` **or** the source node holds one of its `src_node_caps` (`src_node_caps` checked via
/// `src_holds_cap`). Empty when no grant matches.
pub fn caps_for(
    grants: &[CapGrant],
    src: core::net::IpAddr,
    dst: core::net::IpAddr,
    src_holds_cap: impl Fn(&str) -> bool,
) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for grant in grants {
        let src_ok = grant.src_pfxs.iter().any(|p| p.contains(&src))
            || grant.src_node_caps.iter().any(|c| src_holds_cap(c));
        let dst_ok = grant.dst_pfxs.iter().any(|p| p.contains(&dst));
        if src_ok && dst_ok {
            for (name, vals) in &grant.caps {
                out.entry(name.clone()).or_default().extend(vals.clone());
            }
        }
    }
    out
}

/// Report whether the special key indicating that the filter state should be
/// cleared is present and has a `null` value.
#[inline]
pub fn should_clear_storage<K, V>(packet_filters: &BTreeMap<K, Option<V>>) -> bool
where
    K: Borrow<str> + Ord,
{
    matches!(packet_filters.get(pf::CLEAR_MAP_KEY), Some(&None))
}

/// Report whether any [`CapGrant`] grants access from an unlocked (`UnsignedPeerAPIOnly`) source
/// prefix to a non-empty set of destinations.
pub fn cap_grants_permit_unlocked_nodes<'g>(
    grants: impl IntoIterator<Item = &'g CapGrant>,
    unlocked_allowed_ips: &[ipnet::IpNet],
) -> bool {
    cap_grants_permit_unlocked_nodes_with_caps(grants, unlocked_allowed_ips, &[])
}

/// Variant of [`cap_grants_permit_unlocked_nodes`] that also checks [`CapGrant::src_node_caps`]
/// against any capability names carried on an unlocked (`UnsignedPeerAPIOnly`) peer (`[H-03]`).
pub fn cap_grants_permit_unlocked_nodes_with_caps<'g>(
    grants: impl IntoIterator<Item = &'g CapGrant>,
    unlocked_allowed_ips: &[ipnet::IpNet],
    unlocked_caps: &[String],
) -> bool {
    if unlocked_allowed_ips.is_empty() && unlocked_caps.is_empty() {
        return false;
    }
    grants.into_iter().any(|grant| {
        if grant.dst_pfxs.is_empty() {
            return false;
        }
        let pfx_match = !unlocked_allowed_ips.is_empty()
            && grant.src_pfxs.iter().any(|src| {
                unlocked_allowed_ips
                    .iter()
                    .any(|allowed| src.contains(allowed) || allowed.contains(src))
            });
        let cap_match = !unlocked_caps.is_empty()
            && grant
                .src_node_caps
                .iter()
                .any(|c| unlocked_caps.iter().any(|uc| uc == c));
        pfx_match || cap_match
    })
}

/// Update `storage` on the basis of a `MapResponse` update.
///
/// `packet_filter` is the old-style `packet_filter` field, and `update_map` is the
/// `packet_filters` field.
pub fn convert_and_apply_update<'r>(
    mut storage: impl pf::FilterStorage,
    packet_filter: Option<&pf_serde::Ruleset<'r>>,
    update_map: &pf_serde::Map<'r>,
) {
    let should_clear = should_clear_storage(update_map);

    let packet_filter = packet_filter.map(|f| rules_to_pf(f).collect());
    let mut map_iter = update_map
        .iter()
        .map(|(s, r)| (*s, r.as_ref().map(|r| rules_to_pf(r).collect())));

    apply_update_dyn(&mut storage, packet_filter, should_clear, &mut map_iter)
}

/// Update `storage` on the basis of a `MapResponse` update converted to `pf` format.
///
/// `packet_filter` is the old-style `packet_filter` field, and `update_map` is the
/// `packet_filters` field.
pub fn apply_update(
    mut storage: impl pf::FilterStorage,
    packet_filter: Option<pf::Ruleset>,
    update_map: &BTreeMap<String, Option<pf::Ruleset>>,
) {
    let should_clear = should_clear_storage(update_map);

    apply_update_dyn(
        &mut storage,
        packet_filter,
        should_clear,
        &mut update_map.iter().map(|(k, v)| (k.as_str(), v.clone())),
    )
}

/// Like [`apply_update`], enforcing an internal storage word cap (`max_words`) and returning
/// `false` (clearing `storage`) when exceeded (`[H-02]`).
pub fn try_apply_update(
    mut storage: impl pf::FilterStorage,
    packet_filter: Option<pf::Ruleset>,
    update_map: &BTreeMap<String, Option<pf::Ruleset>>,
    max_words: usize,
) -> bool {
    let should_clear = should_clear_storage(update_map);

    try_apply_update_dyn(
        &mut storage,
        packet_filter,
        should_clear,
        &mut update_map.iter().map(|(k, v)| (k.as_str(), v.clone())),
        max_words,
    )
}

#[cfg(test)]
mod test {
    use alloc::{collections::BTreeMap, vec};
    use core::net::IpAddr;
    use std::net::Ipv4Addr;

    use pf::FilterExt;
    use pf_serde::{DstPort, IpProto, NetworkRule, SrcIp};

    use super::*;

    const PROTO: pf::IpProto = pf::IpProto::TCP;
    const PORT: u16 = 80;

    const SRC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
    const DST: IpAddr = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));

    /// `retain_cap_grants` keeps application-rule grants (which `rule_to_pf` drops), and `caps_for`
    /// unions the caps of every grant matching the `src -> dst` flow — Go `Filter.CapsWithValues`.
    #[test]
    fn cap_grants_retained_and_matched_for_flow() {
        use pf_serde::{AppRule, CapGrant as SerdeCapGrant, FilterRule};
        use ts_capability::peer::Name;

        let src_net: ipnet::IpNet = "100.64.0.0/10".parse().unwrap();
        let dst_net: ipnet::IpNet = "100.99.0.0/16".parse().unwrap();

        // An application rule granting `cap/web` (value `["read"]`) for the dst prefix, plus a plain
        // network rule that must be ignored by the cap-grant retention.
        let app = FilterRule::Application(AppRule {
            src_ips: vec![SrcIp::from(src_net)],
            cap_grant: vec![SerdeCapGrant {
                dsts: vec![dst_net],
                peer_caps: [(Name("tailscale.com/cap/web"), vec!["\"read\""])]
                    .into_iter()
                    .collect(),
            }],
        });
        let net = FilterRule::Network(NetworkRule {
            src_ips: vec![SrcIp::from(SRC)],
            ip_proto: IpProto::NULL_DEFAULTS.to_vec(),
            dst_ports: vec![DstPort {
                ports: PORT..=PORT,
                ip: DST.into(),
            }],
        });

        let grants = retain_cap_grants([&app, &net]);
        assert_eq!(grants.len(), 1, "only the application rule yields a grant");

        // A flow from inside src_net to inside dst_net gets the cap (IP-prefix source match; this
        // grant has no node-cap source, so the cap check is never consulted — `|_| false`).
        let in_src = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1));
        let in_dst = IpAddr::V4(Ipv4Addr::new(100, 99, 5, 5));
        let caps = caps_for(&grants, in_src, in_dst, |_| false);
        assert_eq!(
            caps.get("tailscale.com/cap/web").map(Vec::as_slice),
            Some(&["\"read\"".to_string()][..]),
            "the matching flow gets the granted cap value"
        );

        // A flow to a dst outside the grant's prefixes gets nothing.
        let out_dst = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(
            caps_for(&grants, in_src, out_dst, |_| false).is_empty(),
            "a dst outside the grant prefix yields no caps"
        );
    }

    /// A cap-grant whose SOURCE is a node-capability (`SrcIp::NodeCap`, not an IP prefix) matches a
    /// flow whose source node HOLDS that cap — Go `SrcIp` node-cap semantics. The source IP is
    /// irrelevant for such a grant; the `src_holds_cap` predicate decides.
    #[test]
    fn cap_grant_node_cap_source_matches_when_source_holds_cap() {
        use pf_serde::{AppRule, CapGrant as SerdeCapGrant, FilterRule, SrcIp};
        use ts_capability::peer::Name;

        let dst_net: ipnet::IpNet = "100.99.0.0/16".parse().unwrap();

        // Source is the node-cap `cap:tailscale.com/cap/is-admin` (no IP prefix).
        let app = FilterRule::Application(AppRule {
            src_ips: vec![SrcIp::from_cap("tailscale.com/cap/is-admin")],
            cap_grant: vec![SerdeCapGrant {
                dsts: vec![dst_net],
                peer_caps: [(Name("tailscale.com/cap/admin-ui"), vec!["true"])]
                    .into_iter()
                    .collect(),
            }],
        });

        let grants = retain_cap_grants([&app]);
        assert_eq!(grants.len(), 1);
        assert!(
            grants[0].src_pfxs.is_empty(),
            "a node-cap source has no IP prefix"
        );
        assert_eq!(grants[0].src_node_caps, vec!["tailscale.com/cap/is-admin"]);

        let src = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)); // src IP is irrelevant for this grant
        let dst = IpAddr::V4(Ipv4Addr::new(100, 99, 5, 5));

        // Source holds the required node-cap → the grant matches.
        let held = caps_for(&grants, src, dst, |c| c == "tailscale.com/cap/is-admin");
        assert_eq!(
            held.get("tailscale.com/cap/admin-ui").map(Vec::as_slice),
            Some(&["true".to_string()][..]),
            "a node-cap-sourced grant applies when the source holds the cap"
        );

        // Source does NOT hold the cap → no match (even though the dst is in range).
        assert!(
            caps_for(&grants, src, dst, |_| false).is_empty(),
            "no node-cap held ⇒ a node-cap-sourced grant does not apply"
        );
    }

    #[test]
    fn basic() {
        let mut filters = BTreeMap::new();

        convert_and_apply_update(
            &mut filters,
            None,
            &pf_serde::Map::from_iter([(pf::CLEAR_MAP_KEY, None)]),
        );
        assert_eq!(filters.len(), 0);

        convert_and_apply_update(
            &mut filters,
            None,
            &pf_serde::Map::from_iter([(pf::DEFAULT_RULESET_NAME, Some(vec![]))]),
        );
        assert_eq!(filters.len(), 0);

        convert_and_apply_update(
            &mut filters,
            None,
            &pf_serde::Map::from_iter([(
                pf::DEFAULT_RULESET_NAME,
                Some(vec![
                    NetworkRule {
                        src_ips: vec![SrcIp::from(SRC)],
                        ip_proto: IpProto::NULL_DEFAULTS.to_vec(),
                        dst_ports: vec![DstPort {
                            ports: PORT..=PORT,
                            ip: DST.into(),
                        }],
                    }
                    .into(),
                ]),
            )]),
        );
        assert_eq!(filters.len(), 1);
        assert!(filters.can_access(
            &pf::PacketInfo {
                dst: DST,
                ip_proto: PROTO,
                src: SRC,
                port: PORT,
                l4: pf::L4Header::Unknown,
            },
            []
        ));

        convert_and_apply_update(
            &mut filters,
            None,
            &pf_serde::Map::from_iter([(pf::CLEAR_MAP_KEY, None)]),
        );
        assert_eq!(filters.len(), 0);
    }

    #[test]
    fn c01_retain_cap_grants_enforces_grant_and_src_item_caps() {
        let mut grants = Vec::new();
        for _ in 0..MAX_RETAINED_CAP_GRANTS {
            grants.push(pf_serde::CapGrant {
                dsts: vec!["100.64.0.1/32".parse().unwrap()],
                peer_caps: BTreeMap::new(),
            });
        }
        let exact_rule = pf_serde::FilterRule::Application(pf_serde::AppRule {
            src_ips: vec![SrcIp::from("100.64.0.2".parse::<IpAddr>().unwrap())],
            cap_grant: grants.clone(),
        });
        assert_eq!(
            retain_cap_grants(&[exact_rule]).len(),
            MAX_RETAINED_CAP_GRANTS
        );

        grants.push(pf_serde::CapGrant {
            dsts: vec!["100.64.0.1/32".parse().unwrap()],
            peer_caps: BTreeMap::new(),
        });
        let overflow_rule = pf_serde::FilterRule::Application(pf_serde::AppRule {
            src_ips: vec![SrcIp::from("100.64.0.2".parse::<IpAddr>().unwrap())],
            cap_grant: grants,
        });
        assert!(
            retain_cap_grants(&[overflow_rule]).is_empty(),
            "exceeding MAX_RETAINED_CAP_GRANTS must fail closed instead of truncating"
        );
    }

    #[test]
    fn h02_l10a_shared_budgets_fail_closed_across_rulesets() {
        let mut rem_grants = 1;
        let mut rem_src = 4;
        let app_rule = pf_serde::FilterRule::Application(pf_serde::AppRule {
            src_ips: vec![SrcIp::from("100.64.0.2".parse::<IpAddr>().unwrap())],
            cap_grant: vec![pf_serde::CapGrant {
                dsts: vec!["100.64.0.1/32".parse().unwrap()],
                peer_caps: BTreeMap::new(),
            }],
        });
        assert!(
            retain_cap_grants_with_budget([&app_rule], &mut rem_grants, &mut rem_src).is_some()
        );
        assert_eq!(rem_grants, 0);
        // Second ruleset shares the exhausted budget and must fail closed (`None`).
        assert!(
            retain_cap_grants_with_budget([&app_rule], &mut rem_grants, &mut rem_src).is_none()
        );

        let net_rule = pf_serde::FilterRule::Network(NetworkRule {
            src_ips: vec![SrcIp::from(SRC)],
            ip_proto: IpProto::NULL_DEFAULTS.to_vec(),
            dst_ports: vec![DstPort {
                ports: PORT..=PORT,
                ip: DST.into(),
            }],
        });
        let mut rem_rules = 1;
        let mut rem_dsts = 10;
        let mut rem_pfxs = 10;
        assert!(
            rules_to_pf_with_budget([&net_rule], &mut rem_rules, &mut rem_dsts, &mut rem_pfxs)
                .is_some()
        );
        assert!(
            rules_to_pf_with_budget([&net_rule], &mut rem_rules, &mut rem_dsts, &mut rem_pfxs)
                .is_none()
        );
    }

    #[test]
    fn h02_l05_empty_cap_grant_skipped_byte_budget_enforced_and_empty_base_removed() {
        let empty_app = pf_serde::FilterRule::Application(pf_serde::AppRule {
            src_ips: vec![SrcIp::from("100.64.0.2".parse::<IpAddr>().unwrap())],
            cap_grant: Vec::new(),
        });
        let (mut rg, mut rs, mut rb) = (0, 0, 0);
        assert_eq!(
            retain_cap_grants_with_byte_budget([&empty_app], &mut rg, &mut rs, &mut rb),
            Some(Vec::new())
        );

        let sized_app = pf_serde::FilterRule::Application(pf_serde::AppRule {
            src_ips: vec![SrcIp::from("100.64.0.2".parse::<IpAddr>().unwrap())],
            cap_grant: vec![pf_serde::CapGrant {
                dsts: vec!["100.64.0.1/32".parse().unwrap()],
                peer_caps: BTreeMap::new(),
            }],
        });
        let (mut rg2, mut rs2, mut rb2) = (4, 16, 1);
        assert!(
            retain_cap_grants_with_byte_budget([&sized_app], &mut rg2, &mut rs2, &mut rb2)
                .is_none(),
            "byte budget overflow must fail closed"
        );

        #[cfg(feature = "bart")]
        {
            let mut filters = crate::bart::BartFilter::default();
            let net_rule = pf_serde::FilterRule::Network(NetworkRule {
                src_ips: vec![SrcIp::from(SRC)],
                ip_proto: IpProto::NULL_DEFAULTS.to_vec(),
                dst_ports: vec![DstPort {
                    ports: PORT..=PORT,
                    ip: DST.into(),
                }],
            });
            let pf_rules: pf::Ruleset = rules_to_pf([&net_rule]).collect();
            let probe = pf::PacketInfo {
                src: SRC,
                dst: DST,
                ip_proto: pf::IpProto::TCP,
                port: PORT,
                l4: pf::L4Header::Unknown,
            };
            assert!(try_apply_update(
                &mut filters,
                Some(pf_rules),
                &BTreeMap::new(),
                crate::bart::MAX_BART_BITSET_WORDS,
            ));
            use pf::FilterExt as _;
            assert!(filters.can_access(&probe, []));
            assert!(try_apply_update(
                &mut filters,
                Some(Vec::new()),
                &BTreeMap::new(),
                crate::bart::MAX_BART_BITSET_WORDS,
            ));
            assert!(!filters.can_access(&probe, []));
        }
    }
}
