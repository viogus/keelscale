//! Declarative HuJSON ACL & `grants` compiler, peer-visibility matrix, `autoApprovers` evaluator,
//! `tailscale.com/cap/relay` + `relay-target` capability synthesizer, and offline `BartFilter`
//! policy test runner (`keel-control check`).

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ts_packetfilter::FilterExt as _;

use super::{
    manifest::ValidatedManifest,
    wire::{SharedFilterRules, WireCapGrant, WireDstPort, WireFilterRule, WirePortRange},
};

const PROTO_ICMPV4: i32 = 1;
const PROTO_IGMP: i32 = 2;
const PROTO_IPV4_IN_IPV4: i32 = 4;
const PROTO_TCP: i32 = 6;
const PROTO_UDP: i32 = 17;
const PROTO_IPV6_IN_IPV4: i32 = 41;
const PROTO_GRE: i32 = 47;
const PROTO_ESP: i32 = 50;
const PROTO_AH: i32 = 51;
const PROTO_ICMPV6: i32 = 58;
const PROTO_SCTP: i32 = 132;

const CAP_RELAY: &str = "tailscale.com/cap/relay";
const CAP_RELAY_TARGET: &str = "tailscale.com/cap/relay-target";
pub const CAP_UDP_HEADER_MASK: &str = ts_capability::node::CAP_UDP_HEADER_MASK;
pub const CAP_UDP_HEADER_MASK_V2: &str = ts_capability::node::CAP_UDP_HEADER_MASK_V2;
pub const CAP_UDP_FEC: &str = ts_capability::node::CAP_UDP_FEC;

/// Synthesize a node's wire `CapMap` from its advertised `HostInfo` capabilities.
pub fn node_cap_map_for_hostinfo(
    udp_header_mask: bool,
    udp_header_mask_v2: bool,
    udp_fec: bool,
) -> BTreeMap<String, Vec<serde_json::Value>> {
    let mut cap_map = BTreeMap::new();
    if udp_header_mask {
        cap_map.insert(CAP_UDP_HEADER_MASK.to_string(), Vec::new());
    }
    if udp_header_mask_v2 {
        cap_map.insert(CAP_UDP_HEADER_MASK_V2.to_string(), Vec::new());
    }
    if udp_fec {
        cap_map.insert(CAP_UDP_FEC.to_string(), Vec::new());
    }
    cap_map
}

/// Lightweight node view consumed by the policy compiler for both static manifest nodes and live
/// `bootstrap_keys`-enrolled dynamic sessions.
#[derive(Debug, Clone)]
pub struct PolicyNode {
    pub id: i64,
    pub is_static: bool,
    pub name: String,
    pub user_id: i64,
    pub user_logins: Vec<String>,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub tags: Vec<String>,
    pub approved_routes: Vec<IpNet>,
}

impl PolicyNode {
    pub fn host_prefixes(&self) -> Vec<IpNet> {
        let mut out = vec![IpNet::V4(Ipv4Net::from(self.ipv4))];
        if let Some(v6) = self.ipv6 {
            out.push(IpNet::V6(Ipv6Net::from(v6)));
        }
        out
    }

    pub fn is_exit_node(&self) -> bool {
        self.approved_routes.iter().any(|r| r.prefix_len() == 0)
    }

    pub fn is_exit_node_for_family(&self, is_v6: bool) -> bool {
        self.approved_routes.iter().any(|r| {
            r.prefix_len() == 0
                && matches!((r, is_v6), (IpNet::V4(_), false) | (IpNet::V6(_), true))
        })
    }

    pub fn owns_host_prefix(&self, target: &IpNet) -> bool {
        self.host_prefixes()
            .iter()
            .any(|owned| prefixes_overlap(owned, target))
    }

    pub fn routes_or_owns_prefix(&self, target: &IpNet) -> bool {
        if target.prefix_len() == 0 {
            return self.is_exit_node_for_family(matches!(target, IpNet::V6(_)))
                || self.owns_host_prefix(target);
        }
        self.owns_host_prefix(target)
            || self
                .approved_routes
                .iter()
                .filter(|r| r.prefix_len() > 0)
                .any(|owned| prefixes_overlap(owned, target))
    }
}

/// Per-recipient compiled peer visibility and `MapResponse.PacketFilter` payload.
#[derive(Debug, Clone, Default)]
pub struct CompiledNodePolicy {
    pub visible_peer_ids: BTreeSet<i64>,
    pub packet_filter: SharedFilterRules,
}

/// Full tailnet policy compilation artifact across all currently active nodes.
#[derive(Debug, Clone, Default)]
pub struct CompiledTailnetPolicy {
    pub per_node: BTreeMap<i64, CompiledNodePolicy>,
    pub global_rules: Vec<WireFilterRule>,
}

/// Summary statistics returned by `keel-control check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyCheckSummary {
    pub compiled_rules: usize,
    pub test_blocks: usize,
    pub assertions_checked: usize,
}

fn prefixes_overlap(a: &IpNet, b: &IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(va), IpNet::V4(vb)) => va.contains(vb) || vb.contains(va),
        (IpNet::V6(va), IpNet::V6(vb)) => va.contains(vb) || vb.contains(va),
        _ => false,
    }
}

fn subtract_v4(cur: Ipv4Net, excludes: &[Ipv4Net], out: &mut Vec<Ipv4Net>) {
    if excludes.iter().any(|ex| ex.contains(&cur)) {
        return;
    }
    if !excludes
        .iter()
        .any(|ex| ex.contains(&cur) || cur.contains(ex))
    {
        out.push(cur);
        return;
    }
    let plen = cur.prefix_len();
    if plen >= 32 {
        return;
    }
    let base = u32::from(cur.network());
    let next_plen = plen + 1;
    let right_base = base | (1u32 << (31 - plen));
    if let Ok(left) = Ipv4Net::new(Ipv4Addr::from(base), next_plen) {
        subtract_v4(left, excludes, out);
    }
    if let Ok(right) = Ipv4Net::new(Ipv4Addr::from(right_base), next_plen) {
        subtract_v4(right, excludes, out);
    }
}

fn subtract_v6(cur: Ipv6Net, excludes: &[Ipv6Net], out: &mut Vec<Ipv6Net>) {
    if excludes.iter().any(|ex| ex.contains(&cur)) {
        return;
    }
    if !excludes
        .iter()
        .any(|ex| ex.contains(&cur) || cur.contains(ex))
    {
        out.push(cur);
        return;
    }
    let plen = cur.prefix_len();
    if plen >= 128 {
        return;
    }
    let base = u128::from(cur.network());
    let next_plen = plen + 1;
    let right_base = base | (1u128 << (127 - plen));
    if let Ok(left) = Ipv6Net::new(Ipv6Addr::from(base), next_plen) {
        subtract_v6(left, excludes, out);
    }
    if let Ok(right) = Ipv6Net::new(Ipv6Addr::from(right_base), next_plen) {
        subtract_v6(right, excludes, out);
    }
}

/// Compute public internet CIDR blocks (`autogroup:internet`), excluding RFC1918, CGNAT, loopback,
/// link-local, multicast/reserved, ULA, NAT64/IPv4-mapped IPv6, the configured tailnet address
/// pools, and any approved non-default (`prefix_len > 0`) subnet routes.
pub fn autogroup_internet_prefixes(
    v4_pool: Ipv4Net,
    v6_pool: Option<Ipv6Net>,
    extra_excludes: &[IpNet],
) -> Vec<IpNet> {
    let mut v4_excludes = vec![
        Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
        Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(168, 63, 129, 16), 32),
        Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
        Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
        Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
        Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
        Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 3),
        v4_pool.trunc(),
    ];
    let mut v6_excludes = vec![
        Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 96),
        Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
        // RFC 2765 SIIT (`::ffff:0:0:0/96`).
        Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
        Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
        Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48),
        // RFC 6666 Discard-Only (`100::/64`).
        Ipv6Net::new_assert(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
        // RFC 4380 Teredo (`2001::/32`).
        Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
        Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
        Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        // Deprecated site-local (`fec0::/10`, RFC 3879).
        Ipv6Net::new_assert(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
        Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    if let Some(pool6) = v6_pool {
        v6_excludes.push(pool6.trunc());
    }
    for net in extra_excludes {
        if net.prefix_len() == 0 {
            continue;
        }
        match net.trunc() {
            IpNet::V4(v4) => v4_excludes.push(v4),
            IpNet::V6(v6) => v6_excludes.push(v6),
        }
    }
    v4_excludes.sort();
    v4_excludes.dedup();
    let mut v4_out = Vec::new();
    subtract_v4(
        Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0),
        &v4_excludes,
        &mut v4_out,
    );

    v6_excludes.sort();
    v6_excludes.dedup();
    let mut v6_out = Vec::new();
    subtract_v6(
        Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 0),
        &v6_excludes,
        &mut v6_out,
    );

    v4_out
        .into_iter()
        .map(IpNet::V4)
        .chain(v6_out.into_iter().map(IpNet::V6))
        .collect()
}

fn unambiguous_user_lhs(manifest: &ValidatedManifest, candidate_lhs: &str) -> bool {
    let mut matches = 0usize;
    for u in &manifest.users {
        if let Some((lhs, _)) = u.login_name.split_once('@')
            && lhs.eq_ignore_ascii_case(candidate_lhs)
        {
            matches += 1;
            if matches > 1 {
                return false;
            }
        }
    }
    matches == 1
}

fn is_syntactically_valid_email_principal(token: &str) -> bool {
    let Some((local, domain)) = token.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !token.chars().any(char::is_whitespace)
}

fn is_known_user_token(manifest: &ValidatedManifest, token: &str) -> bool {
    manifest.users.iter().any(|u| {
        u.login_name.eq_ignore_ascii_case(token)
            || u.login_name
                .split_once('@')
                .is_some_and(|(lhs, _)| !lhs.is_empty() && lhs.eq_ignore_ascii_case(token))
    })
}

pub fn user_logins_for(manifest: &ValidatedManifest, user_id: i64) -> Vec<String> {
    let mut out = Vec::new();
    if user_id <= 0 {
        return out;
    }
    for u in &manifest.users {
        if u.id == user_id {
            let lower = u.login_name.to_ascii_lowercase();
            out.push(lower.clone());
            if let Some((lhs, _)) = lower.split_once('@')
                && !lhs.is_empty()
                && unambiguous_user_lhs(manifest, lhs)
            {
                out.push(lhs.to_string());
            }
        }
    }
    out
}

fn node_matches_identity_principal(
    manifest: &ValidatedManifest,
    node: &PolicyNode,
    principal: &str,
    visited_groups: &mut HashSet<String>,
) -> Result<bool, String> {
    let p = principal.trim();
    if p == "*" || p.eq_ignore_ascii_case("autogroup:any") {
        return Ok(true);
    }
    if p.eq_ignore_ascii_case("autogroup:members") {
        return Ok(node.tags.is_empty() && node.user_id > 0);
    }
    if p.eq_ignore_ascii_case("autogroup:tagged") {
        return Ok(!node.tags.is_empty());
    }
    if p.starts_with("tag:") {
        return Ok(node.tags.iter().any(|t| t.eq_ignore_ascii_case(p)));
    }
    if p.starts_with("group:") {
        let Some(members) = manifest.raw.groups.get(p) else {
            return Err(format!("unknown group '{p}' referenced in policy"));
        };
        if !visited_groups.insert(p.to_string()) {
            return Err(format!("cyclic group definition involving '{p}'"));
        }
        let mut matched = false;
        for m in members {
            if node_matches_identity_principal(manifest, node, m, visited_groups)? {
                matched = true;
                break;
            }
        }
        visited_groups.remove(p);
        return Ok(matched);
    }
    if node.is_static && !is_known_user_token(manifest, p) && node.name.eq_ignore_ascii_case(p) {
        return Ok(true);
    }
    if node.tags.is_empty()
        && node
            .user_logins
            .iter()
            .any(|login| login.eq_ignore_ascii_case(p))
    {
        return Ok(true);
    }
    if let Ok(ip) = resolve_ip_or_host_net(manifest, p) {
        return Ok(node.host_prefixes().iter().any(|hp| ip.contains(hp)));
    }
    Ok(false)
}

/// Evaluate `static_approved` unioned with any advertised prefixes automatically approved by
/// `manifest.raw.auto_approvers` (`routes` and `exitNode`).
pub fn compute_approved_routes(
    manifest: &ValidatedManifest,
    node: &PolicyNode,
    static_approved: &[IpNet],
    advertised: &[IpNet],
) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = Vec::new();
    for &sr in static_approved {
        let tr = sr.trunc();
        if (tr.prefix_len() == 0
            || super::manifest::validate_non_exit_route(
                tr,
                manifest.raw.ipv4_pool,
                manifest.raw.ipv6_pool,
            )
            .is_ok())
            && !out.contains(&tr)
        {
            out.push(tr);
        }
    }
    for adv_raw in advertised {
        let adv = adv_raw.trunc();
        if adv.prefix_len() > 0
            && super::manifest::validate_non_exit_route(
                adv,
                manifest.raw.ipv4_pool,
                manifest.raw.ipv6_pool,
            )
            .is_err()
        {
            continue;
        }
        if out.contains(&adv) {
            continue;
        }
        let auto_ok = if adv.prefix_len() == 0 {
            manifest.raw.auto_approvers.exit_node.iter().any(|p| {
                node_matches_identity_principal(manifest, node, p, &mut HashSet::new())
                    .unwrap_or(false)
            })
        } else {
            manifest
                .raw
                .auto_approvers
                .routes
                .iter()
                .any(|(cidr_str, principals)| {
                    cidr_str
                        .parse::<IpNet>()
                        .ok()
                        .and_then(|n| {
                            super::manifest::validate_non_exit_route(
                                n,
                                manifest.raw.ipv4_pool,
                                manifest.raw.ipv6_pool,
                            )
                            .ok()
                        })
                        .is_some_and(|n| n.contains(&adv))
                        && principals.iter().any(|p| {
                            node_matches_identity_principal(manifest, node, p, &mut HashSet::new())
                                .unwrap_or(false)
                        })
                })
        };
        if auto_ok {
            out.push(adv);
        }
    }
    out
}

fn resolve_ip_or_host_net(manifest: &ValidatedManifest, token: &str) -> Result<IpNet, String> {
    let clean = token
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(token.trim());
    if let Some(aliased) = manifest.raw.hosts.get(clean) {
        return parse_ip_or_cidr(aliased)
            .map_err(|e| format!("invalid host alias '{clean}' -> '{aliased}': {e}"));
    }
    parse_ip_or_cidr(clean)
}

fn parse_ip_or_cidr(s: &str) -> Result<IpNet, String> {
    let clean = s
        .trim()
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s.trim());
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    if let Ok(net) = clean.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    Err(format!("not an IP address or CIDR: '{s}'"))
}

#[derive(Debug, Clone)]
struct ResolvedTarget {
    wildcard: bool,
    is_internet: bool,
    wire_ips: Vec<String>,
    concrete_nets: Vec<IpNet>,
    matched_nodes: BTreeSet<i64>,
    host_matched_nodes: BTreeSet<i64>,
    matched_user_ids: BTreeSet<i64>,
}

fn resolve_principal(
    manifest: &ValidatedManifest,
    nodes: &[PolicyNode],
    internet_nets: &[IpNet],
    raw_token: &str,
    is_dst: bool,
    visited_groups: &mut HashSet<String>,
) -> Result<ResolvedTarget, String> {
    let token = raw_token.trim();
    if token.is_empty() {
        return Err("empty principal in policy rule".to_string());
    }

    if token == "*" || token.eq_ignore_ascii_case("autogroup:any") {
        let all_ids: BTreeSet<i64> = nodes.iter().map(|n| n.id).collect();
        let all_users: BTreeSet<i64> = nodes
            .iter()
            .filter(|n| n.tags.is_empty() && n.user_id > 0)
            .map(|n| n.user_id)
            .collect();
        return Ok(ResolvedTarget {
            wildcard: true,
            is_internet: false,
            wire_ips: vec!["*".to_string()],
            concrete_nets: vec![
                IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0)),
                IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 0)),
            ],
            host_matched_nodes: all_ids.clone(),
            matched_nodes: all_ids,
            matched_user_ids: all_users,
        });
    }

    if token.eq_ignore_ascii_case("autogroup:internet") {
        if !is_dst {
            return Err("'autogroup:internet' is only valid as a destination".to_string());
        }
        let exit_ids: BTreeSet<i64> = nodes
            .iter()
            .filter(|n| n.is_exit_node())
            .map(|n| n.id)
            .collect();
        return Ok(ResolvedTarget {
            wildcard: false,
            is_internet: true,
            wire_ips: internet_nets.iter().map(ToString::to_string).collect(),
            concrete_nets: internet_nets.to_vec(),
            matched_nodes: exit_ids,
            host_matched_nodes: BTreeSet::new(),
            matched_user_ids: BTreeSet::new(),
        });
    }

    if token.eq_ignore_ascii_case("autogroup:members") {
        let mut nets = Vec::new();
        let mut ids = BTreeSet::new();
        let mut uids = BTreeSet::new();
        for n in nodes.iter().filter(|n| n.tags.is_empty() && n.user_id > 0) {
            ids.insert(n.id);
            uids.insert(n.user_id);
            for hp in n.host_prefixes() {
                if !nets.contains(&hp) {
                    nets.push(hp);
                }
            }
        }
        return Ok(ResolvedTarget {
            wildcard: false,
            is_internet: false,
            wire_ips: nets.iter().map(ToString::to_string).collect(),
            concrete_nets: nets,
            host_matched_nodes: ids.clone(),
            matched_nodes: ids,
            matched_user_ids: uids,
        });
    }

    if token.eq_ignore_ascii_case("autogroup:tagged") {
        let mut nets = Vec::new();
        let mut ids = BTreeSet::new();
        for n in nodes.iter().filter(|n| !n.tags.is_empty()) {
            ids.insert(n.id);
            for hp in n.host_prefixes() {
                if !nets.contains(&hp) {
                    nets.push(hp);
                }
            }
        }
        return Ok(ResolvedTarget {
            wildcard: false,
            is_internet: false,
            wire_ips: nets.iter().map(ToString::to_string).collect(),
            concrete_nets: nets,
            host_matched_nodes: ids.clone(),
            matched_nodes: ids,
            matched_user_ids: BTreeSet::new(),
        });
    }

    if token.starts_with("tag:") {
        super::manifest::validate_tag(token)?;
        let mut nets = Vec::new();
        let mut ids = BTreeSet::new();
        for n in nodes
            .iter()
            .filter(|n| n.tags.iter().any(|t| t.eq_ignore_ascii_case(token)))
        {
            ids.insert(n.id);
            for hp in n.host_prefixes() {
                if !nets.contains(&hp) {
                    nets.push(hp);
                }
            }
        }
        return Ok(ResolvedTarget {
            wildcard: false,
            is_internet: false,
            wire_ips: nets.iter().map(ToString::to_string).collect(),
            concrete_nets: nets,
            host_matched_nodes: ids.clone(),
            matched_nodes: ids,
            matched_user_ids: BTreeSet::new(),
        });
    }

    if token.starts_with("group:") {
        let Some(members) = manifest.raw.groups.get(token) else {
            return Err(format!("unknown group '{token}' in policy"));
        };
        if !visited_groups.insert(token.to_string()) {
            return Err(format!("cyclic group reference '{token}'"));
        }
        let mut nets = Vec::new();
        let mut ids = BTreeSet::new();
        let mut host_ids = BTreeSet::new();
        let mut uids = BTreeSet::new();
        let mut wildcard = false;
        for m in members {
            let sub = resolve_principal(manifest, nodes, internet_nets, m, is_dst, visited_groups)?;
            wildcard |= sub.wildcard;
            ids.extend(sub.matched_nodes);
            host_ids.extend(sub.host_matched_nodes);
            uids.extend(sub.matched_user_ids);
            for cn in sub.concrete_nets {
                if !nets.contains(&cn) {
                    nets.push(cn);
                }
            }
        }
        visited_groups.remove(token);
        let wire_ips = if wildcard {
            vec!["*".to_string()]
        } else {
            nets.iter().map(ToString::to_string).collect()
        };
        return Ok(ResolvedTarget {
            wildcard,
            is_internet: false,
            wire_ips,
            concrete_nets: nets,
            matched_nodes: ids,
            host_matched_nodes: host_ids,
            matched_user_ids: uids,
        });
    }

    // Host alias or explicit IP / CIDR
    if let Ok(net) = resolve_ip_or_host_net(manifest, token) {
        let overlaps_public_internet = is_dst
            && net.prefix_len() > 0
            && internet_nets
                .iter()
                .any(|inet| prefixes_overlap(inet, &net));
        let want_v6 = matches!(net, IpNet::V6(_));
        let ids: BTreeSet<i64> = nodes
            .iter()
            .filter(|n| {
                n.routes_or_owns_prefix(&net)
                    || (overlaps_public_internet && n.is_exit_node_for_family(want_v6))
            })
            .map(|n| n.id)
            .collect();
        let host_ids: BTreeSet<i64> = nodes
            .iter()
            .filter(|n| n.owns_host_prefix(&net))
            .map(|n| n.id)
            .collect();
        return Ok(ResolvedTarget {
            wildcard: false,
            is_internet: false,
            wire_ips: vec![net.to_string()],
            concrete_nets: vec![net],
            matched_nodes: ids,
            host_matched_nodes: host_ids,
            matched_user_ids: BTreeSet::new(),
        });
    }

    // Static node name or user login
    let mut nets = Vec::new();
    let mut ids = BTreeSet::new();
    let mut uids = BTreeSet::new();
    let token_is_user = is_known_user_token(manifest, token);
    let mut known_symbol = token_is_user;
    for n in nodes {
        let by_name = n.is_static && !token_is_user && n.name.eq_ignore_ascii_case(token);
        let by_user =
            n.tags.is_empty() && n.user_logins.iter().any(|l| l.eq_ignore_ascii_case(token));
        if by_name || by_user {
            known_symbol = true;
            ids.insert(n.id);
            if by_user && n.user_id > 0 {
                uids.insert(n.user_id);
            }
            for hp in n.host_prefixes() {
                if !nets.contains(&hp) {
                    nets.push(hp);
                }
            }
        }
    }
    if !known_symbol
        && (!manifest.raw.users.is_empty() || !is_syntactically_valid_email_principal(token))
    {
        return Err(format!(
            "unknown principal, host alias, tag, group, or CIDR '{token}' in policy"
        ));
    }

    Ok(ResolvedTarget {
        wildcard: false,
        is_internet: false,
        wire_ips: nets.iter().map(ToString::to_string).collect(),
        concrete_nets: nets,
        host_matched_nodes: ids.clone(),
        matched_nodes: ids,
        matched_user_ids: uids,
    })
}

fn parse_proto_spec(
    proto: Option<&str>,
    has_specific_ports: bool,
) -> Result<Option<Vec<i32>>, String> {
    let Some(raw) = proto.map(str::trim).filter(|s| !s.is_empty()) else {
        return if has_specific_ports {
            Ok(Some(vec![PROTO_TCP, PROTO_UDP]))
        } else {
            Ok(None)
        };
    };
    if raw == "*" {
        if has_specific_ports {
            return Err(
                "ACL proto '*' includes non-port protocols; use '*' as the destination port"
                    .to_string(),
            );
        }
        return Ok(Some((1..=255).collect()));
    }
    let lower = raw.to_ascii_lowercase();
    let codes = match lower.as_str() {
        "tcp" => vec![PROTO_TCP],
        "udp" => vec![PROTO_UDP],
        "icmp" => vec![PROTO_ICMPV4, PROTO_ICMPV6],
        "icmpv4" => vec![PROTO_ICMPV4],
        "icmpv6" | "ipv6-icmp" => vec![PROTO_ICMPV6],
        "igmp" => vec![PROTO_IGMP],
        "ipv4" | "ip-in-ip" => vec![PROTO_IPV4_IN_IPV4],
        "ipv6" => vec![PROTO_IPV6_IN_IPV4],
        "gre" => vec![PROTO_GRE],
        "esp" => vec![PROTO_ESP],
        "ah" => vec![PROTO_AH],
        "sctp" => vec![PROTO_SCTP],
        other => {
            let num: u8 = other.parse().map_err(|_| {
                format!(
                    "unsupported ACL proto '{raw}': expected tcp, udp, icmp, icmpv4, icmpv6, sctp, gre, esp, ah, igmp, ipv4, or 1..=255"
                )
            })?;
            if num == 0 {
                return Err("ACL proto number 0 is invalid".to_string());
            }
            vec![i32::from(num)]
        }
    };
    let portful = codes
        .iter()
        .all(|&c| c == PROTO_TCP || c == PROTO_UDP || c == PROTO_SCTP);
    if has_specific_ports && !portful {
        return Err(format!(
            "ACL proto '{raw}' does not use L4 ports; use '*' as the destination port"
        ));
    }
    Ok(Some(codes))
}

fn parse_port_ranges(spec: &str) -> Result<(Vec<WirePortRange>, bool), String> {
    let trimmed = spec.trim();
    if trimmed == "*" {
        return Ok((
            vec![WirePortRange {
                first: 0,
                last: u16::MAX,
            }],
            false,
        ));
    }
    let mut ranges = Vec::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Err(format!("empty port item in '{spec}'"));
        }
        if let Some((a, b)) = p.split_once('-') {
            let first: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("invalid start port '{a}' in '{spec}'"))?;
            let last: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid end port '{b}' in '{spec}'"))?;
            if first == 0 || first > last {
                return Err(format!("invalid port range '{p}' in '{spec}'"));
            }
            ranges.push(WirePortRange { first, last });
        } else {
            let port: u16 = p
                .parse()
                .map_err(|_| format!("invalid port '{p}' in '{spec}'"))?;
            if port == 0 {
                return Err(format!("port 0 is invalid in '{spec}' (use '*')"));
            }
            ranges.push(WirePortRange {
                first: port,
                last: port,
            });
        }
    }
    Ok((ranges, true))
}

fn parse_grant_ip_entry(spec: &str) -> Result<(Option<Vec<i32>>, Vec<WirePortRange>), String> {
    let t = spec.trim();
    if t == "*" || t == "*:*" {
        return Ok((
            None,
            vec![WirePortRange {
                first: 0,
                last: u16::MAX,
            }],
        ));
    }
    if let Some((proto_str, port_str)) = t.split_once(':') {
        let (ranges, specific) = parse_port_ranges(port_str)?;
        let proto = parse_proto_spec(Some(proto_str), specific)?;
        return Ok((proto, ranges));
    }
    // Bare port / range (`"443"`, `"80,443"`) or bare protocol (`"icmp"`, `"tcp"`).
    if let Ok((ranges, specific)) = parse_port_ranges(t) {
        let proto = parse_proto_spec(None, specific)?;
        return Ok((proto, ranges));
    }
    let proto = parse_proto_spec(Some(t), false)?;
    Ok((
        proto,
        vec![WirePortRange {
            first: 0,
            last: u16::MAX,
        }],
    ))
}

fn connect_peers(
    per_node: &mut BTreeMap<i64, CompiledNodePolicy>,
    srcs: &BTreeSet<i64>,
    dsts: &BTreeSet<i64>,
) {
    for &s in srcs {
        for &d in dsts {
            if s != d {
                if let Some(sp) = per_node.get_mut(&s) {
                    sp.visible_peer_ids.insert(d);
                }
                if let Some(dp) = per_node.get_mut(&d) {
                    dp.visible_peer_ids.insert(s);
                }
            }
        }
    }
}

fn collect_approved_subnet_excludes(
    manifest: &ValidatedManifest,
    nodes: &[PolicyNode],
) -> Result<Vec<IpNet>, String> {
    let mut seen = HashSet::new();
    let mut subnets = Vec::new();
    for route_str in manifest.raw.auto_approvers.routes.keys() {
        let net: IpNet = route_str
            .parse()
            .map_err(|e| format!("invalid autoApprovers.routes CIDR '{route_str}': {e}"))?;
        let tr = super::manifest::validate_non_exit_route(
            net,
            manifest.raw.ipv4_pool,
            manifest.raw.ipv6_pool,
        )
        .map_err(|e| format!("autoApprovers.routes '{route_str}': {e}"))?;
        if seen.insert(tr) {
            subnets.push(tr);
        }
    }
    for n in nodes {
        for &r in &n.approved_routes {
            if r.prefix_len() > 0 && seen.insert(r) {
                subnets.push(r);
            }
        }
    }
    Ok(subnets)
}

fn compile_autogroup_self_network_rules(
    nodes: &[PolicyNode],
    src_node_ids: &BTreeSet<i64>,
    ip_proto: &Option<Vec<i32>>,
    port_ranges: &[WirePortRange],
    per_node: &mut BTreeMap<i64, CompiledNodePolicy>,
    global_rules: &mut Vec<WireFilterRule>,
) {
    let mut matched_src_by_uid: BTreeMap<i64, Vec<&PolicyNode>> = BTreeMap::new();
    for n in nodes {
        if src_node_ids.contains(&n.id) && n.tags.is_empty() && n.user_id > 0 {
            matched_src_by_uid.entry(n.user_id).or_default().push(n);
        }
    }
    for (uid, src_user_nodes) in matched_src_by_uid {
        let dst_user_nodes: Vec<&PolicyNode> = nodes
            .iter()
            .filter(|n| n.tags.is_empty() && n.user_id == uid)
            .collect();
        let src_ids: BTreeSet<i64> = src_user_nodes.iter().map(|n| n.id).collect();
        let dst_ids: BTreeSet<i64> = dst_user_nodes.iter().map(|n| n.id).collect();
        connect_peers(per_node, &src_ids, &dst_ids);
        let src_ips: Vec<String> = src_user_nodes
            .iter()
            .flat_map(|n| n.host_prefixes())
            .map(|p| p.to_string())
            .collect();
        let dst_ips: Vec<String> = dst_user_nodes
            .iter()
            .flat_map(|n| n.host_prefixes())
            .map(|p| p.to_string())
            .collect();
        if src_ips.is_empty() || dst_ips.is_empty() {
            continue;
        }
        let mut dst_ports = Vec::with_capacity(dst_ips.len() * port_ranges.len());
        for dip in &dst_ips {
            for pr in port_ranges {
                dst_ports.push(WireDstPort {
                    ip: dip.clone(),
                    ports: pr.clone(),
                });
            }
        }
        let net_rule = WireFilterRule::Network {
            src_ips,
            ip_proto: ip_proto.clone(),
            dst_ports,
        };
        global_rules.push(net_rule.clone());
        for &nid in &dst_ids {
            if let Some(np) = per_node.get_mut(&nid) {
                np.packet_filter.push(net_rule.clone());
            }
        }
    }
}

/// Compile `manifest.raw.acls` and `manifest.raw.grants` over `nodes` into per-node peer visibility
/// sets and per-recipient `MapResponse.PacketFilter` rules, plus the global ruleset for offline
/// policy testing.
pub fn compile_policy(
    manifest: &ValidatedManifest,
    nodes: &[PolicyNode],
) -> Result<CompiledTailnetPolicy, String> {
    let subnet_excludes = collect_approved_subnet_excludes(manifest, nodes)?;
    let internet_nets = autogroup_internet_prefixes(
        manifest.raw.ipv4_pool,
        manifest.raw.ipv6_pool,
        &subnet_excludes,
    );
    let mut per_node: BTreeMap<i64, CompiledNodePolicy> = nodes
        .iter()
        .map(|n| (n.id, CompiledNodePolicy::default()))
        .collect();
    let mut global_rules: Vec<WireFilterRule> = Vec::new();
    let mut relay_visibility_pairs: Vec<(BTreeSet<i64>, BTreeSet<i64>)> = Vec::new();

    // Validate autoApprovers principals up front (route CIDRs were validated in `collect_approved_subnet_excludes`).
    for principals in manifest.raw.auto_approvers.routes.values() {
        for p in principals {
            drop(resolve_principal(
                manifest,
                nodes,
                &internet_nets,
                p,
                false,
                &mut HashSet::new(),
            )?);
        }
    }
    for p in &manifest.raw.auto_approvers.exit_node {
        drop(resolve_principal(
            manifest,
            nodes,
            &internet_nets,
            p,
            false,
            &mut HashSet::new(),
        )?);
    }

    // 1. Compile classic `acls`
    for (idx, rule) in manifest.raw.acls.iter().enumerate() {
        if !rule.action.eq_ignore_ascii_case("accept") {
            return Err(format!(
                "ACL rule #{}: unsupported action '{}' (only 'accept' is valid in Tailscale ACLs)",
                idx + 1,
                rule.action
            ));
        }
        if rule.src.is_empty() || rule.dst.is_empty() {
            return Err(format!(
                "ACL rule #{}: 'src' and 'dst' must be non-empty",
                idx + 1
            ));
        }

        let mut src_wildcard = false;
        let mut src_wire_ips: Vec<String> = Vec::new();
        let mut src_node_ids = BTreeSet::new();
        let mut src_host_node_ids = BTreeSet::new();
        for s in &rule.src {
            let res = resolve_principal(
                manifest,
                nodes,
                &internet_nets,
                s,
                false,
                &mut HashSet::new(),
            )?;
            src_wildcard |= res.wildcard;
            src_node_ids.extend(res.matched_nodes);
            src_host_node_ids.extend(res.host_matched_nodes);
            for ip in res.wire_ips {
                if !src_wire_ips.contains(&ip) {
                    src_wire_ips.push(ip);
                }
            }
        }
        if src_wildcard {
            src_wire_ips = vec!["*".to_string()];
        }

        for dst_entry in &rule.dst {
            let (dst_target_raw, port_spec) = dst_entry.rsplit_once(':').ok_or_else(|| {
                format!(
                    "ACL rule #{}: destination '{dst_entry}' missing ':<ports>' suffix (e.g. '{dst_entry}:*')",
                    idx + 1
                )
            })?;
            let (port_ranges, has_specific_ports) = parse_port_ranges(port_spec)?;
            let ip_proto = parse_proto_spec(rule.proto.as_deref(), has_specific_ports)?;

            if dst_target_raw.trim().eq_ignore_ascii_case("autogroup:self") {
                compile_autogroup_self_network_rules(
                    nodes,
                    &src_host_node_ids,
                    &ip_proto,
                    &port_ranges,
                    &mut per_node,
                    &mut global_rules,
                );
                continue;
            }

            let dst_res = resolve_principal(
                manifest,
                nodes,
                &internet_nets,
                dst_target_raw,
                true,
                &mut HashSet::new(),
            )?;
            connect_peers(&mut per_node, &src_node_ids, &dst_res.matched_nodes);

            if src_wire_ips.is_empty() || dst_res.wire_ips.is_empty() {
                continue;
            }
            let mut dst_ports = Vec::with_capacity(dst_res.wire_ips.len() * port_ranges.len());
            for dip in &dst_res.wire_ips {
                for pr in &port_ranges {
                    dst_ports.push(WireDstPort {
                        ip: dip.clone(),
                        ports: pr.clone(),
                    });
                }
            }
            let net_rule = WireFilterRule::Network {
                src_ips: src_wire_ips.clone(),
                ip_proto: ip_proto.clone(),
                dst_ports,
            };
            global_rules.push(net_rule.clone());

            let recipients: BTreeSet<i64> = if dst_res.wildcard {
                nodes.iter().map(|n| n.id).collect()
            } else if dst_res.is_internet {
                nodes
                    .iter()
                    .filter(|n| n.is_exit_node())
                    .map(|n| n.id)
                    .collect()
            } else {
                dst_res.matched_nodes.clone()
            };
            for rid in recipients {
                if let Some(np) = per_node.get_mut(&rid) {
                    np.packet_filter.push(net_rule.clone());
                }
            }
        }
    }

    // 2. Compile `grants` per destination target so mixed `dst` arrays (`["tag:home", "autogroup:internet"]`)
    //    route internet rules exclusively to exit nodes and peer rules exclusively to matched peers.
    for (idx, grant) in manifest.raw.grants.iter().enumerate() {
        if grant.src.is_empty() || grant.dst.is_empty() {
            return Err(format!(
                "grant #{}: 'src' and 'dst' must be non-empty",
                idx + 1
            ));
        }
        if grant.ip.is_empty() && grant.app.is_empty() {
            return Err(format!(
                "grant #{}: must specify at least one of 'ip' or 'app'",
                idx + 1
            ));
        }

        let mut src_wildcard = false;
        let mut src_wire_ips: Vec<String> = Vec::new();
        let mut src_concrete_nets: Vec<IpNet> = Vec::new();
        let mut src_node_ids = BTreeSet::new();
        let mut src_host_node_ids = BTreeSet::new();
        for s in &grant.src {
            let res = resolve_principal(
                manifest,
                nodes,
                &internet_nets,
                s,
                false,
                &mut HashSet::new(),
            )?;
            src_wildcard |= res.wildcard;
            src_node_ids.extend(res.matched_nodes);
            src_host_node_ids.extend(res.host_matched_nodes);
            for ip in res.wire_ips {
                if !src_wire_ips.contains(&ip) {
                    src_wire_ips.push(ip);
                }
            }
            for cn in res.concrete_nets {
                if !src_concrete_nets.contains(&cn) {
                    src_concrete_nets.push(cn);
                }
            }
        }
        if src_wildcard {
            src_wire_ips = vec!["*".to_string()];
        }

        let mut parsed_grant_ips = Vec::with_capacity(grant.ip.len());
        for ip_entry in &grant.ip {
            parsed_grant_ips.push(parse_grant_ip_entry(ip_entry)?);
        }

        for d in &grant.dst {
            if d.trim().eq_ignore_ascii_case("autogroup:self") {
                for (ip_proto, port_ranges) in &parsed_grant_ips {
                    compile_autogroup_self_network_rules(
                        nodes,
                        &src_host_node_ids,
                        ip_proto,
                        port_ranges,
                        &mut per_node,
                        &mut global_rules,
                    );
                }
                if !grant.app.is_empty() {
                    let mut matched_src_by_uid: BTreeMap<i64, Vec<&PolicyNode>> = BTreeMap::new();
                    for n in nodes {
                        if src_host_node_ids.contains(&n.id) && n.tags.is_empty() && n.user_id > 0 {
                            matched_src_by_uid.entry(n.user_id).or_default().push(n);
                        }
                    }
                    for (uid, src_user_nodes) in matched_src_by_uid {
                        let dst_user_nodes: Vec<&PolicyNode> = nodes
                            .iter()
                            .filter(|n| n.tags.is_empty() && n.user_id == uid)
                            .collect();
                        let src_ids: BTreeSet<i64> = src_user_nodes.iter().map(|n| n.id).collect();
                        let dst_ids: BTreeSet<i64> = dst_user_nodes.iter().map(|n| n.id).collect();
                        connect_peers(&mut per_node, &src_ids, &dst_ids);
                        let s_ips: Vec<String> = src_user_nodes
                            .iter()
                            .flat_map(|n| n.host_prefixes())
                            .map(|p| p.to_string())
                            .collect();
                        let d_nets: Vec<IpNet> = dst_user_nodes
                            .iter()
                            .flat_map(|n| n.host_prefixes())
                            .collect();
                        if s_ips.is_empty() || d_nets.is_empty() {
                            continue;
                        }
                        let app_rule = WireFilterRule::App {
                            src_ips: s_ips,
                            cap_grant: vec![WireCapGrant {
                                dsts: d_nets,
                                cap_map: grant.app.clone(),
                            }],
                        };
                        global_rules.push(app_rule.clone());
                        for &nid in &dst_ids {
                            if let Some(np) = per_node.get_mut(&nid) {
                                np.packet_filter.push(app_rule.clone());
                            }
                        }
                    }
                }
                continue;
            }

            let dst_res = resolve_principal(
                manifest,
                nodes,
                &internet_nets,
                d,
                true,
                &mut HashSet::new(),
            )?;
            let dst_wire_ips = if dst_res.wildcard {
                vec!["*".to_string()]
            } else {
                dst_res.wire_ips
            };

            connect_peers(&mut per_node, &src_node_ids, &dst_res.matched_nodes);

            let dst_recipients: BTreeSet<i64> = if dst_res.wildcard {
                nodes.iter().map(|n| n.id).collect()
            } else if dst_res.is_internet {
                nodes
                    .iter()
                    .filter(|n| n.is_exit_node())
                    .map(|n| n.id)
                    .collect()
            } else {
                dst_res.matched_nodes.clone()
            };

            for (ip_proto, port_ranges) in &parsed_grant_ips {
                if src_wire_ips.is_empty() || dst_wire_ips.is_empty() {
                    continue;
                }
                let mut dst_ports = Vec::with_capacity(dst_wire_ips.len() * port_ranges.len());
                for dip in &dst_wire_ips {
                    for pr in port_ranges {
                        dst_ports.push(WireDstPort {
                            ip: dip.clone(),
                            ports: pr.clone(),
                        });
                    }
                }
                let net_rule = WireFilterRule::Network {
                    src_ips: src_wire_ips.clone(),
                    ip_proto: ip_proto.clone(),
                    dst_ports,
                };
                global_rules.push(net_rule.clone());
                for &rid in &dst_recipients {
                    if let Some(np) = per_node.get_mut(&rid) {
                        np.packet_filter.push(net_rule.clone());
                    }
                }
            }

            if !grant.app.is_empty()
                && !src_wire_ips.is_empty()
                && !dst_res.concrete_nets.is_empty()
            {
                let app_rule = WireFilterRule::App {
                    src_ips: src_wire_ips.clone(),
                    cap_grant: vec![WireCapGrant {
                        dsts: dst_res.concrete_nets.clone(),
                        cap_map: grant.app.clone(),
                    }],
                };
                global_rules.push(app_rule.clone());
                for &rid in &dst_recipients {
                    if let Some(np) = per_node.get_mut(&rid) {
                        np.packet_filter.push(app_rule.clone());
                    }
                }

                if let Some(relay_vals) = grant.app.get(CAP_RELAY) {
                    relay_visibility_pairs.push((
                        src_host_node_ids.clone(),
                        dst_res.host_matched_nodes.clone(),
                    ));
                    let relay_server_src_ips: Vec<String> = dst_res
                        .concrete_nets
                        .iter()
                        .map(ToString::to_string)
                        .collect();
                    if !relay_server_src_ips.is_empty() && !src_concrete_nets.is_empty() {
                        let mut target_map = BTreeMap::new();
                        target_map.insert(CAP_RELAY_TARGET.to_string(), relay_vals.clone());
                        let synth_target_rule = WireFilterRule::App {
                            src_ips: relay_server_src_ips,
                            cap_grant: vec![WireCapGrant {
                                dsts: src_concrete_nets.clone(),
                                cap_map: target_map,
                            }],
                        };
                        global_rules.push(synth_target_rule.clone());
                        let client_recipients: BTreeSet<i64> = if src_wildcard {
                            nodes.iter().map(|n| n.id).collect()
                        } else {
                            src_host_node_ids.clone()
                        };
                        for rid in client_recipients {
                            if let Some(np) = per_node.get_mut(&rid) {
                                np.packet_filter.push(synth_target_rule.clone());
                                if !dst_recipients.contains(&rid) {
                                    np.packet_filter.push(app_rule.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Ensure UDP Peer Relay servers and every peer already visible to an authorized relay client
    // are mutually visible in `Peers` (so `RelayAllocAuthorizer` and `CallMeMaybeVia` succeed even
    // on asymmetric initiator->target grants) without leaking transitive visibility between
    // unrelated relay clients sharing the same relay server.
    if !relay_visibility_pairs.is_empty() {
        let pre_relay_visible: BTreeMap<i64, BTreeSet<i64>> = per_node
            .iter()
            .map(|(&id, np)| (id, np.visible_peer_ids.clone()))
            .collect();
        for (relay_srcs, relay_servers) in relay_visibility_pairs {
            for &s in &relay_srcs {
                if let Some(targets_of_s) = pre_relay_visible.get(&s) {
                    connect_peers(&mut per_node, targets_of_s, &relay_servers);
                }
            }
        }
    }

    Ok(CompiledTailnetPolicy {
        per_node,
        global_rules,
    })
}

fn build_offline_policy_nodes(manifest: &ValidatedManifest) -> Vec<PolicyNode> {
    let mut nodes: Vec<PolicyNode> = manifest
        .nodes
        .iter()
        .map(|sn| {
            let mut pn = PolicyNode {
                id: sn.id,
                is_static: true,
                name: sn.name.clone(),
                user_id: sn.user_id,
                user_logins: user_logins_for(manifest, sn.user_id),
                ipv4: sn.ipv4,
                ipv6: sn.ipv6,
                tags: sn.tags.clone(),
                approved_routes: sn.approved_routes.clone(),
            };
            pn.approved_routes =
                compute_approved_routes(manifest, &pn, &sn.approved_routes, &sn.approved_routes);
            pn
        })
        .collect();

    // Synthesize deterministic ephemeral nodes for tags/users referenced in `tagOwners`,
    // `bootstrap_keys`, `groups`, `acls`, `grants`, or `tests` that do not yet have a concrete
    // static node — allowing `keel-control check` to validate pure policy HuJSON files and
    // pre-enrollment GitOps manifests directly.
    let mut used_v4: HashSet<Ipv4Addr> = nodes.iter().map(|n| n.ipv4).collect();
    let mut used_v6: HashSet<Ipv6Addr> = nodes.iter().filter_map(|n| n.ipv6).collect();
    used_v4.insert(Ipv4Addr::new(100, 100, 100, 100));
    let mut next_synth_id: i64 = nodes
        .iter()
        .map(|n| n.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1000);
    let mut next_offset: u32 = 1;
    let base_u32 = u32::from(manifest.raw.ipv4_pool.network());
    let bcast_u32 = u32::from(manifest.raw.ipv4_pool.broadcast());
    let mut alloc_synth_v4 = || -> Ipv4Addr {
        loop {
            let cand_u32 = base_u32
                .saturating_add(0x003f_0000)
                .wrapping_add(next_offset);
            next_offset = next_offset.saturating_add(1);
            let ip = if cand_u32 > base_u32
                && cand_u32 < bcast_u32
                && !super::manifest::is_reserved_tailnet_v4(Ipv4Addr::from(cand_u32))
            {
                Ipv4Addr::from(cand_u32)
            } else {
                Ipv4Addr::new(
                    100,
                    127,
                    ((next_offset >> 8) & 0xff) as u8,
                    (next_offset & 0xff).max(1) as u8,
                )
            };
            if used_v4.insert(ip) {
                return ip;
            }
        }
    };
    let synth_v6_pool = manifest
        .raw
        .ipv6_pool
        .unwrap_or_else(super::manifest::default_ula_v6_pool)
        .trunc();
    let base_v6 = u128::from(synth_v6_pool.network());
    let mut next_v6_offset: u128 = 0x1000;
    let mut alloc_synth_v6 = || -> Option<Ipv6Addr> {
        for _ in 0..65_535 {
            next_v6_offset = next_v6_offset.saturating_add(1);
            let cand = Ipv6Addr::from(base_v6.wrapping_add(next_v6_offset));
            if synth_v6_pool.contains(&cand)
                && !super::manifest::is_invalid_tailnet_v6(cand)
                && used_v6.insert(cand)
            {
                return Some(cand);
            }
        }
        None
    };

    let mut referenced_tags: BTreeSet<String> = manifest.raw.tag_owners.keys().cloned().collect();
    for bk in &manifest.bootstrap_keys {
        for t in &bk.tags {
            referenced_tags.insert(t.clone());
        }
    }
    let allow_implicit_users = manifest.raw.users.is_empty();
    let mut referenced_users: BTreeSet<String> = manifest
        .users
        .iter()
        .map(|u| u.login_name.clone())
        .collect();
    for members in manifest.raw.groups.values() {
        for m in members {
            if m.starts_with("tag:") {
                referenced_tags.insert(m.clone());
            } else if allow_implicit_users && is_syntactically_valid_email_principal(m) {
                referenced_users.insert(m.clone());
            }
        }
    }
    for rule in &manifest.raw.acls {
        for s in &rule.src {
            if s.starts_with("tag:") {
                referenced_tags.insert(s.clone());
            } else if allow_implicit_users && is_syntactically_valid_email_principal(s) {
                referenced_users.insert(s.clone());
            }
        }
        for d in &rule.dst {
            if let Some((lhs, _)) = d.rsplit_once(':') {
                if lhs.starts_with("tag:") {
                    referenced_tags.insert(lhs.to_string());
                } else if allow_implicit_users && is_syntactically_valid_email_principal(lhs) {
                    referenced_users.insert(lhs.to_string());
                }
            }
        }
    }
    for grant in &manifest.raw.grants {
        for entry in grant.src.iter().chain(grant.dst.iter()) {
            if entry.starts_with("tag:") {
                referenced_tags.insert(entry.clone());
            } else if allow_implicit_users && is_syntactically_valid_email_principal(entry) {
                referenced_users.insert(entry.clone());
            }
        }
    }
    for t in &manifest.raw.tests {
        if t.src.starts_with("tag:") {
            referenced_tags.insert(t.src.clone());
        } else if allow_implicit_users && is_syntactically_valid_email_principal(&t.src) {
            referenced_users.insert(t.src.clone());
        }
        for entry in t.accept.iter().chain(t.deny.iter()) {
            if let Some((lhs, _)) = entry.rsplit_once(':') {
                if lhs.starts_with("tag:") {
                    referenced_tags.insert(lhs.to_string());
                } else if allow_implicit_users && is_syntactically_valid_email_principal(lhs) {
                    referenced_users.insert(lhs.to_string());
                }
            }
        }
    }

    for tag in referenced_tags {
        if super::manifest::validate_tag(&tag).is_ok()
            && !nodes
                .iter()
                .any(|n| n.tags.iter().any(|t| t.eq_ignore_ascii_case(&tag)))
        {
            next_synth_id = next_synth_id.saturating_add(1);
            nodes.push(PolicyNode {
                id: next_synth_id,
                is_static: true,
                name: format!("synth-{}", tag.trim_start_matches("tag:")),
                user_id: 0,
                user_logins: Vec::new(),
                ipv4: alloc_synth_v4(),
                ipv6: alloc_synth_v6(),
                tags: vec![tag],
                approved_routes: Vec::new(),
            });
        }
    }

    let mut next_synth_uid: i64 = manifest
        .users
        .iter()
        .map(|u| u.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1000);
    for user_login in referenced_users {
        let already = nodes.iter().any(|n| {
            n.tags.is_empty()
                && n.user_logins
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case(&user_login))
        });
        if !already {
            next_synth_id = next_synth_id.saturating_add(1);
            let uid = manifest
                .users
                .iter()
                .find(|u| u.login_name.eq_ignore_ascii_case(&user_login))
                .map(|u| u.id)
                .unwrap_or_else(|| {
                    next_synth_uid = next_synth_uid.saturating_add(1);
                    next_synth_uid
                });
            let lower = user_login.to_ascii_lowercase();
            let mut logins = vec![lower.clone()];
            if let Some((lhs, _)) = lower.split_once('@')
                && !lhs.is_empty()
                && unambiguous_user_lhs(manifest, lhs)
            {
                logins.push(lhs.to_string());
            }
            nodes.push(PolicyNode {
                id: next_synth_id,
                is_static: true,
                name: format!("synth-user-{next_synth_id}"),
                user_id: uid,
                user_logins: logins,
                ipv4: alloc_synth_v4(),
                ipv6: alloc_synth_v6(),
                tags: Vec::new(),
                approved_routes: Vec::new(),
            });
        }
    }

    nodes
}

fn resolve_test_ips(
    manifest: &ValidatedManifest,
    nodes: &[PolicyNode],
    internet_nets: &[IpNet],
    token: &str,
) -> Result<Vec<IpAddr>, String> {
    let clean = token
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(token.trim());
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    if let Some(aliased) = manifest.raw.hosts.get(clean)
        && let Ok(ip) = aliased.trim().parse::<IpAddr>()
    {
        return Ok(vec![ip]);
    }
    let res = resolve_principal(
        manifest,
        nodes,
        internet_nets,
        clean,
        true,
        &mut HashSet::new(),
    )?;
    let mut ips = Vec::new();
    for net in res.concrete_nets {
        let ip = net.addr();
        if !ip.is_unspecified() && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return Err(format!(
            "policy test principal '{token}' did not resolve to any concrete IP address"
        ));
    }
    Ok(ips)
}

fn test_protos_for(proto_opt: Option<&str>) -> Result<Vec<ts_packetfilter::IpProto>, String> {
    match parse_proto_spec(proto_opt, false)? {
        None => Ok(vec![
            ts_packetfilter::IpProto::TCP,
            ts_packetfilter::IpProto::UDP,
        ]),
        Some(codes) => Ok(codes
            .into_iter()
            .map(|c| ts_packetfilter::IpProto::from(i64::from(c)))
            .collect()),
    }
}

fn exact_sample_ports(pr: &WirePortRange, rules: &[WireFilterRule]) -> Vec<u16> {
    if pr.first == pr.last {
        return vec![pr.first];
    }
    let lo = pr.first.max(1);
    let hi = pr.last;
    if lo > hi {
        return vec![pr.first];
    }
    let mut pts = BTreeSet::new();
    pts.insert(lo);
    pts.insert(hi);
    for rule in rules {
        if let WireFilterRule::Network { dst_ports, .. } = rule {
            for dp in dst_ports {
                let a = dp.ports.first.max(1);
                let b = dp.ports.last;
                for cand in [a, b, a.saturating_sub(1).max(1), b.saturating_add(1)] {
                    if cand >= lo && cand <= hi {
                        pts.insert(cand);
                    }
                }
            }
        }
    }
    pts.into_iter().collect()
}

fn build_bart_filter(
    rules: &[WireFilterRule],
) -> Result<ts_packetfilter::bart::BartFilter, String> {
    let wire_json = serde_json::to_string(rules)
        .map_err(|e| format!("serialize compiled PacketFilter JSON: {e}"))?;
    let parsed_wire: Vec<ts_packetfilter::wire::FilterRule<'_>> = serde_json::from_str(&wire_json)
        .map_err(|e| format!("ts_packetfilter wire round-trip failed: {e}"))?;
    let mut storage = ts_packetfilter::bart::BartFilter::default();
    ts_packetfilter::serde_state::convert_and_apply_update(
        &mut storage,
        Some(&parsed_wire),
        &BTreeMap::new(),
    );
    Ok(storage)
}

fn direct_owner_nodes_for_ip(nodes: &[PolicyNode], ip: IpAddr) -> Vec<i64> {
    let ip_net = IpNet::from(ip);
    nodes
        .iter()
        .filter(|n| {
            n.host_prefixes().contains(&ip_net)
                || n.approved_routes
                    .iter()
                    .any(|r| r.prefix_len() > 0 && r.contains(&ip_net))
        })
        .map(|n| n.id)
        .collect()
}

/// Compile ACLs & grants, round-trip wire JSON through `ts_packetfilter::wire::FilterRule` into
/// `ts_packetfilter::bart::BartFilter`, and execute all declarative `tests` in `validated`.
pub fn check_manifest_with_summary(
    validated: &ValidatedManifest,
) -> Result<PolicyCheckSummary, String> {
    let nodes = build_offline_policy_nodes(validated);
    let compiled = compile_policy(validated, &nodes)?;
    let storage = build_bart_filter(&compiled.global_rules)?;

    let mut per_node_filters: BTreeMap<i64, ts_packetfilter::bart::BartFilter> = BTreeMap::new();
    for (&nid, np) in &compiled.per_node {
        per_node_filters.insert(nid, build_bart_filter(&np.packet_filter)?);
    }

    let subnet_excludes = collect_approved_subnet_excludes(validated, &nodes)?;
    let internet_nets = autogroup_internet_prefixes(
        validated.raw.ipv4_pool,
        validated.raw.ipv6_pool,
        &subnet_excludes,
    );
    let mut assertions_checked = 0usize;

    for (t_idx, test_case) in validated.raw.tests.iter().enumerate() {
        let protos = test_protos_for(test_case.proto.as_deref())?;
        let src_ips = resolve_test_ips(validated, &nodes, &internet_nets, &test_case.src)?;

        for accept_dst in &test_case.accept {
            let (dst_host, port_str) = accept_dst.rsplit_once(':').ok_or_else(|| {
                format!(
                    "ACL test #{}: accept target '{accept_dst}' missing ':<port>'",
                    t_idx + 1
                )
            })?;
            let (port_ranges, _) = parse_port_ranges(port_str)?;
            let dst_ips = resolve_test_ips(validated, &nodes, &internet_nets, dst_host)?;
            let mut target_assertions = 0usize;
            for &src in &src_ips {
                let src_owners = direct_owner_nodes_for_ip(&nodes, src);
                for &dst in &dst_ips {
                    if src.is_ipv4() != dst.is_ipv4() {
                        continue;
                    }
                    let dst_owners = direct_owner_nodes_for_ip(&nodes, dst);
                    for pr in &port_ranges {
                        let sample_ports = exact_sample_ports(pr, &compiled.global_rules);
                        for port in sample_ports {
                            for &ip_proto in &protos {
                                if (ip_proto == ts_packetfilter::IpProto::ICMP && src.is_ipv6())
                                    || (ip_proto == ts_packetfilter::IpProto::ICMPV6
                                        && src.is_ipv4())
                                {
                                    continue;
                                }
                                target_assertions += 1;
                                assertions_checked += 1;
                                let pkt = ts_packetfilter::PacketInfo {
                                    src,
                                    dst,
                                    ip_proto,
                                    port,
                                    l4: ts_packetfilter::L4Header::Unknown,
                                };
                                if !storage.can_access(&pkt, []) {
                                    return Err(format!(
                                        "ACL test #{} FAILED: expected ACCEPT for '{}' ({src}) -> '{accept_dst}' ({dst}:{port}, proto={ip_proto:?}), got DENY",
                                        t_idx + 1,
                                        test_case.src
                                    ));
                                }
                                for &dst_nid in &dst_owners {
                                    if let Some(nf) = per_node_filters.get(&dst_nid)
                                        && !nf.can_access(&pkt, [])
                                    {
                                        return Err(format!(
                                            "ACL test #{} FAILED: per-node PacketFilter on node {dst_nid} denied '{}' ({src}) -> '{accept_dst}' ({dst}:{port}, proto={ip_proto:?})",
                                            t_idx + 1,
                                            test_case.src
                                        ));
                                    }
                                    if let Some(np) = compiled.per_node.get(&dst_nid) {
                                        for &src_nid in &src_owners {
                                            if src_nid != dst_nid
                                                && !np.visible_peer_ids.contains(&src_nid)
                                            {
                                                return Err(format!(
                                                    "ACL test #{} FAILED: source node {src_nid} is missing from visible_peer_ids of destination node {dst_nid}",
                                                    t_idx + 1
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if target_assertions == 0 {
                return Err(format!(
                    "ACL test #{} FAILED: accept target '{}' -> '{accept_dst}' evaluated 0 compatible IP/protocol pairs",
                    t_idx + 1,
                    test_case.src
                ));
            }
        }

        for deny_dst in &test_case.deny {
            let (dst_host, port_str) = deny_dst.rsplit_once(':').ok_or_else(|| {
                format!(
                    "ACL test #{}: deny target '{deny_dst}' missing ':<port>'",
                    t_idx + 1
                )
            })?;
            let (port_ranges, _) = parse_port_ranges(port_str)?;
            let dst_ips = resolve_test_ips(validated, &nodes, &internet_nets, dst_host)?;
            let mut target_assertions = 0usize;
            for &src in &src_ips {
                for &dst in &dst_ips {
                    if src.is_ipv4() != dst.is_ipv4() {
                        continue;
                    }
                    let dst_owners = direct_owner_nodes_for_ip(&nodes, dst);
                    for pr in &port_ranges {
                        let sample_ports = exact_sample_ports(pr, &compiled.global_rules);
                        for port in sample_ports {
                            for &ip_proto in &protos {
                                if (ip_proto == ts_packetfilter::IpProto::ICMP && src.is_ipv6())
                                    || (ip_proto == ts_packetfilter::IpProto::ICMPV6
                                        && src.is_ipv4())
                                {
                                    continue;
                                }
                                target_assertions += 1;
                                assertions_checked += 1;
                                let pkt = ts_packetfilter::PacketInfo {
                                    src,
                                    dst,
                                    ip_proto,
                                    port,
                                    l4: ts_packetfilter::L4Header::Unknown,
                                };
                                if storage.can_access(&pkt, []) {
                                    return Err(format!(
                                        "ACL test #{} FAILED: expected DENY for '{}' ({src}) -> '{deny_dst}' ({dst}:{port}, proto={ip_proto:?}), got ACCEPT",
                                        t_idx + 1,
                                        test_case.src
                                    ));
                                }
                                for &dst_nid in &dst_owners {
                                    if let Some(nf) = per_node_filters.get(&dst_nid)
                                        && nf.can_access(&pkt, [])
                                    {
                                        return Err(format!(
                                            "ACL test #{} FAILED: per-node PacketFilter on node {dst_nid} accepted '{}' ({src}) -> '{deny_dst}' ({dst}:{port}, proto={ip_proto:?})",
                                            t_idx + 1,
                                            test_case.src
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if target_assertions == 0 {
                return Err(format!(
                    "ACL test #{} FAILED: deny target '{}' -> '{deny_dst}' evaluated 0 compatible IP/protocol pairs",
                    t_idx + 1,
                    test_case.src
                ));
            }
        }
    }

    Ok(PolicyCheckSummary {
        compiled_rules: compiled.global_rules.len(),
        test_blocks: validated.raw.tests.len(),
        assertions_checked,
    })
}

pub fn validate_and_run_manifest_tests(validated: &ValidatedManifest) -> Result<(), String> {
    let _ = check_manifest_with_summary(validated)?;
    Ok(())
}
