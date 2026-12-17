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
    wire::{WireCapGrant, WireDstPort, WireFilterRule, WirePortRange},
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

/// Lightweight node view consumed by the policy compiler for both static manifest nodes and live
/// `bootstrap_keys`-enrolled dynamic sessions.
#[derive(Debug, Clone)]
pub struct PolicyNode {
    pub id: i64,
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

    pub fn routes_or_owns_prefix(&self, target: &IpNet) -> bool {
        self.host_prefixes()
            .iter()
            .chain(self.approved_routes.iter())
            .any(|owned| prefixes_overlap(owned, target))
    }
}

/// Per-recipient compiled peer visibility and `MapResponse.PacketFilter` payload.
#[derive(Debug, Clone, Default)]
pub struct CompiledNodePolicy {
    pub visible_peer_ids: BTreeSet<i64>,
    pub packet_filter: Vec<WireFilterRule>,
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
/// link-local, multicast/reserved, ULA, and the configured tailnet address pools.
pub fn autogroup_internet_prefixes(v4_pool: Ipv4Net, v6_pool: Option<Ipv6Net>) -> Vec<IpNet> {
    let mut v4_excludes = vec![
        Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
        Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
        Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
        Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
        Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
        Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 3),
        v4_pool.trunc(),
    ];
    v4_excludes.sort();
    v4_excludes.dedup();
    let mut v4_out = Vec::new();
    subtract_v4(
        Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0),
        &v4_excludes,
        &mut v4_out,
    );

    let mut v6_excludes = vec![
        Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 127),
        Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    if let Some(pool6) = v6_pool {
        v6_excludes.push(pool6.trunc());
    }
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
    if node.name.eq_ignore_ascii_case(p) {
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
    let mut out: Vec<IpNet> = static_approved.iter().map(IpNet::trunc).collect();
    for adv_raw in advertised {
        if adv_raw.prefix_len() == 1 {
            continue;
        }
        let adv = adv_raw.trunc();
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
                        .map(|n| n.trunc().contains(&adv))
                        .unwrap_or(false)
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
        let mut uids = BTreeSet::new();
        let mut wildcard = false;
        for m in members {
            let sub = resolve_principal(manifest, nodes, internet_nets, m, is_dst, visited_groups)?;
            wildcard |= sub.wildcard;
            ids.extend(sub.matched_nodes);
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
            matched_user_ids: uids,
        });
    }

    // Host alias or explicit IP / CIDR
    if let Ok(net) = resolve_ip_or_host_net(manifest, token) {
        let ids: BTreeSet<i64> = nodes
            .iter()
            .filter(|n| n.routes_or_owns_prefix(&net))
            .map(|n| n.id)
            .collect();
        return Ok(ResolvedTarget {
            wildcard: false,
            is_internet: false,
            wire_ips: vec![net.to_string()],
            concrete_nets: vec![net],
            matched_nodes: ids,
            matched_user_ids: BTreeSet::new(),
        });
    }

    // Node name or user login
    let mut nets = Vec::new();
    let mut ids = BTreeSet::new();
    let mut uids = BTreeSet::new();
    let mut known_symbol = manifest.users.iter().any(|u| {
        u.login_name.eq_ignore_ascii_case(token)
            || u.login_name
                .split('@')
                .next()
                .is_some_and(|lhs| lhs.eq_ignore_ascii_case(token))
    });
    for n in nodes {
        let by_name = n.name.eq_ignore_ascii_case(token);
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
    if !known_symbol && !token.contains('@') {
        return Err(format!(
            "unknown principal, host alias, tag, group, or CIDR '{token}' in policy"
        ));
    }

    Ok(ResolvedTarget {
        wildcard: false,
        is_internet: false,
        wire_ips: nets.iter().map(ToString::to_string).collect(),
        concrete_nets: nets,
        matched_nodes: ids,
        matched_user_ids: uids,
    })
}

fn parse_proto_spec(
    proto: Option<&str>,
    has_specific_ports: bool,
) -> Result<Option<Vec<i32>>, String> {
    let Some(raw) = proto.map(str::trim).filter(|s| !s.is_empty() && *s != "*") else {
        return if has_specific_ports {
            Ok(Some(vec![PROTO_TCP, PROTO_UDP]))
        } else {
            Ok(None)
        };
    };
    let lower = raw.to_ascii_lowercase();
    let codes = match lower.as_str() {
        "tcp" => vec![PROTO_TCP],
        "udp" => vec![PROTO_UDP],
        "icmp" => vec![PROTO_ICMPV4, PROTO_ICMPV6],
        "icmpv4" => vec![PROTO_ICMPV4],
        "icmpv6" => vec![PROTO_ICMPV6],
        "igmp" => vec![PROTO_IGMP],
        "ipv4" | "ip-in-ip" => vec![PROTO_IPV4_IN_IPV4],
        "ipv6" | "ipv6-icmp" => vec![PROTO_IPV6_IN_IPV4],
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

/// Compile `manifest.raw.acls` and `manifest.raw.grants` over `nodes` into per-node peer visibility
/// sets and per-recipient `MapResponse.PacketFilter` rules, plus the global ruleset for offline
/// policy testing.
pub fn compile_policy(
    manifest: &ValidatedManifest,
    nodes: &[PolicyNode],
) -> Result<CompiledTailnetPolicy, String> {
    let internet_nets = autogroup_internet_prefixes(manifest.raw.ipv4_pool, manifest.raw.ipv6_pool);
    let mut per_node: BTreeMap<i64, CompiledNodePolicy> = nodes
        .iter()
        .map(|n| (n.id, CompiledNodePolicy::default()))
        .collect();
    let mut global_rules: Vec<WireFilterRule> = Vec::new();

    // Validate autoApprovers route CIDRs and principals up front.
    for (route_str, principals) in &manifest.raw.auto_approvers.routes {
        let net: IpNet = route_str
            .parse()
            .map_err(|e| format!("invalid autoApprovers.routes CIDR '{route_str}': {e}"))?;
        if net.prefix_len() == 1 {
            return Err(format!(
                "autoApprovers.routes '{route_str}' uses /1 split default; use autoApprovers.exitNode"
            ));
        }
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
        let mut src_user_ids = BTreeSet::new();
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
            src_user_ids.extend(res.matched_user_ids);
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
                for &uid in &src_user_ids {
                    let user_nodes: Vec<&PolicyNode> = nodes
                        .iter()
                        .filter(|n| n.tags.is_empty() && n.user_id == uid)
                        .collect();
                    let ids: BTreeSet<i64> = user_nodes.iter().map(|n| n.id).collect();
                    connect_peers(&mut per_node, &ids, &ids);
                    let ips: Vec<String> = user_nodes
                        .iter()
                        .flat_map(|n| n.host_prefixes())
                        .map(|p| p.to_string())
                        .collect();
                    if ips.is_empty() {
                        continue;
                    }
                    let mut dst_ports = Vec::new();
                    for ip in &ips {
                        for pr in &port_ranges {
                            dst_ports.push(WireDstPort {
                                ip: ip.clone(),
                                ports: pr.clone(),
                            });
                        }
                    }
                    let net_rule = WireFilterRule::Network {
                        src_ips: ips,
                        ip_proto: ip_proto.clone(),
                        dst_ports,
                    };
                    global_rules.push(net_rule.clone());
                    for &nid in &ids {
                        if let Some(np) = per_node.get_mut(&nid) {
                            np.packet_filter.push(net_rule.clone());
                        }
                    }
                }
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

    // 2. Compile `grants` (both L4 `ip` permissions and L7 `app` CapGrants, including
    //    `tailscale.com/cap/relay` -> `tailscale.com/cap/relay-target` synthesis).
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

        let mut dst_wildcard = false;
        let mut dst_internet = false;
        let mut dst_wire_ips: Vec<String> = Vec::new();
        let mut dst_concrete_nets: Vec<IpNet> = Vec::new();
        let mut dst_node_ids = BTreeSet::new();
        for d in &grant.dst {
            let res = resolve_principal(
                manifest,
                nodes,
                &internet_nets,
                d,
                true,
                &mut HashSet::new(),
            )?;
            dst_wildcard |= res.wildcard;
            dst_internet |= res.is_internet;
            dst_node_ids.extend(res.matched_nodes);
            for ip in res.wire_ips {
                if !dst_wire_ips.contains(&ip) {
                    dst_wire_ips.push(ip);
                }
            }
            for cn in res.concrete_nets {
                if !dst_concrete_nets.contains(&cn) {
                    dst_concrete_nets.push(cn);
                }
            }
        }
        if dst_wildcard {
            dst_wire_ips = vec!["*".to_string()];
        }

        connect_peers(&mut per_node, &src_node_ids, &dst_node_ids);

        let dst_recipients: BTreeSet<i64> = if dst_wildcard {
            nodes.iter().map(|n| n.id).collect()
        } else if dst_internet {
            nodes
                .iter()
                .filter(|n| n.is_exit_node())
                .map(|n| n.id)
                .collect()
        } else {
            dst_node_ids.clone()
        };

        for ip_entry in &grant.ip {
            let (ip_proto, port_ranges) = parse_grant_ip_entry(ip_entry)?;
            if src_wire_ips.is_empty() || dst_wire_ips.is_empty() {
                continue;
            }
            let mut dst_ports = Vec::with_capacity(dst_wire_ips.len() * port_ranges.len());
            for dip in &dst_wire_ips {
                for pr in &port_ranges {
                    dst_ports.push(WireDstPort {
                        ip: dip.clone(),
                        ports: pr.clone(),
                    });
                }
            }
            let net_rule = WireFilterRule::Network {
                src_ips: src_wire_ips.clone(),
                ip_proto,
                dst_ports,
            };
            global_rules.push(net_rule.clone());
            for &rid in &dst_recipients {
                if let Some(np) = per_node.get_mut(&rid) {
                    np.packet_filter.push(net_rule.clone());
                }
            }
        }

        if !grant.app.is_empty() && !src_wire_ips.is_empty() && !dst_concrete_nets.is_empty() {
            let app_rule = WireFilterRule::App {
                src_ips: src_wire_ips.clone(),
                cap_grant: vec![WireCapGrant {
                    dsts: dst_concrete_nets.clone(),
                    cap_map: grant.app.clone(),
                }],
            };
            global_rules.push(app_rule.clone());
            for &rid in &dst_recipients {
                if let Some(np) = per_node.get_mut(&rid) {
                    np.packet_filter.push(app_rule.clone());
                }
            }

            // Synthesize `tailscale.com/cap/relay-target` for relay clients and ensure peer
            // visibility so clients discover `dst` as an authorized UDP Peer Relay server.
            if let Some(relay_vals) = grant.app.get(CAP_RELAY) {
                let relay_server_src_ips: Vec<String> =
                    dst_concrete_nets.iter().map(ToString::to_string).collect();
                if !relay_server_src_ips.is_empty() && !src_concrete_nets.is_empty() {
                    let mut target_map = BTreeMap::new();
                    target_map.insert(CAP_RELAY_TARGET.to_string(), relay_vals.clone());
                    let synth_target_rule = WireFilterRule::App {
                        src_ips: relay_server_src_ips,
                        cap_grant: vec![WireCapGrant {
                            dsts: src_concrete_nets,
                            cap_map: target_map,
                        }],
                    };
                    global_rules.push(synth_target_rule.clone());
                    let client_recipients: BTreeSet<i64> = if src_wildcard {
                        nodes.iter().map(|n| n.id).collect()
                    } else {
                        src_node_ids.clone()
                    };
                    for rid in client_recipients {
                        if let Some(np) = per_node.get_mut(&rid) {
                            np.packet_filter.push(synth_target_rule.clone());
                            // Also deliver the forward `cap/relay` rule so either lookup direction
                            // succeeds identically on Go Tailscale and `keelscaled`.
                            if !dst_recipients.contains(&rid) {
                                np.packet_filter.push(app_rule.clone());
                            }
                        }
                    }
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
    used_v4.insert(Ipv4Addr::new(100, 100, 100, 100));
    let mut next_synth_id: i64 = nodes.iter().map(|n| n.id).max().unwrap_or(0) + 1000;
    let mut next_offset: u32 = 1;
    let base_u32 = u32::from(manifest.raw.ipv4_pool.network());
    let bcast_u32 = u32::from(manifest.raw.ipv4_pool.broadcast());
    let mut alloc_synth_v4 = || -> Ipv4Addr {
        loop {
            let cand_u32 = base_u32
                .saturating_add(0x003f_0000)
                .wrapping_add(next_offset);
            next_offset = next_offset.saturating_add(1);
            let ip = if cand_u32 > base_u32 && cand_u32 < bcast_u32 {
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

    let mut referenced_tags: BTreeSet<String> = manifest.raw.tag_owners.keys().cloned().collect();
    for bk in &manifest.bootstrap_keys {
        for t in &bk.tags {
            referenced_tags.insert(t.clone());
        }
    }
    let mut referenced_users: BTreeSet<String> = manifest
        .users
        .iter()
        .map(|u| u.login_name.clone())
        .collect();
    for members in manifest.raw.groups.values() {
        for m in members {
            if m.starts_with("tag:") {
                referenced_tags.insert(m.clone());
            } else if m.contains('@') {
                referenced_users.insert(m.clone());
            }
        }
    }
    for rule in &manifest.raw.acls {
        for s in &rule.src {
            if s.starts_with("tag:") {
                referenced_tags.insert(s.clone());
            } else if s.contains('@') {
                referenced_users.insert(s.clone());
            }
        }
        for d in &rule.dst {
            if let Some((lhs, _)) = d.rsplit_once(':') {
                if lhs.starts_with("tag:") {
                    referenced_tags.insert(lhs.to_string());
                } else if lhs.contains('@') {
                    referenced_users.insert(lhs.to_string());
                }
            }
        }
    }
    for t in &manifest.raw.tests {
        if t.src.starts_with("tag:") {
            referenced_tags.insert(t.src.clone());
        } else if t.src.contains('@') {
            referenced_users.insert(t.src.clone());
        }
        for entry in t.accept.iter().chain(t.deny.iter()) {
            if let Some((lhs, _)) = entry.rsplit_once(':') {
                if lhs.starts_with("tag:") {
                    referenced_tags.insert(lhs.to_string());
                } else if lhs.contains('@') {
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
            next_synth_id += 1;
            nodes.push(PolicyNode {
                id: next_synth_id,
                name: format!("synth-{}", tag.trim_start_matches("tag:")),
                user_id: 0,
                user_logins: Vec::new(),
                ipv4: alloc_synth_v4(),
                ipv6: None,
                tags: vec![tag],
                approved_routes: Vec::new(),
            });
        }
    }

    let mut next_synth_uid: i64 = manifest.users.iter().map(|u| u.id).max().unwrap_or(0) + 1000;
    for user_login in referenced_users {
        let already = nodes.iter().any(|n| {
            n.tags.is_empty()
                && n.user_logins
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case(&user_login))
        });
        if !already {
            next_synth_id += 1;
            let uid = manifest
                .users
                .iter()
                .find(|u| u.login_name.eq_ignore_ascii_case(&user_login))
                .map(|u| u.id)
                .unwrap_or_else(|| {
                    next_synth_uid += 1;
                    next_synth_uid
                });
            let lower = user_login.to_ascii_lowercase();
            let mut logins = vec![lower.clone()];
            if let Some((lhs, _)) = lower.split_once('@')
                && !lhs.is_empty()
            {
                logins.push(lhs.to_string());
            }
            nodes.push(PolicyNode {
                id: next_synth_id,
                name: format!("synth-user-{next_synth_id}"),
                user_id: uid,
                user_logins: logins,
                ipv4: alloc_synth_v4(),
                ipv6: None,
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

/// Compile ACLs & grants, round-trip wire JSON through `ts_packetfilter::wire::FilterRule` into
/// `ts_packetfilter::bart::BartFilter`, and execute all declarative `tests` in `validated`.
pub fn check_manifest_with_summary(
    validated: &ValidatedManifest,
) -> Result<PolicyCheckSummary, String> {
    let nodes = build_offline_policy_nodes(validated);
    let compiled = compile_policy(validated, &nodes)?;

    let wire_json = serde_json::to_string(&compiled.global_rules)
        .map_err(|e| format!("serialize compiled PacketFilter JSON: {e}"))?;
    let parsed_wire: Vec<ts_packetfilter::wire::FilterRule<'_>> = serde_json::from_str(&wire_json)
        .map_err(|e| format!("ts_packetfilter wire round-trip failed: {e}"))?;

    let mut storage = ts_packetfilter::bart::BartFilter::default();
    ts_packetfilter::serde_state::convert_and_apply_update(
        &mut storage,
        Some(&parsed_wire),
        &BTreeMap::new(),
    );

    let internet_nets =
        autogroup_internet_prefixes(validated.raw.ipv4_pool, validated.raw.ipv6_pool);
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
            for &src in &src_ips {
                for &dst in &dst_ips {
                    if src.is_ipv4() != dst.is_ipv4() {
                        continue;
                    }
                    for pr in &port_ranges {
                        let sample_ports = if pr.first == pr.last {
                            vec![pr.first]
                        } else {
                            vec![pr.first.max(1), pr.last]
                        };
                        for port in sample_ports {
                            for &ip_proto in &protos {
                                if (ip_proto == ts_packetfilter::IpProto::ICMP && src.is_ipv6())
                                    || (ip_proto == ts_packetfilter::IpProto::ICMPV6
                                        && src.is_ipv4())
                                {
                                    continue;
                                }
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
                            }
                        }
                    }
                }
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
            for &src in &src_ips {
                for &dst in &dst_ips {
                    if src.is_ipv4() != dst.is_ipv4() {
                        continue;
                    }
                    for pr in &port_ranges {
                        let sample_ports = if pr.first == pr.last {
                            vec![pr.first]
                        } else {
                            vec![pr.first.max(1), pr.last]
                        };
                        for port in sample_ports {
                            for &ip_proto in &protos {
                                if (ip_proto == ts_packetfilter::IpProto::ICMP && src.is_ipv6())
                                    || (ip_proto == ts_packetfilter::IpProto::ICMPV6
                                        && src.is_ipv4())
                                {
                                    continue;
                                }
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
                            }
                        }
                    }
                }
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
