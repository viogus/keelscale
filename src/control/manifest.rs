//! Declarative HuJSON tailnet manifest (`tailnet.hujson`) parser, validator, and Headscale
//! zero-reauth exporter (`keel control export-headscale`).

use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use ts_keys::{MachinePublicKey, NodePublicKey};

use super::wire::{
    WireDerpMap, WireDerpRegion, WireDerpServer, WireDnsConfig, WireDnsRecord, WireDnsResolver,
    WireUserProfile, format_derp_ipv4, format_derp_ipv6,
};

const MAGIC_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const DEFAULT_DOMAIN: &str = "keel.internal";
const DEFAULT_HA_PROBE_INTERVAL_SECS: u64 = 10;
const DEFAULT_HA_PROBE_TIMEOUT_SECS: u64 = 3;

fn default_domain() -> String {
    DEFAULT_DOMAIN.to_string()
}

fn default_v4_pool() -> Ipv4Net {
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10)
}

const fn default_true() -> bool {
    true
}

const fn default_ha_interval() -> u64 {
    DEFAULT_HA_PROBE_INTERVAL_SECS
}

const fn default_ha_timeout() -> u64 {
    DEFAULT_HA_PROBE_TIMEOUT_SECS
}

fn default_record_type() -> String {
    "A".to_string()
}

/// Strip HuJSON `//` line comments, `/* ... */` block comments, and trailing commas before `}` or
/// `]` without mutating JSON string literals.
pub fn strip_hujson(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_str = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            let ch = input[i..]
                .chars()
                .next()
                .ok_or_else(|| "invalid UTF-8 in HuJSON".to_string())?;
            out.push(ch);
            i += ch.len_utf8();
            if b == b'\\' && i < bytes.len() {
                let esc = input[i..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8 escape in HuJSON".to_string())?;
                out.push(esc);
                i += esc.len_utf8();
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }

        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated /* ... */ block comment in HuJSON".to_string());
            }
        } else {
            let ch = input[i..]
                .chars()
                .next()
                .ok_or_else(|| "invalid UTF-8 in HuJSON".to_string())?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    if in_str {
        return Err("unterminated string literal in HuJSON".to_string());
    }

    // Second pass: strip trailing commas `,` followed only by whitespace before `}` or `]`.
    let clean_bytes = out.as_bytes();
    let mut final_out = String::with_capacity(out.len());
    let mut j = 0usize;
    let mut str_mode = false;
    while j < clean_bytes.len() {
        let b = clean_bytes[j];
        if str_mode {
            let ch = out[j..]
                .chars()
                .next()
                .ok_or_else(|| "invalid UTF-8".to_string())?;
            final_out.push(ch);
            j += ch.len_utf8();
            if b == b'\\' && j < clean_bytes.len() {
                let esc = out[j..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8".to_string())?;
                final_out.push(esc);
                j += esc.len_utf8();
            } else if b == b'"' {
                str_mode = false;
            }
            continue;
        }
        if b == b'"' {
            str_mode = true;
            final_out.push('"');
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < clean_bytes.len() && clean_bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < clean_bytes.len() && matches!(clean_bytes[k], b'}' | b']') {
                j += 1;
                continue;
            }
        }
        let ch = out[j..]
            .chars()
            .next()
            .ok_or_else(|| "invalid UTF-8".to_string())?;
        final_out.push(ch);
        j += ch.len_utf8();
    }
    Ok(final_out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestUser {
    pub id: i64,
    pub login_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestNode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub name: String,
    pub node_key: NodePublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_key: Option<MachinePublicKey>,
    pub ipv4: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_routes: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBootstrapKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Hex-encoded SHA-256 digest of the secret auth key (`"sha256:<64hex>"` or `"<64hex>"`),
    /// keeping the GitOps manifest 100% secret-free.
    pub key_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_approve_routes: Vec<IpNet>,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestDerpNode {
    pub name: String,
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default)]
    pub disable_ipv4: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    pub disable_ipv6: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_port: Option<i32>,
    #[serde(default)]
    pub stun_only: bool,
    #[serde(default)]
    pub derp_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_name: Option<String>,
    #[serde(default)]
    pub insecure_for_tests: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDerpRegion {
    pub region_id: u32,
    pub region_code: String,
    pub region_name: String,
    #[serde(default)]
    pub avoid: bool,
    pub nodes: Vec<ManifestDerpNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestDerpMap {
    #[serde(default)]
    pub omit_default_regions: bool,
    #[serde(default)]
    pub regions: Vec<ManifestDerpRegion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestExtraRecord {
    pub name: String,
    #[serde(default = "default_record_type", rename = "type")]
    pub record_type: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDnsConfig {
    #[serde(default = "default_true")]
    pub magic_dns: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bootstrap_ips: BTreeMap<String, Vec<IpAddr>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_records: Vec<ManifestExtraRecord>,
}

impl Default for ManifestDnsConfig {
    fn default() -> Self {
        Self {
            magic_dns: true,
            resolvers: Vec::new(),
            bootstrap_ips: BTreeMap::new(),
            routes: BTreeMap::new(),
            search_domains: Vec::new(),
            extra_records: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestAutoApprovers {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, Vec<String>>,
    #[serde(default, alias = "exitNode", skip_serializing_if = "Vec::is_empty")]
    pub exit_node: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAclRule {
    #[serde(default = "default_accept_action")]
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    pub src: Vec<String>,
    pub dst: Vec<String>,
}

fn default_accept_action() -> String {
    "accept".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestGrantRule {
    pub src: Vec<String>,
    pub dst: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app: BTreeMap<String, Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestAclTest {
    pub src: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accept: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
}

/// Complete declarative GitOps manifest for `keelscaled control` (`tailnet.hujson`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailnetManifest {
    #[serde(default = "default_domain")]
    pub domain: String,
    #[serde(default = "default_v4_pool")]
    pub ipv4_pool: Ipv4Net,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_pool: Option<Ipv6Net>,
    #[serde(default = "default_ha_interval")]
    pub ha_probe_interval_secs: u64,
    #[serde(default = "default_ha_timeout")]
    pub ha_probe_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<ManifestUser>,
    #[serde(default)]
    pub nodes: Vec<ManifestNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap_keys: Vec<ManifestBootstrapKey>,
    #[serde(default)]
    pub derp_map: ManifestDerpMap,
    #[serde(default)]
    pub dns: ManifestDnsConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Vec<String>>,
    #[serde(
        default,
        alias = "tagOwners",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub tag_owners: BTreeMap<String, Vec<String>>,
    #[serde(default, alias = "autoApprovers")]
    pub auto_approvers: ManifestAutoApprovers,
    #[serde(default)]
    pub acls: Vec<ManifestAclRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<ManifestGrantRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<ManifestAclTest>,
}

/// Validated, normalized snapshot produced from a [`TailnetManifest`].
#[derive(Debug, Clone)]
pub struct ValidatedManifest {
    pub raw: TailnetManifest,
    pub nodes: Vec<ResolvedStaticNode>,
    pub bootstrap_keys: Vec<ResolvedBootstrapKey>,
    pub users: Vec<ManifestUser>,
    pub wire_derp_map: WireDerpMap,
    pub wire_dns_config: WireDnsConfig,
    pub wire_user_profiles: Vec<WireUserProfile>,
}

#[derive(Debug, Clone)]
pub struct ResolvedStaticNode {
    pub id: i64,
    pub name: String,
    pub node_key: NodePublicKey,
    pub machine_key: Option<MachinePublicKey>,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub tags: Vec<String>,
    pub approved_routes: Vec<IpNet>,
    pub user_id: i64,
}

#[derive(Debug, Clone)]
pub struct ResolvedBootstrapKey {
    pub digest: [u8; 32],
    pub tags: Vec<String>,
    pub auto_approve_routes: Vec<IpNet>,
    pub ephemeral: bool,
    pub user_id: i64,
}

pub fn validate_dns_label(label: &str) -> Result<(), String> {
    if label.is_empty() || label.len() > 63 {
        return Err(format!("invalid hostname '{label}': expected 1..=63 bytes"));
    }
    if label.starts_with('-')
        || label.ends_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!(
            "invalid hostname '{label}': expected ASCII alphanumeric or '-', not starting/ending with '-'"
        ));
    }
    Ok(())
}

pub fn validate_domain(domain: &str) -> Result<String, String> {
    let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return Err(format!(
            "invalid tailnet domain '{domain}': expected multi-label DNS domain (e.g. ts.example.net)"
        ));
    }
    for label in trimmed.split('.') {
        validate_dns_label(label)?;
    }
    Ok(trimmed)
}

pub fn validate_tag(tag: &str) -> Result<(), String> {
    let Some(rest) = tag.strip_prefix("tag:") else {
        return Err(format!("invalid tag '{tag}': must start with 'tag:'"));
    };
    if rest.is_empty()
        || !rest.as_bytes()[0].is_ascii_alphabetic()
        || !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!(
            "invalid tag '{tag}': tag name must start with an ASCII letter and contain only [A-Za-z0-9-]"
        ));
    }
    Ok(())
}

pub fn parse_sha256_hex(raw: &str) -> Result<[u8; 32], String> {
    let hex_part = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid bootstrap key_sha256 '{raw}': expected 'sha256:<64 hex chars>'"
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in hex_part.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = core::str::from_utf8(chunk).map_err(|_| "invalid hex".to_string())?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn parse_resolver_entry(
    raw: &str,
    bootstrap_ips: &BTreeMap<String, Vec<IpAddr>>,
) -> Result<WireDnsResolver, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") {
        let parsed = url::Url::parse(trimmed)
            .map_err(|e| format!("invalid DoH resolver URL '{trimmed}': {e}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| format!("DoH resolver URL '{trimmed}' missing host"))?;
        let boot = bootstrap_ips.get(host).cloned().unwrap_or_default();
        return Ok(WireDnsResolver {
            addr: trimmed.to_string(),
            bootstrap_resolution: boot,
            use_with_exit_node: false,
        });
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(WireDnsResolver {
            addr: core::net::SocketAddr::new(ip, 53).to_string(),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        });
    }
    if let Ok(sa) = trimmed.parse::<core::net::SocketAddr>() {
        return Ok(WireDnsResolver {
            addr: sa.to_string(),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        });
    }
    Err(format!(
        "invalid DNS resolver '{trimmed}': expected IP, IP:port, [IPv6]:port, or https:// DoH URL"
    ))
}

impl TailnetManifest {
    /// Parse and validate a HuJSON `tailnet.hujson` document, including compiling all ACLs, grants,
    /// and running any embedded declarative `tests`.
    pub fn parse_and_validate(hujson: &str) -> Result<ValidatedManifest, String> {
        let clean = strip_hujson(hujson)?;
        let mut manifest: Self = serde_json::from_str(&clean)
            .map_err(|e| format!("parse tailnet manifest JSON: {e}"))?;
        manifest.domain = validate_domain(&manifest.domain)?;
        manifest.ha_probe_interval_secs = manifest.ha_probe_interval_secs.clamp(1, 300);
        manifest.ha_probe_timeout_secs = manifest
            .ha_probe_timeout_secs
            .clamp(1, manifest.ha_probe_interval_secs);

        let mut users = manifest.users.clone();
        if users.is_empty() {
            users.push(ManifestUser {
                id: 1,
                login_name: format!("admin@{}", manifest.domain),
                display_name: Some("Tailnet Admin".to_string()),
            });
        }
        let mut seen_user_ids = HashSet::new();
        for u in &users {
            if u.id <= 0 || !seen_user_ids.insert(u.id) {
                return Err(format!("invalid or duplicate user id {} in manifest", u.id));
            }
            if u.login_name.trim().is_empty() {
                return Err(format!("user id {} has empty login_name", u.id));
            }
        }
        let default_user_id = users[0].id;
        let resolve_user = |spec: Option<&str>, tagged: bool| -> Result<i64, String> {
            if tagged {
                return Ok(0);
            }
            let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
                return Ok(default_user_id);
            };
            if let Ok(id) = raw.parse::<i64>()
                && users.iter().any(|u| u.id == id)
            {
                return Ok(id);
            }
            users
                .iter()
                .find(|u| {
                    u.login_name.eq_ignore_ascii_case(raw)
                        || u.login_name
                            .split('@')
                            .next()
                            .is_some_and(|lhs| lhs.eq_ignore_ascii_case(raw))
                })
                .map(|u| u.id)
                .ok_or_else(|| format!("unknown user '{raw}' referenced in manifest"))
        };

        for tag in manifest.tag_owners.keys() {
            validate_tag(tag)?;
        }
        for grp in manifest.groups.keys() {
            if !grp.starts_with("group:") || grp.len() <= 6 {
                return Err(format!(
                    "invalid group name '{grp}': must start with 'group:'"
                ));
            }
        }

        // Assign deterministic NodeIds: honor explicit positive `id`s first, then assign unused IDs.
        let mut used_ids = HashSet::new();
        for n in &manifest.nodes {
            if let Some(id) = n.id {
                if id <= 0 {
                    return Err(format!("node '{}' has non-positive id {id}", n.name));
                }
                if !used_ids.insert(id) {
                    return Err(format!("duplicate node id {id} in manifest"));
                }
            }
        }
        let mut next_auto_id: i64 = 1;
        let mut seen_names = HashSet::new();
        let mut seen_keys = HashSet::new();
        let mut seen_v4 = HashSet::new();
        let mut seen_v6 = HashSet::new();
        let mut resolved_nodes = Vec::with_capacity(manifest.nodes.len());

        for n in &manifest.nodes {
            let name = n.name.trim().to_ascii_lowercase();
            validate_dns_label(&name)?;
            if !seen_names.insert(name.clone()) {
                return Err(format!("duplicate node name '{name}' in manifest"));
            }
            if n.node_key.to_bytes().iter().all(|&b| b == 0) {
                return Err(format!("node '{name}' has all-zero node_key"));
            }
            if !seen_keys.insert(n.node_key) {
                return Err(format!("duplicate node_key on node '{name}'"));
            }
            if n.ipv4 == MAGIC_DNS_V4 || n.ipv4.is_unspecified() || n.ipv4.is_loopback() {
                return Err(format!(
                    "node '{name}' has reserved/invalid tailnet IPv4 {}",
                    n.ipv4
                ));
            }
            if !seen_v4.insert(n.ipv4) {
                return Err(format!("duplicate tailnet IPv4 {} on '{name}'", n.ipv4));
            }
            if let Some(v6) = n.ipv6 {
                if v6.is_unspecified() || v6.is_loopback() {
                    return Err(format!("node '{name}' has invalid tailnet IPv6 {v6}"));
                }
                if !seen_v6.insert(v6) {
                    return Err(format!("duplicate tailnet IPv6 {v6} on '{name}'"));
                }
            }
            for tag in &n.tags {
                validate_tag(tag)?;
            }
            let mut approved_routes = Vec::with_capacity(n.approved_routes.len());
            for r in &n.approved_routes {
                if r.prefix_len() == 1 {
                    return Err(format!(
                        "node '{name}' approved_routes contains /1 split default '{r}'; use 0.0.0.0/0 or ::/0"
                    ));
                }
                let tr = r.trunc();
                if !approved_routes.contains(&tr) {
                    approved_routes.push(tr);
                }
            }
            let id = match n.id {
                Some(id) => id,
                None => {
                    while used_ids.contains(&next_auto_id) {
                        next_auto_id += 1;
                    }
                    used_ids.insert(next_auto_id);
                    next_auto_id
                }
            };
            let user_id = resolve_user(n.user.as_deref(), !n.tags.is_empty())?;
            resolved_nodes.push(ResolvedStaticNode {
                id,
                name,
                node_key: n.node_key,
                machine_key: n.machine_key,
                ipv4: n.ipv4,
                ipv6: n.ipv6,
                tags: n.tags.clone(),
                approved_routes,
                user_id,
            });
        }
        resolved_nodes.sort_by_key(|n| n.id);

        let mut bootstrap_keys = Vec::with_capacity(manifest.bootstrap_keys.len());
        let mut seen_digests = HashSet::new();
        for bk in &manifest.bootstrap_keys {
            let digest = parse_sha256_hex(&bk.key_sha256)?;
            if !seen_digests.insert(digest) {
                return Err("duplicate bootstrap_keys.key_sha256 in manifest".to_string());
            }
            for tag in &bk.tags {
                validate_tag(tag)?;
            }
            let user_id = resolve_user(bk.user.as_deref(), !bk.tags.is_empty())?;
            bootstrap_keys.push(ResolvedBootstrapKey {
                digest,
                tags: bk.tags.clone(),
                auto_approve_routes: bk.auto_approve_routes.iter().map(IpNet::trunc).collect(),
                ephemeral: bk.ephemeral,
                user_id,
            });
        }

        // Build WireDerpMap
        let mut wire_regions = BTreeMap::new();
        for reg in &manifest.derp_map.regions {
            if reg.region_id == 0 {
                return Err("derp_map region_id must be non-zero".to_string());
            }
            if reg.nodes.is_empty() {
                return Err(format!("derp_map region {} has no nodes", reg.region_id));
            }
            let nodes = reg
                .nodes
                .iter()
                .map(|dn| {
                    if dn.hostname.trim().is_empty() {
                        return Err(format!(
                            "derp_map region {} node '{}' has empty hostname",
                            reg.region_id, dn.name
                        ));
                    }
                    Ok(WireDerpServer {
                        name: dn.name.clone(),
                        region_id: reg.region_id,
                        host_name: dn.hostname.clone(),
                        cert_name: dn.cert_name.clone(),
                        ipv4: format_derp_ipv4(dn.ipv4, dn.disable_ipv4),
                        ipv6: format_derp_ipv6(dn.ipv6, dn.disable_ipv6),
                        stun_port: dn.stun_port,
                        stun_only: dn.stun_only,
                        derp_port: dn.derp_port,
                        insecure_for_tests: dn.insecure_for_tests,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            if wire_regions
                .insert(
                    reg.region_id,
                    WireDerpRegion {
                        region_id: reg.region_id,
                        region_code: reg.region_code.clone(),
                        region_name: reg.region_name.clone(),
                        avoid: reg.avoid,
                        nodes,
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate derp_map region_id {}", reg.region_id));
            }
        }
        let wire_derp_map = WireDerpMap {
            omit_default_regions: manifest.derp_map.omit_default_regions
                || !wire_regions.is_empty(),
            regions: wire_regions,
        };

        // Build WireDnsConfig
        let resolvers = manifest
            .dns
            .resolvers
            .iter()
            .map(|r| parse_resolver_entry(r, &manifest.dns.bootstrap_ips))
            .collect::<Result<Vec<_>, String>>()?;
        let mut routes = BTreeMap::new();
        for (suffix, rlist) in &manifest.dns.routes {
            let clean_suffix = suffix.trim().trim_start_matches('.').trim_end_matches('.');
            if clean_suffix.is_empty() {
                return Err("dns.routes contains empty domain suffix".to_string());
            }
            let parsed_list = rlist
                .iter()
                .map(|r| parse_resolver_entry(r, &manifest.dns.bootstrap_ips))
                .collect::<Result<Vec<_>, String>>()?;
            routes.insert(clean_suffix.to_string(), parsed_list);
        }
        let mut domains = Vec::new();
        if manifest.dns.magic_dns {
            domains.push(manifest.domain.clone());
        }
        for sd in &manifest.dns.search_domains {
            let clean_sd = sd.trim().trim_end_matches('.').to_string();
            if !clean_sd.is_empty() && !domains.contains(&clean_sd) {
                domains.push(clean_sd);
            }
        }
        let extra_records = manifest
            .dns
            .extra_records
            .iter()
            .map(|er| WireDnsRecord {
                name: er.name.clone(),
                r#type: er.record_type.clone(),
                value: er.value.clone(),
            })
            .collect();
        let wire_dns_config = WireDnsConfig {
            resolvers,
            routes,
            domains,
            proxied: manifest.dns.magic_dns,
            extra_records,
        };

        let wire_user_profiles = users
            .iter()
            .map(|u| WireUserProfile {
                id: u.id,
                login_name: u.login_name.clone(),
                display_name: u.display_name.clone(),
            })
            .collect();

        let validated = ValidatedManifest {
            raw: manifest,
            nodes: resolved_nodes,
            bootstrap_keys,
            users,
            wire_derp_map,
            wire_dns_config,
            wire_user_profiles,
        };
        super::policy::validate_and_run_manifest_tests(&validated)?;
        Ok(validated)
    }
}

/// Convert Headscale `nodes list -o json` (+ optional `policy.hujson` and Headscale `derp.yaml`)
/// into a validated, deterministic `TailnetManifest` JSON document for zero-reauth migration.
pub fn export_from_headscale(
    nodes_json: &str,
    policy_hujson: Option<&str>,
    derp_yaml_or_json: Option<&str>,
    domain: &str,
) -> Result<String, String> {
    #[derive(Deserialize)]
    struct HsUser {
        #[serde(default)]
        id: Option<serde_json::Value>,
        #[serde(default)]
        name: Option<String>,
    }
    #[derive(Deserialize)]
    struct HsNode {
        id: i64,
        #[serde(default)]
        name: String,
        #[serde(default)]
        given_name: String,
        node_key: String,
        #[serde(default)]
        machine_key: Option<String>,
        #[serde(default)]
        ip_addresses: Vec<IpAddr>,
        #[serde(default)]
        forced_tags: Vec<String>,
        #[serde(default)]
        valid_tags: Vec<String>,
        #[serde(default)]
        approved_routes: Vec<IpNet>,
        #[serde(default)]
        expired: bool,
        #[serde(default)]
        user: Option<HsUser>,
    }

    let clean_domain = validate_domain(domain)?;
    let hs_nodes: Vec<HsNode> =
        serde_json::from_str(nodes_json).map_err(|e| format!("parse Headscale nodes JSON: {e}"))?;

    let mut users_map: BTreeMap<i64, ManifestUser> = BTreeMap::new();
    let mut nodes = Vec::new();
    for hn in hs_nodes {
        if hn.expired {
            continue;
        }
        let raw_name = if !hn.given_name.trim().is_empty() {
            hn.given_name.trim()
        } else {
            hn.name.trim()
        };
        let label = sanitize_exported_label(raw_name, hn.id);
        let node_key: NodePublicKey = hn
            .node_key
            .trim()
            .parse()
            .map_err(|e| format!("parse node_key on Headscale node {}: {e}", hn.id))?;
        let machine_key: Option<MachinePublicKey> = match hn
            .machine_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(mk) => {
                let parsed: MachinePublicKey = mk
                    .parse()
                    .map_err(|e| format!("parse machine_key on Headscale node {}: {e}", hn.id))?;
                if parsed.to_bytes().iter().all(|&b| b == 0) {
                    None
                } else {
                    Some(parsed)
                }
            }
            None => None,
        };
        let ipv4 = hn
            .ip_addresses
            .iter()
            .find_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| format!("Headscale node {} ('{label}') has no IPv4 address", hn.id))?;
        let ipv6 = hn.ip_addresses.iter().find_map(|ip| match ip {
            IpAddr::V6(v6) => Some(*v6),
            IpAddr::V4(_) => None,
        });
        let mut tags = Vec::new();
        for t in hn.forced_tags.into_iter().chain(hn.valid_tags) {
            if !tags.contains(&t) {
                tags.push(t);
            }
        }
        let mut user_login = None;
        if tags.is_empty()
            && let Some(u) = hn.user
        {
            let uid =
                u.id.as_ref()
                    .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
                    .unwrap_or(1)
                    .max(1);
            let uname = u.name.unwrap_or_else(|| "default".to_string());
            let login = if uname.contains('@') {
                uname
            } else {
                format!("{uname}@{clean_domain}")
            };
            users_map.entry(uid).or_insert_with(|| ManifestUser {
                id: uid,
                login_name: login.clone(),
                display_name: None,
            });
            user_login = Some(login);
        }

        nodes.push(ManifestNode {
            id: Some(hn.id),
            name: label,
            node_key,
            machine_key,
            ipv4,
            ipv6,
            tags,
            approved_routes: hn.approved_routes,
            user: user_login,
        });
    }

    #[derive(Default, Deserialize)]
    struct PartialPolicy {
        #[serde(default)]
        hosts: BTreeMap<String, String>,
        #[serde(default)]
        groups: BTreeMap<String, Vec<String>>,
        #[serde(default, alias = "tagOwners")]
        tag_owners: BTreeMap<String, Vec<String>>,
        #[serde(default, alias = "autoApprovers")]
        auto_approvers: ManifestAutoApprovers,
        #[serde(default)]
        acls: Vec<ManifestAclRule>,
        #[serde(default)]
        grants: Vec<ManifestGrantRule>,
    }

    let policy = match policy_hujson {
        Some(raw) => {
            let clean = strip_hujson(raw)?;
            serde_json::from_str::<PartialPolicy>(&clean)
                .map_err(|e| format!("parse Headscale policy HuJSON: {e}"))?
        }
        None => PartialPolicy {
            acls: vec![ManifestAclRule {
                action: "accept".to_string(),
                proto: None,
                src: vec!["*".to_string()],
                dst: vec!["*:*".to_string()],
            }],
            ..PartialPolicy::default()
        },
    };

    let derp_map = match derp_yaml_or_json {
        Some(raw) => parse_headscale_derp(raw)?,
        None => ManifestDerpMap::default(),
    };

    let manifest = TailnetManifest {
        domain: clean_domain,
        ipv4_pool: default_v4_pool(),
        ipv6_pool: None,
        ha_probe_interval_secs: DEFAULT_HA_PROBE_INTERVAL_SECS,
        ha_probe_timeout_secs: DEFAULT_HA_PROBE_TIMEOUT_SECS,
        users: users_map.into_values().collect(),
        nodes,
        bootstrap_keys: Vec::new(),
        derp_map,
        dns: ManifestDnsConfig::default(),
        hosts: policy.hosts,
        groups: policy.groups,
        tag_owners: policy.tag_owners,
        auto_approvers: policy.auto_approvers,
        acls: policy.acls,
        grants: policy.grants,
        // Headscale policy tests may reference emails/tags without live nodes; omit by default so
        // operators can curate manifest-specific tests cleanly.
        tests: Vec::new(),
    };

    let rendered = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("serialize exported manifest: {e}"))?;
    drop(TailnetManifest::parse_and_validate(&rendered)?);
    Ok(rendered)
}

fn sanitize_exported_label(raw: &str, fallback_id: i64) -> String {
    let mut s: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        format!("node-{fallback_id}")
    } else if trimmed.len() > 63 {
        trimmed[..63].trim_end_matches('-').to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parse either a JSON `ManifestDerpMap` or a standard Headscale `derp.yaml` (`regions: ...`).
pub fn parse_headscale_derp(raw: &str) -> Result<ManifestDerpMap, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let clean = strip_hujson(trimmed)?;
        return serde_json::from_str(&clean).map_err(|e| format!("parse DERP JSON: {e}"));
    }

    let mut regions: Vec<ManifestDerpRegion> = Vec::new();
    let mut cur_reg: Option<ManifestDerpRegion> = None;
    let mut cur_node: Option<ManifestDerpNode> = None;

    let flush_node = |reg: &mut Option<ManifestDerpRegion>, node: &mut Option<ManifestDerpNode>| {
        if let (Some(r), Some(n)) = (reg.as_mut(), node.take()) {
            r.nodes.push(n);
        }
    };

    for raw_line in raw.lines() {
        let line = match raw_line.find('#') {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        };
        let t = line.trim();
        if t.is_empty() || t == "regions:" || t == "nodes:" {
            continue;
        }
        let is_list_item = t.starts_with("- ");
        let body = t.strip_prefix("- ").unwrap_or(t);
        let Some((k_raw, v_raw)) = body.split_once(':') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim().trim_matches('"').trim_matches('\'');

        if is_list_item {
            flush_node(&mut cur_reg, &mut cur_node);
            cur_node = Some(ManifestDerpNode::default());
        } else if val.is_empty() && key.parse::<u32>().is_ok() {
            flush_node(&mut cur_reg, &mut cur_node);
            if let Some(done) = cur_reg.take() {
                regions.push(done);
            }
            let rid = key.parse::<u32>().unwrap_or(0);
            cur_reg = Some(ManifestDerpRegion {
                region_id: rid,
                region_code: format!("r{rid}"),
                region_name: format!("Region {rid}"),
                avoid: false,
                nodes: Vec::new(),
            });
            continue;
        }

        if let Some(node) = cur_node.as_mut() {
            match key.as_str() {
                "name" => node.name = val.to_string(),
                "hostname" => node.hostname = val.to_string(),
                "ipv4" => {
                    if val.eq_ignore_ascii_case("none") {
                        node.disable_ipv4 = true;
                    } else if !val.is_empty() {
                        node.ipv4 = Some(
                            val.parse()
                                .map_err(|e| format!("invalid derp.yaml ipv4 '{val}': {e}"))?,
                        );
                    }
                }
                "ipv6" => {
                    if val.eq_ignore_ascii_case("none") {
                        node.disable_ipv6 = true;
                    } else if !val.is_empty() {
                        node.ipv6 = Some(
                            val.parse()
                                .map_err(|e| format!("invalid derp.yaml ipv6 '{val}': {e}"))?,
                        );
                    }
                }
                "stunport" => {
                    node.stun_port = Some(
                        val.parse()
                            .map_err(|e| format!("invalid derp.yaml stunport '{val}': {e}"))?,
                    );
                }
                "stunonly" => node.stun_only = val.eq_ignore_ascii_case("true"),
                "derpport" => {
                    node.derp_port = val
                        .parse()
                        .map_err(|e| format!("invalid derp.yaml derpport '{val}': {e}"))?;
                }
                "certname" => {
                    if !val.is_empty() {
                        node.cert_name = Some(val.to_string());
                    }
                }
                "insecurefortests" => {
                    node.insecure_for_tests = val.eq_ignore_ascii_case("true");
                }
                _ => {}
            }
        } else if let Some(reg) = cur_reg.as_mut() {
            match key.as_str() {
                "regionid" => {
                    reg.region_id = val
                        .parse()
                        .map_err(|e| format!("invalid derp.yaml regionid '{val}': {e}"))?;
                }
                "regioncode" => reg.region_code = val.to_string(),
                "regionname" => reg.region_name = val.to_string(),
                "avoid" => reg.avoid = val.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
    }

    flush_node(&mut cur_reg, &mut cur_node);
    if let Some(done) = cur_reg.take() {
        regions.push(done);
    }
    Ok(ManifestDerpMap {
        omit_default_regions: !regions.is_empty(),
        regions,
    })
}
