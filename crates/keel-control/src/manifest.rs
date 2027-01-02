//! Declarative HuJSON tailnet manifest (`tailnet.hujson`) parser, validator, and Headscale
//! zero-reauth exporter (`keel-control export-headscale`).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use ts_keys::{MachinePublicKey, NodePublicKey};

use super::wire::{
    WireDerpMap, WireDerpRegion, WireDerpServer, WireDnsConfig, WireDnsRecord, WireDnsResolver,
    WireUserProfile, format_derp_ipv4, format_derp_ipv6,
};

const MAGIC_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
pub const MAGIC_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x0053);
const DEFAULT_DOMAIN: &str = "keel.internal";
const DEFAULT_HA_PROBE_INTERVAL_SECS: u64 = 10;
const DEFAULT_HA_PROBE_TIMEOUT_SECS: u64 = 3;
/// Upper bound on valid `user.id` and `node.id` values (`2^31 - 1`), guaranteeing overflow-free
/// ID allocation and lossless JSON number interoperability across all TS2021 clients.
pub const MAX_SAFE_ENTITY_ID: i64 = i32::MAX as i64;

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub fn default_ula_v6_pool() -> Ipv6Net {
    Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48)
}

pub fn is_reserved_tailnet_v4(ip: Ipv4Addr) -> bool {
    ip == MAGIC_DNS_V4
        || ip == Ipv4Addr::new(100, 100, 100, 200)
        || ip == Ipv4Addr::new(100, 100, 2, 136)
        || ip == Ipv4Addr::new(100, 100, 2, 138)
        || Ipv4Net::new_assert(Ipv4Addr::new(100, 115, 92, 0), 23).contains(&ip)
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.octets()[0] == 0
        || ip.octets()[0] >= 224
}

pub fn is_invalid_tailnet_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
    let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
    let is_v4_compat = seg[..6] == [0, 0, 0, 0, 0, 0];
    let is_siit = seg[..6] == [0, 0, 0, 0, 0xffff, 0];
    let is_6to4 = seg[0] == 0x2002;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    let is_discard = seg[0] == 0x0100 && seg[1..4] == [0, 0, 0];
    let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip == MAGIC_DNS_V6
        || (seg[0] & 0xffc0) == 0xfe80
        || is_site_local
        || is_nat64
        || is_v4_compat
        || is_siit
        || is_6to4
        || is_teredo
        || is_discard
        || is_aws_imds_v6
        || ip.to_ipv4_mapped().is_some()
}

/// Validate a non-default (`prefix_len > 0`) subnet route CIDR, rejecting `/0` exit routes, `/1`
/// split-default routes, and any prefix overlapping the tailnet address pools, Tailscale CGNAT/ULA,
/// MagicDNS, loopback, unspecified, link-local / cloud IMDS (`169.254.0.0/16`), multicast/reserved,
/// or IPv4-mapped IPv6 ranges.
pub fn validate_non_exit_route(
    net: IpNet,
    v4_pool: Ipv4Net,
    v6_pool: Option<Ipv6Net>,
) -> Result<IpNet, String> {
    let tr = net.trunc();
    if tr.prefix_len() == 0 {
        return Err(format!(
            "default route '{net}' is an exit route; use exitNode / 0.0.0.0/0 / ::/0 exit approval"
        ));
    }
    if tr.prefix_len() == 1 {
        return Err(format!(
            "split-default /1 route '{net}' is not allowed; use 0.0.0.0/0 or ::/0"
        ));
    }
    match tr {
        IpNet::V4(v4) => {
            let forbidden_v4 = [
                v4_pool.trunc(),
                Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
                Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
                Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
                Ipv4Net::new_assert(Ipv4Addr::new(168, 63, 129, 16), 32),
                Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
                Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 3),
            ];
            for ex in forbidden_v4 {
                if v4.contains(&ex) || ex.contains(&v4) {
                    return Err(format!(
                        "non-exit route '{net}' overlaps reserved or tailnet IPv4 range '{ex}'"
                    ));
                }
            }
        }
        IpNet::V6(v6) => {
            let mut forbidden_v6 = vec![
                default_ula_v6_pool(),
                Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 96),
                Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
                Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48),
                Ipv6Net::new_assert(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
                Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
                Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
                Ipv6Net::new_assert(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128),
                Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                Ipv6Net::new_assert(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
                Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
                Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
                Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            ];
            if let Some(pool6) = v6_pool {
                forbidden_v6.push(pool6.trunc());
            }
            for ex in forbidden_v6 {
                if v6.contains(&ex) || ex.contains(&v6) {
                    return Err(format!(
                        "non-exit route '{net}' overlaps reserved or tailnet IPv6 range '{ex}'"
                    ));
                }
            }
        }
    }
    Ok(tr)
}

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
            let mut saw_newline = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                    saw_newline = true;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated /* ... */ block comment in HuJSON".to_string());
            }
            if !saw_newline {
                out.push(' ');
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tofu: Option<bool>,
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
    /// Headscale-compatible single-use vs reusable preauth key semantics. Defaults to `true` so
    /// legacy manifests that predate the field keep their original multi-enrollment behavior;
    /// `keel-control preauthkeys create` writes `false` unless `--reusable` is passed.
    #[serde(default = "default_bootstrap_reusable")]
    pub reusable: bool,
    /// Absolute expiry timestamp for this bootstrap auth key (RFC 3339). Expired keys remain in
    /// the manifest for documentation/audit but are rejected by `/machine/register`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional explicit `NodePublicKey` allowlist scoping this bootstrap key to specific nodes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_node_keys: Vec<NodePublicKey>,
}

fn default_bootstrap_reusable() -> bool {
    true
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
    #[serde(default, alias = "Routes", skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, Vec<String>>,
    #[serde(
        default,
        alias = "exitNode",
        alias = "ExitNode",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exit_node: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAclRule {
    #[serde(default = "default_accept_action", alias = "Action")]
    pub action: String,
    #[serde(default, alias = "Proto", skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(alias = "Src")]
    pub src: Vec<String>,
    #[serde(alias = "Dst")]
    pub dst: Vec<String>,
    #[serde(default, flatten, skip_serializing)]
    pub unsupported_fields: BTreeMap<String, serde_json::Value>,
}

fn default_accept_action() -> String {
    "accept".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestGrantRule {
    #[serde(alias = "Src")]
    pub src: Vec<String>,
    #[serde(alias = "Dst")]
    pub dst: Vec<String>,
    #[serde(default, alias = "IP", skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
    #[serde(default, alias = "App", skip_serializing_if = "BTreeMap::is_empty")]
    pub app: BTreeMap<String, Vec<serde_json::Value>>,
    #[serde(default, flatten, skip_serializing)]
    pub unsupported_fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestAclTest {
    #[serde(alias = "Src")]
    pub src: String,
    #[serde(default, alias = "Accept", skip_serializing_if = "Vec::is_empty")]
    pub accept: Vec<String>,
    #[serde(default, alias = "Deny", skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    #[serde(default, alias = "Proto", skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
}

/// Complete declarative GitOps manifest for `keel-control` (`tailnet.hujson`).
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_approvals: BTreeMap<i64, Vec<IpNet>>,
    /// Stable node-key owner for each `route_approvals` entry, so approvals follow the node
    /// across persisted-state restores and manifest reloads that reassign numeric IDs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_approval_owners: BTreeMap<i64, NodePublicKey>,
    /// Node IDs explicitly removed through the admin CLI; skipped on startup and manifest reload.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_node_ids: BTreeSet<i64>,
    #[serde(default)]
    pub dns: ManifestDnsConfig,
    #[serde(default, alias = "Hosts", skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, String>,
    #[serde(default, alias = "Groups", skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Vec<String>>,
    #[serde(
        default,
        alias = "tagOwners",
        alias = "TagOwners",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub tag_owners: BTreeMap<String, Vec<String>>,
    #[serde(default, alias = "autoApprovers", alias = "AutoApprovers")]
    pub auto_approvers: ManifestAutoApprovers,
    #[serde(default, alias = "ACLs")]
    pub acls: Vec<ManifestAclRule>,
    #[serde(default, alias = "Grants", skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<ManifestGrantRule>,
    #[serde(default, alias = "Tests", skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<ManifestAclTest>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forbid_unpinned_static_tofu: bool,
    #[serde(default, flatten, skip_serializing)]
    pub unsupported_fields: BTreeMap<String, serde_json::Value>,
}

static NEXT_MANIFEST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Validated, normalized snapshot produced from a [`TailnetManifest`].
#[derive(Debug, Clone)]
pub struct ValidatedManifest {
    /// Monotonic process-unique generation preventing pointer-reuse ABA collisions in per-node
    /// derived route/wire caches across hot reloads.
    pub manifest_id: u64,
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
    pub allow_tofu: bool,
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
    pub reusable: bool,
    pub expiration: Option<DateTime<Utc>>,
    pub user_id: i64,
    pub allowed_node_keys: Vec<NodePublicKey>,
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

fn validate_dns_name_labels(name: &str, label_kind: &str) -> Result<String, String> {
    let trimmed = name
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!(
            "invalid {label_kind} '{name}': expected 1..=253 bytes"
        ));
    }
    for part in trimmed.split('.') {
        validate_dns_label(part)?;
    }
    Ok(trimmed)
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
            .ok_or_else(|| format!("DoH resolver URL '{trimmed}' missing host"))?
            .trim_end_matches('.');
        let boot = bootstrap_ips
            .iter()
            .find(|(k, _)| k.trim().trim_end_matches('.').eq_ignore_ascii_case(host))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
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
        if sa.port() == 0 {
            return Err(format!(
                "invalid DNS resolver '{trimmed}': port cannot be 0"
            ));
        }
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
    /// Return the routes approved for the node currently owning `node_key`.
    pub fn route_approvals_for_owner(&self, node_key: &NodePublicKey) -> Vec<IpNet> {
        let mut out = Vec::new();
        for (&id, owner) in &self.route_approval_owners {
            if owner != node_key {
                continue;
            }
            if let Some(routes) = self.route_approvals.get(&id) {
                for r in routes {
                    if !out.contains(r) {
                        out.push(*r);
                    }
                }
            }
        }
        out
    }

    /// Re-key approvals by stable node key after restoring state or reloading a manifest.
    /// Approvals whose owner is no longer present are dropped; returns true if changed.
    pub fn remap_route_approvals_by_owner(
        &mut self,
        key_to_id: &HashMap<NodePublicKey, i64>,
    ) -> bool {
        let old_approvals = self.route_approvals.clone();
        let old_owners = self.route_approval_owners.clone();
        let mut approvals: BTreeMap<i64, Vec<IpNet>> = BTreeMap::new();
        let mut owners: BTreeMap<i64, NodePublicKey> = BTreeMap::new();
        for (&id, routes) in &old_approvals {
            let Some(owner) = old_owners.get(&id).copied() else {
                continue;
            };
            let Some(&target) = key_to_id.get(&owner) else {
                continue;
            };
            let entry = approvals.entry(target).or_default();
            for r in routes {
                if !entry.contains(r) {
                    entry.push(*r);
                }
            }
            owners.insert(target, owner);
        }
        let changed = approvals != old_approvals || owners != old_owners;
        self.route_approvals = approvals;
        self.route_approval_owners = owners;
        changed
    }

    /// Parse and validate a HuJSON `tailnet.hujson` document, including compiling all ACLs, grants,
    /// and running any embedded declarative `tests`.
    pub fn parse_and_validate(hujson: &str) -> Result<ValidatedManifest, String> {
        let clean = strip_hujson(hujson)?;
        let mut manifest: Self = serde_json::from_str(&clean)
            .map_err(|e| format!("parse tailnet manifest JSON: {e}"))?;
        if let Some(bad_key) = manifest.unsupported_fields.keys().next() {
            return Err(format!(
                "unsupported top-level policy/manifest field '{bad_key}' (refusing to silently ignore unknown or security-relevant policy fields)"
            ));
        }
        for (idx, rule) in manifest.acls.iter().enumerate() {
            if let Some(bad_key) = rule.unsupported_fields.keys().next() {
                return Err(format!(
                    "ACL rule #{}: unsupported field '{bad_key}' (refusing to silently strip unknown ACL constraint)",
                    idx + 1
                ));
            }
        }
        for (idx, grant) in manifest.grants.iter().enumerate() {
            if let Some(bad_key) = grant.unsupported_fields.keys().next() {
                return Err(format!(
                    "grant #{}: unsupported field '{bad_key}' (refusing to silently strip security-restricting grant constraint such as 'srcPosture' or 'via')",
                    idx + 1
                ));
            }
        }
        manifest.domain = validate_domain(&manifest.domain)?;
        if let Some(pool6) = manifest.ipv6_pool {
            let tr = pool6.trunc();
            let forbidden_v6 = [
                Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 96),
                Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
                Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48),
                Ipv6Net::new_assert(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
                Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
                Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
                Ipv6Net::new_assert(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128),
                Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                Ipv6Net::new_assert(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
                Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
                Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
                Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            ];
            for ex in forbidden_v6 {
                if tr.contains(&ex) || ex.contains(&tr) {
                    return Err(format!(
                        "ipv6_pool '{pool6}' overlaps reserved IPv6 prefix '{ex}'"
                    ));
                }
            }
        }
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
        let mut seen_user_logins = HashSet::new();
        for u in &users {
            if u.id <= 0 || u.id > MAX_SAFE_ENTITY_ID || !seen_user_ids.insert(u.id) {
                return Err(format!("invalid or duplicate user id {} in manifest", u.id));
            }
            let norm_login = u.login_name.trim().to_ascii_lowercase();
            if norm_login.is_empty() {
                return Err(format!("user id {} has empty login_name", u.id));
            }
            if !seen_user_logins.insert(norm_login) {
                return Err(format!(
                    "duplicate user login_name '{}' in manifest",
                    u.login_name
                ));
            }
        }
        let mut lhs_counts: BTreeMap<String, usize> = BTreeMap::new();
        for u in &users {
            if let Some((lhs, _)) = u.login_name.trim().split_once('@')
                && !lhs.is_empty()
            {
                *lhs_counts.entry(lhs.to_ascii_lowercase()).or_default() += 1;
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
                        || u.login_name.split('@').next().is_some_and(|lhs| {
                            lhs.eq_ignore_ascii_case(raw)
                                && lhs_counts.get(&lhs.to_ascii_lowercase()).copied() == Some(1)
                        })
                })
                .map(|u| u.id)
                .ok_or_else(|| format!("unknown or ambiguous user '{raw}' referenced in manifest"))
        };

        for (alias, raw_ip) in &manifest.hosts {
            if alias.trim().is_empty() {
                return Err("hosts contains an empty host alias".to_string());
            }
            let clean = raw_ip
                .trim()
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .unwrap_or(raw_ip.trim());
            if clean.parse::<IpAddr>().is_err() && clean.parse::<IpNet>().is_err() {
                return Err(format!(
                    "hosts entry '{alias}' -> '{raw_ip}' is not a valid IP address or CIDR"
                ));
            }
        }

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
                if id <= 0 || id > MAX_SAFE_ENTITY_ID {
                    return Err(format!(
                        "node '{}' has out-of-range id {id} (expected 1..={MAX_SAFE_ENTITY_ID})",
                        n.name
                    ));
                }
                if !used_ids.insert(id) {
                    return Err(format!("duplicate node id {id} in manifest"));
                }
            }
        }
        let mut next_auto_id: i64 = 1;
        let mut seen_names = HashSet::new();
        let mut seen_keys = HashSet::new();
        let mut seen_key_cofactors = HashSet::new();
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
            if !ts_keys::is_contributory_x25519_public(&n.node_key.to_bytes()) {
                return Err(format!("node '{name}' has low-order Curve25519 node_key"));
            }
            if !seen_keys.insert(n.node_key) {
                return Err(format!("duplicate node_key on node '{name}'"));
            }
            let Some(nk_cid) = ts_keys::x25519_cofactor_id(&n.node_key.to_bytes()) else {
                return Err(format!("node '{name}' has low-order Curve25519 node_key"));
            };
            if !seen_key_cofactors.insert(nk_cid) {
                return Err(format!(
                    "node '{name}' shares a Curve25519 cofactor with another static node_key"
                ));
            }
            if let Some(mk) = n.machine_key {
                if mk.to_bytes().iter().all(|&b| b == 0) {
                    return Err(format!("node '{name}' has all-zero machine_key"));
                }
                if !ts_keys::is_contributory_x25519_public(&mk.to_bytes()) {
                    return Err(format!(
                        "node '{name}' has low-order Curve25519 machine_key"
                    ));
                }
            }
            if is_reserved_tailnet_v4(n.ipv4) || !manifest.ipv4_pool.trunc().contains(&n.ipv4) {
                return Err(format!(
                    "node '{name}' tailnet IPv4 {} is reserved or outside ipv4_pool {}",
                    n.ipv4, manifest.ipv4_pool
                ));
            }
            if !seen_v4.insert(n.ipv4) {
                return Err(format!("duplicate tailnet IPv4 {} on '{name}'", n.ipv4));
            }
            if let Some(v6) = n.ipv6 {
                if is_invalid_tailnet_v6(v6)
                    || manifest
                        .ipv6_pool
                        .is_some_and(|pool6| !pool6.trunc().contains(&v6))
                {
                    return Err(format!(
                        "node '{name}' tailnet IPv6 {v6} is reserved or outside ipv6_pool"
                    ));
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
                let tr = if r.prefix_len() == 0 {
                    r.trunc()
                } else {
                    validate_non_exit_route(*r, manifest.ipv4_pool, manifest.ipv6_pool)
                        .map_err(|e| format!("node '{name}' approved_routes: {e}"))?
                };
                if !approved_routes.contains(&tr) {
                    approved_routes.push(tr);
                }
            }
            let id = match n.id {
                Some(id) => id,
                None => {
                    while used_ids.contains(&next_auto_id)
                        || manifest.revoked_node_ids.contains(&next_auto_id)
                    {
                        next_auto_id = next_auto_id
                            .checked_add(1)
                            .filter(|&v| v <= MAX_SAFE_ENTITY_ID)
                            .ok_or_else(|| "exhausted manifest node id space".to_string())?;
                    }
                    used_ids.insert(next_auto_id);
                    next_auto_id
                }
            };
            if n.machine_key.is_none()
                && (n.allow_tofu == Some(false)
                    || (manifest.forbid_unpinned_static_tofu && n.allow_tofu != Some(true)))
            {
                return Err(format!(
                    "node '{name}' omits machine_key while unpinned static TOFU is disabled"
                ));
            }
            let allow_tofu = n
                .allow_tofu
                .unwrap_or(!manifest.forbid_unpinned_static_tofu);
            let user_id = resolve_user(n.user.as_deref(), !n.tags.is_empty())?;
            resolved_nodes.push(ResolvedStaticNode {
                id,
                name,
                node_key: n.node_key,
                machine_key: n.machine_key,
                allow_tofu,
                ipv4: n.ipv4,
                ipv6: n.ipv6,
                tags: n.tags.clone(),
                approved_routes,
                user_id,
            });
        }
        resolved_nodes.sort_by_key(|n| n.id);

        let static_ids: HashSet<i64> = resolved_nodes.iter().map(|n| n.id).collect();
        for &id in &manifest.revoked_node_ids {
            if !(1..=MAX_SAFE_ENTITY_ID).contains(&id) {
                return Err(format!(
                    "revoked_node_ids contains invalid node id {id} (expected 1..={MAX_SAFE_ENTITY_ID})"
                ));
            }
            if static_ids.contains(&id) {
                return Err(format!(
                    "node id {id} is both declared in nodes and listed in revoked_node_ids"
                ));
            }
        }
        let mut seen_approval_owners = HashSet::new();
        for (&id, owner) in &manifest.route_approval_owners {
            if !manifest.route_approvals.contains_key(&id) {
                return Err(format!(
                    "route_approval_owners[{id}] has no matching route_approvals entry"
                ));
            }
            if owner.to_bytes().iter().all(|&b| b == 0) {
                return Err(format!("route_approval_owners[{id}] has all-zero node_key"));
            }
            if !ts_keys::is_contributory_x25519_public(&owner.to_bytes()) {
                return Err(format!(
                    "route_approval_owners[{id}] has low-order Curve25519 node_key"
                ));
            }
            if !seen_approval_owners.insert(*owner) {
                return Err(format!(
                    "route_approval_owners assigns node_key to multiple route_approvals ids (duplicate at id {id})"
                ));
            }
        }
        for (&id, routes) in &manifest.route_approvals {
            if !(1..=MAX_SAFE_ENTITY_ID).contains(&id) {
                return Err(format!(
                    "route_approvals contains invalid node id {id} (expected 1..={MAX_SAFE_ENTITY_ID})"
                ));
            }
            if !manifest.route_approval_owners.contains_key(&id) {
                return Err(format!(
                    "route_approvals[{id}] requires a matching route_approval_owners entry"
                ));
            }
            if routes.len() > 4096 {
                return Err(format!(
                    "route_approvals for node id {id} exceeds 4096 routes"
                ));
            }
            for r in routes {
                if r.prefix_len() == 0 {
                    return Err(format!(
                        "route_approvals[{id}]: exit-node (/0) approval is not permitted; use a node's approved_routes or auto_approve_routes"
                    ));
                }
                validate_non_exit_route(*r, manifest.ipv4_pool, manifest.ipv6_pool)
                    .map_err(|e| format!("route_approvals[{id}]: {e}"))?;
            }
        }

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
            let mut bk_routes = Vec::with_capacity(bk.auto_approve_routes.len());
            for r in &bk.auto_approve_routes {
                let tr = if r.prefix_len() == 0 {
                    r.trunc()
                } else {
                    validate_non_exit_route(*r, manifest.ipv4_pool, manifest.ipv6_pool)
                        .map_err(|e| format!("bootstrap_keys auto_approve_routes: {e}"))?
                };
                if !bk_routes.contains(&tr) {
                    bk_routes.push(tr);
                }
            }
            bootstrap_keys.push(ResolvedBootstrapKey {
                digest,
                tags: bk.tags.clone(),
                auto_approve_routes: bk_routes,
                ephemeral: bk.ephemeral,
                reusable: bk.reusable,
                expiration: bk.expiration,
                user_id,
                allowed_node_keys: bk.allowed_node_keys.clone(),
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
                    if let Some(sp) = dn.stun_port
                        && !(-1..=65_535).contains(&sp)
                    {
                        return Err(format!(
                            "derp_map region {} node '{}' has invalid stun_port {sp} (expected -1..=65535)",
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
            let clean_suffix = validate_dns_name_labels(suffix, "dns.routes domain suffix")?;
            let parsed_list = rlist
                .iter()
                .map(|r| parse_resolver_entry(r, &manifest.dns.bootstrap_ips))
                .collect::<Result<Vec<_>, String>>()?;
            routes.insert(clean_suffix, parsed_list);
        }
        let mut domains = Vec::new();
        if manifest.dns.magic_dns {
            domains.push(manifest.domain.clone());
        }
        for sd in &manifest.dns.search_domains {
            let trimmed_sd = sd.trim().trim_end_matches('.');
            if !trimmed_sd.is_empty() {
                let clean_sd = validate_dns_name_labels(trimmed_sd, "dns.search_domains entry")?;
                if !domains.contains(&clean_sd) {
                    domains.push(clean_sd);
                }
            }
        }
        let mut extra_records = Vec::with_capacity(manifest.dns.extra_records.len());
        for er in &manifest.dns.extra_records {
            let rec_name = validate_dns_name_labels(&er.name, "dns.extra_records.name")?;
            let rec_type = er.record_type.trim().to_ascii_uppercase();
            let rec_val = er.value.trim();
            match rec_type.as_str() {
                "" | "A" => {
                    let ip: Ipv4Addr = rec_val.parse().map_err(|e| {
                        format!(
                            "dns.extra_records '{rec_name}' (type A) requires an IPv4 value, got '{rec_val}': {e}"
                        )
                    })?;
                    extra_records.push(WireDnsRecord {
                        name: rec_name,
                        r#type: "A".to_string(),
                        value: ip.to_string(),
                    });
                }
                "AAAA" => {
                    let ip: Ipv6Addr = rec_val.parse().map_err(|e| {
                        format!(
                            "dns.extra_records '{rec_name}' (type AAAA) requires an IPv6 value, got '{rec_val}': {e}"
                        )
                    })?;
                    extra_records.push(WireDnsRecord {
                        name: rec_name,
                        r#type: "AAAA".to_string(),
                        value: ip.to_string(),
                    });
                }
                other => {
                    return Err(format!(
                        "dns.extra_records '{rec_name}' has unsupported record type '{other}' (supported: A, AAAA)"
                    ));
                }
            }
        }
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
            manifest_id: NEXT_MANIFEST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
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
        #[serde(default)]
        email: Option<String>,
        #[serde(default, alias = "displayName")]
        display_name: Option<String>,
    }
    #[derive(Deserialize)]
    struct HsNode {
        id: serde_json::Value,
        #[serde(default)]
        name: String,
        #[serde(default, alias = "givenName")]
        given_name: String,
        #[serde(alias = "nodeKey")]
        node_key: String,
        #[serde(default, alias = "machineKey")]
        machine_key: Option<String>,
        #[serde(default, alias = "ipAddresses", deserialize_with = "null_to_default")]
        ip_addresses: Vec<IpAddr>,
        #[serde(default, deserialize_with = "null_to_default")]
        tags: Vec<String>,
        #[serde(default, alias = "forcedTags", deserialize_with = "null_to_default")]
        forced_tags: Vec<String>,
        #[serde(default, alias = "validTags", deserialize_with = "null_to_default")]
        valid_tags: Vec<String>,
        #[serde(
            default,
            alias = "approvedRoutes",
            deserialize_with = "null_to_default"
        )]
        approved_routes: Vec<IpNet>,
        #[serde(default)]
        expired: bool,
        #[serde(default)]
        expiry: Option<serde_json::Value>,
        #[serde(default)]
        user: Option<HsUser>,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum HsNodesPayload {
        List(Vec<HsNode>),
        Wrapped {
            #[serde(default, deserialize_with = "null_to_default")]
            nodes: Vec<HsNode>,
        },
    }

    let clean_domain = validate_domain(domain)?;
    let hs_nodes: Vec<HsNode> = match serde_json::from_str::<HsNodesPayload>(nodes_json)
        .map_err(|e| format!("parse Headscale nodes JSON: {e}"))?
    {
        HsNodesPayload::List(v) => v,
        HsNodesPayload::Wrapped { nodes } => nodes,
    };

    let export_now = chrono::Utc::now();
    let mut users_map: BTreeMap<i64, ManifestUser> = BTreeMap::new();
    let mut used_user_logins: HashSet<String> = HashSet::new();
    let mut used_node_labels: HashSet<String> = HashSet::new();
    let mut saw_ula_ipv6 = false;
    let ula_pool = default_ula_v6_pool();
    let mut nodes = Vec::new();
    for hn in hs_nodes {
        if hn.expired {
            continue;
        }
        let is_ts_expired = match hn.expiry.as_ref() {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::String(s)) => {
                let raw_exp = s.trim();
                if raw_exp.is_empty() {
                    false
                } else {
                    let parsed_exp = chrono::DateTime::parse_from_rfc3339(raw_exp)
                        .map_err(|e| format!("parse Headscale node expiry '{raw_exp}': {e}"))?
                        .with_timezone(&chrono::Utc);
                    // Go `time.Time{}` serializes at year 1 (`0001-01-01T00:00:00Z`) for non-expiring nodes.
                    chrono::Datelike::year(&parsed_exp) > 1 && parsed_exp <= export_now
                }
            }
            Some(serde_json::Value::Object(obj)) => {
                // `headscale nodes list -o json` marshals `*timestamppb.Timestamp` via Go
                // `encoding/json` as `{"seconds": ..., "nanos": ...}` (or `{}` / `-62135596800`
                // for unset / `time.Time{}`).
                let parse_i64_field = |key: &str| -> Result<i64, String> {
                    match obj.get(key) {
                        None | Some(serde_json::Value::Null) => Ok(0),
                        Some(v) => v
                            .as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                            .ok_or_else(|| {
                                format!("invalid Headscale node expiry.{key} value {v}")
                            }),
                    }
                };
                let secs = parse_i64_field("seconds")?;
                let nanos_raw = parse_i64_field("nanos")?;
                if secs <= 0 {
                    false
                } else {
                    let nanos = u32::try_from(nanos_raw.clamp(0, 999_999_999)).unwrap_or(0);
                    let parsed_exp = chrono::DateTime::<chrono::Utc>::from_timestamp(secs, nanos)
                        .ok_or_else(|| {
                        format!("out-of-range Headscale node expiry.seconds {secs}")
                    })?;
                    parsed_exp <= export_now
                }
            }
            Some(other) => {
                return Err(format!("invalid Headscale node expiry JSON value {other}"));
            }
        };
        if is_ts_expired {
            continue;
        }
        let node_id = hn
            .id
            .as_i64()
            .or_else(|| hn.id.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| hn.id.as_str()?.trim().parse::<i64>().ok())
            .filter(|&v| (1..=MAX_SAFE_ENTITY_ID).contains(&v))
            .ok_or_else(|| format!("invalid Headscale node id {}", hn.id))?;
        let raw_name = if !hn.given_name.trim().is_empty() {
            hn.given_name.trim()
        } else {
            hn.name.trim()
        };
        let base_label = sanitize_exported_label(raw_name, node_id);
        let label = if !used_node_labels.contains(&base_label) {
            used_node_labels.insert(base_label.clone());
            base_label
        } else {
            let mut chosen = format!("node-{node_id}");
            for suffix in 2..10_000 {
                let trimmed_base = if base_label.len() > 55 {
                    base_label[..55].trim_end_matches('-')
                } else {
                    base_label.as_str()
                };
                let cand = format!("{trimmed_base}-{suffix}");
                if validate_dns_label(&cand).is_ok() && used_node_labels.insert(cand.clone()) {
                    chosen = cand;
                    break;
                }
            }
            chosen
        };
        let node_key: NodePublicKey = hn
            .node_key
            .trim()
            .parse()
            .map_err(|e| format!("parse node_key on Headscale node {node_id}: {e}"))?;
        if !ts_keys::is_contributory_x25519_public(&node_key.to_bytes()) {
            return Err(format!(
                "Headscale node {node_id} has non-contributory/low-order node_key"
            ));
        }
        let machine_key: Option<MachinePublicKey> = match hn
            .machine_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(mk) => {
                let parsed: MachinePublicKey = mk
                    .parse()
                    .map_err(|e| format!("parse machine_key on Headscale node {node_id}: {e}"))?;
                if parsed.to_bytes().iter().all(|&b| b == 0) {
                    None
                } else if !ts_keys::is_contributory_x25519_public(&parsed.to_bytes()) {
                    return Err(format!(
                        "Headscale node {node_id} has non-contributory/low-order machine_key"
                    ));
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
            .ok_or_else(|| format!("Headscale node {node_id} ('{label}') has no IPv4 address"))?;
        let ipv6 = hn.ip_addresses.iter().find_map(|ip| match ip {
            IpAddr::V6(v6) => Some(*v6),
            IpAddr::V4(_) => None,
        });
        if let Some(v6) = ipv6
            && ula_pool.contains(&v6)
        {
            saw_ula_ipv6 = true;
        }
        let mut tags = Vec::new();
        for t in hn
            .tags
            .into_iter()
            .chain(hn.forced_tags)
            .chain(hn.valid_tags)
        {
            let trimmed = t.trim();
            if !trimmed.is_empty() && !tags.iter().any(|existing: &String| existing == trimmed) {
                tags.push(trimmed.to_string());
            }
        }
        let mut user_login = None;
        if tags.is_empty()
            && let Some(u) = hn.user
        {
            let uid =
                u.id.as_ref()
                    .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
                    .filter(|&v| (1..=MAX_SAFE_ENTITY_ID).contains(&v))
                    .unwrap_or(1);
            let raw_uname = u
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| u.email.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .or_else(|| {
                    u.display_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("default");
            let base_login = if raw_uname.contains('@') {
                raw_uname.to_ascii_lowercase()
            } else {
                format!("{}@{clean_domain}", raw_uname.to_ascii_lowercase())
            };
            let entry = users_map.entry(uid).or_insert_with(|| {
                let unique_login = if used_user_logins.insert(base_login.clone()) {
                    base_login.clone()
                } else {
                    let dedup = format!("user-{uid}@{clean_domain}");
                    used_user_logins.insert(dedup.clone());
                    dedup
                };
                ManifestUser {
                    id: uid,
                    login_name: unique_login,
                    display_name: u
                        .display_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                }
            });
            user_login = Some(entry.login_name.clone());
        }

        if machine_key.is_none() {
            tracing::warn!(
                node_id,
                name = %label,
                "Headscale node exported without pinned machine_key; initial registration will require a matching durable bootstrap_keys entry"
            );
        }
        nodes.push(ManifestNode {
            id: Some(node_id),
            name: label,
            node_key,
            machine_key,
            allow_tofu: None,
            ipv4,
            ipv6,
            tags,
            approved_routes: hn.approved_routes,
            user: user_login,
        });
    }

    #[derive(Default, Deserialize)]
    struct PartialPolicy {
        #[serde(default, alias = "Hosts")]
        hosts: BTreeMap<String, String>,
        #[serde(default, alias = "Groups")]
        groups: BTreeMap<String, Vec<String>>,
        #[serde(default, alias = "tagOwners", alias = "TagOwners")]
        tag_owners: BTreeMap<String, Vec<String>>,
        #[serde(default, alias = "autoApprovers", alias = "AutoApprovers")]
        auto_approvers: ManifestAutoApprovers,
        #[serde(default, alias = "ACLs")]
        acls: Vec<ManifestAclRule>,
        #[serde(default, alias = "Grants")]
        grants: Vec<ManifestGrantRule>,
        #[serde(default, rename = "tests", alias = "Tests")]
        _tests: Vec<serde_json::Value>,
        #[serde(default, flatten)]
        unsupported_fields: BTreeMap<String, serde_json::Value>,
    }

    let policy = match policy_hujson {
        Some(raw) => {
            let clean = strip_hujson(raw)?;
            let parsed = serde_json::from_str::<PartialPolicy>(&clean)
                .map_err(|e| format!("parse Headscale policy HuJSON: {e}"))?;
            if let Some(bad_key) = parsed.unsupported_fields.keys().next() {
                return Err(format!(
                    "Headscale policy contains unsupported top-level field '{bad_key}' (refusing to silently drop policy restrictions)"
                ));
            }
            for (idx, rule) in parsed.acls.iter().enumerate() {
                if let Some(bad_key) = rule.unsupported_fields.keys().next() {
                    return Err(format!(
                        "Headscale policy ACL rule #{} contains unsupported field '{bad_key}'",
                        idx + 1
                    ));
                }
            }
            for (idx, grant) in parsed.grants.iter().enumerate() {
                if let Some(bad_key) = grant.unsupported_fields.keys().next() {
                    return Err(format!(
                        "Headscale policy grant #{} contains unsupported field '{bad_key}' (refusing to silently strip security-restricting grant constraint)",
                        idx + 1
                    ));
                }
            }
            parsed
        }
        None => PartialPolicy {
            acls: vec![ManifestAclRule {
                action: "accept".to_string(),
                proto: None,
                src: vec!["*".to_string()],
                dst: vec!["*:*".to_string()],
                unsupported_fields: BTreeMap::new(),
            }],
            ..PartialPolicy::default()
        },
    };

    let derp_map = match derp_yaml_or_json {
        Some(raw) => parse_headscale_derp(raw)?,
        None => ManifestDerpMap::default(),
    };

    // If `users_map` is non-empty, also register any `user@domain` principals referenced in
    // `groups`, `tagOwners`, `autoApprovers`, `acls`, or `grants` that currently own zero active
    // nodes so strict manifest principal validation accepts node-less users cleanly.
    if !users_map.is_empty() {
        let mut next_uid = users_map
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let mut extra_tokens = Vec::new();
        for members in policy
            .groups
            .values()
            .chain(policy.tag_owners.values())
            .chain(policy.auto_approvers.routes.values())
        {
            for m in members {
                extra_tokens.push(m.trim().to_ascii_lowercase());
            }
        }
        for m in &policy.auto_approvers.exit_node {
            extra_tokens.push(m.trim().to_ascii_lowercase());
        }
        for rule in &policy.acls {
            for s in &rule.src {
                extra_tokens.push(s.trim().to_ascii_lowercase());
            }
            for d in &rule.dst {
                if let Some((lhs, _)) = d.rsplit_once(':') {
                    extra_tokens.push(lhs.trim().to_ascii_lowercase());
                }
            }
        }
        for grant in &policy.grants {
            for entry in grant.src.iter().chain(grant.dst.iter()) {
                extra_tokens.push(entry.trim().to_ascii_lowercase());
            }
        }
        for tok in extra_tokens {
            if let Some((local, dom)) = tok.split_once('@')
                && !local.is_empty()
                && !dom.is_empty()
                && !dom.contains('@')
                && !tok.chars().any(char::is_whitespace)
                && used_user_logins.insert(tok.clone())
            {
                while users_map.contains_key(&next_uid) {
                    next_uid = next_uid
                        .checked_add(1)
                        .filter(|&v| v <= MAX_SAFE_ENTITY_ID)
                        .ok_or_else(|| "exhausted exported user id space".to_string())?;
                }
                if next_uid > MAX_SAFE_ENTITY_ID {
                    return Err("exhausted exported user id space".to_string());
                }
                let uid = next_uid;
                next_uid = next_uid.saturating_add(1);
                users_map.insert(
                    uid,
                    ManifestUser {
                        id: uid,
                        login_name: tok,
                        display_name: None,
                    },
                );
            }
        }
    }

    let manifest = TailnetManifest {
        domain: clean_domain,
        ipv4_pool: default_v4_pool(),
        ipv6_pool: if saw_ula_ipv6 { Some(ula_pool) } else { None },
        ha_probe_interval_secs: DEFAULT_HA_PROBE_INTERVAL_SECS,
        ha_probe_timeout_secs: DEFAULT_HA_PROBE_TIMEOUT_SECS,
        users: users_map.into_values().collect(),
        nodes,
        bootstrap_keys: Vec::new(),
        derp_map,
        route_approvals: BTreeMap::new(),
        route_approval_owners: BTreeMap::new(),
        revoked_node_ids: BTreeSet::new(),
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
        forbid_unpinned_static_tofu: false,
        unsupported_fields: BTreeMap::new(),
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
        if t == "-" {
            flush_node(&mut cur_reg, &mut cur_node);
            cur_node = Some(ManifestDerpNode::default());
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
        } else if matches!(key.as_str(), "regioncode" | "regionname" | "avoid") {
            flush_node(&mut cur_reg, &mut cur_node);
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
