//! TS2021 control-plane wire types (`RegisterRequest`/`RegisterResponse`, `MapResponse`, `Node`,
//! `DERPMap`, `DNSConfig`, `FilterRule`, `PingRequest`) and zstd frame encoding.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use ts_keys::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

/// Maximum JSON byte size accepted on `/machine/register` or `/machine/map` requests (`256 KiB`).
pub const MAX_CONTROL_RPC_BODY_BYTES: usize = 256 * 1024;
const MAX_WIRE_ENDPOINTS: usize = 64;
const MAX_WIRE_ROUTABLE_IPS: usize = 256;
const MAX_WIRE_REQUEST_TAGS: usize = 64;
const MAX_WIRE_SERVICES: usize = 64;
const MAX_WIRE_HOSTINFO_STR_BYTES: usize = 256;
const MAX_WIRE_COMPRESS_BYTES: usize = 64;
const MAX_WIRE_FOLLOWUP_BYTES: usize = 1024;

fn trunc_utf8_shrink(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.shrink_to_fit();
    }
}

fn bounded_string<'de, D, const MAX_BYTES: usize>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut s = Option::<String>::deserialize(deserializer)?.unwrap_or_default();
    trunc_utf8_shrink(&mut s, MAX_BYTES);
    Ok(s)
}

fn bounded_opt_string<'de, D, const MAX_BYTES: usize>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut opt = Option::<String>::deserialize(deserializer)?;
    if let Some(ref mut s) = opt {
        trunc_utf8_shrink(s, MAX_BYTES);
    }
    Ok(opt)
}

/// Deserialize `null` as `T::default()` so Go/Surge clients sending JSON `null` for nil slices
/// (`"Endpoints": null`, `"Services": null`, `"RoutableIPs": null`) never fail decoding.
pub fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserialize a nullable JSON array keeping at most `CAP` entries while discarding any overflow
/// elements via `IgnoredAny` without allocating unbounded `Vec` capacity (`[H-04]`).
fn bounded_null_to_vec<'de, D, T, const CAP: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Visitor<T, const CAP: usize>(std::marker::PhantomData<T>);
    impl<'de, T, const CAP: usize> serde::de::Visitor<'de> for Visitor<T, CAP>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "null or a sequence of at most {CAP} items")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_seq(self)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while out.len() < CAP {
                match seq.next_element::<T>()? {
                    Some(v) => out.push(v),
                    None => return Ok(out),
                }
            }
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(out)
        }
    }
    deserializer.deserialize_option(Visitor::<T, CAP>(std::marker::PhantomData))
}

fn bounded_null_to_strings<'de, D, const CAP: usize, const MAX_BYTES: usize>(
    deserializer: D,
) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Vec<String> = bounded_null_to_vec::<D, String, CAP>(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|mut s| {
            trunc_utf8_shrink(&mut s, MAX_BYTES);
            s
        })
        .collect())
}

fn bounded_null_to_services<'de, D, const CAP: usize, const MAX_BYTES: usize>(
    deserializer: D,
) -> Result<Vec<WireService>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Vec<WireService> = bounded_null_to_vec::<D, WireService, CAP>(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|mut svc| {
            trunc_utf8_shrink(&mut svc.proto, MAX_BYTES);
            trunc_utf8_shrink(&mut svc.description, MAX_BYTES);
            svc
        })
        .collect())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct WireMapRequest {
    pub version: u16,
    #[serde(deserialize_with = "bounded_string::<_, MAX_WIRE_COMPRESS_BYTES>")]
    pub compress: String,
    pub keep_alive: bool,
    pub node_key: Option<NodePublicKey>,
    pub disco_key: Option<DiscoPublicKey>,
    pub stream: bool,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: Option<WireHostInfo>,
    #[serde(deserialize_with = "bounded_null_to_vec::<_, SocketAddr, MAX_WIRE_ENDPOINTS>")]
    pub endpoints: Vec<SocketAddr>,
    pub read_only: Option<bool>,
    pub omit_peers: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct WireRegisterAuth {
    pub auth_key: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct WireRegisterRequest {
    pub version: u16,
    pub node_key: Option<NodePublicKey>,
    pub old_node_key: Option<NodePublicKey>,
    pub auth: Option<WireRegisterAuth>,
    pub expiry: Option<DateTime<Utc>>,
    #[serde(deserialize_with = "bounded_opt_string::<_, MAX_WIRE_FOLLOWUP_BYTES>")]
    pub followup: Option<String>,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: Option<WireHostInfo>,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireUser {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireLogin {
    #[serde(rename = "ID")]
    pub id: i64,
    pub provider: String,
    pub login_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireUserProfile {
    #[serde(rename = "ID")]
    pub id: i64,
    pub login_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireRegisterResponse {
    pub user: WireUser,
    pub login: WireLogin,
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    pub error: String,
}

impl WireRegisterResponse {
    pub fn rejected(reason: impl Into<String>) -> Self {
        Self {
            user: WireUser {
                id: 0,
                display_name: None,
            },
            login: WireLogin {
                id: 0,
                provider: String::new(),
                login_name: String::new(),
                display_name: None,
            },
            node_key_expired: false,
            machine_authorized: false,
            auth_url: String::new(),
            error: reason.into(),
        }
    }

    pub fn authorized(user_id: i64, login_name: &str, display_name: Option<&str>) -> Self {
        Self {
            user: WireUser {
                id: user_id,
                display_name: display_name.map(ToOwned::to_owned),
            },
            login: WireLogin {
                id: user_id,
                provider: "keel-gitops".to_string(),
                login_name: login_name.to_owned(),
                display_name: display_name.map(ToOwned::to_owned),
            },
            node_key_expired: false,
            machine_authorized: true,
            auth_url: String::new(),
            error: String::new(),
        }
    }

    pub fn expired(user_id: i64, login_name: &str) -> Self {
        Self {
            user: WireUser {
                id: user_id,
                display_name: None,
            },
            login: WireLogin {
                id: user_id,
                provider: "keel-gitops".to_string(),
                login_name: login_name.to_owned(),
                display_name: None,
            },
            node_key_expired: true,
            machine_authorized: true,
            auth_url: String::new(),
            error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct WireService {
    pub proto: String,
    pub port: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct WireNetInfo {
    #[serde(rename = "PreferredDERP", skip_serializing_if = "Option::is_none")]
    pub preferred_derp: Option<u32>,
    #[serde(rename = "WorkingUDP", skip_serializing_if = "Option::is_none")]
    pub working_udp: Option<bool>,
    #[serde(
        rename = "MappingVariesByDestIP",
        skip_serializing_if = "Option::is_none"
    )]
    pub mapping_varies_by_dest_ip: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct WireHostInfo {
    #[serde(
        rename = "IPNVersion",
        deserialize_with = "bounded_string::<_, MAX_WIRE_HOSTINFO_STR_BYTES>",
        skip_serializing_if = "String::is_empty"
    )]
    pub ipn_version: String,
    #[serde(
        rename = "OS",
        deserialize_with = "bounded_string::<_, MAX_WIRE_HOSTINFO_STR_BYTES>",
        skip_serializing_if = "String::is_empty"
    )]
    pub os: String,
    #[serde(
        rename = "OSVersion",
        deserialize_with = "bounded_string::<_, MAX_WIRE_HOSTINFO_STR_BYTES>",
        skip_serializing_if = "String::is_empty"
    )]
    pub os_version: String,
    #[serde(
        deserialize_with = "bounded_opt_string::<_, MAX_WIRE_HOSTINFO_STR_BYTES>",
        skip_serializing_if = "Option::is_none"
    )]
    pub hostname: Option<String>,
    #[serde(
        rename = "RoutableIPs",
        default,
        deserialize_with = "bounded_null_to_vec::<_, IpNet, MAX_WIRE_ROUTABLE_IPS>",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub routable_ips: Vec<IpNet>,
    #[serde(
        default,
        deserialize_with = "bounded_null_to_strings::<_, MAX_WIRE_REQUEST_TAGS, MAX_WIRE_HOSTINFO_STR_BYTES>",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub request_tags: Vec<String>,
    #[serde(
        default,
        deserialize_with = "bounded_null_to_services::<_, MAX_WIRE_SERVICES, MAX_WIRE_HOSTINFO_STR_BYTES>",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub services: Vec<WireService>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_info: Option<WireNetInfo>,
    #[serde(skip_serializing_if = "is_false")]
    pub shields_up: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub peer_relay: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub udp_header_mask: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_header_mask_v2: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_fec: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireNode {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "StableID")]
    pub stable_id: String,
    pub name: String,
    pub user: i64,
    pub key: NodePublicKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_expiry: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<MachinePublicKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<DiscoPublicKey>,
    pub addresses: Vec<IpNet>,
    #[serde(rename = "AllowedIPs")]
    pub allowed_ips: Vec<IpNet>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(rename = "DERP", skip_serializing_if = "Option::is_none")]
    pub legacy_derp: Option<String>,
    #[serde(rename = "HomeDERP", skip_serializing_if = "Option::is_none")]
    pub home_derp: Option<u32>,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: WireHostInfo,
    pub created: DateTime<Utc>,
    pub cap: u16,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub primary_routes: Vec<IpNet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    pub machine_authorized: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub cap_map: BTreeMap<String, Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "is_false")]
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireDerpServer {
    pub name: String,
    #[serde(rename = "RegionID")]
    pub region_id: u32,
    #[serde(rename = "HostName")]
    pub host_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_name: Option<String>,
    #[serde(rename = "IPv4", skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(rename = "IPv6", skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    #[serde(rename = "STUNPort", skip_serializing_if = "Option::is_none")]
    pub stun_port: Option<i32>,
    #[serde(rename = "STUNOnly", skip_serializing_if = "is_false")]
    pub stun_only: bool,
    #[serde(rename = "DERPPort", skip_serializing_if = "is_zero_u16")]
    pub derp_port: u16,
    #[serde(skip_serializing_if = "is_false")]
    pub insecure_for_tests: bool,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireDerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: u32,
    pub region_code: String,
    pub region_name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub avoid: bool,
    pub nodes: Vec<WireDerpServer>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireDerpMap {
    #[serde(rename = "omitDefaultRegions", skip_serializing_if = "is_false")]
    pub omit_default_regions: bool,
    pub regions: BTreeMap<u32, WireDerpRegion>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireDnsResolver {
    pub addr: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bootstrap_resolution: Vec<IpAddr>,
    #[serde(skip_serializing_if = "is_false")]
    pub use_with_exit_node: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireDnsRecord {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub r#type: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireDnsConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<WireDnsResolver>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, Vec<WireDnsResolver>>,
    #[serde(rename = "Domains", skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(rename = "Proxied")]
    pub proxied: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_records: Vec<WireDnsRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WirePortRange {
    pub first: u16,
    pub last: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireDstPort {
    #[serde(rename = "IP")]
    pub ip: String,
    pub ports: WirePortRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireCapGrant {
    pub dsts: Vec<IpNet>,
    pub cap_map: BTreeMap<String, Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum WireFilterRule {
    Network {
        #[serde(rename = "SrcIPs")]
        src_ips: Vec<String>,
        #[serde(rename = "IPProto", skip_serializing_if = "Option::is_none")]
        ip_proto: Option<Vec<i32>>,
        #[serde(rename = "DstPorts")]
        dst_ports: Vec<WireDstPort>,
    },
    App {
        #[serde(rename = "SrcIPs")]
        src_ips: Vec<String>,
        #[serde(rename = "CapGrant")]
        cap_grant: Vec<WireCapGrant>,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WirePingRequest {
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(skip_serializing_if = "is_false")]
    pub log: bool,
    #[serde(rename = "URLIsNoise", skip_serializing_if = "is_false")]
    pub url_is_noise: bool,
}

#[derive(Debug, Clone)]
pub struct WirePeerNode {
    node: std::sync::Arc<WireNode>,
    raw_json: Option<std::sync::Arc<Box<serde_json::value::RawValue>>>,
}

impl WirePeerNode {
    pub fn from_wire_node(node: WireNode) -> Self {
        let raw_json = serde_json::to_string(&node)
            .ok()
            .and_then(|s| serde_json::value::RawValue::from_string(s).ok())
            .map(std::sync::Arc::new);
        Self {
            node: std::sync::Arc::new(node),
            raw_json,
        }
    }

    pub fn as_arc(&self) -> &std::sync::Arc<WireNode> {
        &self.node
    }
}

impl std::ops::Deref for WirePeerNode {
    type Target = WireNode;

    fn deref(&self) -> &Self::Target {
        &self.node
    }
}

impl Serialize for WirePeerNode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.raw_json.as_deref() {
            Some(raw) => raw.serialize(serializer),
            None => self.node.serialize(serializer),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SharedFilterRules(
    pub std::sync::Arc<Vec<WireFilterRule>>,
    std::sync::Arc<std::sync::OnceLock<Option<Box<serde_json::value::RawValue>>>>,
);

impl PartialEq for SharedFilterRules {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SharedFilterRules {}

impl std::ops::Deref for SharedFilterRules {
    type Target = Vec<WireFilterRule>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for SharedFilterRules {
    fn deref_mut(&mut self) -> &mut Self::Target {
        if self.1.get().is_some() || std::sync::Arc::strong_count(&self.1) > 1 {
            self.1 = std::sync::Arc::new(std::sync::OnceLock::new());
        }
        std::sync::Arc::make_mut(&mut self.0)
    }
}

impl Serialize for SharedFilterRules {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let cached = self.1.get_or_init(|| {
            serde_json::to_string(&*self.0)
                .ok()
                .and_then(|s| serde_json::value::RawValue::from_string(s).ok())
        });
        match cached.as_ref() {
            Some(raw) => raw.serialize(serializer),
            None => self.0.serialize(serializer),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireMapResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_alive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_request: Option<WirePingRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<WireNode>,
    #[serde(rename = "DERPMap", skip_serializing_if = "Option::is_none")]
    pub derp_map: Option<WireDerpMap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<WirePeerNode>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers_changed: Option<Vec<WirePeerNode>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers_removed: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub online_change: BTreeMap<i64, bool>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_seen_change: BTreeMap<i64, bool>,
    #[serde(rename = "DNSConfig", skip_serializing_if = "Option::is_none")]
    pub dns_config: Option<WireDnsConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_filter: Option<SharedFilterRules>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub user_profiles: Vec<WireUserProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_time: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<Vec<String>>,
}

impl WireMapResponse {
    pub fn keep_alive_frame() -> Self {
        Self {
            keep_alive: Some(true),
            ..Self::default()
        }
    }

    pub fn ha_ping_frame(probe_id: &str, external_base_url: Option<&str>) -> Self {
        let (url, url_is_noise) = match external_base_url {
            Some(base) => {
                let built = url::Url::parse(base).ok().map(|mut u| {
                    let prefix = u.path().trim_end_matches('/');
                    u.set_path(&format!("{prefix}/machine/ping-response"));
                    u.set_query(Some(&format!("id={probe_id}")));
                    u.set_fragment(None);
                    u.to_string()
                });
                match built {
                    Some(u) => (u, false),
                    None => (
                        format!("http://unused/machine/ping-response?id={probe_id}"),
                        true,
                    ),
                }
            }
            None => (
                format!("http://unused/machine/ping-response?id={probe_id}"),
                true,
            ),
        };
        Self {
            keep_alive: Some(true),
            ping_request: Some(WirePingRequest {
                url,
                log: false,
                url_is_noise,
            }),
            ..Self::default()
        }
    }
}

/// Format an `IpUsage`-compatible `IPv4` field (`Some("1.2.3.4")` or `Some("none")` when disabled).
pub fn format_derp_ipv4(ip: Option<Ipv4Addr>, disabled: bool) -> Option<String> {
    if disabled {
        Some("none".to_string())
    } else {
        ip.map(|a| a.to_string())
    }
}

/// Format an `IpUsage`-compatible `IPv6` field (`Some("2001:db8::1")` or `Some("none")` when disabled).
pub fn format_derp_ipv6(ip: Option<Ipv6Addr>, disabled: bool) -> Option<String> {
    if disabled {
        Some("none".to_string())
    } else {
        ip.map(|a| a.to_string())
    }
}

thread_local! {
    static ZSTD_ENCODER_TLS: std::cell::RefCell<(
        Option<zrip_encode::context::CompressContext>,
        Vec<u8>,
    )> = const { std::cell::RefCell::new((None, Vec::new())) };
}

pub(crate) fn encode_zstd_json_frame<T: Serialize>(resp: &T) -> Result<Bytes, String> {
    const JSON_SCRATCH_SHRINK_CAP: usize = 512 * 1024;
    const JSON_SCRATCH_RETAIN: usize = 128 * 1024;

    struct TlsScratchGuard<'a> {
        buf: &'a mut Vec<u8>,
        succeeded_len: Option<usize>,
    }

    impl Drop for TlsScratchGuard<'_> {
        fn drop(&mut self) {
            self.buf.clear();
            let should_shrink = match self.succeeded_len {
                Some(used) => used < JSON_SCRATCH_RETAIN,
                None => true,
            };
            if should_shrink && self.buf.capacity() > JSON_SCRATCH_SHRINK_CAP {
                self.buf.shrink_to(JSON_SCRATCH_RETAIN);
            }
        }
    }

    ZSTD_ENCODER_TLS.with(|tls| {
        let mut guard = tls.borrow_mut();
        let (ctx_slot, json_buf) = &mut *guard;
        json_buf.clear();
        let mut scratch = TlsScratchGuard {
            buf: json_buf,
            succeeded_len: None,
        };
        serde_json::to_writer(&mut *scratch.buf, resp)
            .map_err(|e| format!("serialize MapResponse JSON: {e}"))?;
        let zstd_ctx = match ctx_slot {
            Some(ctx) => ctx,
            None => ctx_slot.insert(
                zrip_encode::context::CompressContext::new(1)
                    .map_err(|e| format!("init zstd CompressContext: {e}"))?,
            ),
        };
        let compressed = zstd_ctx
            .compress(scratch.buf)
            .map_err(|e| format!("zstd-compress MapResponse frame: {e}"))?;
        let len = u32::try_from(compressed.len())
            .map_err(|_| format!("MapResponse frame too large ({} bytes)", compressed.len()))?;
        let mut out = Vec::with_capacity(4 + compressed.len());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&compressed);
        drop(compressed);
        scratch.succeeded_len = Some(scratch.buf.len());
        Ok(Bytes::from(out))
    })
}

#[cfg(test)]
pub(crate) fn zstd_tls_scratch_stats_for_test() -> (usize, usize) {
    ZSTD_ENCODER_TLS.with(|tls| {
        let guard = tls.borrow();
        (guard.1.len(), guard.1.capacity())
    })
}

/// Serialize `resp` to JSON, compress with level-1 `zstd` when `compress_zstd` is requested, and
/// prefix with the 4-byte little-endian frame length per TS2021 `/machine/map` wire framing.
pub fn encode_map_frame(resp: &WireMapResponse, compress_zstd: bool) -> Result<Bytes, String> {
    if !compress_zstd {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&[0u8; 4]);
        serde_json::to_writer(&mut out, resp)
            .map_err(|e| format!("serialize MapResponse JSON: {e}"))?;
        let payload_len = out.len() - 4;
        let len = u32::try_from(payload_len)
            .map_err(|_| format!("MapResponse frame too large ({payload_len} bytes)"))?;
        out[..4].copy_from_slice(&len.to_le_bytes());
        return Ok(Bytes::from(out));
    }

    encode_zstd_json_frame(resp)
}

/// Return a pre-encoded, length-prefixed TS2021 `KeepAlive` frame (`raw` or level-1 `zstd`),
/// initialized once per process so periodic `/machine/map` heartbeats perform zero JSON
/// serialization, zstd compression, or heap allocation.
pub fn encoded_keep_alive_frame(compress_zstd: bool) -> Bytes {
    static RAW_KEEPALIVE: std::sync::OnceLock<Bytes> = std::sync::OnceLock::new();
    static ZSTD_KEEPALIVE: std::sync::OnceLock<Bytes> = std::sync::OnceLock::new();

    if compress_zstd {
        ZSTD_KEEPALIVE
            .get_or_init(|| {
                encode_map_frame(&WireMapResponse::keep_alive_frame(), true)
                    .unwrap_or_else(|_| Bytes::new())
            })
            .clone()
    } else {
        RAW_KEEPALIVE
            .get_or_init(|| {
                encode_map_frame(&WireMapResponse::keep_alive_frame(), false)
                    .unwrap_or_else(|_| Bytes::new())
            })
            .clone()
    }
}
