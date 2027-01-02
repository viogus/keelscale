//! Unix domain socket JSON-line IPC protocol shared by `keelscaled` and `keel`.

use std::{fmt, path::Path};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};
use zeroize::Zeroize as _;

pub const DEFAULT_SOCKET_PATH: &str = "/var/run/keelscale/keelscaled.sock";

/// Effective UID of the current process.
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `libc::geteuid()` takes no arguments, has no pointer preconditions,
    // and reads the calling process's effective UID from the kernel.
    unsafe { libc::geteuid() }
}

/// Effective GID of the current process.
#[cfg_attr(not(feature = "derper"), allow(dead_code))]
pub(crate) fn current_egid() -> u32 {
    // SAFETY: `libc::getegid()` takes no arguments, has no pointer preconditions,
    // and reads the calling process's effective GID from the kernel.
    unsafe { libc::getegid() }
}

/// Whether an IPC peer or socket/parent owner UID is trusted (root or our own effective UID).
pub(crate) fn is_authorized_ipc_uid(peer_uid: u32, caller_uid: u32) -> bool {
    peer_uid == 0 || peer_uid == caller_uid
}

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcRequest {
    Version,
    Status,
    Netcheck { refresh: bool },
    PingOnce {
        target: String,
        timeout_ms: u64,
        #[serde(default)]
        direct_only: bool,
    },
    VerifyPeerKey { node_key: [u8; 32] },
    Up(UpParams),
    Set(SetParams),
    WhoIs { target: String },
    PathDiag { target: String, probe: bool },
    AclDrops { clear: bool },
    DebugPortHop,
    RouteTest(RouteTestParams),
    RouteStatus,
    Metrics,
    Down,
}

#[inline]
pub(crate) fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DerpPinUpdate {
    #[default]
    Keep,
    Auto,
    Pin(u16),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitNodeUpdate {
    #[default]
    Keep,
    Clear,
    Set(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePolicyUpdate {
    #[default]
    Keep,
    Clear,
    Set(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTestParams {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub dst: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub hour: Option<u8>,
    #[serde(default)]
    pub cn: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayPortUpdate {
    #[default]
    Keep,
    Disable,
    Port(u16),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayCostUpdate {
    #[default]
    Keep,
    Auto,
    Permille(u32),
}

pub(crate) fn normalize_relay_ports_pair(port: &mut Option<u16>, ports: &mut Vec<u16>) {
    let mut clean = Vec::with_capacity(ports.len());
    for &p in ports.iter() {
        if p != 0 && !clean.contains(&p) {
            clean.push(p);
        }
    }
    if clean.is_empty()
        && let Some(p) = port.filter(|&p| p != 0)
    {
        clean.push(p);
    }
    *port = clean.first().copied();
    *ports = clean;
}

/// Normalizes the raw IPC `relay_server_port` / `relay_server_ports` pair.
///
/// A list of only `0`s (e.g. `{"relay_server_ports":[0]}`) means "disable", matching the CLI's
/// `--relay-server-port 0`. A list that mixes `0` with real ports (or a `0` list alongside an
/// explicit non-zero `relay_server_port`) keeps its `0` so daemon validation rejects the request
/// instead of silently applying the non-zero subset. An explicit `Disable` still wins.
fn normalize_relay_port_update_fields(port: &mut RelayPortUpdate, ports: &mut Vec<u16>) {
    let had_zero = ports.contains(&0);
    let mut clean = Vec::with_capacity(ports.len());
    for &p in ports.iter() {
        if p != 0 && !clean.contains(&p) {
            clean.push(p);
        }
    }
    if had_zero && *port != RelayPortUpdate::Disable {
        if clean.is_empty() && !matches!(*port, RelayPortUpdate::Port(p) if p != 0) {
            *port = RelayPortUpdate::Disable;
            ports.clear();
            return;
        }
        if let RelayPortUpdate::Port(p) = *port
            && p != 0
            && clean.is_empty()
        {
            clean.push(p);
        }
        clean.push(0);
        *port = RelayPortUpdate::Port(clean[0]);
        *ports = clean;
        return;
    }
    *ports = clean;
    match (*port, ports.is_empty()) {
        (RelayPortUpdate::Disable, _) => ports.clear(),
        (RelayPortUpdate::Port(p), true) if p != 0 => ports.push(p),
        (RelayPortUpdate::Port(_), true) => *port = RelayPortUpdate::Disable,
        (_, false) => *port = RelayPortUpdate::Port(ports[0]),
        (RelayPortUpdate::Keep, true) => {}
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SetParamsWire")]
pub struct SetParams {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub advertise_tags: Option<Vec<String>>,
    #[serde(default)]
    pub advertise_routes: Option<Vec<String>>,
    #[serde(default)]
    pub advertise_exit_node: Option<bool>,
    #[serde(default)]
    pub accept_routes: Option<bool>,
    #[serde(default)]
    pub accept_dns: Option<bool>,
    #[serde(default)]
    pub snat_subnet_routes: Option<bool>,
    #[serde(default)]
    pub exit_node: ExitNodeUpdate,
    #[serde(default)]
    pub exit_node_allow_lan_access: Option<bool>,
    #[serde(default)]
    pub exit_node_allow_host_lan: Option<bool>,
    #[serde(default)]
    pub preferred_derp: DerpPinUpdate,
    #[serde(default)]
    pub shields_up: Option<bool>,
    #[serde(default)]
    pub relay_server_port: RelayPortUpdate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_server_ports: Vec<u16>,
    #[serde(default)]
    pub relay_server_static_endpoints: Option<Vec<String>>,
    #[serde(default)]
    pub allow_private_relay_addrs: Option<bool>,
    #[serde(default)]
    pub path_policy: Option<String>,
    #[serde(default)]
    pub relay_cost_permille: RelayCostUpdate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_hop_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_fec: Option<String>,
    #[serde(default)]
    pub route_policy: RoutePolicyUpdate,
}

#[derive(Default, Deserialize)]
struct SetParamsWire {
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    advertise_tags: Option<Vec<String>>,
    #[serde(default)]
    advertise_routes: Option<Vec<String>>,
    #[serde(default)]
    advertise_exit_node: Option<bool>,
    #[serde(default)]
    accept_routes: Option<bool>,
    #[serde(default)]
    accept_dns: Option<bool>,
    #[serde(default)]
    snat_subnet_routes: Option<bool>,
    #[serde(default)]
    exit_node: ExitNodeUpdate,
    #[serde(default)]
    exit_node_allow_lan_access: Option<bool>,
    #[serde(default)]
    exit_node_allow_host_lan: Option<bool>,
    #[serde(default)]
    preferred_derp: DerpPinUpdate,
    #[serde(default)]
    shields_up: Option<bool>,
    #[serde(default)]
    relay_server_port: RelayPortUpdate,
    #[serde(default)]
    relay_server_ports: Vec<u16>,
    #[serde(default)]
    relay_server_static_endpoints: Option<Vec<String>>,
    #[serde(default)]
    allow_private_relay_addrs: Option<bool>,
    #[serde(default)]
    path_policy: Option<String>,
    #[serde(default)]
    relay_cost_permille: RelayCostUpdate,
    #[serde(default)]
    port_hop_interval_secs: Option<u64>,
    #[serde(default)]
    udp_fec: Option<String>,
    #[serde(default)]
    route_policy: RoutePolicyUpdate,
}

impl From<SetParamsWire> for SetParams {
    fn from(mut w: SetParamsWire) -> Self {
        normalize_relay_port_update_fields(&mut w.relay_server_port, &mut w.relay_server_ports);
        Self {
            hostname: w.hostname,
            advertise_tags: w.advertise_tags,
            advertise_routes: w.advertise_routes,
            advertise_exit_node: w.advertise_exit_node,
            accept_routes: w.accept_routes,
            accept_dns: w.accept_dns,
            snat_subnet_routes: w.snat_subnet_routes,
            exit_node: w.exit_node,
            exit_node_allow_lan_access: w.exit_node_allow_lan_access,
            exit_node_allow_host_lan: w.exit_node_allow_host_lan,
            preferred_derp: w.preferred_derp,
            shields_up: w.shields_up,
            relay_server_port: w.relay_server_port,
            relay_server_ports: w.relay_server_ports,
            relay_server_static_endpoints: w.relay_server_static_endpoints,
            allow_private_relay_addrs: w.allow_private_relay_addrs,
            path_policy: w.path_policy,
            relay_cost_permille: w.relay_cost_permille,
            port_hop_interval_secs: w.port_hop_interval_secs,
            udp_fec: w.udp_fec,
            route_policy: w.route_policy,
        }
    }
}

impl SetParams {
    /// Returns `true` when no preference fields were supplied.
    pub fn is_empty(&self) -> bool {
        self.hostname.is_none()
            && self.advertise_tags.is_none()
            && self.advertise_routes.is_none()
            && self.advertise_exit_node.is_none()
            && self.accept_routes.is_none()
            && self.accept_dns.is_none()
            && self.snat_subnet_routes.is_none()
            && self.exit_node == ExitNodeUpdate::Keep
            && self.exit_node_allow_lan_access.is_none()
            && self.exit_node_allow_host_lan.is_none()
            && self.preferred_derp == DerpPinUpdate::Keep
            && self.shields_up.is_none()
            && self.relay_server_port == RelayPortUpdate::Keep
            && self.relay_server_ports.is_empty()
            && self.relay_server_static_endpoints.is_none()
            && self.allow_private_relay_addrs.is_none()
            && self.path_policy.is_none()
            && self.relay_cost_permille == RelayCostUpdate::Keep
            && self.port_hop_interval_secs.is_none()
            && self.udp_fec.is_none()
            && self.route_policy == RoutePolicyUpdate::Keep
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(from = "UpParamsWire")]
pub struct UpParams {
    pub control_url: Option<String>,
    pub hostname: Option<String>,
    pub advertise_tags: Option<Vec<String>>,
    pub advertise_routes: Option<Vec<String>>,
    pub advertise_exit_node: Option<bool>,
    pub accept_routes: Option<bool>,
    pub accept_dns: Option<bool>,
    pub snat_subnet_routes: Option<bool>,
    /// Unambiguous exit-node selection update (`Keep` / `Clear` / `Set(selector)`).
    #[serde(default)]
    pub exit_node: ExitNodeUpdate,
    /// Allow direct access to local LAN subnets while routing internet traffic via exit node.
    #[serde(default)]
    pub exit_node_allow_lan_access: Option<bool>,
    #[serde(default)]
    pub exit_node_allow_host_lan: Option<bool>,
    /// Unambiguous DERP pin update across JSON (avoids `Option<Option<u16>>` null collapse).
    #[serde(default)]
    pub preferred_derp: DerpPinUpdate,
    #[serde(default)]
    pub relay_server_port: RelayPortUpdate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_server_ports: Vec<u16>,
    #[serde(default)]
    pub relay_server_static_endpoints: Option<Vec<String>>,
    #[serde(default)]
    pub allow_private_relay_addrs: Option<bool>,
    #[serde(default)]
    pub path_policy: Option<String>,
    #[serde(default)]
    pub relay_cost_permille: RelayCostUpdate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_hop_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_fec: Option<String>,
    #[serde(default)]
    pub route_policy: RoutePolicyUpdate,
    /// Explicit `--force-reauth` override (`Some(true)` forces node-key rotation + re-auth;
    /// `Some(false)` suppresses ambient `KEEL_AUTHKEY` re-auth on an already-logged-in node;
    /// `None` preserves default behavior).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_reauth: Option<bool>,
    /// One-time pre-auth key passed from CLI env (`KEEL_AUTHKEY` / `TS_AUTHKEY`). Zeroized on drop.
    pub auth_key: Option<String>,
}

#[derive(Default, Deserialize)]
struct UpParamsWire {
    #[serde(default)]
    control_url: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    advertise_tags: Option<Vec<String>>,
    #[serde(default)]
    advertise_routes: Option<Vec<String>>,
    #[serde(default)]
    advertise_exit_node: Option<bool>,
    #[serde(default)]
    accept_routes: Option<bool>,
    #[serde(default)]
    accept_dns: Option<bool>,
    #[serde(default)]
    snat_subnet_routes: Option<bool>,
    #[serde(default)]
    exit_node: ExitNodeUpdate,
    #[serde(default)]
    exit_node_allow_lan_access: Option<bool>,
    #[serde(default)]
    exit_node_allow_host_lan: Option<bool>,
    #[serde(default)]
    preferred_derp: DerpPinUpdate,
    #[serde(default)]
    relay_server_port: RelayPortUpdate,
    #[serde(default)]
    relay_server_ports: Vec<u16>,
    #[serde(default)]
    relay_server_static_endpoints: Option<Vec<String>>,
    #[serde(default)]
    allow_private_relay_addrs: Option<bool>,
    #[serde(default)]
    path_policy: Option<String>,
    #[serde(default)]
    relay_cost_permille: RelayCostUpdate,
    #[serde(default)]
    port_hop_interval_secs: Option<u64>,
    #[serde(default)]
    udp_fec: Option<String>,
    #[serde(default)]
    route_policy: RoutePolicyUpdate,
    #[serde(default)]
    force_reauth: Option<bool>,
    #[serde(default)]
    auth_key: Option<String>,
}

impl Drop for UpParamsWire {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.auth_key {
            key.zeroize();
        }
    }
}

impl From<UpParamsWire> for UpParams {
    fn from(mut w: UpParamsWire) -> Self {
        normalize_relay_port_update_fields(&mut w.relay_server_port, &mut w.relay_server_ports);
        Self {
            control_url: w.control_url.take(),
            hostname: w.hostname.take(),
            advertise_tags: w.advertise_tags.take(),
            advertise_routes: w.advertise_routes.take(),
            advertise_exit_node: w.advertise_exit_node,
            accept_routes: w.accept_routes,
            accept_dns: w.accept_dns,
            snat_subnet_routes: w.snat_subnet_routes,
            exit_node: std::mem::take(&mut w.exit_node),
            exit_node_allow_lan_access: w.exit_node_allow_lan_access,
            exit_node_allow_host_lan: w.exit_node_allow_host_lan,
            preferred_derp: w.preferred_derp,
            relay_server_port: w.relay_server_port,
            relay_server_ports: std::mem::take(&mut w.relay_server_ports),
            relay_server_static_endpoints: w.relay_server_static_endpoints.take(),
            allow_private_relay_addrs: w.allow_private_relay_addrs,
            path_policy: w.path_policy.take(),
            relay_cost_permille: w.relay_cost_permille,
            port_hop_interval_secs: w.port_hop_interval_secs,
            udp_fec: w.udp_fec.take(),
            route_policy: std::mem::take(&mut w.route_policy),
            force_reauth: w.force_reauth,
            auth_key: w.auth_key.take(),
        }
    }
}

impl Drop for UpParams {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.auth_key {
            key.zeroize();
        }
    }
}

impl fmt::Debug for UpParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpParams")
            .field("control_url", &self.control_url)
            .field("hostname", &self.hostname)
            .field("advertise_tags", &self.advertise_tags)
            .field("advertise_routes", &self.advertise_routes)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("accept_routes", &self.accept_routes)
            .field("accept_dns", &self.accept_dns)
            .field("snat_subnet_routes", &self.snat_subnet_routes)
            .field("exit_node", &self.exit_node)
            .field(
                "exit_node_allow_lan_access",
                &self.exit_node_allow_lan_access,
            )
            .field("exit_node_allow_host_lan", &self.exit_node_allow_host_lan)
            .field("preferred_derp", &self.preferred_derp)
            .field("relay_server_port", &self.relay_server_port)
            .field("relay_server_ports", &self.relay_server_ports)
            .field(
                "relay_server_static_endpoints",
                &self.relay_server_static_endpoints,
            )
            .field("allow_private_relay_addrs", &self.allow_private_relay_addrs)
            .field("path_policy", &self.path_policy)
            .field("relay_cost_permille", &self.relay_cost_permille)
            .field("port_hop_interval_secs", &self.port_hop_interval_secs)
            .field("udp_fec", &self.udp_fec)
            .field("route_policy", &self.route_policy)
            .field("force_reauth", &self.force_reauth)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok(Box<ResponsePayload>),
    Error { message: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ResponsePayload {
    Version {
        version: String,
        pid: u32,
        uptime_secs: u64,
    },
    Message {
        message: String,
    },
    Status(Box<StatusPayload>),
    Netcheck(NetcheckPayload),
    PingOnce(PingPayload),
    VerifyPeerKey {
        admitted: bool,
    },
    WhoIs(WhoIsPayload),
    PathDiag(Box<PathDiagPayload>),
    AclDrops(AclDropsPayload),
    PortHop(PortHopPayload),
    RouteTest(RouteTestPayload),
    RouteStatus(RouteStatusPayload),
    Metrics {
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTestPayload {
    pub matched_rule_index: Option<usize>,
    pub matched_rule_name: Option<String>,
    pub action: String,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_exit: Option<String>,
    pub reason: String,
    pub is_cn: bool,
    pub policy_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatusGroupPayload {
    pub name: String,
    pub winner: Option<String>,
    pub winner_rtt_ms: Option<u32>,
    pub members: Vec<String>,
    pub fail_closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatusPeerPayload {
    pub name: String,
    pub peer_id: u32,
    pub up: bool,
    pub rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatusPayload {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_path: Option<String>,
    pub policy_generation: u64,
    pub rule_count: usize,
    pub group_count: usize,
    pub active_flows: usize,
    pub max_flows: usize,
    pub fail_closed_drops_total: u64,
    pub domain_cache_entries: usize,
    pub ecs_cache_entries: usize,
    pub groups: Vec<RouteStatusGroupPayload>,
    pub peers: Vec<RouteStatusPeerPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortHopPayload {
    pub hopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoIsPayload {
    pub node_id: String,
    pub name: String,
    pub tailscale_ips: Vec<String>,
    pub tags: Vec<String>,
    pub is_self: bool,
    pub user_profile: Option<WhoIsUserPayload>,
    pub capabilities: Vec<WhoIsCapPayload>,
    pub cap_map: Vec<WhoIsCapPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoIsUserPayload {
    pub id: i64,
    pub login_name: String,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoIsCapPayload {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclDropsPayload {
    pub total_drops: u64,
    pub retained: usize,
    pub capacity: usize,
    pub cleared: bool,
    pub entries: Vec<AclDropEntryPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclDropEntryPayload {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub peer_id: u32,
    pub src: String,
    pub dst: String,
    pub ip_proto: u8,
    pub shields_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "StatusPayloadWire")]
pub struct StatusPayload {
    pub backend_state: String,
    pub control_url: String,
    pub tun_name: String,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
    pub self_node: Option<StatusNodePayload>,
    pub peers: Vec<StatusNodePayload>,
    pub magic_dns_suffix: Option<String>,
    pub preferred_derp: Option<u32>,
    pub reflexive_addrs: Vec<String>,
    pub acl_drops: u64,
    pub health: Vec<String>,
    pub accept_routes: bool,
    pub accept_dns: bool,
    pub snat_subnet_routes: bool,
    pub advertise_routes: Vec<String>,
    #[serde(default)]
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub exit_node: Option<String>,
    #[serde(default)]
    pub active_exit_node_id: Option<String>,
    #[serde(default)]
    pub exit_node_allow_lan_access: bool,
    #[serde(default)]
    pub exit_node_allow_host_lan: bool,
    #[serde(default)]
    pub relay_server_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_server_ports: Vec<u16>,
    #[serde(default)]
    pub path_policy: String,
    #[serde(default)]
    pub relay_cost_permille: Option<u32>,
    #[serde(default)]
    pub allow_private_relay_addrs: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub port_hop_interval_secs: u64,
    #[serde(default = "default_udp_fec")]
    pub udp_fec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_policy: Option<String>,
}

#[derive(Deserialize)]
struct StatusPayloadWire {
    backend_state: String,
    control_url: String,
    tun_name: String,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    self_node: Option<StatusNodePayload>,
    peers: Vec<StatusNodePayload>,
    magic_dns_suffix: Option<String>,
    preferred_derp: Option<u32>,
    reflexive_addrs: Vec<String>,
    acl_drops: u64,
    health: Vec<String>,
    accept_routes: bool,
    accept_dns: bool,
    snat_subnet_routes: bool,
    advertise_routes: Vec<String>,
    #[serde(default)]
    advertise_exit_node: bool,
    #[serde(default)]
    exit_node: Option<String>,
    #[serde(default)]
    active_exit_node_id: Option<String>,
    #[serde(default)]
    exit_node_allow_lan_access: bool,
    #[serde(default)]
    exit_node_allow_host_lan: bool,
    #[serde(default)]
    relay_server_port: Option<u16>,
    #[serde(default)]
    relay_server_ports: Vec<u16>,
    #[serde(default)]
    path_policy: String,
    #[serde(default)]
    relay_cost_permille: Option<u32>,
    #[serde(default)]
    allow_private_relay_addrs: bool,
    #[serde(default)]
    port_hop_interval_secs: u64,
    #[serde(default = "default_udp_fec")]
    udp_fec: String,
    #[serde(default)]
    route_policy: Option<String>,
}

impl From<StatusPayloadWire> for StatusPayload {
    fn from(mut w: StatusPayloadWire) -> Self {
        normalize_relay_ports_pair(&mut w.relay_server_port, &mut w.relay_server_ports);
        Self {
            backend_state: w.backend_state,
            control_url: w.control_url,
            tun_name: w.tun_name,
            tun_mtu: w.tun_mtu,
            self_node: w.self_node,
            peers: w.peers,
            magic_dns_suffix: w.magic_dns_suffix,
            preferred_derp: w.preferred_derp,
            reflexive_addrs: w.reflexive_addrs,
            acl_drops: w.acl_drops,
            health: w.health,
            accept_routes: w.accept_routes,
            accept_dns: w.accept_dns,
            snat_subnet_routes: w.snat_subnet_routes,
            advertise_routes: w.advertise_routes,
            advertise_exit_node: w.advertise_exit_node,
            exit_node: w.exit_node,
            active_exit_node_id: w.active_exit_node_id,
            exit_node_allow_lan_access: w.exit_node_allow_lan_access,
            exit_node_allow_host_lan: w.exit_node_allow_host_lan,
            relay_server_port: w.relay_server_port,
            relay_server_ports: w.relay_server_ports,
            path_policy: w.path_policy,
            relay_cost_permille: w.relay_cost_permille,
            allow_private_relay_addrs: w.allow_private_relay_addrs,
            port_hop_interval_secs: w.port_hop_interval_secs,
            udp_fec: w.udp_fec,
            route_policy: w.route_policy,
        }
    }
}

fn default_tun_mtu() -> u16 {
    crate::state::DEFAULT_TUN_MTU
}

fn default_udp_fec() -> String {
    "off".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusNodePayload {
    pub id: String,
    pub dns_name: String,
    pub tailscale_ips: Vec<String>,
    pub online: Option<bool>,
    pub cur_addr: Option<String>,
    pub relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_loss_pct: Option<u8>,
    pub allowed_routes: Vec<String>,
    pub is_exit_node: bool,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetcheckPayload {
    pub preferred_derp: Option<u32>,
    pub region_latencies: Vec<RegionLatencyPayload>,
    pub reflexive_addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionLatencyPayload {
    pub region_id: u32,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingPayload {
    pub target_ip: String,
    pub target_name: String,
    pub direct: Option<String>,
    pub relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay: Option<String>,
    pub rtt_ms: f64,
    pub method: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathDiagPayload {
    pub node_id: String,
    pub hostname: String,
    pub dns_name: String,
    pub tailscale_ips: Vec<String>,
    pub online: Option<bool>,
    pub peer_derp_region: Option<u32>,
    pub peer_derp_code: Option<String>,
    pub peer_derp_latency_ms: Option<f64>,
    pub path_policy: String,
    pub effective_relay_cost_permille: u32,
    pub relay_hop_overhead_ms: u64,
    pub allow_private_relay_addrs: bool,
    pub only_tcp_443: bool,
    pub session_active: bool,
    pub active_duration_ms: Option<u64>,
    pub cold_start_grace_ms: u64,
    pub wants_relay_standby: bool,
    pub selected_transport: String,
    pub selected_endpoint: Option<String>,
    pub selected_relay_server: Option<String>,
    pub selected_vni: Option<u32>,
    pub selected_score_ms: Option<u64>,
    pub decision_reason: String,
    pub remembered_direct_score_ms: Option<u64>,
    pub direct_candidates: Vec<DirectCandPayload>,
    pub relay_slots: Vec<RelaySlotPayload>,
    pub candidate_relays: Vec<RelayCandidatePayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_relay_first_hop_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_relay_two_hop_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu_probe_payload_bytes: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_underlay_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCandPayload {
    pub addr: String,
    pub source: String,
    pub local_ip: Option<String>,
    pub is_best_trusted: bool,
    pub last_rtt_ms: Option<u64>,
    pub ewma_rtt_ms: Option<u64>,
    pub loss_pct: u8,
    pub sample_count: u8,
    pub effective_score_ms: Option<u64>,
    pub is_degraded: bool,
    pub gso_disabled: bool,
    #[serde(default)]
    pub mtu_verified: bool,
    #[serde(default)]
    pub mtu_blackhole: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySlotPayload {
    pub server_name: String,
    pub server_derp_region: Option<u32>,
    pub vni: u32,
    pub lamport_id: u64,
    pub state: String,
    pub trusted: bool,
    pub is_winner: bool,
    pub addr: Option<String>,
    pub candidate_addrs: Vec<String>,
    pub ewma_rtt_ms: Option<u64>,
    pub loss_pct: u8,
    pub sample_count: u8,
    pub two_hop_raw_score_ms: Option<u64>,
    pub weighted_score_ms: Option<u64>,
    pub is_degraded: bool,
    pub age_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCandidatePayload {
    pub rank: usize,
    pub in_initial_race: bool,
    pub node_id: String,
    pub hostname: String,
    pub derp_region: Option<u32>,
    pub first_hop_source: String,
    pub first_hop_score_ms: Option<u64>,
    pub status: String,
}

pub fn request_timeout(req: &IpcRequest) -> std::time::Duration {
    match req {
        IpcRequest::Up(_) | IpcRequest::Set(_) => std::time::Duration::from_secs(165),
        _ => std::time::Duration::from_secs(60),
    }
}

pub async fn send_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse, String> {
    send_request_with_timeout(socket_path, req, request_timeout(req)).await
}

pub async fn send_request_with_timeout(
    socket_path: &Path,
    req: &IpcRequest,
    timeout: std::time::Duration,
) -> Result<IpcResponse, String> {
    use tokio::io::AsyncReadExt as _;

    const MAX_IPC_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

    let socket_path_buf = socket_path.to_path_buf();
    let mut encoded = zeroize::Zeroizing::new(
        serde_json::to_string(req).map_err(|e| format!("encode IPC request: {e}"))?,
    );
    encoded.push('\n');

    tokio::time::timeout(timeout, async move {
        let stream = UnixStream::connect(&socket_path_buf).await.map_err(|e| {
            format!(
                "failed to connect to keelscaled socket {}: {e} (is keelscaled running?)",
                socket_path_buf.display()
            )
        })?;

        #[cfg(unix)]
        {
            let cred = stream
                .peer_cred()
                .map_err(|e| format!("inspect keelscaled socket peer credentials: {e}"))?;
            let caller_euid = current_euid();
            if !is_authorized_ipc_uid(cred.uid(), caller_euid) {
                return Err(format!(
                    "refusing IPC connection to {}: peer uid {} is neither root (0) nor caller uid {}",
                    socket_path_buf.display(),
                    cred.uid(),
                    caller_euid
                ));
            }
        }

        let (reader, mut writer) = stream.into_split();
        writer
            .write_all(encoded.as_bytes())
            .await
            .map_err(|e| format!("write IPC request: {e}"))?;
        writer
            .flush()
            .await
            .map_err(|e| format!("flush IPC request: {e}"))?;

        let mut lines = BufReader::new(reader.take(MAX_IPC_RESPONSE_BYTES));
        let mut line = String::new();
        let n = lines
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read IPC response: {e}"))?;
        if n == 0 {
            return Err("keelscaled closed IPC connection without a response".to_string());
        }
        if n as u64 >= MAX_IPC_RESPONSE_BYTES && !line.ends_with('\n') {
            return Err(format!(
                "IPC response exceeded {} byte limit",
                MAX_IPC_RESPONSE_BYTES
            ));
        }
        serde_json::from_str::<IpcResponse>(line.trim_end())
            .map_err(|e| format!("decode IPC response: {e}"))
    })
    .await
    .map_err(|_| {
        format!(
            "timed out after {}ms waiting for keelscaled IPC response",
            timeout.as_millis()
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derp_pin_and_exit_node_update_roundtrip_unambiguously() {
        for variant in [
            DerpPinUpdate::Keep,
            DerpPinUpdate::Auto,
            DerpPinUpdate::Pin(901),
        ] {
            let mut params = UpParams::default();
            params.preferred_derp = variant;
            let json = serde_json::to_string(&params).unwrap();
            let decoded: UpParams = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded.preferred_derp, variant);
        }

        for exit_upd in [
            ExitNodeUpdate::Keep,
            ExitNodeUpdate::Clear,
            ExitNodeUpdate::Set("exit-a".to_string()),
        ] {
            let mut params = UpParams::default();
            params.exit_node = exit_upd.clone();
            params.exit_node_allow_lan_access = Some(true);
            let json = serde_json::to_string(&params).unwrap();
            let decoded: UpParams = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded.exit_node, exit_upd);
            assert_eq!(decoded.exit_node_allow_lan_access, Some(true));
        }

        for force_opt in [None, Some(false), Some(true)] {
            let mut params = UpParams::default();
            params.force_reauth = force_opt;
            let json = serde_json::to_string(&params).unwrap();
            if force_opt.is_none() {
                assert!(!json.contains("force_reauth"));
            }
            let decoded: UpParams = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded.force_reauth, force_opt);
        }
    }

    #[test]
    fn status_payload_defaults_tun_mtu_for_legacy_daemon_json() {
        let legacy_json = r#"{
            "backend_state": "Running",
            "control_url": "https://hs.example.com",
            "tun_name": "keel0",
            "self_node": null,
            "peers": [],
            "magic_dns_suffix": null,
            "preferred_derp": 901,
            "reflexive_addrs": [],
            "acl_drops": 0,
            "health": [],
            "accept_routes": true,
            "accept_dns": false,
            "snat_subnet_routes": true,
            "advertise_routes": []
        }"#;
        let parsed: StatusPayload = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.tun_mtu, crate::state::DEFAULT_TUN_MTU);
    }

    #[test]
    fn up_params_debug_redacts_auth_key() {
        let mut params = UpParams::default();
        params.hostname = Some("edge-node-1".to_string());
        params.auth_key = Some("keel-fixture-super-secret-value".to_string());
        let rendered = format!("{params:?}");
        assert!(!rendered.contains("keel-fixture-super-secret-value"));
        assert!(rendered.contains("<redacted>"));
    }

    #[tokio::test]
    async fn ipc_round_trip_over_unix_socket() {
        let dir = std::env::temp_dir().join(format!("keel_ipc_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("test.sock");
        drop(std::fs::remove_file(&sock));

        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut br = BufReader::new(r);
            let mut buf = String::new();
            br.read_line(&mut buf).await.unwrap();
            let req: IpcRequest = serde_json::from_str(buf.trim()).unwrap();
            assert!(matches!(req, IpcRequest::Version));
            let resp = IpcResponse::Ok(Box::new(ResponsePayload::Version {
                version: "0.1.0".to_string(),
                pid: 42,
                uptime_secs: 1,
            }));
            let mut out = serde_json::to_string(&resp).unwrap();
            out.push('\n');
            w.write_all(out.as_bytes()).await.unwrap();
        });

        let resp = send_request(&sock, &IpcRequest::Version).await.unwrap();
        assert!(matches!(
            resp,
            IpcResponse::Ok(payload) if matches!(&*payload, ResponsePayload::Version { pid: 42, .. })
        ));
        srv.await.unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn verify_peer_key_ipc_serde_roundtrip() {
        let key = [0x5Au8; 32];
        let req = IpcRequest::VerifyPeerKey { node_key: key };
        let req_json = serde_json::to_string(&req).unwrap();
        let req_decoded: IpcRequest = serde_json::from_str(&req_json).unwrap();
        assert!(matches!(
            req_decoded,
            IpcRequest::VerifyPeerKey { node_key } if node_key == key
        ));

        let resp = IpcResponse::Ok(Box::new(ResponsePayload::VerifyPeerKey { admitted: true }));
        let resp_json = serde_json::to_string(&resp).unwrap();
        let resp_decoded: IpcResponse = serde_json::from_str(&resp_json).unwrap();
        assert!(matches!(
            resp_decoded,
            IpcResponse::Ok(payload) if matches!(*payload, ResponsePayload::VerifyPeerKey { admitted: true })
        ));
    }

    #[test]
    fn set_whois_and_acl_drops_ipc_serde_roundtrip() {
        let mut set_params = SetParams::default();
        assert!(set_params.is_empty());
        set_params.accept_dns = Some(true);
        set_params.shields_up = Some(true);
        set_params.exit_node = ExitNodeUpdate::Clear;
        set_params.preferred_derp = DerpPinUpdate::Pin(901);
        assert!(!set_params.is_empty());

        let set_req = IpcRequest::Set(set_params.clone());
        let set_decoded: IpcRequest =
            serde_json::from_str(&serde_json::to_string(&set_req).unwrap()).unwrap();
        assert!(matches!(set_decoded, IpcRequest::Set(p) if p == set_params));

        let whois_req = IpcRequest::WhoIs {
            target: "100.64.0.1:443".into(),
        };
        let whois_req_dec: IpcRequest =
            serde_json::from_str(&serde_json::to_string(&whois_req).unwrap()).unwrap();
        assert!(matches!(
            whois_req_dec,
            IpcRequest::WhoIs { target } if target == "100.64.0.1:443"
        ));

        let whois_payload = WhoIsPayload {
            node_id: "n1".into(),
            name: "alpha.tailnet.internal".into(),
            tailscale_ips: vec!["100.64.0.1".into()],
            tags: vec!["tag:vps".into()],
            is_self: false,
            user_profile: Some(WhoIsUserPayload {
                id: 7,
                login_name: "alice@example.com".into(),
                display_name: Some("Alice".into()),
                groups: vec!["group:ops".into()],
            }),
            capabilities: vec![WhoIsCapPayload {
                name: "can-funnel".into(),
                values: vec!["true".into()],
            }],
            cap_map: vec![WhoIsCapPayload {
                name: "example.com/cap".into(),
                values: vec![r#"{"role":"admin"}"#.into()],
            }],
        };
        let whois_resp = IpcResponse::Ok(Box::new(ResponsePayload::WhoIs(whois_payload.clone())));
        let whois_resp_dec: IpcResponse =
            serde_json::from_str(&serde_json::to_string(&whois_resp).unwrap()).unwrap();
        assert!(matches!(
            whois_resp_dec,
            IpcResponse::Ok(payload)
                if matches!(*payload, ResponsePayload::WhoIs(ref p) if *p == whois_payload)
        ));

        let drops_req = IpcRequest::AclDrops { clear: true };
        let drops_req_dec: IpcRequest =
            serde_json::from_str(&serde_json::to_string(&drops_req).unwrap()).unwrap();
        assert!(matches!(
            drops_req_dec,
            IpcRequest::AclDrops { clear: true }
        ));

        let drops_payload = AclDropsPayload {
            total_drops: 2,
            retained: 1,
            capacity: 64,
            cleared: true,
            entries: vec![AclDropEntryPayload {
                seq: 2,
                timestamp_ms: 1_700_000_000_000,
                peer_id: 3,
                src: "100.64.0.2:12345".into(),
                dst: "100.64.0.1:22".into(),
                ip_proto: 6,
                shields_up: true,
            }],
        };
        let drops_resp =
            IpcResponse::Ok(Box::new(ResponsePayload::AclDrops(drops_payload.clone())));
        let drops_resp_dec: IpcResponse =
            serde_json::from_str(&serde_json::to_string(&drops_resp).unwrap()).unwrap();
        assert!(matches!(
            drops_resp_dec,
            IpcResponse::Ok(payload)
                if matches!(*payload, ResponsePayload::AclDrops(ref p) if *p == drops_payload)
        ));
    }

    #[test]
    fn direct_cand_payload_deserializes_legacy_json_without_mtu_fields() {
        let legacy_json = r#"{
            "addr": "203.0.113.9:41641",
            "source": "netmap",
            "local_ip": null,
            "is_best_trusted": true,
            "last_rtt_ms": 8,
            "ewma_rtt_ms": 8,
            "loss_pct": 0,
            "sample_count": 4,
            "effective_score_ms": 8,
            "is_degraded": false,
            "gso_disabled": false
        }"#;
        let parsed: DirectCandPayload =
            serde_json::from_str(legacy_json).expect("legacy DirectCandPayload JSON must parse");
        assert!(!parsed.mtu_verified);
        assert!(!parsed.mtu_blackhole);
    }

    #[test]
    fn path_diag_payload_deserializes_legacy_json_and_skips_none_fields() {
        let legacy_json = r#"{
            "node_id": "node-b",
            "hostname": "peer-b",
            "dns_name": "peer-b.example.net",
            "tailscale_ips": ["100.64.0.2"],
            "online": true,
            "peer_derp_region": 1,
            "peer_derp_code": "tok",
            "peer_derp_latency_ms": 22.5,
            "path_policy": "auto",
            "effective_relay_cost_permille": 1150,
            "relay_hop_overhead_ms": 5,
            "allow_private_relay_addrs": false,
            "only_tcp_443": false,
            "session_active": true,
            "active_duration_ms": 1200,
            "cold_start_grace_ms": 2500,
            "wants_relay_standby": false,
            "selected_transport": "peer-relay",
            "selected_endpoint": "198.51.100.10:40000",
            "selected_relay_server": "hub-1",
            "selected_vni": 7,
            "selected_score_ms": 48,
            "decision_reason": "peer-relay",
            "remembered_direct_score_ms": null,
            "direct_candidates": [],
            "relay_slots": [],
            "candidate_relays": []
        }"#;
        let mut parsed: PathDiagPayload =
            serde_json::from_str(legacy_json).expect("legacy PathDiagPayload JSON must parse");
        assert_eq!(parsed.active_relay_first_hop_rtt_ms, None);
        assert_eq!(parsed.active_relay_two_hop_rtt_ms, None);
        assert_eq!(parsed.mtu_probe_payload_bytes, None);
        assert_eq!(parsed.local_underlay_port, None);

        let serialized_none = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized_none.contains("active_relay_first_hop_rtt_ms"));
        assert!(!serialized_none.contains("mtu_probe_payload_bytes"));

        parsed.active_relay_first_hop_rtt_ms = Some(15);
        parsed.active_relay_two_hop_rtt_ms = Some(55);
        parsed.mtu_probe_payload_bytes = Some(1400);
        parsed.local_underlay_port = Some(41641);
        let roundtrip: PathDiagPayload =
            serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
        assert_eq!(roundtrip, parsed);
    }

    #[test]
    fn raw_relay_server_ports_zero_list_disables_and_mixed_zero_reaches_daemon_rejection() {
        // `[0]` without `relay_server_port` means "disable" (same as CLI `--relay-server-port 0`),
        // never a silent `Keep` no-op.
        let set: SetParams = serde_json::from_str(r#"{"relay_server_ports":[0]}"#).unwrap();
        assert_eq!(set.relay_server_port, RelayPortUpdate::Disable);
        assert!(set.relay_server_ports.is_empty());
        assert!(!set.is_empty());
        let set_dup: SetParams = serde_json::from_str(r#"{"relay_server_ports":[0,0]}"#).unwrap();
        assert_eq!(set_dup.relay_server_port, RelayPortUpdate::Disable);
        let up: UpParams = serde_json::from_str(r#"{"relay_server_ports":[0]}"#).unwrap();
        assert_eq!(up.relay_server_port, RelayPortUpdate::Disable);
        assert!(up.relay_server_ports.is_empty());

        // A list mixing `0` with real ports keeps the `0` so daemon validation rejects it instead
        // of silently applying `[443]`.
        let mixed: SetParams = serde_json::from_str(r#"{"relay_server_ports":[443,0]}"#).unwrap();
        assert!(mixed.relay_server_ports.contains(&0), "{mixed:?}");
        assert!(mixed.relay_server_ports.contains(&443), "{mixed:?}");
        let mixed_up: UpParams = serde_json::from_str(r#"{"relay_server_ports":[0,443]}"#).unwrap();
        assert!(mixed_up.relay_server_ports.contains(&0));
        let zero_with_port: SetParams =
            serde_json::from_str(r#"{"relay_server_port":{"Port":443},"relay_server_ports":[0]}"#)
                .unwrap();
        assert!(zero_with_port.relay_server_ports.contains(&0));

        // Unchanged legacy behaviour.
        let keep: SetParams = serde_json::from_str("{}").unwrap();
        assert_eq!(keep.relay_server_port, RelayPortUpdate::Keep);
        let multi: SetParams =
            serde_json::from_str(r#"{"relay_server_ports":[443,8443,443]}"#).unwrap();
        assert_eq!(multi.relay_server_port, RelayPortUpdate::Port(443));
        assert_eq!(multi.relay_server_ports, vec![443, 8443]);
        let legacy_zero: SetParams =
            serde_json::from_str(r#"{"relay_server_port":{"Port":0}}"#).unwrap();
        assert_eq!(legacy_zero.relay_server_port, RelayPortUpdate::Disable);
    }
}
