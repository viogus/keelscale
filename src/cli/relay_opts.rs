//! Shared `keel up` / `keel set` preference-flag parsing and multi-port Peer Relay CLI helpers.

use super::{CliParseError, take_opt_bool, take_value};
use crate::ipc::{
    DerpPinUpdate, ExitNodeUpdate, RelayCostUpdate, RelayPortUpdate, RoutePolicyUpdate,
};

pub(super) struct CommonPrefFields<'a> {
    pub(super) hostname: &'a mut Option<String>,
    pub(super) advertise_tags: &'a mut Option<Vec<String>>,
    pub(super) advertise_routes: &'a mut Option<Vec<String>>,
    pub(super) advertise_exit_node: &'a mut Option<bool>,
    pub(super) accept_routes: &'a mut Option<bool>,
    pub(super) accept_dns: &'a mut Option<bool>,
    pub(super) snat_subnet_routes: &'a mut Option<bool>,
    pub(super) exit_node: &'a mut Option<String>,
    pub(super) exit_node_allow_lan_access: &'a mut Option<bool>,
    pub(super) exit_node_allow_host_lan: &'a mut Option<bool>,
    pub(super) preferred_derp: &'a mut Option<String>,
    pub(super) relay_server_port: &'a mut Option<String>,
    pub(super) relay_server_static_endpoints: &'a mut Option<Vec<String>>,
    pub(super) allow_private_relay_addrs: &'a mut Option<bool>,
    pub(super) path_policy: &'a mut Option<String>,
    pub(super) relay_cost: &'a mut Option<String>,
    pub(super) port_hop_interval: &'a mut Option<String>,
    pub(super) udp_fec: &'a mut Option<String>,
    pub(super) route_policy: &'a mut Option<String>,
}

pub(super) fn try_parse_common_pref_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    fields: &mut CommonPrefFields<'_>,
) -> Result<bool, CliParseError> {
    match flag {
        "--hostname" => {
            *fields.hostname = Some(take_value(args, idx, "--hostname", inline)?);
        }
        "--advertise-tags" => {
            let raw = take_value(args, idx, "--advertise-tags", inline)?;
            fields
                .advertise_tags
                .get_or_insert_with(Vec::new)
                .extend(raw.split(',').map(str::to_string));
        }
        "--advertise-routes" => {
            let raw = take_value(args, idx, "--advertise-routes", inline)?;
            fields
                .advertise_routes
                .get_or_insert_with(Vec::new)
                .extend(raw.split(',').map(str::to_string));
        }
        "--advertise-exit-node" => {
            *fields.advertise_exit_node =
                Some(take_opt_bool(args, idx, "--advertise-exit-node", inline)?);
        }
        "--accept-routes" => {
            *fields.accept_routes = Some(take_opt_bool(args, idx, "--accept-routes", inline)?);
        }
        "--accept-dns" => {
            *fields.accept_dns = Some(take_opt_bool(args, idx, "--accept-dns", inline)?);
        }
        "--snat-subnet-routes" => {
            *fields.snat_subnet_routes =
                Some(take_opt_bool(args, idx, "--snat-subnet-routes", inline)?);
        }
        "--exit-node" => {
            *fields.exit_node = Some(take_value(args, idx, "--exit-node", inline)?);
        }
        "--exit-node-allow-lan-access" => {
            *fields.exit_node_allow_lan_access = Some(take_opt_bool(
                args,
                idx,
                "--exit-node-allow-lan-access",
                inline,
            )?);
        }
        "--exit-node-allow-host-lan" => {
            *fields.exit_node_allow_host_lan = Some(take_opt_bool(
                args,
                idx,
                "--exit-node-allow-host-lan",
                inline,
            )?);
        }
        "--preferred-derp" => {
            *fields.preferred_derp = Some(take_value(args, idx, "--preferred-derp", inline)?);
        }
        "--relay-server-port" | "--relay-server-ports" => {
            *fields.relay_server_port = Some(take_value(args, idx, flag, inline)?);
        }
        "--relay-server-static-endpoints" => {
            let raw = take_value(args, idx, "--relay-server-static-endpoints", inline)?;
            fields
                .relay_server_static_endpoints
                .get_or_insert_with(Vec::new)
                .extend(raw.split(',').map(str::to_string));
        }
        "--allow-private-relay-addrs" => {
            *fields.allow_private_relay_addrs = Some(take_opt_bool(
                args,
                idx,
                "--allow-private-relay-addrs",
                inline,
            )?);
        }
        "--path-policy" => {
            *fields.path_policy = Some(take_value(args, idx, "--path-policy", inline)?);
        }
        "--relay-cost" => {
            *fields.relay_cost = Some(take_value(args, idx, "--relay-cost", inline)?);
        }
        "--port-hop-interval" => {
            *fields.port_hop_interval =
                Some(take_value(args, idx, "--port-hop-interval", inline)?);
        }
        "--udp-fec" => {
            *fields.udp_fec = Some(take_value(args, idx, "--udp-fec", inline)?);
        }
        "--route-policy" => {
            *fields.route_policy = Some(take_value(args, idx, "--route-policy", inline)?);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

pub(super) fn parse_preferred_derp_cli(raw: Option<&str>) -> Result<DerpPinUpdate, String> {
    match raw.map(str::trim) {
        None => Ok(DerpPinUpdate::Keep),
        Some("auto") | Some("none") | Some("0") | Some("") => Ok(DerpPinUpdate::Auto),
        Some(v) => {
            let id: u16 = v
                .parse()
                .map_err(|e| format!("invalid --preferred-derp '{v}': {e}"))?;
            Ok(DerpPinUpdate::Pin(id))
        }
    }
}

pub(super) fn normalize_advertise_tags_cli(raw: Option<Vec<String>>) -> Option<Vec<String>> {
    raw.map(|tags| {
        tags.into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect()
    })
}

pub(super) fn parse_exit_node_cli(raw: Option<&str>) -> ExitNodeUpdate {
    match raw.map(str::trim) {
        None => ExitNodeUpdate::Keep,
        Some(v)
            if v.is_empty()
                || v.eq_ignore_ascii_case("none")
                || v.eq_ignore_ascii_case("off")
                || v.eq_ignore_ascii_case("false") =>
        {
            ExitNodeUpdate::Clear
        }
        Some(v) => ExitNodeUpdate::Set(v.to_string()),
    }
}

pub(super) fn parse_relay_ports_cli(
    raw: Option<&str>,
) -> Result<(RelayPortUpdate, Vec<u16>), String> {
    match raw.map(str::trim) {
        None => Ok((RelayPortUpdate::Keep, Vec::new())),
        Some(v)
            if v.is_empty()
                || v == "0"
                || v.eq_ignore_ascii_case("none")
                || v.eq_ignore_ascii_case("off")
                || v.eq_ignore_ascii_case("false") =>
        {
            Ok((RelayPortUpdate::Disable, Vec::new()))
        }
        Some(v) => {
            let ports = ts_magicsock::parse_relay_ports_spec(v)
                .map_err(|e| format!("invalid --relay-server-port '{v}': {e}"))?;
            match ports.first().copied() {
                Some(first) => Ok((RelayPortUpdate::Port(first), ports)),
                None => Ok((RelayPortUpdate::Disable, Vec::new())),
            }
        }
    }
}

#[cfg(test)]
pub(super) fn parse_relay_port_cli(raw: Option<&str>) -> Result<RelayPortUpdate, String> {
    parse_relay_ports_cli(raw).map(|(upd, _)| upd)
}

pub(super) fn parse_relay_cost_cli(raw: Option<&str>) -> Result<RelayCostUpdate, String> {
    match raw.map(str::trim) {
        None => Ok(RelayCostUpdate::Keep),
        Some(v)
            if v.is_empty()
                || v.eq_ignore_ascii_case("auto")
                || v.eq_ignore_ascii_case("default")
                || v.eq_ignore_ascii_case("none") =>
        {
            Ok(RelayCostUpdate::Auto)
        }
        Some(v) => {
            let permille: u32 = v
                .parse()
                .map_err(|e| format!("invalid --relay-cost '{v}': {e}"))?;
            if !(100..=10_000).contains(&permille) {
                return Err(format!(
                    "invalid --relay-cost '{permille}': expected permille in 100..=10000 (1000 = 1.00x)"
                ));
            }
            Ok(RelayCostUpdate::Permille(permille))
        }
    }
}

pub(super) fn parse_port_hop_interval_cli(raw: Option<&str>) -> Result<Option<u64>, String> {
    const MIN_SECS: u64 = 30;
    const MAX_SECS: u64 = 86_400 * 365;

    match raw.map(str::trim) {
        None => Ok(None),
        Some(v)
            if v.is_empty()
                || v == "0"
                || v.eq_ignore_ascii_case("off")
                || v.eq_ignore_ascii_case("none")
                || v.eq_ignore_ascii_case("false") =>
        {
            Ok(Some(0))
        }
        Some(v) => {
            let secs: u64 = v
                .parse()
                .map_err(|e| format!("invalid --port-hop-interval '{v}': {e}"))?;
            if !(MIN_SECS..=MAX_SECS).contains(&secs) {
                return Err(format!(
                    "invalid --port-hop-interval '{secs}': expected 0 (off) or an integer in {MIN_SECS}..={MAX_SECS} seconds"
                ));
            }
            Ok(Some(secs))
        }
    }
}

pub(super) fn parse_udp_fec_cli(raw: Option<&str>) -> Result<Option<String>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let mode: keelscale_engine::FecMode = v
                .parse()
                .map_err(|e| format!("invalid --udp-fec '{v}': {e}"))?;
            Ok(Some(mode.as_str().to_string()))
        }
    }
}

pub(super) fn parse_route_policy_cli(raw: Option<&str>) -> RoutePolicyUpdate {
    match raw.map(str::trim) {
        None => RoutePolicyUpdate::Keep,
        Some("") => RoutePolicyUpdate::Clear,
        Some(v) => RoutePolicyUpdate::Set(v.to_string()),
    }
}

pub(super) fn absolutize_route_policy_update(upd: RoutePolicyUpdate) -> RoutePolicyUpdate {
    match upd {
        RoutePolicyUpdate::Set(raw) => {
            let p = std::path::Path::new(&raw);
            if p.is_relative()
                && let Ok(cwd) = std::env::current_dir()
            {
                return RoutePolicyUpdate::Set(cwd.join(p).display().to_string());
            }
            RoutePolicyUpdate::Set(raw)
        }
        other => other,
    }
}
