//! `keel` CLI subcommands (`up`, `set`, `down`, `status`, `path`, `ip`, `whois`, `debug`, `netcheck`, `ping`, `migrate-state`, `cleanup-net`, `version`).

mod path_cmd;
mod relay_opts;
mod route_cmd;
use relay_opts::*;

use std::{
    fmt,
    net::IpAddr,
    path::{Path, PathBuf},
};

use serde::Serialize;
use zeroize::Zeroize as _;

use crate::{
    ipc::{
        AclDropsPayload, DEFAULT_SOCKET_PATH, ExitNodeUpdate, IpcRequest, IpcResponse,
        ResponsePayload, SetParams, StatusNodePayload, UpParams, WhoIsPayload, send_request,
    },
    state::{DEFAULT_STATE_DIR, DEFAULT_TAILSCALED_STATE, DEFAULT_TUN_NAME, state_file_path},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CliErrorKind {
    DisplayHelp,
    DisplayVersion,
    InvalidArgs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliParseError {
    kind: CliErrorKind,
    message: String,
}

impl CliParseError {
    pub(crate) fn kind(&self) -> CliErrorKind {
        self.kind
    }

    pub(crate) fn help(msg: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::DisplayHelp,
            message: msg.into(),
        }
    }

    pub(crate) fn version(msg: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::DisplayVersion,
            message: msg.into(),
        }
    }

    pub(crate) fn invalid(msg: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::InvalidArgs,
            message: msg.into(),
        }
    }
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliParseError {}

pub(crate) fn split_opt(tok: &str) -> (&str, Option<&str>) {
    if tok.starts_with("--")
        && let Some((k, v)) = tok.split_once('=')
    {
        return (k, Some(v));
    }
    (tok, None)
}

pub(crate) fn take_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&str>,
) -> Result<String, CliParseError> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    *idx += 1;
    let Some(val) = args.get(*idx) else {
        return Err(CliParseError::invalid(format!(
            "error: a value is required for '{flag}' but none was supplied\n"
        )));
    };
    if val.starts_with('-') && val != "-" {
        return Err(CliParseError::invalid(format!(
            "error: unexpected argument '{val}' found while expecting a value for '{flag}'\n"
        )));
    }
    Ok(val.clone())
}

pub(crate) fn parse_bool_flag(flag: &str, inline: Option<&str>) -> Result<bool, CliParseError> {
    match inline {
        None => Ok(true),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(CliParseError::invalid(format!(
            "error: invalid value '{other}' for '{flag}': expected true or false\n"
        ))),
    }
}

pub(super) fn take_opt_bool(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&str>,
) -> Result<bool, CliParseError> {
    if let Some(v) = inline {
        return match v {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(CliParseError::invalid(format!(
                "error: invalid value '{v}' for '{flag}': expected true or false\n"
            ))),
        };
    }
    match args.get(*idx + 1).map(String::as_str) {
        None => Ok(true),
        Some(next) if next.starts_with('-') => Ok(true),
        Some("true") => {
            *idx += 1;
            Ok(true)
        }
        Some("false") => {
            *idx += 1;
            Ok(false)
        }
        Some(other) => Err(CliParseError::invalid(format!(
            "error: invalid value '{other}' for '{flag}': expected true or false\n"
        ))),
    }
}

const KEEL_HELP: &str = "\
Keelscale control CLI

Usage: keel [OPTIONS] <COMMAND>

Commands:
  up             Connect to the tailnet and update runtime preferences
  set            Update runtime preferences without resetting unspecified flags
  down           Disconnect from the tailnet cleanly while leaving keelscaled running
  status         Show node identity, tunnel paths, peer status, and ACL drop count
  path           Inspect direct UDP, 2-hop Geneve relay race, and smart path scoring for a peer
  route          Inspect or dry-run multi-exit split-routing policies (`test`, `status`)
  ip             Show tailnet IP addresses for this node or a peer
  whois          Look up owning node, user, and capabilities for a tailnet IP
  debug          Inspect runtime debugging counters and ring buffers
  netcheck       Probe DERP latencies and STUN reflexive endpoints
  ping           Ping a tailnet peer via active Disco leg (direct UDP or 2-hop PeerRelay) or WireGuard-over-DERP
  migrate-state  Import NodeKey/MachineKey and prefs from an existing Go tailscaled.state
  cleanup-net    Idempotently remove residual policy rules, table 5280 routes, and TUN link
  derper         Run built-in pure-Rust DERP v2 + STUN relay server
  version        Print CLI binary version and connected keelscaled version/PID
  help           Print this message or the help of the given subcommand(s)

Options:
      --socket <SOCKET>  Path to keelscaled Unix control socket [default: /var/run/keelscale/keelscaled.sock]
  -h, --help             Print help
  -V, --version          Print version
";

fn subcommand_help(sub: &str) -> &'static str {
    match sub {
        "up" => {
            "\
Connect to the tailnet and update runtime preferences (reads KEEL_AUTHKEY/TS_AUTHKEY from env)

Usage: keel up [OPTIONS]

Options:
      --login-server <URL>
      --hostname <HOSTNAME>
      --advertise-tags <TAGS>
      --advertise-routes <ROUTES>
      --advertise-exit-node [BOOL]
      --accept-routes [BOOL]
      --accept-dns [BOOL]
      --snat-subnet-routes [BOOL]
      --exit-node <IP_OR_NAME_OR_AUTO>
      --exit-node-allow-lan-access [BOOL]
      --exit-node-allow-host-lan [BOOL]
      --preferred-derp <ID>
      --relay-server-port <PORTS|none>
      --relay-server-ports <PORTS|none>
      --relay-server-static-endpoints <ADDR:PORT,...|none>
      --allow-private-relay-addrs [BOOL]
      --path-policy <auto|direct-first|relay-preferred|relay-only>
      --relay-cost <PERMILLE|auto>
      --port-hop-interval <SECS|0>
      --udp-fec <off|auto|on>
      --route-policy <PATH|\"\">
      --force-reauth [BOOL]
      --socket <SOCKET>
  -h, --help
"
        }
        "set" => {
            "\
Update runtime preferences without resetting unspecified flags (persists when stopped)

Usage: keel set [OPTIONS]

Options:
      --hostname <HOSTNAME>
      --advertise-tags <TAGS>
      --advertise-routes <ROUTES>
      --advertise-exit-node [BOOL]
      --accept-routes [BOOL]
      --accept-dns [BOOL]
      --snat-subnet-routes [BOOL]
      --exit-node <IP_OR_NAME_OR_AUTO>
      --exit-node-allow-lan-access [BOOL]
      --exit-node-allow-host-lan [BOOL]
      --preferred-derp <ID>
      --relay-server-port <PORTS|none>
      --relay-server-ports <PORTS|none>
      --relay-server-static-endpoints <ADDR:PORT,...|none>
      --allow-private-relay-addrs [BOOL]
      --path-policy <auto|direct-first|relay-preferred|relay-only>
      --relay-cost <PERMILLE|auto>
      --port-hop-interval <SECS|0>
      --udp-fec <off|auto|on>
      --route-policy <PATH|\"\">
      --shields-up [BOOL]
      --socket <SOCKET>
  -h, --help
"
        }
        "down" => {
            "\
Disconnect from the tailnet cleanly while leaving keelscaled running

Usage: keel down [OPTIONS]

Options:
      --socket <SOCKET>
  -h, --help
"
        }
        "status" => {
            "\
Show node identity, tunnel paths, peer status, and ACL drop count

Usage: keel status [OPTIONS]

Options:
      --json
      --socket <SOCKET>
  -h, --help
"
        }
        "path" => path_cmd::PATH_HELP,
        "route" => route_cmd::ROUTE_HELP,
        "route test" => route_cmd::ROUTE_TEST_HELP,
        "route status" => route_cmd::ROUTE_STATUS_HELP,
        "ip" => {
            "\
Show tailnet IP addresses for this node or a peer

Usage: keel ip [OPTIONS] [PEER]

Options:
  -4, --ipv4             Only print IPv4 addresses
  -6, --ipv6             Only print IPv6 addresses
  -1, --one              Only print the first matching address
      --json             Output machine-readable JSON
      --socket <SOCKET>
  -h, --help
"
        }
        "whois" => {
            "\
Look up owning node, user, and capabilities for a tailnet IP[:PORT]

Usage: keel whois [OPTIONS] <IP[:PORT]>

Options:
      --json             Output machine-readable JSON
      --socket <SOCKET>
  -h, --help
"
        }
        "debug" => {
            "\
Inspect runtime debugging counters and ring buffers

Usage: keel debug <COMMAND>

Commands:
  drops     Inspect inbound ACL / shields-up packet drop records
  metrics   Export lock-free node and magicsock counters in Prometheus 0.0.4 text format
  port-hop  Trigger an immediate Make-Before-Break ephemeral UDP source-port hop

Options:
      --socket <SOCKET>
  -h, --help
"
        }
        "debug drops" => {
            "\
Inspect inbound ACL / shields-up packet drop records

Usage: keel debug drops [OPTIONS]

Options:
      --json             Output machine-readable JSON
      --clear            Clear retained drop records after reading
      --socket <SOCKET>
  -h, --help
"
        }
        "debug metrics" => {
            "\
Export lock-free node and magicsock counters in Prometheus 0.0.4 text format

Usage: keel debug metrics [OPTIONS]

Options:
      --socket <SOCKET>
  -h, --help
"
        }
        "debug port-hop" => {
            "\
Trigger an immediate Make-Before-Break ephemeral UDP source-port hop

Usage: keel debug port-hop [OPTIONS]

Options:
      --json             Output machine-readable JSON
      --socket <SOCKET>
  -h, --help
"
        }
        "netcheck" => {
            "\
Probe DERP latencies and STUN reflexive endpoints

Usage: keel netcheck [OPTIONS]

Options:
      --json
      --cached
      --socket <SOCKET>
  -h, --help
"
        }
        "ping" => {
            "\
Ping a tailnet peer via active Disco leg (direct UDP or 2-hop PeerRelay) or WireGuard-over-DERP

Usage: keel ping [OPTIONS] <TARGET>

Options:
      --direct-only        Probe direct UDP candidates only (skip PeerRelay and TUN ICMP fallback)
  -c, --count <COUNT>      Number of pings to send [default: 4]
      --timeout <TIMEOUT>  Per-probe timeout in seconds [default: 3]
      --socket <SOCKET>
  -h, --help
"
        }
        "migrate-state" => {
            "\
Import NodeKey/MachineKey and prefs from an existing Go tailscaled.state (read-only on source)

Usage: keel migrate-state [OPTIONS]

Options:
      --from <FROM>
      --to <TO>
      --force
      --hostname <HOSTNAME>
      --socket <SOCKET>
  -h, --help
"
        }
        "cleanup-net" => {
            "\
Idempotently remove residual policy rules, table 5280 routes, and TUN link after a crash

Usage: keel cleanup-net [OPTIONS]

Options:
      --tun <TUN>            Kernel TUN interface name (`keel*` or `tailscale*`)
      --state-dir <DIR>      keelscaled state directory for DNS backup restoration
      --force                Override standby exit-node state guard (package removal only)
      --socket <SOCKET>
  -h, --help
"
        }
        "version" => {
            "\
Print CLI binary version and connected keelscaled version/PID

Usage: keel version [OPTIONS]

Options:
      --socket <SOCKET>
  -h, --help
"
        }
        "derper" => crate::DERPER_HELP,
        _ => KEEL_HELP,
    }
}

#[derive(Debug)]
pub struct CliArgs {
    /// Path to keelscaled Unix control socket.
    pub socket: PathBuf,
    pub command: CliCommand,
}

#[derive(Debug)]
pub enum CliCommand {
    /// Connect to the tailnet and update runtime preferences (reads KEEL_AUTHKEY/TS_AUTHKEY from env).
    Up(UpCliArgs),
    /// Update runtime preferences (persists when stopped; applies live or rebuilds when running).
    Set(SetCliArgs),
    /// Disconnect from the tailnet cleanly while leaving keelscaled running.
    Down,
    /// Show node identity, tunnel paths, peer status, and ACL drop count.
    Status {
        /// Output machine-readable JSON.
        json: bool,
    },
    /// Show tailnet IP addresses for this node or a named peer.
    Ip {
        /// Only return IPv4 addresses.
        ipv4: bool,
        /// Only return IPv6 addresses.
        ipv6: bool,
        /// Return only the first matching address.
        one: bool,
        /// Output machine-readable JSON.
        json: bool,
        /// Optional peer hostname, FQDN, node ID, or IP (defaults to self).
        peer: Option<String>,
    },
    /// Look up owning node, user profile, and capabilities for a tailnet ``IP[:PORT]``.
    WhoIs {
        /// Tailnet `IP` or `IP:PORT` to query.
        target: String,
        /// Output machine-readable JSON.
        json: bool,
    },
    /// Inspect detailed path selection diagnostics (`Direct`, 2-hop `PeerRelay` race, and `DERP`) for a peer.
    Path {
        /// Peer hostname, FQDN, node ID, or tailnet IP.
        target: String,
        /// Wake an idle peer and run live direct / dual-relay 2-hop probing before reporting.
        probe: bool,
        /// Output machine-readable JSON.
        json: bool,
    },
    /// Inspect inbound ACL / shields-up packet drops retained in the ring buffer.
    DebugDrops {
        /// Output machine-readable JSON.
        json: bool,
        /// Drain retained ring-buffer entries after reading.
        clear: bool,
    },
    /// Export lock-free runtime and datapath counters in Prometheus 0.0.4 text format.
    DebugMetrics,
    /// Trigger an immediate Make-Before-Break ephemeral UDP source-port hop.
    DebugPortHop {
        /// Output machine-readable JSON.
        json: bool,
    },
    /// Probe DERP latencies and STUN reflexive endpoints.
    Netcheck {
        /// Output machine-readable JSON.
        json: bool,
        /// Return the cached report instead of forcing a fresh probe.
        cached: bool,
    },
    /// Ping a tailnet peer via active Disco leg (direct UDP or 2-hop PeerRelay) or WireGuard-over-DERP.
    Ping {
        /// Peer hostname, FQDN, or tailnet IP.
        target: String,
        /// Number of pings to send.
        count: u32,
        /// Per-probe timeout in seconds.
        timeout: u64,
        /// Probe direct UDP candidates only (skip PeerRelay and TUN ICMP fallback).
        direct_only: bool,
    },
    /// Import NodeKey/MachineKey and prefs from an existing Go tailscaled.state (read-only on source).
    MigrateState {
        /// Source Go tailscaled.state file path.
        from: PathBuf,
        /// Destination keelscale state directory (writes `<to>/state.json` with 0600 mode).
        to: PathBuf,
        /// Overwrite existing destination state.json if present.
        force: bool,
        /// Override hostname recorded in migrated state (useful when Go prefs omitted it).
        hostname: Option<String>,
    },
    /// Idempotently remove residual policy rules, table 5280 routes, and TUN link after a crash.
    CleanupNet {
        /// Kernel TUN interface name (`keel*` or `tailscale*`).
        tun: String,
        /// State directory holding DNS backup metadata.
        state_dir: PathBuf,
        /// Override active standby exit-node isolation guard (used by package removal hooks).
        force: bool,
    },
    /// Print CLI binary version and connected keelscaled version/PID.
    Version,
    /// Inspect or dry-run multi-exit split-routing policies (`keel route test|status`).
    Route(route_cmd::RouteCliCmd),
}

#[derive(Debug, Default)]
pub struct UpCliArgs {
    /// Base URL of the coordination server (e.g. `https://hs.example.com`).
    pub login_server: Option<String>,
    /// Hostname to register with control.
    pub hostname: Option<String>,
    /// Comma-separated ACL tags (e.g. tag:vps or tag:home,tag:recovery).
    pub advertise_tags: Option<Vec<String>>,
    /// Comma-separated CIDRs to advertise as a subnet router.
    pub advertise_routes: Option<Vec<String>>,
    /// Advertise this node as a 0.0.0.0/0 + ::/0 exit node.
    pub advertise_exit_node: Option<bool>,
    /// Accept subnet routes advertised by peers.
    pub accept_routes: Option<bool>,
    /// Manage /etc/resolv.conf using tailnet MagicDNS settings.
    pub accept_dns: Option<bool>,
    /// Apply SNAT on forwarded subnet-router traffic (false = preserve client tailnet IP).
    pub snat_subnet_routes: Option<bool>,
    /// Route internet-bound traffic through this exit node (IP/name, or `none` to clear).
    pub exit_node: Option<String>,
    /// Allow direct access to local LAN subnets while using an exit node.
    pub exit_node_allow_lan_access: Option<bool>,
    /// Allow exit-node transit traffic to unadvertised host-local private/special subnets.
    pub exit_node_allow_host_lan: Option<bool>,
    /// Pin a preferred DERP region id, or pass `auto` / `0` to clear the pin.
    pub preferred_derp: Option<String>,
    /// UDP port for built-in Geneve Peer Relay server (`none` or `0` to disable).
    pub relay_server_port: Option<String>,
    /// Comma-separated static `addr:port` endpoints advertised by the Peer Relay server.
    pub relay_server_static_endpoints: Option<Vec<String>>,
    /// Permit RFC 1918 private IPv4 addresses as Peer Relay candidates.
    pub allow_private_relay_addrs: Option<bool>,
    /// UDP path policy (`auto`, `direct-first`, `relay-preferred`, `relay-only`).
    pub path_policy: Option<String>,
    /// Relay cost multiplier in permille (`1000` = `1.0x`, or `auto` to reset).
    pub relay_cost: Option<String>,
    /// Periodic Make-Before-Break ephemeral UDP source-port hop interval in seconds (`0` = off, else `>= 30`).
    pub port_hop_interval: Option<String>,
    /// Capability-negotiated UDP Forward Error Correction mode (`off`, `auto`, `on`).
    pub udp_fec: Option<String>,
    /// Path to a JSONC multi-exit split-route policy file (or `""` to clear).
    pub route_policy: Option<String>,
    /// Force node-key rotation and re-registration using `KEEL_AUTHKEY` / `TS_AUTHKEY`.
    pub force_reauth: Option<bool>,
}

/// CLI options for `keel set`.
#[derive(Debug, Default)]
pub struct SetCliArgs {
    /// Hostname to register with control (pass empty string to clear to OS hostname).
    pub hostname: Option<String>,
    /// Comma-separated ACL tags (e.g. tag:vps, or `none` to clear).
    pub advertise_tags: Option<Vec<String>>,
    /// Comma-separated CIDRs to advertise (or `none` to clear).
    pub advertise_routes: Option<Vec<String>>,
    /// Advertise this node as a 0.0.0.0/0 + ::/0 exit node.
    pub advertise_exit_node: Option<bool>,
    /// Accept subnet routes advertised by peers.
    pub accept_routes: Option<bool>,
    /// Manage DNS using tailnet MagicDNS / split-DNS settings.
    pub accept_dns: Option<bool>,
    /// Apply SNAT on forwarded subnet-router traffic (false = preserve client tailnet IP).
    pub snat_subnet_routes: Option<bool>,
    /// Route internet-bound traffic through this exit node (`IP`/`name`/`auto`, or `none` to clear).
    pub exit_node: Option<String>,
    /// Allow direct access to local LAN subnets while using an exit node.
    pub exit_node_allow_lan_access: Option<bool>,
    /// Allow exit-node transit traffic to unadvertised host-local private/special subnets.
    pub exit_node_allow_host_lan: Option<bool>,
    /// Pin a preferred DERP region id, or pass `auto` / `none` / `0` to clear the pin.
    pub preferred_derp: Option<String>,
    /// UDP port for built-in Geneve Peer Relay server (`none` or `0` to disable).
    pub relay_server_port: Option<String>,
    /// Comma-separated static `addr:port` endpoints advertised by the Peer Relay server.
    pub relay_server_static_endpoints: Option<Vec<String>>,
    /// Permit RFC 1918 private IPv4 addresses as Peer Relay candidates.
    pub allow_private_relay_addrs: Option<bool>,
    /// UDP path policy (`auto`, `direct-first`, `relay-preferred`, `relay-only`).
    pub path_policy: Option<String>,
    /// Relay cost multiplier in permille (`1000` = `1.0x`, or `auto` to reset).
    pub relay_cost: Option<String>,
    /// Periodic Make-Before-Break ephemeral UDP source-port hop interval in seconds (`0` = off, else `>= 30`).
    pub port_hop_interval: Option<String>,
    /// Capability-negotiated UDP Forward Error Correction mode (`off`, `auto`, `on`).
    pub udp_fec: Option<String>,
    /// Path to a JSONC multi-exit split-route policy file (or `""` to clear).
    pub route_policy: Option<String>,
    /// Drop all non-self incoming tailnet connections (`shields-up`).
    pub shields_up: Option<bool>,
}

impl CliArgs {
    pub(crate) fn try_parse_from<I, T>(iter: I) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let args: Vec<String> = iter.into_iter().map(Into::into).collect();
        let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
        let mut idx = 1usize;
        let mut subcommand: Option<&str> = None;

        while idx < args.len() {
            let tok = &args[idx];
            if tok == "-h" || tok == "--help" {
                return Err(CliParseError::help(KEEL_HELP));
            }
            if tok == "-V" || tok == "--version" {
                return Err(CliParseError::version(format!(
                    "keel {}\n",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            let (flag, inline) = split_opt(tok);
            if flag == "--socket" {
                socket = PathBuf::from(take_value(&args, &mut idx, "--socket", inline)?);
                idx += 1;
                continue;
            }
            if tok.starts_with('-') {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n\n{KEEL_HELP}"
                )));
            }
            subcommand = Some(match tok.as_str() {
                "up" => "up",
                "set" => "set",
                "down" => "down",
                "status" => "status",
                "path" => "path",
                "route" => "route",
                "ip" => "ip",
                "whois" => "whois",
                "debug" => "debug",
                "netcheck" => "netcheck",
                "ping" => "ping",
                "migrate-state" => "migrate-state",
                "cleanup-net" => "cleanup-net",
                "version" => "version",
                "help" => {
                    idx += 1;
                    return Err(parse_help_subcommand(&args, &mut idx, &mut socket));
                }
                other => {
                    return Err(CliParseError::invalid(format!(
                        "error: unrecognized subcommand '{other}'\n\n{KEEL_HELP}"
                    )));
                }
            });
            idx += 1;
            break;
        }

        let Some(sub) = subcommand else {
            return Err(CliParseError::invalid(format!(
                "error: a subcommand is required\n\n{KEEL_HELP}"
            )));
        };

        let command = match sub {
            "up" => CliCommand::Up(parse_up(&args, &mut idx, &mut socket)?),
            "set" => CliCommand::Set(parse_set(&args, &mut idx, &mut socket)?),
            "down" => {
                parse_no_args(&args, &mut idx, &mut socket, sub)?;
                CliCommand::Down
            }
            "status" => CliCommand::Status {
                json: parse_status(&args, &mut idx, &mut socket)?,
            },
            "path" => path_cmd::parse_path(&args, &mut idx, &mut socket)?,
            "route" => route_cmd::parse_route(&args, &mut idx, &mut socket)?,
            "ip" => parse_ip(&args, &mut idx, &mut socket)?,
            "whois" => parse_whois(&args, &mut idx, &mut socket)?,
            "debug" => parse_debug(&args, &mut idx, &mut socket)?,
            "netcheck" => {
                let (json, cached) = parse_netcheck(&args, &mut idx, &mut socket)?;
                CliCommand::Netcheck { json, cached }
            }
            "ping" => parse_ping(&args, &mut idx, &mut socket)?,
            "migrate-state" => parse_migrate_state(&args, &mut idx, &mut socket)?,
            "cleanup-net" => {
                let (tun, state_dir, force) = parse_cleanup_net(&args, &mut idx, &mut socket)?;
                CliCommand::CleanupNet {
                    tun,
                    state_dir,
                    force,
                }
            }
            "version" => {
                parse_no_args(&args, &mut idx, &mut socket, sub)?;
                CliCommand::Version
            }
            _ => unreachable!(),
        };

        Ok(Self { socket, command })
    }
}

fn parse_help_subcommand(args: &[String], idx: &mut usize, socket: &mut PathBuf) -> CliParseError {
    let mut topic: Option<&str> = None;
    while *idx < args.len() {
        let tok = &args[*idx];
        if tok == "-h" || tok == "--help" {
            return CliParseError::help(topic.map_or(KEEL_HELP, subcommand_help));
        }
        let (flag, inline) = split_opt(tok);
        if flag == "--socket" {
            if let Err(err) = take_value(args, idx, "--socket", inline).map(|v| {
                *socket = PathBuf::from(v);
            }) {
                return err;
            }
            *idx += 1;
            continue;
        }
        if tok.starts_with('-') {
            return CliParseError::invalid(format!(
                "error: unexpected argument '{tok}' found\n\n{KEEL_HELP}"
            ));
        }
        if topic.is_none() {
            if matches!(
                tok.as_str(),
                "up" | "set"
                    | "down"
                    | "status"
                    | "path"
                    | "route"
                    | "ip"
                    | "whois"
                    | "debug"
                    | "netcheck"
                    | "ping"
                    | "migrate-state"
                    | "cleanup-net"
                    | "derper"
                    | "version"
                    | "help"
            ) {
                topic = Some(tok.as_str());
                *idx += 1;
                continue;
            }
            return CliParseError::invalid(format!(
                "error: unrecognized subcommand '{tok}'\n\n{KEEL_HELP}"
            ));
        }
        if topic == Some("route") && tok == "test" {
            topic = Some("route test");
            *idx += 1;
            continue;
        }
        if topic == Some("route") && tok == "status" {
            topic = Some("route status");
            *idx += 1;
            continue;
        }
        if topic == Some("debug") && tok == "drops" {
            topic = Some("debug drops");
            *idx += 1;
            continue;
        }
        if topic == Some("debug") && tok == "metrics" {
            topic = Some("debug metrics");
            *idx += 1;
            continue;
        }
        if topic == Some("debug") && tok == "port-hop" {
            topic = Some("debug port-hop");
            *idx += 1;
            continue;
        }
        return CliParseError::invalid(format!(
            "error: unexpected argument '{tok}' found\n\n{KEEL_HELP}"
        ));
    }
    CliParseError::help(topic.map_or(KEEL_HELP, subcommand_help))
}

pub(super) fn check_global_or_help(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
    sub: &str,
) -> Result<bool, CliParseError> {
    let tok = &args[*idx];
    if tok == "-h" || tok == "--help" {
        return Err(CliParseError::help(subcommand_help(sub)));
    }
    let (flag, inline) = split_opt(tok);
    if flag == "--socket" {
        *socket = PathBuf::from(take_value(args, idx, "--socket", inline)?);
        return Ok(true);
    }
    Ok(false)
}

fn parse_no_args(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
    sub: &str,
) -> Result<(), CliParseError> {
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, sub)? {
            *idx += 1;
            continue;
        }
        return Err(CliParseError::invalid(format!(
            "error: unexpected argument '{}' found\n\n{}",
            args[*idx],
            subcommand_help(sub)
        )));
    }
    Ok(())
}

fn parse_status(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<bool, CliParseError> {
    let mut json = false;
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "status")? {
            *idx += 1;
            continue;
        }
        let (flag, inline) = split_opt(&args[*idx]);
        if flag == "--json" {
            json = parse_bool_flag("--json", inline)?;
        } else {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{}' found\n",
                args[*idx]
            )));
        }
        *idx += 1;
    }
    Ok(json)
}

fn parse_netcheck(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<(bool, bool), CliParseError> {
    let mut json = false;
    let mut cached = false;
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "netcheck")? {
            *idx += 1;
            continue;
        }
        let (flag, inline) = split_opt(&args[*idx]);
        match flag {
            "--json" => json = parse_bool_flag("--json", inline)?,
            "--cached" => cached = parse_bool_flag("--cached", inline)?,
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{}' found\n",
                    args[*idx]
                )));
            }
        }
        *idx += 1;
    }
    Ok((json, cached))
}

fn parse_ping(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut target: Option<String> = None;
    let mut count: u32 = 4;
    let mut timeout: u64 = 3;
    let mut direct_only = false;
    let mut after_double_dash = false;

    while *idx < args.len() {
        let tok = &args[*idx];
        if !after_double_dash && tok == "--" {
            after_double_dash = true;
            *idx += 1;
            continue;
        }
        if !after_double_dash {
            if check_global_or_help(args, idx, socket, "ping")? {
                *idx += 1;
                continue;
            }
            if let Some(rest) = tok.strip_prefix("-c") {
                let raw = if let Some(v) = rest.strip_prefix('=') {
                    v.to_string()
                } else if !rest.is_empty() {
                    rest.to_string()
                } else {
                    take_value(args, idx, "-c", None)?
                };
                count = raw.parse().map_err(|e| {
                    CliParseError::invalid(format!(
                        "error: invalid value '{raw}' for '-c <COUNT>': {e}\n"
                    ))
                })?;
                *idx += 1;
                continue;
            }
            let (flag, inline) = split_opt(tok);
            match flag {
                "--count" => {
                    let raw = take_value(args, idx, "--count", inline)?;
                    count = raw.parse().map_err(|e| {
                        CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--count <COUNT>': {e}\n"
                        ))
                    })?;
                    *idx += 1;
                    continue;
                }
                "--timeout" => {
                    let raw = take_value(args, idx, "--timeout", inline)?;
                    timeout = raw.parse().map_err(|e| {
                        CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--timeout <TIMEOUT>': {e}\n"
                        ))
                    })?;
                    *idx += 1;
                    continue;
                }
                "--direct-only" => {
                    direct_only = parse_bool_flag("--direct-only", inline)?;
                    *idx += 1;
                    continue;
                }
                _ if tok.starts_with('-') => {
                    return Err(CliParseError::invalid(format!(
                        "error: unexpected argument '{tok}' found\n"
                    )));
                }
                _ => {}
            }
        }
        if target.is_some() {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{tok}' found\n"
            )));
        }
        target = Some(tok.clone());
        *idx += 1;
    }

    let Some(target) = target else {
        return Err(CliParseError::invalid(format!(
            "error: the following required arguments were not provided:\n  <TARGET>\n\n{}",
            subcommand_help("ping")
        )));
    };
    Ok(CliCommand::Ping {
        target,
        count,
        timeout,
        direct_only,
    })
}

fn parse_migrate_state(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut from = PathBuf::from(DEFAULT_TAILSCALED_STATE);
    let mut to = PathBuf::from(DEFAULT_STATE_DIR);
    let mut force = false;
    let mut hostname: Option<String> = None;

    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "migrate-state")? {
            *idx += 1;
            continue;
        }
        let (flag, inline) = split_opt(&args[*idx]);
        match flag {
            "--from" => from = PathBuf::from(take_value(args, idx, "--from", inline)?),
            "--to" => to = PathBuf::from(take_value(args, idx, "--to", inline)?),
            "--force" => force = parse_bool_flag("--force", inline)?,
            "--hostname" => hostname = Some(take_value(args, idx, "--hostname", inline)?),
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{}' found\n",
                    args[*idx]
                )));
            }
        }
        *idx += 1;
    }

    Ok(CliCommand::MigrateState {
        from,
        to,
        force,
        hostname,
    })
}

pub(crate) fn check_cleanup_standby_allowed(state_dir: &Path, force: bool) -> Result<(), String> {
    crate::state::validate_existing_or_absent_state_dir(state_dir)?;
    if force {
        return Ok(());
    }
    let state_path = crate::state::state_file_path(state_dir);
    match std::fs::symlink_metadata(&state_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "refusing cleanup-net: cannot stat state file {}: {e}",
                state_path.display()
            ));
        }
    }
    let st = crate::state::load_state_file(&state_path).map_err(|e| {
        format!(
            "refusing cleanup-net: cannot verify standby exit-node state in {}: {e}",
            state_path.display()
        )
    })?;
    if st.prefs.want_running
        && !st.prefs.advertise_exit_node
        && st
            .prefs
            .exit_node
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(format!(
            "refusing cleanup-net while standby exit-node isolation is active in {} (pass --force to override)",
            state_path.display()
        ));
    }
    Ok(())
}

fn parse_cleanup_net(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<(String, PathBuf, bool), CliParseError> {
    let mut tun = DEFAULT_TUN_NAME.to_string();
    let mut state_dir = PathBuf::from(DEFAULT_STATE_DIR);
    let mut force = false;
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "cleanup-net")? {
            *idx += 1;
            continue;
        }
        let (flag, inline) = split_opt(&args[*idx]);
        if flag == "--tun" {
            tun = take_value(args, idx, "--tun", inline)?;
        } else if flag == "--state-dir" {
            state_dir = PathBuf::from(take_value(args, idx, "--state-dir", inline)?);
        } else if flag == "--force" && inline.is_none() {
            force = true;
        } else {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{}' found\n",
                args[*idx]
            )));
        }
        *idx += 1;
    }
    Ok((tun, state_dir, force))
}

fn parse_up(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<UpCliArgs, CliParseError> {
    let mut up = UpCliArgs::default();
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "up")? {
            *idx += 1;
            continue;
        }
        if args[*idx] == "--" {
            *idx += 1;
            if let Some(extra) = args.get(*idx) {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{extra}' found\n"
                )));
            }
            break;
        }
        let (flag, inline) = split_opt(&args[*idx]);
        let mut common = CommonPrefFields {
            hostname: &mut up.hostname,
            advertise_tags: &mut up.advertise_tags,
            advertise_routes: &mut up.advertise_routes,
            advertise_exit_node: &mut up.advertise_exit_node,
            accept_routes: &mut up.accept_routes,
            accept_dns: &mut up.accept_dns,
            snat_subnet_routes: &mut up.snat_subnet_routes,
            exit_node: &mut up.exit_node,
            exit_node_allow_lan_access: &mut up.exit_node_allow_lan_access,
            exit_node_allow_host_lan: &mut up.exit_node_allow_host_lan,
            preferred_derp: &mut up.preferred_derp,
            relay_server_port: &mut up.relay_server_port,
            relay_server_static_endpoints: &mut up.relay_server_static_endpoints,
            allow_private_relay_addrs: &mut up.allow_private_relay_addrs,
            path_policy: &mut up.path_policy,
            relay_cost: &mut up.relay_cost,
            port_hop_interval: &mut up.port_hop_interval,
            udp_fec: &mut up.udp_fec,
            route_policy: &mut up.route_policy,
        };
        if !try_parse_common_pref_flag(flag, inline, args, idx, &mut common)? {
            match flag {
                "--login-server" => {
                    up.login_server = Some(take_value(args, idx, "--login-server", inline)?);
                }
                "--force-reauth" => {
                    up.force_reauth = Some(take_opt_bool(args, idx, "--force-reauth", inline)?);
                }
                _ => {
                    return Err(CliParseError::invalid(format!(
                        "error: unexpected argument '{}' found\n",
                        args[*idx]
                    )));
                }
            }
        }
        *idx += 1;
    }
    Ok(up)
}

fn parse_set(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<SetCliArgs, CliParseError> {
    let mut set = SetCliArgs::default();
    let mut any_flag = false;
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "set")? {
            *idx += 1;
            continue;
        }
        if args[*idx] == "--" {
            *idx += 1;
            if let Some(extra) = args.get(*idx) {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{extra}' found\n"
                )));
            }
            break;
        }
        let (flag, inline) = split_opt(&args[*idx]);
        let mut common = CommonPrefFields {
            hostname: &mut set.hostname,
            advertise_tags: &mut set.advertise_tags,
            advertise_routes: &mut set.advertise_routes,
            advertise_exit_node: &mut set.advertise_exit_node,
            accept_routes: &mut set.accept_routes,
            accept_dns: &mut set.accept_dns,
            snat_subnet_routes: &mut set.snat_subnet_routes,
            exit_node: &mut set.exit_node,
            exit_node_allow_lan_access: &mut set.exit_node_allow_lan_access,
            exit_node_allow_host_lan: &mut set.exit_node_allow_host_lan,
            preferred_derp: &mut set.preferred_derp,
            relay_server_port: &mut set.relay_server_port,
            relay_server_static_endpoints: &mut set.relay_server_static_endpoints,
            allow_private_relay_addrs: &mut set.allow_private_relay_addrs,
            path_policy: &mut set.path_policy,
            relay_cost: &mut set.relay_cost,
            port_hop_interval: &mut set.port_hop_interval,
            udp_fec: &mut set.udp_fec,
            route_policy: &mut set.route_policy,
        };
        if try_parse_common_pref_flag(flag, inline, args, idx, &mut common)? {
            any_flag = true;
        } else if flag == "--shields-up" {
            set.shields_up = Some(take_opt_bool(args, idx, "--shields-up", inline)?);
            any_flag = true;
        } else {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{}' found\n",
                args[*idx]
            )));
        }
        *idx += 1;
    }
    if !any_flag {
        return Err(CliParseError::invalid(format!(
            "error: at least one preference flag is required\n\n{}",
            subcommand_help("set")
        )));
    }
    Ok(set)
}

fn parse_ip(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut ipv4 = false;
    let mut ipv6 = false;
    let mut one = false;
    let mut json = false;
    let mut peer: Option<String> = None;
    let mut after_double_dash = false;

    while *idx < args.len() {
        if !after_double_dash {
            if check_global_or_help(args, idx, socket, "ip")? {
                *idx += 1;
                continue;
            }
            let tok = &args[*idx];
            if tok == "--" {
                after_double_dash = true;
                *idx += 1;
                continue;
            }
            let (flag, inline) = split_opt(tok);
            match flag {
                "-4" => {
                    ipv4 = true;
                    *idx += 1;
                    continue;
                }
                "-6" => {
                    ipv6 = true;
                    *idx += 1;
                    continue;
                }
                "-1" => {
                    one = true;
                    *idx += 1;
                    continue;
                }
                "--ipv4" => {
                    ipv4 = parse_bool_flag("--ipv4", inline)?;
                    *idx += 1;
                    continue;
                }
                "--ipv6" => {
                    ipv6 = parse_bool_flag("--ipv6", inline)?;
                    *idx += 1;
                    continue;
                }
                "--one" => {
                    one = parse_bool_flag("--one", inline)?;
                    *idx += 1;
                    continue;
                }
                "--json" => {
                    json = parse_bool_flag("--json", inline)?;
                    *idx += 1;
                    continue;
                }
                _ if tok.starts_with('-') => {
                    return Err(CliParseError::invalid(format!(
                        "error: unexpected argument '{tok}' found\n"
                    )));
                }
                _ => {}
            }
        }
        if peer.is_some() {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{}' found\n",
                args[*idx]
            )));
        }
        peer = Some(args[*idx].clone());
        *idx += 1;
    }

    if ipv4 && ipv6 {
        return Err(CliParseError::invalid(
            "error: --ipv4 (-4) and --ipv6 (-6) are mutually exclusive\n",
        ));
    }

    Ok(CliCommand::Ip {
        ipv4,
        ipv6,
        one,
        json,
        peer,
    })
}

fn parse_whois(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut json = false;
    let mut target: Option<String> = None;
    let mut after_double_dash = false;

    while *idx < args.len() {
        if !after_double_dash {
            if check_global_or_help(args, idx, socket, "whois")? {
                *idx += 1;
                continue;
            }
            let tok = &args[*idx];
            if tok == "--" {
                after_double_dash = true;
                *idx += 1;
                continue;
            }
            let (flag, inline) = split_opt(tok);
            match flag {
                "--json" => {
                    json = parse_bool_flag("--json", inline)?;
                    *idx += 1;
                    continue;
                }
                _ if tok.starts_with('-') => {
                    return Err(CliParseError::invalid(format!(
                        "error: unexpected argument '{tok}' found\n"
                    )));
                }
                _ => {}
            }
        }
        if target.is_some() {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{}' found\n",
                args[*idx]
            )));
        }
        target = Some(args[*idx].clone());
        *idx += 1;
    }

    let Some(target) = target else {
        return Err(CliParseError::invalid(format!(
            "error: the following required arguments were not provided:\n  <IP[:PORT]>\n\n{}",
            subcommand_help("whois")
        )));
    };
    Ok(CliCommand::WhoIs { target, json })
}

fn parse_debug(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut sub: Option<&str> = None;
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "debug")? {
            *idx += 1;
            continue;
        }
        let tok = &args[*idx];
        if tok.starts_with('-') {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{tok}' found\n"
            )));
        }
        sub = Some(match tok.as_str() {
            "drops" => "drops",
            "metrics" => "metrics",
            "port-hop" => "port-hop",
            other => {
                return Err(CliParseError::invalid(format!(
                    "error: unrecognized debug subcommand '{other}'\n\n{}",
                    subcommand_help("debug")
                )));
            }
        });
        *idx += 1;
        break;
    }

    let Some(debug_sub) = sub else {
        return Err(CliParseError::invalid(format!(
            "error: a debug subcommand is required\n\n{}",
            subcommand_help("debug")
        )));
    };

    match debug_sub {
        "drops" => {
            let mut json = false;
            let mut clear = false;
            while *idx < args.len() {
                if check_global_or_help(args, idx, socket, "debug drops")? {
                    *idx += 1;
                    continue;
                }
                let (flag, inline) = split_opt(&args[*idx]);
                match flag {
                    "--json" => json = parse_bool_flag("--json", inline)?,
                    "--clear" => clear = parse_bool_flag("--clear", inline)?,
                    _ => {
                        return Err(CliParseError::invalid(format!(
                            "error: unexpected argument '{}' found\n",
                            args[*idx]
                        )));
                    }
                }
                *idx += 1;
            }
            Ok(CliCommand::DebugDrops { json, clear })
        }
        "metrics" => {
            parse_no_args(args, idx, socket, "debug metrics")?;
            Ok(CliCommand::DebugMetrics)
        }
        "port-hop" => {
            let mut json = false;
            while *idx < args.len() {
                if check_global_or_help(args, idx, socket, "debug port-hop")? {
                    *idx += 1;
                    continue;
                }
                let (flag, inline) = split_opt(&args[*idx]);
                if flag == "--json" {
                    json = parse_bool_flag("--json", inline)?;
                } else {
                    return Err(CliParseError::invalid(format!(
                        "error: unexpected argument '{}' found\n",
                        args[*idx]
                    )));
                }
                *idx += 1;
            }
            Ok(CliCommand::DebugPortHop { json })
        }
        _ => unreachable!(),
    }
}

pub async fn run_cli(argv: Vec<String>) -> Result<(), String> {
    let args = match CliArgs::try_parse_from(argv) {
        Ok(parsed) => parsed,
        Err(err) => {
            if matches!(
                err.kind(),
                CliErrorKind::DisplayHelp | CliErrorKind::DisplayVersion
            ) {
                print!("{err}");
                return Ok(());
            }
            return Err(err.to_string());
        }
    };
    let socket = args.socket;

    match args.command {
        CliCommand::MigrateState {
            from,
            to,
            force,
            hostname,
        } => {
            let dst = if to.extension().is_some_and(|e| e == "json") {
                to
            } else {
                state_file_path(&to)
            };
            let summary = crate::state::migrate_from_tailscaled_state_with_hostname(
                &from,
                &dst,
                force,
                hostname.as_deref(),
            )?;
            println!(
                "Migrated Go state '{}' -> {} (0600)",
                clean_term(&summary.profile_key),
                clean_term(&dst.display().to_string())
            );
            println!("  MachineKey : {}", summary.machine_public_key);
            println!("  NodeKey    : {}", summary.node_public_key);
            println!("  ControlURL : {}", clean_term(&summary.control_url));
            if let Some(h) = summary.hostname {
                println!("  Hostname   : {}", clean_term(&h));
            }
            if !summary.advertise_tags.is_empty() {
                println!(
                    "  Tags       : {}",
                    clean_term(&summary.advertise_tags.join(","))
                );
            }
            if !summary.advertise_routes.is_empty() {
                let routes: Vec<String> = summary
                    .advertise_routes
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                println!("  Routes     : {}", routes.join(","));
            }
            println!(
                "  AcceptRoutes={} AcceptDNS={} SnatSubnetRoutes={} AdvertiseExitNode={} ShieldsUp={}",
                summary.accept_routes,
                summary.accept_dns,
                summary.snat_subnet_routes,
                summary.advertise_exit_node,
                summary.shields_up
            );
            if let Some(ex) = summary.exit_node {
                println!(
                    "  ExitNode   : {} (allow-lan={})",
                    clean_term(&ex),
                    summary.exit_node_allow_lan_access
                );
            }
            Ok(())
        }
        CliCommand::CleanupNet {
            tun,
            state_dir,
            force,
        } => {
            let state_dir = crate::state::absolutize_checked_path(&state_dir, "state directory")?;
            let socket = crate::state::absolutize_checked_path(&socket, "socket path")?;
            crate::state::validate_existing_or_absent_state_dir(&state_dir)?;
            let _state_lock = crate::state::try_lock_existing_state_dir(&state_dir)?;
            crate::daemon_socket::validate_socket_path(&socket)?;
            let _lock = crate::daemon_socket::acquire_cleanup_socket_lock(&socket)?;
            match crate::daemon_socket::probe_unix_socket_liveness(&socket) {
                crate::daemon_socket::SocketLiveness::StaleOrAbsent => {}
                crate::daemon_socket::SocketLiveness::Active => {
                    return Err(format!(
                        "refusing cleanup-net while keelscaled is active on {}",
                        socket.display()
                    ));
                }
                crate::daemon_socket::SocketLiveness::Unknown(e) => {
                    return Err(format!(
                        "refusing cleanup-net: cannot verify keelscaled socket {} is inactive: {e}",
                        socket.display()
                    ));
                }
            }
            check_cleanup_standby_allowed(&state_dir, force)?;
            ts_host_net::cleanup_host_net(&tun).map_err(|e| e.to_string())?;
            crate::resolv::restore_dns_checked(&state_dir).map_err(|e| format!("restore DNS: {e}"))
        }
        CliCommand::Version => print_version(&socket).await,
        CliCommand::Down => {
            let payload = expect_ok(send_request(&socket, &IpcRequest::Down).await?)?;
            if let ResponsePayload::Message { message } = payload {
                println!("{}", clean_term(&message));
            }
            Ok(())
        }
        CliCommand::Status { json } => {
            let payload = expect_ok(send_request(&socket, &IpcRequest::Status).await?)?;
            let ResponsePayload::Status(status) = payload else {
                return Err("unexpected IPC response payload for status".to_string());
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status)
                        .map_err(|e| format!("format status JSON: {e}"))?
                );
            } else {
                print_status_table(&status);
            }
            Ok(())
        }
        CliCommand::Netcheck { json, cached } => {
            let payload = expect_ok(
                send_request(&socket, &IpcRequest::Netcheck { refresh: !cached }).await?,
            )?;
            let ResponsePayload::Netcheck(nc) = payload else {
                return Err("unexpected IPC response payload for netcheck".to_string());
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&nc)
                        .map_err(|e| format!("format netcheck JSON: {e}"))?
                );
            } else {
                print_netcheck(&nc);
            }
            Ok(())
        }
        CliCommand::Ping {
            target,
            count,
            timeout,
            direct_only,
        } => run_ping(&socket, &target, count, timeout, direct_only).await,
        CliCommand::Up(up) => run_up(&socket, up).await,
        CliCommand::Set(set) => run_set(&socket, set).await,
        CliCommand::Ip {
            ipv4,
            ipv6,
            one,
            json,
            peer,
        } => run_ip(&socket, ipv4, ipv6, one, json, peer.as_deref()).await,
        CliCommand::WhoIs { target, json } => run_whois(&socket, &target, json).await,
        CliCommand::Path {
            target,
            probe,
            json,
        } => path_cmd::run_path(&socket, &target, probe, json).await,
        CliCommand::Route(cmd) => route_cmd::run_route(&socket, cmd).await,
        CliCommand::DebugDrops { json, clear } => run_debug_drops(&socket, json, clear).await,
        CliCommand::DebugMetrics => run_debug_metrics(&socket).await,
        CliCommand::DebugPortHop { json } => run_debug_port_hop(&socket, json).await,
    }
}

async fn run_up(socket: &Path, up: UpCliArgs) -> Result<(), String> {
    let preferred_derp = parse_preferred_derp_cli(up.preferred_derp.as_deref())?;
    let (relay_server_port, relay_server_ports) =
        parse_relay_ports_cli(up.relay_server_port.as_deref())?;
    let relay_cost_permille = parse_relay_cost_cli(up.relay_cost.as_deref())?;
    let port_hop_interval_secs = parse_port_hop_interval_cli(up.port_hop_interval.as_deref())?;
    let udp_fec = parse_udp_fec_cli(up.udp_fec.as_deref())?;
    let advertise_tags = normalize_advertise_tags_cli(up.advertise_tags);
    let exit_node = parse_exit_node_cli(up.exit_node.as_deref());
    let route_policy = absolutize_route_policy_update(parse_route_policy_cli(
        up.route_policy.as_deref(),
    ));

    let mut auth_key = read_env_authkey();
    let params = UpParams {
        control_url: up.login_server,
        hostname: up.hostname,
        advertise_tags,
        advertise_routes: up.advertise_routes,
        advertise_exit_node: up.advertise_exit_node,
        accept_routes: up.accept_routes,
        accept_dns: up.accept_dns,
        snat_subnet_routes: up.snat_subnet_routes,
        exit_node,
        exit_node_allow_lan_access: up.exit_node_allow_lan_access,
        exit_node_allow_host_lan: up.exit_node_allow_host_lan,
        preferred_derp,
        relay_server_port,
        relay_server_ports,
        relay_server_static_endpoints: up.relay_server_static_endpoints,
        allow_private_relay_addrs: up.allow_private_relay_addrs,
        path_policy: up.path_policy,
        relay_cost_permille,
        port_hop_interval_secs,
        udp_fec,
        route_policy,
        force_reauth: up.force_reauth,
        auth_key: auth_key.take(),
    };

    let setting_exit_node = matches!(params.exit_node, ExitNodeUpdate::Set(_));
    let resp = send_request(socket, &IpcRequest::Up(params)).await;
    // `UpParams` zeroizes `auth_key` on drop immediately after sending.
    let payload = expect_ok(resp?)?;
    if let ResponsePayload::Status(status) = payload {
        print_status_table(&status);
        if setting_exit_node && !status.exit_node_allow_lan_access {
            eprintln!(
                "note: exit node active with LAN access blocked (pass --exit-node-allow-lan-access=true to keep direct non-advertised LAN/SSH access)"
            );
        }
    }
    Ok(())
}

async fn run_set(socket: &Path, set: SetCliArgs) -> Result<(), String> {
    let preferred_derp = parse_preferred_derp_cli(set.preferred_derp.as_deref())?;
    let (relay_server_port, relay_server_ports) =
        parse_relay_ports_cli(set.relay_server_port.as_deref())?;
    let relay_cost_permille = parse_relay_cost_cli(set.relay_cost.as_deref())?;
    let port_hop_interval_secs = parse_port_hop_interval_cli(set.port_hop_interval.as_deref())?;
    let udp_fec = parse_udp_fec_cli(set.udp_fec.as_deref())?;
    let advertise_tags = normalize_advertise_tags_cli(set.advertise_tags);
    let exit_node = parse_exit_node_cli(set.exit_node.as_deref());
    let route_policy = absolutize_route_policy_update(parse_route_policy_cli(
        set.route_policy.as_deref(),
    ));

    let params = SetParams {
        hostname: set.hostname,
        advertise_tags,
        advertise_routes: set.advertise_routes,
        advertise_exit_node: set.advertise_exit_node,
        accept_routes: set.accept_routes,
        accept_dns: set.accept_dns,
        snat_subnet_routes: set.snat_subnet_routes,
        exit_node,
        exit_node_allow_lan_access: set.exit_node_allow_lan_access,
        exit_node_allow_host_lan: set.exit_node_allow_host_lan,
        preferred_derp,
        shields_up: set.shields_up,
        relay_server_port,
        relay_server_ports,
        relay_server_static_endpoints: set.relay_server_static_endpoints,
        allow_private_relay_addrs: set.allow_private_relay_addrs,
        path_policy: set.path_policy,
        relay_cost_permille,
        port_hop_interval_secs,
        udp_fec,
        route_policy,
    };
    if params.is_empty() {
        return Err(
            "no preference updates specified; run `keel set --help` for options".to_string(),
        );
    }

    let setting_exit_node = matches!(params.exit_node, ExitNodeUpdate::Set(_));
    let payload = expect_ok(send_request(socket, &IpcRequest::Set(params)).await?)?;
    if let ResponsePayload::Status(status) = payload {
        print_status_table(&status);
        if setting_exit_node && !status.exit_node_allow_lan_access {
            eprintln!(
                "note: exit node active with LAN access blocked (pass --exit-node-allow-lan-access=true to keep direct non-advertised LAN/SSH access)"
            );
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct IpJsonOutput {
    id: String,
    dns_name: String,
    ips: Vec<String>,
}

fn find_status_node<'a>(
    nodes: impl Iterator<Item = &'a StatusNodePayload> + Clone,
    query: &str,
) -> Option<&'a StatusNodePayload> {
    let trimmed = query.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let canon = ip.to_canonical();
        return nodes.clone().find(|n| {
            n.tailscale_ips
                .iter()
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .any(|cand| cand.to_canonical() == canon)
        });
    }
    if let Some(by_id) = nodes.clone().find(|n| n.id == trimmed) {
        return Some(by_id);
    }
    let needle = trimmed.to_ascii_lowercase();
    if let Some(by_fqdn) = nodes
        .clone()
        .find(|n| n.dns_name.trim_end_matches('.').to_ascii_lowercase() == needle)
    {
        return Some(by_fqdn);
    }
    nodes.into_iter().find(|n| {
        n.dns_name
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .split('.')
            .next()
            == Some(needle.as_str())
    })
}

async fn run_ip(
    socket: &Path,
    ipv4: bool,
    ipv6: bool,
    one: bool,
    json: bool,
    peer: Option<&str>,
) -> Result<(), String> {
    if ipv4 && ipv6 {
        return Err("--ipv4 and --ipv6 are mutually exclusive".to_string());
    }
    let payload = expect_ok(send_request(socket, &IpcRequest::Status).await?)?;
    let ResponsePayload::Status(status) = payload else {
        return Err("unexpected IPC response payload for ip".to_string());
    };

    let node = match peer {
        None => status.self_node.as_ref().ok_or_else(|| {
            format!(
                "no tailnet IPs assigned yet (backend state: {})",
                clean_term(&status.backend_state)
            )
        })?,
        Some(q) => find_status_node(status.self_node.iter().chain(status.peers.iter()), q)
            .ok_or_else(|| format!("unknown tailnet peer '{}'", clean_term(q)))?,
    };

    let (want_v4, want_v6) = if ipv4 {
        (true, false)
    } else if ipv6 {
        (false, true)
    } else {
        (true, true)
    };

    let mut ips: Vec<String> = Vec::new();
    for want_family_v4 in [true, false] {
        if (want_family_v4 && !want_v4) || (!want_family_v4 && !want_v6) {
            continue;
        }
        for raw in &node.tailscale_ips {
            if let Ok(ip) = raw.parse::<IpAddr>()
                && ip.is_ipv4() == want_family_v4
            {
                ips.push(ip.to_string());
            }
        }
    }
    if one {
        ips.truncate(1);
    }

    if ips.is_empty() {
        return Err(format!(
            "no matching tailnet IPs for '{}'",
            clean_term(&node.dns_name)
        ));
    }

    if json {
        let out = IpJsonOutput {
            id: node.id.clone(),
            dns_name: node.dns_name.clone(),
            ips,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| format!("format ip JSON: {e}"))?
        );
    } else {
        for ip in &ips {
            println!("{ip}");
        }
    }
    Ok(())
}

async fn run_whois(socket: &Path, target: &str, json: bool) -> Result<(), String> {
    let payload = expect_ok(
        send_request(
            socket,
            &IpcRequest::WhoIs {
                target: target.to_string(),
            },
        )
        .await?,
    )?;
    let ResponsePayload::WhoIs(w) = payload else {
        return Err("unexpected IPC response payload for whois".to_string());
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&w).map_err(|e| format!("format whois JSON: {e}"))?
        );
    } else {
        print_whois(&w);
    }
    Ok(())
}

fn print_whois(w: &WhoIsPayload) {
    let self_marker = if w.is_self { " (self)" } else { "" };
    println!("Node:");
    println!("  Name      : {}{self_marker}", clean_term(&w.name));
    println!("  ID        : {}", clean_term(&w.node_id));
    if !w.tailscale_ips.is_empty() {
        let ips: Vec<String> = w.tailscale_ips.iter().map(|s| clean_term(s)).collect();
        println!("  IPs       : {}", ips.join(", "));
    }
    if !w.tags.is_empty() {
        let tags: Vec<String> = w.tags.iter().map(|s| clean_term(s)).collect();
        println!("  Tags      : {}", tags.join(", "));
    }
    if let Some(ref u) = w.user_profile {
        println!("User:");
        println!("  ID        : {}", u.id);
        if !u.login_name.is_empty() {
            println!("  Login     : {}", clean_term(&u.login_name));
        }
        if let Some(ref disp) = u.display_name {
            println!("  Name      : {}", clean_term(disp));
        }
        if !u.groups.is_empty() {
            let groups: Vec<String> = u.groups.iter().map(|g| clean_term(g)).collect();
            println!("  Groups    : {}", groups.join(", "));
        }
    }
    if !w.capabilities.is_empty() {
        println!("Capabilities:");
        for cap in &w.capabilities {
            let vals: Vec<String> = cap.values.iter().map(|v| clean_term(v)).collect();
            println!("  {}: {}", clean_term(&cap.name), vals.join(", "));
        }
    }
    if !w.cap_map.is_empty() {
        println!("Peer Caps (flow):");
        for cap in &w.cap_map {
            let vals: Vec<String> = cap.values.iter().map(|v| clean_term(v)).collect();
            println!("  {}: {}", clean_term(&cap.name), vals.join(", "));
        }
    }
}

fn ip_proto_label(proto: u8) -> &'static str {
    match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "OTHER",
    }
}

async fn run_debug_drops(socket: &Path, json: bool, clear: bool) -> Result<(), String> {
    let payload = expect_ok(send_request(socket, &IpcRequest::AclDrops { clear }).await?)?;
    let ResponsePayload::AclDrops(d) = payload else {
        return Err("unexpected IPC response payload for debug drops".to_string());
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&d)
                .map_err(|e| format!("format debug drops JSON: {e}"))?
        );
    } else {
        print_acl_drops(&d);
    }
    Ok(())
}

async fn run_debug_metrics(socket: &Path) -> Result<(), String> {
    let payload = expect_ok(send_request(socket, &IpcRequest::Metrics).await?)?;
    let ResponsePayload::Metrics { text } = payload else {
        return Err("unexpected IPC response payload for debug metrics".to_string());
    };
    let safe = clean_term_multiline(&text);
    if safe.ends_with('\n') {
        print!("{safe}");
    } else {
        println!("{safe}");
    }
    Ok(())
}

async fn run_debug_port_hop(socket: &Path, json: bool) -> Result<(), String> {
    let payload = expect_ok(send_request(socket, &IpcRequest::DebugPortHop).await?)?;
    let ResponsePayload::PortHop(res) = payload else {
        return Err("unexpected IPC response payload for debug port-hop".to_string());
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res)
                .map_err(|e| format!("format debug port-hop JSON: {e}"))?
        );
    } else if res.hopped {
        println!(
            "port hopped: {} -> {}",
            res.old_port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "?".to_string()),
            res.new_port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "?".to_string()),
        );
    } else {
        let cur = res
            .current_port
            .map(|p| format!(" (current_port={p})"))
            .unwrap_or_default();
        let why = res
            .reason
            .as_deref()
            .map(clean_term)
            .unwrap_or_else(|| "ephemeral port hopping is disabled".to_string());
        println!("port hop skipped{cur}: {why}");
    }
    Ok(())
}

fn print_acl_drops(d: &AclDropsPayload) {
    println!(
        "ACL drops: total={} retained={}/{} cleared={}",
        d.total_drops, d.retained, d.capacity, d.cleared
    );
    if d.entries.is_empty() {
        println!("  (no drop records in ring buffer)");
        return;
    }
    for e in &d.entries {
        println!(
            "  seq={} ts_ms={} peer={} proto={}({}) shields_up={} {} -> {}",
            e.seq,
            e.timestamp_ms,
            e.peer_id,
            e.ip_proto,
            ip_proto_label(e.ip_proto),
            e.shields_up,
            clean_term(&e.src),
            clean_term(&e.dst)
        );
    }
}

async fn run_ping(
    socket: &Path,
    target: &str,
    count: u32,
    timeout_secs: u64,
    direct_only: bool,
) -> Result<(), String> {
    let n = count.max(1);
    let timeout_ms = timeout_secs.max(1).saturating_mul(1000);
    let mut rtts = Vec::with_capacity(n as usize);

    for seq in 0..n {
        let resp = send_request(
            socket,
            &IpcRequest::PingOnce {
                target: target.to_string(),
                timeout_ms,
                direct_only,
            },
        )
        .await;

        match resp.and_then(expect_ok) {
            Ok(ResponsePayload::PingOnce(p)) => {
                rtts.push(p.rtt_ms);
                if let Some(ref direct) = p.direct {
                    println!(
                        "pong from {} ({}) via {} in {:.2}ms ({})",
                        clean_term(&p.target_name),
                        clean_term(&p.target_ip),
                        clean_term(direct),
                        p.rtt_ms,
                        clean_term(&p.method)
                    );
                } else if let Some(ref pr) = p.peer_relay {
                    println!(
                        "pong from {} ({}) via peer-relay {} in {:.2}ms ({})",
                        clean_term(&p.target_name),
                        clean_term(&p.target_ip),
                        clean_term(pr),
                        p.rtt_ms,
                        clean_term(&p.method)
                    );
                } else {
                    println!(
                        "pong from {} ({}) via DERP({}) in {:.2}ms ({})",
                        clean_term(&p.target_name),
                        clean_term(&p.target_ip),
                        clean_term(p.relay.as_deref().unwrap_or("?")),
                        p.rtt_ms,
                        clean_term(&p.method)
                    );
                }
            }
            Ok(_) => eprintln!("unexpected ping response"),
            Err(err) => eprintln!("ping seq={seq} error: {}", clean_term(&err)),
        }

        if seq + 1 < n {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }

    if rtts.is_empty() {
        return Err(format!("0/{n} pings succeeded to {}", clean_term(target)));
    }
    let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
    let max = rtts.iter().copied().fold(0.0_f64, f64::max);
    let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
    println!(
        "{}/{} responses received: min={min:.2}ms avg={avg:.2}ms max={max:.2}ms",
        rtts.len(),
        n
    );
    Ok(())
}

const BUILD_ENV_TAG: &str = if cfg!(target_env = "musl") {
    "rust-musl"
} else {
    "rust"
};

async fn print_version(socket: &Path) -> Result<(), String> {
    println!("keel {} ({BUILD_ENV_TAG})", env!("CARGO_PKG_VERSION"));
    match send_request(socket, &IpcRequest::Version).await {
        Ok(IpcResponse::Ok(payload)) => {
            if let ResponsePayload::Version {
                version,
                pid,
                uptime_secs,
            } = *payload
            {
                println!(
                    "keelscaled {} (pid={pid}, uptime={uptime_secs}s)",
                    clean_term(&version)
                );
            }
        }
        Ok(IpcResponse::Error { message }) => {
            println!("keelscaled error: {}", clean_term(&message));
        }
        Err(err) => {
            println!("keelscaled: not reachable ({})", clean_term(&err));
        }
    }
    Ok(())
}

pub(crate) fn clean_term(s: &str) -> String {
    s.chars()
        .filter(|c| !ts_control::is_terminal_unsafe_char(*c))
        .collect()
}

pub(crate) fn clean_term_multiline(s: &str) -> String {
    s.chars()
        .filter(|&c| c == '\n' || !ts_control::is_terminal_unsafe_char(c))
        .collect()
}

pub(crate) fn format_status_table(s: &crate::ipc::StatusPayload) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "BackendState: {} | TUN: {} (MTU {}) | Control: {}",
        clean_term(&s.backend_state),
        clean_term(&s.tun_name),
        s.tun_mtu,
        clean_term(&s.control_url)
    );
    if let Some(ref me) = s.self_node {
        let ips: Vec<String> = me.tailscale_ips.iter().map(|v| clean_term(v)).collect();
        let routes: Vec<String> = me.allowed_routes.iter().map(|r| clean_term(r)).collect();
        let _ = writeln!(
            out,
            "Self: {} [{}] | Routes: [{}]",
            clean_term(&me.dns_name),
            ips.join(", "),
            routes.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "Flags: accept-routes={} accept-dns={} snat-subnet-routes={} advertise-exit-node={} | PreferredDERP: {} | ACLDrops: {}",
        s.accept_routes,
        s.accept_dns,
        s.snat_subnet_routes,
        s.advertise_exit_node,
        s.preferred_derp
            .map(|id| id.to_string())
            .unwrap_or_else(|| "none".to_string()),
        s.acl_drops
    );
    let relay_ports_display = if !s.relay_server_ports.is_empty() {
        Some(
            s.relay_server_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
    } else {
        s.relay_server_port.map(|p| p.to_string())
    };
    if relay_ports_display.is_some()
        || (!s.path_policy.is_empty() && s.path_policy != "auto")
        || s.relay_cost_permille.is_some()
        || s.allow_private_relay_addrs
        || (!s.udp_fec.is_empty() && s.udp_fec != "off")
    {
        let _ = writeln!(
            out,
            "SmartPath: policy={} relay-server-port={} relay-cost={} allow-private-relay-addrs={} udp-fec={}",
            if s.path_policy.is_empty() {
                "auto".to_string()
            } else {
                clean_term(&s.path_policy)
            },
            relay_ports_display.unwrap_or_else(|| "none".to_string()),
            s.relay_cost_permille
                .map(|c| format!("{c}‰"))
                .unwrap_or_else(|| "auto".to_string()),
            s.allow_private_relay_addrs,
            if s.udp_fec.is_empty() {
                "off".to_string()
            } else {
                clean_term(&s.udp_fec)
            },
        );
    }
    if s.exit_node.is_some() || s.active_exit_node_id.is_some() {
        let _ = writeln!(
            out,
            "ExitNode: selected={} active_id={} allow-lan-access={}",
            s.exit_node
                .as_deref()
                .map(clean_term)
                .unwrap_or_else(|| "none".to_string()),
            s.active_exit_node_id
                .as_deref()
                .map(clean_term)
                .unwrap_or_else(|| "none".to_string()),
            s.exit_node_allow_lan_access,
        );
    }
    if !s.reflexive_addrs.is_empty() {
        let reflexive: Vec<String> = s.reflexive_addrs.iter().map(|a| clean_term(a)).collect();
        let _ = writeln!(out, "ReflexiveAddrs: {}", reflexive.join(", "));
    }
    if let Some(ref suffix) = s.magic_dns_suffix {
        let _ = writeln!(out, "MagicDNS: enabled (suffix={})", clean_term(suffix));
    }
    for warning in &s.health {
        let _ = writeln!(out, "Health: {}", clean_term(warning));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "{:<16} {:<30} {:<10} PATH", "TAILNET IP", "NAME", "STATE");
    for p in &s.peers {
        let ip = clean_term(p.tailscale_ips.first().map(String::as_str).unwrap_or("-"));
        let online = match p.online {
            Some(true) => "online",
            Some(false) => "offline",
            None => "unknown",
        };
        let mut path = match (&p.cur_addr, &p.peer_relay, &p.relay) {
            (Some(addr), _, _) => format!("direct {}", clean_term(addr)),
            (None, Some(pr), _) => {
                let pr_clean = clean_term(pr);
                let name_clean = p
                    .peer_relay_name
                    .as_deref()
                    .map(clean_term)
                    .unwrap_or_default();
                let name_trimmed = name_clean.trim();
                if name_trimmed.is_empty() {
                    format!("peer-relay {pr_clean}")
                } else {
                    format!("peer-relay {name_trimmed} ({pr_clean})")
                }
            }
            (None, None, Some(code)) => format!("relay \"{}\"", clean_term(code)),
            (None, None, None) => "-".to_string(),
        };
        if let (Some(rtt), Some(loss)) = (p.path_rtt_ms, p.path_loss_pct)
            && (p.peer_relay.is_some() || loss > 0)
        {
            let _ = write!(path, " ({rtt}ms, {loss}% loss)");
        }
        if s.active_exit_node_id.as_deref() == Some(p.id.as_str()) {
            path.push_str(" [exit-node ACTIVE]");
        } else if p.is_exit_node {
            path.push_str(" [exit-node]");
        }
        let _ = writeln!(
            out,
            "{ip:<16} {:<30} {online:<10} {path}",
            clean_term(&p.dns_name)
        );
    }
    out
}

fn print_status_table(s: &crate::ipc::StatusPayload) {
    print!("{}", format_status_table(s));
}

fn print_netcheck(nc: &crate::ipc::NetcheckPayload) {
    println!(
        "Preferred DERP: {}",
        nc.preferred_derp
            .map(|id| id.to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    if !nc.reflexive_addrs.is_empty() {
        let reflexive: Vec<String> = nc.reflexive_addrs.iter().map(|a| clean_term(a)).collect();
        println!("Reflexive endpoints: {}", reflexive.join(", "));
    }
    println!("DERP latencies:");
    for r in &nc.region_latencies {
        println!("  region {:<4}: {:.2} ms", r.region_id, r.latency_ms);
    }
}

fn expect_ok(resp: IpcResponse) -> Result<ResponsePayload, String> {
    match resp {
        IpcResponse::Ok(payload) => Ok(*payload),
        IpcResponse::Error { message } => Err(clean_term(&message)),
    }
}

fn read_env_authkey() -> Option<String> {
    for var in ["KEEL_AUTHKEY", "TS_AUTHKEY"] {
        if let Ok(mut val) = std::env::var(var) {
            let trimmed = val.trim().to_string();
            val.zeroize();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests;
