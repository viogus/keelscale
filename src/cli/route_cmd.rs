//! `keel route` (`test` / `status`) CLI parser and formatter.

use std::path::{Path, PathBuf};

use super::{
    CliCommand, CliParseError, check_global_or_help, clean_term, expect_ok, parse_bool_flag,
    split_opt, take_opt_bool, take_value,
};
use crate::ipc::{
    IpcRequest, ResponsePayload, RouteStatusPayload, RouteTestParams, RouteTestPayload,
    send_request,
};

pub(super) const ROUTE_HELP: &str = "\
Inspect or simulate multi-exit split-routing policies

Usage: keel route <COMMAND>

Commands:
  test    Dry-run evaluate a destination against the active (or --policy) split-route policy
  status  Show active split-route policy summary, group winners, sticky flows, and caches

Options:
      --socket <SOCKET>
  -h, --help
";

pub(super) const ROUTE_TEST_HELP: &str = "\
Dry-run evaluate a destination against the active split-route policy or a local --policy file

Usage: keel route test [OPTIONS]

Options:
      --host <DOMAIN>      Target domain name (e.g. api.openai.com)
      --dst <IP>           Destination IP address (default: 0.0.0.0)
      --device <IP>        Source device IP address (default: 0.0.0.0)
      --port <PORT>        Destination port (default: 443)
      --proto <tcp|udp>    Transport protocol (default: tcp)
      --hour <0..23>       UTC hour override (0..=23)
      --cn[=<BOOL>]        Override domestic CN classification (true/false)
      --policy <PATH>      Evaluate against a local JSONC policy file offline (no daemon needed)
      --json               Print machine-readable JSON
      --socket <SOCKET>
  -h, --help
";

pub(super) const ROUTE_STATUS_HELP: &str = "\
Show active multi-exit split-routing status, group winners, sticky flow counts, and ECS cache

Usage: keel route status [OPTIONS]

Options:
      --json             Print machine-readable JSON
      --socket <SOCKET>
  -h, --help
";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RouteTestCliArgs {
    pub host: Option<String>,
    pub dst: Option<String>,
    pub device: Option<String>,
    pub port: Option<u16>,
    pub proto: Option<String>,
    pub hour: Option<u8>,
    pub cn: Option<bool>,
    pub policy: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RouteCliCmd {
    Test(RouteTestCliArgs),
    Status { json: bool },
}

pub(super) fn parse_route(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut sub: Option<&str> = None;
    while *idx < args.len() {
        if check_global_or_help(args, idx, socket, "route")? {
            *idx += 1;
            continue;
        }
        let tok = &args[*idx];
        if tok.starts_with('-') {
            return Err(CliParseError::invalid(format!(
                "error: unexpected argument '{tok}' found\n\n{ROUTE_HELP}"
            )));
        }
        sub = Some(match tok.as_str() {
            "test" => "test",
            "status" => "status",
            other => {
                return Err(CliParseError::invalid(format!(
                    "error: unrecognized route subcommand '{other}'\n\n{ROUTE_HELP}"
                )));
            }
        });
        *idx += 1;
        break;
    }

    let Some(sub) = sub else {
        return Err(CliParseError::invalid(format!(
            "error: a route subcommand (`test` or `status`) is required\n\n{ROUTE_HELP}"
        )));
    };

    match sub {
        "test" => parse_route_test(args, idx, socket),
        "status" => parse_route_status(args, idx, socket),
        _ => unreachable!(),
    }
}

fn parse_route_test(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut out = RouteTestCliArgs::default();
    while *idx < args.len() {
        let tok = &args[*idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(ROUTE_TEST_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--socket" => {
                *socket = PathBuf::from(take_value(args, idx, "--socket", inline)?);
            }
            "--host" => {
                out.host = Some(take_value(args, idx, "--host", inline)?);
            }
            "--dst" => {
                out.dst = Some(take_value(args, idx, "--dst", inline)?);
            }
            "--device" => {
                out.device = Some(take_value(args, idx, "--device", inline)?);
            }
            "--port" => {
                let raw = take_value(args, idx, "--port", inline)?;
                let port = raw.parse::<u16>().map_err(|_| {
                    CliParseError::invalid(format!(
                        "error: invalid value '{raw}' for '--port': expected 0..=65535\n"
                    ))
                })?;
                out.port = Some(port);
            }
            "--proto" => {
                let raw = take_value(args, idx, "--proto", inline)?;
                let lower = raw.to_ascii_lowercase();
                if lower != "tcp" && lower != "udp" {
                    return Err(CliParseError::invalid(format!(
                        "error: invalid value '{raw}' for '--proto': expected tcp or udp\n"
                    )));
                }
                out.proto = Some(lower);
            }
            "--hour" => {
                let raw = take_value(args, idx, "--hour", inline)?;
                let hour = raw.parse::<u8>().map_err(|_| {
                    CliParseError::invalid(format!(
                        "error: invalid value '{raw}' for '--hour': expected 0..=23\n"
                    ))
                })?;
                if hour > 23 {
                    return Err(CliParseError::invalid(format!(
                        "error: invalid value '{raw}' for '--hour': expected 0..=23\n"
                    )));
                }
                out.hour = Some(hour);
            }
            "--cn" => {
                out.cn = Some(take_opt_bool(args, idx, "--cn", inline)?);
            }
            "--policy" => {
                out.policy = Some(PathBuf::from(take_value(args, idx, "--policy", inline)?));
            }
            "--json" => {
                out.json = parse_bool_flag("--json", inline)?;
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n\n{ROUTE_TEST_HELP}"
                )));
            }
        }
        *idx += 1;
    }
    Ok(CliCommand::Route(RouteCliCmd::Test(out)))
}

fn parse_route_status(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut json = false;
    while *idx < args.len() {
        let tok = &args[*idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(ROUTE_STATUS_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--socket" => {
                *socket = PathBuf::from(take_value(args, idx, "--socket", inline)?);
            }
            "--json" => {
                json = parse_bool_flag("--json", inline)?;
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n\n{ROUTE_STATUS_HELP}"
                )));
            }
        }
        *idx += 1;
    }
    Ok(CliCommand::Route(RouteCliCmd::Status { json }))
}

pub(super) async fn run_route(socket: &Path, cmd: RouteCliCmd) -> Result<(), String> {
    match cmd {
        RouteCliCmd::Test(args) => run_route_test(socket, args).await,
        RouteCliCmd::Status { json } => run_route_status(socket, json).await,
    }
}

async fn run_route_test(socket: &Path, args: RouteTestCliArgs) -> Result<(), String> {
    let params = RouteTestParams {
        host: args.host,
        dst: args.dst,
        device: args.device,
        port: args.port,
        proto: args.proto,
        hour: args.hour,
        cn: args.cn,
    };

    let result: RouteTestPayload = if let Some(policy_path) = args.policy {
        crate::daemon::route_ops::simulate_policy_offline(&policy_path, &params)?
    } else {
        let payload = expect_ok(send_request(socket, &IpcRequest::RouteTest(params)).await?)?;
        let ResponsePayload::RouteTest(res) = payload else {
            return Err("unexpected IPC response payload for route test".to_string());
        };
        res
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result)
                .map_err(|e| format!("format route test JSON: {e}"))?
        );
    } else {
        print_route_test(&result);
    }
    Ok(())
}

async fn run_route_status(socket: &Path, json: bool) -> Result<(), String> {
    let payload = expect_ok(send_request(socket, &IpcRequest::RouteStatus).await?)?;
    let ResponsePayload::RouteStatus(status) = payload else {
        return Err("unexpected IPC response payload for route status".to_string());
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status)
                .map_err(|e| format!("format route status JSON: {e}"))?
        );
    } else {
        print_route_status(&status);
    }
    Ok(())
}

fn print_route_test(res: &RouteTestPayload) {
    let rule_str = match (res.matched_rule_index, res.matched_rule_name.as_deref()) {
        (Some(idx), Some(name)) => format!("#{idx} ({})", clean_term(name)),
        (Some(idx), None) => format!("#{idx}"),
        (None, _) => "default".to_string(),
    };
    println!("Policy:   {}", clean_term(&res.policy_source));
    println!("Rule:     {rule_str}");
    println!("Action:   {}", clean_term(&res.action));
    if let Some(ref exit) = res.resolved_exit {
        println!(
            "Decision: {} -> {}",
            clean_term(&res.decision),
            clean_term(exit)
        );
    } else {
        println!("Decision: {}", clean_term(&res.decision));
    }
    println!("CN:       {}", res.is_cn);
    println!("Reason:   {}", clean_term(&res.reason));
}

fn print_route_status(st: &RouteStatusPayload) {
    if !st.active {
        println!("Split-route policy: inactive");
        println!("Fail-closed drops:  {}", st.fail_closed_drops_total);
        return;
    }
    println!(
        "Split-route policy: {} (gen={}, rules={}, groups={})",
        st.policy_path
            .as_deref()
            .map(clean_term)
            .unwrap_or_else(|| "-".to_string()),
        st.policy_generation,
        st.rule_count,
        st.group_count
    );
    println!(
        "Sticky flows:       {} / {}",
        st.active_flows, st.max_flows
    );
    println!("Fail-closed drops:  {}", st.fail_closed_drops_total);
    println!(
        "Caches:             domain_ip={}, ecs={}",
        st.domain_cache_entries, st.ecs_cache_entries
    );

    if !st.groups.is_empty() {
        println!("Groups:");
        for g in &st.groups {
            let winner = match (g.winner.as_deref(), g.winner_rtt_ms) {
                (Some(w), Some(rtt)) => format!("{} ({rtt}ms)", clean_term(w)),
                (Some(w), None) => clean_term(w),
                (None, _) if g.fail_closed => "BLOCK (fail-closed)".to_string(),
                (None, _) => "none".to_string(),
            };
            let members: Vec<String> = g.members.iter().map(|m| clean_term(m)).collect();
            println!(
                "  {:<18} winner={:<22} members=[{}]",
                clean_term(&g.name),
                winner,
                members.join(", ")
            );
        }
    }

    if !st.peers.is_empty() {
        println!("Peers:");
        for p in &st.peers {
            let state = if p.up { "up" } else { "down" };
            let rtt = p
                .rtt_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "  {:<18} state={:<5} rtt={:<8} peer_id={}",
                clean_term(&p.name),
                state,
                rtt,
                p.peer_id
            );
        }
    }
}
