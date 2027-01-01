//! `keel path` CLI parser and diagnostic formatter.

use std::path::{Path, PathBuf};

use super::{
    CliCommand, CliParseError, check_global_or_help, clean_term, expect_ok, parse_bool_flag,
    split_opt,
};
use crate::ipc::{IpcRequest, PathDiagPayload, ResponsePayload, send_request};

pub(super) const PATH_HELP: &str = "\
Inspect smart path selection diagnostics (direct UDP, 2-hop Geneve relay race, and DERP fallback)

Usage: keel path [OPTIONS] <TARGET>

Options:
      --probe            Wake an idle peer and run live direct / dual-relay 2-hop probing first
                         (padded 1200..=1452 B MTU_OK / MTU_BLACKHOLE probes run automatically on active data flows)
      --json             Print machine-readable JSON
      --socket <SOCKET>
  -h, --help
";

pub(super) fn parse_path(
    args: &[String],
    idx: &mut usize,
    socket: &mut PathBuf,
) -> Result<CliCommand, CliParseError> {
    let mut json = false;
    let mut probe = false;
    let mut target: Option<String> = None;
    let mut after_double_dash = false;

    while *idx < args.len() {
        if !after_double_dash {
            if check_global_or_help(args, idx, socket, "path")? {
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
                "--probe" | "-p" => {
                    probe = parse_bool_flag(flag, inline)?;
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
            "error: a target peer hostname, node ID, or tailnet IP is required\n\n{PATH_HELP}"
        )));
    };

    Ok(CliCommand::Path {
        target,
        probe,
        json,
    })
}

pub(super) async fn run_path(
    socket: &Path,
    target: &str,
    probe: bool,
    json: bool,
) -> Result<(), String> {
    let payload = expect_ok(
        send_request(
            socket,
            &IpcRequest::PathDiag {
                target: target.to_string(),
                probe,
            },
        )
        .await?,
    )?;
    let ResponsePayload::PathDiag(diag) = payload else {
        return Err("unexpected IPC response payload for path".to_string());
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&diag)
                .map_err(|e| format!("format path diagnostic JSON: {e}"))?
        );
    } else {
        print_path_diag(&diag);
    }
    Ok(())
}

fn print_path_diag(d: &PathDiagPayload) {
    let ips: Vec<String> = d.tailscale_ips.iter().map(|ip| clean_term(ip)).collect();
    let online = match d.online {
        Some(true) => "online",
        Some(false) => "offline",
        None => "unknown",
    };
    let home_derp = match (d.peer_derp_region, d.peer_derp_code.as_deref()) {
        (Some(id), Some(code)) => format!("{id} ({})", clean_term(code)),
        (Some(id), None) => id.to_string(),
        (None, Some(code)) => clean_term(code),
        (None, None) => "unknown".to_string(),
    };
    let derp_rtt = d
        .peer_derp_latency_ms
        .map(|ms| format!(" [{ms:.1}ms local netcheck]"))
        .unwrap_or_default();

    println!(
        "Peer:     {} (id={}, state={online}, ips=[{}])",
        clean_term(&d.dns_name),
        clean_term(&d.node_id),
        ips.join(", ")
    );
    println!("HomeDERP: {home_derp}{derp_rtt}");
    println!(
        "Policy:   {} (relay-cost={}‰ + {}ms hop, private-relay-addrs={}, session={})",
        clean_term(&d.path_policy),
        d.effective_relay_cost_permille,
        d.relay_hop_overhead_ms,
        d.allow_private_relay_addrs,
        if d.session_active {
            match d.active_duration_ms {
                Some(ms) => format!("active {ms}ms"),
                None => "active".to_string(),
            }
        } else {
            "idle".to_string()
        }
    );
    if let Some(underlay_line) =
        format_path_underlay_line(d.local_underlay_port, d.mtu_probe_payload_bytes)
    {
        println!("Underlay: {underlay_line}");
    }

    let selected_line = match d.selected_transport.as_str() {
        "direct" => format!(
            "direct {}",
            d.selected_endpoint
                .as_deref()
                .map(clean_term)
                .unwrap_or_else(|| "-".to_string())
        ),
        "peer-relay" => format!(
            "peer-relay via {} ({}, vni={})",
            d.selected_relay_server
                .as_deref()
                .map(clean_term)
                .unwrap_or_else(|| "?".to_string()),
            d.selected_endpoint
                .as_deref()
                .map(clean_term)
                .unwrap_or_else(|| "-".to_string()),
            d.selected_vni
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
        ),
        other => format!(
            "{} ({})",
            clean_term(other),
            d.selected_endpoint
                .as_deref()
                .map(clean_term)
                .unwrap_or_else(|| "fallback".to_string())
        ),
    };
    let score_tag = d
        .selected_score_ms
        .map(|s| format!(" [score={s}ms]"))
        .unwrap_or_default();
    println!("Selected: {selected_line}{score_tag}");
    if let Some(split_line) = format_relay_split_rtt_line(
        d.active_relay_first_hop_rtt_ms,
        d.active_relay_two_hop_rtt_ms,
    ) {
        println!("SplitRTT: {split_line}");
    }
    println!("Reason:   {}", clean_term(&d.decision_reason));

    println!();
    let rem_note = d
        .remembered_direct_score_ms
        .map(|s| format!(" (remembered_score={s}ms)"))
        .unwrap_or_default();
    println!(
        "Direct UDP Candidates ({}){rem_note}:",
        d.direct_candidates.len()
    );
    if d.direct_candidates.is_empty() {
        println!("  (none)");
    } else {
        for c in &d.direct_candidates {
            let mark = if c.is_best_trusted { "*" } else { " " };
            let rtt = match (c.ewma_rtt_ms, c.last_rtt_ms) {
                (Some(ewma), Some(last)) => format!("ewma={ewma}ms last={last}ms"),
                (Some(ewma), None) => format!("ewma={ewma}ms"),
                (None, Some(last)) => format!("last={last}ms"),
                (None, None) => "unprobed".to_string(),
            };
            let score = c
                .effective_score_ms
                .map(|s| format!("score={s}ms"))
                .unwrap_or_else(|| "score=-".to_string());
            let flags = format_direct_candidate_flags(
                c.is_best_trusted,
                c.is_degraded,
                c.mtu_verified,
                c.mtu_blackhole,
            );
            println!(
                " {mark} {:<30} {:<8} {rtt:<22} loss={:>3}% ({}/8) {score}{flags}",
                clean_term(&c.addr),
                clean_term(&c.source),
                c.loss_pct,
                c.sample_count
            );
        }
    }

    println!();
    println!(
        "Active 2-Hop Peer-Relay Slots ({}, wants_standby={}):",
        d.relay_slots.len(),
        d.wants_relay_standby
    );
    if d.relay_slots.is_empty() {
        println!("  (none active)");
    } else {
        for s in &d.relay_slots {
            let mark = if s.is_winner { "*" } else { " " };
            let addr = s
                .addr
                .as_deref()
                .or_else(|| s.candidate_addrs.first().map(String::as_str))
                .map(clean_term)
                .unwrap_or_else(|| "-".to_string());
            let rtt = s
                .ewma_rtt_ms
                .map(|ms| format!("2hop_ewma={ms}ms"))
                .unwrap_or_else(|| "2hop_ewma=-".to_string());
            let scores = match (s.two_hop_raw_score_ms, s.weighted_score_ms) {
                (Some(raw), Some(w)) => format!("raw={raw}ms weighted={w}ms"),
                _ => "score=-".to_string(),
            };
            let tag = if s.is_winner {
                " [WINNER]"
            } else if s.is_degraded {
                " [DEGRADED]"
            } else {
                ""
            };
            println!(
                " {mark} {:<16} vni={:<10} {:<12} {addr:<24} {rtt:<16} loss={:>3}% ({}/8) {scores}{tag}",
                clean_term(&s.server_name),
                s.vni,
                clean_term(&s.state),
                s.loss_pct,
                s.sample_count
            );
        }
    }

    if !d.candidate_relays.is_empty() {
        println!();
        println!(
            "Candidate Transit Relays Ranked for Peer ({}):",
            d.candidate_relays.len()
        );
        for c in &d.candidate_relays {
            let race = if c.in_initial_race {
                "[Top-2 Race]"
            } else {
                "            "
            };
            let reg = c
                .derp_region
                .map(|r| format!("derp={r}"))
                .unwrap_or_else(|| "derp=-".to_string());
            let hop1 = match c.first_hop_score_ms {
                Some(ms) => format!("1st_hop={ms}ms ({})", clean_term(&c.first_hop_source)),
                None => format!("1st_hop=- ({})", clean_term(&c.first_hop_source)),
            };
            println!(
                "  #{:<2} {race} {:<16} {reg:<9} {hop1:<34} status={}",
                c.rank,
                clean_term(&c.hostname),
                clean_term(&c.status)
            );
        }
    }
}

pub(crate) fn format_path_underlay_line(
    local_underlay_port: Option<u16>,
    mtu_probe_payload_bytes: Option<u16>,
) -> Option<String> {
    if local_underlay_port.is_none() && mtu_probe_payload_bytes.is_none() {
        return None;
    }
    let port_str = local_underlay_port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "unbound".to_string());
    let mtu_str = mtu_probe_payload_bytes
        .map(|b| format!("{b}B"))
        .unwrap_or_else(|| "-".to_string());
    Some(format!("local-port={port_str}, mtu-probe={mtu_str}"))
}

pub(crate) fn format_relay_split_rtt_line(
    first_hop_rtt_ms: Option<u64>,
    two_hop_rtt_ms: Option<u64>,
) -> Option<String> {
    match (first_hop_rtt_ms, two_hop_rtt_ms) {
        (Some(hop1), Some(hop2)) => {
            let hop2_delta = hop2.saturating_sub(hop1);
            Some(format!(
                "1st-hop={hop1}ms, 2-hop={hop2}ms, est-2nd-hop={hop2_delta}ms"
            ))
        }
        (Some(hop1), None) => Some(format!("1st-hop={hop1}ms, 2-hop=-")),
        (None, Some(hop2)) => Some(format!("1st-hop=-, 2-hop={hop2}ms")),
        (None, None) => None,
    }
}

pub(crate) fn format_direct_candidate_flags(
    is_best_trusted: bool,
    is_degraded: bool,
    mtu_verified: bool,
    mtu_blackhole: bool,
) -> &'static str {
    match (
        is_best_trusted,
        is_degraded,
        mtu_blackhole,
        mtu_verified && !mtu_blackhole,
    ) {
        (true, true, true, _) => " [TRUSTED, DEGRADED, MTU_BLACKHOLE]",
        (true, false, true, _) => " [TRUSTED, MTU_BLACKHOLE]",
        (true, true, false, true) => " [TRUSTED, DEGRADED, MTU_OK]",
        (true, true, false, false) => " [TRUSTED, DEGRADED]",
        (true, false, false, true) => " [TRUSTED, MTU_OK]",
        (true, false, false, false) => " [TRUSTED]",
        (false, true, true, _) => " [DEGRADED, MTU_BLACKHOLE]",
        (false, false, true, _) => " [MTU_BLACKHOLE]",
        (false, true, false, true) => " [DEGRADED, MTU_OK]",
        (false, true, false, false) => " [DEGRADED]",
        (false, false, false, true) => " [MTU_OK]",
        (false, false, false, false) => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_candidate_flags_render_mtu_blackhole_and_mtu_ok_states() {
        assert_eq!(
            format_direct_candidate_flags(true, false, true, false),
            " [TRUSTED, MTU_OK]"
        );
        assert_eq!(
            format_direct_candidate_flags(true, false, false, true),
            " [TRUSTED, MTU_BLACKHOLE]"
        );
        assert_eq!(
            format_direct_candidate_flags(true, true, false, true),
            " [TRUSTED, DEGRADED, MTU_BLACKHOLE]"
        );
        assert_eq!(
            format_direct_candidate_flags(false, false, false, true),
            " [MTU_BLACKHOLE]"
        );
        assert_eq!(
            format_direct_candidate_flags(false, false, true, false),
            " [MTU_OK]"
        );
        assert_eq!(
            format_direct_candidate_flags(true, false, true, true),
            " [TRUSTED, MTU_BLACKHOLE]",
            "mtu_blackhole must always take precedence over mtu_verified"
        );
    }

    #[test]
    fn path_underlay_and_split_rtt_lines_render_cleanly() {
        assert_eq!(format_path_underlay_line(None, None), None);
        assert_eq!(
            format_path_underlay_line(Some(41641), Some(1400)).as_deref(),
            Some("local-port=41641, mtu-probe=1400B")
        );
        assert_eq!(format_relay_split_rtt_line(None, None), None);
        assert_eq!(
            format_relay_split_rtt_line(Some(15), Some(55)).as_deref(),
            Some("1st-hop=15ms, 2-hop=55ms, est-2nd-hop=40ms")
        );
        assert_eq!(
            format_relay_split_rtt_line(Some(30), Some(20)).as_deref(),
            Some("1st-hop=30ms, 2-hop=20ms, est-2nd-hop=0ms")
        );
    }
}
