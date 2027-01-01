use super::*;
use crate::ipc::{RelayCostUpdate, RelayPortUpdate};

#[test]
fn parses_gate2_up_flags_both_equals_and_bare() {
    let args = CliArgs::try_parse_from([
        "keel",
        "up",
        "--login-server",
        "https://hs.example.com",
        "--hostname",
        "edge-node-1",
        "--advertise-tags=tag:vps",
        "--accept-routes=true",
        "--accept-dns=false",
        "--snat-subnet-routes=false",
        "--preferred-derp",
        "901",
        "--exit-node",
        "exit-node-1",
        "--exit-node-allow-lan-access",
        "--exit-node-allow-host-lan",
    ])
    .unwrap();

    match args.command {
        CliCommand::Up(up) => {
            assert_eq!(up.login_server.as_deref(), Some("https://hs.example.com"));
            assert_eq!(up.hostname.as_deref(), Some("edge-node-1"));
            assert_eq!(up.advertise_tags, Some(vec!["tag:vps".to_string()]));
            assert_eq!(up.accept_routes, Some(true));
            assert_eq!(up.accept_dns, Some(false));
            assert_eq!(up.snat_subnet_routes, Some(false));
            assert_eq!(up.preferred_derp.as_deref(), Some("901"));
            assert_eq!(up.exit_node.as_deref(), Some("exit-node-1"));
            assert_eq!(up.exit_node_allow_lan_access, Some(true));
            assert_eq!(up.exit_node_allow_host_lan, Some(true));
        }
        _ => panic!("expected Up subcommand"),
    }

    let clear_args = CliArgs::try_parse_from([
        "keel",
        "up",
        "--exit-node=none",
        "--exit-node-allow-lan-access=false",
        "--exit-node-allow-host-lan=false",
        "--force-reauth",
    ])
    .unwrap();
    match clear_args.command {
        CliCommand::Up(up) => {
            assert_eq!(up.exit_node.as_deref(), Some("none"));
            assert_eq!(up.exit_node_allow_lan_access, Some(false));
            assert_eq!(up.exit_node_allow_host_lan, Some(false));
            assert_eq!(up.force_reauth, Some(true));
        }
        _ => panic!("expected Up subcommand"),
    }

    let explicit_false = CliArgs::try_parse_from(["keel", "up", "--force-reauth=false"]).unwrap();
    match explicit_false.command {
        CliCommand::Up(up) => assert_eq!(up.force_reauth, Some(false)),
        _ => panic!("expected Up subcommand"),
    }

    let explicit_space_false =
        CliArgs::try_parse_from(["keel", "up", "--force-reauth", "false"]).unwrap();
    match explicit_space_false.command {
        CliCommand::Up(up) => assert_eq!(up.force_reauth, Some(false)),
        _ => panic!("expected Up subcommand"),
    }

    assert_eq!(
        CliArgs::try_parse_from(["keel", "up", "--force-reauth=maybe"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );
}

#[test]
fn parses_cleanup_net_default_and_explicit_tun() {
    let default_args = CliArgs::try_parse_from(["keel", "cleanup-net"]).unwrap();
    match default_args.command {
        CliCommand::CleanupNet {
            tun,
            state_dir,
            force,
        } => {
            assert_eq!(tun, DEFAULT_TUN_NAME);
            assert_eq!(state_dir, PathBuf::from(DEFAULT_STATE_DIR));
            assert!(!force);
        }
        _ => panic!("expected CleanupNet subcommand"),
    }

    let explicit = CliArgs::try_parse_from([
        "keel",
        "cleanup-net",
        "--tun",
        "tailscale0",
        "--state-dir",
        "/var/lib/custom-keel",
        "--force",
    ])
    .unwrap();
    match explicit.command {
        CliCommand::CleanupNet {
            tun,
            state_dir,
            force,
        } => {
            assert_eq!(tun, "tailscale0");
            assert_eq!(state_dir, PathBuf::from("/var/lib/custom-keel"));
            assert!(force);
        }
        _ => panic!("expected CleanupNet subcommand"),
    }
}

#[tokio::test]
async fn run_cli_cleanup_net_help_returns_ok() {
    let err = CliArgs::try_parse_from(["keel", "cleanup-net", "--help"]).unwrap_err();
    assert_eq!(err.kind(), CliErrorKind::DisplayHelp);
    assert!(err.to_string().contains("cleanup-net"));
    run_cli(vec!["keel".into(), "cleanup-net".into(), "--help".into()])
        .await
        .expect("--help must return Ok(()) so exit code is 0");
}

#[test]
fn parses_global_socket_before_and_after_subcommand_and_edge_cases() {
    let before =
        CliArgs::try_parse_from(["keel", "--socket", "/tmp/a.sock", "status", "--json"]).unwrap();
    assert_eq!(before.socket, PathBuf::from("/tmp/a.sock"));
    assert!(matches!(before.command, CliCommand::Status { json: true }));

    let after = CliArgs::try_parse_from(["keel", "status", "--socket=/tmp/b.sock"]).unwrap();
    assert_eq!(after.socket, PathBuf::from("/tmp/b.sock"));
    assert!(matches!(after.command, CliCommand::Status { json: false }));

    let bare_then_val = CliArgs::try_parse_from([
        "keel",
        "up",
        "--accept-routes",
        "--accept-dns",
        "false",
        "--advertise-routes=10.0.0.0/8,192.168.1.0/24",
        "--exit-node=",
    ])
    .unwrap();
    match bare_then_val.command {
        CliCommand::Up(up) => {
            assert_eq!(up.accept_routes, Some(true));
            assert_eq!(up.accept_dns, Some(false));
            assert_eq!(
                up.advertise_routes,
                Some(vec!["10.0.0.0/8".into(), "192.168.1.0/24".into()])
            );
            assert_eq!(up.exit_node.as_deref(), Some(""));
        }
        _ => panic!("expected Up"),
    }

    let ping_short =
        CliArgs::try_parse_from(["keel", "ping", "-c7", "--timeout=5", "--", "peer1"]).unwrap();
    match ping_short.command {
        CliCommand::Ping {
            target,
            count,
            timeout,
            direct_only,
        } => {
            assert_eq!(target, "peer1");
            assert_eq!(count, 7);
            assert_eq!(timeout, 5);
            assert!(!direct_only);
        }
        _ => panic!("expected Ping"),
    }

    let ver = CliArgs::try_parse_from(["keel", "--version"]).unwrap_err();
    assert_eq!(ver.kind(), CliErrorKind::DisplayVersion);
    assert!(ver.to_string().contains(env!("CARGO_PKG_VERSION")));

    assert_eq!(
        CliArgs::try_parse_from(["keel", "up", "--accept-routes", "maybe"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );
    assert_eq!(
        CliArgs::try_parse_from(["keel", "unknown"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );

    let top_help = CliArgs::try_parse_from(["keel", "help"]).unwrap_err();
    assert_eq!(top_help.kind(), CliErrorKind::DisplayHelp);
    assert!(top_help.to_string().contains("Usage: keel"));

    let up_help = CliArgs::try_parse_from(["keel", "help", "up"]).unwrap_err();
    assert_eq!(up_help.kind(), CliErrorKind::DisplayHelp);
    assert!(up_help.to_string().contains("--advertise-routes"));
    assert!(up_help.to_string().contains("--force-reauth"));

    let repeated = CliArgs::try_parse_from([
        "keel",
        "up",
        "--advertise-tags",
        "tag:edge",
        "--advertise-tags=tag:router",
        "--advertise-routes",
        "10.1.0.0/16",
        "--advertise-routes",
        "10.2.0.0/16",
        "--",
    ])
    .unwrap();
    let CliCommand::Up(up) = repeated.command else {
        panic!("expected up");
    };
    assert_eq!(
        up.advertise_tags.as_deref(),
        Some(&["tag:edge".to_string(), "tag:router".to_string()][..])
    );
    assert_eq!(
        up.advertise_routes.as_deref(),
        Some(&["10.1.0.0/16".to_string(), "10.2.0.0/16".to_string()][..])
    );
}

#[tokio::test]
async fn run_cli_cleanup_net_refuses_when_daemon_active() {
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
        % 1_000_000;
    // Keep the socket parent short: Linux sun_path is 108 bytes, and the atomic-staging
    // helper reserves extra suffix room below the CI checkout path.
    let sock_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("tc{}_{}", std::process::id(), uniq % 10_000));
    drop(std::fs::remove_dir_all(&sock_dir));
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(
        &sock_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let sock_path = sock_dir.join("kc.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
    });

    let err = run_cli(vec![
        "keel".into(),
        "--socket".into(),
        sock_path.to_string_lossy().into_owned(),
        "cleanup-net".into(),
        "--tun".into(),
        "keel0".into(),
    ])
    .await
    .unwrap_err();
    assert!(err.contains("while keelscaled is active"), "got: {err}");
    server.await.unwrap();
    drop(std::fs::remove_file(&sock_path));
    drop(std::fs::remove_dir_all(&sock_dir));
}

#[test]
fn parses_set_ip_whois_and_debug_drops_flags() {
    let set_args = CliArgs::try_parse_from([
        "keel",
        "set",
        "--hostname=router-1",
        "--advertise-tags=none",
        "--advertise-routes=none",
        "--accept-dns=true",
        "--shields-up",
        "--exit-node=none",
        "--preferred-derp=auto",
    ])
    .unwrap();
    let CliCommand::Set(set) = set_args.command else {
        panic!("expected Set");
    };
    assert_eq!(set.hostname.as_deref(), Some("router-1"));
    assert_eq!(set.advertise_tags, Some(vec!["none".to_string()]));
    assert_eq!(set.advertise_routes, Some(vec!["none".to_string()]));
    assert_eq!(set.accept_dns, Some(true));
    assert_eq!(set.shields_up, Some(true));
    assert_eq!(set.exit_node.as_deref(), Some("none"));
    assert_eq!(set.preferred_derp.as_deref(), Some("auto"));

    // `keel set` without options must fail cleanly; `keel set --help` prints help.
    assert_eq!(
        CliArgs::try_parse_from(["keel", "set"]).unwrap_err().kind(),
        CliErrorKind::InvalidArgs
    );
    let set_help = CliArgs::try_parse_from(["keel", "set", "--help"]).unwrap_err();
    assert_eq!(set_help.kind(), CliErrorKind::DisplayHelp);
    assert!(set_help.to_string().contains("--shields-up"));

    let ip_args = CliArgs::try_parse_from(["keel", "ip", "-4", "-1", "--json", "alpha"]).unwrap();
    assert!(matches!(
        ip_args.command,
        CliCommand::Ip {
            ipv4: true,
            ipv6: false,
            one: true,
            json: true,
            peer: Some(ref p),
        } if p == "alpha"
    ));
    let ip_v6 = CliArgs::try_parse_from(["keel", "ip", "-6"]).unwrap();
    assert!(matches!(
        ip_v6.command,
        CliCommand::Ip {
            ipv4: false,
            ipv6: true,
            one: false,
            json: false,
            peer: None,
        }
    ));
    assert_eq!(
        CliArgs::try_parse_from(["keel", "ip", "-4", "-6"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );

    let whois_args =
        CliArgs::try_parse_from(["keel", "whois", "--json", "100.64.0.2:443"]).unwrap();
    assert!(matches!(
        whois_args.command,
        CliCommand::WhoIs {
            ref target,
            json: true,
        } if target == "100.64.0.2:443"
    ));
    assert_eq!(
        CliArgs::try_parse_from(["keel", "whois"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );

    let drops_args =
        CliArgs::try_parse_from(["keel", "debug", "drops", "--json", "--clear"]).unwrap();
    assert!(matches!(
        drops_args.command,
        CliCommand::DebugDrops {
            json: true,
            clear: true,
        }
    ));
    let debug_help = CliArgs::try_parse_from(["keel", "help", "debug", "drops"]).unwrap_err();
    assert_eq!(debug_help.kind(), CliErrorKind::DisplayHelp);
    assert!(debug_help.to_string().contains("--clear"));
    assert_eq!(
        CliArgs::try_parse_from(["keel", "debug", "unknown"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );
}

#[tokio::test]
async fn run_cli_executes_set_ip_whois_and_debug_drops_over_socket() {
    use crate::ipc::{
        AclDropEntryPayload, StatusNodePayload, StatusPayload, WhoIsCapPayload, WhoIsUserPayload,
    };
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
        % 1_000_000;
    let sock_path =
        std::env::temp_dir().join(format!("kc-new-{}-{}.sock", std::process::id(), uniq));
    drop(std::fs::remove_file(&sock_path));
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut lines = tokio::io::BufReader::new(reader);
            let mut line = String::new();
            lines.read_line(&mut line).await.unwrap();
            let req: IpcRequest = serde_json::from_str(&line).unwrap();
            let payload = match req {
                IpcRequest::Set(p) => {
                    assert_eq!(p.shields_up, Some(true));
                    assert_eq!(p.advertise_tags, Some(vec!["none".to_string()]));
                    ResponsePayload::Status(Box::new(StatusPayload {
                        backend_state: "Running".into(),
                        control_url: "https://hs.example.com".into(),
                        tun_name: "keel0".into(),
                        tun_mtu: 1280,
                        self_node: Some(StatusNodePayload {
                            id: "n1".into(),
                            dns_name: "self.e2e.test".into(),
                            tailscale_ips: vec!["100.64.0.1".into(), "fd7a:115c:a1e0::1".into()],
                            online: Some(true),
                            cur_addr: None,
                            relay: None,
                            peer_relay: None,
                            peer_relay_name: None,
                            path_rtt_ms: None,
                            path_loss_pct: None,
                            allowed_routes: vec![],
                            is_exit_node: false,
                            expired: false,
                        }),
                        peers: vec![],
                        magic_dns_suffix: Some("e2e.test".into()),
                        preferred_derp: None,
                        reflexive_addrs: vec![],
                        acl_drops: 0,
                        health: vec![],
                        accept_routes: false,
                        accept_dns: true,
                        snat_subnet_routes: true,
                        advertise_routes: vec![],
                        advertise_exit_node: false,
                        exit_node: None,
                        active_exit_node_id: None,
                        exit_node_allow_lan_access: false,
                        exit_node_allow_host_lan: false,
                        relay_server_port: None,
                        relay_server_ports: vec![],
                        path_policy: "auto".into(),
                        relay_cost_permille: None,
                        allow_private_relay_addrs: false,
                        port_hop_interval_secs: 0,
                        udp_fec: "off".into(),
                        route_policy: None,
                    }))
                }
                IpcRequest::Status => ResponsePayload::Status(Box::new(StatusPayload {
                    backend_state: "Running".into(),
                    control_url: "https://hs.example.com".into(),
                    tun_name: "keel0".into(),
                    tun_mtu: 1280,
                    self_node: Some(StatusNodePayload {
                        id: "n1".into(),
                        dns_name: "self.e2e.test".into(),
                        tailscale_ips: vec!["100.64.0.1".into(), "fd7a:115c:a1e0::1".into()],
                        online: Some(true),
                        cur_addr: None,
                        relay: None,
                        peer_relay: None,
                        peer_relay_name: None,
                        path_rtt_ms: None,
                        path_loss_pct: None,
                        allowed_routes: vec![],
                        is_exit_node: false,
                        expired: false,
                    }),
                    peers: vec![StatusNodePayload {
                        id: "n2".into(),
                        dns_name: "beta.e2e.test".into(),
                        tailscale_ips: vec!["100.64.0.2".into(), "fd7a:115c:a1e0::2".into()],
                        online: Some(true),
                        cur_addr: None,
                        relay: Some("sin".into()),
                        peer_relay: None,
                        peer_relay_name: None,
                        path_rtt_ms: None,
                        path_loss_pct: None,
                        allowed_routes: vec![],
                        is_exit_node: false,
                        expired: false,
                    }],
                    magic_dns_suffix: Some("e2e.test".into()),
                    preferred_derp: None,
                    reflexive_addrs: vec![],
                    acl_drops: 0,
                    health: vec![],
                    accept_routes: false,
                    accept_dns: true,
                    snat_subnet_routes: true,
                    advertise_routes: vec![],
                    advertise_exit_node: false,
                    exit_node: None,
                    active_exit_node_id: None,
                    exit_node_allow_lan_access: false,
                    exit_node_allow_host_lan: false,
                    relay_server_port: None,
                    relay_server_ports: vec![],
                    path_policy: "auto".into(),
                    relay_cost_permille: None,
                    allow_private_relay_addrs: false,
                    port_hop_interval_secs: 0,
                    udp_fec: "off".into(),
                    route_policy: None,
                })),
                IpcRequest::WhoIs { target } => {
                    assert_eq!(target, "100.64.0.2");
                    ResponsePayload::WhoIs(WhoIsPayload {
                        node_id: "n2".into(),
                        name: "beta.e2e.test".into(),
                        tailscale_ips: vec!["100.64.0.2".into()],
                        tags: vec![],
                        is_self: false,
                        user_profile: Some(WhoIsUserPayload {
                            id: 42,
                            login_name: "alice@example.com".into(),
                            display_name: None,
                            groups: vec!["group:eng".into()],
                        }),
                        capabilities: vec![WhoIsCapPayload {
                            name: "can-funnel".into(),
                            values: vec!["false".into()],
                        }],
                        cap_map: vec![],
                    })
                }
                IpcRequest::AclDrops { clear } => {
                    assert!(clear);
                    ResponsePayload::AclDrops(AclDropsPayload {
                        total_drops: 1,
                        retained: 1,
                        capacity: 64,
                        cleared: true,
                        entries: vec![AclDropEntryPayload {
                            seq: 1,
                            timestamp_ms: 1_700_000_000_000,
                            peer_id: 2,
                            src: "100.64.0.2:40000".into(),
                            dst: "100.64.0.1:80".into(),
                            ip_proto: 6,
                            shields_up: false,
                        }],
                    })
                }
                other => panic!("unexpected request: {other:?}"),
            };
            let resp = serde_json::to_string(&IpcResponse::Ok(Box::new(payload))).unwrap();
            writer.write_all(resp.as_bytes()).await.unwrap();
            writer.write_all(b"\n").await.unwrap();
            writer.flush().await.unwrap();
        }
    });

    let sock = sock_path.to_string_lossy().into_owned();
    run_cli(vec![
        "keel".into(),
        "--socket".into(),
        sock.clone(),
        "set".into(),
        "--shields-up".into(),
        "--advertise-tags=none".into(),
    ])
    .await
    .unwrap();
    run_cli(vec![
        "keel".into(),
        "--socket".into(),
        sock.clone(),
        "ip".into(),
        "-4".into(),
        "-1".into(),
        "--json".into(),
        "beta".into(),
    ])
    .await
    .unwrap();
    run_cli(vec![
        "keel".into(),
        "--socket".into(),
        sock.clone(),
        "whois".into(),
        "--json".into(),
        "100.64.0.2".into(),
    ])
    .await
    .unwrap();
    run_cli(vec![
        "keel".into(),
        "--socket".into(),
        sock,
        "debug".into(),
        "drops".into(),
        "--json".into(),
        "--clear".into(),
    ])
    .await
    .unwrap();

    server.await.unwrap();
    drop(std::fs::remove_file(&sock_path));
}

#[test]
fn parses_relay_smart_path_and_auto_exit_flags_on_up_and_set() {
    let up = CliArgs::try_parse_from([
        "keel",
        "up",
        "--relay-server-port=40000",
        "--relay-server-static-endpoints=198.51.100.10:40000,[2001:db8::10]:40000",
        "--allow-private-relay-addrs",
        "--path-policy=relay-preferred",
        "--relay-cost=900",
        "--exit-node=auto",
    ])
    .unwrap();
    match up.command {
        CliCommand::Up(args) => {
            assert_eq!(args.relay_server_port.as_deref(), Some("40000"));
            assert_eq!(
                args.relay_server_static_endpoints,
                Some(vec![
                    "198.51.100.10:40000".to_string(),
                    "[2001:db8::10]:40000".to_string()
                ])
            );
            assert_eq!(args.allow_private_relay_addrs, Some(true));
            assert_eq!(args.path_policy.as_deref(), Some("relay-preferred"));
            assert_eq!(args.relay_cost.as_deref(), Some("900"));
            assert_eq!(args.exit_node.as_deref(), Some("auto"));
        }
        _ => panic!("expected Up subcommand"),
    }

    let set = CliArgs::try_parse_from([
        "keel",
        "set",
        "--relay-server-port",
        "none",
        "--relay-server-static-endpoints=none",
        "--allow-private-relay-addrs=false",
        "--path-policy",
        "relay-only",
        "--relay-cost",
        "auto",
        "--exit-node",
        "auto",
    ])
    .unwrap();
    match set.command {
        CliCommand::Set(args) => {
            assert_eq!(args.relay_server_port.as_deref(), Some("none"));
            assert_eq!(
                args.relay_server_static_endpoints,
                Some(vec!["none".to_string()])
            );
            assert_eq!(args.allow_private_relay_addrs, Some(false));
            assert_eq!(args.path_policy.as_deref(), Some("relay-only"));
            assert_eq!(args.relay_cost.as_deref(), Some("auto"));
            assert_eq!(args.exit_node.as_deref(), Some("auto"));
            assert_eq!(
                parse_relay_port_cli(args.relay_server_port.as_deref()).unwrap(),
                RelayPortUpdate::Disable
            );
            assert_eq!(
                parse_relay_cost_cli(args.relay_cost.as_deref()).unwrap(),
                RelayCostUpdate::Auto
            );
        }
        _ => panic!("expected Set subcommand"),
    }
}

#[test]
fn parse_path_subcommand_flags_and_help() {
    let basic = CliArgs::try_parse_from(["keel", "path", "peer-sg"]).unwrap();
    match basic.command {
        CliCommand::Path {
            target,
            probe,
            json,
        } => {
            assert_eq!(target, "peer-sg");
            assert!(!probe);
            assert!(!json);
        }
        _ => panic!("expected Path subcommand"),
    }

    let full =
        CliArgs::try_parse_from(["keel", "path", "--probe", "--json", "100.64.0.9"]).unwrap();
    match full.command {
        CliCommand::Path {
            target,
            probe,
            json,
        } => {
            assert_eq!(target, "100.64.0.9");
            assert!(probe);
            assert!(json);
        }
        _ => panic!("expected Path subcommand"),
    }

    let help_err = CliArgs::try_parse_from(["keel", "help", "path"]).unwrap_err();
    assert_eq!(help_err.kind(), CliErrorKind::DisplayHelp);
    assert!(help_err.to_string().contains("Usage: keel path"));

    let missing_err = CliArgs::try_parse_from(["keel", "path", "--json"]).unwrap_err();
    assert_eq!(missing_err.kind(), CliErrorKind::InvalidArgs);
}

#[cfg(unix)]
#[test]
fn post_35f8b10_cleanup_state_dir_lock_refuses_while_daemon_holds_lock() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "keel-post35f8b10-lock-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Absent state dir returns Ok(None) without creating it.
    let missing = dir.join("missing");
    assert!(
        crate::state::try_lock_existing_state_dir(&missing)
            .unwrap()
            .is_none()
    );
    assert!(!missing.exists());

    // Existing state dir with absent lock file creates & holds `.keelscaled.lock` exclusively
    // so a concurrent `keelscaled` startup cannot race `cleanup-net` (`post-d1d7da5`).
    crate::state::validate_existing_or_absent_state_dir(&dir).unwrap();
    let probe = crate::state::try_lock_existing_state_dir(&dir)
        .unwrap()
        .expect("existing state dir must acquire exclusive flock");
    assert!(dir.join(".keelscaled.lock").exists());
    assert!(crate::state::acquire_state_dir_lock(&dir).is_err());
    drop(probe);

    // While daemon holds exclusive flock, `try_lock_existing_state_dir` refuses fail-closed.
    let guard = crate::state::acquire_state_dir_lock(&dir).unwrap();
    let err = crate::state::try_lock_existing_state_dir(&dir)
        .err()
        .expect("locked state dir must refuse cleanup-net");
    assert!(err.contains("locked by keelscaled"), "got: {err}");
    drop(guard);

    // After release, acquiring the probe lock succeeds.
    assert!(
        crate::state::try_lock_existing_state_dir(&dir)
            .unwrap()
            .is_some()
    );
    drop(std::fs::remove_dir_all(&dir));
}

#[cfg(unix)]
#[test]
fn post_44e71b3_try_lock_existing_state_dir_rejects_fifo_without_blocking() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "keel-state-fifo-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let fifo = dir.join(".keelscaled.lock");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path in our private temp dir.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    let err = crate::state::try_lock_existing_state_dir(&dir)
        .err()
        .expect("FIFO lock file must be rejected without blocking");
    assert!(err.contains("non-regular"), "got: {err}");
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn v098_parses_debug_metrics_and_help_and_rejects_extra_args() {
    let parsed =
        CliArgs::try_parse_from(["keel", "--socket", "/tmp/k.sock", "debug", "metrics"]).unwrap();
    assert_eq!(parsed.socket, PathBuf::from("/tmp/k.sock"));
    assert!(matches!(parsed.command, CliCommand::DebugMetrics));

    let help = CliArgs::try_parse_from(["keel", "debug", "metrics", "--help"]).unwrap_err();
    assert_eq!(help.kind(), CliErrorKind::DisplayHelp);
    assert!(help.to_string().contains("Prometheus"));

    let help_topic = CliArgs::try_parse_from(["keel", "help", "debug", "metrics"]).unwrap_err();
    assert_eq!(help_topic.kind(), CliErrorKind::DisplayHelp);
    assert!(help_topic.to_string().contains("debug metrics"));

    let bad = CliArgs::try_parse_from(["keel", "debug", "metrics", "--json"]).unwrap_err();
    assert_eq!(bad.kind(), CliErrorKind::InvalidArgs);

    let raw_prom = "# HELP keelscaled_up 1\r\n\x1b[31m# TYPE keelscaled_up gauge\nkeelscaled_up\u{202e} 1\n";
    let sanitized = super::clean_term_multiline(raw_prom);
    assert_eq!(
        sanitized,
        "# HELP keelscaled_up 1\n[31m# TYPE keelscaled_up gauge\nkeelscaled_up 1\n"
    );
    assert_eq!(sanitized.lines().count(), 3);
}

#[cfg(unix)]
#[tokio::test]
async fn v098_run_debug_metrics_round_trips_over_unix_socket() {
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let dir = std::env::temp_dir().join(format!(
        "keel-cli-metrics-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = dir.join("keelscaled.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = stream.into_split();
        let mut line = String::new();
        BufReader::new(rd).read_line(&mut line).await.unwrap();
        let req: IpcRequest = serde_json::from_str(line.trim()).unwrap();
        assert!(matches!(req, IpcRequest::Metrics));
        let resp = IpcResponse::Ok(Box::new(ResponsePayload::Metrics {
            text: "# HELP keelscaled_up 1\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n"
                .to_string(),
        }));
        let mut encoded = serde_json::to_vec(&resp).unwrap();
        encoded.push(b'\n');
        wr.write_all(&encoded).await.unwrap();
    });

    super::run_debug_metrics(&sock_path).await.unwrap();
    srv.await.unwrap();
    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn v0910_cli_parse_ping_direct_only_and_ipc_serde_default() {
    use crate::ipc::PingPayload;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let direct_args = CliArgs::try_parse_from(["keel", "ping", "--direct-only", "peer-a"]).unwrap();
    match direct_args.command {
        CliCommand::Ping {
            target,
            count,
            timeout,
            direct_only,
        } => {
            assert_eq!(target, "peer-a");
            assert_eq!(count, 4);
            assert_eq!(timeout, 3);
            assert!(direct_only);
        }
        _ => panic!("expected Ping subcommand"),
    }

    let default_args = CliArgs::try_parse_from(["keel", "ping", "peer-a"]).unwrap();
    match default_args.command {
        CliCommand::Ping {
            target,
            count,
            timeout,
            direct_only,
        } => {
            assert_eq!(target, "peer-a");
            assert_eq!(count, 4);
            assert_eq!(timeout, 3);
            assert!(!direct_only);
        }
        _ => panic!("expected Ping subcommand"),
    }

    let explicit_false = CliArgs::try_parse_from([
        "keel",
        "ping",
        "--direct-only=false",
        "-c",
        "2",
        "--timeout",
        "5",
        "peer-a",
    ])
    .unwrap();
    match explicit_false.command {
        CliCommand::Ping {
            target,
            count,
            timeout,
            direct_only,
        } => {
            assert_eq!(target, "peer-a");
            assert_eq!(count, 2);
            assert_eq!(timeout, 5);
            assert!(!direct_only);
        }
        _ => panic!("expected Ping subcommand"),
    }

    let help = CliArgs::try_parse_from(["keel", "ping", "--help"]).unwrap_err();
    assert_eq!(help.kind(), CliErrorKind::DisplayHelp);
    assert!(help.to_string().contains("--direct-only"));

    let top_help = CliArgs::try_parse_from(["keel", "--help"]).unwrap_err();
    assert_eq!(top_help.kind(), CliErrorKind::DisplayHelp);
    assert!(
        top_help
            .to_string()
            .contains("direct UDP or 2-hop PeerRelay")
    );

    // Legacy IPC JSON omitting `direct_only` must deserialize with `direct_only == false`.
    let legacy_json = r#"{"PingOnce":{"target":"peer-a","timeout_ms":3000}}"#;
    let parsed_legacy: IpcRequest = serde_json::from_str(legacy_json).unwrap();
    match parsed_legacy {
        IpcRequest::PingOnce {
            target,
            timeout_ms,
            direct_only,
        } => {
            assert_eq!(target, "peer-a");
            assert_eq!(timeout_ms, 3000);
            assert!(!direct_only);
        }
        other => panic!("expected PingOnce, got {other:?}"),
    }

    // Round-trip `direct_only = true` over Unix socket via `run_cli`.
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sock_path = std::env::temp_dir().join(format!("kc-ping-{}-{uniq}.sock", std::process::id()));
    drop(std::fs::remove_file(&sock_path));
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = stream.into_split();
        let mut line = String::new();
        BufReader::new(rd).read_line(&mut line).await.unwrap();
        let req: IpcRequest = serde_json::from_str(line.trim()).unwrap();
        assert!(matches!(
            req,
            IpcRequest::PingOnce {
                ref target,
                timeout_ms: 4000,
                direct_only: true,
            } if target == "peer-a"
        ));
        let resp = IpcResponse::Ok(Box::new(ResponsePayload::PingOnce(PingPayload {
            target_ip: "100.64.0.2".into(),
            target_name: "peer-a.e2e.test".into(),
            direct: Some("198.51.100.20:41641".into()),
            relay: None,
            peer_relay: None,
            rtt_ms: 12.5,
            method: "disco".into(),
        })));
        let mut encoded = serde_json::to_vec(&resp).unwrap();
        encoded.push(b'\n');
        wr.write_all(&encoded).await.unwrap();
    });

    run_cli(vec![
        "keel".into(),
        "--socket".into(),
        sock_path.to_string_lossy().into_owned(),
        "ping".into(),
        "--direct-only".into(),
        "-c".into(),
        "1".into(),
        "--timeout".into(),
        "4".into(),
        "peer-a".into(),
    ])
    .await
    .unwrap();
    srv.await.unwrap();
    drop(std::fs::remove_file(&sock_path));
}

#[test]
fn print_status_formats_peer_relay_hub_name_with_raw_vni_and_legacy_fallback() {
    use crate::ipc::{StatusNodePayload, StatusPayload};

    let status = StatusPayload {
        backend_state: "Running".into(),
        control_url: "https://hs.example.com".into(),
        tun_name: "keel0".into(),
        tun_mtu: 1280,
        self_node: None,
        peers: vec![
            StatusNodePayload {
                id: "n2".into(),
                dns_name: "named-peer.e2e.test".into(),
                tailscale_ips: vec!["100.64.0.2".into()],
                online: Some(true),
                cur_addr: None,
                relay: None,
                peer_relay: Some("198.51.100.10:40000:vni:77".into()),
                peer_relay_name: Some("hub-tw".into()),
                path_rtt_ms: Some(48),
                path_loss_pct: Some(0),
                allowed_routes: vec![],
                is_exit_node: false,
                expired: false,
            },
            StatusNodePayload {
                id: "n3".into(),
                dns_name: "legacy-peer.e2e.test".into(),
                tailscale_ips: vec!["100.64.0.3".into()],
                online: Some(true),
                cur_addr: None,
                relay: None,
                peer_relay: Some("198.51.100.10:40000:vni:77".into()),
                peer_relay_name: None,
                path_rtt_ms: Some(48),
                path_loss_pct: Some(0),
                allowed_routes: vec![],
                is_exit_node: false,
                expired: false,
            },
        ],
        magic_dns_suffix: Some("e2e.test".into()),
        preferred_derp: None,
        reflexive_addrs: vec![],
        acl_drops: 0,
        health: vec![],
        accept_routes: false,
        accept_dns: true,
        snat_subnet_routes: true,
        advertise_routes: vec![],
        advertise_exit_node: false,
        exit_node: None,
        active_exit_node_id: None,
        exit_node_allow_lan_access: false,
        exit_node_allow_host_lan: false,
        relay_server_port: None,
        relay_server_ports: vec![],
        path_policy: "auto".into(),
        relay_cost_permille: None,
        allow_private_relay_addrs: false,
        port_hop_interval_secs: 0,
        udp_fec: "off".into(),
        route_policy: None,
    };

    let rendered = super::format_status_table(&status);
    let named_line = rendered
        .lines()
        .find(|l| l.contains("named-peer.e2e.test"))
        .expect("named peer line");
    assert!(
        named_line.ends_with("peer-relay hub-tw (198.51.100.10:40000:vni:77) (48ms, 0% loss)"),
        "unexpected named peer status line: {named_line}"
    );

    let legacy_line = rendered
        .lines()
        .find(|l| l.contains("legacy-peer.e2e.test"))
        .expect("legacy peer line");
    assert!(
        legacy_line.ends_with("peer-relay 198.51.100.10:40000:vni:77 (48ms, 0% loss)"),
        "unexpected legacy peer status line: {legacy_line}"
    );

    // Legacy IPC JSON omitting `peer_relay_name` deserializes cleanly with `peer_relay_name == None`,
    // and serializing `None` omits `"peer_relay_name"` from the wire JSON.
    let legacy_node_json = r#"{
        "id": "n9",
        "dns_name": "old.e2e.test",
        "tailscale_ips": ["100.64.0.9"],
        "online": true,
        "cur_addr": null,
        "relay": null,
        "peer_relay": "198.51.100.10:40000:vni:77",
        "path_rtt_ms": 48,
        "path_loss_pct": 0,
        "allowed_routes": [],
        "is_exit_node": false,
        "expired": false
    }"#;
    let decoded: StatusNodePayload = serde_json::from_str(legacy_node_json).unwrap();
    assert_eq!(
        decoded.peer_relay.as_deref(),
        Some("198.51.100.10:40000:vni:77")
    );
    assert_eq!(decoded.peer_relay_name, None);
    let reencoded = serde_json::to_string(&decoded).unwrap();
    assert!(!reencoded.contains("peer_relay_name"));
}

#[test]
fn parse_relay_ports_spec_validates_lists_ranges_dedup_and_cap() {
    assert_eq!(
        ts_magicsock::parse_relay_ports_spec("443,8443,40000-40002").unwrap(),
        vec![443, 8443, 40000, 40001, 40002]
    );
    assert_eq!(
        ts_magicsock::parse_relay_ports_spec(" 443 , 8443 , 443 , 40000-40001 , 40000 ").unwrap(),
        vec![443, 8443, 40000, 40001]
    );
    assert_eq!(
        ts_magicsock::parse_relay_ports_spec("none").unwrap(),
        Vec::<u16>::new()
    );
    assert_eq!(
        ts_magicsock::parse_relay_ports_spec("0").unwrap(),
        Vec::<u16>::new()
    );

    // Reject reversed ranges, `0` inside multi-port specs, empty tokens, and > 8 ports.
    assert!(ts_magicsock::parse_relay_ports_spec("40005-40000").is_err());
    assert!(ts_magicsock::parse_relay_ports_spec("443,0").is_err());
    assert!(ts_magicsock::parse_relay_ports_spec("40000-40008").is_err());
    assert!(ts_magicsock::parse_relay_ports_spec("").is_err());
    assert!(ts_magicsock::parse_relay_ports_spec("443,").is_err());

    // CLI `--relay-server-ports` alias on `up` and `set`.
    let up = CliArgs::try_parse_from(["keel", "up", "--relay-server-ports=443,8443,40000-40001"])
        .unwrap();
    match up.command {
        CliCommand::Up(args) => {
            assert_eq!(
                args.relay_server_port.as_deref(),
                Some("443,8443,40000-40001")
            );
        }
        _ => panic!("expected Up subcommand"),
    }
    let set = CliArgs::try_parse_from(["keel", "set", "--relay-server-ports", "none"]).unwrap();
    match set.command {
        CliCommand::Set(args) => {
            assert_eq!(args.relay_server_port.as_deref(), Some("none"));
        }
        _ => panic!("expected Set subcommand"),
    }

    // Legacy state/IPC JSON with only `relay_server_port` normalizes `relay_server_ports`.
    let legacy_prefs: crate::state::PersistedPrefs =
        serde_json::from_str(r#"{"relay_server_port":40000}"#).unwrap();
    assert_eq!(legacy_prefs.relay_server_port, Some(40000));
    assert_eq!(legacy_prefs.relay_server_ports, vec![40000]);

    let legacy_set: crate::ipc::SetParams =
        serde_json::from_str(r#"{"relay_server_port":{"Port":40000}}"#).unwrap();
    assert_eq!(legacy_set.relay_server_ports, vec![40000]);

    let multi_prefs: crate::state::PersistedPrefs =
        serde_json::from_str(r#"{"relay_server_ports":[443,8443,40000]}"#).unwrap();
    assert_eq!(multi_prefs.relay_server_port, Some(443));
    assert_eq!(multi_prefs.relay_server_ports, vec![443, 8443, 40000]);

    let parsed_multi =
        super::parse_relay_ports_cli(Some("443,8443,40000-40001")).unwrap();
    assert_eq!(
        parsed_multi,
        (RelayPortUpdate::Port(443), vec![443, 8443, 40000, 40001])
    );
}

#[test]
fn cli_parses_port_hop_interval_and_debug_port_hop() {
    // `keel up --port-hop-interval 300` and `0` / `off` / `>= 30`.
    let up_300 = CliArgs::try_parse_from(["keel", "up", "--port-hop-interval", "300"]).unwrap();
    match up_300.command {
        CliCommand::Up(args) => {
            assert_eq!(args.port_hop_interval.as_deref(), Some("300"));
            assert_eq!(
                super::parse_port_hop_interval_cli(args.port_hop_interval.as_deref()).unwrap(),
                Some(300)
            );
        }
        _ => panic!("expected Up subcommand"),
    }

    let set_30 = CliArgs::try_parse_from(["keel", "set", "--port-hop-interval=30"]).unwrap();
    match set_30.command {
        CliCommand::Set(args) => {
            assert_eq!(args.port_hop_interval.as_deref(), Some("30"));
            assert_eq!(
                super::parse_port_hop_interval_cli(args.port_hop_interval.as_deref()).unwrap(),
                Some(30)
            );
        }
        _ => panic!("expected Set subcommand"),
    }

    for off_val in ["0", "off", "none", "false"] {
        let set_off =
            CliArgs::try_parse_from(["keel", "set", "--port-hop-interval", off_val]).unwrap();
        match set_off.command {
            CliCommand::Set(args) => {
                assert_eq!(
                    super::parse_port_hop_interval_cli(args.port_hop_interval.as_deref()).unwrap(),
                    Some(0)
                );
            }
            _ => panic!("expected Set subcommand"),
        }
    }

    // Reject `1..=29` and malformed values.
    for invalid in ["1", "15", "29", "-5", "abc"] {
        assert!(
            super::parse_port_hop_interval_cli(Some(invalid)).is_err(),
            "port-hop-interval '{invalid}' must be rejected"
        );
    }

    // `keel debug port-hop` and `keel debug port-hop --json`.
    let dbg = CliArgs::try_parse_from(["keel", "debug", "port-hop"]).unwrap();
    assert!(matches!(dbg.command, CliCommand::DebugPortHop { json: false }));

    let dbg_json = CliArgs::try_parse_from(["keel", "debug", "port-hop", "--json"]).unwrap();
    assert!(matches!(
        dbg_json.command,
        CliCommand::DebugPortHop { json: true }
    ));

    // Backward-compatible IPC & state serde roundtrip for `port_hop_interval_secs` and `DebugPortHop`.
    let mut set_params = SetParams::default();
    assert!(set_params.is_empty());
    set_params.port_hop_interval_secs = Some(300);
    assert!(!set_params.is_empty());
    let set_json = serde_json::to_string(&set_params).unwrap();
    let set_dec: SetParams = serde_json::from_str(&set_json).unwrap();
    assert_eq!(set_dec.port_hop_interval_secs, Some(300));

    let legacy_prefs: crate::state::PersistedPrefs = serde_json::from_str("{}").unwrap();
    assert_eq!(legacy_prefs.port_hop_interval_secs, 0);
    let default_prefs_json = serde_json::to_string(&legacy_prefs).unwrap();
    assert!(
        !default_prefs_json.contains("port_hop_interval_secs"),
        "zero port_hop_interval_secs must be omitted from serialized state JSON"
    );

    let req = IpcRequest::DebugPortHop;
    let req_dec: IpcRequest =
        serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
    assert!(matches!(req_dec, IpcRequest::DebugPortHop));
}

#[test]
fn cli_parses_route_policy_and_route_test_subcommand() {
    let set_args =
        CliArgs::try_parse_from(["keel", "set", "--route-policy", "/etc/keelscale/route.jsonc"])
            .unwrap();
    match set_args.command {
        CliCommand::Set(set) => {
            assert_eq!(
                set.route_policy.as_deref(),
                Some("/etc/keelscale/route.jsonc")
            );
            assert_eq!(
                super::parse_route_policy_cli(set.route_policy.as_deref()),
                crate::ipc::RoutePolicyUpdate::Set("/etc/keelscale/route.jsonc".to_string())
            );
        }
        _ => panic!("expected Set subcommand"),
    }

    let clear_args = CliArgs::try_parse_from(["keel", "set", "--route-policy", ""]).unwrap();
    match clear_args.command {
        CliCommand::Set(set) => {
            assert_eq!(set.route_policy.as_deref(), Some(""));
            assert_eq!(
                super::parse_route_policy_cli(set.route_policy.as_deref()),
                crate::ipc::RoutePolicyUpdate::Clear
            );
        }
        _ => panic!("expected Set subcommand"),
    }

    let up_args =
        CliArgs::try_parse_from(["keel", "up", "--route-policy=/etc/keelscale/route.jsonc"])
            .unwrap();
    match up_args.command {
        CliCommand::Up(up) => {
            assert_eq!(
                up.route_policy.as_deref(),
                Some("/etc/keelscale/route.jsonc")
            );
        }
        _ => panic!("expected Up subcommand"),
    }

    let test_args = CliArgs::try_parse_from([
        "keel",
        "route",
        "test",
        "--host",
        "api.openai.com",
        "--dst",
        "104.18.7.192",
        "--device",
        "10.0.0.2",
        "--port",
        "443",
        "--proto",
        "tcp",
        "--hour",
        "14",
        "--cn",
        "--policy",
        "/tmp/policy.jsonc",
        "--json",
    ])
    .unwrap();
    match test_args.command {
        CliCommand::Route(super::route_cmd::RouteCliCmd::Test(t)) => {
            assert_eq!(t.host.as_deref(), Some("api.openai.com"));
            assert_eq!(t.dst.as_deref(), Some("104.18.7.192"));
            assert_eq!(t.device.as_deref(), Some("10.0.0.2"));
            assert_eq!(t.port, Some(443));
            assert_eq!(t.proto.as_deref(), Some("tcp"));
            assert_eq!(t.hour, Some(14));
            assert_eq!(t.cn, Some(true));
            assert_eq!(t.policy.as_deref(), Some(Path::new("/tmp/policy.jsonc")));
            assert!(t.json);
        }
        _ => panic!("expected Route Test subcommand"),
    }

    let status_args = CliArgs::try_parse_from(["keel", "route", "status", "--json"]).unwrap();
    assert!(matches!(
        status_args.command,
        CliCommand::Route(super::route_cmd::RouteCliCmd::Status { json: true })
    ));

    // Invalid --hour (>23) and --proto rejected at parse time.
    assert_eq!(
        CliArgs::try_parse_from(["keel", "route", "test", "--hour", "24"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );
    assert_eq!(
        CliArgs::try_parse_from(["keel", "route", "test", "--proto", "icmp"])
            .unwrap_err()
            .kind(),
        CliErrorKind::InvalidArgs
    );

    let mut set_params = SetParams::default();
    assert!(set_params.is_empty());
    set_params.route_policy = crate::ipc::RoutePolicyUpdate::Clear;
    assert!(!set_params.is_empty());

    // Offline `keel route test --policy <PATH>` dry-run without a running daemon.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "ks_offline_route_test_{}_{}.jsonc",
        std::process::id(),
        nanos % 100_000
    ));
    std::fs::write(
        &path,
        r#"{
            "groups": { "clean": ["home-isp", "block"] },
            "rules": [
                { "name": "ai", "when": "suffix('openai.com')", "target": "group:clean" }
            ],
            "default": "direct"
        }"#,
    )
    .unwrap();
    let sim = crate::daemon::route_ops::simulate_policy_offline(
        &path,
        &crate::ipc::RouteTestParams {
            host: Some("api.openai.com".to_string()),
            port: Some(443),
            proto: Some("tcp".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(sim.matched_rule_index, Some(0));
    assert_eq!(sim.matched_rule_name.as_deref(), Some("ai"));
    assert_eq!(sim.action, "group:clean");
    assert_eq!(sim.decision, "block");
    drop(std::fs::remove_file(&path));
}

#[test]
fn cli_parses_udp_fec_flag_for_up_and_set_and_rejects_invalid() {
    let up = CliArgs::try_parse_from(["keel", "up", "--udp-fec", "auto"]).unwrap();
    match up.command {
        CliCommand::Up(args) => {
            assert_eq!(args.udp_fec.as_deref(), Some("auto"));
            assert_eq!(
                super::parse_udp_fec_cli(args.udp_fec.as_deref()).unwrap(),
                Some("auto".to_string())
            );
        }
        other => panic!("expected Up, got {other:?}"),
    }

    for (raw, expected) in [("off", "off"), ("AUTO", "auto"), ("on", "on")] {
        let set = CliArgs::try_parse_from(["keel", "set", &format!("--udp-fec={raw}")]).unwrap();
        match set.command {
            CliCommand::Set(args) => {
                assert_eq!(args.udp_fec.as_deref(), Some(raw));
                assert_eq!(
                    super::parse_udp_fec_cli(args.udp_fec.as_deref()).unwrap(),
                    Some(expected.to_string())
                );
            }
            other => panic!("expected Set, got {other:?}"),
        }
    }

    assert_eq!(super::parse_udp_fec_cli(None).unwrap(), None);
    for invalid in ["", "yes", "true", "4+1", "bogus"] {
        assert!(
            super::parse_udp_fec_cli(Some(invalid)).is_err(),
            "parse_udp_fec_cli must reject '{invalid}'"
        );
    }

    // Backward-compatible IPC serde roundtrip for `udp_fec`.
    let legacy_set: crate::ipc::SetParams = serde_json::from_str("{}").unwrap();
    assert_eq!(legacy_set.udp_fec, None);
    assert!(legacy_set.is_empty());

    let set_params = crate::ipc::SetParams {
        udp_fec: Some("auto".to_string()),
        ..Default::default()
    };
    assert!(!set_params.is_empty());
    let set_enc = serde_json::to_string(&set_params).unwrap();
    let set_dec: crate::ipc::SetParams = serde_json::from_str(&set_enc).unwrap();
    assert_eq!(set_dec.udp_fec.as_deref(), Some("auto"));

    let legacy_up: crate::ipc::UpParams = serde_json::from_str("{}").unwrap();
    assert_eq!(legacy_up.udp_fec, None);

    // StatusPayload backward compatibility: missing `udp_fec` defaults to `"off"`,
    // and active `udp_fec` renders in `SmartPath:`.
    let legacy_status_json = serde_json::json!({
        "backend_state": "Running",
        "control_url": "https://hs.example.com",
        "tun_name": "keel0",
        "self_node": null,
        "peers": [],
        "magic_dns_suffix": null,
        "preferred_derp": null,
        "reflexive_addrs": [],
        "acl_drops": 0,
        "health": [],
        "accept_routes": false,
        "accept_dns": false,
        "snat_subnet_routes": true,
        "advertise_routes": []
    });
    let mut status: crate::ipc::StatusPayload =
        serde_json::from_value(legacy_status_json).unwrap();
    assert_eq!(status.udp_fec, "off");
    assert!(!super::format_status_table(&status).contains("udp-fec="));
    status.udp_fec = "auto".to_string();
    let rendered = super::format_status_table(&status);
    assert!(
        rendered.contains("SmartPath:") && rendered.contains("udp-fec=auto"),
        "expected SmartPath with udp-fec=auto, got:\n{rendered}"
    );
}
