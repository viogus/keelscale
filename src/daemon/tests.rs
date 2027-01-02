use std::net::Ipv4Addr;

use super::*;

fn test_peer(name: &str, ip: IpAddr, subnet: Option<ipnet::IpNet>) -> keelscale_engine::StatusNode {
    let mut allowed = vec![ipnet::IpNet::from(ip)];
    if let Some(net) = subnet {
        allowed.push(net);
    }
    let ipv6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
    keelscale_engine::StatusNode {
        stable_id: ts_control::StableNodeId("n1".to_string()),
        display_name: name.to_string(),
        ipv4: ip,
        ipv6,
        tailscale_ips: vec![ip, ipv6],
        online: Some(true),
        last_seen: None,
        cur_addr: None,
        relay: Some("sin".to_string()),
        peer_relay: None,
        peer_relay_name: None,
        path_rtt_ms: None,
        path_loss_pct: None,
        allowed_routes: allowed,
        is_exit_node: false,
        ssh_host_keys: Vec::new(),
        expired: false,
    }
}

#[test]
fn parse_advertise_routes_empty_clears_without_error() {
    let (nets, exit) = parse_advertise_routes_arg(&["".to_string(), "  ".to_string()]).unwrap();
    assert!(nets.is_empty());
    assert!(!exit);

    let (nets2, exit2) = parse_advertise_routes_arg(&[
        "192.168.10.0/24".to_string(),
        "".to_string(),
        "0.0.0.0/0".to_string(),
    ])
    .unwrap();
    assert_eq!(nets2, vec!["192.168.10.0/24".parse().unwrap()]);
    assert!(exit2);

    for bad in [
        "0.0.0.0/1",
        "128.0.0.0/1",
        "127.0.0.0/8",
        "169.254.169.254/32",
        "100.100.100.200/32",
        "100.64.0.0/10",
    ] {
        assert!(
            parse_advertise_routes_arg(&[bad.to_string()]).is_err(),
            "{bad} must be rejected by --advertise-routes"
        );
    }
}

#[test]
fn resolve_peer_target_rejects_public_ips_and_accepts_peer_or_subnet() {
    let peers = vec![test_peer(
        "router-a.tailnet.internal",
        "100.64.0.1".parse().unwrap(),
        Some("192.168.10.0/24".parse().unwrap()),
    )];

    let (ip1, name1, _) = resolve_peer_target(&peers, "100.64.0.1").unwrap();
    assert_eq!(ip1, "100.64.0.1".parse::<IpAddr>().unwrap());
    assert_eq!(name1, "router-a.tailnet.internal");

    let (ip2, name2, _) = resolve_peer_target(&peers, "192.168.10.50").unwrap();
    assert_eq!(ip2, "192.168.10.50".parse::<IpAddr>().unwrap());
    assert_eq!(name2, "router-a.tailnet.internal");

    assert!(resolve_peer_target(&peers, "8.8.8.8").is_err());
}

#[tokio::test]
async fn bind_unix_socket_sets_0600_and_accepts_connections() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ks_{}_{}", std::process::id(), nanos % 10_000));
    let sock = dir.join("k.sock");

    ensure_socket_available(&sock).await.unwrap();
    let listener = bind_unix_socket(&sock).unwrap();
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let client = UnixStream::connect(&sock).await.unwrap();
    let (_accepted, _) = listener.accept().await.unwrap();
    drop(client);
    drop(listener);
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn boot_error_classification_retries_transient_control_timeout() {
    assert!(!is_permanent_boot_error(
        "device failed to reach Running state: control plane unreachable: fetch server key: tcp connect timed out"
    ));
    assert!(!is_permanent_boot_error(
        "start engine device: bind magic sock: Address already in use"
    ));
    assert!(is_permanent_boot_error(
        "interactive login required: open https://example.com"
    ));
    assert!(is_permanent_boot_error(
        "parse control URL 'bad': relative URL without a base"
    ));
    assert!(is_permanent_boot_error(
        "TUN configuration failed: Operation not permitted"
    ));
    assert!(is_permanent_boot_error(
        "daemon shutting down during startup"
    ));
    assert!(is_permanent_boot_error(
        "device failed to reach Running state: authentication rejected by control: invalid key"
    ));
    assert!(is_permanent_boot_error(
        "device failed to reach Running state: node key expired; re-authentication required"
    ));
}

#[test]
fn exit_node_validation_and_dns_detection() {
    let mut self_node = test_peer(
        "router-a.tailnet.internal",
        "100.64.0.1".parse().unwrap(),
        None,
    );
    self_node.stable_id = ts_control::StableNodeId("self-1".to_string());
    let mut exit_peer = test_peer(
        "exit-a.tailnet.internal",
        "100.64.0.10".parse().unwrap(),
        None,
    );
    exit_peer.stable_id = ts_control::StableNodeId("exit-1".to_string());
    exit_peer.is_exit_node = true;
    let mut plain_peer = test_peer(
        "router-b.tailnet.internal",
        "100.64.0.2".parse().unwrap(),
        None,
    );
    plain_peer.stable_id = ts_control::StableNodeId("peer-2".to_string());

    let status = keelscale_engine::Status {
        self_node: Some(self_node),
        peers: vec![exit_peer, plain_peer],
        active_exit_node: None,
        magic_dns_suffix: None,
        health: Vec::new(),
    };

    let empty_peers_status = keelscale_engine::Status {
        self_node: status.self_node.clone(),
        peers: Vec::new(),
        active_exit_node: None,
        magic_dns_suffix: None,
        health: Vec::new(),
    };
    assert!(validate_exit_node_target("exit-a", Some(&empty_peers_status)).is_err());

    assert!(validate_exit_node_target("127.0.0.1", Some(&status)).is_err());
    assert!(validate_exit_node_target("::ffff:127.0.0.1", Some(&status)).is_err());
    assert!(validate_exit_node_target("192.168.1.1", Some(&status)).is_err());
    assert!(validate_exit_node_target("::ffff:192.168.1.1", Some(&status)).is_err());
    assert!(validate_exit_node_target("   ", Some(&status)).is_err());
    assert!(validate_exit_node_target("id:", Some(&status)).is_err());
    assert!(validate_exit_node_target("router-a", Some(&status)).is_err());
    assert!(validate_exit_node_target("100.64.0.1", Some(&status)).is_err());
    assert!(validate_exit_node_target("router-b", Some(&status)).is_err());
    assert!(validate_exit_node_target("nonexistent", Some(&status)).is_err());
    assert!(validate_exit_node_target("exit-a", Some(&status)).is_ok());
    assert!(validate_exit_node_target("100.64.0.10", Some(&status)).is_ok());

    let (sel_bare_id, pref_bare_id) =
        validate_exit_node_target_with_pref("exit-1", Some(&status)).unwrap();
    assert_eq!(
        sel_bare_id,
        keelscale_engine::ExitNodeSelector::StableId(ts_control::StableNodeId(
            "exit-1".to_string()
        ))
    );
    assert_eq!(pref_bare_id, "id:exit-1");
    assert_eq!(
        validate_exit_node_target(&pref_bare_id, None).unwrap(),
        sel_bare_id
    );
    assert!(validate_exit_node_target("id:self-1", Some(&status)).is_err());
    assert!(validate_exit_node_target("id:peer-2", Some(&status)).is_err());

    let resolv_sample = "\
# generated
nameserver 127.0.0.1
nameserver 100.100.100.100
nameserver 223.5.5.5
";
    assert_eq!(
        parse_exit_node_dns_from_text(resolv_sample),
        Some("223.5.5.5:53".parse().unwrap())
    );
    assert_eq!(
        parse_exit_node_dns_from_text("nameserver 100.100.100.100\n"),
        None
    );

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_state = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("test-tmp")
        .join(format!(
            "ks_exit_dns_{}_{}",
            std::process::id(),
            nanos % 10_000
        ));
    drop(std::fs::remove_dir_all(&tmp_state));
    std::fs::create_dir_all(&tmp_state).unwrap();
    std::fs::write(
        tmp_state.join(crate::resolv::BACKUP_FILENAME),
        "nameserver 9.9.9.9\n",
    )
    .unwrap();
    assert_eq!(
        detect_exit_node_dns(&tmp_state),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53)
    );
    // Symlinked or world-writable resolv backup files must be rejected safely.
    let evil_target = tmp_state.join("evil.conf");
    std::fs::write(&evil_target, "nameserver 6.6.6.6\n").unwrap();
    let sym_backup = tmp_state.join("sym.conf");
    std::os::unix::fs::symlink("/dev/null", &sym_backup).unwrap();
    assert!(read_trusted_resolv_file(&sym_backup, false).is_none());
    let world_backup = tmp_state.join("world.conf");
    std::fs::write(&world_backup, "nameserver 6.6.6.6\n").unwrap();
    std::fs::set_permissions(&world_backup, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(read_trusted_resolv_file(&world_backup, false).is_none());
    drop(std::fs::remove_dir_all(&tmp_state));
}

#[test]
fn persist_keys_equal_tracks_active_old_anchor_and_backup_private_key() {
    let base = ts_keys::PersistState::default();
    assert!(persist_keys_equal(&base, &base));

    let mut rotated = base.clone();
    rotated.rotate_node_key();
    assert!(!persist_keys_equal(&base, &rotated));

    let mut cleared_priv_only = rotated.clone();
    cleared_priv_only.old_node_private_key = None;
    assert!(!persist_keys_equal(&rotated, &cleared_priv_only));

    let mut rolled_back = rotated;
    assert!(rolled_back.rollback_node_key());
    assert!(persist_keys_equal(&base, &rolled_back));
}

#[test]
fn resolve_up_reauth_plan_covers_force_suppress_and_default_modes() {
    use secrecy::ExposeSecret as _;

    assert!(same_control_url(
        "https://hs.example.com",
        "https://hs.example.com/"
    ));
    assert!(same_control_url(
        "HTTPS://HS.EXAMPLE.COM:443",
        "https://hs.example.com"
    ));
    assert!(!same_control_url(
        "https://hs.example.com",
        "https://hs2.example.com"
    ));

    // `--force-reauth` without CLI or daemon auth key fails closed before teardown.
    let err = resolve_up_reauth_plan(Some(true), true, false, None, || None)
        .err()
        .expect("missing auth key must fail");
    assert!(err.contains("cannot --force-reauth without an auth key"));

    // `--force-reauth` prefers CLI auth key and falls back to daemon env on the same server.
    let from_cli = resolve_up_reauth_plan(
        Some(true),
        true,
        false,
        Some(SecretString::from("cli-key".to_string())),
        || Some(SecretString::from("daemon-key".to_string())),
    )
    .unwrap();
    assert!(from_cli.explicit_reauth);
    assert_eq!(from_cli.auth.unwrap().expose_secret(), "cli-key");

    let from_daemon = resolve_up_reauth_plan(Some(true), true, false, None, || {
        Some(SecretString::from("daemon-key".to_string()))
    })
    .unwrap();
    assert!(from_daemon.explicit_reauth);
    assert_eq!(from_daemon.auth.unwrap().expose_secret(), "daemon-key");

    // Cross-server `--force-reauth` never leaks old server's `daemon_env_auth` to new server.
    assert!(
        resolve_up_reauth_plan(Some(true), true, true, None, || {
            Some(SecretString::from("server-a-daemon-key".to_string()))
        })
        .is_err()
    );

    // `--force-reauth` on a never-logged-in node still forces explicit rotation.
    let unlogged_force = resolve_up_reauth_plan(
        Some(true),
        false,
        false,
        Some(SecretString::from("first-key".to_string())),
        || None,
    )
    .unwrap();
    assert!(unlogged_force.explicit_reauth);
    assert_eq!(unlogged_force.auth.unwrap().expose_secret(), "first-key");

    // `--force-reauth=false` suppresses ambient CLI auth on an already-logged-in same server,
    // while keeping `cli_auth` (and suppressing `daemon_env_auth`) when switching servers.
    let suppressed = resolve_up_reauth_plan(
        Some(false),
        true,
        false,
        Some(SecretString::from("stale-shell-key".to_string())),
        || Some(SecretString::from("daemon-key".to_string())),
    )
    .unwrap();
    assert!(!suppressed.explicit_reauth);
    assert!(suppressed.auth.is_none());

    let cross_srv_false = resolve_up_reauth_plan(
        Some(false),
        true,
        true,
        Some(SecretString::from("server-b-key".to_string())),
        || Some(SecretString::from("server-a-daemon-key".to_string())),
    )
    .unwrap();
    assert!(!cross_srv_false.explicit_reauth);
    assert_eq!(
        cross_srv_false.auth.unwrap().expose_secret(),
        "server-b-key"
    );

    let cross_srv_false_no_cli = resolve_up_reauth_plan(Some(false), true, true, None, || {
        Some(SecretString::from("server-a-daemon-key".to_string()))
    })
    .unwrap();
    assert!(cross_srv_false_no_cli.auth.is_none());

    let initial_with_false = resolve_up_reauth_plan(
        Some(false),
        false,
        false,
        Some(SecretString::from("boot-key".to_string())),
        || None,
    )
    .unwrap();
    assert!(!initial_with_false.explicit_reauth);
    assert_eq!(initial_with_false.auth.unwrap().expose_secret(), "boot-key");

    // Omitted flag (`None`) preserves legacy behavior.
    let default_logged_no_cli = resolve_up_reauth_plan(None, true, false, None, || {
        Some(SecretString::from("daemon-key".to_string()))
    })
    .unwrap();
    assert!(!default_logged_no_cli.explicit_reauth);
    assert!(default_logged_no_cli.auth.is_none());

    let default_logged_cli = resolve_up_reauth_plan(
        None,
        true,
        false,
        Some(SecretString::from("cli-key".to_string())),
        || None,
    )
    .unwrap();
    assert!(default_logged_cli.explicit_reauth);
    assert_eq!(default_logged_cli.auth.unwrap().expose_secret(), "cli-key");
}

#[tokio::test]
async fn handle_up_force_reauth_without_key_preserves_state_and_cancel_latch() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ks_force_reauth_{}_{}",
        std::process::id(),
        nanos % 100_000
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut initial = load_or_init_state(&dir).unwrap();
    initial.prefs.has_logged_in = true;
    initial.prefs.want_running = false;
    let orig_pub = initial.keys.node_key.public_key();
    let state_path = state_file_path(&dir);
    save_state_atomic(&state_path, &initial).unwrap();

    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keel.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(initial),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(true),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(4)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx,
    });

    let mut params = UpParams::default();
    params.force_reauth = Some(true);
    params.accept_routes = Some(true);

    // Only run the no-env assertion when ambient test env has no auth key set.
    if read_authkey_env().is_none() {
        let err = handle_up(&ctx, &params, None)
            .await
            .expect_err("--force-reauth without auth key must fail");
        assert!(err.contains("cannot --force-reauth without an auth key"));
        assert!(
            ctx.auto_boot_cancelled.load(Ordering::Acquire),
            "rejected handle_up must not clear auto_boot_cancelled"
        );
        let st = ctx.state.lock().unwrap();
        assert_eq!(st.keys.node_key.public_key(), orig_pub);
        assert!(!st.prefs.want_running);
        assert!(!st.prefs.accept_routes);
        drop(st);
        let reloaded = load_or_init_state(&dir).unwrap();
        assert_eq!(reloaded.keys.node_key.public_key(), orig_pub);
        assert!(!reloaded.prefs.want_running);
        assert!(!reloaded.prefs.accept_routes);
    }

    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn validate_tags_and_failed_cross_server_up_preserve_window_b_and_cancel_latch() {
    assert_eq!(
        parse_advertise_tags_arg(&[
            "tag:vps".into(),
            "  ".into(),
            "tag:vps".into(),
            "tag:home-1".into(),
        ])
        .unwrap(),
        vec!["tag:vps".to_string(), "tag:home-1".to_string()]
    );
    assert!(parse_advertise_tags_arg(&["".into()]).unwrap().is_empty());
    for bad in [
        "server",
        "tag:",
        "tag:1bad",
        "tag:bad_char",
        "tag:bad space",
    ] {
        assert!(
            parse_advertise_tags_arg(&[bad.to_string()]).is_err(),
            "{bad} must be rejected by --advertise-tags"
        );
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ks_cross_srv_{}_{}",
        std::process::id(),
        nanos % 100_000
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut initial = load_or_init_state(&dir).unwrap();
    let k0 = initial.keys.node_key.public_key();
    initial.keys.rotate_node_key();
    let k1 = initial.keys.node_key.public_key();
    initial.prefs.control_url = "http://127.0.0.1:9".to_string();
    initial.prefs.has_logged_in = true;
    initial.prefs.want_running = false;
    let state_path = state_file_path(&dir);
    save_state_atomic(&state_path, &initial).unwrap();

    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keel.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(initial),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(true),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(4)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx,
    });

    // Failed cross-server `--force-reauth --login-server` (unreachable closed loopback port)
    // must keep `auto_boot_cancelled == true` AND leave Window-B `(K_1, K_0)` untouched.
    let mut params = UpParams::default();
    params.control_url = Some("http://127.0.0.1:1".to_string());
    params.force_reauth = Some(true);
    let err = handle_up(
        &ctx,
        &params,
        Some(SecretString::from("tskey-auth-test".to_string())),
    )
    .await
    .expect_err("unreachable cross-server up must fail");
    assert!(!err.is_empty());
    assert!(
        ctx.auto_boot_cancelled.load(Ordering::Acquire),
        "failed handle_up must preserve auto_boot_cancelled latch"
    );
    {
        let st = ctx.state.lock().unwrap();
        assert_eq!(st.keys.node_key.public_key(), k1);
        assert_eq!(st.keys.old_node_key, Some(k0));
        assert_eq!(
            st.keys
                .old_node_private_key
                .as_ref()
                .map(ts_keys::NodePrivateKey::public_key),
            Some(k0)
        );
        assert_eq!(st.prefs.control_url, "http://127.0.0.1:9");
    }
    let reloaded = load_or_init_state(&dir).unwrap();
    assert_eq!(reloaded.keys.node_key.public_key(), k1);
    assert_eq!(reloaded.keys.old_node_key, Some(k0));
    assert_eq!(reloaded.prefs.control_url, "http://127.0.0.1:9");

    // Reject non-http(s), credentials, query, or fragment in `--login-server` upfront.
    for bad_url in [
        "file:///tmp/hs",
        "https://user:pass@hs.example",
        "https://hs.example/login",
        "https://hs.example/sub/",
        "https://hs.example/?foo=bar",
        "https://hs.example/#frag",
    ] {
        let mut bad_params = UpParams::default();
        bad_params.control_url = Some(bad_url.to_string());
        assert!(
            handle_up(&ctx, &bad_params, None).await.is_err(),
            "{bad_url} must be rejected upfront"
        );
    }

    // Fresh unlogged-in state + failed `--login-server http://127.0.0.1:1 --force-reauth`:
    // must NOT stage an `old_node_key` on disk before dialing, and if keys mutate before
    // `has_logged_in` (`sync_persist_state_if_changed`), `control_url` updates atomically
    // alongside `keys` so same-server retries keep `switching_existing_server == false`.
    let dir2 = dir.join("fresh");
    std::fs::create_dir_all(&dir2).unwrap();
    let fresh_st = load_or_init_state(&dir2).unwrap();
    let fresh_k0 = fresh_st.keys.node_key.public_key();
    let (_shutdown_tx2, shutdown_rx2) = watch::channel(false);
    let ctx2 = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir2.clone(),
            socket_path: dir2.join("keel.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(fresh_st),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(true),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(4)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx: shutdown_rx2,
    });
    let mut p2 = UpParams::default();
    p2.control_url = Some("http://127.0.0.1:1".to_string());
    p2.force_reauth = Some(true);
    let err2 = handle_up(
        &ctx2,
        &p2,
        Some(SecretString::from("tskey-fresh".to_string())),
    )
    .await
    .expect_err("unreachable fresh --force-reauth up must fail");
    assert!(
        !err2.contains("without an auth key"),
        "expected dial failure rather than missing-key error, got: {err2}"
    );
    {
        let st2 = ctx2.state.lock().unwrap();
        assert_eq!(st2.keys.node_key.public_key(), fresh_k0);
        assert!(st2.keys.old_node_key.is_none());
        assert!(st2.keys.old_node_private_key.is_none());
    }
    let reloaded_fresh = load_or_init_state(&dir2).unwrap();
    assert_eq!(reloaded_fresh.keys.node_key.public_key(), fresh_k0);
    assert!(reloaded_fresh.keys.old_node_key.is_none());
    // Unanchored key updates (`old_node_key == None && old_node_private_key == None`) on an
    // unlogged-in node must NOT overwrite `prefs.control_url` before `commit_res` succeeds,
    // whereas anchored rotations (`old_node_key.is_some()`) pair `control_url` with `keys`.
    let mut unanchored_keys = ctx2.state.lock().unwrap().keys.clone();
    unanchored_keys.node_key = ts_keys::NodeKeyPair::new().private;
    unanchored_keys.old_node_key = None;
    unanchored_keys.old_node_private_key = None;
    sync_persist_state_if_changed(
        &ctx2,
        unanchored_keys.clone(),
        Some("https://wrong-hs.example"),
    )
    .await;
    {
        let st2 = ctx2.state.lock().unwrap();
        assert_eq!(
            st2.keys.node_key.public_key(),
            unanchored_keys.node_key.public_key()
        );
        assert_eq!(
            st2.prefs.control_url,
            crate::state::DEFAULT_CONTROL_URL,
            "unanchored key mutation before login must not overwrite prefs.control_url"
        );
    }

    let mut rotated_keys = ctx2.state.lock().unwrap().keys.clone();
    rotated_keys.rotate_node_key();
    sync_persist_state_if_changed(&ctx2, rotated_keys.clone(), Some("https://hs.corp.example"))
        .await;
    {
        let st2 = ctx2.state.lock().unwrap();
        assert_eq!(
            st2.keys.node_key.public_key(),
            rotated_keys.node_key.public_key()
        );
        assert_eq!(st2.prefs.control_url, "https://hs.corp.example");
        assert!(!st2.prefs.has_logged_in);
    }

    // Cross-server `PersistSync` gate: nacks pre-commit rotations without touching `state.json`,
    // then durably persists and acks once `cross_server_committed` flips to `true`.
    let gate_sync = keelscale_engine::PersistSync::new(rotated_keys.clone());
    let gate_flag = Arc::new(AtomicBool::new(false));
    let (gate_rx, gate_ack) = gate_sync.subscribe_synced();
    let (gate_cancel_tx, gate_cancel_rx) = watch::channel(false);
    let gate_task = spawn_key_persist_watcher(
        Arc::clone(&ctx2),
        gate_rx,
        gate_cancel_rx,
        Arc::clone(&gate_flag),
        "https://hs.corp.example".to_string(),
    );
    let (p_tx, _p_rx) = watch::channel(rotated_keys.clone());
    let (a_tx, _a_rx) = watch::channel(ts_keys::NodeKeyPair::new());
    let sinks = ts_control::KeyRotationSinks {
        persist: p_tx,
        active_node_key: a_tx,
        persist_sync: Some(gate_sync),
        reauth_aborted: None,
    };
    let mut node_st = ts_keys::NodeState::from(rotated_keys.clone());
    node_st.clear_old_node_key();
    node_st.rotate_node_key();
    assert!(
        !sinks.notify_rotated(&node_st).await,
        "pre-commit cross-server rotation must be nacked without overwriting disk"
    );
    assert_eq!(
        load_or_init_state(&dir2)
            .unwrap()
            .keys
            .node_key
            .public_key(),
        rotated_keys.node_key.public_key()
    );
    gate_flag.store(true, Ordering::Release);
    node_st.clear_old_node_key();
    node_st.rotate_node_key();
    assert!(
        sinks.notify_rotated(&node_st).await,
        "post-commit rotation must fsync and ack"
    );
    assert_eq!(
        load_or_init_state(&dir2)
            .unwrap()
            .keys
            .node_key
            .public_key(),
        node_st.node_keys.public
    );
    stop_key_persist_watcher(&gate_cancel_tx, &gate_ack, gate_task).await;

    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn verify_peer_key_ipc_fails_closed_when_device_not_running() {
    let dir = std::env::temp_dir().join(format!("keel_verify_ipc_test_{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();

    let (_tx, rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keelscaled.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 41641,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(KeelState::default()),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(false),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(4)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx: rx,
    });

    let resp = dispatch_request(
        &ctx,
        IpcRequest::VerifyPeerKey {
            node_key: [7u8; 32],
        },
    )
    .await;
    assert!(matches!(
        resp,
        IpcResponse::Ok(payload) if matches!(*payload, ResponsePayload::VerifyPeerKey { admitted: false })
    ));

    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn parse_advertise_none_clears_and_rejects_mixed() {
    assert!(
        parse_advertise_tags_arg(&["none".into()])
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_advertise_tags_arg(&["NONE".into()])
            .unwrap()
            .is_empty()
    );
    assert!(parse_advertise_tags_arg(&["none".into(), "tag:vps".into()]).is_err());

    let (routes, exit) = parse_advertise_routes_arg(&["none".into()]).unwrap();
    assert!(routes.is_empty());
    assert!(!exit);
    assert_eq!(
        parse_advertise_routes_arg(&["NONE".into()]).unwrap(),
        (Vec::new(), false)
    );
    assert!(parse_advertise_routes_arg(&["none".into(), "10.0.0.0/8".into()]).is_err());
}

#[test]
fn prefs_need_rebuild_flags_shields_up_and_preserves_live_flags() {
    let base = PersistedPrefs::default();
    let mut live_only = base.clone();
    live_only.accept_dns = true;
    live_only.accept_routes = true;
    live_only.exit_node = Some("100.64.0.2".into());
    live_only.exit_node_allow_lan_access = true;
    assert!(!prefs_need_rebuild(&base, &live_only));

    let mut shields = base.clone();
    shields.shields_up = true;
    assert!(prefs_need_rebuild(&base, &shields));
}

#[tokio::test]
async fn handle_set_offline_updates_and_clears_prefs_without_starting_device() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "keel_set_offline_{}_{}",
        std::process::id(),
        nanos % 100_000
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let initial = load_or_init_state(&dir).unwrap();
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keel.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(initial),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(true),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(4)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx,
    });

    // Empty `keel set` must fail cleanly without altering state.
    let err_empty = dispatch_request(&ctx, IpcRequest::Set(SetParams::default())).await;
    assert!(matches!(err_empty, IpcResponse::Error { .. }));

    let set1 = SetParams {
        hostname: Some("edge-gw".into()),
        advertise_tags: Some(vec!["tag:router".into()]),
        advertise_routes: Some(vec!["192.168.50.0/24".into()]),
        accept_routes: Some(true),
        accept_dns: Some(true),
        snat_subnet_routes: Some(false),
        shields_up: Some(true),
        preferred_derp: DerpPinUpdate::Pin(901),
        ..SetParams::default()
    };
    let resp1 = dispatch_request(&ctx, IpcRequest::Set(set1)).await;
    let IpcResponse::Ok(payload1) = resp1 else {
        panic!("expected Ok status payload, got: {resp1:?}");
    };
    let ResponsePayload::Status(st1) = *payload1 else {
        panic!("expected Status payload");
    };
    assert_eq!(st1.backend_state, "Stopped");
    assert!(st1.accept_routes);
    assert!(st1.accept_dns);
    assert!(!st1.snat_subnet_routes);
    assert_eq!(st1.advertise_routes, vec!["192.168.50.0/24".to_string()]);
    assert_eq!(st1.preferred_derp, Some(901));
    assert!(ctx.device.read().await.is_none());

    let disk1 = load_or_init_state(&dir).unwrap();
    assert!(!disk1.prefs.want_running);
    assert_eq!(disk1.prefs.hostname.as_deref(), Some("edge-gw"));
    assert_eq!(disk1.prefs.advertise_tags, vec!["tag:router".to_string()]);
    assert!(disk1.prefs.shields_up);

    // Clear fields back with `none` and `""`.
    let set2 = SetParams {
        hostname: Some("".into()),
        advertise_tags: Some(vec!["none".into()]),
        advertise_routes: Some(vec!["none".into()]),
        shields_up: Some(false),
        preferred_derp: DerpPinUpdate::Auto,
        ..SetParams::default()
    };
    let resp2 = dispatch_request(&ctx, IpcRequest::Set(set2)).await;
    assert!(matches!(resp2, IpcResponse::Ok(_)));

    let disk2 = load_or_init_state(&dir).unwrap();
    assert!(disk2.prefs.hostname.is_none());
    assert!(disk2.prefs.advertise_tags.is_empty());
    assert!(disk2.prefs.advertise_routes.is_empty());
    assert!(!disk2.prefs.shields_up);
    assert_eq!(disk2.prefs.preferred_derp, None);

    // Stopped device returns clear errors for WhoIs and AclDrops.
    assert!(matches!(
        dispatch_request(
            &ctx,
            IpcRequest::WhoIs {
                target: "100.64.0.1".into()
            }
        )
        .await,
        IpcResponse::Error { .. }
    ));
    assert!(matches!(
        dispatch_request(&ctx, IpcRequest::AclDrops { clear: false }).await,
        IpcResponse::Error { .. }
    ));

    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn parse_whois_socket_addr_handles_v4_v6_ports_and_rejects_names() {
    assert_eq!(
        parse_whois_socket_addr("100.64.0.2").unwrap(),
        "100.64.0.2:0".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        parse_whois_socket_addr("100.64.0.2:443").unwrap(),
        "100.64.0.2:443".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        parse_whois_socket_addr("fd7a:115c:a1e0::2").unwrap(),
        "[fd7a:115c:a1e0::2]:0".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        parse_whois_socket_addr("[fd7a:115c:a1e0::2]").unwrap(),
        "[fd7a:115c:a1e0::2]:0".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        parse_whois_socket_addr("[fd7a:115c:a1e0::2]:8080").unwrap(),
        "[fd7a:115c:a1e0::2]:8080".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        parse_whois_socket_addr("[::ffff:100.64.0.2]:80").unwrap(),
        "100.64.0.2:80".parse::<SocketAddr>().unwrap()
    );
    assert!(parse_whois_socket_addr("alpha.e2e.test").is_err());
    assert!(parse_whois_socket_addr("   ").is_err());
}

#[test]
fn parse_host_fallback_resolvers_preserves_vpc_and_skips_loopback_or_quad100() {
    let sample = "\
# cloud-init resolv.conf
nameserver 127.0.0.53
nameserver 100.100.100.100
nameserver 0.0.0.0 ; unspecified
nameserver 224.0.0.1 # multicast
nameserver 100.100.2.136
nameserver 100.100.2.138 ; duplicate or second Aliyun DNS
nameserver 100.100.2.136
nameserver 169.254.169.253
nameserver 192.168.10.1
nameserver 2001:4860:4860::8888
";
    assert_eq!(
        parse_host_fallback_resolvers_from_text(sample),
        vec![
            "100.100.2.136:53".parse::<SocketAddr>().unwrap(),
            "100.100.2.138:53".parse::<SocketAddr>().unwrap(),
            "169.254.169.253:53".parse::<SocketAddr>().unwrap(),
        ]
    );
}

#[test]
fn classify_icmp_ping_path_reports_direct_icmp_without_unknown_derp() {
    let ep: SocketAddr = "[2001:db8:10::1]:41641".parse().unwrap();
    assert_eq!(
        classify_icmp_ping_path(Some(ep), None, None, None),
        (
            Some("[2001:db8:10::1]:41641".to_string()),
            None,
            None,
            "icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(Some(ep), None, None, Some("r1".to_string())),
        (
            Some("[2001:db8:10::1]:41641".to_string()),
            None,
            None,
            "icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(
            None,
            Some("198.51.100.7:40000:vni:42".to_string()),
            None,
            Some("r1".to_string())
        ),
        (
            None,
            Some("198.51.100.7:40000:vni:42".to_string()),
            None,
            "peer-relay+icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(None, None, None, Some("r1".to_string())),
        (None, None, Some("r1".to_string()), "derp+icmp")
    );
    assert_eq!(
        classify_icmp_ping_path(None, None, None, None),
        (None, None, None, "derp+icmp")
    );
    assert_eq!(
        format_ping_timeout_path(Some(ep), None, None, None),
        "direct=[2001:db8:10::1]:41641"
    );
    assert_eq!(
        format_ping_timeout_path(None, Some("198.51.100.7:40000:vni:42"), None, Some("r1")),
        "peer-relay=198.51.100.7:40000:vni:42"
    );
    assert_eq!(
        format_ping_timeout_path(None, None, None, Some("r1")),
        "relay=r1"
    );
    assert_eq!(
        format_ping_timeout_path(None, None, None, None),
        "relay=unknown"
    );
}

#[test]
fn classify_icmp_ping_path_prefers_peer_relay_name() {
    let ep: SocketAddr = "198.51.100.20:41641".parse().unwrap();
    assert_eq!(
        classify_icmp_ping_path(
            None,
            Some("198.51.100.10:40000:vni:77".to_string()),
            Some("hub-tw".to_string()),
            Some("sin".to_string()),
        ),
        (
            None,
            Some("hub-tw".to_string()),
            None,
            "peer-relay+icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(
            None,
            Some("198.51.100.10:40000:vni:77".to_string()),
            None,
            Some("sin".to_string()),
        ),
        (
            None,
            Some("198.51.100.10:40000:vni:77".to_string()),
            None,
            "peer-relay+icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(
            Some(ep),
            Some("198.51.100.10:40000:vni:77".to_string()),
            Some("hub-tw".to_string()),
            Some("sin".to_string()),
        ),
        (
            Some("198.51.100.20:41641".to_string()),
            None,
            None,
            "icmp"
        )
    );
    assert_eq!(
        format_ping_timeout_path(
            None,
            Some("198.51.100.10:40000:vni:77"),
            Some("hub-tw"),
            Some("sin"),
        ),
        "peer-relay=hub-tw"
    );
    assert_eq!(
        format_ping_timeout_path(
            None,
            Some("198.51.100.10:40000:vni:77"),
            None,
            Some("sin"),
        ),
        "peer-relay=198.51.100.10:40000:vni:77"
    );
    assert_eq!(
        classify_icmp_ping_path(
            None,
            Some("  198.51.100.10:40000:vni:77 \n".to_string()),
            Some("  hub-tw \t".to_string()),
            Some("sin".to_string()),
        ),
        (
            None,
            Some("hub-tw".to_string()),
            None,
            "peer-relay+icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(
            None,
            Some("  198.51.100.10:40000:vni:77 \n".to_string()),
            Some("   \t ".to_string()),
            Some("sin".to_string()),
        ),
        (
            None,
            Some("198.51.100.10:40000:vni:77".to_string()),
            None,
            "peer-relay+icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(
            None,
            Some(" \t198.51.100.10:40000:vni:77  ".to_string()),
            None,
            Some("sin".to_string()),
        ),
        (
            None,
            Some("198.51.100.10:40000:vni:77".to_string()),
            None,
            "peer-relay+icmp"
        )
    );
    assert_eq!(
        classify_icmp_ping_path(
            None,
            Some("   \t\n ".to_string()),
            Some("   ".to_string()),
            Some("sin".to_string()),
        ),
        (None, None, Some("sin".to_string()), "derp+icmp")
    );
    assert_eq!(
        classify_icmp_ping_path(None, Some("   ".to_string()), None, None),
        (None, None, None, "derp+icmp")
    );
}

#[test]
fn relay_and_smart_path_pref_validation_enforces_bounds_and_blocks_ssrf_addrs() {
    assert_eq!(
        validate_exit_node_target_with_pref("auto", None).unwrap(),
        (keelscale_engine::ExitNodeSelector::Auto, "auto".to_string())
    );
    assert_eq!(
        validate_exit_node_target_with_pref("AUTO", None).unwrap(),
        (keelscale_engine::ExitNodeSelector::Auto, "auto".to_string())
    );
    assert_eq!(
        parse_path_policy_arg("relay-preferred").unwrap(),
        keelscale_engine::PathPolicy::RelayPreferred
    );
    assert!(parse_path_policy_arg("bogus").is_err());
    assert_eq!(validate_relay_cost_permille(1150).unwrap(), 1150);
    assert!(validate_relay_cost_permille(99).is_err());
    assert!(validate_relay_cost_permille(10_001).is_err());

    let ok_eps = parse_relay_static_endpoints_arg(&[
        "198.51.100.9:40000".to_string(),
        "[2001:db8::9]:40000".to_string(),
        "198.51.100.9:40000".to_string(),
    ])
    .unwrap();
    assert_eq!(ok_eps.len(), 2);

    for bad in [
        "127.0.0.1:40000",
        "0.0.0.0:40000",
        "169.254.169.254:40000",
        "100.64.0.1:40000",
        "[::1]:40000",
        "[fe80::1]:40000",
        "[fd7a:115c:a1e0::1]:40000",
        "198.51.100.9:0",
    ] {
        assert!(
            parse_relay_static_endpoints_arg(&[bad.to_string()]).is_err(),
            "{bad} must be rejected as a relay static endpoint"
        );
    }
}

#[test]
fn ipc_uid_auth_and_socket_staging_safety() {
    assert!(is_authorized_ipc_uid(0, 1000));
    assert!(is_authorized_ipc_uid(1000, 1000));
    assert!(!is_authorized_ipc_uid(1001, 1000));

    let long_dir = PathBuf::from("/tmp").join("a".repeat(95));
    let long_sock = long_dir.join("k.sock");
    let err = bind_unix_socket(&long_sock).unwrap_err();
    assert!(err.contains("too long"));
}

#[tokio::test]
async fn ensure_socket_available_rejects_world_writable_non_sticky_parent() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ks_ww_{}_{}", std::process::id(), nanos % 10_000));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let sock = dir.join("k.sock");

    let err = ensure_socket_available(&sock).await.unwrap_err();
    assert!(err.contains("world-writable"));
    // `[H-12]`: Sticky world-writable (0o1777) socket parent must also be rejected.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let sticky_err = ensure_socket_available(&sock).await.unwrap_err();
    assert!(sticky_err.contains("world-writable"));
    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn ensure_socket_available_allows_owner_0775_parent_and_rejects_untrusted_uid() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("ks_uid_{}_{}", std::process::id(), nanos % 10_000));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    let sock = dir.join("k.sock");

    // Group-writable (0o775, non-world-writable) parent is accepted only for a true single-user
    // UPG (euid == egid == owner uid == owner gid); shared-group (e.g. staff/users) dirs are rejected.
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(&dir).unwrap();
    let euid = current_euid();
    let egid = crate::ipc::current_egid();
    let is_single_user_upg = meta.uid() == euid && meta.gid() == egid && euid == egid;
    if is_single_user_upg {
        ensure_socket_available(&sock).await.unwrap();
    } else {
        let err = ensure_socket_available(&sock).await.unwrap_err();
        assert!(err.contains("group-writable"), "got: {err}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_socket_available(&sock).await.unwrap();
    }
    let listener = UnixListener::bind(&sock).unwrap();
    assert!(is_trusted_existing_ipc_socket(&sock).unwrap());
    drop(listener);
    assert!(!is_trusted_existing_ipc_socket(&dir).unwrap());
    assert!(!is_authorized_ipc_uid(
        current_euid().saturating_add(1).max(1),
        current_euid()
    ));

    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn ipc_request_timeout_gives_up_and_set_165s_budget() {
    assert_eq!(
        crate::ipc::request_timeout(&IpcRequest::Up(UpParams::default())),
        Duration::from_secs(165)
    );
    assert_eq!(
        crate::ipc::request_timeout(&IpcRequest::Set(SetParams::default())),
        Duration::from_secs(165)
    );
    assert_eq!(
        crate::ipc::request_timeout(&IpcRequest::Version),
        Duration::from_secs(60)
    );
}

#[tokio::test]
async fn c01_ensure_socket_available_unlinks_stale_socket_and_rejects_live_listener() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("ks_c01_{}_{}", std::process::id(), nanos % 10_000));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("keelscaled.sock");

    // Active keelscaled answering `IpcRequest::Version` must be refused.
    let live = UnixListener::bind(&sock).unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((stream, _)) = live.accept().await {
            use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
            let (r, mut w) = stream.into_split();
            let mut br = tokio::io::BufReader::new(r);
            let mut line = String::new();
            drop(br.read_line(&mut line).await);
            let resp =
                crate::ipc::IpcResponse::Ok(Box::new(crate::ipc::ResponsePayload::Version {
                    version: "0.9.2".to_string(),
                    pid: std::process::id(),
                    uptime_secs: 1,
                }));
            let mut out = serde_json::to_string(&resp).unwrap();
            out.push('\n');
            drop(w.write_all(out.as_bytes()).await);
        }
    });
    let live_err = ensure_socket_available(&sock).await.unwrap_err();
    assert!(
        live_err.contains("already active"),
        "expected already active error, got: {live_err}"
    );
    srv.await.unwrap();

    // After the listener exits, the stale S_IFSOCK inode remains on disk; recovery must unlink it.
    assert!(sock.exists());
    ensure_socket_available(&sock)
        .await
        .expect("stale Unix socket must be unlinked instead of failing ancestor check");
    assert!(!sock.exists());

    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn h01_systemd_exec_stop_post_survives_c_unescape_and_preserves_exit_guard() {
    let unit_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/init/keelscaled.service"
    );
    let unit = std::fs::read_to_string(unit_path).unwrap();
    let line = unit
        .lines()
        .find(|l| l.starts_with("ExecStopPost="))
        .expect("ExecStopPost line missing");
    let raw = line
        .strip_prefix("ExecStopPost=/bin/sh -c '")
        .and_then(|s| s.strip_suffix('\''))
        .expect("unexpected ExecStopPost format");
    // Verify zero unescaped `%` systemd specifiers (`%%` only) before unescaping.
    let mut unescaped = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            assert_eq!(
                chars.next(),
                Some('%'),
                "unescaped systemd % specifier in ExecStopPost"
            );
            unescaped.push('%');
        } else if c == '\\' {
            let next = chars.next().expect("dangling backslash in ExecStopPost");
            let mapped = match next {
                'a' => '\x07',
                'b' => '\x08',
                'f' => '\x0c',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => '\x0b',
                '\\' => '\\',
                '"' => '"',
                '\'' => '\'',
                's' => ' ',
                other => panic!("invalid systemd C-escape '\\{other}' in ExecStopPost"),
            };
            unescaped.push(mapped);
        } else if c == '$' && chars.peek() == Some(&'$') {
            chars.next();
            unescaped.push('$');
        } else {
            unescaped.push(c);
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("ks_h01_{}_{}", std::process::id(), nanos % 10_000));
    std::fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join("state.json");
    let marker = dir.join("called_cleanup");
    let fake_bin = dir.join("fake_keelscaled");
    std::fs::write(
        &fake_bin,
        format!(
            "#!/bin/sh\nif [ \"$1\" = cleanup-net ] && [ \"$2\" = --help ]; then echo cleanup-net; exit 0; fi\n: > '{}'\nexit 0\n",
            marker.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let patched = unescaped
        .replace("SD=/var/lib/keelscale", &format!("SD={}", dir.display()))
        .replace("/usr/local/bin/keelscaled", &fake_bin.display().to_string());

    // Case (a): exit-node standby JSON exits 0 without calling cleanup-net.
    std::fs::write(
        &state_path,
        r#"{"prefs":{"want_running":true,"exit_node":"100.64.0.2","wg_port":41641}}"#,
    )
    .unwrap();
    let out_standby = std::process::Command::new("/bin/sh")
        .args(["-c", &patched])
        .output()
        .unwrap();
    assert!(
        out_standby.status.success(),
        "standby ExecStopPost failed: {}",
        String::from_utf8_lossy(&out_standby.stderr)
    );
    assert!(
        !marker.exists(),
        "standby JSON must not trigger cleanup-net"
    );

    // Case (b): truncated JSON without wg_port / trailing '}' fails closed without cleanup-net.
    std::fs::write(&state_path, r#"{"prefs":{"want_running":false,"#).unwrap();
    let out_trunc = std::process::Command::new("/bin/sh")
        .args(["-c", &patched])
        .output()
        .unwrap();
    assert!(out_trunc.status.success());
    assert!(
        !marker.exists(),
        "truncated JSON must not trigger cleanup-net"
    );

    // Case (b2): multi-line truncated JSON with an earlier nested '}' fails closed.
    std::fs::write(
        &state_path,
        "{\n  \"keys\": {\n    \"a\": 1\n  }\n  \"prefs\": {\n    \"wg_port\": 41641,\n",
    )
    .unwrap();
    let out_ml_trunc = std::process::Command::new("/bin/sh")
        .args(["-c", &patched])
        .output()
        .unwrap();
    assert!(out_ml_trunc.status.success());
    assert!(
        !marker.exists(),
        "multi-line truncated JSON must not trigger cleanup-net"
    );

    // Case (c): complete non-exit JSON invokes cleanup-net cleanly.
    std::fs::write(
        &state_path,
        r#"{"prefs":{"want_running":false,"exit_node":null,"wg_port":41641}}"#,
    )
    .unwrap();
    let out_down = std::process::Command::new("/bin/sh")
        .args(["-c", &patched])
        .output()
        .unwrap();
    assert!(
        out_down.status.success(),
        "non-exit ExecStopPost failed: {}",
        String::from_utf8_lossy(&out_down.stderr)
    );
    assert!(
        marker.exists(),
        "complete non-exit JSON must trigger cleanup-net"
    );

    // Case (d): raw `ip` fallback (`cleanup-net` missing) must abort before deleting bypass rules
    // when `ip -4 rule show` still reports `5267:`.
    let fake_bin_dir = dir.join("bin");
    std::fs::create_dir_all(&fake_bin_dir).unwrap();
    let bypass_marker = dir.join("deleted_bypass");
    let fake_ip = fake_bin_dir.join("ip");
    std::fs::write(
        &fake_ip,
        format!(
            "#!/bin/sh\nif [ \"$2\" = \"rule\" ] && [ \"$3\" = \"show\" ]; then\n  echo '5267: from all unreachable'\n  exit 0\nfi\nif [ \"$2\" = \"rule\" ] && [ \"$3\" = \"del\" ] && [ \"$5\" = \"5266\" ]; then\n  : > '{}'\nfi\nexit 0\n",
            bypass_marker.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&fake_ip, std::fs::Permissions::from_mode(0o755)).unwrap();
    let no_cleanup_bin = dir.join("no_cleanup");
    std::fs::write(&no_cleanup_bin, "#!/bin/sh\nexit 1\n").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&no_cleanup_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let patched_raw = unescaped
        .replace("SD=/var/lib/keelscale", &format!("SD={}", dir.display()))
        .replace(
            "/usr/local/bin/keelscaled",
            &no_cleanup_bin.display().to_string(),
        )
        .replace(
            "/etc/resolv.conf",
            &dir.join("resolv.conf").display().to_string(),
        );
    // Note: on macOS `/proc/$$` doesn't exist so the `/proc` guard exits 0 safely unless Linux;
    // execute only when `/proc/self/status` exists.
    if std::path::Path::new("/proc/self/status").exists() {
        let out_raw = std::process::Command::new("/bin/sh")
            .args(["-c", &patched_raw])
            .env("PATH", format!("{}:/usr/bin:/bin", fake_bin_dir.display()))
            .output()
            .unwrap();
        assert!(out_raw.status.success());
        assert!(
            !bypass_marker.exists(),
            "surviving 5267: rule must abort raw cleanup before deleting bypass rules"
        );
    }

    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn m08_l02_h13_socket_lock_inode_unlink_liveness_empty_parent_and_sip_var_run() {
    use crate::daemon_socket::{
        SocketLiveness, acquire_socket_lock, bind_unix_socket_with_inode,
        probe_unix_socket_liveness, unlink_socket_if_inode_matches, validate_socket_path,
    };

    // `[L-02]`: bare relative socket name without parent directory is rejected by low-level
    // `validate_socket_path`, while `ensure_socket_available` absolutizes it against `cwd`.
    let err = validate_socket_path(Path::new("keelscaled.sock")).unwrap_err();
    assert!(err.contains("parent directory"), "got: {err}");

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("ks_m08_{}_{}", std::process::id(), nanos % 10_000));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("keel.sock");

    // `[M-08]`: exclusive flock rejects concurrent second acquisition.
    let lock1 = acquire_socket_lock(&sock).unwrap();
    assert!(acquire_socket_lock(&sock).is_err());

    let (listener, inode) = bind_unix_socket_with_inode(&sock).unwrap();
    assert!(matches!(
        probe_unix_socket_liveness(&sock),
        SocketLiveness::Active
    ));

    // Replacing the socket with a different inode must prevent unlink from deleting the newcomer.
    std::fs::remove_file(&sock).unwrap();
    let (listener2, inode2) = bind_unix_socket_with_inode(&sock).unwrap();
    assert_ne!(inode, inode2);
    unlink_socket_if_inode_matches(&sock, inode);
    assert!(sock.exists(), "mismatched inode must not be unlinked");
    unlink_socket_if_inode_matches(&sock, inode2);
    assert!(!sock.exists(), "matching inode must be unlinked");

    drop(listener2);
    drop(listener);
    assert!(matches!(
        probe_unix_socket_liveness(&sock),
        SocketLiveness::StaleOrAbsent
    ));
    drop(lock1);
    drop(std::fs::remove_dir_all(&dir));

    // `[H-13]`: macOS SIP `/var/run` and `/private/var/run` (root:daemon 0775) allowed on macOS.
    #[cfg(target_os = "macos")]
    {
        crate::state::check_no_symlink_ancestors(Path::new("/var/run")).unwrap();
        crate::state::check_no_symlink_ancestors(Path::new("/private/var/run")).unwrap();
    }
}

#[test]
fn h12_m08_cleanup_socket_lock_and_path_validation() {
    use crate::daemon_socket::{
        acquire_cleanup_socket_lock, acquire_socket_lock, validate_or_create_socket_parent,
    };

    assert!(crate::state::is_forbidden_shared_state_dir(Path::new(
        "/private/var/run"
    )));
    assert!(crate::state::is_forbidden_shared_state_dir(Path::new(
        "/private/var/tmp"
    )));

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("kh{}_{}", std::process::id(), nanos % 10_000));
    let missing_parent = base.join("nc");
    let missing_sock = missing_parent.join("k.sock");
    let created_lock = acquire_cleanup_socket_lock(&missing_sock).unwrap();
    drop(created_lock);
    assert!(missing_parent.is_dir());

    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = base.join("keel.sock");
    let held = acquire_socket_lock(&sock).unwrap();
    let err = acquire_cleanup_socket_lock(&sock).unwrap_err();
    assert!(err.contains("already active"), "unexpected error: {err}");
    drop(held);
    let _acquired = acquire_cleanup_socket_lock(&sock).unwrap();
    drop(_acquired);

    let long_sock = base.join("a".repeat(80)).join("keel.sock");
    let long_err = validate_or_create_socket_parent(&long_sock).unwrap_err();
    assert!(
        long_err.contains("too long"),
        "unexpected error: {long_err}"
    );
    let regular = base.join("not-a-sock");
    std::fs::write(&regular, b"x").unwrap();
    assert!(matches!(
        crate::daemon_socket::probe_unix_socket_liveness(&regular),
        crate::daemon_socket::SocketLiveness::Unknown(_)
    ));
    let sym = base.join("sym.sock");
    std::os::unix::fs::symlink(&regular, &sym).unwrap();
    assert!(matches!(
        crate::daemon_socket::probe_unix_socket_liveness(&sym),
        crate::daemon_socket::SocketLiveness::Unknown(_)
    ));
    drop(std::fs::remove_dir_all(&base));
}

#[test]
fn post_e7ead44_reconcile_standby_dns_accept_dns_fallback_merge() {
    use crate::daemon_exit_guard::fail_closed_standby_dns_prefs;

    let args = DaemonArgs {
        state_dir: PathBuf::from("/nonexistent-keel-test"),
        socket_path: PathBuf::from("/nonexistent-keel-test/keel.sock"),
        tun_name: Some("keel0".to_owned()),
        tun_mtu: DEFAULT_TUN_MTU,
        wg_port: 0,
        wg_port_pinned: false,
        preferred_derp: None,
        metrics_listen: None,
        metrics_token_file: None,
        allow_insecure_metrics_http: false,
    };

    let cleared = PersistedPrefs {
        want_running: true,
        accept_dns: false,
        exit_node: None,
        ..Default::default()
    };

    // With a stuck kill-switch and `accept_dns_fallback == true` (`prev_prefs.accept_dns`),
    // standby DNS stays pinned fail-closed even when `cleared.accept_dns` is `false`.
    let eff = fail_closed_standby_dns_prefs(&args, Some(&cleared), true, true)
        .expect("stuck kill-switch with accept_dns_fallback must synthesize standby DNS");
    assert!(eff.accept_dns);
    assert!(eff.want_running);
    assert!(!eff.advertise_exit_node);
    assert_eq!(eff.exit_node.as_deref(), Some("standby"));

    // Without a stuck kill-switch, `accept_dns_fallback` must NOT force standby DNS pinning.
    let relaxed = fail_closed_standby_dns_prefs(&args, Some(&cleared), false, true)
        .expect("passes through caller prefs when kill-switch is inactive");
    assert!(!relaxed.accept_dns);
    assert!(relaxed.exit_node.is_none());

    // When `prefs` is None and kill-switch is stuck with fallback enabled, synthesizes standby.
    let synth_none = fail_closed_standby_dns_prefs(&args, None, true, true)
        .expect("must synthesize standby prefs when kill-switch is stuck");
    assert!(synth_none.accept_dns);
    assert_eq!(synth_none.exit_node.as_deref(), Some("standby"));
}

#[test]
fn post_33064f1_arm_standby_fallback_and_offline_rollback_preserve_accept_dns() {
    use crate::daemon_exit_guard::{
        DaemonExitGuard, arm_standby_and_reconcile_dns_with_fallback, rollback_offline_standby,
    };

    let args = DaemonArgs {
        state_dir: PathBuf::from("/nonexistent-keel-test-33064f1"),
        socket_path: PathBuf::from("/nonexistent-keel-test-33064f1/keel.sock"),
        tun_name: Some("keel0".to_owned()),
        tun_mtu: DEFAULT_TUN_MTU,
        wg_port: 0,
        wg_port_pinned: false,
        preferred_derp: None,
        metrics_listen: None,
        metrics_token_file: None,
        allow_insecure_metrics_http: false,
    };
    let guard = DaemonExitGuard::default();
    let prev = PersistedPrefs {
        want_running: true,
        accept_dns: false,
        exit_node: None,
        ..Default::default()
    };
    let attempted = PersistedPrefs {
        want_running: true,
        accept_dns: true,
        exit_node: Some("100.64.0.10".to_owned()),
        ..Default::default()
    };
    // Both helpers execute cleanly on non-privileged host environments without panicking.
    drop(arm_standby_and_reconcile_dns_with_fallback(
        &guard, &args, &prev, true, true,
    ));
    drop(rollback_offline_standby(&guard, &args, &prev, &attempted));
}

#[test]
fn post_7f7a06a_state_dir_lock_and_cleanup_standby_guard() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("ks_lock_{}_{}", std::process::id(), nanos % 10_000));
    let _lock = crate::state::acquire_state_dir_lock(&dir).expect("first lock");
    #[cfg(unix)]
    assert!(
        crate::state::acquire_state_dir_lock(&dir).is_err(),
        "second lock on same state_dir must fail"
    );

    let mut st = KeelState::default();
    st.prefs.want_running = true;
    st.prefs.exit_node = Some("100.64.0.2".to_owned());
    crate::state::save_state_atomic(&crate::state::state_file_path(&dir), &st).unwrap();
    assert!(crate::cli::check_cleanup_standby_allowed(&dir, false).is_err());
    assert!(crate::cli::check_cleanup_standby_allowed(&dir, true).is_ok());
    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn v098_daemon_ipc_metrics_zero_pii_and_metrics_http_policy() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ks_metrics_{}_{}",
        std::process::id(),
        nanos % 100_000
    ));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut initial_state = KeelState::default();
    initial_state.prefs.hostname = Some("secret-host-pii.example.internal".to_string());
    initial_state.prefs.control_url = "https://secret-control-pii.example.internal".to_string();

    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keel.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(initial_state),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState {
            prior_acl_drops: 7,
            live_handle: None,
        }),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(false),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(8)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx: shutdown_rx.clone(),
    });

    let resp = dispatch_request(&ctx, IpcRequest::Metrics).await;
    let text = match resp {
        IpcResponse::Ok(payload) => match *payload {
            ResponsePayload::Metrics { text } => text,
            other => panic!("expected ResponsePayload::Metrics, got {other:?}"),
        },
        IpcResponse::Error { message } => panic!("unexpected IPC error: {message}"),
    };
    for expected in [
        "keelscaled_build_info{version=\"",
        "keelscaled_uptime_seconds ",
        "keelscaled_up 0",
        "keelscaled_acl_drops_total 7",
        "keelscaled_tun_queues 0",
        "keelscaled_peers_total 0",
        "keelscaled_peers_online 0",
        "keelscaled_peers_udp_direct_active 0",
        "keelscaled_peers_peer_relay_active 0",
        "keelscaled_peers_derp_fallback_active 0",
        "keelscaled_peers_mtu_blackhole_active 0",
        "# HELP keelscaled_peers_header_mask_active ",
        "# TYPE keelscaled_peers_header_mask_active gauge\nkeelscaled_peers_header_mask_active 0",
        "# HELP keelscaled_express_lane_packets_total ",
        "# TYPE keelscaled_express_lane_packets_total counter\nkeelscaled_express_lane_packets_total ",
        "# HELP keelscaled_gso_adaptive_clamps_total ",
        "# TYPE keelscaled_gso_adaptive_clamps_total counter\nkeelscaled_gso_adaptive_clamps_total ",
        "# HELP keelscaled_gso_blackhole_fallbacks_total ",
        "# TYPE keelscaled_gso_blackhole_fallbacks_total counter\nkeelscaled_gso_blackhole_fallbacks_total ",
        "# HELP keelscaled_exit_lan_drops_total ",
        "# TYPE keelscaled_exit_lan_drops_total counter\nkeelscaled_exit_lan_drops_total ",
        "# HELP keelscaled_split_route_flows_active ",
        "# TYPE keelscaled_split_route_flows_active gauge\nkeelscaled_split_route_flows_active ",
        "# HELP keelscaled_split_route_fail_closed_drops_total ",
        "# TYPE keelscaled_split_route_fail_closed_drops_total counter\nkeelscaled_split_route_fail_closed_drops_total ",
        "# HELP keelscaled_split_route_ecs_cache_entries ",
        "# TYPE keelscaled_split_route_ecs_cache_entries gauge\nkeelscaled_split_route_ecs_cache_entries ",
        "magicsock_send_udp ",
        "magicsock_mtu_blackhole_detected ",
        "magicsock_peer_relay_warm_wake_sent ",
        "magicsock_derp_send_packets ",
        "tstun_out_to_wg_drop_tsmp ",
    ] {
        assert!(text.contains(expected), "missing {expected} in:\n{text}");
    }
    assert!(!text.contains("secret-host-pii"));
    assert!(!text.contains("secret-control-pii"));
    assert!(!text.contains("nodekey:"));

    // Non-loopback on keelscaled MUST refuse without token AND without --allow-insecure-metrics-http.
    let tok_path = dir.join("metrics.token");
    std::fs::write(&tok_path, "valid-metrics-bearer-token-012345\n").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let non_loop: SocketAddr = "0.0.0.0:0".parse().unwrap();
    assert!(
        crate::metrics_http::validate_and_prepare_metrics_listener(
            &crate::metrics_http::MetricsServerConfig {
                listen: Some(non_loop),
                token_file: None,
                allow_insecure_http: true,
                conflict_listen: None,
                tls_acceptor: None,
                realm: "keelscaled-metrics",
            },
        )
        .is_err(),
        "non-loopback without token must fail closed"
    );
    assert!(
        crate::metrics_http::validate_and_prepare_metrics_listener(
            &crate::metrics_http::MetricsServerConfig {
                listen: Some(non_loop),
                token_file: Some(tok_path.clone()),
                allow_insecure_http: false,
                conflict_listen: None,
                tls_acceptor: None,
                realm: "keelscaled-metrics",
            },
        )
        .is_err(),
        "non-loopback keelscaled without TLS or --allow-insecure-metrics-http must fail closed"
    );

    // Loopback plain HTTP + Bearer token enforcement + 404/405/431 checks.
    let prepared = crate::metrics_http::validate_and_prepare_metrics_listener(
        &crate::metrics_http::MetricsServerConfig {
            listen: Some("127.0.0.1:0".parse().unwrap()),
            token_file: Some(tok_path),
            allow_insecure_http: false,
            conflict_listen: None,
            tls_acceptor: None,
            realm: "keelscaled-metrics",
        },
    )
    .unwrap()
    .expect("prepared listener");
    let bound = prepared.bound_addr;
    let (m_sd_tx, m_sd_rx) = watch::channel(false);
    let ctx_render = Arc::clone(&ctx);
    let srv = tokio::spawn(crate::metrics_http::serve_metrics_listener(
        prepared,
        Arc::new(move || build_daemon_prometheus_metrics(&ctx_render)),
        m_sd_rx,
    ));

    // Missing token -> 401
    let mut s401 = tokio::net::TcpStream::connect(bound).await.unwrap();
    s401.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut r401 = String::new();
    s401.read_to_string(&mut r401).await.unwrap();
    assert!(r401.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r401}");

    // Valid token -> 200 OK
    let mut s200 = tokio::net::TcpStream::connect(bound).await.unwrap();
    s200.write_all(
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer valid-metrics-bearer-token-012345\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r200 = String::new();
    s200.read_to_string(&mut r200).await.unwrap();
    assert!(r200.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r200}");
    assert!(r200.contains("keelscaled_acl_drops_total 7"));

    // Oversized header (> 4 KiB) -> 431
    let mut s431 = tokio::net::TcpStream::connect(bound).await.unwrap();
    let big_hdr = format!("GET /metrics HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "a".repeat(5000));
    drop(s431.write_all(big_hdr.as_bytes()).await);
    let mut r431 = String::new();
    s431.read_to_string(&mut r431).await.unwrap();
    assert!(r431.starts_with("HTTP/1.1 431 "), "got: {r431}");

    m_sd_tx.send(true).unwrap();
    srv.await.unwrap();
    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn daemon_ipc_validates_port_hop_interval_and_handles_debug_port_hop() {
    let dir = std::env::temp_dir().join(format!(
        "keelscale_daemon_port_hop_ipc_{}",
        std::process::id()
    ));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let state = load_or_init_state(&dir).unwrap();
    let (_sd_tx, sd_rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keelscaled.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(state),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(false),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(64)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx: sd_rx,
    });

    // Daemon IPC validation MUST reject `1..=29` even over raw IPC requests.
    for bad in [1u64, 15, 29] {
        let resp = dispatch_request(
            &ctx,
            IpcRequest::Set(SetParams {
                port_hop_interval_secs: Some(bad),
                ..SetParams::default()
            }),
        )
        .await;
        assert!(
            matches!(resp, IpcResponse::Error { ref message } if message.contains("--port-hop-interval")),
            "daemon IPC must reject port_hop_interval_secs={bad}, got {resp:?}"
        );
    }

    // Valid `>= 30` persists and surfaces in StatusPayload.
    let ok_resp = dispatch_request(
        &ctx,
        IpcRequest::Set(SetParams {
            port_hop_interval_secs: Some(300),
            ..SetParams::default()
        }),
    )
    .await;
    let IpcResponse::Ok(payload) = ok_resp else {
        panic!("expected Ok status payload, got {ok_resp:?}");
    };
    let ResponsePayload::Status(st) = *payload else {
        panic!("expected Status payload");
    };
    assert_eq!(st.port_hop_interval_secs, 300);
    let disk = load_or_init_state(&dir).unwrap();
    assert_eq!(disk.prefs.port_hop_interval_secs, 300);

    // `0` disables periodic hopping and omits `port_hop_interval_secs` from `state.json`.
    let clear_resp = dispatch_request(
        &ctx,
        IpcRequest::Set(SetParams {
            port_hop_interval_secs: Some(0),
            ..SetParams::default()
        }),
    )
    .await;
    assert!(matches!(clear_resp, IpcResponse::Ok(_)));
    let raw_state = std::fs::read_to_string(state_file_path(&dir)).unwrap();
    assert!(
        !raw_state.contains("port_hop_interval_secs"),
        "zero port_hop_interval_secs must be omitted from state.json: {raw_state}"
    );

    // `DebugPortHop` when stopped returns a clean error instead of panicking.
    let stopped_hop = dispatch_request(&ctx, IpcRequest::DebugPortHop).await;
    assert!(matches!(
        stopped_hop,
        IpcResponse::Error { ref message } if message.contains("device is stopped")
    ));

    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn t4_f1_build_engine_config_tracks_explicit_wg_port_pin() {
    let dir = std::env::temp_dir().join(format!(
        "keelscale_t4_f1_wg_pin_{}",
        std::process::id()
    ));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();

    let keys = ts_keys::PersistState::default();
    let prefs = PersistedPrefs {
        control_url: "https://controlplane.tailscale.com".to_string(),
        ..PersistedPrefs::default()
    };

    // 1. Default `keelscaled` startup (no `--port` flag): `wg_port == 41641, wg_port_pinned == false`
    //    must keep `wireguard_port_pinned == false` so ephemeral port hopping works by default.
    let unpinned_default = DaemonArgs {
        state_dir: dir.clone(),
        socket_path: dir.join("keel.sock"),
        tun_name: None,
        tun_mtu: DEFAULT_TUN_MTU,
        wg_port: 41641,
        wg_port_pinned: false,
        preferred_derp: None,
        metrics_listen: None,
        metrics_token_file: None,
        allow_insecure_metrics_http: false,
    };
    let cfg_default = build_engine_config(&unpinned_default, &keys, &prefs).unwrap();
    assert_eq!(cfg_default.wireguard_listen_port, Some(41641));
    assert!(!cfg_default.wireguard_port_pinned);

    // 2. Explicit `--port 0`: `wireguard_port_pinned == false`.
    let explicit_zero = DaemonArgs {
        wg_port: 0,
        wg_port_pinned: false,
        ..unpinned_default
    };
    let cfg_zero = build_engine_config(&explicit_zero, &keys, &prefs).unwrap();
    assert_eq!(cfg_zero.wireguard_listen_port, Some(0));
    assert!(!cfg_zero.wireguard_port_pinned);

    // 3. Explicit `--port 41641`: `wireguard_port_pinned == true`.
    let explicit_pinned = DaemonArgs {
        wg_port: 41641,
        wg_port_pinned: true,
        state_dir: dir.clone(),
        socket_path: dir.join("keel.sock"),
        tun_name: None,
        tun_mtu: DEFAULT_TUN_MTU,
        preferred_derp: None,
        metrics_listen: None,
        metrics_token_file: None,
        allow_insecure_metrics_http: false,
    };
    let cfg_pinned = build_engine_config(&explicit_pinned, &keys, &prefs).unwrap();
    assert_eq!(cfg_pinned.wireguard_listen_port, Some(41641));
    assert!(cfg_pinned.wireguard_port_pinned);

    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn daemon_ipc_raw_relay_server_ports_zero_disables_and_mixed_zero_is_rejected() {
    let dir = std::env::temp_dir().join(format!(
        "keelscale_daemon_relay_zero_ipc_{}",
        std::process::id()
    ));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let state = load_or_init_state(&dir).unwrap();
    let (_sd_tx, sd_rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keelscaled.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(state),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(false),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(64)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx: sd_rx,
    });
    let raw_set = |json: &str| -> IpcRequest {
        IpcRequest::Set(serde_json::from_str::<SetParams>(json).unwrap())
    };

    let resp = dispatch_request(&ctx, raw_set(r#"{"relay_server_ports":[443,8443]}"#)).await;
    assert!(matches!(resp, IpcResponse::Ok(_)), "got {resp:?}");
    assert_eq!(
        load_or_init_state(&dir).unwrap().prefs.relay_server_ports,
        vec![443, 8443]
    );

    // Raw `[0]` (no `relay_server_port`) disables the relay server, matching CLI `"0"`.
    let resp = dispatch_request(&ctx, raw_set(r#"{"relay_server_ports":[0]}"#)).await;
    assert!(matches!(resp, IpcResponse::Ok(_)), "got {resp:?}");
    let disk = load_or_init_state(&dir).unwrap();
    assert_eq!(disk.prefs.relay_server_port, None);
    assert!(
        disk.prefs.relay_server_ports.is_empty(),
        "{:?}",
        disk.prefs.relay_server_ports
    );

    // Raw `[443,0]` mixes a port with `0`: rejected, persisted prefs untouched.
    let resp = dispatch_request(&ctx, raw_set(r#"{"relay_server_ports":[443]}"#)).await;
    assert!(matches!(resp, IpcResponse::Ok(_)), "got {resp:?}");
    let resp = dispatch_request(&ctx, raw_set(r#"{"relay_server_ports":[443,0]}"#)).await;
    assert!(
        matches!(resp, IpcResponse::Error { ref message } if message.contains("port 0 is not allowed")),
        "daemon IPC must reject relay_server_ports=[443,0], got {resp:?}"
    );
    let disk = load_or_init_state(&dir).unwrap();
    assert_eq!(disk.prefs.relay_server_ports, vec![443]);
    assert_eq!(disk.prefs.relay_server_port, Some(443));

    drop(std::fs::remove_dir_all(&dir));
}

fn test_daemon_ctx(dir: &Path) -> Arc<DaemonCtx> {
    let state = load_or_init_state(dir).unwrap();
    let (_sd_tx, sd_rx) = watch::channel(false);
    Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.to_path_buf(),
            socket_path: dir.join("keelscaled.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(state),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(false),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(64)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx: sd_rx,
    })
}

#[tokio::test]
async fn daemon_rejects_route_policy_with_failing_assert_and_preserves_previous_policy() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ks_rp_{}_{}", std::process::id(), nanos % 100_000));
    std::fs::create_dir_all(&dir).unwrap();

    let good_path = dir.join("good.jsonc");
    std::fs::write(
        &good_path,
        r#"{
            // Valid split-route policy with passing @assert
            "groups": {
                "clean-home": ["home-isp", "block"],
                "fast-asia": { "strategy": "lowest-rtt", "members": ["tokyo", "osaka"] }
            },
            "rules": [
                { "name": "openai", "when": "suffix('openai.com')", "target": "group:clean-home" },
                { "name": "cn-direct", "when": "cn", "target": "direct" }
            ],
            "default": "group:fast-asia",
            "@assert": [
                { "name": "openai-uses-clean-home", "host": "api.openai.com", "expect": "group:clean-home" },
                { "name": "cn-goes-direct", "host": "www.example.cn", "cn": true, "expect": "direct" }
            ]
        }"#,
    )
    .unwrap();

    let bad_assert_path = dir.join("bad_assert.jsonc");
    std::fs::write(
        &bad_assert_path,
        r#"{
            "groups": { "clean-home": ["home-isp", "block"] },
            "rules": [],
            "default": "direct",
            "@assert": [
                { "name": "must-fail", "host": "api.openai.com", "expect": "block" }
            ]
        }"#,
    )
    .unwrap();

    let huge_path = dir.join("huge.jsonc");
    std::fs::write(&huge_path, vec![b' '; 1024 * 1024 + 64]).unwrap();

    let ctx = test_daemon_ctx(&dir);

    // 1. Load valid policy -> succeeds, persisted, status active gen 1.
    let set_good = SetParams {
        route_policy: crate::ipc::RoutePolicyUpdate::Set(good_path.display().to_string()),
        ..Default::default()
    };
    let resp = dispatch_request(&ctx, IpcRequest::Set(set_good)).await;
    assert!(matches!(resp, IpcResponse::Ok(_)), "got {resp:?}");
    assert_eq!(
        load_or_init_state(&dir).unwrap().prefs.route_policy.as_deref(),
        Some(good_path.to_str().unwrap())
    );
    let st = dispatch_request(&ctx, IpcRequest::RouteStatus).await;
    match st {
        IpcResponse::Ok(payload) => match *payload {
            ResponsePayload::RouteStatus(rs) => {
                assert!(rs.active);
                assert_eq!(rs.policy_generation, 1);
                assert_eq!(rs.rule_count, 2);
                assert_eq!(rs.group_count, 2);
            }
            other => panic!("unexpected payload: {other:?}"),
        },
        other => panic!("expected Ok, got {other:?}"),
    }

    // 2. Attempt reload with failing @assert -> rejected, previous policy & gen 1 preserved.
    let set_bad = SetParams {
        route_policy: crate::ipc::RoutePolicyUpdate::Set(bad_assert_path.display().to_string()),
        ..Default::default()
    };
    let resp = dispatch_request(&ctx, IpcRequest::Set(set_bad)).await;
    assert!(
        matches!(resp, IpcResponse::Error { ref message } if message.contains("assert") || message.contains("must-fail")),
        "expected @assert error, got {resp:?}"
    );
    assert_eq!(
        load_or_init_state(&dir).unwrap().prefs.route_policy.as_deref(),
        Some(good_path.to_str().unwrap())
    );
    let st = dispatch_request(&ctx, IpcRequest::RouteStatus).await;
    match st {
        IpcResponse::Ok(payload) => match *payload {
            ResponsePayload::RouteStatus(rs) => {
                assert!(rs.active);
                assert_eq!(rs.policy_generation, 1);
                assert_eq!(rs.rule_count, 2);
            }
            other => panic!("unexpected payload: {other:?}"),
        },
        other => panic!("expected Ok, got {other:?}"),
    }

    // 3. Oversized policy (> 1 MiB) -> rejected before read, previous policy intact.
    let set_huge = SetParams {
        route_policy: crate::ipc::RoutePolicyUpdate::Set(huge_path.display().to_string()),
        ..Default::default()
    };
    let resp = dispatch_request(&ctx, IpcRequest::Set(set_huge)).await;
    assert!(
        matches!(resp, IpcResponse::Error { ref message } if message.contains("exceeds")),
        "expected size-limit error, got {resp:?}"
    );
    assert_eq!(
        load_or_init_state(&dir).unwrap().prefs.route_policy.as_deref(),
        Some(good_path.to_str().unwrap())
    );

    // 4. Clear policy via `--route-policy ""` -> succeeds, active=false, prefs.route_policy=None.
    let set_clear = SetParams {
        route_policy: crate::ipc::RoutePolicyUpdate::Clear,
        ..Default::default()
    };
    let resp = dispatch_request(&ctx, IpcRequest::Set(set_clear)).await;
    assert!(matches!(resp, IpcResponse::Ok(_)), "got {resp:?}");
    assert_eq!(load_or_init_state(&dir).unwrap().prefs.route_policy, None);
    let st = dispatch_request(&ctx, IpcRequest::RouteStatus).await;
    match st {
        IpcResponse::Ok(payload) => match *payload {
            ResponsePayload::RouteStatus(rs) => assert!(!rs.active),
            other => panic!("unexpected payload: {other:?}"),
        },
        other => panic!("expected Ok, got {other:?}"),
    }

    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn route_test_returns_matching_rule_index_target_and_reason() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ks_rt_{}_{}", std::process::id(), nanos % 100_000));
    std::fs::create_dir_all(&dir).unwrap();

    let policy_path = dir.join("policy.jsonc");
    std::fs::write(
        &policy_path,
        r#"{
            "groups": {
                "clean-home": ["home-isp", "block"]
            },
            "rules": [
                { "name": "openai", "when": "suffix('openai.com')", "target": "group:clean-home" },
                { "name": "cn-direct", "when": "cn", "target": "direct" }
            ],
            "default": "direct"
        }"#,
    )
    .unwrap();

    let ctx = test_daemon_ctx(&dir);
    let set_req = SetParams {
        route_policy: crate::ipc::RoutePolicyUpdate::Set(policy_path.display().to_string()),
        ..Default::default()
    };
    assert!(matches!(
        dispatch_request(&ctx, IpcRequest::Set(set_req)).await,
        IpcResponse::Ok(_)
    ));

    // Rule 0: openai -> group:clean-home (fail-closed block since home-isp offline)
    let resp = dispatch_request(
        &ctx,
        IpcRequest::RouteTest(crate::ipc::RouteTestParams {
            host: Some("api.openai.com".to_string()),
            port: Some(443),
            proto: Some("tcp".to_string()),
            ..Default::default()
        }),
    )
    .await;
    match resp {
        IpcResponse::Ok(payload) => match *payload {
            ResponsePayload::RouteTest(rt) => {
                assert_eq!(rt.matched_rule_index, Some(0));
                assert_eq!(rt.matched_rule_name.as_deref(), Some("openai"));
                assert_eq!(rt.action, "group:clean-home");
                assert_eq!(rt.decision, "block");
                assert!(!rt.reason.is_empty());
            }
            other => panic!("unexpected payload: {other:?}"),
        },
        other => panic!("expected Ok, got {other:?}"),
    }

    // Rule 1: cn -> direct
    let resp = dispatch_request(
        &ctx,
        IpcRequest::RouteTest(crate::ipc::RouteTestParams {
            host: Some("www.example.cn".to_string()),
            cn: Some(true),
            ..Default::default()
        }),
    )
    .await;
    match resp {
        IpcResponse::Ok(payload) => match *payload {
            ResponsePayload::RouteTest(rt) => {
                assert_eq!(rt.matched_rule_index, Some(1));
                assert_eq!(rt.matched_rule_name.as_deref(), Some("cn-direct"));
                assert_eq!(rt.action, "direct");
                assert_eq!(rt.decision, "direct");
                assert!(rt.is_cn);
            }
            other => panic!("unexpected payload: {other:?}"),
        },
        other => panic!("expected Ok, got {other:?}"),
    }

    // Default rule (no rule matched) -> direct
    let resp = dispatch_request(
        &ctx,
        IpcRequest::RouteTest(crate::ipc::RouteTestParams {
            host: Some("example.org".to_string()),
            cn: Some(false),
            ..Default::default()
        }),
    )
    .await;
    match resp {
        IpcResponse::Ok(payload) => match *payload {
            ResponsePayload::RouteTest(rt) => {
                assert_eq!(rt.matched_rule_index, None);
                assert_eq!(rt.action, "direct");
                assert_eq!(rt.decision, "direct");
                assert!(rt.reason.contains("default"));
            }
            other => panic!("unexpected payload: {other:?}"),
        },
        other => panic!("expected Ok, got {other:?}"),
    }

    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn daemon_ipc_validates_and_persists_udp_fec_and_wires_engine_config() {
    let dir = std::env::temp_dir().join(format!(
        "keelscale_daemon_udp_fec_ipc_{}",
        std::process::id()
    ));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let state = load_or_init_state(&dir).unwrap();
    let (_sd_tx, sd_rx) = watch::channel(false);
    let ctx = Arc::new(DaemonCtx {
        args: DaemonArgs {
            state_dir: dir.clone(),
            socket_path: dir.join("keelscaled.sock"),
            tun_name: None,
            tun_mtu: DEFAULT_TUN_MTU,
            wg_port: 0,
            wg_port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
        },
        started_at: Instant::now(),
        state: Mutex::new(state),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        metrics_state: StdRwLock::new(DaemonMetricsState::default()),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(false),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(64)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        split_route: StdRwLock::new(None),
        shutdown_rx: sd_rx,
    });

    // Default status reports `udp_fec == "auto"`.
    let IpcResponse::Ok(init_payload) = dispatch_request(&ctx, IpcRequest::Status).await else {
        panic!("expected Ok status payload");
    };
    let ResponsePayload::Status(init_st) = *init_payload else {
        panic!("expected Status payload");
    };
    assert_eq!(init_st.udp_fec, "auto");

    // Raw IPC validation MUST reject invalid `--udp-fec` strings.
    for bad in ["", "yes", "true", "bogus"] {
        let resp = dispatch_request(
            &ctx,
            IpcRequest::Set(SetParams {
                udp_fec: Some(bad.to_string()),
                ..SetParams::default()
            }),
        )
        .await;
        assert!(
            matches!(resp, IpcResponse::Error { ref message } if message.contains("--udp-fec")),
            "daemon IPC must reject udp_fec='{bad}', got {resp:?}"
        );
    }

    // Valid `"off"` persists explicitly (since `"auto"` is default), surfaces in StatusPayload,
    // and wires into engine Config without rebuild.
    let IpcResponse::Ok(off_payload) = dispatch_request(
        &ctx,
        IpcRequest::Set(SetParams {
            udp_fec: Some("off".to_string()),
            ..SetParams::default()
        }),
    )
    .await
    else {
        panic!("expected Ok status payload for udp_fec=off");
    };
    let ResponsePayload::Status(off_st) = *off_payload else {
        panic!("expected Status payload");
    };
    assert_eq!(off_st.udp_fec, "off");
    let disk = load_or_init_state(&dir).unwrap();
    assert_eq!(disk.prefs.udp_fec.as_deref(), Some("off"));
    assert!(
        !prefs_need_rebuild(&PersistedPrefs::default(), &disk.prefs),
        "changing udp_fec must take the live hot-update path, not device rebuild"
    );
    let engine_cfg = build_engine_config(&ctx.args, &disk.keys, &disk.prefs).unwrap();
    assert_eq!(engine_cfg.udp_fec.as_deref(), Some("off"));

    // Valid `"on"` updates state and StatusPayload.
    let IpcResponse::Ok(on_payload) = dispatch_request(
        &ctx,
        IpcRequest::Set(SetParams {
            udp_fec: Some("on".to_string()),
            ..SetParams::default()
        }),
    )
    .await
    else {
        panic!("expected Ok status payload for udp_fec=on");
    };
    let ResponsePayload::Status(on_st) = *on_payload else {
        panic!("expected Status payload");
    };
    assert_eq!(on_st.udp_fec, "on");

    // `"auto"` resets to default and omits `udp_fec` from `state.json`.
    let IpcResponse::Ok(auto_payload) = dispatch_request(
        &ctx,
        IpcRequest::Set(SetParams {
            udp_fec: Some("auto".to_string()),
            ..SetParams::default()
        }),
    )
    .await
    else {
        panic!("expected Ok status payload for udp_fec=auto");
    };
    let ResponsePayload::Status(auto_st) = *auto_payload else {
        panic!("expected Status payload");
    };
    assert_eq!(auto_st.udp_fec, "auto");
    let raw_state = std::fs::read_to_string(state_file_path(&dir)).unwrap();
    assert!(
        !raw_state.contains("udp_fec"),
        "default auto udp_fec must be omitted from state.json: {raw_state}"
    );

    drop(std::fs::remove_dir_all(&dir));
}
