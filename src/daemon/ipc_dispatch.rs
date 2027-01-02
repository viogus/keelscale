//! Unix-socket IPC client handler, request dispatcher, and `up` / `set` preference update flows
//! for [`super::run_daemon`].

use super::*;

pub(super) async fn handle_client(ctx: Arc<DaemonCtx>, stream: UnixStream) -> Result<(), String> {
    const MAX_IPC_REQUEST_BYTES: u64 = 64 * 1024;

    let cred = stream
        .peer_cred()
        .map_err(|e| format!("read IPC peer credentials: {e}"))?;
    let daemon_uid = current_euid();
    let authorized = is_authorized_ipc_uid(cred.uid(), daemon_uid);

    if !authorized {
        let (_reader, mut writer) = stream.into_split();
        let err_resp = IpcResponse::Error {
            message: "permission denied: root or daemon owner required".to_string(),
        };
        write_response(&mut writer, &err_resp).await?;
        return Ok(());
    }

    let _permit = tokio::time::timeout(Duration::from_secs(2), ctx.ipc_sem.clone().acquire_owned())
        .await
        .map_err(|_| "IPC concurrency limit saturated".to_string())?
        .map_err(|_| "IPC semaphore closed".to_string())?;

    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader.take(MAX_IPC_REQUEST_BYTES));
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), lines.read_line(&mut line))
        .await
        .map_err(|_| "timed out reading IPC request".to_string())?
        .map_err(|e| format!("read IPC frame: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    if n as u64 >= MAX_IPC_REQUEST_BYTES && !line.ends_with('\n') {
        line.zeroize();
        let err_resp = IpcResponse::Error {
            message: format!("IPC request exceeded {MAX_IPC_REQUEST_BYTES} byte limit"),
        };
        write_response(&mut writer, &err_resp).await?;
        return Ok(());
    }

    let parsed = serde_json::from_str::<IpcRequest>(line.trim_end());
    line.zeroize();
    let req = match parsed {
        Ok(req) => req,
        Err(e) => {
            let err_resp = IpcResponse::Error {
                message: format!("invalid IPC request: {e}"),
            };
            write_response(&mut writer, &err_resp).await?;
            return Ok(());
        }
    };

    let resp = dispatch_request(&ctx, req).await;
    write_response(&mut writer, &resp).await
}

async fn write_response(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &IpcResponse,
) -> Result<(), String> {
    let mut encoded =
        serde_json::to_string(resp).map_err(|e| format!("encode IPC response: {e}"))?;
    encoded.push('\n');
    writer
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| format!("write IPC response: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush IPC response: {e}"))?;
    Ok(())
}

pub(super) async fn dispatch_request(ctx: &Arc<DaemonCtx>, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::Version => IpcResponse::Ok(Box::new(ResponsePayload::Version {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            uptime_secs: ctx.started_at.elapsed().as_secs(),
        })),
        IpcRequest::Status => match build_status(ctx).await {
            Ok(status) => IpcResponse::Ok(Box::new(ResponsePayload::Status(Box::new(status)))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::Netcheck { refresh } => match build_netcheck(ctx, refresh).await {
            Ok(report) => IpcResponse::Ok(Box::new(ResponsePayload::Netcheck(report))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::PingOnce {
            target,
            timeout_ms,
            direct_only,
        } => match handle_ping_once(
            ctx,
            &target,
            Duration::from_millis(timeout_ms),
            direct_only,
        )
        .await
        {
            Ok(payload) => IpcResponse::Ok(Box::new(ResponsePayload::PingOnce(payload))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::VerifyPeerKey { node_key } => {
            let key = ts_keys::NodePublicKey::from(node_key);
            let admitted = handle_verify_peer_key(ctx, key).await;
            IpcResponse::Ok(Box::new(ResponsePayload::VerifyPeerKey { admitted }))
        }
        IpcRequest::Up(mut params) => {
            let auth = params.auth_key.take().map(SecretString::from);
            match handle_up(ctx, &params, auth).await {
                Ok(status) => IpcResponse::Ok(Box::new(ResponsePayload::Status(Box::new(status)))),
                Err(message) => IpcResponse::Error { message },
            }
        }
        IpcRequest::Set(params) => match handle_set(ctx, &params).await {
            Ok(status) => IpcResponse::Ok(Box::new(ResponsePayload::Status(Box::new(status)))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::WhoIs { target } => match handle_whois(ctx, &target).await {
            Ok(payload) => IpcResponse::Ok(Box::new(ResponsePayload::WhoIs(payload))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::PathDiag { target, probe } => match handle_path_diag(ctx, &target, probe).await
        {
            Ok(payload) => IpcResponse::Ok(Box::new(ResponsePayload::PathDiag(Box::new(payload)))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::AclDrops { clear } => match handle_acl_drops(ctx, clear).await {
            Ok(payload) => IpcResponse::Ok(Box::new(ResponsePayload::AclDrops(payload))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::DebugPortHop => match handle_debug_port_hop(ctx).await {
            Ok(payload) => IpcResponse::Ok(Box::new(ResponsePayload::PortHop(payload))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::RouteTest(params) => match route_ops::handle_route_test(ctx, &params) {
            Ok(payload) => IpcResponse::Ok(Box::new(ResponsePayload::RouteTest(payload))),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::RouteStatus => IpcResponse::Ok(Box::new(ResponsePayload::RouteStatus(
            route_ops::handle_route_status(ctx),
        ))),
        IpcRequest::Metrics => IpcResponse::Ok(Box::new(ResponsePayload::Metrics {
            text: build_daemon_prometheus_metrics(ctx),
        })),
        IpcRequest::Down => {
            let _lifecycle = ctx.lifecycle_lock.lock().await;
            let (pre_down_prefs_val, _) = lock_state_recover_prefs(ctx);
            let pre_down_prefs = Some(pre_down_prefs_val);
            {
                let write_guard = Arc::clone(&ctx.state_write_lock).lock_owned().await;
                let snapshot = {
                    let st = ctx
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut next = st.clone();
                    next.prefs.want_running = false;
                    next
                };
                {
                    let st = snapshot;
                    let state_path = state_file_path(&ctx.args.state_dir);
                    let ctx_for_write = Arc::clone(ctx);
                    let write_res = tokio::task::spawn_blocking(move || {
                        let _guard = write_guard;
                        let res = save_state_atomic(&state_path, &st);
                        if res.is_ok() {
                            let mut st_guard = ctx_for_write
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            st_guard.prefs.want_running = false;
                            ctx_for_write.state.clear_poison();
                            drop(st_guard);
                        }
                        res
                    })
                    .await;
                    match write_res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            tracing::error!(error = %err, "persisting want_running=false failed; refusing teardown");
                            return IpcResponse::Error {
                                message: format!("failed to persist want_running=false: {err}"),
                            };
                        }
                        Err(err) => {
                            tracing::error!(
                                error = %err,
                                "persisting want_running=false blocking task panicked; refusing teardown"
                            );
                            return IpcResponse::Error {
                                message: format!("failed to persist want_running=false: {err}"),
                            };
                        }
                    }
                }
            }
            ctx.auto_boot_cancelled.store(true, Ordering::Release);
            ctx.env_auto_boot_active.store(false, Ordering::Release);
            if teardown_device_and_exit_guard_non_preserving(ctx, pre_down_prefs.as_ref()).await {
                return IpcResponse::Error {
                    message: "tailnet session stopped, but exit-node kill-switch rules could not be fully removed (host remains fail-closed)".to_string(),
                };
            }
            IpcResponse::Ok(Box::new(ResponsePayload::Message {
                message: "keelscaled stopped tailnet session".to_string(),
            }))
        }
    }
}

pub(super) struct UpReauthPlan {
    pub(super) auth: Option<SecretString>,
    pub(super) explicit_reauth: bool,
}

pub(super) fn resolve_up_reauth_plan(
    force_reauth: Option<bool>,
    has_logged_in: bool,
    switching_existing_server: bool,
    cli_auth: Option<SecretString>,
    daemon_env_auth: impl FnOnce() -> Option<SecretString>,
) -> Result<UpReauthPlan, String> {
    let logged_in_on_target = has_logged_in && !switching_existing_server;
    let allow_daemon_env_on_force = !switching_existing_server;
    let allow_daemon_env_bootstrap = !has_logged_in && !switching_existing_server;

    match force_reauth {
        Some(true) => {
            let auth = cli_auth
                .or_else(|| allow_daemon_env_on_force.then(daemon_env_auth).flatten())
                .ok_or_else(|| {
                    "cannot --force-reauth without an auth key: set KEEL_AUTHKEY (or TS_AUTHKEY) in the environment"
                        .to_string()
                })?;
            Ok(UpReauthPlan {
                auth: Some(auth),
                explicit_reauth: true,
            })
        }
        Some(false) => {
            if logged_in_on_target {
                Ok(UpReauthPlan {
                    auth: None,
                    explicit_reauth: false,
                })
            } else {
                Ok(UpReauthPlan {
                    auth: cli_auth
                        .or_else(|| allow_daemon_env_bootstrap.then(daemon_env_auth).flatten()),
                    explicit_reauth: false,
                })
            }
        }
        None => {
            let auth =
                cli_auth.or_else(|| allow_daemon_env_bootstrap.then(daemon_env_auth).flatten());
            let explicit_reauth = auth.is_some() && logged_in_on_target;
            Ok(UpReauthPlan {
                auth,
                explicit_reauth,
            })
        }
    }
}

struct ParsedPrefInputs {
    tags: Option<Vec<String>>,
    routes: Option<Vec<ipnet::IpNet>>,
    parsed_exit: Option<bool>,
    exit_selector: Option<keelscale_engine::ExitNodeSelector>,
    exit_pref: Option<String>,
    relay_static_endpoints: Option<Vec<SocketAddr>>,
    path_policy: Option<keelscale_engine::PathPolicy>,
    relay_cost_permille: Option<Option<u32>>,
    port_hop_interval_secs: Option<u64>,
    udp_fec: Option<keelscale_engine::FecMode>,
}

#[allow(clippy::too_many_arguments)]
async fn parse_pref_inputs(
    ctx: &Arc<DaemonCtx>,
    advertise_tags: Option<&[String]>,
    advertise_routes: Option<&[String]>,
    exit_node: &ExitNodeUpdate,
    control_url_filter: Option<&str>,
    relay_static_endpoints: Option<&[String]>,
    path_policy: Option<&str>,
    relay_cost: RelayCostUpdate,
    port_hop_interval_secs: Option<u64>,
    udp_fec: Option<&str>,
) -> Result<ParsedPrefInputs, String> {
    let tags = advertise_tags.map(parse_advertise_tags_arg).transpose()?;
    let mut routes = None;
    let mut parsed_exit = None;
    if let Some(raw_routes) = advertise_routes {
        let (nets, exit) = parse_advertise_routes_arg(raw_routes)?;
        routes = Some(nets);
        parsed_exit = Some(exit);
    }
    let (exit_selector, exit_pref) =
        validate_exit_node_for_update(ctx, exit_node, control_url_filter).await?;
    let relay_static_endpoints = relay_static_endpoints
        .map(parse_relay_static_endpoints_arg)
        .transpose()?;
    let path_policy = path_policy.map(parse_path_policy_arg).transpose()?;
    let relay_cost_permille = match relay_cost {
        RelayCostUpdate::Keep => None,
        RelayCostUpdate::Auto => Some(None),
        RelayCostUpdate::Permille(v) => Some(Some(validate_relay_cost_permille(v)?)),
    };
    let port_hop_interval_secs = validate_port_hop_interval_ipc(port_hop_interval_secs)?;
    let udp_fec = udp_fec.map(parse_udp_fec_arg).transpose()?;
    Ok(ParsedPrefInputs {
        tags,
        routes,
        parsed_exit,
        exit_selector,
        exit_pref,
        relay_static_endpoints,
        path_policy,
        relay_cost_permille,
        port_hop_interval_secs,
        udp_fec,
    })
}

async fn validate_exit_node_for_update(
    ctx: &Arc<DaemonCtx>,
    exit_node: &ExitNodeUpdate,
    control_url_filter: Option<&str>,
) -> Result<(Option<keelscale_engine::ExitNodeSelector>, Option<String>), String> {
    let ExitNodeUpdate::Set(raw) = exit_node else {
        return Ok((None, None));
    };
    let live_status = {
        let guard = ctx.device.read().await;
        match guard.as_ref() {
            Some(running)
                if control_url_filter.is_none_or(|u| same_control_url(u, &running.control_url)) =>
            {
                running.device.status().await.ok()
            }
            _ => None,
        }
    };
    let (sel, persisted) = validate_exit_node_target_with_pref(raw, live_status.as_ref())?;
    Ok((Some(sel), Some(persisted)))
}

#[allow(clippy::too_many_arguments)]
fn apply_common_pref_patch(
    next: &mut PersistedPrefs,
    hostname: Option<&str>,
    advertise_exit_node: Option<bool>,
    accept_routes: Option<bool>,
    accept_dns: Option<bool>,
    snat_subnet_routes: Option<bool>,
    exit_node: &ExitNodeUpdate,
    exit_node_allow_lan_access: Option<bool>,
    exit_node_allow_host_lan: Option<bool>,
    preferred_derp: DerpPinUpdate,
    shields_up: Option<bool>,
    relay_port_patch: (RelayPortUpdate, &[u16]),
    allow_private_relay_addrs: Option<bool>,
    parsed: &ParsedPrefInputs,
) -> Result<(), String> {
    if let Some(host) = hostname {
        next.hostname = (!host.trim().is_empty()).then(|| host.trim().to_string());
    }
    if let Some(ref tags) = parsed.tags {
        next.advertise_tags = tags.clone();
    }
    if let Some(ref routes) = parsed.routes {
        next.advertise_routes = routes.clone();
    }
    if let Some(exit) = advertise_exit_node {
        next.advertise_exit_node = exit;
    } else if parsed.parsed_exit == Some(true) {
        next.advertise_exit_node = true;
    }
    if let Some(v) = accept_routes {
        next.accept_routes = v;
    }
    if let Some(v) = accept_dns {
        next.accept_dns = v;
    }
    if let Some(v) = snat_subnet_routes {
        next.snat_subnet_routes = v;
    }
    match exit_node {
        ExitNodeUpdate::Keep => {}
        ExitNodeUpdate::Clear => next.exit_node = None,
        ExitNodeUpdate::Set(_) => next.exit_node = parsed.exit_pref.clone(),
    }
    if let Some(allow_lan) = exit_node_allow_lan_access {
        next.exit_node_allow_lan_access = allow_lan;
    }
    if let Some(allow_host_lan) = exit_node_allow_host_lan {
        next.exit_node_allow_host_lan = allow_host_lan;
    }
    match preferred_derp {
        DerpPinUpdate::Keep => {}
        DerpPinUpdate::Auto => next.preferred_derp = None,
        DerpPinUpdate::Pin(id) => next.preferred_derp = Some(id),
    }
    if let Some(shields) = shields_up {
        next.shields_up = shields;
    }
    let (relay_server_port, relay_server_ports) = relay_port_patch;
    if relay_server_ports.contains(&0) {
        return Err("invalid --relay-server-ports: port 0 is not allowed in a port list".into());
    }
    let mut clean_ports = Vec::with_capacity(relay_server_ports.len());
    for &p in relay_server_ports {
        if !clean_ports.contains(&p) {
            if clean_ports.len() >= ts_magicsock::MAX_RELAY_ADDR_PORTS {
                return Err(format!(
                    "--relay-server-ports exceeds maximum of {} ports",
                    ts_magicsock::MAX_RELAY_ADDR_PORTS
                ));
            }
            clean_ports.push(p);
        }
    }
    match (relay_server_port, clean_ports.is_empty()) {
        (RelayPortUpdate::Keep, true) => {}
        (RelayPortUpdate::Disable, _) => {
            next.relay_server_port = None;
            next.relay_server_ports.clear();
        }
        (RelayPortUpdate::Port(0), true) => {
            next.relay_server_port = None;
            next.relay_server_ports.clear();
        }
        (RelayPortUpdate::Port(p), true) => {
            next.relay_server_port = Some(p);
            next.relay_server_ports = vec![p];
        }
        (_, false) => {
            next.relay_server_port = clean_ports.first().copied();
            next.relay_server_ports = clean_ports;
        }
    }
    if let Some(ref eps) = parsed.relay_static_endpoints {
        next.relay_server_static_endpoints = eps.clone();
    }
    if let Some(allow_priv) = allow_private_relay_addrs {
        next.allow_private_relay_addrs = allow_priv;
    }
    if let Some(policy) = parsed.path_policy {
        next.path_policy = Some(policy.as_str().to_string());
    }
    if let Some(cost_opt) = parsed.relay_cost_permille {
        next.relay_cost_permille = cost_opt;
    }
    if let Some(hop_secs) = parsed.port_hop_interval_secs {
        next.port_hop_interval_secs = hop_secs;
    }
    if let Some(fec) = parsed.udp_fec {
        next.udp_fec = match fec {
            keelscale_engine::FecMode::Auto => None,
            mode => Some(mode.as_str().to_string()),
        };
    }
    if next.advertise_exit_node && next.exit_node.is_some() {
        return Err(
            "cannot use --exit-node while --advertise-exit-node=true (pass --exit-node=none first)"
                .to_string(),
        );
    }
    Ok(())
}

pub(super) fn prefs_need_rebuild(old: &PersistedPrefs, next: &PersistedPrefs) -> bool {
    let forward_mode = |p: &PersistedPrefs| {
        p.advertise_exit_node || (p.snat_subnet_routes && !p.advertise_routes.is_empty())
    };
    let url_changed = !same_control_url(&old.control_url, &next.control_url);
    url_changed
        || (old.hostname != next.hostname && (next.hostname.is_none() || old.hostname.is_none()))
        || old.advertise_tags != next.advertise_tags
        || old.advertise_exit_node != next.advertise_exit_node
        || old.snat_subnet_routes != next.snat_subnet_routes
        || forward_mode(old) != forward_mode(next)
        || old.preferred_derp != next.preferred_derp
        || old.shields_up != next.shields_up
        || old.exit_node_allow_host_lan != next.exit_node_allow_host_lan
}

async fn commit_prefs_to_state(
    ctx: &Arc<DaemonCtx>,
    next_prefs: &PersistedPrefs,
) -> Result<(), String> {
    let write_guard = Arc::clone(&ctx.state_write_lock).lock_owned().await;
    let st = {
        let st_guard = ctx
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut candidate = st_guard.clone();
        candidate.prefs = next_prefs.clone();
        candidate
    };
    let state_path = state_file_path(&ctx.args.state_dir);
    let ctx_for_write = Arc::clone(ctx);
    let next_prefs_for_commit = next_prefs.clone();
    tokio::task::spawn_blocking(move || {
        let _guard = write_guard;
        let res = save_state_atomic(&state_path, &st);
        if res.is_ok() {
            let mut st_guard = ctx_for_write
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st_guard.prefs = next_prefs_for_commit;
            ctx_for_write.state.clear_poison();
            drop(st_guard);
        }
        res
    })
    .await
    .map_err(|e| format!("state persistence blocking task panicked: {e}"))?
}

async fn apply_live_update_with_commit(
    ctx: &Arc<DaemonCtx>,
    prev_prefs: &PersistedPrefs,
    next_prefs: &PersistedPrefs,
    exit_selector: Option<keelscale_engine::ExitNodeSelector>,
) -> Result<(), String> {
    let (magic_suffix, tun_dns_handled) = {
        let mut guard = ctx.device.write().await;
        let running = guard
            .as_mut()
            .ok_or_else(|| "device stopped unexpectedly during live update".to_string())?;
        apply_live_prefs_update(
            &ctx.args.state_dir,
            running,
            prev_prefs,
            next_prefs,
            exit_selector,
        )
        .await?;
        if let Err(err) = apply_live_identity_update(running, prev_prefs, next_prefs).await {
            let prev_exit_selector = prev_prefs
                .exit_node
                .as_deref()
                .and_then(|raw| validate_exit_node_target(raw, None).ok());
            drop(
                apply_live_prefs_update(
                    &ctx.args.state_dir,
                    running,
                    next_prefs,
                    prev_prefs,
                    prev_exit_selector,
                )
                .await,
            );
            return Err(err);
        }
        let suffix = running
            .device
            .status()
            .await
            .ok()
            .and_then(|s| s.magic_dns_suffix);
        let dns_handled = running.device.tun_dns_handled();
        (suffix, dns_handled)
    };
    if next_prefs.exit_node.is_some() && !next_prefs.accept_dns {
        tracing::warn!(
            "exit node is enabled while --accept-dns=false: host DNS queries will use local OS resolvers instead of the exit node (pass --accept-dns=true for full exit-node DNS capture)"
        );
    }
    // `[H-15]` Apply and verify resolv.conf policy BEFORE committing `next_prefs` to disk, failing
    // closed and rolling back live prefs/identity if DNS setup fails under exit mode + accept-dns.
    if let Err(err) = resolv::apply_dns_with_tun_split_dns(
        &ctx.args.state_dir,
        next_prefs.accept_dns,
        magic_suffix.as_deref(),
        tun_dns_handled,
        next_prefs.exit_node.is_some(),
    ) {
        if !next_prefs.advertise_exit_node
            && next_prefs.exit_node.is_some()
            && next_prefs.accept_dns
        {
            let prev_exit_selector = prev_prefs
                .exit_node
                .as_deref()
                .and_then(|raw| validate_exit_node_target(raw, None).ok());
            let mut guard = ctx.device.write().await;
            if let Some(running) = guard.as_mut() {
                drop(apply_live_identity_update(running, next_prefs, prev_prefs).await);
                drop(
                    apply_live_prefs_update(
                        &ctx.args.state_dir,
                        running,
                        next_prefs,
                        prev_prefs,
                        prev_exit_selector,
                    )
                    .await,
                );
            }
            return Err(format!(
                "configuring exit-node resolv.conf failed (fail-closed): {err}"
            ));
        }
        tracing::warn!(error = %err, "applying resolv.conf policy failed");
    }
    if let Err(err) = commit_prefs_to_state(ctx, next_prefs).await {
        let prev_exit_selector = prev_prefs
            .exit_node
            .as_deref()
            .and_then(|raw| validate_exit_node_target(raw, None).ok());
        let (prev_suffix, prev_dns_handled) = {
            let mut guard = ctx.device.write().await;
            if let Some(running) = guard.as_mut() {
                drop(apply_live_identity_update(running, next_prefs, prev_prefs).await);
                drop(
                    apply_live_prefs_update(
                        &ctx.args.state_dir,
                        running,
                        next_prefs,
                        prev_prefs,
                        prev_exit_selector,
                    )
                    .await,
                );
                let s = running
                    .device
                    .status()
                    .await
                    .ok()
                    .and_then(|st| st.magic_dns_suffix);
                (s, running.device.tun_dns_handled())
            } else {
                (magic_suffix, tun_dns_handled)
            }
        };
        drop(resolv::apply_dns_with_tun_split_dns(
            &ctx.args.state_dir,
            prev_prefs.accept_dns,
            prev_suffix.as_deref(),
            prev_dns_handled,
            prev_prefs.exit_node.is_some(),
        ));
        return Err(err);
    }
    Ok(())
}

async fn rebuild_device_with_rollback(
    ctx: &Arc<DaemonCtx>,
    has_running: bool,
    prev_prefs: &PersistedPrefs,
    next_prefs: &PersistedPrefs,
    auth: Option<SecretString>,
    explicit_reauth: bool,
) -> Result<(), String> {
    if let Err((err, standby_already_reconciled)) =
        start_or_replace_device_with_prefs_inner(ctx, auth, Some(next_prefs), explicit_reauth).await
    {
        // A failed rebuild already tore down the previous device (and with it `keel0`, `table
        // 5280` and the exit-node kill switch). `ctx.state.prefs` was never overwritten with
        // the unproven `next_prefs`, so restoring brings back `prev_prefs` cleanly without
        // leaking broken prefs onto disk via key-sync saves.
        if has_running && !err.starts_with("daemon shutting down") {
            if let Err(re) = start_or_replace_device(ctx, None).await {
                tracing::error!(error = %re, "restoring previous device after failed rebuild also failed");
                if !is_permanent_boot_error(&re) && prev_prefs.want_running {
                    ctx.auto_boot_cancelled.store(false, Ordering::Release);
                    spawn_boot_retry_loop(Arc::clone(ctx), None);
                }
            } else {
                tracing::warn!("rebuild failed; restored previous device configuration");
            }
        } else if !has_running
            && !standby_already_reconciled
            && !err.starts_with("daemon shutting down")
            && let Err(re) = crate::daemon_exit_guard::rollback_offline_standby(
                &ctx.exit_guard,
                &ctx.args,
                prev_prefs,
                next_prefs,
            )
        {
            tracing::error!(error = %re, "restoring standby exit guard after failed offline rebuild failed");
        }
        return Err(err);
    }
    Ok(())
}

pub(super) async fn handle_up(
    ctx: &Arc<DaemonCtx>,
    params: &UpParams,
    auth: Option<SecretString>,
) -> Result<StatusPayload, String> {
    let _lifecycle = ctx.lifecycle_lock.lock().await;

    if let Some(ref url_str) = params.control_url {
        drop(
            parse_validated_control_url(url_str)
                .map_err(|e| format!("invalid --login-server URL '{url_str}': {e}"))?,
        );
    }

    let parsed = parse_pref_inputs(
        ctx,
        params.advertise_tags.as_deref(),
        params.advertise_routes.as_deref(),
        &params.exit_node,
        params.control_url.as_deref(),
        params.relay_server_static_endpoints.as_deref(),
        params.path_policy.as_deref(),
        params.relay_cost_permille,
        params.port_hop_interval_secs,
        params.udp_fec.as_deref(),
    )
    .await?;
    let prepared_route_policy =
        route_ops::prepare_route_policy_update(ctx, &params.route_policy).await?;

    let (need_rebuild, switching_existing_server, prev_prefs, next_prefs) = {
        let st = ctx
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev_has_identity = st.prefs.has_logged_in
            || st.keys.old_node_key.is_some()
            || st.keys.old_node_private_key.is_some();
        let old = st.prefs.clone();
        let mut next = old.clone();

        if let Some(ref url_str) = params.control_url
            && !same_control_url(&old.control_url, url_str)
        {
            next.control_url = url_str.trim().to_string();
        }
        apply_common_pref_patch(
            &mut next,
            params.hostname.as_deref(),
            params.advertise_exit_node,
            params.accept_routes,
            params.accept_dns,
            params.snat_subnet_routes,
            &params.exit_node,
            params.exit_node_allow_lan_access,
            params.exit_node_allow_host_lan,
            params.preferred_derp,
            None,
            (params.relay_server_port, &params.relay_server_ports),
            params.allow_private_relay_addrs,
            &parsed,
        )?;
        match &prepared_route_policy {
            route_ops::PreparedRoutePolicy::Keep => {}
            route_ops::PreparedRoutePolicy::Clear => next.route_policy = None,
            route_ops::PreparedRoutePolicy::Load { path, .. } => {
                next.route_policy = Some(path.clone())
            }
        }
        next.want_running = true;

        let url_changed = !same_control_url(&old.control_url, &next.control_url);
        let need_rebuild = prefs_need_rebuild(&old, &next);
        (need_rebuild, prev_has_identity && url_changed, old, next)
    };

    let reauth_plan = resolve_up_reauth_plan(
        params.force_reauth,
        prev_prefs.has_logged_in,
        switching_existing_server,
        auth,
        read_authkey_env,
    )?;

    let prev_route_policy = route_ops::snapshot_active_route_policy(ctx);
    route_ops::apply_prepared_route_policy(ctx, prepared_route_policy).await?;
    let has_running = ctx.device.read().await.is_some();
    let apply_res = if !has_running
        || need_rebuild
        || reauth_plan.explicit_reauth
        || reauth_plan.auth.is_some()
    {
        rebuild_device_with_rollback(
            ctx,
            has_running,
            &prev_prefs,
            &next_prefs,
            reauth_plan.auth,
            reauth_plan.explicit_reauth,
        )
        .await
    } else {
        apply_live_update_with_commit(ctx, &prev_prefs, &next_prefs, parsed.exit_selector).await
    };
    if let Err(err) = apply_res {
        route_ops::restore_active_route_policy(ctx, prev_route_policy).await;
        return Err(err);
    }

    ctx.auto_boot_cancelled.store(false, Ordering::Release);
    build_status(ctx).await
}

pub(super) async fn handle_set(
    ctx: &Arc<DaemonCtx>,
    params: &SetParams,
) -> Result<StatusPayload, String> {
    if params.is_empty() {
        return Err(
            "no preference updates supplied; run `keel set --help` for options".to_string(),
        );
    }

    let _lifecycle = ctx.lifecycle_lock.lock().await;

    let parsed = parse_pref_inputs(
        ctx,
        params.advertise_tags.as_deref(),
        params.advertise_routes.as_deref(),
        &params.exit_node,
        None,
        params.relay_server_static_endpoints.as_deref(),
        params.path_policy.as_deref(),
        params.relay_cost_permille,
        params.port_hop_interval_secs,
        params.udp_fec.as_deref(),
    )
    .await?;
    let prepared_route_policy =
        route_ops::prepare_route_policy_update(ctx, &params.route_policy).await?;

    let (need_rebuild, prev_prefs, next_prefs) = {
        let st = ctx
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old = st.prefs.clone();
        let mut next = old.clone();
        apply_common_pref_patch(
            &mut next,
            params.hostname.as_deref(),
            params.advertise_exit_node,
            params.accept_routes,
            params.accept_dns,
            params.snat_subnet_routes,
            &params.exit_node,
            params.exit_node_allow_lan_access,
            params.exit_node_allow_host_lan,
            params.preferred_derp,
            params.shields_up,
            (params.relay_server_port, &params.relay_server_ports),
            params.allow_private_relay_addrs,
            &parsed,
        )?;
        match &prepared_route_policy {
            route_ops::PreparedRoutePolicy::Keep => {}
            route_ops::PreparedRoutePolicy::Clear => next.route_policy = None,
            route_ops::PreparedRoutePolicy::Load { path, .. } => {
                next.route_policy = Some(path.clone())
            }
        }
        let need_rebuild = prefs_need_rebuild(&old, &next);
        (need_rebuild, old, next)
    };

    let prev_route_policy = route_ops::snapshot_active_route_policy(ctx);
    route_ops::apply_prepared_route_policy(ctx, prepared_route_policy).await?;
    let has_running = ctx.device.read().await.is_some();
    let apply_res: Result<(), String> = if !has_running {
        // `[M-07]`, `[L-07]`: Arm or update the offline Linux/FreeBSD exit-node standby
        // kill-switch AND standby DNS pin BEFORE committing `next_prefs` to disk, failing closed
        // and rolling back if either fails.
        if let Err(err) = ctx.exit_guard.ensure_standby(&ctx.args, &next_prefs) {
            if let Err(re) = crate::daemon_exit_guard::rollback_offline_standby(
                &ctx.exit_guard,
                &ctx.args,
                &prev_prefs,
                &next_prefs,
            ) {
                tracing::error!(error = %re, "rolling back offline standby after ensure_standby failure failed");
            }
            Err(err)
        } else if let Err(err) =
            crate::daemon_exit_guard::try_reconcile_standby_dns(&ctx.args, Some(&next_prefs))
        {
            if let Err(re) = crate::daemon_exit_guard::rollback_offline_standby(
                &ctx.exit_guard,
                &ctx.args,
                &prev_prefs,
                &next_prefs,
            ) {
                tracing::error!(error = %re, "rolling back offline standby after DNS pin failure failed");
            }
            Err(format!("standby exit DNS pinning failed: {err}"))
        } else if let Err(err) = commit_prefs_to_state(ctx, &next_prefs).await {
            if let Err(re) = crate::daemon_exit_guard::rollback_offline_standby(
                &ctx.exit_guard,
                &ctx.args,
                &prev_prefs,
                &next_prefs,
            ) {
                tracing::error!(error = %re, "rolling back offline standby after prefs commit failure failed");
            }
            Err(err)
        } else {
            Ok(())
        }
    } else if need_rebuild {
        rebuild_device_with_rollback(ctx, true, &prev_prefs, &next_prefs, None, false).await
    } else {
        apply_live_update_with_commit(ctx, &prev_prefs, &next_prefs, parsed.exit_selector).await
    };
    if let Err(err) = apply_res {
        route_ops::restore_active_route_policy(ctx, prev_route_policy).await;
        return Err(err);
    }

    build_status(ctx).await
}
