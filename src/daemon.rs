//! `keelscaled` daemon lifecycle, Unix socket IPC server, and engine wiring.

use std::{
    net::{IpAddr, SocketAddr},
    os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use keelscale_engine::{Config, Device, RegistrationError};
use secrecy::SecretString;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Mutex as AsyncMutex, RwLock, Semaphore, watch},
};
use zeroize::Zeroize as _;

use crate::{
    ipc::{
        DerpPinUpdate, ExitNodeUpdate, IpcRequest, IpcResponse, RelayCostUpdate, RelayPortUpdate,
        ResponsePayload, SetParams, StatusPayload, UpParams, current_euid, is_authorized_ipc_uid,
        send_request_with_timeout,
    },
    resolv,
    state::{
        DEFAULT_TUN_MTU, KeelState, PersistedPrefs, load_or_init_state, save_state_atomic,
        state_file_path,
    },
};

mod queries;
use queries::*;

pub struct DaemonArgs {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub tun_name: Option<String>,
    pub tun_mtu: u16,
    pub wg_port: u16,
    pub preferred_derp: Option<u16>,
}

struct RunningDevice {
    device: Device,
    key_persist_cancel_tx: watch::Sender<bool>,
    persist_ack: Arc<keelscale_engine::PersistAckGuard>,
    key_persist_task: tokio::task::JoinHandle<()>,
    control_url: String,
    tun_name: String,
    tun_mtu: u16,
    accept_routes: bool,
    accept_dns: bool,
    snat_subnet_routes: bool,
    advertise_routes: Vec<ipnet::IpNet>,
    advertise_exit_node: bool,
    exit_node: Option<String>,
    exit_node_allow_lan_access: bool,
}

struct DaemonCtx {
    args: DaemonArgs,
    started_at: Instant,
    state: Mutex<KeelState>,
    state_write_lock: Arc<AsyncMutex<()>>,
    device: RwLock<Option<RunningDevice>>,
    lifecycle_lock: AsyncMutex<()>,
    starting: AtomicBool,
    auto_boot_cancelled: AtomicBool,
    env_auto_boot_active: AtomicBool,
    ipc_sem: Arc<Semaphore>,
    exit_guard: crate::daemon_exit_guard::DaemonExitGuard,
    shutdown_rx: watch::Receiver<bool>,
}

struct StartingGuard<'a>(&'a AtomicBool);

impl<'a> StartingGuard<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for StartingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub async fn run_daemon(mut args: DaemonArgs) -> Result<(), String> {
    crate::state::validate_no_dot_components(&args.state_dir, "state directory")?;
    crate::state::validate_no_dot_components(&args.socket_path, "socket path")?;
    args.state_dir = crate::state::strip_trailing_slashes(&args.state_dir).to_path_buf();
    args.socket_path = crate::state::strip_trailing_slashes(&args.socket_path).to_path_buf();
    let mut initial_state = load_or_init_state(&args.state_dir)?;
    initial_state.prefs.wg_port = args.wg_port;
    if let Some(ref tun) = args.tun_name {
        initial_state.prefs.tun_name = tun.clone();
    } else {
        initial_state.prefs.tun_name = "userspace".to_string();
    }
    if initial_state.prefs.advertise_exit_node && initial_state.prefs.exit_node.is_some() {
        tracing::warn!("clearing persisted exit_node because advertise_exit_node is enabled");
        initial_state.prefs.exit_node = None;
    }
    if let Some(derp) = args.preferred_derp {
        initial_state.prefs.preferred_derp = Some(derp);
    }

    ensure_socket_available(&args.socket_path).await?;
    let listener = bind_unix_socket(&args.socket_path)?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let ctx = Arc::new(DaemonCtx {
        args,
        started_at: Instant::now(),
        state: Mutex::new(initial_state),
        state_write_lock: Arc::new(AsyncMutex::new(())),
        device: RwLock::new(None),
        lifecycle_lock: AsyncMutex::new(()),
        starting: AtomicBool::new(false),
        auto_boot_cancelled: AtomicBool::new(false),
        env_auto_boot_active: AtomicBool::new(false),
        ipc_sem: Arc::new(Semaphore::new(64)),
        exit_guard: crate::daemon_exit_guard::DaemonExitGuard::default(),
        shutdown_rx: shutdown_rx.clone(),
    });

    // Optional daemon-level env key fallback (`KEEL_AUTHKEY` preferred over `TS_AUTHKEY`).
    // Once a node has already logged in, respect persisted `want_running` and avoid re-using
    // bootstrap env auth keys across restarts or after explicit `keel down`.
    let env_auth = read_authkey_env();
    let (has_logged_in, want_running, mut boot_prefs) = {
        let st = ctx
            .state
            .lock()
            .map_err(|_| "state lock poisoned".to_string())?;
        (
            st.prefs.has_logged_in,
            st.prefs.want_running,
            st.prefs.clone(),
        )
    };

    if (has_logged_in && want_running) || (!has_logged_in && env_auth.is_some()) {
        if !has_logged_in && env_auth.is_some() {
            ctx.env_auto_boot_active.store(true, Ordering::Release);
        }
        boot_prefs.want_running = true;
        if let Err(err) = crate::daemon_exit_guard::arm_standby_and_reconcile_dns(
            &ctx.exit_guard,
            &ctx.args,
            &boot_prefs,
        ) {
            tracing::error!(error = %err, "arming boot exit-node standby kill-switch failed");
        }
        let auth = if has_logged_in { None } else { env_auth };
        spawn_boot_retry_loop(Arc::clone(&ctx), auth);
    } else {
        crate::daemon_exit_guard::reconcile_standby_dns(&ctx.args, None);
    }

    tracing::info!(
        socket = %ctx.args.socket_path.display(),
        state_dir = %ctx.args.state_dir.display(),
        "keelscaled listening"
    );

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("shutdown signal received; tearing down keelscaled");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let ctx = Arc::clone(&ctx);
                        tokio::spawn(async move {
                            if let Err(err) = handle_client(ctx, stream).await {
                                tracing::debug!(error = %err, "IPC connection ended");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Unix socket accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    let _lifecycle = ctx.lifecycle_lock.lock().await;
    let preserve_standby = if !ctx.auto_boot_cancelled.load(Ordering::Acquire) {
        ctx.state.lock().ok().and_then(|st| {
            (st.prefs.has_logged_in
                && st.prefs.want_running
                && crate::daemon_exit_guard::standby_exit_host_routes(&ctx.args, &st.prefs)
                    .is_some())
            .then(|| st.prefs.clone())
        })
    } else {
        None
    };
    if let Some(ref prefs) = preserve_standby {
        shutdown_device_preserving(&ctx, Some(prefs)).await;
        drop(crate::daemon_exit_guard::arm_standby_and_reconcile_dns(
            &ctx.exit_guard,
            &ctx.args,
            prefs,
        ));
        ctx.exit_guard.disarm_handoff_to_running_device();
    } else {
        shutdown_device(&ctx).await;
        ctx.exit_guard.teardown();
    }
    drop(std::fs::remove_file(&ctx.args.socket_path));
    Ok(())
}

async fn ensure_socket_available(socket_path: &Path) -> Result<(), String> {
    crate::state::validate_no_dot_components(socket_path, "socket path")?;
    let socket_path = crate::state::strip_trailing_slashes(socket_path);
    let parent_for_check = match socket_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => std::borrow::Cow::Borrowed(p),
        _ => std::borrow::Cow::Owned(
            std::env::current_dir()
                .map_err(|e| format!("resolve cwd for {}: {e}", socket_path.display()))?,
        ),
    };
    crate::state::check_no_symlink_ancestors(&parent_for_check)?;
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if crate::state::is_forbidden_shared_state_dir(parent) {
            return Err(format!(
                "refusing shared system directory {} as socket parent",
                parent.display()
            ));
        }
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlinked socket parent {}",
                        parent.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "socket parent {} is not a directory",
                        parent.display()
                    ));
                }
                let mode = meta.permissions().mode();
                if mode & 0o002 != 0 {
                    return Err(format!(
                        "refusing world-writable socket parent {} (mode {:o})",
                        parent.display(),
                        mode & 0o7777
                    ));
                }
                let euid = current_euid();
                if !is_authorized_ipc_uid(meta.uid(), euid) {
                    return Err(format!(
                        "refusing untrusted socket parent {} owned by uid {} (expected root or uid {})",
                        parent.display(),
                        meta.uid(),
                        euid
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::state::create_dirs_private_stepwise(parent)?;
                crate::state::fchmod_private_dir(parent)?;
            }
            Err(e) => return Err(format!("stat socket parent {}: {e}", parent.display())),
        }
        if crate::state::is_keel_owned_dir_name(parent) {
            crate::state::fchmod_private_dir(parent)?;
        }
    }

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to replace non-socket path {}",
                    socket_path.display()
                ));
            }
            let euid = current_euid();
            if !is_authorized_ipc_uid(meta.uid(), euid) {
                return Err(format!(
                    "refusing existing socket {} owned by untrusted uid {} (expected root or uid {})",
                    socket_path.display(),
                    meta.uid(),
                    euid
                ));
            }
            match send_request_with_timeout(
                socket_path,
                &IpcRequest::Version,
                Duration::from_secs(2),
            )
            .await
            {
                Ok(_) => {
                    return Err(format!(
                        "another keelscaled instance is already active on {}",
                        socket_path.display()
                    ));
                }
                Err(_) => {
                    std::fs::remove_file(socket_path).map_err(|e| {
                        format!("remove stale socket {}: {e}", socket_path.display())
                    })?;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat socket {}: {e}", socket_path.display())),
    }
    Ok(())
}

fn bind_unix_socket(socket_path: &Path) -> Result<UnixListener, String> {
    crate::state::validate_no_dot_components(socket_path, "socket path")?;
    let socket_path = crate::state::strip_trailing_slashes(socket_path);
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "socket path has no parent directory: {}",
                socket_path.display()
            )
        })?;
    let rng = ring::rand::SystemRandom::new();
    let (stage_dir, stage_sock) = {
        use ring::rand::SecureRandom as _;
        let mut chosen = None;
        for _ in 0..8 {
            let mut rnd = [0u8; 8];
            rng.fill(&mut rnd)
                .map_err(|_| "generate random Unix socket stage suffix".to_string())?;
            let sd = parent.join(format!(
                ".kb.{}.{:016x}",
                std::process::id(),
                u64::from_ne_bytes(rnd)
            ));
            let ss = sd.join("s");
            // Keep well below `sockaddr_un::sun_path` (~104 bytes on macOS / 108 on Linux).
            if ss.as_os_str().len() >= 98 {
                return Err(format!(
                    "socket path too long for atomic 0700 staging: {}",
                    socket_path.display()
                ));
            }
            match std::fs::DirBuilder::new().mode(0o700).create(&sd) {
                Ok(()) => {
                    chosen = Some((sd, ss));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "create atomic 0700 stage dir {}: {e}",
                        sd.display()
                    ));
                }
            }
        }
        chosen.ok_or_else(|| "exhausted random Unix socket stage dir attempts".to_string())?
    };
    let bind_res = (|| -> Result<UnixListener, String> {
        std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 stage dir {}: {e}", stage_dir.display()))?;
        let listener = UnixListener::bind(&stage_sock)
            .map_err(|e| format!("bind Unix socket {}: {e}", stage_sock.display()))?;
        std::fs::set_permissions(&stage_sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 socket {}: {e}", stage_sock.display()))?;
        std::fs::rename(&stage_sock, socket_path).map_err(|e| {
            format!(
                "publish socket {} -> {}: {e}",
                stage_sock.display(),
                socket_path.display()
            )
        })?;
        Ok(listener)
    })();
    drop(std::fs::remove_file(&stage_sock));
    drop(std::fs::remove_dir(&stage_dir));
    bind_res
}

#[cfg(test)]
fn is_trusted_existing_ipc_socket(socket_path: &Path) -> Result<bool, String> {
    let meta = std::fs::symlink_metadata(socket_path)
        .map_err(|e| format!("stat socket {}: {e}", socket_path.display()))?;
    if !meta.file_type().is_socket() {
        return Ok(false);
    }
    Ok(is_authorized_ipc_uid(meta.uid(), current_euid()))
}

async fn handle_client(ctx: Arc<DaemonCtx>, stream: UnixStream) -> Result<(), String> {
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

async fn dispatch_request(ctx: &Arc<DaemonCtx>, req: IpcRequest) -> IpcResponse {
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
        IpcRequest::PingOnce { target, timeout_ms } => {
            match handle_ping_once(ctx, &target, Duration::from_millis(timeout_ms)).await {
                Ok(payload) => IpcResponse::Ok(Box::new(ResponsePayload::PingOnce(payload))),
                Err(message) => IpcResponse::Error { message },
            }
        }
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
        IpcRequest::Down => {
            ctx.auto_boot_cancelled.store(true, Ordering::Release);
            ctx.env_auto_boot_active.store(false, Ordering::Release);
            let _lifecycle = ctx.lifecycle_lock.lock().await;
            {
                let write_guard = Arc::clone(&ctx.state_write_lock).lock_owned().await;
                let snapshot = ctx.state.lock().ok().map(|st| {
                    let mut next = st.clone();
                    next.prefs.want_running = false;
                    next
                });
                if let Some(st) = snapshot {
                    let state_path = state_file_path(&ctx.args.state_dir);
                    let ctx_for_write = Arc::clone(ctx);
                    let write_res = tokio::task::spawn_blocking(move || {
                        let _guard = write_guard;
                        let res = save_state_atomic(&state_path, &st);
                        if let Ok(mut st_guard) = ctx_for_write.state.lock() {
                            st_guard.prefs.want_running = false;
                        }
                        res
                    })
                    .await;
                    match write_res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            tracing::warn!(error = %err, "persisting want_running=false failed");
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "persisting want_running=false blocking task panicked"
                            );
                        }
                    }
                }
            }
            shutdown_device(ctx).await;
            ctx.exit_guard.teardown();
            IpcResponse::Ok(Box::new(ResponsePayload::Message {
                message: "keelscaled stopped tailnet session".to_string(),
            }))
        }
    }
}

fn parse_advertise_tags_arg(raw_tags: &[String]) -> Result<Vec<String>, String> {
    let trimmed: Vec<&str> = raw_tags
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if trimmed.len() == 1 && trimmed[0].eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for tag in trimmed {
        let Some(name) = tag.strip_prefix("tag:") else {
            return Err(format!(
                "invalid --advertise-tags entry '{tag}': tags must start with 'tag:'"
            ));
        };
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return Err(format!(
                "invalid --advertise-tags entry '{tag}': tag name must not be empty"
            ));
        };
        if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!(
                "invalid --advertise-tags entry '{tag}': tag name must start with an ASCII letter and contain only ASCII letters, digits, or '-'"
            ));
        }
        if !out.iter().any(|existing| existing == tag) {
            out.push(tag.to_string());
        }
    }
    Ok(out)
}

fn parse_advertise_routes_arg(raw_routes: &[String]) -> Result<(Vec<ipnet::IpNet>, bool), String> {
    let trimmed: Vec<&str> = raw_routes
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if trimmed.len() == 1 && trimmed[0].eq_ignore_ascii_case("none") {
        return Ok((Vec::new(), false));
    }
    let mut nets = Vec::new();
    let mut exit = false;
    for entry in trimmed {
        let net: ipnet::IpNet = entry
            .parse()
            .map_err(|e| format!("invalid --advertise-routes CIDR '{entry}': {e}"))?;
        if net.prefix_len() == 0 {
            exit = true;
        } else if net.prefix_len() == 1 {
            return Err(format!(
                "invalid --advertise-routes CIDR '{entry}': use --advertise-exit-node instead of split-default /1 route"
            ));
        } else if ts_control::is_forbidden_non_exit_prefix(&net) {
            return Err(format!(
                "invalid --advertise-routes CIDR '{entry}': overlaps reserved/host-local address space"
            ));
        } else {
            nets.push(net.trunc());
        }
    }
    Ok((nets, exit))
}

fn parse_validated_control_url(raw: &str) -> Result<url::Url, String> {
    let parsed = raw.trim().parse::<url::Url>().map_err(|e| e.to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || parsed.path() != "/"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(
            "expected origin http:// or https:// URL with host and no subpath, credentials, query, or fragment"
                .to_string(),
        );
    }
    Ok(parsed)
}

fn same_control_url(a: &str, b: &str) -> bool {
    match (a.trim().parse::<url::Url>(), b.trim().parse::<url::Url>()) {
        (Ok(ua), Ok(ub)) => ua == ub,
        _ => a.trim() == b.trim(),
    }
}

struct UpReauthPlan {
    auth: Option<SecretString>,
    explicit_reauth: bool,
}

fn resolve_up_reauth_plan(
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
    Ok(ParsedPrefInputs {
        tags,
        routes,
        parsed_exit,
        exit_selector,
        exit_pref,
        relay_static_endpoints,
        path_policy,
        relay_cost_permille,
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
    preferred_derp: DerpPinUpdate,
    shields_up: Option<bool>,
    relay_server_port: RelayPortUpdate,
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
    match preferred_derp {
        DerpPinUpdate::Keep => {}
        DerpPinUpdate::Auto => next.preferred_derp = None,
        DerpPinUpdate::Pin(id) => next.preferred_derp = Some(id),
    }
    if let Some(shields) = shields_up {
        next.shields_up = shields;
    }
    match relay_server_port {
        RelayPortUpdate::Keep => {}
        RelayPortUpdate::Disable => next.relay_server_port = None,
        RelayPortUpdate::Port(p) => next.relay_server_port = (p != 0).then_some(p),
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
    if next.advertise_exit_node && next.exit_node.is_some() {
        return Err(
            "cannot use --exit-node while --advertise-exit-node=true (pass --exit-node=none first)"
                .to_string(),
        );
    }
    Ok(())
}

fn prefs_need_rebuild(old: &PersistedPrefs, next: &PersistedPrefs) -> bool {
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
            .map_err(|_| "state lock poisoned".to_string())?;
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
        if res.is_ok()
            && let Ok(mut st_guard) = ctx_for_write.state.lock()
        {
            st_guard.prefs = next_prefs_for_commit;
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
    if let Err(err) =
        start_or_replace_device_with_prefs(ctx, auth, Some(next_prefs), explicit_reauth).await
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
            && !err.starts_with("daemon shutting down")
            && let Err(re) = crate::daemon_exit_guard::arm_standby_and_reconcile_dns(
                &ctx.exit_guard,
                &ctx.args,
                prev_prefs,
            )
        {
            tracing::error!(error = %re, "restoring standby exit guard after failed offline rebuild failed");
        }
        return Err(err);
    }
    Ok(())
}

async fn handle_up(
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
    )
    .await?;

    let (need_rebuild, switching_existing_server, prev_prefs, next_prefs) = {
        let st = ctx
            .state
            .lock()
            .map_err(|_| "state lock poisoned".to_string())?;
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
            params.preferred_derp,
            None,
            params.relay_server_port,
            params.allow_private_relay_addrs,
            &parsed,
        )?;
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

    let has_running = ctx.device.read().await.is_some();
    if !has_running || need_rebuild || reauth_plan.explicit_reauth || reauth_plan.auth.is_some() {
        rebuild_device_with_rollback(
            ctx,
            has_running,
            &prev_prefs,
            &next_prefs,
            reauth_plan.auth,
            reauth_plan.explicit_reauth,
        )
        .await?;
    } else {
        apply_live_update_with_commit(ctx, &prev_prefs, &next_prefs, parsed.exit_selector).await?;
    }

    ctx.auto_boot_cancelled.store(false, Ordering::Release);
    build_status(ctx).await
}

async fn handle_set(ctx: &Arc<DaemonCtx>, params: &SetParams) -> Result<StatusPayload, String> {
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
    )
    .await?;

    let (need_rebuild, prev_prefs, next_prefs) = {
        let st = ctx
            .state
            .lock()
            .map_err(|_| "state lock poisoned".to_string())?;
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
            params.preferred_derp,
            params.shields_up,
            params.relay_server_port,
            params.allow_private_relay_addrs,
            &parsed,
        )?;
        let need_rebuild = prefs_need_rebuild(&old, &next);
        (need_rebuild, old, next)
    };

    let has_running = ctx.device.read().await.is_some();
    if !has_running {
        // `[M-07]`, `[L-07]`: Arm or update the offline Linux/FreeBSD exit-node standby
        // kill-switch AND standby DNS pin BEFORE committing `next_prefs` to disk, failing closed
        // and rolling back if either fails.
        if let Err(err) = ctx.exit_guard.ensure_standby(&ctx.args, &next_prefs) {
            crate::daemon_exit_guard::reconcile_dns_after_ensure_error(
                &ctx.exit_guard,
                &ctx.args,
                &prev_prefs,
                &next_prefs,
            );
            return Err(err);
        }
        if let Err(err) =
            crate::daemon_exit_guard::try_reconcile_standby_dns(&ctx.args, Some(&next_prefs))
        {
            crate::daemon_exit_guard::rollback_offline_standby(
                &ctx.exit_guard,
                &ctx.args,
                &prev_prefs,
                &next_prefs,
            );
            return Err(format!("standby exit DNS pinning failed: {err}"));
        }
        if let Err(err) = commit_prefs_to_state(ctx, &next_prefs).await {
            crate::daemon_exit_guard::rollback_offline_standby(
                &ctx.exit_guard,
                &ctx.args,
                &prev_prefs,
                &next_prefs,
            );
            return Err(err);
        }
    } else if need_rebuild {
        rebuild_device_with_rollback(ctx, true, &prev_prefs, &next_prefs, None, false).await?;
    } else {
        apply_live_update_with_commit(ctx, &prev_prefs, &next_prefs, parsed.exit_selector).await?;
    }

    build_status(ctx).await
}

/// Apply hostname / advertised-subnet changes on the live device (no rebuild). Only called when
/// forwarding mode is unchanged (see `need_rebuild`), so the engine's structural forwarder flags
/// stay valid. Runs `set_advertise_routes` first and `set_hostname` second; if `set_hostname`
/// fails, the advertised routes change is rolled back cleanly.
async fn apply_live_identity_update(
    running: &mut RunningDevice,
    prev: &PersistedPrefs,
    next: &PersistedPrefs,
) -> Result<(), String> {
    let mut changed_routes = false;
    if prev.advertise_routes != next.advertise_routes {
        running
            .device
            .set_advertise_routes(next.advertise_routes.clone())
            .await
            .map_err(|e| format!("apply --advertise-routes: {e}"))?;
        running.advertise_routes = next.advertise_routes.clone();
        changed_routes = true;
    }
    if prev.hostname != next.hostname
        && let Some(host) = next.hostname.clone()
        && let Err(e) = running.device.set_hostname(host).await
    {
        if changed_routes {
            if let Err(re) = running
                .device
                .set_advertise_routes(prev.advertise_routes.clone())
                .await
            {
                tracing::warn!(error = %re, "reverting live advertise_routes failed");
            } else {
                running.advertise_routes = prev.advertise_routes.clone();
            }
        }
        return Err(format!("apply --hostname: {e}"));
    }
    Ok(())
}

async fn apply_live_prefs_update(
    state_dir: &Path,
    running: &mut RunningDevice,
    prev: &PersistedPrefs,
    next: &PersistedPrefs,
    exit_selector: Option<keelscale_engine::ExitNodeSelector>,
) -> Result<(), String> {
    let mut changed_relay_srv = false;
    let mut changed_path_policy = false;
    let mut changed_allow_lan = false;
    let mut changed_exit = false;
    let mut changed_routes = false;

    if prev.relay_server_port != next.relay_server_port
        || prev.relay_server_static_endpoints != next.relay_server_static_endpoints
    {
        running
            .device
            .set_relay_server(
                next.relay_server_port,
                next.relay_server_static_endpoints.clone(),
            )
            .await
            .map_err(|e| format!("apply --relay-server-port: {e}"))?;
        changed_relay_srv = true;
    }

    if prev.path_policy != next.path_policy
        || prev.relay_cost_permille != next.relay_cost_permille
        || prev.allow_private_relay_addrs != next.allow_private_relay_addrs
    {
        let policy = next
            .path_policy
            .as_deref()
            .map(parse_path_policy_arg)
            .transpose()?
            .unwrap_or_default();
        if let Err(e) = running
            .device
            .set_path_policy(
                policy,
                next.relay_cost_permille,
                next.allow_private_relay_addrs,
            )
            .await
        {
            if changed_relay_srv {
                drop(
                    running
                        .device
                        .set_relay_server(
                            prev.relay_server_port,
                            prev.relay_server_static_endpoints.clone(),
                        )
                        .await,
                );
            }
            return Err(format!("apply --path-policy: {e}"));
        }
        changed_path_policy = true;
    }

    async fn revert_relay_and_policy(
        running: &mut RunningDevice,
        prev: &PersistedPrefs,
        changed_relay_srv: bool,
        changed_path_policy: bool,
    ) {
        if changed_path_policy {
            let prev_pol = prev
                .path_policy
                .as_deref()
                .and_then(|s| parse_path_policy_arg(s).ok())
                .unwrap_or_default();
            let _ = running
                .device
                .set_path_policy(
                    prev_pol,
                    prev.relay_cost_permille,
                    prev.allow_private_relay_addrs,
                )
                .await;
        }
        if changed_relay_srv {
            drop(
                running
                    .device
                    .set_relay_server(
                        prev.relay_server_port,
                        prev.relay_server_static_endpoints.clone(),
                    )
                    .await,
            );
        }
    }

    if prev.exit_node_allow_lan_access != next.exit_node_allow_lan_access {
        if let Err(e) = running
            .device
            .set_exit_node_allow_lan_access(next.exit_node_allow_lan_access)
            .await
        {
            revert_relay_and_policy(running, prev, changed_relay_srv, changed_path_policy).await;
            return Err(format!("apply --exit-node-allow-lan-access: {e}"));
        }
        running.exit_node_allow_lan_access = next.exit_node_allow_lan_access;
        changed_allow_lan = true;
    }
    if prev.exit_node != next.exit_node {
        if let Err(e) = running.device.set_exit_node(exit_selector).await {
            if changed_allow_lan
                && running
                    .device
                    .set_exit_node_allow_lan_access(prev.exit_node_allow_lan_access)
                    .await
                    .is_ok()
            {
                running.exit_node_allow_lan_access = prev.exit_node_allow_lan_access;
            }
            revert_relay_and_policy(running, prev, changed_relay_srv, changed_path_policy).await;
            return Err(format!("apply --exit-node: {e}"));
        }
        running.exit_node = next.exit_node.clone();
        changed_exit = true;
    }
    if prev.accept_routes != next.accept_routes {
        if let Err(e) = running.device.set_accept_routes(next.accept_routes).await {
            if changed_exit {
                let prev_exit = prev
                    .exit_node
                    .as_deref()
                    .and_then(|s| validate_exit_node_target(s, None).ok());
                if running.device.set_exit_node(prev_exit).await.is_ok() {
                    running.exit_node = prev.exit_node.clone();
                }
            }
            if changed_allow_lan
                && running
                    .device
                    .set_exit_node_allow_lan_access(prev.exit_node_allow_lan_access)
                    .await
                    .is_ok()
            {
                running.exit_node_allow_lan_access = prev.exit_node_allow_lan_access;
            }
            revert_relay_and_policy(running, prev, changed_relay_srv, changed_path_policy).await;
            return Err(format!("apply --accept-routes: {e}"));
        }
        running.accept_routes = next.accept_routes;
        changed_routes = true;
    }
    if prev.accept_dns != next.accept_dns {
        if next.accept_dns {
            running
                .device
                .set_host_fallback_resolvers(detect_host_fallback_resolvers(state_dir));
        }
        if let Err(e) = running.device.set_accept_dns(next.accept_dns).await {
            if changed_routes
                && running
                    .device
                    .set_accept_routes(prev.accept_routes)
                    .await
                    .is_ok()
            {
                running.accept_routes = prev.accept_routes;
            }
            if changed_exit {
                let prev_exit = prev
                    .exit_node
                    .as_deref()
                    .and_then(|s| validate_exit_node_target(s, None).ok());
                if running.device.set_exit_node(prev_exit).await.is_ok() {
                    running.exit_node = prev.exit_node.clone();
                }
            }
            if changed_allow_lan
                && running
                    .device
                    .set_exit_node_allow_lan_access(prev.exit_node_allow_lan_access)
                    .await
                    .is_ok()
            {
                running.exit_node_allow_lan_access = prev.exit_node_allow_lan_access;
            }
            revert_relay_and_policy(running, prev, changed_relay_srv, changed_path_policy).await;
            return Err(format!("apply --accept-dns: {e}"));
        }
        running.accept_dns = next.accept_dns;
    }
    Ok(())
}

fn is_permanent_boot_error(err: &str) -> bool {
    err.starts_with("interactive login required:")
        || err.starts_with("parse control URL ")
        || err.starts_with("TUN configuration failed:")
        || err.starts_with("daemon shutting down")
        || err.starts_with(
            "device failed to reach Running state: authentication rejected by control:",
        )
        || err.starts_with("device failed to reach Running state: node key expired")
        || err == "state lock poisoned"
}

async fn start_or_replace_device(
    ctx: &Arc<DaemonCtx>,
    auth_key: Option<SecretString>,
) -> Result<(), String> {
    start_or_replace_device_with_prefs(ctx, auth_key, None, false).await
}

async fn start_or_replace_device_with_prefs(
    ctx: &Arc<DaemonCtx>,
    auth_key: Option<SecretString>,
    target_prefs: Option<&PersistedPrefs>,
    rotate_for_reauth: bool,
) -> Result<(), String> {
    let _starting = StartingGuard::new(&ctx.starting);

    let (initial_keys, prefs, switching_existing_server) = {
        let st = ctx
            .state
            .lock()
            .map_err(|_| "state lock poisoned".to_string())?;
        let prev_has_identity = st.prefs.has_logged_in
            || st.keys.old_node_key.is_some()
            || st.keys.old_node_private_key.is_some();
        let active = target_prefs.cloned().unwrap_or_else(|| st.prefs.clone());
        let switching =
            prev_has_identity && !same_control_url(&st.prefs.control_url, &active.control_url);
        (st.keys.clone(), active, switching)
    };

    let mut engine_keys = initial_keys;
    let engine_force_reauth = if switching_existing_server {
        if auth_key.is_some() || rotate_for_reauth {
            engine_keys.node_key = ts_keys::NodeKeyPair::new().private;
        }
        engine_keys.old_node_key = None;
        engine_keys.old_node_private_key = None;
        false
    } else {
        rotate_for_reauth
    };

    // `[H-04]`: Validate engine configuration BEFORE shutting down an existing live device so
    // malformed flags never tear down an active exit-node tunnel or kill-switch!
    let mut cfg = build_engine_config(&ctx.args, &engine_keys, &prefs)?;
    cfg.force_reauth = engine_force_reauth;
    if let Some(tun) = &ctx.args.tun_name {
        cfg = cfg.use_tun(Some(tun.clone()), Some(ctx.args.tun_mtu));
    }

    let transition_standby = {
        let running_guard = ctx.device.read().await;
        let prev_exit = running_guard.as_ref().and_then(|r| {
            (!r.advertise_exit_node)
                .then_some(r.exit_node.as_deref())
                .flatten()
                .map(|ex| {
                    (
                        ex,
                        r.exit_node_allow_lan_access,
                        r.accept_dns,
                        r.advertise_routes.as_slice(),
                    )
                })
        });
        crate::daemon_exit_guard::transition_standby_prefs(prev_exit, &prefs)
    };
    // `[H-14]` Do NOT overwrite a still-running TunActor's live `table 5280` routes with a standby
    // blackhole prior to shutdown; let `shutdown_device_preserving` downgrade them in place.
    if ctx.device.read().await.is_none()
        && let Some(ref sb) = transition_standby
    {
        crate::daemon_exit_guard::arm_standby_and_reconcile_dns(&ctx.exit_guard, &ctx.args, sb)?;
    }
    shutdown_device_preserving(ctx, transition_standby.as_ref()).await;
    // `[H-14]` Do NOT overwrite a still-running TunActor's live `table 5280` routes with a standby
    // blackhole prior to shutdown; let `shutdown_device_preserving` downgrade them in place.
    if ctx.device.read().await.is_none()
        && let Some(ref sb) = transition_standby
    {
        crate::daemon_exit_guard::arm_standby_and_reconcile_dns(&ctx.exit_guard, &ctx.args, sb)?;
    } else {
        ctx.exit_guard.teardown();
    }

    // Always subscribe `PersistSync` (`PERSIST_EVER_SUBSCRIBED_BIT = 1`) and spawn
    // `spawn_key_persist_watcher` BEFORE spawning the engine so NO rotated node key can ever be
    // sent over `/machine/register` without durable `fsync`. When `switching_existing_server` is
    // true, `cross_server_committed` starts `false` (causing the watcher to `nack_seq` any
    // premature pre-commit rotation without touching the old server's `state.json`) and flips to
    // `true` under `state_write_lock` as soon as `commit_res` atomically saves `(keys, prefs)`.
    let persist_sync = keelscale_engine::PersistSync::new(engine_keys);
    let cross_server_committed = Arc::new(AtomicBool::new(!switching_existing_server));
    let mut pre_watcher = {
        let (persist_rx, persist_ack) = persist_sync.subscribe_synced();
        let persist_ack = Arc::new(persist_ack);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let task = spawn_key_persist_watcher(
            Arc::clone(ctx),
            persist_rx,
            cancel_rx,
            Arc::clone(&cross_server_committed),
            prefs.control_url.clone(),
        );
        Some((cancel_tx, persist_ack, task))
    };

    async fn abort_startup(
        ctx: &Arc<DaemonCtx>,
        switching_existing_server: bool,
        active_control_url: &str,
        pre_watcher: Option<(
            watch::Sender<bool>,
            Arc<keelscale_engine::PersistAckGuard>,
            tokio::task::JoinHandle<()>,
        )>,
        device: Option<Device>,
    ) {
        if let Some((cancel_tx, ack, task)) = pre_watcher {
            stop_key_persist_watcher(&cancel_tx, &ack, task).await;
        }
        let auto_cancelled = ctx.auto_boot_cancelled.load(Ordering::Acquire);
        let shutting_down = *ctx.shutdown_rx.borrow() || auto_cancelled;
        let standby_after_abort = ctx.state.lock().ok().and_then(|st| {
            crate::daemon_exit_guard::standby_prefs_after_abort(
                &ctx.args,
                &st.prefs,
                shutting_down,
                auto_cancelled,
                ctx.env_auto_boot_active.load(Ordering::Acquire),
            )
        });
        if let Some(dev) = device {
            crate::daemon_exit_guard::configure_device_standby_on_shutdown(
                &dev,
                &ctx.args,
                standby_after_abort.as_ref(),
            );
            crate::daemon_exit_guard::pre_pin_standby_dns_before_teardown(
                &ctx.args,
                standby_after_abort.as_ref(),
            );
            if switching_existing_server {
                let _ = dev.shutdown(Some(Duration::from_secs(3))).await;
            } else {
                let _ = shutdown_and_sync_keys(
                    ctx,
                    dev,
                    Duration::from_secs(3),
                    Some(active_control_url),
                )
                .await;
            }
        }
        if let Some(persisted) = standby_after_abort {
            if let Err(e) = crate::daemon_exit_guard::arm_standby_and_reconcile_dns(
                &ctx.exit_guard,
                &ctx.args,
                &persisted,
            ) {
                tracing::error!(error = %e, "reconciling standby exit kill-switch after startup abort failed");
            }
            if shutting_down {
                ctx.exit_guard.disarm_handoff_to_running_device();
            }
        } else {
            crate::daemon_exit_guard::reconcile_standby_dns(&ctx.args, None);
            ctx.exit_guard.teardown();
        }
    }

    let device =
        match Device::new_with_secret_and_persist_sync(&cfg, auth_key, Some(persist_sync.clone()))
            .await
        {
            Ok(dev) => dev,
            Err(e) => {
                abort_startup(
                    ctx,
                    switching_existing_server,
                    &prefs.control_url,
                    pre_watcher.take(),
                    None,
                )
                .await;
                return Err(format!("start engine device: {e}"));
            }
        };

    let mut shutdown_rx = ctx.shutdown_rx.clone();
    let wait_res = tokio::select! {
        res = device.wait_until_running(Some(Duration::from_secs(45))) => res,
        _ = shutdown_rx.changed() => {
            abort_startup(
                ctx,
                switching_existing_server,
                &prefs.control_url,
                pre_watcher.take(),
                Some(device),
            )
            .await;
            return Err("daemon shutting down during startup".to_string());
        }
    };

    if let Err(err) = wait_res {
        abort_startup(
            ctx,
            switching_existing_server,
            &prefs.control_url,
            pre_watcher.take(),
            Some(device),
        )
        .await;
        return match err {
            RegistrationError::NeedsLogin(url) => Err(format!(
                "interactive login required: open {url} (or pass KEEL_AUTHKEY=tskey-auth-...)"
            )),
            other => Err(format!("device failed to reach Running state: {other}")),
        };
    }

    // Give TunActor a chance to process its initial StateUpdate and settle route/DNS outcome.
    let _ = tokio::time::timeout(Duration::from_secs(5), device.ipv4_addr()).await;
    if ctx.args.tun_name.is_some() {
        device.wait_tun_settled(Duration::from_secs(5)).await;
        if let Some(tun_err) = device.tun_error() {
            abort_startup(
                ctx,
                switching_existing_server,
                &prefs.control_url,
                pre_watcher.take(),
                Some(device),
            )
            .await;
            return Err(format!("TUN configuration failed: {tun_err}"));
        }
    }

    let magic_suffix = device.status().await.ok().and_then(|s| s.magic_dns_suffix);

    if prefs.exit_node.is_some() && !prefs.accept_dns {
        tracing::warn!(
            "exit node is enabled while --accept-dns=false: host DNS queries will use local OS resolvers instead of the exit node (pass --accept-dns=true for full exit-node DNS capture)"
        );
    }
    let tun_dns_handled = device.tun_dns_handled();
    if let Err(err) = resolv::apply_dns_with_tun_split_dns(
        &ctx.args.state_dir,
        prefs.accept_dns,
        magic_suffix.as_deref(),
        tun_dns_handled,
        prefs.exit_node.is_some(),
    ) {
        if prefs.exit_node.is_some() && !prefs.advertise_exit_node && prefs.accept_dns {
            abort_startup(
                ctx,
                switching_existing_server,
                &prefs.control_url,
                pre_watcher.take(),
                Some(device),
            )
            .await;
            return Err(format!(
                "configuring exit-node resolv.conf failed (fail-closed): {err}"
            ));
        }
        tracing::warn!(error = %err, "updating resolv.conf failed");
    }

    let commit_res: Result<(), String> = {
        let write_guard = Arc::clone(&ctx.state_write_lock).lock_owned().await;
        let latest_keys = device.persist_state();
        let save_snapshot = {
            let st = ctx
                .state
                .lock()
                .map_err(|_| "state lock poisoned".to_string())?;
            let keys_changed = !persist_keys_equal(&st.keys, &latest_keys);
            let prefs_staged = target_prefs.is_some();
            if prefs_staged || keys_changed || !st.prefs.has_logged_in || !st.prefs.want_running {
                let mut candidate = st.clone();
                candidate.keys = latest_keys;
                if let Some(np) = target_prefs {
                    candidate.prefs = np.clone();
                }
                candidate.prefs.has_logged_in = true;
                candidate.prefs.want_running = true;
                Some(candidate)
            } else {
                None
            }
        };
        if let Some(candidate) = save_snapshot {
            let state_path = state_file_path(&ctx.args.state_dir);
            let ctx_for_write = Arc::clone(ctx);
            let committed_flag = Arc::clone(&cross_server_committed);
            let pre_err_handles = pre_watcher
                .as_ref()
                .map(|(tx, ack, _)| (tx.clone(), Arc::clone(ack)));
            tokio::task::spawn_blocking(move || {
                let _guard = write_guard;
                let res = save_state_atomic(&state_path, &candidate);
                match &res {
                    Ok(()) => {
                        if let Ok(mut st) = ctx_for_write.state.lock() {
                            st.keys = candidate.keys;
                            st.prefs = candidate.prefs;
                        }
                        committed_flag.store(true, Ordering::Release);
                    }
                    Err(_) => {
                        if let Some((cancel_tx_on_err, ack_on_err)) = pre_err_handles {
                            let _ = cancel_tx_on_err.send(true);
                            ack_on_err.cancel();
                        }
                    }
                }
                res
            })
            .await
            .map_err(|e| format!("state persistence blocking task panicked: {e}"))?
        } else {
            cross_server_committed.store(true, Ordering::Release);
            Ok(())
        }
    };
    if let Err(err) = commit_res {
        abort_startup(
            ctx,
            switching_existing_server,
            &prefs.control_url,
            pre_watcher.take(),
            Some(device),
        )
        .await;
        return Err(err);
    }

    let (key_persist_cancel_tx, persist_ack, key_persist_task) = pre_watcher
        .take()
        .expect("PersistSync watcher initialized before engine start");

    let tun_name = ctx
        .args
        .tun_name
        .clone()
        .unwrap_or_else(|| "userspace".to_string());
    let tun_mtu = if ctx.args.tun_name.is_some() {
        ctx.args.tun_mtu
    } else {
        DEFAULT_TUN_MTU
    };
    let mut guard = ctx.device.write().await;
    *guard = Some(RunningDevice {
        device,
        key_persist_cancel_tx,
        persist_ack,
        key_persist_task,
        control_url: prefs.control_url,
        tun_name,
        tun_mtu,
        accept_routes: prefs.accept_routes,
        accept_dns: prefs.accept_dns,
        snat_subnet_routes: prefs.snat_subnet_routes,
        advertise_routes: prefs.advertise_routes,
        advertise_exit_node: prefs.advertise_exit_node,
        exit_node: prefs.exit_node,
        exit_node_allow_lan_access: prefs.exit_node_allow_lan_access,
    });
    ctx.env_auto_boot_active.store(false, Ordering::Release);
    // `[H-14]` Once a TUN-mode `RunningDevice` is installed, `TunActor` owns `table 5280` and RPDB
    // rules unconditionally; always hand off instead of invoking `exit_guard.teardown()`.
    if ctx.args.tun_name.is_some() {
        ctx.exit_guard.disarm_handoff_to_running_device();
    } else {
        ctx.exit_guard.teardown();
    }
    Ok(())
}

fn validate_exit_node_target_with_pref(
    raw: &str,
    status: Option<&keelscale_engine::Status>,
) -> Result<(keelscale_engine::ExitNodeSelector, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("invalid --exit-node '{raw}'"));
    }

    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok((keelscale_engine::ExitNodeSelector::Auto, "auto".to_string()));
    }

    if let Some(stable_id) = trimmed.strip_prefix("id:") {
        if stable_id.is_empty() {
            return Err(format!("invalid --exit-node '{raw}'"));
        }
        let selector = keelscale_engine::ExitNodeSelector::StableId(ts_control::StableNodeId(
            stable_id.to_string(),
        ));
        if let Some(st) = status {
            if st
                .self_node
                .as_ref()
                .is_some_and(|me| me.stable_id.0 == stable_id)
            {
                return Err("cannot select self as exit node".to_string());
            }
            let matched = st.peers.iter().find(|p| p.stable_id.0 == stable_id);
            match matched {
                None => {
                    return Err(format!(
                        "unknown exit node '{trimmed}' (check `keel status`)"
                    ));
                }
                Some(peer) if !peer.is_exit_node => {
                    return Err(format!(
                        "peer '{}' does not advertise as an exit node",
                        peer.display_name
                    ));
                }
                Some(_) => {}
            }
        }
        return Ok((selector, format!("id:{stable_id}")));
    }

    let parsed_ip = trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    if let Some(ip) = parsed_ip {
        let non_routable = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_link_local()
                    || v4.is_private()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if non_routable {
            return Err(format!(
                "invalid --exit-node IP {ip}: non-routable local address"
            ));
        }
    }

    let mut selector = match parsed_ip {
        Some(ip) => keelscale_engine::ExitNodeSelector::Ip(ip),
        None => trimmed
            .parse()
            .map_err(|e| format!("invalid --exit-node '{trimmed}': {e}"))?,
    };
    let mut persisted = match parsed_ip {
        Some(ip) => ip.to_string(),
        None => trimmed.to_string(),
    };

    if let Some(st) = status {
        if st
            .self_node
            .as_ref()
            .is_some_and(|me| status_node_matches(me, trimmed, parsed_ip))
        {
            return Err("cannot select self as exit node".to_string());
        }
        let matched = st
            .peers
            .iter()
            .find(|p| status_node_matches(p, trimmed, parsed_ip));
        match matched {
            None => {
                return Err(format!(
                    "unknown exit node '{trimmed}' (check `keel status`)"
                ));
            }
            Some(peer) if !peer.is_exit_node => {
                return Err(format!(
                    "peer '{}' does not advertise as an exit node",
                    peer.display_name
                ));
            }
            Some(peer) => {
                if parsed_ip.is_none() && peer.stable_id.0 == trimmed {
                    selector = keelscale_engine::ExitNodeSelector::StableId(peer.stable_id.clone());
                    persisted = format!("id:{}", peer.stable_id.0);
                }
            }
        }
    }

    Ok((selector, persisted))
}

fn validate_exit_node_target(
    raw: &str,
    status: Option<&keelscale_engine::Status>,
) -> Result<keelscale_engine::ExitNodeSelector, String> {
    validate_exit_node_target_with_pref(raw, status).map(|(selector, _)| selector)
}

fn status_node_matches(
    node: &keelscale_engine::StatusNode,
    needle: &str,
    needle_ip: Option<IpAddr>,
) -> bool {
    if let Some(ip) = needle_ip {
        return node.tailscale_ips.contains(&ip) || node.ipv4 == ip || node.ipv6 == ip;
    }
    if node.stable_id.0 == needle {
        return true;
    }
    let fqdn = node.display_name.trim_end_matches('.');
    let short = fqdn.split('.').next().unwrap_or(fqdn);
    let needle_clean = needle.trim_end_matches('.');
    fqdn.eq_ignore_ascii_case(needle_clean) || short.eq_ignore_ascii_case(needle_clean)
}

pub(crate) use crate::resolv::{detect_exit_node_dns, detect_host_fallback_resolvers};
#[cfg(test)]
use crate::resolv::{
    parse_exit_node_dns_from_text, parse_host_fallback_resolvers_from_text,
    read_trusted_resolv_file,
};

fn build_engine_config(
    args: &DaemonArgs,
    keys: &ts_keys::PersistState,
    prefs: &PersistedPrefs,
) -> Result<Config, String> {
    let control_server_url: url::Url = parse_validated_control_url(&prefs.control_url)
        .map_err(|e| format!("parse control URL '{}': {e}", prefs.control_url))?;
    if control_server_url.scheme() == "http" && !cfg!(feature = "e2e-insecure") {
        tracing::warn!(
            %control_server_url,
            "control URL uses plain http://; unauthenticated /key bootstrap switches scheme to https:// (port 443 if unspecified, or TLS on explicit port)"
        );
    }
    let advertise_exit = prefs.advertise_exit_node;
    let forward_subnets =
        advertise_exit || (prefs.snat_subnet_routes && !prefs.advertise_routes.is_empty());
    let exit_node = if advertise_exit {
        if prefs.exit_node.is_some() {
            tracing::warn!("ignoring persisted exit_node because advertise_exit_node is enabled");
        }
        None
    } else {
        prefs
            .exit_node
            .as_deref()
            .map(|s| validate_exit_node_target(s, None))
            .transpose()?
    };

    Ok(Config {
        key_state: keys.clone(),
        client_name: Some("keelscaled".to_string()),
        control_server_url,
        requested_hostname: prefs.hostname.clone(),
        requested_tags: prefs.advertise_tags.clone(),
        ephemeral: false,
        reauth_on_expiry: true,
        accept_routes: prefs.accept_routes,
        accept_dns: prefs.accept_dns,
        exit_node,
        exit_node_allow_lan_access: prefs.exit_node_allow_lan_access,
        snat_subnet_routes: prefs.snat_subnet_routes,
        block_incoming: prefs.shields_up,
        advertise_routes: prefs.advertise_routes.clone(),
        advertise_exit_node: advertise_exit,
        forward_all_ports: forward_subnets,
        forward_exit_egress: advertise_exit,
        peerapi_port: advertise_exit.then_some(53880),
        exit_node_dns: advertise_exit.then(|| detect_exit_node_dns(&args.state_dir)),
        host_fallback_resolvers: detect_host_fallback_resolvers(&args.state_dir),
        enable_ipv6: true,
        network_monitor: true,
        wireguard_listen_port: Some(args.wg_port),
        preferred_derp: prefs.preferred_derp,
        relay_server_port: prefs.relay_server_port,
        relay_server_static_endpoints: prefs.relay_server_static_endpoints.clone(),
        allow_private_relay_addrs: prefs.allow_private_relay_addrs,
        path_policy: prefs.path_policy.clone(),
        relay_cost_permille: prefs.relay_cost_permille,
        ..Config::default()
    })
}

fn persist_keys_equal(a: &ts_keys::PersistState, b: &ts_keys::PersistState) -> bool {
    a.node_key.public_key() == b.node_key.public_key()
        && a.old_node_key == b.old_node_key
        && a.old_node_private_key
            .as_ref()
            .map(ts_keys::NodePrivateKey::public_key)
            == b.old_node_private_key
                .as_ref()
                .map(ts_keys::NodePrivateKey::public_key)
}

async fn sync_persist_state_if_changed(
    ctx: &Arc<DaemonCtx>,
    latest_keys: ts_keys::PersistState,
    active_control_url: Option<&str>,
) {
    let write_guard = Arc::clone(&ctx.state_write_lock).lock_owned().await;
    let candidate = {
        let Ok(st) = ctx.state.lock() else {
            return;
        };
        if persist_keys_equal(&st.keys, &latest_keys) {
            None
        } else {
            let mut next = st.clone();
            let has_anchor =
                latest_keys.old_node_key.is_some() || latest_keys.old_node_private_key.is_some();
            next.keys = latest_keys.clone();
            if !next.prefs.has_logged_in
                && has_anchor
                && let Some(url) = active_control_url
            {
                next.prefs.control_url = url.trim().to_string();
            }
            Some((next, has_anchor && active_control_url.is_some()))
        }
    };
    if let Some((st, sync_url)) = candidate {
        let state_path = state_file_path(&ctx.args.state_dir);
        let ctx_for_write = Arc::clone(ctx);
        let url_for_commit =
            (sync_url && !st.prefs.has_logged_in).then(|| st.prefs.control_url.clone());
        let write_res = tokio::task::spawn_blocking(move || {
            let _guard = write_guard;
            let res = save_state_atomic(&state_path, &st);
            if res.is_ok()
                && let Ok(mut guard) = ctx_for_write.state.lock()
            {
                guard.keys = latest_keys;
                if !guard.prefs.has_logged_in
                    && let Some(url) = url_for_commit
                {
                    guard.prefs.control_url = url;
                }
            }
            res
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "persisting updated node key state failed");
            }
            Err(err) => {
                tracing::warn!(error = %err, "syncing node key state blocking task panicked");
            }
        }
    }
}

async fn shutdown_and_sync_keys(
    ctx: &Arc<DaemonCtx>,
    device: Device,
    timeout: Duration,
    active_control_url: Option<&str>,
) -> bool {
    let persist_rx = device.watch_persist_state();
    let clean = device.shutdown(Some(timeout)).await;
    let latest_keys = persist_rx.borrow().clone();
    sync_persist_state_if_changed(ctx, latest_keys, active_control_url).await;
    clean
}

async fn stop_key_persist_watcher(
    cancel_tx: &watch::Sender<bool>,
    persist_ack: &keelscale_engine::PersistAckGuard,
    task: tokio::task::JoinHandle<()>,
) {
    let _ = cancel_tx.send(true);
    persist_ack.cancel();
    drop(task.await);
}

fn spawn_key_persist_watcher(
    ctx: Arc<DaemonCtx>,
    mut persist_rx: keelscale_engine::PersistSyncedReceiver,
    mut cancel_rx: watch::Receiver<bool>,
    cross_server_committed: Arc<AtomicBool>,
    active_control_url: String,
) -> tokio::task::JoinHandle<()> {
    let mut shutdown_rx = ctx.shutdown_rx.clone();
    tokio::spawn(async move {
        while !*shutdown_rx.borrow() && !*cancel_rx.borrow() {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = cancel_rx.changed() => break,
                res = persist_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let write_guard = Arc::clone(&ctx.state_write_lock).lock_owned().await;
                    if *cancel_rx.borrow() || *shutdown_rx.borrow() {
                        break;
                    }
                    // Read `(seq, next_keys)` atomically after acquiring `state_write_lock` so rapid
                    // rotation + confirmation updates coalesce into a single `fsync`, and commit
                    // in-memory `st.keys` + `ack_seq(seq)` ONLY after `save_state_atomic` succeeds
                    // (or call `nack_seq(seq)` immediately on failure so `/machine/register` is
                    // withheld without waiting for timeout).
                    let (seq, next_keys) = persist_rx.borrow_and_update();
                    if !cross_server_committed.load(Ordering::Acquire) {
                        persist_rx.nack_seq(seq);
                        tracing::warn!(
                            "withholding cross-server node-key rotation before initial session commit"
                        );
                        continue;
                    }
                    let candidate = {
                        let Ok(st) = ctx.state.lock() else {
                            persist_rx.nack_seq(seq);
                            break;
                        };
                        if persist_keys_equal(&st.keys, &next_keys) {
                            None
                        } else {
                            let mut next = st.clone();
                            let has_anchor = next_keys.old_node_key.is_some()
                                || next_keys.old_node_private_key.is_some();
                            next.keys = next_keys.clone();
                            if !next.prefs.has_logged_in && has_anchor {
                                next.prefs.control_url = active_control_url.trim().to_string();
                            }
                            Some((next, has_anchor))
                        }
                    };
                    match candidate {
                        None => {
                            persist_rx.ack_seq(seq);
                        }
                        Some((st, sync_url)) => {
                            let state_path = state_file_path(&ctx.args.state_dir);
                            let ctx_for_write = Arc::clone(&ctx);
                            let next_keys_for_commit = next_keys.clone();
                            let url_for_commit =
                                (sync_url && !st.prefs.has_logged_in).then(|| st.prefs.control_url.clone());
                            let write_res = tokio::task::spawn_blocking(move || {
                                let _guard = write_guard;
                                let res = save_state_atomic(&state_path, &st);
                                if res.is_ok()
                                    && let Ok(mut guard) = ctx_for_write.state.lock()
                                {
                                    guard.keys = next_keys_for_commit;
                                    if !guard.prefs.has_logged_in
                                        && let Some(url) = url_for_commit
                                    {
                                        guard.prefs.control_url = url;
                                    }
                                }
                                res
                            })
                            .await;
                            match write_res {
                                Ok(Ok(())) => {
                                    persist_rx.ack_seq(seq);
                                    tracing::info!("persisted rotated node key state to disk");
                                }
                                Ok(Err(err)) => {
                                    persist_rx.nack_seq(seq);
                                    tracing::warn!(
                                        error = %err,
                                        "persisting rotated node key state failed"
                                    );
                                }
                                Err(err) => {
                                    persist_rx.nack_seq(seq);
                                    tracing::warn!(
                                        error = %err,
                                        "key persistence blocking task panicked"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

async fn shutdown_device(ctx: &Arc<DaemonCtx>) {
    shutdown_device_preserving(ctx, None).await;
}

async fn shutdown_device_preserving(
    ctx: &Arc<DaemonCtx>,
    preserve_standby: Option<&PersistedPrefs>,
) {
    let old = {
        let mut guard = ctx.device.write().await;
        guard.take()
    };
    if let Some(running) = old {
        stop_key_persist_watcher(
            &running.key_persist_cancel_tx,
            &running.persist_ack,
            running.key_persist_task,
        )
        .await;
        crate::daemon_exit_guard::configure_device_standby_on_shutdown(
            &running.device,
            &ctx.args,
            preserve_standby,
        );
        crate::daemon_exit_guard::pre_pin_standby_dns_before_teardown(&ctx.args, preserve_standby);
        // Sync after `device.shutdown` completes so any registration confirmation or rollback
        // finalized during runner teardown is captured on disk, and `HostGuard::drop` restores
        // transient openresolv/resolvectl/dnsmasq state BEFORE standby DNS is pinned (`[H-19]`).
        let clean = shutdown_and_sync_keys(
            ctx,
            running.device,
            Duration::from_secs(5),
            Some(&running.control_url),
        )
        .await;
        if !clean {
            tracing::warn!("engine shutdown timed out after 5s");
        }
        crate::daemon_exit_guard::reconcile_standby_dns(&ctx.args, preserve_standby);
    } else {
        crate::daemon_exit_guard::reconcile_standby_dns(&ctx.args, preserve_standby);
    }
}

fn read_authkey_env() -> Option<SecretString> {
    for var in ["KEEL_AUTHKEY", "TS_AUTHKEY"] {
        if let Ok(mut val) = std::env::var(var) {
            let trimmed = val.trim().to_string();
            val.zeroize();
            if !trimmed.is_empty() {
                return Some(SecretString::from(trimmed));
            }
        }
    }
    None
}

fn spawn_boot_retry_loop(ctx: Arc<DaemonCtx>, auth: Option<SecretString>) {
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            if ctx.auto_boot_cancelled.load(Ordering::Acquire) {
                return;
            }
            let res = {
                let _guard = ctx.lifecycle_lock.lock().await;
                if *ctx.shutdown_rx.borrow()
                    || ctx.auto_boot_cancelled.load(Ordering::Acquire)
                    || ctx.device.read().await.is_some()
                {
                    return;
                }
                let should_boot = match ctx.state.lock() {
                    Ok(st) => {
                        (st.prefs.has_logged_in && st.prefs.want_running)
                            || (!st.prefs.has_logged_in && auth.is_some())
                    }
                    Err(_) => false,
                };
                if !should_boot {
                    return;
                }
                let attempt_auth = match ctx.state.lock() {
                    Ok(st) if st.prefs.has_logged_in => None,
                    _ => auth.clone(),
                };
                start_or_replace_device(&ctx, attempt_auth).await
            };

            match res {
                Ok(()) => return,
                Err(err) if is_permanent_boot_error(&err) => {
                    tracing::error!(
                        error = %err,
                        "auto-booting tailnet session failed permanently; staying up for `keel up`"
                    );
                    return;
                }
                Err(err) => {
                    if ctx.auto_boot_cancelled.load(Ordering::Acquire) {
                        return;
                    }
                    tracing::warn!(
                        error = %err,
                        retry_in_ms = backoff.as_millis() as u64,
                        "auto-booting tailnet session failed; retrying"
                    );
                    let mut shutdown_rx = ctx.shutdown_rx.clone();
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                }
            }
        }
    });
}

pub(crate) async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        drop(tokio::signal::ctrl_c().await);
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests;
