//! Standalone zero-database declarative (GitOps) TS2021 control plane (`keel-control`).

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::sync::watch;
use ts_keys::{MachinePublicKey, NodePublicKey};

use crate::{
    sys::{
        absolutize_checked_path, bind_tcp_listener, ensure_safe_key_parent,
        write_private_file_atomic,
    },
    tls::{
        FileStamp, ReloadableCertResolver, build_tls_acceptor, read_regular_limited, read_stamp,
        read_trusted_pid_file,
    },
};

#[forbid(unsafe_code)]
pub mod admin;
#[forbid(unsafe_code)]
mod admission;
#[forbid(unsafe_code)]
mod admission_limits;
#[forbid(unsafe_code)]
pub mod cli;
#[forbid(unsafe_code)]
pub mod manifest;
#[forbid(unsafe_code)]
pub mod metrics;
#[forbid(unsafe_code)]
pub mod persist;
#[forbid(unsafe_code)]
pub mod policy;
#[forbid(unsafe_code)]
pub mod server;
#[forbid(unsafe_code)]
pub mod state;
#[forbid(unsafe_code)]
mod state_ha;
#[forbid(unsafe_code)]
mod state_helpers;
#[forbid(unsafe_code)]
mod state_reload;
#[forbid(unsafe_code)]
mod state_restore;
pub mod sys;
#[forbid(unsafe_code)]
pub mod tls;
#[forbid(unsafe_code)]
pub mod wire;

#[cfg(test)]
#[forbid(unsafe_code)]
mod security_tests;
#[cfg(test)]
#[forbid(unsafe_code)]
mod tests;

pub(crate) const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PID_FILE_BYTES: u64 = 64;

#[cfg(not(unix))]
pub(crate) fn random_tmp_nonce() -> u64 {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut b = [0u8; 8];
    if SystemRandom::new().fill(&mut b).is_ok() {
        u64::from_ne_bytes(b)
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    }
}
const RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(30);
const HA_TICK_INTERVAL: Duration = Duration::from_millis(500);

/// Runtime configuration for `keel-control serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlConfig {
    /// TCP listen address for HTTPS (or explicit `--allow-insecure-http`) TS2021 traffic.
    pub listen: SocketAddr,
    /// Fall back from `[::]:<port>` to `0.0.0.0:<port>` if IPv6 sockets are unavailable.
    pub listen_v4_fallback: bool,
    /// Path to declarative `tailnet.hujson` manifest (hot-reloaded on `SIGHUP` and 30s mtime poll).
    pub manifest_path: PathBuf,
    /// Persistent `0600` TS2021 `Noise_IK` static `MachineKeyPair` file (`privkey:<64hex>`).
    pub noise_key_path: PathBuf,
    /// Optional persistent `0600` JSON file recording non-ephemeral `bootstrap_keys` enrollments
    /// and TOFU `MachinePublicKey` bindings across `keel-control` restarts (`None` runs purely
    /// in-memory so dynamic nodes become restart-ephemeral).
    pub state_path: Option<PathBuf>,
    /// Optional `(cert_pem_path, key_pem_path)` for TLS termination. Required unless
    /// [`Self::allow_insecure_http`] is explicitly enabled.
    pub tls_cert_and_key: Option<(PathBuf, PathBuf)>,
    /// Permit plaintext outer HTTP (`/key` + `/ts2021` upgrade; `/machine/*` remains `Noise_IK`
    /// encrypted) for trusted loopback / reverse-proxy / isolated LAN setups.
    pub allow_insecure_http: bool,
    /// Optional output file where `nodekey:<hex>` lines for all authorized tailnet nodes are
    /// atomically written (`0600`) for co-located `keel-derper --authorized-keys-file`.
    pub authorized_keys_out: Option<PathBuf>,
    /// Optional PID file of a co-located `keel-derper` process to `SIGHUP` after updating
    /// [`Self::authorized_keys_out`].
    pub derper_pid_file: Option<PathBuf>,
    /// Optional external base URL (`https://control.example.com`) for off-Noise `PingRequest`
    /// callbacks; when `None` (the default), HA health probes ride `URLIsNoise: true` over the
    /// authenticated Noise HTTP/2 session.
    pub public_url: Option<String>,
    /// Optional dedicated TCP listen address (`127.0.0.1:9091`, etc.) serving Prometheus `0.0.4`
    /// `/metrics`. Disabled by default (`None`); never exposed on the public [`Self::listen`] port.
    pub metrics_listen: Option<SocketAddr>,
    /// Optional `0600` regular file containing the `/metrics` Bearer token (`>= 16` trimmed ASCII
    /// bytes). Required (or `KEEL_CONTROL_METRICS_TOKEN` env var) when [`Self::metrics_listen`]
    /// binds a non-loopback address.
    pub metrics_token_file: Option<PathBuf>,
}

/// Safely read and validate a `tailnet.hujson` regular file (refusing symlinks and oversized files).
pub fn load_manifest_file(path: &Path) -> Result<(manifest::ValidatedManifest, FileStamp), String> {
    let stamp = read_stamp(path, "tailnet manifest").map_err(|e| e.to_string())?;
    let bytes = read_regular_limited(path, stamp, MAX_MANIFEST_BYTES, "tailnet manifest")
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        format!(
            "tailnet manifest {} is not valid UTF-8: {e}",
            path.display()
        )
    })?;
    let validated = manifest::TailnetManifest::parse_and_validate(text)?;
    Ok((validated, stamp))
}

/// Atomically write sorted `nodekey:<hex>` lines to `out_path` (`0600`, `O_NOFOLLOW`) and
/// optionally `SIGHUP` the daemon PID stored in `derper_pid_file`.
pub fn sync_authorized_keys_file(
    out_path: &Path,
    keys: &[NodePublicKey],
    derper_pid_file: Option<&Path>,
) -> Result<(), String> {
    let abs_out = ensure_safe_key_parent(out_path, true)?;
    let out_path = abs_out.as_path();
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlinked authorized-keys output path {}",
            out_path.display()
        ));
    }

    let mut rendered = String::with_capacity(keys.len().max(1) * 74);
    if keys.is_empty() {
        rendered.push_str("# keel-control-empty-allowlist\n");
    } else {
        for k in keys {
            rendered.push_str(&k.to_string());
            rendered.push('\n');
        }
    }

    write_private_file_atomic(out_path, rendered.as_bytes(), true)
        .map_err(|e| format!("write authorized-keys file {}: {e}", out_path.display()))?;

    #[cfg(unix)]
    if let Some(pid_path) = derper_pid_file {
        match read_trusted_pid_file(pid_path, MAX_PID_FILE_BYTES) {
            Ok(raw_pid) => {
                let s = std::str::from_utf8(&raw_pid).unwrap_or("").trim();
                match s.parse::<i32>() {
                    Ok(pid) => {
                        if let Err(err) = crate::sys::send_sighup_to_pid(pid) {
                            tracing::warn!(
                                pid,
                                path = %pid_path.display(),
                                error = %err,
                                "failed to signal SIGHUP to co-located derper"
                            );
                        } else {
                            tracing::info!(
                                pid,
                                keys = keys.len(),
                                "updated authorized-keys file and signalled SIGHUP to derper"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %pid_path.display(),
                            error = %err,
                            "invalid PID in --derper-pid-file"
                        );
                    }
                }
            }
            Err(tls::TlsError::Io { ref source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                tracing::debug!(
                    path = %pid_path.display(),
                    "derper PID file not yet present; skipped SIGHUP"
                );
            }
            Err(err) => {
                tracing::warn!(
                    path = %pid_path.display(),
                    error = %err,
                    "refused or failed to read --derper-pid-file"
                );
            }
        }
    }

    #[cfg(not(unix))]
    let _ = derper_pid_file;

    Ok(())
}

pub(crate) struct RunningControlHandle {
    pub(crate) bound_addr: SocketAddr,
    pub(crate) metrics_bound_addr: Option<SocketAddr>,
    pub(crate) control_public_key: MachinePublicKey,
    pub(crate) state: Arc<state::ControlState>,
    #[cfg(test)]
    pub(crate) metrics: Arc<metrics::ControlMetrics>,
    #[cfg(test)]
    pub(crate) session_sem: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    pub(crate) dynamic_session_sem: Arc<tokio::sync::Semaphore>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) join: tokio::task::JoinHandle<Result<(), String>>,
}

pub(crate) fn validate_public_url(pub_url: &str) -> Result<(), String> {
    let parsed =
        url::Url::parse(pub_url).map_err(|e| format!("invalid --public-url '{pub_url}': {e}"))?;
    let Some(raw_host) = parsed.host_str() else {
        return Err(format!(
            "invalid --public-url '{pub_url}': expected https://host[:port][/prefix] without credentials, query, or fragment"
        ));
    };
    if !matches!(parsed.scheme(), "https" | "http")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(format!(
            "invalid --public-url '{pub_url}': expected https://host[:port][/prefix] without credentials, query, or fragment"
        ));
    }
    if parsed.scheme() == "http" {
        let host_clean = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host);
        let is_loopback = host_clean.eq_ignore_ascii_case("localhost")
            || host_clean
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return Err(format!(
                "refusing plaintext http:// --public-url '{pub_url}' on non-loopback host (exposes 128-bit HA probe tokens in cleartext); use https:// or omit --public-url to probe over Noise_IK"
            ));
        }
    }
    Ok(())
}

pub(crate) fn spawn_control_server(cfg: ControlConfig) -> Result<RunningControlHandle, String> {
    spawn_control_server_with_drain_timeout(cfg, server::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT)
}

pub(crate) fn spawn_control_server_with_drain_timeout(
    mut cfg: ControlConfig,
    drain_timeout: Duration,
) -> Result<RunningControlHandle, String> {
    cfg.noise_key_path = absolutize_checked_path(&cfg.noise_key_path, "Noise key path")?;
    cfg.manifest_path = absolutize_checked_path(&cfg.manifest_path, "manifest path")?;
    cfg.state_path = cfg
        .state_path
        .as_deref()
        .map(|path| absolutize_checked_path(path, "control state path"))
        .transpose()?;
    cfg.authorized_keys_out = cfg
        .authorized_keys_out
        .as_deref()
        .map(|path| absolutize_checked_path(path, "authorized keys output path"))
        .transpose()?;
    cfg.derper_pid_file = cfg
        .derper_pid_file
        .as_deref()
        .map(|path| absolutize_checked_path(path, "DERP PID file path"))
        .transpose()?;
    cfg.metrics_token_file = cfg
        .metrics_token_file
        .as_deref()
        .map(|path| absolutize_checked_path(path, "metrics token file path"))
        .transpose()?;

    if cfg.tls_cert_and_key.is_none() && !cfg.allow_insecure_http {
        return Err(
            "TLS certificate/key required (--cert-path and --key-path), or pass --allow-insecure-http for loopback/reverse-proxy/LAN HTTP".to_string(),
        );
    }
    if let Some(ref pub_url) = cfg.public_url {
        validate_public_url(pub_url)?;
    }
    let metrics_auth = metrics::validate_and_load_metrics_auth(&cfg)?;

    let (initial_manifest, initial_stamp) = load_manifest_file(&cfg.manifest_path)?;
    let noise_keys = Arc::new(server::load_or_init_noise_key(&cfg.noise_key_path)?);
    let control_public_key = noise_keys.public;

    let (cert_resolver, tls_acceptor) = match cfg.tls_cert_and_key {
        Some((ref cert_path, ref key_path)) => {
            let resolver = Arc::new(
                ReloadableCertResolver::load(cert_path.clone(), key_path.clone())
                    .map_err(|e| format!("load TLS certificate/key: {e}"))?,
            );
            let acceptor = build_tls_acceptor(Arc::clone(&resolver))
                .map_err(|e| format!("configure TLS server: {e}"))?;
            (Some(resolver), Some(acceptor))
        }
        None => {
            if !cfg.listen.ip().is_loopback() {
                tracing::warn!(
                    listen = %cfg.listen,
                    "running TS2021 control server with --allow-insecure-http on non-loopback address (outer /key is unencrypted HTTP; inner /machine/* remains Noise_IK encrypted)"
                );
            }
            (None, None)
        }
    };

    let state = state::ControlState::new_with_state_file(
        initial_manifest,
        cfg.public_url.clone(),
        cfg.state_path.clone(),
    )?;
    if let Some(ref out_path) = cfg.authorized_keys_out {
        let keys = state.authorized_node_keys();
        sync_authorized_keys_file(out_path, &keys, cfg.derper_pid_file.as_deref())?;
    }

    let (listener, bound_addr) = bind_tcp_listener(cfg.listen, cfg.listen_v4_fallback)
        .map_err(|e| format!("bind control TCP listener on {}: {e}", cfg.listen))?;
    let prepared_metrics =
        metrics::bind_metrics_listener(&cfg, metrics_auth, bound_addr, tls_acceptor.clone())?;
    let metrics_bound_addr = prepared_metrics.as_ref().map(|p| p.bound_addr);
    let metrics = Arc::new(metrics::ControlMetrics::new());
    let boot_unix = chrono::Utc::now().timestamp();
    metrics.record_initial_load_unix(metrics::ReloadTarget::Manifest, boot_unix);
    if cert_resolver.is_some() {
        metrics.record_initial_load_unix(metrics::ReloadTarget::Tls, boot_unix);
    }

    #[cfg(unix)]
    let sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(sig) => Some(sig),
        Err(err) => {
            tracing::warn!(error = %err, "failed to install SIGHUP handler for manifest/TLS reload");
            None
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let state_for_tasks = Arc::clone(&state);
    let manifest_path = cfg.manifest_path.clone();
    let auth_out = cfg.authorized_keys_out.clone();
    let pid_file = cfg.derper_pid_file.clone();

    let pools = server::ConnectionPools::new();
    let ha_machine_limiter = Arc::clone(&pools.machine_limiter);
    let reload_machine_limiter = Arc::clone(&pools.machine_limiter);

    let mut bg_tasks = tokio::task::JoinSet::new();

    let reload_state = Arc::clone(&state_for_tasks);
    let reload_shutdown = shutdown_rx.clone();
    let reload_cert_resolver = cert_resolver.clone();
    let reload_metrics = Arc::clone(&metrics);
    bg_tasks.spawn(async move {
        watch_control_reloads(
            manifest_path,
            initial_stamp,
            reload_cert_resolver,
            reload_state,
            reload_machine_limiter,
            reload_metrics,
            #[cfg(unix)]
            sighup,
            reload_shutdown,
        )
        .await;
    });

    if let Some(out_path) = auth_out {
        let auth_sync_state = Arc::clone(&state_for_tasks);
        let auth_sync_shutdown = shutdown_rx.clone();
        bg_tasks.spawn(async move {
            let mut sd = auth_sync_shutdown;
            let mut retry_delay: Option<Duration> = None;
            let mut last_sync_at: Option<std::time::Instant> = None;
            const MIN_AUTH_SYNC_INTERVAL: Duration = Duration::from_millis(200);
            loop {
                let should_sync = tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            return;
                        }
                        false
                    }
                    () = auth_sync_state.auth_keys_notifier().notified() => true,
                    () = async {
                        match retry_delay {
                            Some(d) => tokio::time::sleep(d).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => true,
                };
                if !should_sync {
                    continue;
                }
                if let Some(prev) = last_sync_at {
                    let elapsed = prev.elapsed();
                    if elapsed < MIN_AUTH_SYNC_INTERVAL {
                        let wait = MIN_AUTH_SYNC_INTERVAL - elapsed;
                        tokio::select! {
                            _ = sd.changed() => {
                                if *sd.borrow() {
                                    return;
                                }
                            }
                            () = tokio::time::sleep(wait) => {}
                        }
                    }
                }
                last_sync_at = Some(std::time::Instant::now());
                let keys = auth_sync_state.authorized_node_keys();
                let out_clone = out_path.clone();
                let pid_clone = pid_file.clone();
                let sync_res = tokio::task::spawn_blocking(move || {
                    sync_authorized_keys_file(&out_clone, &keys, pid_clone.as_deref())
                })
                .await;
                match sync_res {
                    Ok(Ok(())) => {
                        auth_sync_state.set_auth_keys_healthy(true);
                        retry_delay = None;
                    }
                    Ok(Err(err)) => {
                        auth_sync_state.set_auth_keys_healthy(false);
                        let next_d = retry_delay
                            .map(|d| (d * 2).min(Duration::from_secs(30)))
                            .unwrap_or(Duration::from_secs(1));
                        retry_delay = Some(next_d);
                        tracing::error!(
                            path = %out_path.display(),
                            retry_in_secs = next_d.as_secs(),
                            error = %err,
                            "failed to refresh --authorized-keys-out; scheduled retry"
                        );
                    }
                    Err(join_err) => {
                        auth_sync_state.set_auth_keys_healthy(false);
                        retry_delay = Some(Duration::from_secs(5));
                        tracing::error!(
                            path = %out_path.display(),
                            error = %join_err,
                            "authorized-keys sync worker panicked; scheduled retry"
                        );
                    }
                }
            }
        });
    }

    let ha_state = Arc::clone(&state_for_tasks);
    let ha_shutdown = shutdown_rx.clone();
    bg_tasks.spawn(async move {
        let mut sd = ha_shutdown;
        loop {
            let ha_notified = ha_state.ha_wake_notifier().notified();
            let rev_notified = ha_state.revocation_wake_notifier().notified();
            tokio::pin!(ha_notified);
            tokio::pin!(rev_notified);
            ha_notified.as_mut().enable();
            rev_notified.as_mut().enable();

            if ha_state.needs_ha_tick() {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            return;
                        }
                    }
                    () = &mut rev_notified => {}
                    () = tokio::time::sleep(HA_TICK_INTERVAL) => {}
                }
            } else {
                tokio::select! {
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            return;
                        }
                    }
                    () = &mut ha_notified => {}
                    () = &mut rev_notified => {}
                }
            }
            ha_state.tick_ha_probes_for_ha_loop();
            ha_machine_limiter.evict_unauthorized(|mk, tier| {
                ha_state.has_active_authorized_machine_for_tier(mk, tier)
            });
        }
    });

    if let Some(prep) = prepared_metrics {
        let m_state = Arc::clone(&state_for_tasks);
        let m_pools = pools.clone();
        let m_cert = cert_resolver;
        let m_metrics = Arc::clone(&metrics);
        let m_shutdown = shutdown_rx.clone();
        bg_tasks.spawn(async move {
            metrics::serve_metrics_listener(prep, m_state, m_pools, m_cert, m_metrics, m_shutdown)
                .await;
        });
    }

    #[cfg(test)]
    let test_session_sem = Arc::clone(&pools.session_sem);
    #[cfg(test)]
    let test_dynamic_session_sem = Arc::clone(&pools.dynamic_session_sem);
    let accept_state = Arc::clone(&state_for_tasks);
    let accept_metrics = Arc::clone(&metrics);
    let accept_shutdown = shutdown_rx;
    let join = tokio::spawn(async move {
        server::serve_accept_loop(
            listener,
            tls_acceptor,
            noise_keys,
            accept_state,
            pools,
            accept_metrics,
            accept_shutdown,
            bg_tasks,
            drain_timeout,
        )
        .await
    });

    Ok(RunningControlHandle {
        bound_addr,
        metrics_bound_addr,
        control_public_key,
        state,
        #[cfg(test)]
        metrics,
        #[cfg(test)]
        session_sem: test_session_sem,
        #[cfg(test)]
        dynamic_session_sem: test_dynamic_session_sem,
        shutdown_tx,
        join,
    })
}

/// Run the built-in zero-database declarative TS2021 control plane until `SIGINT` or `SIGTERM`.
pub async fn run_control(cfg: ControlConfig) -> Result<(), String> {
    let manifest_display = cfg.manifest_path.display().to_string();
    let tls_enabled = cfg.tls_cert_and_key.is_some();
    let handle = spawn_control_server(cfg)?;
    let static_nodes = handle.state.manifest().nodes.len();
    let domain = handle.state.manifest().raw.domain.clone();

    tracing::info!(
        listen = %handle.bound_addr,
        metrics_listen = ?handle.metrics_bound_addr,
        tls = tls_enabled,
        control_public_key = %handle.control_public_key,
        domain = %domain,
        static_nodes,
        manifest = %manifest_display,
        "keel-control declarative TS2021 control plane ready"
    );

    let mut join = handle.join;
    tokio::select! {
        res = &mut join => {
            match res {
                Ok(inner) => inner,
                Err(join_err) => Err(format!("control server task panicked: {join_err}")),
            }
        }
        () = wait_for_shutdown_signal() => {
            tracing::info!("shutdown signal received; stopping keel-control");
            let _ = handle.shutdown_tx.send(true);
            match tokio::time::timeout(Duration::from_secs(5), join).await {
                Ok(Ok(inner)) => inner,
                Ok(Err(join_err)) => Err(format!("control server task panicked: {join_err}")),
                Err(_) => Ok(()),
            }
        }
    }
}

async fn watch_control_reloads(
    manifest_path: PathBuf,
    mut last_manifest_stamp: FileStamp,
    cert_resolver: Option<Arc<ReloadableCertResolver>>,
    state: Arc<state::ControlState>,
    reload_machine_limiter: Arc<admission::MachineSessionLimiter>,
    metrics: Arc<metrics::ControlMetrics>,
    #[cfg(unix)] mut sighup: Option<tokio::signal::unix::Signal>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut poll = tokio::time::interval(RELOAD_POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    poll.tick().await;

    loop {
        #[cfg(unix)]
        let force_reload = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            _ = poll.tick() => false,
            Some(()) = async {
                match sighup.as_mut() {
                    Some(sig) => sig.recv().await,
                    None => std::future::pending().await,
                }
            } => true,
        };

        #[cfg(not(unix))]
        let force_reload = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            _ = poll.tick() => false,
        };

        if let Some(ref resolver) = cert_resolver {
            let resolver_cl = Arc::clone(resolver);
            let tls_res = tokio::task::spawn_blocking(move || {
                if force_reload {
                    resolver_cl.force_reload().map(|()| true)
                } else {
                    resolver_cl.reload_if_changed()
                }
            })
            .await;
            match tls_res {
                Ok(Ok(true)) => {
                    metrics.record_reload(
                        metrics::ReloadTarget::Tls,
                        true,
                        chrono::Utc::now().timestamp(),
                    );
                    tracing::info!("reloaded control plane TLS certificate and key");
                }
                Ok(Ok(false)) => {}
                Ok(Err(err)) => {
                    metrics.record_reload(metrics::ReloadTarget::Tls, false, 0);
                    tracing::error!(
                        error = %err,
                        "failed to reload control plane TLS certificate/key; retaining previous keypair"
                    );
                }
                Err(err) => {
                    metrics.record_reload(metrics::ReloadTarget::Tls, false, 0);
                    tracing::error!(
                        error = %err,
                        "TLS reload worker panicked; retaining previous keypair"
                    );
                }
            }
        }

        let next_stamp = match read_stamp(&manifest_path, "tailnet manifest") {
            Ok(s) => s,
            Err(err) => {
                metrics.record_reload(metrics::ReloadTarget::Manifest, false, 0);
                tracing::error!(
                    path = %manifest_path.display(),
                    error = %err,
                    "failed to stat tailnet manifest during reload; retaining previous active manifest"
                );
                continue;
            }
        };
        if !force_reload && next_stamp == last_manifest_stamp {
            continue;
        }

        let load_path = manifest_path.clone();
        let loaded = tokio::task::spawn_blocking(move || load_manifest_file(&load_path)).await;
        match loaded {
            Ok(Ok((validated, stamp))) => {
                let nodes_len = validated.nodes.len();
                let acls_len = validated.raw.acls.len();
                let grants_len = validated.raw.grants.len();
                match state.reload_manifest_async(validated).await {
                    Ok(()) => {
                        reload_machine_limiter.evict_unauthorized(|mk, tier| {
                            state.has_active_authorized_machine_for_tier(mk, tier)
                        });
                        last_manifest_stamp = stamp;
                        metrics.record_reload(
                            metrics::ReloadTarget::Manifest,
                            true,
                            chrono::Utc::now().timestamp(),
                        );
                        tracing::info!(
                            path = %manifest_path.display(),
                            static_nodes = nodes_len,
                            acls = acls_len,
                            grants = grants_len,
                            "reloaded declarative tailnet manifest and broadcast updated MapResponse"
                        );
                    }
                    Err(err) => {
                        metrics.record_reload(metrics::ReloadTarget::Manifest, false, 0);
                        tracing::error!(
                            path = %manifest_path.display(),
                            error = %err,
                            "rejected tailnet manifest reload; retaining previous active manifest"
                        );
                    }
                }
            }
            Ok(Err(err)) => {
                metrics.record_reload(metrics::ReloadTarget::Manifest, false, 0);
                tracing::error!(
                    path = %manifest_path.display(),
                    error = %err,
                    "invalid tailnet manifest on reload; retaining previous active manifest"
                );
            }
            Err(join_err) => {
                metrics.record_reload(metrics::ReloadTarget::Manifest, false, 0);
                tracing::error!(
                    path = %manifest_path.display(),
                    error = %join_err,
                    "manifest reload worker panicked; retaining previous active manifest"
                );
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
