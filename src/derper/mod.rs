//! Built-in pure-Rust Tailscale DERP (`v2`) + STUN relay server (`keelscaled derper`).

#![forbid(unsafe_code)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use tokio::sync::watch;

pub(crate) mod http;
pub(crate) mod server;
mod stun;
pub(crate) mod tls;
mod verify;

#[cfg(test)]
mod tests;

/// Configuration for the built-in DERP + STUN relay server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerperConfig {
    /// TCP listen socket address for TLS/HTTP/DERP (default `[::]:8443`).
    pub listen: SocketAddr,
    /// When `true` and [`Self::listen`] fails with an IPv6-unsupported address error, fall back
    /// to IPv4 `0.0.0.0:<port>`.
    pub listen_v4_fallback: bool,
    /// Optional UDP listen socket address for STUN (default `Some([::]:3478)`, `None` disables STUN).
    pub stun_listen: Option<SocketAddr>,
    /// When `true` and [`Self::stun_listen`] fails with an IPv6-unsupported address error, fall
    /// back to IPv4 `0.0.0.0:<port>`.
    pub stun_v4_fallback: bool,
    /// PEM certificate chain path.
    pub cert_path: PathBuf,
    /// PEM private key path.
    pub key_path: PathBuf,
    /// Persistent DERP server X25519 key file path (`0600`).
    pub server_key_path: PathBuf,
    /// Optional local `keelscaled` Unix control socket for `--verify-socket` peer admission.
    pub verify_socket: Option<PathBuf>,
    /// Optional regular-file allowlist of authorized client `NodePublicKey` lines (`nodekey:<hex>`).
    pub authorized_keys_path: Option<PathBuf>,
}

/// Errors returned by the DERP/STUN server runtime.
#[derive(Debug, thiserror::Error)]
pub enum DerperError {
    /// Filesystem or network I/O error.
    #[error("{context}: {source}")]
    Io {
        /// Human-readable operation context.
        context: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Security or configuration policy violation (e.g. symlinked secret path).
    #[error("{0}")]
    Policy(String),
    /// Invalid certificate or key PEM / keypair mismatch.
    #[error("TLS certificate/key error: {0}")]
    Tls(String),
    /// Malformed or unsupported HTTP request.
    #[error("HTTP error: {0}")]
    Http(String),
    /// DERP framing or cryptographic handshake failure.
    #[error("DERP protocol error: {0}")]
    Protocol(String),
}

fn should_fallback_ipv6_to_v4(
    addr: SocketAddr,
    allow_fallback: bool,
    err: &std::io::Error,
) -> bool {
    allow_fallback
        && addr.is_ipv6()
        && matches!(
            err.raw_os_error(),
            Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL | libc::EPROTONOSUPPORT | libc::EINVAL)
        )
}

fn fallback_v4_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
}

/// Run the built-in DERP + STUN relay server until `SIGINT` or `SIGTERM`.
pub async fn run_derper(mut cfg: DerperConfig) -> Result<(), String> {
    cfg.verify_socket = cfg
        .verify_socket
        .as_deref()
        .map(verify::pin_verify_socket_path)
        .transpose()
        .map_err(|e| format!("validate --verify-socket: {e}"))?;

    #[cfg(unix)]
    let sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(sig) => Some(sig),
        Err(err) => {
            tracing::warn!(error = %err, "failed to install SIGHUP handler for cert/key reload");
            None
        }
    };

    let keypair = server::load_or_init_server_key(&cfg.server_key_path)?;
    tracing::info!(server_public_key = %keypair.public, "loaded DERP server key");

    let cert_resolver = Arc::new(
        tls::ReloadableCertResolver::load(cfg.cert_path.clone(), cfg.key_path.clone())
            .map_err(|e| format!("load initial TLS certificate/key: {e}"))?,
    );
    let tls_acceptor = tls::build_tls_acceptor(Arc::clone(&cert_resolver))
        .map_err(|e| format!("configure TLS server: {e}"))?;

    let auth_keys = match cfg.authorized_keys_path.clone() {
        Some(path) => {
            let loaded = Arc::new(
                verify::ReloadableAuthorizedKeys::load(path)
                    .map_err(|e| format!("load DERP authorized keys: {e}"))?,
            );
            Some(loaded)
        }
        None => None,
    };
    let auth_keys_count = auth_keys.as_ref().map(|k| k.len());

    let (listener, bound_listen) = server::bind_tcp_listener(cfg.listen, cfg.listen_v4_fallback)
        .map_err(|e| format!("bind DERP TCP listener on {}: {e}", cfg.listen))?;

    let stun_bound = match cfg.stun_listen {
        Some(stun_addr) => {
            let (sock, actual) = stun::bind_udp_socket(stun_addr, cfg.stun_v4_fallback)
                .map_err(|e| format!("bind STUN UDP socket on {stun_addr}: {e}"))?;
            Some((sock, actual))
        }
        None => None,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let verifier = Arc::new(verify::PeerVerifier::new(
        cfg.verify_socket.clone(),
        auth_keys.clone(),
    ));
    let state = Arc::new(server::DerpServerState::new(keypair, verifier));

    let reload_task = tokio::spawn(tls::watch_reloads(
        Arc::clone(&cert_resolver),
        auth_keys,
        Arc::clone(&state),
        #[cfg(unix)]
        sighup,
        shutdown_rx.clone(),
    ));

    let stun_task = stun_bound.map(|(sock, actual_stun)| {
        tracing::info!(addr = %actual_stun, "STUN UDP listener ready");
        tokio::spawn(stun::run_stun_loop(sock, shutdown_rx.clone()))
    });

    if cfg.verify_socket.is_none() && cfg.authorized_keys_path.is_none() {
        tracing::warn!(
            listen = %bound_listen,
            "keelscaled derper running WITHOUT client verification (--verify-socket and --authorized-keys-file unset); relay is open to unauthenticated clients"
        );
    } else if let Some(ref sock) = cfg.verify_socket
        && !sock.exists()
    {
        tracing::warn!(
            verify_socket = %sock.display(),
            "configured --verify-socket does not currently exist; client admissions will fail closed until keelscaled creates it"
        );
    }

    tracing::info!(
        listen = %bound_listen,
        verify_socket = ?cfg.verify_socket,
        authorized_keys_count = ?auth_keys_count,
        "keelscaled derper listening"
    );

    let accept_task = tokio::spawn(server::run_accept_loop(
        listener,
        tls_acceptor,
        Arc::clone(&state),
        shutdown_rx.clone(),
    ));

    crate::daemon::wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received, stopping keelscaled derper");
    let _ = shutdown_tx.send(true);

    drop(accept_task.await);
    if let Some(task) = stun_task {
        drop(task.await);
    }
    drop(reload_task.await);
    Ok(())
}
