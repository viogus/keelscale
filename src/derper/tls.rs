//! Hot-reloadable rustls (`ring`) certificate configuration for `keelscaled derper`.

use std::{
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex, RwLock,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, SystemTime},
};

use tokio::sync::watch;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::ring,
        pki_types::{
            CertificateDer, PrivateKeyDer,
            pem::{self, PemObject as _},
        },
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    },
};
use zeroize::Zeroizing;

use super::DerperError;

const MAX_PEM_BYTES: u64 = 1024 * 1024;
const CERT_POLL_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) modified: Option<SystemTime>,
    pub(crate) len: u64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

#[cfg(unix)]
fn validate_direct_parent(parent: &Path, label: &'static str) -> Result<(), DerperError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    super::server::validate_ancestor_chain(parent).map_err(DerperError::Policy)?;
    let pmeta = fs::symlink_metadata(parent).map_err(|source| DerperError::Io {
        context: "stat parent directory",
        source,
    })?;
    if pmeta.file_type().is_symlink() {
        return Err(DerperError::Policy(format!(
            "refusing symlinked {label} directory {}",
            parent.display()
        )));
    }
    if !pmeta.is_dir() {
        return Err(DerperError::Policy(format!(
            "{label} parent path {} is not a directory",
            parent.display()
        )));
    }
    if crate::state::is_forbidden_shared_state_dir(parent) {
        return Err(DerperError::Policy(format!(
            "refusing shared system directory {} as {label} parent",
            parent.display()
        )));
    }
    let mode = pmeta.permissions().mode();
    if (mode & 0o022) != 0 {
        return Err(DerperError::Policy(format!(
            "refusing group- or world-writable {label} directory {} (mode {:04o})",
            parent.display(),
            mode & 0o7777
        )));
    }
    let euid = crate::ipc::current_euid();
    if pmeta.uid() != 0 && pmeta.uid() != euid {
        return Err(DerperError::Policy(format!(
            "refusing {label} directory {} owned by untrusted uid {} (expected root or uid {euid})",
            parent.display(),
            pmeta.uid()
        )));
    }
    Ok(())
}

pub(crate) fn read_stamp(path: &Path, label: &'static str) -> Result<FileStamp, DerperError> {
    let abs_path =
        crate::state::absolutize_checked_path(path, label).map_err(DerperError::Policy)?;
    let path = abs_path.as_path();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    #[cfg(unix)]
    validate_direct_parent(parent, label)?;

    let meta = fs::symlink_metadata(path).map_err(|source| DerperError::Io {
        context: "stat regular file",
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(DerperError::Policy(format!(
            "refusing symlinked {label} path {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(DerperError::Policy(format!(
            "{label} path {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt as _;
        (meta.dev(), meta.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0, 0);

    Ok(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        dev,
        ino,
    })
}

pub(crate) fn read_regular_limited(
    path: &Path,
    stamp: FileStamp,
    max_bytes: u64,
    label: &'static str,
) -> Result<Vec<u8>, DerperError> {
    let abs_path =
        crate::state::absolutize_checked_path(path, label).map_err(DerperError::Policy)?;
    let path = abs_path.as_path();
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("/"),
        };
        validate_direct_parent(parent, label)?;
    }
    read_regular_limited_checked(path, stamp, max_bytes, label, 0o7022, true)
}

fn read_private_key_limited(
    path: &Path,
    stamp: FileStamp,
    max_bytes: u64,
    label: &'static str,
) -> Result<Vec<u8>, DerperError> {
    let abs_path =
        crate::state::absolutize_checked_path(path, label).map_err(DerperError::Policy)?;
    let path = abs_path.as_path();
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("/"),
        };
        validate_direct_parent(parent, label)?;
    }
    read_regular_limited_checked(path, stamp, max_bytes, label, 0o7077, true)
}

fn read_regular_limited_checked(
    path: &Path,
    stamp: FileStamp,
    max_bytes: u64,
    label: &'static str,
    forbidden_mode_mask: u32,
    require_single_link: bool,
) -> Result<Vec<u8>, DerperError> {
    if stamp.len > max_bytes {
        return Err(DerperError::Policy(format!(
            "{label} file {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    #[cfg(unix)]
    let file = {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("/"),
        };
        // Pin the (already validated) parent directory and open the file relative to it with
        // `openat` instead of re-opening by path, so no directory swap can redirect the read.
        let pmeta = fs::symlink_metadata(parent).map_err(|source| DerperError::Io {
            context: "stat parent directory",
            source,
        })?;
        let dir_fd = {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut opts = fs::OpenOptions::new();
            opts.read(true);
            opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            opts.open(parent).map_err(|source| DerperError::Io {
                context: "open parent directory",
                source,
            })?
        };
        let dmeta = dir_fd.metadata().map_err(|source| DerperError::Io {
            context: "stat open parent directory",
            source,
        })?;
        if !dmeta.is_dir()
            || dmeta.file_type().is_symlink()
            || (dmeta.dev(), dmeta.ino()) != (pmeta.dev(), pmeta.ino())
        {
            return Err(DerperError::Policy(format!(
                "{label} parent directory {} changed while opening",
                parent.display()
            )));
        }
        let name = path.file_name().ok_or_else(|| {
            DerperError::Policy(format!("{label} path {} has no file name", path.display()))
        })?;
        // `open_regular_file_at` performs the `openat(2)` with `O_NOFOLLOW` under the pinned
        // `dir_fd`; the derper crate is `#![forbid(unsafe_code)]`, so the only `unsafe` needed
        // for that syscall lives in `state.rs` behind this safe API.
        let file = crate::state::open_regular_file_at(dir_fd.as_fd(), name).map_err(|source| {
            DerperError::Io {
                context: "open regular file",
                source,
            }
        })?;
        let fd_meta = file.metadata().map_err(|source| DerperError::Io {
            context: "stat open regular file",
            source,
        })?;
        if !fd_meta.is_file() {
            return Err(DerperError::Policy(format!(
                "open {label} path {} is not a regular file",
                path.display()
            )));
        }
        if fd_meta.dev() != stamp.dev || fd_meta.ino() != stamp.ino {
            return Err(DerperError::Policy(format!(
                "{label} file {} changed while opening",
                path.display()
            )));
        }
        let euid = crate::ipc::current_euid();
        if fd_meta.uid() != 0 && fd_meta.uid() != euid {
            return Err(DerperError::Policy(format!(
                "{label} file {} owned by untrusted uid {} (expected root or uid {euid})",
                path.display(),
                fd_meta.uid()
            )));
        }
        let mode = fd_meta.permissions().mode();
        if mode & forbidden_mode_mask != 0 {
            return Err(DerperError::Policy(format!(
                "{label} file {} has unsafe mode {:04o}",
                path.display(),
                mode & 0o7777
            )));
        }
        if require_single_link && fd_meta.nlink() != 1 {
            return Err(DerperError::Policy(format!(
                "{label} file {} has {} hardlinks (expected 1)",
                path.display(),
                fd_meta.nlink()
            )));
        }
        file
    };
    #[cfg(not(unix))]
    let file = {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        opts.open(path).map_err(|source| DerperError::Io {
            context: "open regular file",
            source,
        })?
    };
    let mut out = Zeroizing::new(Vec::with_capacity(stamp.len as usize));
    let n = file
        .take(max_bytes + 1)
        .read_to_end(&mut out)
        .map_err(|source| DerperError::Io {
            context: "read regular file",
            source,
        })?;
    if n as u64 > max_bytes {
        return Err(DerperError::Policy(format!(
            "{label} file {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(std::mem::take(&mut *out))
}

pub(crate) fn read_secret_file_limited(
    path: &Path,
    max_bytes: u64,
    label: &'static str,
) -> Result<Zeroizing<Vec<u8>>, DerperError> {
    let stamp = read_stamp(path, label)?;
    read_private_key_limited(path, stamp, max_bytes, label).map(Zeroizing::new)
}

const NO_LEAF_EXPIRY_UNIX: i64 = i64::MIN;

fn certified_key_and_expiry_from_pem(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<CertifiedKey>, Option<i64>), DerperError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DerperError::Tls(format!("parse PEM certificate chain: {e}")))?;
    if certs.is_empty() {
        return Err(DerperError::Tls(
            "PEM certificate file contains no certificates".to_string(),
        ));
    }
    let leaf_not_after =
        crate::metrics_http::parse_x509_leaf_not_after_unix(certs[0].as_ref());
    if leaf_not_after.is_none() {
        tracing::warn!(
            "loaded TLS leaf certificate whose X.509 DER notAfter timestamp could not be extracted; TLS expiry gauges will be omitted"
        );
    }

    let key_der: PrivateKeyDer<'static> = match PrivateKeyDer::from_pem_slice(key_pem) {
        Ok(k) => k,
        Err(pem::Error::NoItemsFound) => {
            return Err(DerperError::Tls(
                "PEM key file contains no supported private key".to_string(),
            ));
        }
        Err(e) => {
            return Err(DerperError::Tls(format!("parse PEM private key: {e}")));
        }
    };

    let signing_key = ring::sign::any_supported_type(&key_der)
        .map_err(|e| DerperError::Tls(format!("load private key into ring signer: {e}")))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| DerperError::Tls(format!("certificate does not match private key: {e}")))?;

    Ok((Arc::new(certified), leaf_not_after))
}

/// Thread-safe, hot-reloadable TLS certificate resolver keeping the last valid certificate if a
/// mid-rotation reload fails.
#[derive(Debug)]
pub(crate) struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
    leaf_not_after_unix: AtomicI64,
    last_stamp: Mutex<(FileStamp, FileStamp)>,
}

impl ReloadableCertResolver {
    pub(crate) fn load(cert_path: PathBuf, key_path: PathBuf) -> Result<Self, DerperError> {
        let cert_path = crate::state::absolutize_checked_path(&cert_path, "TLS certificate path")
            .map_err(DerperError::Policy)?;
        let key_path = crate::state::absolutize_checked_path(&key_path, "TLS key path")
            .map_err(DerperError::Policy)?;
        let cert_stamp = read_stamp(&cert_path, "TLS")?;
        let key_stamp = read_stamp(&key_path, "TLS")?;
        let cert_pem = read_regular_limited(&cert_path, cert_stamp, MAX_PEM_BYTES, "TLS")?;
        let key_pem = Zeroizing::new(read_private_key_limited(
            &key_path,
            key_stamp,
            MAX_PEM_BYTES,
            "TLS private key",
        )?);
        let (ck, leaf_not_after) = certified_key_and_expiry_from_pem(&cert_pem, &key_pem)?;

        Ok(Self {
            cert_path,
            key_path,
            current: RwLock::new(ck),
            leaf_not_after_unix: AtomicI64::new(leaf_not_after.unwrap_or(NO_LEAF_EXPIRY_UNIX)),
            last_stamp: Mutex::new((cert_stamp, key_stamp)),
        })
    }

    pub(crate) fn leaf_not_after_unix(&self) -> Option<i64> {
        let v = self.leaf_not_after_unix.load(Ordering::Acquire);
        (v != NO_LEAF_EXPIRY_UNIX).then_some(v)
    }

    pub(crate) fn force_reload(&self) -> Result<(), DerperError> {
        self.reload_inner(true).map(|_| ())
    }

    pub(crate) fn reload_if_changed(&self) -> Result<bool, DerperError> {
        self.reload_inner(false)
    }

    fn reload_inner(&self, force: bool) -> Result<bool, DerperError> {
        let cert_stamp = read_stamp(&self.cert_path, "TLS")?;
        let key_stamp = read_stamp(&self.key_path, "TLS")?;
        if !force {
            let guard = self
                .last_stamp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *guard == (cert_stamp, key_stamp) {
                return Ok(false);
            }
        }

        let cert_pem = read_regular_limited(&self.cert_path, cert_stamp, MAX_PEM_BYTES, "TLS")?;
        let key_pem = Zeroizing::new(read_private_key_limited(
            &self.key_path,
            key_stamp,
            MAX_PEM_BYTES,
            "TLS private key",
        )?);
        let (next, leaf_not_after) = certified_key_and_expiry_from_pem(&cert_pem, &key_pem)?;

        {
            let mut cur = self
                .current
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *cur = next;
            self.leaf_not_after_unix.store(
                leaf_not_after.unwrap_or(NO_LEAF_EXPIRY_UNIX),
                Ordering::Release,
            );
        }
        {
            let mut stamp = self
                .last_stamp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *stamp = (cert_stamp, key_stamp);
        }

        Ok(true)
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let guard = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(Arc::clone(&*guard))
    }
}

/// Returns the cached `ring`-backed `CryptoProvider` for `derper` TLS configs.
pub(super) fn ring_crypto_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    static RING_PROVIDER: LazyLock<Arc<tokio_rustls::rustls::crypto::CryptoProvider>> =
        LazyLock::new(|| {
            // Keelscale intentionally pins pure-Rust/asm `ring` rather than `aws-lc-rs` for static
            // musl and OpenWrt builds.
            #[allow(deprecated)]
            let provider = ring::default_provider();
            Arc::new(provider)
        });
    Arc::clone(&RING_PROVIDER)
}

pub(crate) fn build_tls_acceptor(
    resolver: Arc<ReloadableCertResolver>,
) -> Result<TlsAcceptor, DerperError> {
    let mut cfg = ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| DerperError::Tls(format!("TLS protocol versions: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub(crate) async fn watch_reloads(
    cert_resolver: Arc<ReloadableCertResolver>,
    auth_keys: Option<Arc<super::verify::ReloadableAuthorizedKeys>>,
    state: Arc<super::server::DerpServerState>,
    #[cfg(unix)] mut sighup: Option<tokio::signal::unix::Signal>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut poll = tokio::time::interval(CERT_POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    poll.tick().await;

    loop {
        #[cfg(unix)]
        let trigger_force: bool = tokio::select! {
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
        let trigger_force: bool = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            _ = poll.tick() => false,
        };

        let r = Arc::clone(&cert_resolver);
        let ak = auth_keys.clone();
        if trigger_force {
            state.verifier.clear_cache();
        }
        let res = tokio::task::spawn_blocking(move || {
            let cert_res = if trigger_force {
                r.force_reload().map(|()| true)
            } else {
                r.reload_if_changed()
            };
            let auth_res = ak.map(|keys| {
                if trigger_force {
                    keys.force_reload().map(Some)
                } else {
                    keys.reload_if_changed()
                }
            });
            (cert_res, auth_res)
        })
        .await;

        match res {
            Ok((cert_res, auth_res)) => {
                match cert_res {
                    Ok(true) => {
                        state
                            .metrics
                            .record_reload(super::metrics::DerpReloadTarget::Tls, true);
                        tracing::info!(
                            via_sighup = trigger_force,
                            "reloaded TLS certificate and key"
                        );
                    }
                    Ok(false) => {}
                    Err(err) => {
                        state
                            .metrics
                            .record_reload(super::metrics::DerpReloadTarget::Tls, false);
                        tracing::warn!(
                            error = %err,
                            via_sighup = trigger_force,
                            "TLS certificate reload failed; keeping previous certificate"
                        );
                    }
                }
                if let Some(auth_res) = auth_res {
                    match auth_res {
                        Ok(Some(count)) => {
                            state.metrics.record_reload(
                                super::metrics::DerpReloadTarget::AuthorizedKeys,
                                true,
                            );
                            let evicted = state.evict_unauthorized();
                            tracing::info!(
                                via_sighup = trigger_force,
                                authorized_keys = count,
                                evicted_sessions = evicted,
                                "reloaded DERP authorized node keys"
                            );
                        }
                        Ok(None) => {}
                        Err(err) => {
                            state.metrics.record_reload(
                                super::metrics::DerpReloadTarget::AuthorizedKeys,
                                false,
                            );
                            tracing::warn!(
                                error = %err,
                                via_sighup = trigger_force,
                                "DERP authorized node keys reload failed; keeping previous allowlist"
                            );
                        }
                    }
                }
            }
            Err(err) => {
                state
                    .metrics
                    .record_reload(super::metrics::DerpReloadTarget::Tls, false);
                if auth_keys.is_some() {
                    state
                        .metrics
                        .record_reload(super::metrics::DerpReloadTarget::AuthorizedKeys, false);
                }
                tracing::warn!(error = %err, "TLS/allowlist reload task failed");
            }
        }

        if state.verifier.has_verify_socket() {
            let evicted = recheck_verify_socket_with_shutdown(&state, Some(&mut shutdown_rx)).await;
            if evicted > 0 || trigger_force {
                tracing::info!(
                    via_sighup = trigger_force,
                    evicted_verify_socket = evicted,
                    "re-verified active DERP sessions against verify-socket"
                );
            }
        }
    }
}

#[cfg(test)]
pub(crate) async fn recheck_verify_socket(
    state: &std::sync::Arc<super::server::DerpServerState>,
) -> usize {
    recheck_verify_socket_with_shutdown(state, None).await
}

pub(crate) async fn recheck_verify_socket_with_shutdown(
    state: &std::sync::Arc<super::server::DerpServerState>,
    mut shutdown_rx: Option<&mut tokio::sync::watch::Receiver<bool>>,
) -> usize {
    use tokio::task::JoinSet;

    const RECHECK_CONCURRENCY: usize = 8;
    const RECHECK_SWEEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
    const MAX_CONSECUTIVE_TRANSIENT_ERRORS: usize = 3;

    let keys = state.connected_keys();
    if keys.is_empty() {
        return 0;
    }

    let deadline = tokio::time::Instant::now() + RECHECK_SWEEP_BUDGET;
    let mut iter = keys.into_iter();
    let mut inflight = JoinSet::new();
    for key in (&mut iter).take(RECHECK_CONCURRENCY) {
        let st = std::sync::Arc::clone(state);
        inflight.spawn(async move { (key, st.verifier.verify_peer(key, true).await) });
    }

    let mut revoked = Vec::new();
    let mut consecutive_transient = 0usize;
    let mut processed = 0usize;

    while !inflight.is_empty() {
        let step = match shutdown_rx.as_deref_mut() {
            Some(sd) => {
                if *sd.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = sd.changed() => {
                        if *sd.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = tokio::time::timeout_at(deadline, inflight.join_next()) => res,
                }
            }
            None => tokio::time::timeout_at(deadline, inflight.join_next()).await,
        };

        let Ok(Some(Ok((key, outcome)))) = step else {
            tracing::warn!(
                "verify-socket session sweep exceeded {:?} budget; deferring remaining checks",
                RECHECK_SWEEP_BUDGET
            );
            break;
        };
        processed += 1;

        match outcome {
            super::verify::VerifyOutcome::Denied => {
                consecutive_transient = 0;
                revoked.push(key);
            }
            super::verify::VerifyOutcome::Admitted => {
                consecutive_transient = 0;
            }
            super::verify::VerifyOutcome::RateLimited
            | super::verify::VerifyOutcome::TransientError => {
                consecutive_transient += 1;
                if consecutive_transient >= MAX_CONSECUTIVE_TRANSIENT_ERRORS {
                    tracing::warn!(
                        consecutive_transient,
                        "verify-socket unresponsive during session sweep; aborting sweep early"
                    );
                    break;
                }
            }
        }

        if let Some(next_key) = iter.next() {
            let st = std::sync::Arc::clone(state);
            inflight
                .spawn(async move { (next_key, st.verifier.verify_peer(next_key, true).await) });
        }
    }

    state
        .recheck_cursor
        .fetch_add(processed.max(1), std::sync::atomic::Ordering::Relaxed);
    state.evict_keys(&revoked, "revoked by verify-socket")
}
