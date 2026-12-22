//! Symlink-safe regular-file reader and hot-reloadable rustls (`ring`) TLS certificate resolver.

use std::{
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, RwLock},
    time::SystemTime,
};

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

const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// Errors returned while reading regular files or loading PEM TLS certificates.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Filesystem I/O error.
    #[error("{context}: {source}")]
    Io {
        /// Operation label.
        context: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Symlink, non-regular file, or size-limit policy violation.
    #[error("{0}")]
    Policy(String),
    /// PEM / certificate / private-key validation failure.
    #[error("{0}")]
    Tls(String),
}

/// File identity and modification stamp used to detect atomic file replacements and edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub modified: Option<SystemTime>,
    pub len: u64,
    pub dev: u64,
    pub ino: u64,
}

/// Inspect a regular file without following symlinks on either the file or its parent directory.
pub fn read_stamp(path: &Path, label: &'static str) -> Result<FileStamp, TlsError> {
    let abs_path = crate::sys::absolutize_checked_path(path, label).map_err(TlsError::Policy)?;
    let path = abs_path.as_path();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    #[cfg(unix)]
    crate::sys::validate_ancestor_chain(parent).map_err(TlsError::Policy)?;
    let pmeta = fs::symlink_metadata(parent).map_err(|source| TlsError::Io {
        context: "stat parent directory",
        source,
    })?;
    if pmeta.file_type().is_symlink() {
        return Err(TlsError::Policy(format!(
            "refusing symlinked {label} directory {}",
            parent.display()
        )));
    }
    if !pmeta.is_dir() {
        return Err(TlsError::Policy(format!(
            "{label} parent path {} is not a directory",
            parent.display()
        )));
    }

    let meta = fs::symlink_metadata(path).map_err(|source| TlsError::Io {
        context: "stat regular file",
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(TlsError::Policy(format!(
            "refusing symlinked {label} path {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(TlsError::Policy(format!(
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

/// Read a trusted daemon PID file (`<= max_bytes`), verifying on Unix that the ancestor chain,
/// parent directory, and opened file descriptor (`fstat`) are owned by `root` or `current_euid()`,
/// have single hardlink count (`nlink == 1`), and are neither group- nor world-writable.
pub fn read_trusted_pid_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, TlsError> {
    let abs_path =
        crate::sys::absolutize_checked_path(path, "derper PID").map_err(TlsError::Policy)?;
    let path = abs_path.as_path();
    let stamp = read_stamp(path, "derper PID")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("/"),
        };
        crate::sys::validate_ancestor_chain(parent).map_err(TlsError::Policy)?;
        let pmeta = fs::symlink_metadata(parent).map_err(|source| TlsError::Io {
            context: "stat PID parent directory",
            source,
        })?;
        let euid = crate::sys::current_euid();
        if pmeta.uid() != 0 && pmeta.uid() != euid {
            return Err(TlsError::Policy(format!(
                "derper PID directory {} owned by untrusted uid {} (expected root or uid {euid})",
                parent.display(),
                pmeta.uid()
            )));
        }
        let pmode = pmeta.permissions().mode();
        if pmode & 0o022 != 0 {
            return Err(TlsError::Policy(format!(
                "derper PID directory {} is group- or world-writable (mode {:04o})",
                parent.display(),
                pmode & 0o7777
            )));
        }
    }
    read_regular_limited_checked(path, stamp, max_bytes, "derper PID", 0o7022, true)
}

pub fn read_regular_limited(
    path: &Path,
    stamp: FileStamp,
    max_bytes: u64,
    label: &'static str,
) -> Result<Vec<u8>, TlsError> {
    let abs_path = crate::sys::absolutize_checked_path(path, label).map_err(TlsError::Policy)?;
    let path = abs_path.as_path();
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("/"),
        };
        crate::sys::validate_ancestor_chain(parent).map_err(TlsError::Policy)?;
    }
    read_regular_limited_checked(path, stamp, max_bytes, label, 0o7022, true)
}

fn read_private_key_limited(
    path: &Path,
    stamp: FileStamp,
    max_bytes: u64,
    label: &'static str,
) -> Result<Vec<u8>, TlsError> {
    let abs_path = crate::sys::absolutize_checked_path(path, label).map_err(TlsError::Policy)?;
    let path = abs_path.as_path();
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("/"),
        };
        crate::sys::validate_ancestor_chain(parent).map_err(TlsError::Policy)?;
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
) -> Result<Vec<u8>, TlsError> {
    if stamp.len > max_bytes {
        return Err(TlsError::Policy(format!(
            "{label} file {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    #[cfg(unix)]
    let file = {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("/"),
        };
        // Pin the (already validated) parent directory and open the file relative to it with
        // `openat` instead of re-opening by path, so no directory swap can redirect the read.
        let pmeta = fs::symlink_metadata(parent).map_err(|source| TlsError::Io {
            context: "stat parent directory",
            source,
        })?;
        let dir_fd = {
            let mut opts = fs::OpenOptions::new();
            opts.read(true);
            opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            opts.open(parent).map_err(|source| TlsError::Io {
                context: "open parent directory",
                source,
            })?
        };
        let dmeta = dir_fd.metadata().map_err(|source| TlsError::Io {
            context: "stat open parent directory",
            source,
        })?;
        if !dmeta.is_dir()
            || dmeta.file_type().is_symlink()
            || (dmeta.dev(), dmeta.ino()) != (pmeta.dev(), pmeta.ino())
        {
            return Err(TlsError::Policy(format!(
                "{label} parent directory {} changed while opening",
                parent.display()
            )));
        }
        let name = path.file_name().ok_or_else(|| {
            TlsError::Policy(format!("{label} path {} has no file name", path.display()))
        })?;
        let file = crate::sys::open_regular_file_at(dir_fd.as_fd(), name).map_err(|source| {
            TlsError::Io {
                context: "open regular file",
                source,
            }
        })?;
        let fd_meta = file.metadata().map_err(|source| TlsError::Io {
            context: "stat open regular file",
            source,
        })?;
        if !fd_meta.is_file() {
            return Err(TlsError::Policy(format!(
                "open {label} path {} is not a regular file",
                path.display()
            )));
        }
        if fd_meta.dev() != stamp.dev || fd_meta.ino() != stamp.ino {
            return Err(TlsError::Policy(format!(
                "{label} file {} changed while opening",
                path.display()
            )));
        }
        let euid = crate::sys::current_euid();
        if fd_meta.uid() != 0 && fd_meta.uid() != euid {
            return Err(TlsError::Policy(format!(
                "{label} file {} owned by untrusted uid {} (expected root or uid {euid})",
                path.display(),
                fd_meta.uid()
            )));
        }
        let mode = fd_meta.permissions().mode();
        if mode & forbidden_mode_mask != 0 {
            return Err(TlsError::Policy(format!(
                "{label} file {} has unsafe mode {:04o}",
                path.display(),
                mode & 0o7777
            )));
        }
        if require_single_link && fd_meta.nlink() != 1 {
            return Err(TlsError::Policy(format!(
                "{label} file {} has {} hardlinks (expected 1)",
                path.display(),
                fd_meta.nlink()
            )));
        }
        file
    };
    #[cfg(not(unix))]
    let file = {
        let _ = (forbidden_mode_mask, require_single_link);
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        opts.open(path).map_err(|source| TlsError::Io {
            context: "open regular file",
            source,
        })?
    };
    let mut out = Vec::with_capacity(stamp.len as usize);
    let n = file
        .take(max_bytes + 1)
        .read_to_end(&mut out)
        .map_err(|source| TlsError::Io {
            context: "read regular file",
            source,
        })?;
    if n as u64 > max_bytes {
        return Err(TlsError::Policy(format!(
            "{label} file {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(out)
}

fn certified_key_from_pem(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<CertifiedKey>, TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Tls(format!("parse PEM certificate chain: {e}")))?;
    if certs.is_empty() {
        return Err(TlsError::Tls(
            "PEM certificate file contains no certificates".to_string(),
        ));
    }

    let key_der: PrivateKeyDer<'static> = match PrivateKeyDer::from_pem_slice(key_pem) {
        Ok(k) => k,
        Err(pem::Error::NoItemsFound) => {
            return Err(TlsError::Tls(
                "PEM key file contains no supported private key".to_string(),
            ));
        }
        Err(e) => {
            return Err(TlsError::Tls(format!("parse PEM private key: {e}")));
        }
    };

    let signing_key = ring::sign::any_supported_type(&key_der)
        .map_err(|e| TlsError::Tls(format!("load private key into ring signer: {e}")))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| TlsError::Tls(format!("certificate does not match private key: {e}")))?;

    Ok(Arc::new(certified))
}

/// Thread-safe, hot-reloadable TLS certificate resolver keeping the last valid certificate if a
/// mid-rotation reload fails.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
    last_stamp: Mutex<(FileStamp, FileStamp)>,
}

impl ReloadableCertResolver {
    pub fn load(cert_path: PathBuf, key_path: PathBuf) -> Result<Self, TlsError> {
        let cert_path = crate::sys::absolutize_checked_path(&cert_path, "TLS certificate path")
            .map_err(TlsError::Policy)?;
        let key_path = crate::sys::absolutize_checked_path(&key_path, "TLS key path")
            .map_err(TlsError::Policy)?;
        let cert_stamp = read_stamp(&cert_path, "TLS")?;
        let key_stamp = read_stamp(&key_path, "TLS")?;
        let cert_pem = read_regular_limited(&cert_path, cert_stamp, MAX_PEM_BYTES, "TLS")?;
        let key_pem = Zeroizing::new(read_private_key_limited(
            &key_path,
            key_stamp,
            MAX_PEM_BYTES,
            "TLS private key",
        )?);
        let ck = certified_key_from_pem(&cert_pem, &key_pem)?;

        Ok(Self {
            cert_path,
            key_path,
            current: RwLock::new(ck),
            last_stamp: Mutex::new((cert_stamp, key_stamp)),
        })
    }

    pub fn force_reload(&self) -> Result<(), TlsError> {
        self.reload_inner(true).map(|_| ())
    }

    pub fn reload_if_changed(&self) -> Result<bool, TlsError> {
        self.reload_inner(false)
    }

    fn reload_inner(&self, force: bool) -> Result<bool, TlsError> {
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
        let next = certified_key_from_pem(&cert_pem, &key_pem)?;

        {
            let mut cur = self
                .current
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *cur = next;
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

fn ring_crypto_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    static RING_PROVIDER: LazyLock<Arc<tokio_rustls::rustls::crypto::CryptoProvider>> =
        LazyLock::new(|| {
            #[allow(deprecated)]
            let provider = ring::default_provider();
            Arc::new(provider)
        });
    Arc::clone(&RING_PROVIDER)
}

pub fn build_tls_acceptor(resolver: Arc<ReloadableCertResolver>) -> Result<TlsAcceptor, TlsError> {
    let mut cfg = ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Tls(format!("TLS protocol versions: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}
