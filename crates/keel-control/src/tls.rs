//! Symlink-safe regular-file reader and hot-reloadable rustls (`ring`) TLS certificate resolver.

use std::{
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex, RwLock,
        atomic::{AtomicI64, Ordering},
    },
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
) -> Result<Zeroizing<Vec<u8>>, TlsError> {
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
    read_regular_limited_checked_zeroizing(path, stamp, max_bytes, label, 0o7077, true)
}

fn read_regular_limited_checked(
    path: &Path,
    stamp: FileStamp,
    max_bytes: u64,
    label: &'static str,
    forbidden_mode_mask: u32,
    require_single_link: bool,
) -> Result<Vec<u8>, TlsError> {
    let mut z = read_regular_limited_checked_zeroizing(
        path,
        stamp,
        max_bytes,
        label,
        forbidden_mode_mask,
        require_single_link,
    )?;
    Ok(std::mem::take(&mut *z))
}

fn read_regular_limited_checked_zeroizing(
    path: &Path,
    stamp: FileStamp,
    max_bytes: u64,
    label: &'static str,
    forbidden_mode_mask: u32,
    require_single_link: bool,
) -> Result<Zeroizing<Vec<u8>>, TlsError> {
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
    let cap = usize::try_from(stamp.len.min(max_bytes))
        .unwrap_or(0)
        .saturating_add(1);
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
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

const NO_LEAF_EXPIRY_UNIX: i64 = i64::MIN;

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    if (tag & 0x1f) == 0x1f {
        // High-tag-number form (>= 31) never appears in RFC 5280 Certificate/TBSCertificate/Validity.
        return None;
    }
    let rest = input.get(1..)?;
    let &first_len = rest.first()?;
    let (hdr_len_bytes, body_len) = if (first_len & 0x80) == 0 {
        (1usize, usize::from(first_len))
    } else {
        let n_bytes = usize::from(first_len & 0x7f);
        if n_bytes == 0 || n_bytes > 4 {
            return None;
        }
        let len_octets = rest.get(1..1 + n_bytes)?;
        if *len_octets.first()? == 0 {
            // Non-canonical DER length with leading zero byte.
            return None;
        }
        let mut acc = 0usize;
        for &b in len_octets {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 128 {
            // Non-canonical DER long-form encoding of length < 128.
            return None;
        }
        (1 + n_bytes, acc)
    };
    let after_hdr = rest.get(hdr_len_bytes..)?;
    let body = after_hdr.get(..body_len)?;
    let rem = after_hdr.get(body_len..)?;
    Some((tag, body, rem))
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn parse_x509_der_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    use chrono::TimeZone as _;

    let (year, tail) = match tag {
        // RFC 5280 §4.1.2.5.1 UTCTime: `YYMMDDHHMMSSZ` (1950..=2049 window).
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return None;
            }
            let yy = i32::try_from(parse_ascii_u32(&bytes[0..2])?).ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        // RFC 5280 §4.1.2.5.2 GeneralizedTime: `YYYYMMDDHHMMSSZ`.
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return None;
            }
            let year = i32::try_from(parse_ascii_u32(&bytes[0..4])?).ok()?;
            (year, &bytes[4..14])
        }
        _ => return None,
    };
    let month = parse_ascii_u32(&tail[0..2])?;
    let day = parse_ascii_u32(&tail[2..4])?;
    let hour = parse_ascii_u32(&tail[4..6])?;
    let min = parse_ascii_u32(&tail[6..8])?;
    let sec = parse_ascii_u32(&tail[8..10])?;
    chrono::Utc
        .with_ymd_and_hms(year, month, day, hour, min, sec)
        .single()
        .map(|dt| dt.timestamp())
}

/// Parse the X.509 leaf certificate `notAfter` validity timestamp (Unix epoch seconds) from DER
/// bytes without `unsafe` code. Returns `None` if `der` is malformed or truncated.
pub fn parse_x509_leaf_not_after_unix(der: &[u8]) -> Option<i64> {
    let (cert_tag, cert_body, cert_rem) = read_der_tlv(der)?;
    if cert_tag != 0x30 || !cert_rem.is_empty() {
        return None;
    }
    let (tbs_tag, tbs_body, after_tbs) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let (outer_sig_alg_tag, _, after_outer_sig_alg) = read_der_tlv(after_tbs)?;
    if outer_sig_alg_tag != 0x30 {
        return None;
    }
    let (sig_val_tag, sig_val_body, cert_tail) = read_der_tlv(after_outer_sig_alg)?;
    if sig_val_tag != 0x03 || sig_val_body.is_empty() || !cert_tail.is_empty() {
        return None;
    }

    let (t0, v0_body, rem0) = read_der_tlv(tbs_body)?;
    let after_serial = if t0 == 0xa0 {
        // Explicit `[0]` version (DER requires v2 = 1 or v3 = 2; default v1 omits `[0]`) followed
        // by INTEGER `serialNumber`.
        let (ver_tag, ver_body, ver_rem) = read_der_tlv(v0_body)?;
        if ver_tag != 0x02 || !ver_rem.is_empty() || !matches!(ver_body, [1] | [2]) {
            return None;
        }
        let (serial_tag, serial_body, rem_serial) = read_der_tlv(rem0)?;
        if serial_tag != 0x02 || serial_body.is_empty() {
            return None;
        }
        rem_serial
    } else if t0 == 0x02 && !v0_body.is_empty() {
        // Default v1 TBSCertificate omits `[0]` version and starts at `serialNumber`.
        rem0
    } else {
        return None;
    };
    let (sig_tag, _, after_sig) = read_der_tlv(after_serial)?;
    if sig_tag != 0x30 {
        return None;
    }
    let (issuer_tag, _, after_issuer) = read_der_tlv(after_sig)?;
    if issuer_tag != 0x30 {
        return None;
    }
    let (validity_tag, validity_body, _) = read_der_tlv(after_issuer)?;
    if validity_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_val, after_nb) = read_der_tlv(validity_body)?;
    let not_before = parse_x509_der_time(nb_tag, nb_val)?;
    let (na_tag, na_val, after_na) = read_der_tlv(after_nb)?;
    if !after_na.is_empty() {
        return None;
    }
    let not_after = parse_x509_der_time(na_tag, na_val)?;
    (not_after >= not_before).then_some(not_after)
}

pub(crate) fn read_secret_file_limited(
    path: &Path,
    max_bytes: u64,
    label: &'static str,
) -> Result<Zeroizing<Vec<u8>>, TlsError> {
    let stamp = read_stamp(path, label)?;
    read_private_key_limited(path, stamp, max_bytes, label)
}

fn certified_key_from_pem(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<CertifiedKey>, Option<i64>), TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Tls(format!("parse PEM certificate chain: {e}")))?;
    if certs.is_empty() {
        return Err(TlsError::Tls(
            "PEM certificate file contains no certificates".to_string(),
        ));
    }
    let leaf_not_after = parse_x509_leaf_not_after_unix(certs[0].as_ref());
    if leaf_not_after.is_none() {
        tracing::warn!(
            "loaded TLS leaf certificate whose X.509 DER notAfter timestamp could not be extracted; TLS expiry gauges will be omitted"
        );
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

    Ok((Arc::new(certified), leaf_not_after))
}

/// Thread-safe, hot-reloadable TLS certificate resolver keeping the last valid certificate if a
/// mid-rotation reload fails.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
    leaf_not_after_unix: AtomicI64,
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
        let key_pem =
            read_private_key_limited(&key_path, key_stamp, MAX_PEM_BYTES, "TLS private key")?;
        let (ck, leaf_not_after) = certified_key_from_pem(&cert_pem, &key_pem)?;

        Ok(Self {
            cert_path,
            key_path,
            current: RwLock::new(ck),
            leaf_not_after_unix: AtomicI64::new(leaf_not_after.unwrap_or(NO_LEAF_EXPIRY_UNIX)),
            last_stamp: Mutex::new((cert_stamp, key_stamp)),
        })
    }

    pub fn force_reload(&self) -> Result<(), TlsError> {
        self.reload_inner(true).map(|_| ())
    }

    pub fn reload_if_changed(&self) -> Result<bool, TlsError> {
        self.reload_inner(false)
    }

    pub fn leaf_not_after_unix(&self) -> Option<i64> {
        let v = self.leaf_not_after_unix.load(Ordering::Acquire);
        (v != NO_LEAF_EXPIRY_UNIX).then_some(v)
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
        let key_pem =
            read_private_key_limited(&self.key_path, key_stamp, MAX_PEM_BYTES, "TLS private key")?;
        let (next, leaf_not_after) = certified_key_from_pem(&cert_pem, &key_pem)?;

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

#[cfg(test)]
mod tests {
    use super::parse_x509_leaf_not_after_unix;

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn build_synthetic_x509_der(
        include_v3_version: bool,
        not_before_tag: u8,
        not_before: &[u8],
        not_after_tag: u8,
        not_after: &[u8],
        issuer_pad_len: usize,
    ) -> Vec<u8> {
        let mut tbs_fields = Vec::new();
        if include_v3_version {
            let v3_int = der_tlv(0x02, &[0x02]);
            tbs_fields.extend_from_slice(&der_tlv(0xa0, &v3_int));
        }
        // Serial number (with high-bit-padded positive 16-byte serial).
        tbs_fields.extend_from_slice(&der_tlv(0x02, &[0x00, 0x9f, 0x12, 0x34]));
        // signature AlgorithmIdentifier (SEQUENCE)
        tbs_fields.extend_from_slice(&der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])));
        // issuer Name (SEQUENCE, optionally > 128 B to exercise DER long-form lengths)
        let issuer_inner = der_tlv(0x04, &vec![b'x'; issuer_pad_len]);
        tbs_fields.extend_from_slice(&der_tlv(0x30, &issuer_inner));
        // validity SEQUENCE { notBefore, notAfter }
        let mut validity_inner = der_tlv(not_before_tag, not_before);
        validity_inner.extend_from_slice(&der_tlv(not_after_tag, not_after));
        tbs_fields.extend_from_slice(&der_tlv(0x30, &validity_inner));
        // subject + subjectPublicKeyInfo stub fields inside TBSCertificate
        tbs_fields.extend_from_slice(&der_tlv(0x30, &[]));
        tbs_fields.extend_from_slice(&der_tlv(0x30, &[]));

        let tbs = der_tlv(0x30, &tbs_fields);
        let sig_alg = der_tlv(0x30, &[]);
        let sig_val = der_tlv(0x03, &[0x00, 0xaa, 0xbb]);
        let mut cert_inner = tbs;
        cert_inner.extend_from_slice(&sig_alg);
        cert_inner.extend_from_slice(&sig_val);
        der_tlv(0x30, &cert_inner)
    }

    #[test]
    fn extract_x509_not_after_parses_utctime_generalized_time_v1_v3_and_rejects_truncated_der() {
        // 1. X.509 v3 with UTCTime `261231235959Z` (2026-12-31T23:59:59Z = 1798761599) and >128B issuer.
        let v3_utc = build_synthetic_x509_der(
            true,
            0x17,
            b"260101000000Z",
            0x17,
            b"261231235959Z",
            200,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&v3_utc), Some(1_798_761_599));

        // 2. RFC 5280 UTCTime 1950..=1999 window (`991231235959Z` = 1999-12-31T23:59:59Z = 946684799).
        let v3_1999 = build_synthetic_x509_der(
            true,
            0x17,
            b"990101000000Z",
            0x17,
            b"991231235959Z",
            16,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&v3_1999), Some(946_684_799));

        // 3. X.509 v1 (no `[0] EXPLICIT` version) with GeneralizedTime `20550102030405Z` (2682471845).
        let v1_gen = build_synthetic_x509_der(
            false,
            0x17,
            b"260101000000Z",
            0x18,
            b"20550102030405Z",
            32,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&v1_gen), Some(2_682_471_845));

        // 4. Trailing garbage, invalid calendar date, non-Z timezone, and every truncated prefix -> None.
        let mut with_trailing = v3_utc.clone();
        with_trailing.push(0x00);
        assert_eq!(parse_x509_leaf_not_after_unix(&with_trailing), None);

        let bad_month = build_synthetic_x509_der(
            true,
            0x17,
            b"260101000000Z",
            0x17,
            b"261331235959Z",
            8,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&bad_month), None);

        for cut in 0..v1_gen.len() {
            let res = parse_x509_leaf_not_after_unix(&v1_gen[..cut]);
            if cut < v1_gen.len() {
                assert_eq!(res, None, "truncated prefix len={cut} must return None");
            }
        }

        // 5. RFC 5280 UTCTime 1950/2049 boundaries, non-Z suffix, notAfter < notBefore,
        //    non-canonical DER lengths (`0x80`, `0x81 0x05`, `0x82 0x00 0x80`), and high-tag `0x1f`.
        let y1950 = build_synthetic_x509_der(
            true,
            0x17,
            b"500101000000Z",
            0x17,
            b"500101000001Z",
            8,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&y1950), Some(-631_151_999));
        let y2049 = build_synthetic_x509_der(
            true,
            0x17,
            b"260101000000Z",
            0x17,
            b"491231235959Z",
            8,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&y2049), Some(2_524_607_999));

        let non_z = build_synthetic_x509_der(
            true,
            0x17,
            b"260101000000Z",
            0x17,
            b"261231235959+",
            8,
        );
        assert_eq!(parse_x509_leaf_not_after_unix(&non_z), None);

        let inverted_window = build_synthetic_x509_der(
            true,
            0x17,
            b"270101000000Z",
            0x17,
            b"261231235959Z",
            8,
        );
        assert_eq!(
            parse_x509_leaf_not_after_unix(&inverted_window),
            None,
            "notAfter < notBefore must be rejected"
        );

        assert_eq!(parse_x509_leaf_not_after_unix(&[0x30, 0x80, 0x00, 0x00]), None);
        assert_eq!(parse_x509_leaf_not_after_unix(&[0x30, 0x81, 0x02, 0x30, 0x00]), None);
        assert_eq!(parse_x509_leaf_not_after_unix(&[0x30, 0x82, 0x00, 0x80]), None);
        assert_eq!(parse_x509_leaf_not_after_unix(&[0x1f, 0x01, 0x00]), None);
    }

    #[test]
    fn reloadable_cert_resolver_updates_leaf_not_after_on_reload_and_preserves_previous_on_bad_pem() {
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair as _},
        };

        fn pem_encode(label: &str, der: &[u8]) -> String {
            const ALPH: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
            for c in der.chunks(3) {
                let b0 = c[0];
                let b1 = *c.get(1).unwrap_or(&0);
                let b2 = *c.get(2).unwrap_or(&0);
                b64.push(ALPH[usize::from(b0 >> 2)] as char);
                b64.push(ALPH[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
                b64.push(if c.len() > 1 {
                    ALPH[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char
                } else {
                    '='
                });
                b64.push(if c.len() > 2 {
                    ALPH[usize::from(b2 & 0x3f)] as char
                } else {
                    '='
                });
            }
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            out.push_str(&format!("-----END {label}-----\n"));
            out
        }

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let build_cert = |not_after_gen: &[u8]| -> Vec<u8> {
            let alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
            let rdn = der_tlv(
                0x30,
                &der_tlv(
                    0x31,
                    &der_tlv(
                        0x30,
                        &[
                            der_tlv(0x06, &[0x55, 0x04, 0x03]),
                            der_tlv(0x0c, b"reload.example.net"),
                        ]
                        .concat(),
                    ),
                ),
            );
            let validity = der_tlv(
                0x30,
                &[der_tlv(0x17, b"260101000000Z"), der_tlv(0x18, not_after_gen)].concat(),
            );
            let mut pub_bits = vec![0x00];
            pub_bits.extend_from_slice(kp.public_key().as_ref());
            let spki = der_tlv(0x30, &[alg.clone(), der_tlv(0x03, &pub_bits)].concat());
            let tbs = der_tlv(
                0x30,
                &[
                    der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
                    der_tlv(0x02, &[0x01]),
                    alg.clone(),
                    rdn.clone(),
                    validity,
                    rdn,
                    spki,
                ]
                .concat(),
            );
            let sig = kp.sign(&tbs);
            let mut sig_bits = vec![0x00];
            sig_bits.extend_from_slice(sig.as_ref());
            der_tlv(0x30, &[tbs, alg, der_tlv(0x03, &sig_bits)].concat())
        };

        let dir = crate::tests::TempControlDir::new("tls-reload-expiry");
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");
        std::fs::write(
            &cert_path,
            pem_encode("CERTIFICATE", &build_cert(b"20500101000000Z")),
        )
        .unwrap();
        crate::sys::write_private_file_atomic(
            &key_path,
            pem_encode("PRIVATE KEY", pkcs8.as_ref()).as_bytes(),
            false,
        )
        .unwrap();

        let resolver = super::ReloadableCertResolver::load(cert_path.clone(), key_path).unwrap();
        assert_eq!(resolver.leaf_not_after_unix(), Some(2_524_608_000));

        // Rotate certificate to `2055-01-01T00:00:00Z` (2682374400) and force reload.
        std::fs::write(
            &cert_path,
            pem_encode("CERTIFICATE", &build_cert(b"20550101000000Z")),
        )
        .unwrap();
        resolver.force_reload().unwrap();
        assert_eq!(resolver.leaf_not_after_unix(), Some(2_682_374_400));

        // Corrupt PEM on disk: reload must fail and preserve the last valid `leaf_not_after_unix`.
        std::fs::write(&cert_path, "not-a-valid-pem").unwrap();
        assert!(resolver.force_reload().is_err());
        assert_eq!(resolver.leaf_not_after_unix(), Some(2_682_374_400));
    }
}
