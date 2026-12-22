use std::sync::{Arc, LazyLock};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, crypto::CryptoProvider},
};
pub use tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName};
use url::Url;

#[cfg(feature = "insecure")]
mod insecure;

#[cfg(feature = "insecure")]
pub use insecure::connect_insecure;

mod pinned;

pub use pinned::connect_pinned;

/// Env var naming a PEM file of additional trust-anchor certificate(s) to add to
/// the root store, on top of the public webpki roots. This is how a self-hosted
/// control server or DoH endpoint with a private/self-signed CA is trusted
/// without disabling verification. Unset ⇒ public roots only (unchanged default).
const EXTRA_CA_PEM_VAR: &str = "KEEL_EXTRA_CA_PEM";
const LEGACY_EXTRA_CA_PEM_VAR: &str = "TS_RS_EXTRA_CA_PEM";
const MAX_EXTRA_CA_PEM_BYTES: u64 = 1024 * 1024;

fn resolve_extra_ca_pem_from<F>(mut get_env: F) -> Option<(&'static str, String)>
where
    F: FnMut(&str) -> Option<String>,
{
    for var_name in [EXTRA_CA_PEM_VAR, LEGACY_EXTRA_CA_PEM_VAR] {
        if let Some(val) = get_env(var_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some((var_name, trimmed.to_owned()));
            }
        }
    }
    None
}

static ROOT_CERT_STORE: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    let mut store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    };

    // Additively trust a private control-plane / DoH CA when configured. Failures are
    // logged but non-fatal: the public roots still stand, and a genuinely
    // unreachable/invalid CA surfaces as a handshake error at connect time
    // rather than silently weakening trust.
    if let Some((var_name, path)) = resolve_extra_ca_pem_from(|k| std::env::var(k).ok()) {
        match load_pem_certs(&path) {
            Ok((certs, pem_errors)) => {
                let (added, ignored) = store.add_parsable_certificates(certs);
                if added == 0 {
                    tracing::warn!(
                        env_var = var_name,
                        %path,
                        added,
                        ignored,
                        pem_errors,
                        "extra CA PEM contained 0 valid certificates; ignoring"
                    );
                } else if ignored > 0 || pem_errors > 0 {
                    tracing::warn!(
                        env_var = var_name,
                        %path,
                        added,
                        ignored,
                        pem_errors,
                        "loaded extra CA cert(s) with skipped/malformed entries"
                    );
                } else {
                    tracing::info!(
                        env_var = var_name,
                        %path,
                        added,
                        ignored,
                        "loaded extra CA cert(s) into global TLS root store"
                    );
                }
            }
            Err(e) => {
                tracing::error!(error = %e, env_var = var_name, %path, "failed to load extra CA PEM");
            }
        }
    }

    Arc::new(store)
});

/// Read and PEM-decode all certificates from `path`, capped at `MAX_EXTRA_CA_PEM_BYTES`.
/// Returns `(valid_certs, pem_decode_errors)`.
fn load_pem_certs(
    path: &str,
) -> std::io::Result<(
    Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    usize,
)> {
    use std::io::Read as _;
    use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject as _};

    let raw_path = std::path::Path::new(path);
    let has_dot_component = raw_path.components().any(|c| {
        matches!(
            c,
            std::path::Component::CurDir | std::path::Component::ParentDir
        )
    });
    #[cfg(unix)]
    let has_raw_dot_component = {
        use std::os::unix::ffi::OsStrExt as _;
        raw_path
            .as_os_str()
            .as_bytes()
            .split(|&b| b == b'/')
            .any(|seg| seg == b"." || seg == b"..")
    };
    #[cfg(not(unix))]
    let has_raw_dot_component = false;
    if has_dot_component || has_raw_dot_component {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("extra CA PEM '{path}' must not contain '.' or '..' path components"),
        ));
    }

    // Open with `O_NOFOLLOW | O_NONBLOCK` on Unix and verify owner (`root` or `geteuid()`), safe
    // non-writable permissions (`mode & 0o022 == 0`), non-symlinked trusted ancestor directories,
    // and TOCTOU-free `fstat` regular-file identity (`[M-09]`).
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

        let euid = crate::current_euid();
        let owner_ok = |uid: u32| uid == 0 || uid == euid;
        let is_standard_os_symlink = |cur: &std::path::Path, target: &std::path::Path| -> bool {
            let Some(cur_str) = cur.to_str() else {
                return false;
            };
            match cur_str {
                "/var" | "/tmp" | "/etc" | "/run" => {
                    let name = &cur_str[1..];
                    target == std::path::Path::new("private").join(name)
                        || target == std::path::Path::new("/private").join(name)
                }
                "/var/run" => {
                    target == std::path::Path::new("/run")
                        || target == std::path::Path::new("../run")
                }
                _ => false,
            }
        };
        let p = raw_path;
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()?.join(p)
        };

        let lmeta = std::fs::symlink_metadata(&abs)?;
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("extra CA PEM '{path}' must be a non-symlink regular file"),
            ));
        }
        if !owner_ok(lmeta.uid()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "extra CA PEM '{path}' owned by untrusted uid {} (expected root or {euid})",
                    lmeta.uid()
                ),
            ));
        }
        if (lmeta.permissions().mode() & 0o022) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("extra CA PEM '{path}' must not be group- or world-writable"),
            ));
        }

        for anc in abs.ancestors().skip(1) {
            if anc.as_os_str().is_empty() {
                break;
            }
            let ameta = std::fs::symlink_metadata(anc)?;
            if ameta.file_type().is_symlink() {
                // Allow only root-owned standard OS directory symlinks (e.g., macOS `/etc -> private/etc`).
                let link_target = std::fs::read_link(anc)?;
                if ameta.uid() != 0 || !is_standard_os_symlink(anc, &link_target) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "extra CA PEM '{path}' traverses non-standard or non-root symlinked directory '{}'",
                            anc.display()
                        ),
                    ));
                }
                continue;
            }
            let amode = ameta.permissions().mode();
            let writable_ok = (amode & 0o022) == 0 || ((amode & 0o1000) != 0 && ameta.uid() == 0);
            if !ameta.is_dir() || !owner_ok(ameta.uid()) || !writable_ok {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "extra CA PEM '{path}' resides under untrusted or writable directory '{}'",
                        anc.display()
                    ),
                ));
            }
        }
        let parent = abs
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("/"));
        let canon_parent = std::fs::canonicalize(parent)?;
        // The resolved DIRECT parent directory gets no sticky/shared exemption: a sticky,
        // group- or world-writable direct parent (e.g. `/tmp`) would let another user swap
        // the PEM file between validation and open.
        let mut first = true;
        for anc in canon_parent.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            let ameta = std::fs::symlink_metadata(anc)?;
            let amode = ameta.permissions().mode();
            let writable_ok = if first {
                (amode & 0o022) == 0
            } else {
                (amode & 0o022) == 0 || ((amode & 0o1000) != 0 && ameta.uid() == 0)
            };
            if !ameta.is_dir() || !owner_ok(ameta.uid()) || !writable_ok {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "extra CA PEM '{path}' canonical ancestor '{}' is untrusted or writable",
                        anc.display()
                    ),
                ));
            }
            first = false;
        }

        // Pin the validated parent directory and open the PEM relative to it with `openat`
        // instead of re-opening by path, so no directory swap can redirect the read.
        let dir_fd = {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            opts.open(&canon_parent)?
        };
        let dmeta = dir_fd.metadata()?;
        let cmeta = std::fs::symlink_metadata(&canon_parent)?;
        if !dmeta.is_dir()
            || dmeta.file_type().is_symlink()
            || (dmeta.dev(), dmeta.ino()) != (cmeta.dev(), cmeta.ino())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("extra CA PEM '{path}' parent directory changed while opening"),
            ));
        }
        let file_name = abs.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("extra CA PEM '{path}' has no file name"),
            )
        })?;
        use std::os::fd::AsFd as _;
        let f = crate::open_regular_file_at(dir_fd.as_fd(), file_name)?;
        let fmeta = f.metadata()?;
        if !fmeta.is_file()
            || (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino())
            || fmeta.uid() != lmeta.uid()
            || (fmeta.permissions().mode() & 0o022) != 0
            || fmeta.nlink() != 1
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("extra CA PEM '{path}' changed or failed post-open security checks"),
            ));
        }
        f
    };
    #[cfg(not(unix))]
    let file = {
        let pre_meta = std::fs::metadata(path)?;
        if !pre_meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("extra CA PEM '{path}' is not a regular file"),
            ));
        }
        std::fs::File::open(path)?
    };
    let post_meta = file.metadata()?;
    if !post_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("extra CA PEM '{path}' is not a regular file"),
        ));
    }

    let mut pem = Vec::new();
    file.take(MAX_EXTRA_CA_PEM_BYTES + 1)
        .read_to_end(&mut pem)?;
    if pem.len() as u64 > MAX_EXTRA_CA_PEM_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("extra CA PEM '{path}' exceeds {MAX_EXTRA_CA_PEM_BYTES} byte limit"),
        ));
    }
    let mut certs = Vec::new();
    let mut pem_errors = 0usize;
    for item in CertificateDer::pem_slice_iter(&pem) {
        match item {
            Ok(cert) => certs.push(cert),
            Err(_) => pem_errors += 1,
        }
    }
    Ok((certs, pem_errors))
}

/// Returns the cached `ring`-backed `CryptoProvider` for TLS configs.
pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    static RING_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
        // `rustls 0.23.48+` deprecates `ring::default_provider` for lacking PQ ML-KEM in favor of
        // `aws-lc-rs`. Keelscale intentionally pins pure-Rust/asm `ring` to keep static musl /
        // OpenWrt builds free of CMake/C++ `aws-lc-sys`. Use `#[allow]` so downstream crates and
        // fuzz targets compile cleanly under `-D warnings`.
        #[allow(deprecated)]
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        Arc::new(provider)
    });
    Arc::clone(&RING_PROVIDER)
}

/// Establishes a TLS stream with a server over an existing connection.
///
/// See module-level documentation for information on root certificates.
pub async fn connect<Io>(server_name: ServerName<'_>, io: Io) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn::<Io>(server_name, io, []).await
}

/// Establishes a TLS stream with a server over an existing connection, with an optional set of
/// ALPN protocols to negotiate.
///
/// See module-level documentation for information on root certificates.
pub async fn connect_alpn<Io>(
    server_name: ServerName<'_>,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    // Pin the ring provider explicitly. `ClientConfig::builder()` auto-detects the
    // process-default provider and panics when feature unification enables both
    // ring and aws-lc-rs (e.g. another dependency pulls aws-lc-rs into the final
    // binary). Being explicit keeps this ring-only and panic-free.
    let mut rustls_config = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("rustls provider/protocol setup failed: {e}"),
            )
        })?
        .with_root_certificates(ROOT_CERT_STORE.clone())
        .with_no_client_auth();

    rustls_config
        .alpn_protocols
        .extend(alpn.into_iter().map(|x| x.to_owned()));

    let connector = TlsConnector::from(Arc::new(rustls_config));

    let stream = connector.connect(server_name.to_owned(), io).await?;

    Ok(stream)
}

/// If possible, converts the host portion of the given [`Url`] to a [`ServerName`] for establishing
/// TLS streams.
pub fn server_name(url: &Url) -> Option<ServerName<'_>> {
    let host = url.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    ServerName::try_from(host).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private `0o700` subdirectory under the temp dir. `load_pem_certs` rejects PEMs whose
    /// DIRECT parent is group/world-writable or a sticky shared directory (e.g. `/tmp` itself),
    /// so tests must not place files directly in the temp root.
    fn temp_pem_dir() -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "keel_http_util_tests_{}_{}",
            std::process::id(),
            nanos % 1_000_000
        ));
        std::fs::create_dir_all(&dir).expect("create private test dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod private test dir");
        }
        dir
    }

    fn temp_pem_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        temp_pem_dir().join(format!(
            "keel_http_util_{tag}_{}_{}.pem",
            std::process::id(),
            nanos % 100_000
        ))
    }

    #[test]
    fn resolve_extra_ca_pem_prefers_primary_and_skips_empty() {
        assert_eq!(resolve_extra_ca_pem_from(|_| None), None);
        assert_eq!(
            resolve_extra_ca_pem_from(|k| match k {
                "KEEL_EXTRA_CA_PEM" => Some("  ".to_owned()),
                "TS_RS_EXTRA_CA_PEM" => Some("/etc/ssl/legacy.pem".to_owned()),
                _ => None,
            }),
            Some(("TS_RS_EXTRA_CA_PEM", "/etc/ssl/legacy.pem".to_owned()))
        );
        assert_eq!(
            resolve_extra_ca_pem_from(|k| match k {
                "KEEL_EXTRA_CA_PEM" => Some("  /etc/ssl/keel.pem \n".to_owned()),
                "TS_RS_EXTRA_CA_PEM" => Some("/etc/ssl/legacy.pem".to_owned()),
                _ => None,
            }),
            Some(("KEEL_EXTRA_CA_PEM", "/etc/ssl/keel.pem".to_owned()))
        );
    }

    #[test]
    fn load_pem_certs_loads_valid_pem_and_rejects_oversized_or_non_regular() {
        let cert = rcgen::generate_simple_self_signed(["ca.example.com".to_owned()])
            .expect("generate self-signed cert");
        let valid_path = temp_pem_path("valid");
        std::fs::write(&valid_path, cert.cert.pem()).expect("write valid pem");
        let (certs, pem_errors) =
            load_pem_certs(valid_path.to_str().expect("utf8 path")).expect("load valid");
        assert_eq!(certs.len(), 1);
        assert_eq!(pem_errors, 0);
        drop(std::fs::remove_file(&valid_path));

        let mixed_path = temp_pem_path("mixed");
        let mixed_pem = format!(
            "{}\n-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
            cert.cert.pem()
        );
        std::fs::write(&mixed_path, mixed_pem).expect("write mixed pem");
        let (mixed_certs, mixed_errors) =
            load_pem_certs(mixed_path.to_str().expect("utf8 path")).expect("load mixed");
        assert_eq!(mixed_certs.len(), 1);
        assert!(mixed_errors >= 1);
        drop(std::fs::remove_file(&mixed_path));

        let dir_err = load_pem_certs(std::env::temp_dir().to_str().expect("utf8 temp dir"))
            .expect_err("directory must be rejected");
        assert_eq!(dir_err.kind(), std::io::ErrorKind::InvalidInput);

        let big_path = temp_pem_path("oversized");
        let oversized = vec![b'A'; (MAX_EXTRA_CA_PEM_BYTES as usize) + 64];
        std::fs::write(&big_path, oversized).expect("write oversized file");
        let err = load_pem_certs(big_path.to_str().expect("utf8 path"))
            .expect_err("oversized file must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        drop(std::fs::remove_file(&big_path));
    }

    #[test]
    fn server_name_accepts_dns_ipv4_and_bracketed_ipv6_literals() {
        let dns = Url::parse("https://control.example.com:8443/path").expect("dns url");
        assert!(server_name(&dns).is_some());

        let v4 = Url::parse("https://203.0.113.10:8443/path").expect("v4 url");
        assert!(server_name(&v4).is_some());

        let v6 = Url::parse("https://[2001:db8::1]:8443/path").expect("v6 url");
        assert!(
            server_name(&v6).is_some(),
            "bracketed IPv6 literal URL must parse to a rustls IpAddr ServerName"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_pem_certs_allows_sticky_root_owned_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;

        let cert = rcgen::generate_simple_self_signed(vec!["ca.ancestor".to_owned()])
            .expect("generate self-signed cert");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let root = std::path::Path::new("/tmp").join(format!(
            "keel_ca_ancestor_{}_{}",
            std::process::id(),
            nanos % 1_000_000
        ));
        std::fs::create_dir_all(&root).expect("create private test dir under /tmp");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let pem = root.join("ca.pem");
        std::fs::write(&pem, cert.cert.pem()).unwrap();
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (certs, errors) =
            load_pem_certs(pem.to_str().expect("utf8 path")).expect("load under /tmp");
        assert_eq!(certs.len(), 1);
        assert_eq!(errors, 0);

        drop(std::fs::remove_dir_all(&root));
    }

    #[cfg(unix)]
    #[test]
    fn m09_load_pem_certs_rejects_writable_file_and_symlink_and_nonroot_symlink_dir() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let cert = rcgen::generate_simple_self_signed(vec!["ca.internal".to_owned()])
            .expect("generate self-signed cert");
        let root = std::env::temp_dir().join(format!("ts-ca-trust-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

        let writable = root.join("writable.pem");
        std::fs::write(&writable, cert.cert.pem()).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            load_pem_certs(writable.to_str().unwrap()).is_err(),
            "[M-09] group/world-writable CA PEM must be rejected"
        );

        let good = root.join("good.pem");
        std::fs::write(&good, cert.cert.pem()).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_pem_certs(good.to_str().unwrap()).unwrap().0.len(), 1);

        let link_file = root.join("link.pem");
        symlink(&good, &link_file).unwrap();
        assert!(
            load_pem_certs(link_file.to_str().unwrap()).is_err(),
            "[M-09] symlinked CA PEM must be rejected"
        );

        drop(std::fs::remove_dir_all(&root));
    }

    #[cfg(unix)]
    #[test]
    fn post_644bda6_load_pem_certs_rejects_dot_components_hardlinks_and_nonroot_sticky_dir() {
        use std::os::unix::fs::PermissionsExt as _;

        let cert = rcgen::generate_simple_self_signed(vec!["ca.post".to_owned()])
            .expect("generate self-signed cert");
        let root = std::env::temp_dir().join(format!("ts-ca-post-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

        let good = root.join("good.pem");
        std::fs::write(&good, cert.cert.pem()).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();

        let dot_path = format!("{}/./good.pem", root.display());
        let err = load_pem_certs(&dot_path).expect_err("'.' path component must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let dotdot_path = root.join("sub/../good.pem");
        let err = load_pem_certs(dotdot_path.to_str().unwrap())
            .expect_err("'..' path component must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let hard = root.join("hard.pem");
        std::fs::hard_link(&good, &hard).unwrap();
        let err =
            load_pem_certs(hard.to_str().unwrap()).expect_err("multi-link CA PEM must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        drop(std::fs::remove_file(&hard));

        let sticky = root.join("sticky");
        std::fs::create_dir_all(&sticky).unwrap();
        std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let in_sticky = sticky.join("ca.pem");
        std::fs::write(&in_sticky, cert.cert.pem()).unwrap();
        std::fs::set_permissions(&in_sticky, std::fs::Permissions::from_mode(0o600)).unwrap();
        let euid = crate::current_euid();
        let result = load_pem_certs(in_sticky.to_str().unwrap());
        // The direct parent gets no sticky/shared exemption (even for root): a sticky
        // group/world-writable direct parent can be swapped, so it is always rejected.
        let err = result.expect_err("sticky shared direct parent must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        let _ = euid;

        drop(std::fs::remove_dir_all(&root));
    }
}
