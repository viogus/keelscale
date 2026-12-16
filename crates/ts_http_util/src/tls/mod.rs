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

    // Open with `O_NOFOLLOW | O_NONBLOCK` on Unix and verify `fstat` regular-file identity so
    // a symlink/FIFO swap at `KEEL_EXTRA_CA_PEM` can never block `LazyLock` initialization.
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        let flags = crate::trusted_open_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
        opts.open(path)?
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

    fn temp_pem_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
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
}
