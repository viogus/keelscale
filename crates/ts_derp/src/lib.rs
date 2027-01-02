#![doc = include_str!("../README.md")]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![allow(uncommon_codepoints)] // zerocopy 0.8.x KnownLayout macro emits 'ẕ'

use core::{
    fmt::Formatter,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
};

#[cfg(feature = "client")]
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
pub mod dial;
#[cfg(feature = "client")]
mod error;
#[cfg(feature = "client")]
pub mod frame;
#[cfg(feature = "client")]
pub mod rate_limit;

#[cfg(feature = "client")]
pub use client::{
    Client, DefaultClient, DerpStream, MAX_READ_BATCH_FRAMES, MAX_WRITE_COALESCE_BYTES,
    MAX_WRITE_COALESCE_FRAMES, RESTARTING_DELAY_MAX, RESTARTING_DELAY_MIN, ReceivedMessage,
    connect,
};
#[cfg(feature = "client")]
pub use error::Error;

/// A 24-byte nonce for the NaCl `crypto_box` (`SalsaBox` = X25519 + XSalsa20-Poly1305) used to
/// authenticate the DERP client/server handshake framing. The 24-byte width is XSalsa20's extended
/// nonce, which makes random per-message nonces safe.
#[cfg(feature = "client")]
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, KnownLayout, Immutable, IntoBytes, FromBytes)]
pub struct Nonce(pub [u8; 24]);

#[cfg(feature = "client")]
impl From<crypto_box::aead::Nonce<crypto_box::SalsaBox>> for Nonce {
    fn from(value: crypto_box::aead::Nonce<crypto_box::SalsaBox>) -> Self {
        Nonce(value.into())
    }
}

#[cfg(feature = "client")]
impl From<Nonce> for crypto_box::aead::Nonce<crypto_box::SalsaBox> {
    fn from(value: Nonce) -> Self {
        value.0.into()
    }
}

/// Validate a `DERPMap` server hostname as a bare RFC 1123 domain name or IP literal, rejecting
/// URL path/query/fragment/authority delimiters and control characters (`[H-08]`).
#[must_use]
pub fn is_valid_derp_hostname(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return true;
    }
    let no_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if no_dot.is_empty() {
        return false;
    }
    if trimmed.bytes().any(|b| {
        matches!(
            b,
            b'/' | b'?' | b'#' | b'@' | b':' | b'\\' | b' ' | b'\t' | b'\r' | b'\n'
        ) || b <= 0x20
            || b >= 0x7f
    }) {
        return false;
    }
    no_dot.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Unique identifier for a derp region.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RegionId(pub NonZeroU32);

impl core::fmt::Display for RegionId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.0.get().fmt(f)
    }
}

/// Info about a region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionInfo {
    /// The name of the region.
    pub name: String,

    /// The shortcode for the region, e.g. `nyc` for New York City.
    pub code: String,

    /// Don't attempt to use this region as a home region, and don't measure latency to
    /// it. It is permitted, however, to communicate with servers in the region to contact
    /// peers that do have this region as their home.
    pub no_measure_no_home: bool,
}

/// Info about a specific derp server.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServerConnInfo {
    /// The hostname of the server.
    pub hostname: String,

    /// The IPv4 address of the server.
    pub ipv4: IpUsage<Ipv4Addr>,
    /// The IPv6 address of the server.
    pub ipv6: IpUsage<Ipv6Addr>,

    /// Configuration used to validate the server's certificate.
    pub tls_validation_config: TlsValidationConfig,

    /// The port to use to connect to the server via HTTPS.
    pub https_port: u16,

    /// The port to use to perform STUN with the server. If `None`, STUN is disabled on this server.
    pub stun_port: Option<u16>,

    /// Whether this server is only to be used for stun.
    pub stun_only: bool,

    /// Whether the server is reachable over port 80 (typically used for captive portal
    /// detection).
    pub supports_port_80: bool,

    /// Whether loopback `hostname` / IP literals (`127.0.0.1`, `::1`, `localhost`) are permitted
    /// when dialing this server (`[H-03]`). Set to `false` when `DERPMap` came from a non-loopback
    /// control plane.
    pub allow_loopback_host: bool,
}

impl ServerConnInfo {
    /// Convenience helper to create a [`ServerConnInfo`] from an HTTPS URL.
    ///
    /// The only canonical way to obtain a [`ServerConnInfo`] is by downloading the DERP
    /// map from a trusted source. This function allows constructing one with certain
    /// heuristic assumptions on the basis of just the HTTPS URL, which by definition
    /// doesn't contain all the information about a given DERP server. Consider this a
    /// warning that a given connection may not succeed if the assumptions made here do not
    /// match the reality of what the actual DERP server supports.
    ///
    /// ## Assumptions
    ///
    /// - The URL uses the `https` scheme
    /// - The URL's host resolves to IPv4 and IPv6 addresses via DNS
    /// - The TLS common name is the url's host
    /// - The STUN port for the server is the default (3478)
    /// - The server doesn't support port 80 connections for captive portal detection
    pub fn default_from_url(url: &url::Url) -> Option<Self> {
        if url.scheme() != "https" {
            return None;
        }

        let hostname = url.host_str()?.to_owned();
        let https_port = url.port().unwrap_or(443);

        Some(Self {
            hostname: hostname.clone(),

            ipv4: IpUsage::UseDns,
            ipv6: IpUsage::UseDns,

            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: hostname,
            },

            https_port,
            stun_port: Some(3478),
            supports_port_80: false,
            stun_only: false,
            allow_loopback_host: true,
        })
    }

    /// Build the URL to connect to this derp server over IPv4.
    ///
    /// This is only possible if [`Self::ipv4`][ServerConnInfo::ipv4] is not
    /// [`IpUsage::Disable`].
    pub fn https_url_ipv4(&self) -> Result<Option<url::Url>, url::ParseError> {
        match self.ipv4 {
            IpUsage::Disable => Ok(None),
            IpUsage::FixedAddr(addr) => {
                url::Url::parse(&format!("https://{addr}:{}", self.https_port)).map(Some)
            }
            IpUsage::UseDns => {
                let host = self.hostname.trim();
                if !is_valid_derp_hostname(host) {
                    return Err(url::ParseError::InvalidDomainCharacter);
                }
                url::Url::parse(&format!("https://{host}:{}", self.https_port)).map(Some)
            }
        }
    }

    /// Build the URL to connect to this derp server over IPv6.
    ///
    /// This is only possible if [`Self::ipv6`][ServerConnInfo::ipv6] is not
    /// [`IpUsage::Disable`].
    pub fn https_url_ipv6(&self) -> Result<Option<url::Url>, url::ParseError> {
        match self.ipv6 {
            IpUsage::Disable => Ok(None),
            IpUsage::FixedAddr(addr) => {
                url::Url::parse(&format!("https://[{addr}]:{}", self.https_port)).map(Some)
            }
            IpUsage::UseDns => {
                let raw = self.hostname.trim();
                if !is_valid_derp_hostname(raw) {
                    return Err(url::ParseError::InvalidDomainCharacter);
                }
                let host = if raw.contains(':') && !raw.starts_with('[') {
                    format!("[{raw}]")
                } else {
                    raw.to_owned()
                };
                url::Url::parse(&format!("https://{host}:{}", self.https_port)).map(Some)
            }
        }
    }
}

/// Specifies the usage mode for an IP addressing type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IpUsage<T> {
    /// Disable this IP addressing mode entirely.
    Disable,
    /// Use DNS lookups to resolve the address of this node using its hostname.
    UseDns,
    /// Use this fixed address to connect to this node in the specified IP stack.
    FixedAddr(T),
}

/// Configuration for TLS certificate validation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsValidationConfig {
    /// The certificate is self-signed and its DER encoding has this SHA-256 digest.
    SelfSigned {
        /// The SHA-256 digest (32 bytes) of the expected self-signed cert's DER.
        sha256: [u8; 32],
    },
    /// The certificate has the given common name.
    CommonName {
        /// The common name the certificate should have.
        common_name: String,
    },
    /// A `sha256-raw:` certificate pin was configured, but the hex digest was malformed; dialing
    /// must fail closed rather than downgrading to public WebPKI validation (`[M-07]`).
    InvalidPin,
    #[cfg(feature = "insecure-for-tests")]
    /// Skip TLS certificate verification entirely. Only for use in tests.
    InsecureForTests,
}

impl TlsValidationConfig {
    const TLS_SELFSIGNED_PREFIX: &str = "sha256-raw:";

    /// Convert a string to a validation config.
    ///
    /// `hostname` is used when `s` is empty; a malformed `sha256-raw:` pin fails closed via
    /// [`TlsValidationConfig::InvalidPin`] (`[M-07]`).
    pub fn from_str(s: &str, hostname: &str) -> TlsValidationConfig {
        if s.is_empty() {
            TlsValidationConfig::CommonName {
                common_name: hostname.to_owned(),
            }
        } else if let Some(bs) = s.strip_prefix(Self::TLS_SELFSIGNED_PREFIX) {
            let mut buf = [0u8; 32];

            match hex::decode_to_slice(bs.trim(), &mut buf) {
                Ok(()) => TlsValidationConfig::SelfSigned { sha256: buf },
                Err(e) => {
                    tracing::error!(error = %e, "invalid tls selfsigned cert pin; failing closed");
                    TlsValidationConfig::InvalidPin
                }
            }
        } else {
            TlsValidationConfig::CommonName {
                common_name: s.to_owned(),
            }
        }
    }
}
