use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

/// A control-pushed static host record (Go `tailcfg.DNSConfig.ExtraRecords`). MagicDNS answers
/// these alongside tailnet peer names. Only `A`/`AAAA` records are kept; other record types are
/// dropped, since the responder only serves address records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraRecord {
    /// The record name, canonicalized: lowercased, no trailing dot.
    pub name: String,
    /// The address bound to `name`. `V4` answers `A`; `V6` answers `AAAA`.
    pub addr: IpAddr,
}

/// An upstream DNS resolver to forward non-overlay queries to (Go `tailcfg.DNSResolver`).
///
/// Plaintext UDP resolvers (`IP:port`, default port 53) and encrypted RFC 8484 DNS-over-HTTPS
/// (`https://...`) endpoints are supported; DoT (`tls://`) and HTTP-over-WireGuard (`http://`)
/// resolvers are dropped in [`DnsConfig::from_serde`] until wired into the forwarder.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Resolver {
    /// The transport/address of this resolver (`Udp` or `Doh`).
    pub transport: ResolverTransport,
    /// Continue using this resolver even while an exit node is in use (Go `UseWithExitNode`).
    ///
    /// When an exit node is selected, recursive DNS is normally delegated to the exit node's
    /// peerAPI DoH server; a resolver with this flag set is kept locally instead (e.g. a split-DNS
    /// server or DoH resolver that the node should keep querying directly). See
    /// [`DnsConfig::resolvers_with_exit_node`].
    pub use_with_exit_node: bool,
}

/// Validated configuration for an encrypted DNS-over-HTTPS (`https://`) upstream resolver.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DohEndpoint {
    /// Canonicalized `https://` URL (normalized host casing/no trailing dot, `:443` omitted, path
    /// non-empty).
    pub url: String,
    /// Lowercased DNS host name (no trailing dot), IPv4 literal, or IPv6 literal without brackets.
    pub host: String,
    /// HTTP `Host` header value (`host` or `[v6]` on port 443, `host:port` otherwise).
    pub host_header: String,
    /// TCP port (default 443).
    pub port: u16,
    /// Request path and optional query string (`/...` or `/...?...`).
    pub path_and_query: String,
    /// Control-supplied or well-known public bootstrap IPs for `host` (or `[v4]` when URL uses an
    /// IPv4 literal). Kept as `IpAddr` at the control layer so IPv6-only routes are preserved and
    /// later fail soft to `SERVFAIL` rather than turning into negative `NXDOMAIN` routes.
    pub bootstrap_ips: Vec<IpAddr>,
}

impl DohEndpoint {
    /// Parse and validate an `https://` DoH URL and optional control `BootstrapResolution` IPs.
    pub fn parse(raw_url: &str, bootstrap_resolution: &[IpAddr]) -> Option<Self> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return None;
        }
        let parsed = url::Url::parse(trimmed).ok()?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return None;
        }
        let port = parsed.port_or_known_default()?;
        if port == 0 {
            return None;
        }
        let raw_pq = &parsed[url::Position::BeforePath..url::Position::AfterQuery];
        let path_and_query = if raw_pq.is_empty() {
            String::from("/")
        } else {
            raw_pq.to_string()
        };
        if !path_and_query.starts_with('/')
            || path_and_query.bytes().any(|b| b <= b' ' || b >= 0x7f)
        {
            return None;
        }

        let (host, host_header, bootstrap_ips) = match parsed.host()? {
            url::Host::Domain(d) => {
                let clean = d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase();
                if clean.is_empty() || clean.len() > 253 || !clean.split('.').all(valid_dns_label) {
                    return None;
                }
                ts_http_util::tls::ServerName::try_from(clean.as_str()).ok()?;
                let host_header = if port == 443 {
                    clean.clone()
                } else {
                    format!("{clean}:{port}")
                };
                let mut ips = dedup_ips(bootstrap_resolution);
                if !ips.iter().any(IpAddr::is_ipv4) {
                    for &v4 in known_public_doh_v4(&clean) {
                        let ip = IpAddr::V4(v4);
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                (clean, host_header, ips)
            }
            url::Host::Ipv4(v4) => {
                let host = v4.to_string();
                ts_http_util::tls::ServerName::try_from(host.as_str()).ok()?;
                let host_header = if port == 443 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
                (host, host_header, vec![IpAddr::V4(v4)])
            }
            url::Host::Ipv6(v6) => {
                let host = v6.to_string();
                ts_http_util::tls::ServerName::try_from(host.as_str()).ok()?;
                let host_header = if port == 443 {
                    format!("[{v6}]")
                } else {
                    format!("[{v6}]:{port}")
                };
                (host, host_header, dedup_ips(bootstrap_resolution))
            }
        };

        let url = format!("https://{host_header}{path_and_query}");
        Some(Self {
            url,
            host,
            host_header,
            port,
            path_and_query,
            bootstrap_ips,
        })
    }
}

fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn dedup_ips(ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut seen = std::collections::HashSet::with_capacity(ips.len());
    let mut out = Vec::with_capacity(ips.len());
    for &ip in ips {
        if seen.insert(ip) {
            out.push(ip);
        }
    }
    out
}

/// Static bootstrap IPv4 addresses for well-known public DoH providers (mirrors Go
/// `net/dns/publicdns`), allowing netstack and zero-bootstrap TUN setups to reach major DoH
/// providers without issuing a recursive host DNS lookup.
fn known_public_doh_v4(host: &str) -> &'static [Ipv4Addr] {
    match host {
        "cloudflare-dns.com" | "one.one.one.one" | "mozilla.cloudflare-dns.com" => {
            const { &[Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)] }
        }
        "security.cloudflare-dns.com" => {
            const { &[Ipv4Addr::new(1, 1, 1, 2), Ipv4Addr::new(1, 0, 0, 2)] }
        }
        "family.cloudflare-dns.com" => {
            const { &[Ipv4Addr::new(1, 1, 1, 3), Ipv4Addr::new(1, 0, 0, 3)] }
        }
        "dns.google" | "dns.google.com" => {
            const { &[Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)] }
        }
        "dns.quad9.net" | "dns9.quad9.net" => {
            const { &[Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)] }
        }
        "dns10.quad9.net" => {
            const { &[Ipv4Addr::new(9, 9, 9, 10), Ipv4Addr::new(149, 112, 112, 10)] }
        }
        "dns11.quad9.net" => {
            const { &[Ipv4Addr::new(9, 9, 9, 11), Ipv4Addr::new(149, 112, 112, 11)] }
        }
        "doh.opendns.com" | "doh.umbrella.com" => {
            const {
                &[
                    Ipv4Addr::new(208, 67, 222, 222),
                    Ipv4Addr::new(208, 67, 220, 220),
                ]
            }
        }
        "doh.familyshield.opendns.com" => {
            const {
                &[
                    Ipv4Addr::new(208, 67, 222, 123),
                    Ipv4Addr::new(208, 67, 220, 123),
                ]
            }
        }
        "dns.adguard-dns.com" | "unfiltered.adguard-dns.com" => {
            const {
                &[
                    Ipv4Addr::new(94, 140, 14, 14),
                    Ipv4Addr::new(94, 140, 15, 15),
                ]
            }
        }
        "family.adguard-dns.com" => {
            const {
                &[
                    Ipv4Addr::new(94, 140, 14, 15),
                    Ipv4Addr::new(94, 140, 15, 16),
                ]
            }
        }
        "doh.mullvad.net" | "dns.mullvad.net" => const { &[Ipv4Addr::new(194, 242, 2, 2)] },
        "adblock.dns.mullvad.net" => const { &[Ipv4Addr::new(194, 242, 2, 3)] },
        "base.dns.mullvad.net" => const { &[Ipv4Addr::new(194, 242, 2, 4)] },
        "extended.dns.mullvad.net" => const { &[Ipv4Addr::new(194, 242, 2, 5)] },
        "family.dns.mullvad.net" => const { &[Ipv4Addr::new(194, 242, 2, 6)] },
        "all.dns.mullvad.net" => const { &[Ipv4Addr::new(194, 242, 2, 9)] },
        "doh.cleanbrowsing.org" => {
            const {
                &[
                    Ipv4Addr::new(185, 228, 168, 9),
                    Ipv4Addr::new(185, 228, 169, 9),
                ]
            }
        }
        "dns.nextdns.io" => const { &[Ipv4Addr::new(45, 90, 28, 0), Ipv4Addr::new(45, 90, 30, 0)] },
        "freedns.controld.com" => {
            const { &[Ipv4Addr::new(76, 76, 2, 0), Ipv4Addr::new(76, 76, 10, 0)] }
        }
        _ => &[],
    }
}

/// The transport of a [`Resolver`]. Plaintext UDP (`IP:port`) and RFC 8484 DNS-over-HTTPS
/// (`https://`) are supported; DoT (`tls://`) and `http://` are still dropped at parse time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolverTransport {
    /// Classic plaintext DNS over UDP at this address.
    Udp(SocketAddr),
    /// Encrypted RFC 8484 DNS-over-HTTPS (`https://`) endpoint.
    Doh(DohEndpoint),
}

impl Resolver {
    /// Build a resolver from the borrowed serde view, or `None` for an invalid URL or an
    /// unsupported transport (`tls://` DoT or `http://` WireGuard-DoH).
    pub(crate) fn from_serde(r: &ts_control_serde::DnsResolver<'_>) -> Option<Self> {
        let transport = match &r.addr {
            ts_control_serde::DnsResolverAddr::Plaintext(addr) => ResolverTransport::Udp(*addr),
            ts_control_serde::DnsResolverAddr::Https(url) => {
                ResolverTransport::Doh(DohEndpoint::parse(url.as_ref(), &r.bootstrap_resolution)?)
            }
            ts_control_serde::DnsResolverAddr::Tls(_)
            | ts_control_serde::DnsResolverAddr::HttpWireguard(_) => return None,
        };
        Some(Resolver {
            transport,
            use_with_exit_node: r.use_with_exit_node,
        })
    }

    /// The plaintext UDP socket address of this resolver, if it uses [`ResolverTransport::Udp`].
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        match &self.transport {
            ResolverTransport::Udp(addr) => Some(*addr),
            ResolverTransport::Doh(_) => None,
        }
    }

    /// The encrypted DoH endpoint of this resolver, if it uses [`ResolverTransport::Doh`].
    pub fn doh_endpoint(&self) -> Option<&DohEndpoint> {
        match &self.transport {
            ResolverTransport::Doh(ep) => Some(ep),
            ResolverTransport::Udp(_) => None,
        }
    }
}

/// Collect the supported (`Udp` and `Doh`) resolvers from a serde resolver list, dropping `None`
/// entries and unsupported/invalid transports.
fn resolvers_from_serde(list: &[Option<ts_control_serde::DnsResolver<'_>>]) -> Vec<Resolver> {
    list.iter()
        .filter_map(|r| r.as_ref())
        .filter_map(Resolver::from_serde)
        .collect()
}

/// Owned DNS configuration distilled from the control MapResponse for the MagicDNS responder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsConfig {
    /// MagicDNS enabled (Go `Proxied`). When false the responder serves nothing (fail closed).
    pub magic_dns: bool,
    /// Tailnet DNS suffix(es), lowercased, no trailing dot, e.g. "user.ts.net".
    pub search_domains: Vec<String>,
    /// Control-pushed static `A`/`AAAA` host records (Go `ExtraRecords`).
    pub extra_records: Vec<ExtraRecord>,
    /// Global upstream resolvers (Go `Resolvers`) used to recursively resolve non-overlay names
    /// when no split-DNS route and no fallback resolver matches.
    pub resolvers: Vec<Resolver>,
    /// Split-DNS routes (Go `Routes`): suffix (canonicalized, no leading/trailing dot) -> the
    /// upstreams that answer that suffix. An **empty** upstream list is a negative route: names
    /// under that suffix are not resolved (Go keeps them on the built-in resolver, which for us
    /// means fail-closed NXDOMAIN unless an overlay/extra record matches).
    pub routes: BTreeMap<String, Vec<Resolver>>,
    /// Fallback resolvers (Go `FallbackResolvers`) used for non-overlay names that match no route,
    /// preferred over [`resolvers`][DnsConfig::resolvers].
    pub fallback_resolvers: Vec<Resolver>,
    /// DNS suffixes this node, **when acting as an exit-node DNS proxy**, must not answer (Go
    /// `ExitNodeFilteredSet`). Entries are lowercased, no trailing dot. An entry starting with a
    /// period is a suffix match (but `.a.b` does NOT match `a.b` — a real prefix label is
    /// required); an entry without a leading period is an exact match. Matching is
    /// case-insensitive. A filtered name is answered with `REFUSED`. See
    /// [`DnsConfig::exit_node_filters`].
    pub exit_node_filtered_set: Vec<String>,
    /// DNS names control will assist provisioning TLS certs for (Go `tailcfg.DNSConfig.CertDomains`):
    /// the cert-eligible FQDNs for this node, without trailing dots or `_acme-challenge.` prefix.
    /// Surfaced verbatim (Go returns `slices.Clone(nm.DNS.CertDomains)`); empty when control sent none.
    pub cert_domains: Vec<String>,
}

impl DnsConfig {
    /// Build the owned config from the borrowed serde view parsed off the wire.
    pub fn from_serde(c: &ts_control_serde::DnsConfig<'_>) -> Self {
        DnsConfig {
            magic_dns: c.magic_dns,
            // Drop any search domain whose canonical suffix is empty (e.g. "" or ".").
            // An empty suffix used in `ends_with` matching matches every name, which would
            // silently turn the resolver into a match-all/block-all wildcard. Fail closed.
            search_domains: c
                .search_domains
                .iter()
                .map(|domain| canon(domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
            extra_records: c
                .extra_records
                .iter()
                .filter_map(|rec| match rec {
                    ts_control_serde::DnsRecord::A { name, value } => Some(ExtraRecord {
                        name: canon(name),
                        addr: IpAddr::V4(*value),
                    }),
                    ts_control_serde::DnsRecord::AAAA { name, value } => Some(ExtraRecord {
                        name: canon(name),
                        addr: IpAddr::V6(*value),
                    }),
                    // The responder only serves address records; drop anything else.
                    ts_control_serde::DnsRecord::Other { .. } => None,
                })
                .collect(),
            resolvers: resolvers_from_serde(&c.resolvers),
            // Canonicalize route keys and drop any whose suffix is empty (e.g. "" or ".").
            // An empty route key used in `ends_with` matching matches every name, which would
            // silently capture all names as a route (match-all). Fail closed.
            routes: c
                .routes
                .iter()
                .map(|(suffix, upstreams)| {
                    let upstreams = upstreams
                        .as_deref()
                        .map(resolvers_from_serde)
                        .unwrap_or_default();
                    (canon(suffix), upstreams)
                })
                .filter(|(suffix, _)| !suffix.is_empty())
                .collect(),
            fallback_resolvers: resolvers_from_serde(&c.fallback_resolvers),
            // Canonicalize each filtered-set entry by lowercasing only. We deliberately do NOT
            // strip a leading period here: a leading period is semantically significant (it marks
            // a suffix-match entry, per `exit_node_filters`). Trailing dots are stripped so a
            // wire entry like "Example.com." matches our canonicalized query names.
            exit_node_filtered_set: c
                .exit_node_filtered_set
                .iter()
                .map(|e| e.strip_suffix('.').unwrap_or(e).to_ascii_lowercase())
                .filter(|e| !e.is_empty() && e != ".")
                .collect(),
            // Carried verbatim (Go `slices.Clone(nm.DNS.CertDomains)` — no canonicalization). These
            // are the names a `ListenTLS`/cert-issuance consumer requests, so they must match what
            // control issued exactly.
            cert_domains: c.cert_domains.iter().map(|d| d.to_string()).collect(),
        }
    }

    /// Whether `name` (a canonical query name: lowercased, no trailing dot) is in this config's
    /// [`exit_node_filtered_set`][DnsConfig::exit_node_filtered_set] and so must be `REFUSED` when
    /// this node answers as an exit-node DNS proxy (Go `dnsConfigForNetmap`'s filtered-set check).
    ///
    /// An entry with a leading period is a suffix match requiring a real label before it (`.a.b`
    /// matches `x.a.b` but not `a.b`); an entry without a leading period is an exact match.
    /// Matching is case-insensitive (both sides are already lowercased).
    pub fn exit_node_filters(&self, name: &str) -> bool {
        self.exit_node_filtered_set.iter().any(|entry| {
            if let Some(suffix) = entry.strip_prefix('.') {
                // ".a.b" matches "x.a.b" (ends with ".a.b") but not "a.b" itself.
                name.len() > suffix.len() + 1 && name.ends_with(suffix) && {
                    let boundary = name.len() - suffix.len() - 1;
                    name.as_bytes()[boundary] == b'.'
                }
            } else {
                name == entry
            }
        })
    }

    /// The resolvers to keep when an exit node is active: those flagged
    /// [`use_with_exit_node`][Resolver::use_with_exit_node]. When an exit node is selected,
    /// recursive resolution is delegated to it, except for these explicitly-flagged resolvers (Go
    /// keeps `UseWithExitNode` resolvers in the local config). Falls back to
    /// [`fallback_resolvers`][DnsConfig::fallback_resolvers] when [`resolvers`][DnsConfig::resolvers]
    /// is empty.
    pub fn resolvers_with_exit_node(&self) -> impl Iterator<Item = &Resolver> {
        let base = if self.resolvers.is_empty() {
            &self.fallback_resolvers
        } else {
            &self.resolvers
        };
        base.iter().filter(|r| r.use_with_exit_node)
    }
}

/// Canonicalize a DNS name: trim whitespace, strip leading/trailing dots, and ASCII-lowercase.
/// ASCII-only to match the rest of the DNS name handling (`Name::to_canon`, the peer index) and
/// avoid surprising Unicode case-folding on a wire-controlled string.
fn canon(name: &str) -> String {
    name.trim().trim_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn from_serde_strips_trailing_dot_and_lowercases() {
        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            search_domains: alloc::vec!["User.TS.net."],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        assert!(config.magic_dns);
        assert_eq!(
            config.search_domains,
            alloc::vec!["user.ts.net".to_string()]
        );

        assert_eq!(canon("  ..Corp.Example.NET..  "), "corp.example.net");
    }

    #[test]
    fn from_serde_magic_dns_false_is_preserved() {
        let serde_config = ts_control_serde::DnsConfig::default();

        let config = DnsConfig::from_serde(&serde_config);

        assert!(!config.magic_dns);
        assert!(config.search_domains.is_empty());
        assert!(config.extra_records.is_empty());
    }

    #[test]
    fn from_serde_carries_cert_domains_verbatim() {
        // Go returns `slices.Clone(nm.DNS.CertDomains)` — verbatim, no canonicalization.
        let serde_config = ts_control_serde::DnsConfig {
            cert_domains: alloc::vec!["host.tail0123.ts.net", "other.tail0123.ts.net"],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        assert_eq!(
            config.cert_domains,
            alloc::vec![
                "host.tail0123.ts.net".to_string(),
                "other.tail0123.ts.net".to_string()
            ]
        );
    }

    #[test]
    fn from_serde_cert_domains_empty_when_absent() {
        let config = DnsConfig::from_serde(&ts_control_serde::DnsConfig::default());
        assert!(config.cert_domains.is_empty());
    }

    #[test]
    fn from_serde_keeps_a_and_aaaa_extra_records_drops_other() {
        use core::net::{Ipv4Addr, Ipv6Addr};

        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            extra_records: alloc::vec![
                ts_control_serde::DnsRecord::A {
                    name: "Foo.Example.com.".into(),
                    value: Ipv4Addr::new(10, 0, 0, 1),
                },
                ts_control_serde::DnsRecord::AAAA {
                    name: "bar.example.com".into(),
                    value: "fd00::5".parse::<Ipv6Addr>().unwrap(),
                },
                ts_control_serde::DnsRecord::Other {
                    name: "txt.example.com".into(),
                    ty: "TXT".into(),
                    value: "ignored".into(),
                },
            ],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        // Names are canonicalized (lowercased, trailing dot stripped); the TXT record is dropped.
        assert_eq!(config.extra_records.len(), 2);
        assert_eq!(config.extra_records[0].name, "foo.example.com".to_string());
        assert_eq!(
            config.extra_records[0].addr,
            core::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(config.extra_records[1].name, "bar.example.com".to_string());
        assert_eq!(
            config.extra_records[1].addr,
            "fd00::5".parse::<core::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn from_serde_drops_empty_route_keys_and_keeps_normal_suffix() {
        let mut routes = BTreeMap::new();
        // Both "" and "." canonicalize to "" and must be dropped so they never become a
        // match-all wildcard in `ends_with` route matching.
        routes.insert("", None);
        routes.insert(".", None);
        routes.insert("corp.ts.net", None);

        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            routes,
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        assert!(!config.routes.contains_key(""));
        assert!(config.routes.contains_key("corp.ts.net"));
        assert_eq!(config.routes.len(), 1);
    }

    #[test]
    fn from_serde_drops_empty_search_domains_and_keeps_normal_suffix() {
        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            // "" and "." both canonicalize to "" and must be dropped; "corp.ts.net" survives.
            search_domains: alloc::vec!["", ".", "corp.ts.net"],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        assert_eq!(
            config.search_domains,
            alloc::vec!["corp.ts.net".to_string()]
        );
    }

    #[test]
    fn exit_node_filters_leading_period_is_suffix_match_requiring_a_label() {
        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            // A leading period marks a suffix match: ".a.b" must match "x.a.b" but NOT "a.b".
            exit_node_filtered_set: alloc::vec![".a.b"],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        assert!(config.exit_node_filters("x.a.b"));
        assert!(config.exit_node_filters("deep.x.a.b"));
        // The suffix itself is NOT matched by a leading-period entry (a real label is required).
        assert!(!config.exit_node_filters("a.b"));
        // A name merely ending in the bare letters but without the dot boundary is not matched.
        assert!(!config.exit_node_filters("xa.b"));
        assert!(!config.exit_node_filters("other.b"));
    }

    #[test]
    fn exit_node_filters_no_leading_period_is_exact_match() {
        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            exit_node_filtered_set: alloc::vec!["a.b"],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        assert!(config.exit_node_filters("a.b"));
        // An exact entry must not match a subdomain.
        assert!(!config.exit_node_filters("x.a.b"));
        assert!(!config.exit_node_filters("a.b.c"));
    }

    #[test]
    fn exit_node_filters_is_case_insensitive_and_trailing_dot_insensitive() {
        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            // Wire entries may be mixed-case with a trailing dot; both are canonicalized.
            exit_node_filtered_set: alloc::vec!["Example.COM.", ".Internal.Corp."],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        // Query names are already lowercased/no-trailing-dot canonical form.
        assert!(config.exit_node_filters("example.com"));
        assert!(config.exit_node_filters("host.internal.corp"));
        assert!(!config.exit_node_filters("internal.corp"));
    }

    #[test]
    fn resolvers_with_exit_node_keeps_only_flagged() {
        use core::net::Ipv4Addr;

        let kept = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Plaintext(SocketAddr::from((
                Ipv4Addr::new(100, 64, 0, 1),
                53,
            ))),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: true,
        };
        let dropped = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Plaintext(SocketAddr::from((
                Ipv4Addr::new(8, 8, 8, 8),
                53,
            ))),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        };

        let serde_config = ts_control_serde::DnsConfig {
            magic_dns: true,
            resolvers: alloc::vec![Some(kept), Some(dropped)],
            ..Default::default()
        };

        let config = DnsConfig::from_serde(&serde_config);

        let surviving: Vec<_> = config.resolvers_with_exit_node().collect();
        assert_eq!(surviving.len(), 1);
        assert_eq!(
            surviving[0].udp_addr(),
            Some(SocketAddr::from((Ipv4Addr::new(100, 64, 0, 1), 53)))
        );
    }

    #[test]
    fn from_serde_parses_doh_with_bootstrap_and_public_defaults() {
        use core::net::Ipv4Addr;

        let public_doh = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Https(
                "https://Cloudflare-DNS.com./dns-query".into(),
            ),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        };
        let custom_doh = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Https(
                "https://doh.example.test:8453/custom?ct=1".into(),
            ),
            bootstrap_resolution: alloc::vec![
                IpAddr::V4(Ipv4Addr::new(172, 28, 0, 6)),
                IpAddr::V4(Ipv4Addr::new(172, 28, 0, 6)),
            ],
            use_with_exit_node: true,
        };
        let ip_literal_doh = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Https("https://9.9.9.9:443".into()),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        };
        let v6_literal_doh = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Https(
                "https://[2001:4860:4860::8888]/dns-query".into(),
            ),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        };
        let dot_ignored = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Tls("tls://1.1.1.1".into()),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        };
        let bad_user_doh = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Https(
                "https://user:pass@1.1.1.1/dns-query".into(),
            ),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        };
        let bad_port_doh = ts_control_serde::DnsResolver {
            addr: ts_control_serde::DnsResolverAddr::Https("https://1.1.1.1:0/dns-query".into()),
            bootstrap_resolution: Vec::new(),
            use_with_exit_node: false,
        };

        let mut routes = BTreeMap::new();
        routes.insert("corp.example", Some(alloc::vec![Some(custom_doh.clone())]));

        let cfg = DnsConfig::from_serde(&ts_control_serde::DnsConfig {
            magic_dns: true,
            resolvers: alloc::vec![
                Some(public_doh),
                Some(ip_literal_doh),
                Some(v6_literal_doh),
                Some(dot_ignored),
                Some(bad_user_doh),
                Some(bad_port_doh),
            ],
            fallback_resolvers: alloc::vec![Some(custom_doh)],
            routes,
            ..Default::default()
        });

        assert_eq!(cfg.resolvers.len(), 3);
        let pub_ep = cfg.resolvers[0].doh_endpoint().expect("public doh");
        assert_eq!(pub_ep.url, "https://cloudflare-dns.com/dns-query");
        assert_eq!(pub_ep.host, "cloudflare-dns.com");
        assert_eq!(pub_ep.host_header, "cloudflare-dns.com");
        assert_eq!(pub_ep.port, 443);
        assert_eq!(pub_ep.path_and_query, "/dns-query");
        assert_eq!(
            pub_ep.bootstrap_ips,
            alloc::vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            ]
        );
        assert_eq!(cfg.resolvers[0].udp_addr(), None);

        let ip_ep = cfg.resolvers[1].doh_endpoint().expect("ipv4 literal doh");
        assert_eq!(ip_ep.url, "https://9.9.9.9/");
        assert_eq!(ip_ep.port, 443);
        assert_eq!(ip_ep.path_and_query, "/");
        assert_eq!(
            ip_ep.bootstrap_ips,
            alloc::vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );

        let v6_ep = cfg.resolvers[2]
            .doh_endpoint()
            .expect("ipv6 literal doh kept for soft fail");
        assert_eq!(v6_ep.host, "2001:4860:4860::8888");
        assert_eq!(v6_ep.host_header, "[2001:4860:4860::8888]");
        assert!(v6_ep.bootstrap_ips.is_empty());

        let corp = cfg.routes.get("corp.example").expect("split route");
        assert_eq!(corp.len(), 1);
        let corp_ep = corp[0].doh_endpoint().expect("custom split doh");
        assert_eq!(corp_ep.url, "https://doh.example.test:8453/custom?ct=1");
        assert_eq!(corp_ep.host_header, "doh.example.test:8453");
        assert_eq!(corp_ep.port, 8453);
        assert_eq!(corp_ep.path_and_query, "/custom?ct=1");
        assert_eq!(
            corp_ep.bootstrap_ips,
            alloc::vec![IpAddr::V4(Ipv4Addr::new(172, 28, 0, 6))]
        );
        assert!(corp[0].use_with_exit_node);

        // When resolvers has no UseWithExitNode entries, fallback_resolvers is also checked if resolvers empty.
        let mut fb_only = cfg.clone();
        fb_only.resolvers.clear();
        let exit_kept: Vec<_> = fb_only.resolvers_with_exit_node().collect();
        assert_eq!(exit_kept.len(), 1);
        assert_eq!(
            exit_kept[0].doh_endpoint().map(|e| e.url.as_str()),
            Some("https://doh.example.test:8453/custom?ct=1")
        );
    }
}
