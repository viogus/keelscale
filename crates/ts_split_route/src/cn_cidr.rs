#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Compact [`ts_bart::Table`] CN CIDR classifier supporting an embedded
//! baseline of major Chinese IPv4/IPv6 prefixes plus custom CIDR lists/files.

use std::fmt;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::Path;

use ipnet::{IpNet, Ipv4Net};
use ts_bart::{RoutingTable, Table};

/// Maximum allowed size (`4 MiB`) when loading a CN CIDR list from disk.
pub const MAX_CN_CIDR_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Error returned when loading a CN CIDR list from disk.
#[derive(Debug)]
pub enum CnCidrLoadError {
    Io(std::io::Error),
    Parse {
        line: usize,
        source: ipnet::AddrParseError,
    },
}

impl fmt::Display for CnCidrLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "failed to read CN CIDR file: {err}"),
            Self::Parse { line, source } => {
                write!(f, "invalid CIDR on line {line}: {source}")
            }
        }
    }
}

impl std::error::Error for CnCidrLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Parse { source, .. } => Some(source),
        }
    }
}

/// Curated baseline of major APNIC/CNNIC Chinese IPv4 and IPv6 allocations
/// (China Telecom, China Unicom, China Mobile, Alibaba Cloud, Tencent Cloud,
/// CERNET, AliDNS, 114DNS, DNSPod, CNNIC). Operators can replace or extend this
/// table at runtime via [`CnCidrTable::from_cidr_list`] or
/// [`CnCidrTable::load_file`].
const BASELINE_CN_CIDRS: &[&str] = &[
    // IPv4 baseline prefixes
    "1.2.4.0/24",
    "1.12.0.0/14",
    "14.16.0.0/12",
    "27.115.0.0/16",
    "36.96.0.0/11",
    "39.96.0.0/11",
    "42.80.0.0/12",
    "47.92.0.0/14",
    "49.64.0.0/11",
    "58.14.0.0/15",
    "58.208.0.0/12",
    "59.32.0.0/11",
    "60.160.0.0/11",
    "61.128.0.0/10",
    "101.80.0.0/12",
    "101.224.0.0/12",
    "106.37.0.0/16",
    "106.75.0.0/16",
    "110.75.0.0/16",
    "110.240.0.0/12",
    "111.0.0.0/10",
    "112.0.0.0/10",
    "113.64.0.0/10",
    "114.64.0.0/10",
    "115.192.0.0/10",
    "116.192.0.0/10",
    "117.128.0.0/10",
    "118.112.0.0/12",
    "119.28.0.0/15",
    "119.120.0.0/13",
    "120.192.0.0/10",
    "121.0.0.0/12",
    "122.64.0.0/11",
    "123.112.0.0/12",
    "124.64.0.0/11",
    "125.64.0.0/11",
    "180.96.0.0/11",
    "182.80.0.0/12",
    "183.0.0.0/10",
    "202.96.0.0/12",
    "211.136.0.0/13",
    "218.0.0.0/10",
    "219.128.0.0/10",
    "220.160.0.0/11",
    "221.176.0.0/12",
    "222.64.0.0/10",
    "223.5.5.0/24",
    "223.6.6.0/24",
    "223.64.0.0/10",
    // IPv6 baseline prefixes
    "2001:da8::/32",
    "2400:3200::/32",
    "2402:4e00::/32",
    "2408:8000::/20",
    "2409:8000::/20",
    "240e::/18",
];

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:x.y.z.w`) to IPv4 so they
/// match IPv4 CIDR entries uniformly.
#[inline]
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Canonicalize an [`IpNet`] (truncating host bits and converting IPv4-mapped
/// IPv6 prefixes `::ffff:0:0/96..=/128` into IPv4 prefixes).
#[inline]
pub(crate) fn canonicalize_net(net: IpNet) -> IpNet {
    let trunc = net.trunc();
    match trunc {
        IpNet::V4(_) => trunc,
        IpNet::V6(v6net) => {
            if v6net.prefix_len() >= 96
                && let Some(v4) = v6net.addr().to_ipv4_mapped()
                && let Ok(v4net) = Ipv4Net::new(v4, v6net.prefix_len() - 96)
            {
                return IpNet::V4(v4net.trunc());
            }
            trunc
        }
    }
}

/// Fast O(1) LPM CN CIDR classifier backed by [`ts_bart::Table<bool>`].
pub struct CnCidrTable {
    table: Table<bool>,
}

impl Default for CnCidrTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CnCidrTable {
    /// Create an empty CN CIDR table.
    pub fn new() -> Self {
        Self {
            table: Table::default(),
        }
    }

    /// Create a CN CIDR table populated with the embedded baseline prefixes.
    pub fn default_baseline() -> Self {
        let mut table = Self::new();
        for cidr in BASELINE_CN_CIDRS {
            if let Ok(net) = cidr.parse::<IpNet>() {
                table.insert(net);
            }
        }
        table
    }

    /// Build a CN CIDR table from an iterator of [`IpNet`] prefixes.
    pub fn from_cidr_list<I>(cidrs: I) -> Self
    where
        I: IntoIterator<Item = IpNet>,
    {
        let mut table = Self::new();
        table.extend_from_cidrs(cidrs);
        table
    }

    /// Parse newline-separated CIDRs (ignoring empty lines and `#` / `//`
    /// comments) into a [`CnCidrTable`].
    pub fn from_cidr_str(text: &str) -> Result<Self, (usize, ipnet::AddrParseError)> {
        let mut table = Self::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let token = line
                .split_once('#')
                .map_or(line, |(head, _)| head)
                .split_once("//")
                .map_or_else(
                    || line.split_once('#').map_or(line, |(head, _)| head).trim(),
                    |(head, _)| head.trim(),
                );
            if token.is_empty() {
                continue;
            }
            let net = token.parse::<IpNet>().map_err(|err| (idx + 1, err))?;
            table.insert(net);
        }
        Ok(table)
    }

    /// Load a CN CIDR list from a regular file on disk with a strict
    /// [`MAX_CN_CIDR_FILE_BYTES`] size cap.
    pub fn load_file(path: &Path) -> Result<Self, CnCidrLoadError> {
        let file = std::fs::File::open(path).map_err(CnCidrLoadError::Io)?;
        let meta = file.metadata().map_err(CnCidrLoadError::Io)?;
        if !meta.is_file() {
            return Err(CnCidrLoadError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CN CIDR path is not a regular file",
            )));
        }
        if meta.len() > MAX_CN_CIDR_FILE_BYTES {
            return Err(CnCidrLoadError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("CN CIDR file exceeds {MAX_CN_CIDR_FILE_BYTES} bytes"),
            )));
        }
        let mut buf = Vec::with_capacity(meta.len().min(MAX_CN_CIDR_FILE_BYTES) as usize);
        file.take(MAX_CN_CIDR_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(CnCidrLoadError::Io)?;
        if buf.len() as u64 > MAX_CN_CIDR_FILE_BYTES {
            return Err(CnCidrLoadError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("CN CIDR file exceeds {MAX_CN_CIDR_FILE_BYTES} bytes"),
            )));
        }
        let text = String::from_utf8(buf).map_err(|e| {
            CnCidrLoadError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })?;
        Self::from_cidr_str(&text)
            .map_err(|(line, source)| CnCidrLoadError::Parse { line, source })
    }

    /// Insert a single prefix into the table.
    pub fn insert(&mut self, prefix: IpNet) {
        self.table.insert(canonicalize_net(prefix), true);
    }

    /// Extend the table with additional prefixes (e.g. user overrides on top of
    /// [`Self::default_baseline`]).
    pub fn extend_from_cidrs<I>(&mut self, cidrs: I)
    where
        I: IntoIterator<Item = IpNet>,
    {
        for net in cidrs {
            self.insert(net);
        }
    }

    /// Return `true` if `ip` matches any CN CIDR prefix in the table.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:x.y.z.w`) are canonicalized to IPv4
    /// before lookup.
    #[inline]
    pub fn is_cn(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        self.table.lookup(canonical).copied().unwrap_or(false)
    }

    /// Number of distinct prefixes stored in the table.
    #[inline]
    pub fn len(&self) -> usize {
        self.table.size()
    }

    /// Whether the table contains zero prefixes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn cn_cidr_table_classifies_domestic_vs_overseas_and_ecs_cache_persists_bounded() {
        let table = CnCidrTable::default_baseline();
        assert!(!table.is_empty());

        // Well-known domestic IPs (AliDNS, 114DNS, DNSPod, China Telecom/Unicom/Mobile IPv6).
        assert!(table.is_cn(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))));
        assert!(table.is_cn(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))));
        assert!(table.is_cn(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29))));
        assert!(table.is_cn(IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap())));
        assert!(table.is_cn(IpAddr::V6("240e::1".parse::<Ipv6Addr>().unwrap())));

        // IPv4-mapped IPv6 MUST be canonicalized to IPv4 before lookup.
        let mapped_cn = IpAddr::V6("::ffff:223.5.5.5".parse::<Ipv6Addr>().unwrap());
        assert!(table.is_cn(mapped_cn));
        let mapped_overseas = IpAddr::V6("::ffff:8.8.8.8".parse::<Ipv6Addr>().unwrap());
        assert!(!table.is_cn(mapped_overseas));

        // Well-known overseas IPs must NOT classify as CN.
        assert!(!table.is_cn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!table.is_cn(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!table.is_cn(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(!table.is_cn(IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192))));
        assert!(!table.is_cn(IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap())));

        // Custom CIDR list override.
        let custom = CnCidrTable::from_cidr_list(["203.0.113.0/24".parse::<IpNet>().unwrap()]);
        assert_eq!(custom.len(), 1);
        assert!(custom.is_cn(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));
        assert!(!custom.is_cn(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))));

        // Text parsing with comments & blank lines.
        let parsed = CnCidrTable::from_cidr_str(
            "# comment\n\n198.51.100.0/24 // inline comment\n2001:db8::/32\n",
        )
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parsed.is_cn(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))));
        assert!(parsed.is_cn(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())));

        // Invalid line reports exact 1-based line number.
        let err = CnCidrTable::from_cidr_str("198.51.100.0/24\nnot-a-cidr\n");
        assert!(matches!(err, Err((2, _))));

        // Also verify bounded ECS cache persistence alongside CN classification.
        let mut cache = crate::ecs::EcsDomainCache::with_capacity(3);
        for i in 0..5u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(223, 5, 5, i));
            cache.insert(format!("d{i}.example.cn"), vec![ip], table.is_cn(ip));
        }
        assert_eq!(cache.len(), 3);
        assert!(cache.peek("d0.example.cn").is_none());
        assert!(cache.peek("d1.example.cn").is_none());
        assert!(cache.peek("d4.example.cn").is_some_and(|e| e.is_cn));

        let json = cache.to_json_string().unwrap();
        let reloaded = crate::ecs::EcsDomainCache::from_json_str(&json, 2).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.peek("d4.example.cn").is_some_and(|e| e.is_cn));
    }
}
