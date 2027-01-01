#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! RFC 7871 EDNS Client Subnet (Option 8) query injector, loop-protected DNS
//! answer IP extractor, and bounded persistent domain-IP classification cache.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::cn_cidr::CnCidrTable;

/// Maximum number of cached domain classification entries.
pub const MAX_ECS_CACHE_ENTRIES: usize = 4096;

/// Maximum allowed size (`8 MiB`) when loading a persisted ECS cache file from disk.
pub const MAX_ECS_CACHE_FILE_BYTES: u64 = 8 * 1024 * 1024;

const MAX_CNAME_CHAIN: usize = 16;

/// EDNS0 Option code for Client Subnet (RFC 7871).
pub const EDNS_OPTION_ECS: u16 = 8;

/// DNS RR type for EDNS0 OPT pseudo-record (RFC 6891).
pub const DNS_OPT_TYPE: u16 = 41;

const DNS_HEADER_LEN: usize = 12;
const MAX_DNS_NAME_JUMPS: usize = 16;
const MAX_DNS_NAME_LEN: usize = 255;
const EDNS_DEFAULT_UDP_PAYLOAD: u16 = 1232;

const ECS_FAMILY_IPV4: u16 = 1;
const ECS_FAMILY_IPV6: u16 = 2;

static SPLIT_ROUTE_ECS_CACHE_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Current number of cached ECS domain classification entries across live
/// [`EcsDomainCache`] instances (exported for Prometheus metrics).
pub fn split_route_ecs_cache_entries() -> usize {
    SPLIT_ROUTE_ECS_CACHE_ENTRIES.load(Ordering::Relaxed)
}

/// Encode an RFC 7871 EDNS0 Option 8 (Client Subnet) TLV payload.
fn encode_ecs_option(client_prefix: IpNet) -> Vec<u8> {
    let trunc = client_prefix.trunc();
    let (family, src_prefix_len): (u16, u8) = match &trunc {
        IpNet::V4(v4) => (ECS_FAMILY_IPV4, v4.prefix_len()),
        IpNet::V6(v6) => (ECS_FAMILY_IPV6, v6.prefix_len()),
    };

    let addr_len = usize::from(src_prefix_len).div_ceil(8);
    let opt_len = (4 + addr_len) as u16;

    let mut out = Vec::with_capacity(4 + 4 + addr_len);
    out.extend_from_slice(&EDNS_OPTION_ECS.to_be_bytes());
    out.extend_from_slice(&opt_len.to_be_bytes());
    out.extend_from_slice(&family.to_be_bytes());
    out.push(src_prefix_len);
    out.push(0); // SCOPE PREFIX-LENGTH MUST be 0 in queries (RFC 7871 §6).

    match trunc {
        IpNet::V4(v4) => {
            let octets = v4.addr().octets();
            out.extend_from_slice(&octets[..addr_len]);
        }
        IpNet::V6(v6) => {
            let octets = v6.addr().octets();
            out.extend_from_slice(&octets[..addr_len]);
        }
    }
    out
}

/// Safely decode a DNS domain name starting at `start`, returning
/// `(canonical_lowercase_name, next_wire_offset)`.
///
/// Enforces:
/// - strict backward-only compression pointer validation (`12 <= target < pos`)
/// - maximum `MAX_DNS_NAME_JUMPS` (16) pointer jumps
/// - maximum `MAX_DNS_NAME_LEN` (255) total name length
/// - full slice bounds checking (never panics on malformed/truncated packets).
fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps: usize = 0;
    let mut name = String::new();

    loop {
        let len_byte = *msg.get(pos)?;
        let tag = len_byte & 0xC0;

        if tag == 0xC0 {
            let lo = *msg.get(pos.checked_add(1)?)?;
            let target = (usize::from(len_byte & 0x3F) << 8) | usize::from(lo);
            // RFC 1035 §4.1.4: compression pointers MUST reference a prior
            // occurrence after the 12-byte header. Strict backward check also
            // makes pointer cycles structurally impossible.
            if target < DNS_HEADER_LEN || target >= pos || target >= msg.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_DNS_NAME_JUMPS {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(pos.checked_add(2)?);
            }
            pos = target;
            continue;
        }

        // Reserved label types (01 and 10) are invalid in standard DNS names.
        if tag != 0 {
            return None;
        }

        pos = pos.checked_add(1)?;
        if len_byte == 0 {
            let next = end_offset.unwrap_or(pos);
            return Some((name, next));
        }

        let label_len = usize::from(len_byte);
        let label_end = pos.checked_add(label_len)?;
        let label_bytes = msg.get(pos..label_end)?;

        // Wire length budget (dot separator + label <= 255).
        let added = label_len + usize::from(!name.is_empty());
        if name.len().checked_add(added)? > MAX_DNS_NAME_LEN {
            return None;
        }

        if !name.is_empty() {
            name.push('.');
        }
        for &b in label_bytes {
            if !b.is_ascii() {
                return None;
            }
            name.push(b.to_ascii_lowercase() as char);
        }

        pos = label_end;
    }
}

/// Skip a DNS name in `msg` starting at `start`, returning the next offset
/// after validating all labels and any compression pointer chain.
fn skip_dns_name(msg: &[u8], start: usize) -> Option<usize> {
    read_dns_name(msg, start).map(|(_, next)| next)
}

/// Inject an RFC 7871 EDNS Client Subnet (Option 8) option carrying
/// `client_prefix` into `dns_query`.
///
/// - If `dns_query` carries no OPT record, appends a fresh EDNS(0) OPT RR and
///   increments `ARCOUNT` (rejecting `ARCOUNT == u16::MAX`).
/// - If `dns_query` already carries an OPT RR without Option 8, appends
///   Option 8 to that OPT RR and updates its `RDLENGTH` cleanly.
/// - If Option 8 is already present in the existing OPT RR, returns a clone of
///   `dns_query` without duplicating Option 8.
/// - Returns `None` on any malformed, truncated, or structurally invalid query
///   without panicking.
pub fn inject_edns_ecs(dns_query: &[u8], client_prefix: IpNet) -> Option<Vec<u8>> {
    if dns_query.len() < DNS_HEADER_LEN {
        return None;
    }

    let qdcount = u16::from_be_bytes([dns_query[4], dns_query[5]]);
    let ancount = u16::from_be_bytes([dns_query[6], dns_query[7]]);
    let nscount = u16::from_be_bytes([dns_query[8], dns_query[9]]);
    let arcount = u16::from_be_bytes([dns_query[10], dns_query[11]]);

    let mut offset = DNS_HEADER_LEN;

    // Validate question section.
    for _ in 0..qdcount {
        offset = skip_dns_name(dns_query, offset)?;
        offset = offset.checked_add(4)?;
        if offset > dns_query.len() {
            return None;
        }
    }

    // Validate answer + authority sections.
    let mid_rrs = usize::from(ancount) + usize::from(nscount);
    for _ in 0..mid_rrs {
        offset = skip_dns_name(dns_query, offset)?;
        let rdlen_start = offset.checked_add(8)?;
        let rdata_start = offset.checked_add(10)?;
        if rdata_start > dns_query.len() {
            return None;
        }
        let rdlen = usize::from(u16::from_be_bytes([
            dns_query[rdlen_start],
            dns_query[rdlen_start + 1],
        ]));
        offset = rdata_start.checked_add(rdlen)?;
        if offset > dns_query.len() {
            return None;
        }
    }

    // Validate additional section and locate any existing OPT RR.
    struct OptLoc {
        rdlen_pos: usize,
        rdlen: usize,
        rdata_end: usize,
        has_ecs: bool,
    }
    let mut existing_opt: Option<OptLoc> = None;

    for _ in 0..arcount {
        let rr_start = offset;
        let first_name_byte = *dns_query.get(rr_start)?;
        let after_name = skip_dns_name(dns_query, rr_start)?;
        let rdata_start = after_name.checked_add(10)?;
        if rdata_start > dns_query.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([dns_query[after_name], dns_query[after_name + 1]]);
        let rdlen_pos = after_name + 8;
        let rdlen = usize::from(u16::from_be_bytes([
            dns_query[rdlen_pos],
            dns_query[rdlen_pos + 1],
        ]));
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > dns_query.len() {
            return None;
        }

        if rtype == DNS_OPT_TYPE {
            // RFC 6891 §6.1.2: OPT NAME must be root (0x00), and at most one OPT RR may appear.
            if first_name_byte != 0 || after_name != rr_start + 1 || existing_opt.is_some() {
                return None;
            }
            // Walk existing EDNS0 options to verify framing and detect existing Option 8.
            let mut opt_pos = rdata_start;
            let mut has_ecs = false;
            while opt_pos < rdata_end {
                let opt_hdr_end = opt_pos.checked_add(4)?;
                if opt_hdr_end > rdata_end {
                    return None;
                }
                let opt_code = u16::from_be_bytes([dns_query[opt_pos], dns_query[opt_pos + 1]]);
                let opt_len =
                    usize::from(u16::from_be_bytes([dns_query[opt_pos + 2], dns_query[opt_pos + 3]]));
                let opt_end = opt_hdr_end.checked_add(opt_len)?;
                if opt_end > rdata_end {
                    return None;
                }
                if opt_code == EDNS_OPTION_ECS {
                    has_ecs = true;
                }
                opt_pos = opt_end;
            }
            existing_opt = Some(OptLoc {
                rdlen_pos,
                rdlen,
                rdata_end,
                has_ecs,
            });
        }

        offset = rdata_end;
    }

    // Reject trailing unparsed garbage bytes.
    if offset != dns_query.len() {
        return None;
    }

    let ecs_opt = encode_ecs_option(client_prefix);

    if let Some(opt) = existing_opt {
        if opt.has_ecs {
            return Some(dns_query.to_vec());
        }
        let new_rdlen = u16::try_from(opt.rdlen.checked_add(ecs_opt.len())?).ok()?;
        let mut out = Vec::with_capacity(dns_query.len() + ecs_opt.len());
        out.extend_from_slice(&dns_query[..opt.rdata_end]);
        out.extend_from_slice(&ecs_opt);
        out.extend_from_slice(&dns_query[opt.rdata_end..]);
        out[opt.rdlen_pos..opt.rdlen_pos + 2].copy_from_slice(&new_rdlen.to_be_bytes());
        return Some(out);
    }

    // Append a fresh EDNS0 OPT RR and increment ARCOUNT.
    let new_arcount = arcount.checked_add(1)?;
    let opt_rdlen = u16::try_from(ecs_opt.len()).ok()?;
    let mut out = Vec::with_capacity(dns_query.len() + 11 + ecs_opt.len());
    out.extend_from_slice(dns_query);
    out[10..12].copy_from_slice(&new_arcount.to_be_bytes());
    out.push(0x00); // NAME: root
    out.extend_from_slice(&DNS_OPT_TYPE.to_be_bytes()); // TYPE: OPT (41)
    out.extend_from_slice(&EDNS_DEFAULT_UDP_PAYLOAD.to_be_bytes()); // CLASS: UDP payload size
    out.extend_from_slice(&[0, 0, 0, 0]); // TTL: ext-rcode=0, version=0, flags=0
    out.extend_from_slice(&opt_rdlen.to_be_bytes()); // RDLENGTH
    out.extend_from_slice(&ecs_opt); // RDATA: Option 8
    Some(out)
}

/// Safely extract the canonical lowercase query domain name from a DNS query
/// or response message (with full pointer-loop and bounds protection).
pub fn extract_dns_query_name(dns_msg: &[u8]) -> Option<String> {
    if dns_msg.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns_msg[4], dns_msg[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, next) = read_dns_name(dns_msg, DNS_HEADER_LEN)?;
    if next.checked_add(4)? > dns_msg.len() || name.is_empty() {
        return None;
    }
    Some(name)
}

/// Maximum number of A/AAAA answer IPs extracted from a single DNS response.
/// Prevents a hostile TCP DNS upstream from returning thousands of records in one response
/// and evicting legitimate entries from `DomainIpCache`.
pub const MAX_DNS_ANSWER_IPS: usize = 32;

/// Safely extract up to [`MAX_DNS_ANSWER_IPS`] `IN` class `A` (IPv4) and `AAAA` (IPv6)
/// answer IP addresses from a DNS response message whose RR `NAME` matches the queried
/// `QNAME` (or a valid `CNAME` chain starting at `QNAME`).
///
/// Unrelated / injected / glue `A`/`AAAA` records in the Answer section are
/// ignored to prevent cache poisoning. Protected against truncated headers/RRs,
/// invalid `RDLENGTH`s, and compression pointer loops (`max_jumps = 16`, strict
/// backward offset check, `max_len = 255`). Never panics on malformed input.
pub fn extract_dns_answer_ips(dns_resp: &[u8]) -> Vec<IpAddr> {
    if dns_resp.len() < DNS_HEADER_LEN {
        return Vec::new();
    }

    let qdcount = u16::from_be_bytes([dns_resp[4], dns_resp[5]]);
    let ancount = u16::from_be_bytes([dns_resp[6], dns_resp[7]]);
    if qdcount == 0 || ancount == 0 {
        return Vec::new();
    }

    let mut offset = DNS_HEADER_LEN;
    let mut qname = String::new();
    for q_idx in 0..qdcount {
        let Some((name, next)) = read_dns_name(dns_resp, offset) else {
            return Vec::new();
        };
        if q_idx == 0 {
            if name.is_empty() {
                return Vec::new();
            }
            qname = name;
        }
        let Some(after_q) = next.checked_add(4) else {
            return Vec::new();
        };
        if after_q > dns_resp.len() {
            return Vec::new();
        }
        offset = after_q;
    }

    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut addr_records: Vec<(String, IpAddr)> = Vec::new();

    for _ in 0..ancount {
        let Some((rr_name, after_name)) = read_dns_name(dns_resp, offset) else {
            break;
        };
        let Some(rdata_start) = after_name.checked_add(10) else {
            break;
        };
        if rdata_start > dns_resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns_resp[after_name], dns_resp[after_name + 1]]);
        let rclass = u16::from_be_bytes([dns_resp[after_name + 2], dns_resp[after_name + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([
            dns_resp[after_name + 8],
            dns_resp[after_name + 9],
        ]));
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > dns_resp.len() {
            break;
        }

        if rclass == 1 {
            if rtype == 5 {
                // CNAME: follow only well-formed target names bounded within RDATA.
                if let Some((target, next)) = read_dns_name(dns_resp, rdata_start)
                    && next == rdata_end
                    && !target.is_empty()
                {
                    cnames.push((rr_name, target));
                }
            } else if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(
                    dns_resp[rdata_start],
                    dns_resp[rdata_start + 1],
                    dns_resp[rdata_start + 2],
                    dns_resp[rdata_start + 3],
                );
                addr_records.push((rr_name, IpAddr::V4(ip)));
            } else if rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&dns_resp[rdata_start..rdata_end]);
                addr_records.push((rr_name, IpAddr::V6(Ipv6Addr::from(octets))));
            }
        }

        offset = rdata_end;
    }

    let mut allowed_names = HashSet::new();
    allowed_names.insert(qname);
    for _ in 0..MAX_CNAME_CHAIN {
        let mut added = false;
        for (owner, target) in &cnames {
            if allowed_names.contains(owner) && allowed_names.insert(target.clone()) {
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    addr_records
        .into_iter()
        .filter_map(|(rr_name, ip)| allowed_names.contains(&rr_name).then_some(ip))
        .take(MAX_DNS_ANSWER_IPS)
        .collect()
}

/// Persistent classification record for a resolved domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcsCacheEntry {
    pub domain: String,
    pub ips: Vec<IpAddr>,
    pub is_cn: bool,
    pub updated_unix_secs: u64,
}

/// Error returned when saving or loading [`EcsDomainCache`] from disk.
#[derive(Debug)]
pub enum EcsCacheIoError {
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for EcsCacheIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "ECS cache I/O error: {err}"),
            Self::Json(err) => write!(f, "ECS cache JSON error: {err}"),
        }
    }
}

impl std::error::Error for EcsCacheIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
        }
    }
}

fn canonical_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct EcsLruNode {
    entry: EcsCacheEntry,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded O(1) intrusive doubly-linked slab LRU cache mapping resolved domain
/// names to their classified IPs and domestic (`is_cn`) status, with atomic
/// JSON persistence helpers.
pub struct EcsDomainCache {
    max_entries: usize,
    index: HashMap<String, usize>,
    nodes: Vec<Option<EcsLruNode>>,
    free_list: Vec<usize>,
    head: Option<usize>, // LRU (oldest)
    tail: Option<usize>, // MRU (newest)
}

impl Default for EcsDomainCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EcsDomainCache {
    fn drop(&mut self) {
        if !self.index.is_empty() {
            SPLIT_ROUTE_ECS_CACHE_ENTRIES.fetch_sub(self.index.len(), Ordering::Relaxed);
        }
    }
}

impl EcsDomainCache {
    /// Create a bounded cache with [`MAX_ECS_CACHE_ENTRIES`] (4096) capacity.
    pub fn new() -> Self {
        Self::with_capacity(MAX_ECS_CACHE_ENTRIES)
    }

    /// Create a bounded cache with custom `max_entries` (`>= 1`).
    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            index: HashMap::new(),
            nodes: Vec::new(),
            free_list: Vec::new(),
            head: None,
            tail: None,
        }
    }

    /// Number of entries currently stored in this cache.
    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether the cache is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Maximum number of entries this cache will hold.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    /// Read-only lookup without mutating LRU order.
    pub fn peek(&self, domain: &str) -> Option<&EcsCacheEntry> {
        let key = canonical_domain(domain);
        let idx = *self.index.get(&key)?;
        self.nodes[idx].as_ref().map(|n| &n.entry)
    }

    /// Lookup `domain` and promote it to most-recently-used in O(1).
    pub fn get(&mut self, domain: &str) -> Option<&EcsCacheEntry> {
        let key = canonical_domain(domain);
        let idx = *self.index.get(&key)?;
        self.move_to_mru(idx);
        self.nodes[idx].as_ref().map(|n| &n.entry)
    }

    /// Insert or update a classified domain entry, evicting the least-recently
    /// used entry when at capacity in O(1).
    pub fn insert(&mut self, domain: impl Into<String>, ips: Vec<IpAddr>, is_cn: bool) {
        let key = canonical_domain(&domain.into());
        if key.is_empty() {
            return;
        }
        let entry = EcsCacheEntry {
            domain: key,
            ips,
            is_cn,
            updated_unix_secs: now_unix_secs(),
        };
        self.insert_entry(entry);
    }

    fn insert_entry(&mut self, entry: EcsCacheEntry) {
        let key = entry.domain.clone();
        if let Some(&idx) = self.index.get(&key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.entry = entry;
            }
            self.move_to_mru(idx);
            return;
        }

        while self.index.len() >= self.max_entries {
            if self.evict_lru() {
                SPLIT_ROUTE_ECS_CACHE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
            } else {
                break;
            }
        }

        let idx = self.alloc_node(EcsLruNode {
            entry,
            prev: None,
            next: None,
        });
        self.index.insert(key, idx);
        self.push_back_mru(idx);
        SPLIT_ROUTE_ECS_CACHE_ENTRIES.fetch_add(1, Ordering::Relaxed);
    }

    /// Remove all entries from the cache.
    pub fn clear(&mut self) {
        let removed = self.index.len();
        self.index.clear();
        self.nodes.clear();
        self.free_list.clear();
        self.head = None;
        self.tail = None;
        if removed > 0 {
            SPLIT_ROUTE_ECS_CACHE_ENTRIES.fetch_sub(removed, Ordering::Relaxed);
        }
    }

    /// Surface host-route direct-bypass prefixes (`/32` for IPv4, `/128` for
    /// IPv6) for all cached domestic (`is_cn == true`) domain IPs.
    pub fn direct_bypass_prefixes(&self) -> Vec<IpNet> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let Some(node) = self.nodes[idx].as_ref() else {
                break;
            };
            if node.entry.is_cn {
                for &ip in &node.entry.ips {
                    let net = match ip {
                        IpAddr::V4(v4) => IpNet::V4(Ipv4Net::from(v4)),
                        IpAddr::V6(v6) => IpNet::V6(Ipv6Net::from(v6)),
                    };
                    if seen.insert(net) {
                        out.push(net);
                    }
                }
            }
            cursor = node.next;
        }
        out
    }

    /// Serialize cache entries in LRU-to-MRU order as a JSON string.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        let mut ordered = Vec::with_capacity(self.index.len());
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let Some(node) = self.nodes[idx].as_ref() else {
                break;
            };
            ordered.push(&node.entry);
            cursor = node.next;
        }
        serde_json::to_string(&ordered)
    }

    /// Deserialize a cache from JSON, enforcing `max_entries` by keeping the
    /// most recent entries if the file contains more than `max_entries`.
    pub fn from_json_str(json: &str, max_entries: usize) -> Result<Self, serde_json::Error> {
        let parsed: Vec<EcsCacheEntry> = serde_json::from_str(json)?;
        let mut cache = Self::with_capacity(max_entries);
        for item in parsed {
            let key = canonical_domain(&item.domain);
            if key.is_empty() {
                continue;
            }
            cache.insert_entry(EcsCacheEntry {
                domain: key,
                ..item
            });
        }
        Ok(cache)
    }

    /// Atomically persist the cache to a JSON file on disk with `0600`
    /// permissions (on Unix) by writing to a unique sibling temp file,
    /// calling `sync_all`, and renaming into place.
    pub fn save_to_file(&self, path: &Path) -> Result<(), EcsCacheIoError> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        let json = self.to_json_string().map_err(EcsCacheIoError::Json)?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ecs-cache");
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());

        let mut last_err = None;
        let mut tmp_file_and_path = None;
        for _ in 0..16 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = parent.join(format!(".{base_name}.tmp.{pid}.{nanos:x}.{seq}"));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            match opts.open(&tmp_path) {
                Ok(file) => {
                    tmp_file_and_path = Some((file, tmp_path));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                }
                Err(e) => return Err(EcsCacheIoError::Io(e)),
            }
        }

        let (mut file, tmp_path) = match tmp_file_and_path {
            Some(pair) => pair,
            None => {
                return Err(EcsCacheIoError::Io(last_err.unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "failed to allocate unique temp file for ECS cache",
                    )
                })));
            }
        };

        let write_result = (|| -> std::io::Result<()> {
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);

        if let Err(err) = write_result {
            let _unused = std::fs::remove_file(&tmp_path);
            return Err(EcsCacheIoError::Io(err));
        }

        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _unused = std::fs::remove_file(&tmp_path);
            return Err(EcsCacheIoError::Io(err));
        }

        Ok(())
    }

    /// Load a bounded cache from a regular JSON file on disk with a strict
    /// [`MAX_ECS_CACHE_FILE_BYTES`] size cap, rejecting symlinks and non-regular files (such as
    /// FIFOs).
    pub fn load_from_file(path: &Path, max_entries: usize) -> Result<Self, EcsCacheIoError> {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(EcsCacheIoError::Io)?
        };
        #[cfg(not(unix))]
        let file = {
            let lmeta = std::fs::symlink_metadata(path).map_err(EcsCacheIoError::Io)?;
            if lmeta.file_type().is_symlink() || !lmeta.is_file() {
                return Err(EcsCacheIoError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "ECS cache path must be a regular non-symlink file",
                )));
            }
            std::fs::File::open(path).map_err(EcsCacheIoError::Io)?
        };
        let meta = file.metadata().map_err(EcsCacheIoError::Io)?;
        if !meta.is_file() {
            return Err(EcsCacheIoError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ECS cache path is not a regular file",
            )));
        }
        if meta.len() > MAX_ECS_CACHE_FILE_BYTES {
            return Err(EcsCacheIoError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("ECS cache file exceeds {MAX_ECS_CACHE_FILE_BYTES} bytes"),
            )));
        }
        let mut buf = Vec::with_capacity(meta.len().min(MAX_ECS_CACHE_FILE_BYTES) as usize);
        file.take(MAX_ECS_CACHE_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(EcsCacheIoError::Io)?;
        if buf.len() as u64 > MAX_ECS_CACHE_FILE_BYTES {
            return Err(EcsCacheIoError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("ECS cache file exceeds {MAX_ECS_CACHE_FILE_BYTES} bytes"),
            )));
        }
        let json = String::from_utf8(buf).map_err(|e| {
            EcsCacheIoError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })?;
        Self::from_json_str(&json, max_entries).map_err(EcsCacheIoError::Json)
    }

    fn alloc_node(&mut self, node: EcsLruNode) -> usize {
        if let Some(idx) = self.free_list.pop() {
            self.nodes[idx] = Some(node);
            idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(node));
            idx
        }
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = match self.nodes[idx].as_mut() {
            Some(node) => (node.prev.take(), node.next.take()),
            None => return,
        };
        if let Some(p) = prev {
            if let Some(p_node) = self.nodes[p].as_mut() {
                p_node.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(n_node) = self.nodes[n].as_mut() {
                n_node.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn push_back_mru(&mut self, idx: usize) {
        let old_tail = self.tail;
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = old_tail;
            node.next = None;
        }
        if let Some(t) = old_tail {
            if let Some(t_node) = self.nodes[t].as_mut() {
                t_node.next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
    }

    fn move_to_mru(&mut self, idx: usize) {
        if self.tail == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_back_mru(idx);
    }

    fn remove_node(&mut self, idx: usize) -> Option<EcsLruNode> {
        self.detach(idx);
        let removed = self.nodes[idx].take();
        if removed.is_some() {
            self.free_list.push(idx);
        }
        removed
    }

    fn evict_lru(&mut self) -> bool {
        let Some(oldest_idx) = self.head else {
            return false;
        };
        if let Some(removed) = self.remove_node(oldest_idx) {
            self.index.remove(&removed.entry.domain);
            true
        } else {
            false
        }
    }
}

/// High-level tunnel-ECS query preparer & CN CIDR response classifier.
pub struct EcsClassifier {
    cn_table: CnCidrTable,
    cache: EcsDomainCache,
    client_prefix: Option<IpNet>,
}

impl EcsClassifier {
    /// Create a new classifier with an explicit [`CnCidrTable`] and optional
    /// domestic ECS client prefix (e.g. `223.5.5.0/24`).
    pub fn new(cn_table: CnCidrTable, client_prefix: Option<IpNet>) -> Self {
        Self {
            cn_table,
            cache: EcsDomainCache::new(),
            client_prefix,
        }
    }

    /// Create a classifier initialized with [`CnCidrTable::default_baseline`].
    pub fn with_default_cn(client_prefix: Option<IpNet>) -> Self {
        Self::new(CnCidrTable::default_baseline(), client_prefix)
    }

    #[inline]
    pub fn client_prefix(&self) -> Option<IpNet> {
        self.client_prefix
    }

    pub fn set_client_prefix(&mut self, prefix: Option<IpNet>) {
        self.client_prefix = prefix;
    }

    #[inline]
    pub fn cn_table(&self) -> &CnCidrTable {
        &self.cn_table
    }

    pub fn set_cn_table(&mut self, table: CnCidrTable) {
        self.cn_table = table;
    }

    #[inline]
    pub fn cache(&self) -> &EcsDomainCache {
        &self.cache
    }

    #[inline]
    pub fn cache_mut(&mut self) -> &mut EcsDomainCache {
        &mut self.cache
    }

    /// If ECS is enabled and the query's domain is not yet cached, return a
    /// copy of `dns_query` with RFC 7871 Option 8 attached. Returns `None` when
    /// ECS is disabled, the domain is already cached, or `dns_query` is
    /// malformed.
    pub fn prepare_query(&self, dns_query: &[u8]) -> Option<Vec<u8>> {
        let prefix = self.client_prefix?;
        let domain = extract_dns_query_name(dns_query)?;
        if self.cache.peek(&domain).is_some() {
            return None;
        }
        inject_edns_ecs(dns_query, prefix)
    }

    /// Classify a DNS response's A/AAAA records against `cn_table`, update the
    /// bounded [`EcsDomainCache`], and return `(domain, ips, all_cn)`.
    pub fn classify_response(
        &mut self,
        dns_query: &[u8],
        dns_resp: &[u8],
    ) -> Option<(String, Vec<IpAddr>, bool)> {
        let domain = extract_dns_query_name(dns_query)
            .or_else(|| extract_dns_query_name(dns_resp))?;
        let ips = extract_dns_answer_ips(dns_resp);
        if ips.is_empty() {
            return None;
        }
        let all_cn = ips.iter().all(|ip| self.cn_table.is_cn(*ip));
        self.cache.insert(domain.clone(), ips.clone(), all_cn);
        Some((domain, ips, all_cn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_simple_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut buf = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        for label in name.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // IN
        buf
    }

    #[test]
    fn inject_edns_ecs_builds_valid_rfc7871_opt_for_v4_and_v6_and_rejects_malformed() {
        let q = build_simple_query("www.example.com", 1);

        // IPv4 /24 ECS injection on query without OPT.
        let v4_prefix: IpNet = "223.5.5.5/24".parse().unwrap();
        let with_v4 = inject_edns_ecs(&q, v4_prefix).expect("v4 ecs inject");
        assert_eq!(u16::from_be_bytes([with_v4[10], with_v4[11]]), 1);
        let opt = &with_v4[q.len()..];
        assert_eq!(opt[0], 0); // root name
        assert_eq!(u16::from_be_bytes([opt[1], opt[2]]), DNS_OPT_TYPE);
        let rdlen = u16::from_be_bytes([opt[9], opt[10]]) as usize;
        assert_eq!(rdlen, 11); // 4 opt hdr + 4 ecs hdr + 3 addr bytes
        assert_eq!(u16::from_be_bytes([opt[11], opt[12]]), EDNS_OPTION_ECS);
        assert_eq!(u16::from_be_bytes([opt[13], opt[14]]), 7);
        assert_eq!(u16::from_be_bytes([opt[15], opt[16]]), 1); // IPv4 family
        assert_eq!(opt[17], 24); // source prefix len
        assert_eq!(opt[18], 0); // scope prefix len
        assert_eq!(&opt[19..22], &[223, 5, 5]);

        // Re-injecting when Option 8 already exists must NOT duplicate Option 8.
        let re_injected = inject_edns_ecs(&with_v4, v4_prefix).expect("no-dup ecs");
        assert_eq!(re_injected, with_v4);

        // Existing OPT with a non-ECS option (e.g. DNS Cookie code 10) preserves it and appends Option 8.
        let mut q_with_cookie = q.clone();
        q_with_cookie[10..12].copy_from_slice(&1u16.to_be_bytes());
        // OPT RR: root(1) + type=41(2) + udp=1232(2) + ttl=0(4) + rdlen=12(2) + opt10(4+8)
        q_with_cookie.extend_from_slice(&[
            0x00, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 12, 0x00, 10, 0x00, 8, 1, 2, 3, 4, 5, 6, 7,
            8,
        ]);
        let with_cookie_and_ecs =
            inject_edns_ecs(&q_with_cookie, v4_prefix).expect("append after cookie");
        assert_eq!(
            u16::from_be_bytes([with_cookie_and_ecs[10], with_cookie_and_ecs[11]]),
            1
        );
        let opt_c = &with_cookie_and_ecs[q.len()..];
        assert_eq!(u16::from_be_bytes([opt_c[9], opt_c[10]]), 23); // 12 + 11
        assert_eq!(u16::from_be_bytes([opt_c[11], opt_c[12]]), 10); // cookie preserved
        assert_eq!(u16::from_be_bytes([opt_c[23], opt_c[24]]), EDNS_OPTION_ECS);

        // IPv6 /56 ECS injection on query with existing empty OPT record.
        let mut q_with_opt = q.clone();
        q_with_opt[10..12].copy_from_slice(&1u16.to_be_bytes());
        q_with_opt.extend_from_slice(&[0x00, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        let v6_prefix: IpNet = "2400:3200:baba::1/56".parse().unwrap();
        let with_v6 = inject_edns_ecs(&q_with_opt, v6_prefix).expect("v6 ecs inject");
        assert_eq!(u16::from_be_bytes([with_v6[10], with_v6[11]]), 1); // ARCOUNT unchanged
        let opt6 = &with_v6[q.len()..];
        let rdlen6 = u16::from_be_bytes([opt6[9], opt6[10]]) as usize;
        assert_eq!(rdlen6, 15); // 4 opt hdr + 4 ecs hdr + 7 addr bytes
        assert_eq!(u16::from_be_bytes([opt6[15], opt6[16]]), 2); // IPv6 family
        assert_eq!(opt6[17], 56);
        assert_eq!(opt6[18], 0);

        // Reject malformed/truncated queries, non-root OPT, truncated OPT option, and ARCOUNT == u16::MAX.
        assert!(inject_edns_ecs(&[], v4_prefix).is_none());
        assert!(inject_edns_ecs(&[0u8; 11], v4_prefix).is_none());
        assert!(inject_edns_ecs(&q[..q.len() - 2], v4_prefix).is_none());
        let mut max_ar = q.clone();
        max_ar[10..12].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(inject_edns_ecs(&max_ar, v4_prefix).is_none());

        let mut bad_opt = q.clone();
        bad_opt[10..12].copy_from_slice(&1u16.to_be_bytes());
        bad_opt.extend_from_slice(&[0x00, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0xFF, 0xFF]);
        assert!(inject_edns_ecs(&bad_opt, v4_prefix).is_none());
    }

    #[test]
    fn extract_dns_answer_ips_handles_compression_and_breaks_pointer_loops_safely() {
        // Valid response with compressed name pointer (0xC0 0x0C) for A + AAAA answers.
        let mut resp = build_simple_query("Example.CN", 1);
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, NOERROR
        resp[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        // Answer 1: pointer to offset 12, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, IP=223.5.5.5
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 223, 5, 5, 5,
        ]);
        // Answer 2: pointer to offset 12, TYPE=AAAA, CLASS=IN, TTL=60, RDLEN=16
        let v6: Ipv6Addr = "2400:3200::1".parse().unwrap();
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10,
        ]);
        resp.extend_from_slice(&v6.octets());

        assert_eq!(
            extract_dns_query_name(&resp).as_deref(),
            Some("example.cn")
        );
        let ips = extract_dns_answer_ips(&resp);
        assert_eq!(
            ips,
            vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), IpAddr::V6(v6)]
        );

        // Self-looping compression pointer in answer name must NOT panic or hang.
        let mut loop_resp = build_simple_query("loop.test", 1);
        loop_resp[2] = 0x81;
        loop_resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        let ptr_off = loop_resp.len() as u16;
        let ptr = 0xC000 | ptr_off;
        loop_resp.extend_from_slice(&ptr.to_be_bytes());
        loop_resp.extend_from_slice(&[
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4,
        ]);
        assert!(extract_dns_answer_ips(&loop_resp).is_empty());

        // Forward pointer loop (offset A -> offset B -> offset A) must fail safely.
        let mut fwd_loop = build_simple_query("fwd.test", 1);
        fwd_loop[2] = 0x81;
        fwd_loop[6..8].copy_from_slice(&1u16.to_be_bytes());
        let off_a = fwd_loop.len() as u16;
        let off_b = off_a + 2;
        fwd_loop.extend_from_slice(&(0xC000 | off_b).to_be_bytes());
        fwd_loop.extend_from_slice(&(0xC000 | off_a).to_be_bytes());
        assert!(extract_dns_answer_ips(&fwd_loop).is_empty());

        // Truncated RDATA and mismatched A/AAAA RDLEN must fail safely.
        let mut trunc_resp = build_simple_query("trunc.test", 1);
        trunc_resp[2] = 0x81;
        trunc_resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        trunc_resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2,
        ]);
        assert!(extract_dns_answer_ips(&trunc_resp).is_empty());

        let mut bad_rdlen = build_simple_query("badlen.test", 1);
        bad_rdlen[2] = 0x81;
        bad_rdlen[6..8].copy_from_slice(&1u16.to_be_bytes());
        bad_rdlen.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x03, 1, 2, 3,
        ]);
        assert!(extract_dns_answer_ips(&bad_rdlen).is_empty());
    }

    #[test]
    fn ecs_classifier_and_cache_lru_and_direct_bypass_prefixes() {
        let mut classifier =
            EcsClassifier::with_default_cn(Some("223.5.5.0/24".parse().unwrap()));
        let q = build_simple_query("www.example.cn", 1);
        // Uncached domain gets ECS Option 8 injected.
        let ecs_q = classifier.prepare_query(&q).expect("ecs injected");
        assert!(ecs_q.len() > q.len());

        // Classify a domestic A response.
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 223, 5, 5, 5,
        ]);
        let (domain, ips, is_cn) = classifier
            .classify_response(&q, &resp)
            .expect("classified response");
        assert_eq!(domain, "www.example.cn");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]);
        assert!(is_cn);

        // Now domain is cached: prepare_query returns None (no redundant ECS work).
        assert!(classifier.prepare_query(&q).is_none());

        // Direct bypass prefixes contain the domestic /32.
        let prefixes = classifier.cache().direct_bypass_prefixes();
        assert_eq!(prefixes, vec!["223.5.5.5/32".parse::<IpNet>().unwrap()]);
        assert!(split_route_ecs_cache_entries() >= 1);
    }

    #[test]
    fn extract_dns_answer_ips_follows_cname_and_rejects_injected_unrelated_rrs() {
        let mut resp = build_simple_query("api.openai.com", 1);
        resp[2] = 0x81;
        // 3 answers: CNAME api.openai.com -> edge.cdn.net, A edge.cdn.net -> 104.18.7.192,
        // and injected unrelated A evil.example -> 1.2.3.4.
        resp[6..8].copy_from_slice(&3u16.to_be_bytes());

        // RR1: api.openai.com (pointer to 0x0C) CNAME edge.cdn.net
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60]);
        let cname_rdata: &[u8] = &[4, b'e', b'd', b'g', b'e', 3, b'c', b'd', b'n', 3, b'n', b'e', b't', 0];
        resp.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        let cname_off = resp.len() as u16;
        resp.extend_from_slice(cname_rdata);

        // RR2: edge.cdn.net (pointer to cname_off) A 104.18.7.192
        resp.extend_from_slice(&(0xC000 | cname_off).to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 104, 18, 7, 192]);

        // RR3: unrelated evil.example A 1.2.3.4 (must be ignored!)
        resp.extend_from_slice(&[4, b'e', b'v', b'i', b'l', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0]);
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4]);

        let ips = extract_dns_answer_ips(&resp);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192))]);
    }

    #[test]
    fn ecs_cache_save_to_file_is_atomic_0600_and_rejects_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "keelscale-ecs-cache-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();

        let cache_path = dir.join("ecs-cache.json");
        let mut cache = EcsDomainCache::with_capacity(3);
        cache.insert(
            "a.example.cn",
            vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            true,
        );
        cache.insert(
            "b.example.com",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            false,
        );
        cache.insert(
            "c.example.cn",
            vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))],
            true,
        );
        // Touch a.example.cn so b.example.com becomes LRU, then insert d -> evicts b.
        assert!(cache.get("a.example.cn").is_some());
        cache.insert(
            "d.example.com",
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            false,
        );
        assert!(cache.peek("b.example.com").is_none());
        assert_eq!(cache.len(), 3);

        cache.save_to_file(&cache_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "saved ECS cache file must have 0600 mode");
        }

        // No leftover temp files in parent directory.
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["ecs-cache.json".to_string()]);

        // Reload preserves entries and LRU order.
        let loaded = EcsDomainCache::load_from_file(&cache_path, 3).unwrap();
        assert_eq!(loaded.len(), 3);
        assert!(loaded.peek("a.example.cn").is_some());
        assert!(loaded.peek("c.example.cn").is_some());
        assert!(loaded.peek("d.example.com").is_some());
        assert!(loaded.peek("b.example.com").is_none());

        // Symlink must be rejected on load_from_file.
        #[cfg(unix)]
        {
            let link_path = dir.join("ecs-cache-link.json");
            std::os::unix::fs::symlink(&cache_path, &link_path).unwrap();
            let err = EcsDomainCache::load_from_file(&link_path, 3);
            assert!(matches!(err, Err(EcsCacheIoError::Io(_))));
        }

        drop(std::fs::remove_dir_all(&dir));
    }
}
