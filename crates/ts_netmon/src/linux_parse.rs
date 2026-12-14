//! Pure-Rust Linux `NETLINK_ROUTE` frame parser and stateful noise filter.
//!
//! Compiled unconditionally on all platforms (`#![forbid(unsafe_code)]`) so macOS and Linux builds
//! alike exercise the exact frame decoding, RA lifetime-refresh suppression, `ip route replace` /
//! ECMP multipath / nexthop-ID / `RTA_VIA` failover/failback tracking, SADR / multi-RA handling,
//! and self/bridge exclusion logic via unit tests.

#![forbid(unsafe_code)]
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub(crate) const AF_UNSPEC: u8 = 0;
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;

pub(crate) const NLMSG_HDRLEN: usize = 16;
pub(crate) const NLMSG_NOOP: u16 = 1;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;

pub(crate) const NLM_F_REQUEST: u16 = 0x0001;
pub(crate) const NLM_F_DUMP_INTR: u16 = 0x0010;
pub(crate) const NLM_F_ROOT: u16 = 0x0100;
pub(crate) const NLM_F_REPLACE: u16 = 0x0100;
pub(crate) const NLM_F_MATCH: u16 = 0x0200;
pub(crate) const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

pub(crate) const RTM_NEWLINK: u16 = 16;
pub(crate) const RTM_DELLINK: u16 = 17;
pub(crate) const RTM_GETLINK: u16 = 18;
pub(crate) const RTM_NEWADDR: u16 = 20;
pub(crate) const RTM_DELADDR: u16 = 21;
pub(crate) const RTM_GETADDR: u16 = 22;
pub(crate) const RTM_NEWROUTE: u16 = 24;
pub(crate) const RTM_DELROUTE: u16 = 25;
pub(crate) const RTM_GETROUTE: u16 = 26;

pub(crate) const IFINFOMSG_HDRLEN: usize = 16;
pub(crate) const IFADDRMSG_HDRLEN: usize = 8;
pub(crate) const RTMSG_HDRLEN: usize = 12;
pub(crate) const RTNH_HDRLEN: usize = 8;
pub(crate) const NLA_HDRLEN: usize = 4;
pub(crate) const NLA_TYPE_MASK: u16 = 0x3FFF;

pub(crate) const IFLA_IFNAME: u16 = 3;

pub(crate) const IFA_ADDRESS: u16 = 1;
pub(crate) const IFA_LOCAL: u16 = 2;
pub(crate) const IFA_LABEL: u16 = 3;

pub(crate) const RTA_SRC: u16 = 2;
pub(crate) const RTA_OIF: u16 = 4;
pub(crate) const RTA_GATEWAY: u16 = 5;
pub(crate) const RTA_PRIORITY: u16 = 6;
pub(crate) const RTA_MULTIPATH: u16 = 9;
pub(crate) const RTA_TABLE: u16 = 15;
pub(crate) const RTA_VIA: u16 = 18;
pub(crate) const RTA_NH_ID: u16 = 30;

pub(crate) const IFF_UP: u32 = 0x1;
pub(crate) const IFF_LOOPBACK: u32 = 0x8;
pub(crate) const IFF_RUNNING: u32 = 0x40;
pub(crate) const IFF_LOWER_UP: u32 = 0x10000;
const LINK_STATE_MASK: u32 = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;

pub(crate) const RT_SCOPE_LINK: u8 = 253;
pub(crate) const RT_TABLE_DEFAULT: u32 = 253;
pub(crate) const RT_TABLE_MAIN: u32 = 254;
pub(crate) const RTN_UNICAST: u8 = 1;
pub(crate) const RTM_F_CLONED: u32 = 0x0200;

const MAX_IGNORED_IFACES: usize = 65_536;
const MAX_RECENT_DELETED_IGNORED: usize = 64;
const MAX_TRACKED_IFACES: usize = 512;
const MAX_ADDRS_PER_IFACE: usize = 64;
const MAX_DEFAULT_ROUTE_SLOTS: usize = 128;
const MAX_TARGETS_PER_SLOT: usize = 16;
const MAX_MULTIPATH_HOPS: usize = 16;

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct DefaultRouteSlot {
    family: u8,
    table: u32,
    src_len: u8,
    src: Option<IpAddr>,
    tos: u8,
    priority: u32,
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MultipathHop {
    oif: Option<u32>,
    flags: u8,
    hops: u8,
    gateway: Option<IpAddr>,
    via: Option<IpAddr>,
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DefaultRouteTarget {
    oif: Option<u32>,
    gateway: Option<IpAddr>,
    via: Option<IpAddr>,
    nh_id: Option<u32>,
    multipath: Vec<MultipathHop>,
}

/// Decoded netlink message header + slice payload.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) struct NlFrame<'a> {
    pub(crate) msg_type: u16,
    pub(crate) flags: u16,
    pub(crate) seq: u32,
    pub(crate) payload: &'a [u8],
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn read_u16_ne(b: &[u8]) -> u16 {
    u16::from_ne_bytes([b[0], b[1]])
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn read_u32_ne(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn read_i32_ne(b: &[u8]) -> i32 {
    i32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn checked_align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

/// Iterate valid Netlink messages within a packet buffer safely (bounds-checked, no alloc).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn parse_nlmsgs(buf: &[u8]) -> Vec<NlFrame<'_>> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let hdr = &buf[offset..offset + NLMSG_HDRLEN];
        let msg_len = read_u32_ne(&hdr[0..4]) as usize;
        if msg_len < NLMSG_HDRLEN
            || offset
                .checked_add(msg_len)
                .is_none_or(|end| end > buf.len())
        {
            break;
        }
        frames.push(NlFrame {
            msg_type: read_u16_ne(&hdr[4..6]),
            flags: read_u16_ne(&hdr[6..8]),
            seq: read_u32_ne(&hdr[8..12]),
            payload: &buf[offset + NLMSG_HDRLEN..offset + msg_len],
        });
        let Some(aligned) = checked_align4(msg_len) else {
            break;
        };
        let Some(next) = offset.checked_add(aligned) else {
            break;
        };
        offset = next;
    }
    frames
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_nlas(mut slice: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while slice.len() >= NLA_HDRLEN {
        let nla_len = read_u16_ne(&slice[0..2]) as usize;
        let nla_type = read_u16_ne(&slice[2..4]) & NLA_TYPE_MASK;
        if nla_len < NLA_HDRLEN || nla_len > slice.len() {
            break;
        }
        out.push((nla_type, &slice[NLA_HDRLEN..nla_len]));
        let Some(step) = checked_align4(nla_len) else {
            break;
        };
        if step >= slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    out
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_ip(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    match (family, bytes.len()) {
        (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        (AF_INET6, 16) => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_rtvia(bytes: &[u8]) -> Option<IpAddr> {
    if bytes.len() < 2 {
        return None;
    }
    let family = read_u16_ne(&bytes[0..2]);
    let addr = &bytes[2..];
    match family {
        f if f == u16::from(AF_INET) => parse_ip(AF_INET, addr),
        f if f == u16::from(AF_INET6) => parse_ip(AF_INET6, addr),
        _ => None,
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_multipath(family: u8, mut slice: &[u8]) -> Vec<MultipathHop> {
    let mut out = Vec::new();
    while slice.len() >= RTNH_HDRLEN && out.len() < MAX_MULTIPATH_HOPS {
        let rtnh_len = read_u16_ne(&slice[0..2]) as usize;
        if rtnh_len < RTNH_HDRLEN || rtnh_len > slice.len() {
            break;
        }
        let flags = slice[2];
        let hops = slice[3];
        let raw_ifindex = read_i32_ne(&slice[4..8]);
        let oif = (raw_ifindex > 0).then_some(raw_ifindex as u32);
        let mut gateway = None;
        let mut via = None;
        for (t, v) in parse_nlas(&slice[RTNH_HDRLEN..rtnh_len]) {
            match t {
                RTA_GATEWAY => gateway = parse_ip(family, v),
                RTA_VIA => via = parse_rtvia(v),
                _ => {}
            }
        }
        out.push(MultipathHop {
            oif,
            flags,
            hops,
            gateway,
            via,
        });
        let Some(step) = checked_align4(rtnh_len) else {
            break;
        };
        if step >= slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    out
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn is_docker_bridge(name: &str) -> bool {
    matches!(
        name.strip_prefix("br-"),
        Some(id) if id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit())
    )
}

/// Whether `name` is an internal TUN, loopback, or container virtual interface whose link/address
/// churn must NEVER trigger `NetmonSupervisor` socket rebinds. Preserves OpenWrt's `br-lan` and
/// WAN interfaces such as `pppoe-wan`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn is_ignored_ifname(name: &str, configured_ignore: Option<&str>) -> bool {
    configured_ignore.is_some_and(|ig| ig == name)
        || name == "lo"
        || name.starts_with("keel")
        || name.starts_with("tailscale")
        || name.starts_with("utun")
        || name.starts_with("zt")
        || name == "wt0"
        || name.starts_with("docker")
        || is_docker_bridge(name)
        || name.starts_with("veth")
        || name.starts_with("virbr")
        || name.starts_with("cni")
        || name.starts_with("podman")
        || name.starts_with("flannel")
        || name.starts_with("cali")
        || name.starts_with("cilium")
        || name.starts_with("lxcbr")
}

/// Stateful filter over Linux `NETLINK_ROUTE` events that deduplicates periodic IPv6 RA / interface
/// stat noise and suppresses self-induced `keel*` / `table 5280` feedback loops.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) struct NetlinkStateFilter {
    ignore_if_name: Option<String>,
    ignored_ifindices: BTreeSet<u32>,
    recently_deleted_ignored: VecDeque<u32>,
    link_up_mask: HashMap<u32, u32>,
    iface_addrs: HashMap<u32, BTreeSet<IpAddr>>,
    default_routes: HashMap<DefaultRouteSlot, BTreeSet<DefaultRouteTarget>>,
    addrs_seeded: bool,
    v4_routes_seeded: bool,
    v6_routes_seeded: bool,
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
impl NetlinkStateFilter {
    pub(crate) fn new(ignore_if_name: Option<String>) -> Self {
        Self {
            ignore_if_name,
            ignored_ifindices: BTreeSet::new(),
            recently_deleted_ignored: VecDeque::new(),
            link_up_mask: HashMap::new(),
            iface_addrs: HashMap::new(),
            default_routes: HashMap::new(),
            addrs_seeded: false,
            v4_routes_seeded: false,
            v6_routes_seeded: false,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.ignored_ifindices.clear();
        self.recently_deleted_ignored.clear();
        self.link_up_mask.clear();
        self.iface_addrs.clear();
        self.default_routes.clear();
        self.addrs_seeded = false;
        self.v4_routes_seeded = false;
        self.v6_routes_seeded = false;
    }

    pub(crate) fn mark_addrs_seeded(&mut self) {
        self.addrs_seeded = true;
    }

    pub(crate) fn mark_v4_routes_seeded(&mut self) {
        self.v4_routes_seeded = true;
    }

    pub(crate) fn mark_v6_routes_seeded(&mut self) {
        self.v6_routes_seeded = true;
    }

    fn is_ignored_idx(&self, idx: u32) -> bool {
        idx == 0
            || self.ignored_ifindices.contains(&idx)
            || self.recently_deleted_ignored.contains(&idx)
    }

    fn record_ignored_idx(&mut self, idx: u32) {
        if idx != 0 && self.ignored_ifindices.len() < MAX_IGNORED_IFACES {
            self.ignored_ifindices.insert(idx);
        }
        self.recently_deleted_ignored.retain(|&x| x != idx);
        self.purge_iface(idx);
    }

    fn push_recent_deleted_ignored(&mut self, idx: u32) {
        if idx == 0 {
            return;
        }
        self.recently_deleted_ignored.retain(|&x| x != idx);
        if self.recently_deleted_ignored.len() >= MAX_RECENT_DELETED_IGNORED {
            self.recently_deleted_ignored.pop_front();
        }
        self.recently_deleted_ignored.push_back(idx);
    }

    fn target_only_on_iface(target: &DefaultRouteTarget, idx: u32) -> bool {
        if target.oif == Some(idx) {
            return true;
        }
        !target.multipath.is_empty() && target.multipath.iter().all(|hop| hop.oif == Some(idx))
    }

    fn purge_iface(&mut self, idx: u32) {
        self.link_up_mask.remove(&idx);
        self.iface_addrs.remove(&idx);
        self.default_routes.retain(|_, targets| {
            targets.retain(|t| !Self::target_only_on_iface(t, idx));
            !targets.is_empty()
        });
    }

    /// Process a single decoded Netlink frame; returns `true` only if `emit_events` is `true` and
    /// a real non-ignored link, address, or default-route state transition occurred.
    pub(crate) fn ingest_frame(
        &mut self,
        msg_type: u16,
        flags: u16,
        payload: &[u8],
        emit_events: bool,
    ) -> bool {
        match msg_type {
            RTM_NEWLINK => self.handle_newlink(payload, emit_events),
            RTM_DELLINK => self.handle_dellink(payload, emit_events),
            RTM_NEWADDR => self.handle_addr(payload, true, emit_events),
            RTM_DELADDR => self.handle_addr(payload, false, emit_events),
            RTM_NEWROUTE => self.handle_route(flags, payload, true, emit_events),
            RTM_DELROUTE => self.handle_route(flags, payload, false, emit_events),
            _ => false,
        }
    }

    /// Parse all Netlink frames inside `packet` and return whether any caused a real state change.
    pub(crate) fn ingest_packet(&mut self, packet: &[u8], emit_events: bool) -> bool {
        let mut changed = false;
        for frame in parse_nlmsgs(packet) {
            if self.ingest_frame(frame.msg_type, frame.flags, frame.payload, emit_events) {
                changed = true;
            }
        }
        changed
    }

    fn handle_newlink(&mut self, payload: &[u8], emit_events: bool) -> bool {
        if payload.len() < IFINFOMSG_HDRLEN {
            return false;
        }
        let ifi_index = read_i32_ne(&payload[4..8]);
        let ifi_flags = read_u32_ne(&payload[8..12]);
        if ifi_index <= 0 {
            return false;
        }
        let idx = ifi_index as u32;

        // Evaluate `IFLA_IFNAME` BEFORE capacity checks so >512 `veth*` links cannot starve
        // ignore-tracking for `keel*` / `tailscale*`, and renames (`veth*` -> `eth1`) take effect.
        let nla_name = parse_nlas(&payload[IFINFOMSG_HDRLEN..])
            .into_iter()
            .find(|(t, _)| *t == IFLA_IFNAME)
            .map(|(_, v)| parse_cstr(v));

        let is_loopback = (ifi_flags & IFF_LOOPBACK) != 0;
        let name_ignored = nla_name
            .as_deref()
            .is_some_and(|n| is_ignored_ifname(n, self.ignore_if_name.as_deref()));

        if is_loopback || name_ignored {
            self.record_ignored_idx(idx);
            return false;
        }
        if nla_name.is_some() {
            self.ignored_ifindices.remove(&idx);
            self.recently_deleted_ignored.retain(|&x| x != idx);
        } else if self.is_ignored_idx(idx) {
            self.purge_iface(idx);
            return false;
        }

        let mask = ifi_flags & LINK_STATE_MASK;
        let changed = match self.link_up_mask.get(&idx).copied() {
            Some(prev) => prev != mask,
            None => mask != 0,
        };
        if self.link_up_mask.contains_key(&idx) || self.link_up_mask.len() < MAX_TRACKED_IFACES {
            self.link_up_mask.insert(idx, mask);
        }
        emit_events && changed
    }

    fn handle_dellink(&mut self, payload: &[u8], emit_events: bool) -> bool {
        if payload.len() < IFINFOMSG_HDRLEN {
            return false;
        }
        let ifi_index = read_i32_ne(&payload[4..8]);
        let ifi_flags = read_u32_ne(&payload[8..12]);
        if ifi_index <= 0 {
            return false;
        }
        let idx = ifi_index as u32;
        let nla_name = parse_nlas(&payload[IFINFOMSG_HDRLEN..])
            .into_iter()
            .find(|(t, _)| *t == IFLA_IFNAME)
            .map(|(_, v)| parse_cstr(v));

        let was_ignored = (ifi_flags & IFF_LOOPBACK) != 0
            || self.is_ignored_idx(idx)
            || nla_name
                .as_deref()
                .is_some_and(|n| is_ignored_ifname(n, self.ignore_if_name.as_deref()));

        self.ignored_ifindices.remove(&idx);
        if was_ignored {
            self.push_recent_deleted_ignored(idx);
        } else {
            self.recently_deleted_ignored.retain(|&x| x != idx);
        }
        self.purge_iface(idx);
        emit_events && !was_ignored
    }

    fn handle_addr(&mut self, payload: &[u8], add: bool, emit_events: bool) -> bool {
        if payload.len() < IFADDRMSG_HDRLEN {
            return false;
        }
        let family = payload[0];
        let scope = payload[3];
        let ifa_index = read_u32_ne(&payload[4..8]);
        if scope >= RT_SCOPE_LINK || !matches!(family, AF_INET | AF_INET6) {
            return false;
        }

        let mut local_ip = None;
        let mut addr_ip = None;
        let mut label = None;
        for (t, v) in parse_nlas(&payload[IFADDRMSG_HDRLEN..]) {
            match t {
                IFA_LOCAL => local_ip = parse_ip(family, v),
                IFA_ADDRESS => addr_ip = parse_ip(family, v),
                IFA_LABEL => label = Some(parse_cstr(v)),
                _ => {}
            }
        }
        if let Some(label_name) = label {
            let base = label_name.split(':').next().unwrap_or(&label_name);
            if is_ignored_ifname(base, self.ignore_if_name.as_deref()) {
                self.record_ignored_idx(ifa_index);
                return false;
            }
        }
        if self.is_ignored_idx(ifa_index) {
            return false;
        }

        let Some(ip) = local_ip.or(addr_ip) else {
            return false;
        };
        let ip = ip.to_canonical();
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        match ip {
            IpAddr::V4(v4) if v4.is_link_local() || v4.is_broadcast() => return false,
            IpAddr::V6(v6) if v6.is_unicast_link_local() => return false,
            _ => {}
        }

        if add {
            if !self.iface_addrs.contains_key(&ifa_index)
                && self.iface_addrs.len() >= MAX_TRACKED_IFACES
            {
                return emit_events;
            }
            let set = self.iface_addrs.entry(ifa_index).or_default();
            if set.contains(&ip) {
                return false;
            }
            if set.len() < MAX_ADDRS_PER_IFACE {
                set.insert(ip);
            }
            emit_events
        } else {
            let was_present = self
                .iface_addrs
                .get_mut(&ifa_index)
                .is_some_and(|set| set.remove(&ip));
            if self
                .iface_addrs
                .get(&ifa_index)
                .is_some_and(BTreeSet::is_empty)
            {
                self.iface_addrs.remove(&ifa_index);
            }
            emit_events && (was_present || !self.addrs_seeded)
        }
    }

    fn handle_route(&mut self, flags: u16, payload: &[u8], add: bool, emit_events: bool) -> bool {
        if payload.len() < RTMSG_HDRLEN {
            return false;
        }
        let family = payload[0];
        let dst_len = payload[1];
        let src_len = payload[2];
        let tos = payload[3];
        let rtm_table = u32::from(payload[4]);
        let rtm_type = payload[7];
        let rtm_flags = read_u32_ne(&payload[8..12]);

        // Only default routes (`dst_len == 0`) in host routing tables `main` (254) / `default` (253).
        // `table 5280` (keelscale), `table 52` (tailscale), and `local` (255) are always ignored.
        if !matches!(family, AF_INET | AF_INET6)
            || dst_len != 0
            || rtm_type != RTN_UNICAST
            || (rtm_flags & RTM_F_CLONED) != 0
        {
            return false;
        }

        let mut table = rtm_table;
        let mut oif = None;
        let mut gateway = None;
        let mut via = None;
        let mut src = None;
        let mut priority = 0u32;
        let mut nh_id = None;
        let mut multipath = Vec::new();
        for (t, v) in parse_nlas(&payload[RTMSG_HDRLEN..]) {
            match t {
                RTA_TABLE if v.len() == 4 => table = read_u32_ne(v),
                RTA_OIF if v.len() == 4 => oif = Some(read_u32_ne(v)),
                RTA_GATEWAY => gateway = parse_ip(family, v),
                RTA_VIA => via = parse_rtvia(v),
                RTA_SRC => src = parse_ip(family, v),
                RTA_PRIORITY if v.len() == 4 => priority = read_u32_ne(v),
                RTA_NH_ID if v.len() == 4 => nh_id = Some(read_u32_ne(v)),
                RTA_MULTIPATH => multipath = parse_multipath(family, v),
                _ => {}
            }
        }
        if !matches!(table, RT_TABLE_MAIN | RT_TABLE_DEFAULT) {
            return false;
        }
        let all_multipath_ignored = !multipath.is_empty()
            && multipath
                .iter()
                .all(|hop| hop.oif.is_some_and(|idx| self.is_ignored_idx(idx)));
        if oif.is_some_and(|idx| self.is_ignored_idx(idx)) || all_multipath_ignored {
            return false;
        }

        let slot = DefaultRouteSlot {
            family,
            table,
            src_len,
            src,
            tos,
            priority,
        };
        let target = DefaultRouteTarget {
            oif,
            gateway,
            via,
            nh_id,
            multipath,
        };
        if add {
            if let Some(existing) = self.default_routes.get(&slot)
                && existing.contains(&target)
            {
                return false;
            }
            if !self.default_routes.contains_key(&slot)
                && self.default_routes.len() >= MAX_DEFAULT_ROUTE_SLOTS
            {
                return emit_events;
            }
            if (flags & NLM_F_REPLACE) != 0 {
                let targets = self.default_routes.entry(slot).or_default();
                if family == AF_INET6
                    && targets.len() > 1
                    && let Some(new_oif) = target.oif
                    && targets.iter().any(|t| t.oif == Some(new_oif))
                {
                    targets.retain(|t| t.oif != Some(new_oif));
                    if targets.len() < MAX_TARGETS_PER_SLOT {
                        targets.insert(target);
                    }
                } else {
                    targets.clear();
                    targets.insert(target);
                }
                return emit_events;
            }
            let targets = self.default_routes.entry(slot).or_default();
            if targets.len() < MAX_TARGETS_PER_SLOT {
                targets.insert(target);
            }
            emit_events
        } else {
            let was_present = if let Some(targets) = self.default_routes.get_mut(&slot) {
                let removed = targets.remove(&target);
                if targets.is_empty() {
                    self.default_routes.remove(&slot);
                }
                removed
            } else {
                false
            };
            let seeded = match family {
                AF_INET => self.v4_routes_seeded,
                AF_INET6 => self.v6_routes_seeded,
                _ => false,
            };
            emit_events && (was_present || !seeded)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nla(buf: &mut Vec<u8>, nla_type: u16, value: &[u8]) {
        let total = NLA_HDRLEN + value.len();
        buf.extend_from_slice(&(total as u16).to_ne_bytes());
        buf.extend_from_slice(&nla_type.to_ne_bytes());
        buf.extend_from_slice(value);
        let pad = checked_align4(value.len()).unwrap() - value.len();
        buf.resize(buf.len() + pad, 0);
    }

    fn build_nlmsg(msg_type: u16, nlmsg_flags: u16, body: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(NLMSG_HDRLEN + body.len());
        let total = (NLMSG_HDRLEN + body.len()) as u32;
        buf.extend_from_slice(&total.to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
        buf.extend_from_slice(&1u32.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(body);
        buf
    }

    fn mk_link(msg_type: u16, idx: i32, flags: u32, name: &str) -> Vec<u8> {
        let mut body = vec![0u8; IFINFOMSG_HDRLEN];
        body[4..8].copy_from_slice(&idx.to_ne_bytes());
        body[8..12].copy_from_slice(&flags.to_ne_bytes());
        let mut cstr = name.as_bytes().to_vec();
        cstr.push(0);
        push_nla(&mut body, IFLA_IFNAME, &cstr);
        build_nlmsg(msg_type, 0, &body)
    }

    fn mk_addr(
        msg_type: u16,
        family: u8,
        prefixlen: u8,
        scope: u8,
        idx: u32,
        local: Option<&[u8]>,
        addr: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![family, prefixlen, 0, scope];
        body.extend_from_slice(&idx.to_ne_bytes());
        if let Some(l) = local {
            push_nla(&mut body, IFA_LOCAL, l);
        }
        push_nla(&mut body, IFA_ADDRESS, addr);
        build_nlmsg(msg_type, 0, &body)
    }

    fn mk_addr_labeled(
        msg_type: u16,
        family: u8,
        prefixlen: u8,
        scope: u8,
        idx: u32,
        local: Option<&[u8]>,
        addr: &[u8],
        label: &str,
    ) -> Vec<u8> {
        let mut body = vec![family, prefixlen, 0, scope];
        body.extend_from_slice(&idx.to_ne_bytes());
        if let Some(l) = local {
            push_nla(&mut body, IFA_LOCAL, l);
        }
        push_nla(&mut body, IFA_ADDRESS, addr);
        let mut cstr = label.as_bytes().to_vec();
        cstr.push(0);
        push_nla(&mut body, IFA_LABEL, &cstr);
        build_nlmsg(msg_type, 0, &body)
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_route(
        msg_type: u16,
        nlmsg_flags: u16,
        family: u8,
        dst_len: u8,
        src_len: u8,
        table: u32,
        rtm_type: u8,
        flags: u32,
        oif: Option<u32>,
        gw: Option<&[u8]>,
        priority: Option<u32>,
    ) -> Vec<u8> {
        mk_route_ext(
            msg_type,
            nlmsg_flags,
            family,
            dst_len,
            src_len,
            table,
            rtm_type,
            flags,
            oif,
            gw,
            None,
            None,
            priority,
            None,
            None,
        )
    }

    type TestHop<'a> = (i32, u8, u8, &'a [u8]);

    #[allow(clippy::too_many_arguments)]
    fn mk_route_ext(
        msg_type: u16,
        nlmsg_flags: u16,
        family: u8,
        dst_len: u8,
        src_len: u8,
        table: u32,
        rtm_type: u8,
        flags: u32,
        oif: Option<u32>,
        gw: Option<&[u8]>,
        src: Option<&[u8]>,
        via: Option<(u16, &[u8])>,
        priority: Option<u32>,
        nh_id: Option<u32>,
        multipath: Option<&[TestHop<'_>]>,
    ) -> Vec<u8> {
        let hdr_table = if table < 256 { table as u8 } else { 0 };
        let mut body = vec![family, dst_len, src_len, 0, hdr_table, 3, 0, rtm_type];
        body.extend_from_slice(&flags.to_ne_bytes());
        if table >= 256 {
            push_nla(&mut body, RTA_TABLE, &table.to_ne_bytes());
        }
        if let Some(o) = oif {
            push_nla(&mut body, RTA_OIF, &o.to_ne_bytes());
        }
        if let Some(g) = gw {
            push_nla(&mut body, RTA_GATEWAY, g);
        }
        if let Some(s) = src {
            push_nla(&mut body, RTA_SRC, s);
        }
        if let Some((via_fam, via_addr)) = via {
            let mut vbuf = Vec::with_capacity(2 + via_addr.len());
            vbuf.extend_from_slice(&via_fam.to_ne_bytes());
            vbuf.extend_from_slice(via_addr);
            push_nla(&mut body, RTA_VIA, &vbuf);
        }
        if let Some(p) = priority {
            push_nla(&mut body, RTA_PRIORITY, &p.to_ne_bytes());
        }
        if let Some(id) = nh_id {
            push_nla(&mut body, RTA_NH_ID, &id.to_ne_bytes());
        }
        if let Some(hops) = multipath {
            let mut mp = Vec::new();
            for &(ifidx, hflags, hweight, hgw) in hops {
                let mut entry = Vec::new();
                entry.extend_from_slice(&0u16.to_ne_bytes());
                entry.push(hflags);
                entry.push(hweight);
                entry.extend_from_slice(&ifidx.to_ne_bytes());
                if !hgw.is_empty() {
                    push_nla(&mut entry, RTA_GATEWAY, hgw);
                }
                let rtnh_len = entry.len() as u16;
                entry[0..2].copy_from_slice(&rtnh_len.to_ne_bytes());
                let aligned = checked_align4(entry.len()).unwrap();
                entry.resize(aligned, 0);
                mp.extend_from_slice(&entry);
            }
            push_nla(&mut body, RTA_MULTIPATH, &mp);
        }
        build_nlmsg(msg_type, nlmsg_flags, &body)
    }

    #[test]
    fn ignored_ifnames_skip_tun_lo_and_container_bridges_but_keep_br_lan_and_pppoe() {
        for ignored in [
            "keel0",
            "keel-wg1",
            "tailscale0",
            "utun9",
            "lo",
            "docker0",
            "br-0123456789ab",
            "veth1a2b3c",
            "virbr0",
            "cni0",
            "podman0",
            "flannel.1",
            "cali123",
            "cilium_host",
            "lxcbr0",
            "customtun0",
        ] {
            assert!(
                is_ignored_ifname(ignored, Some("customtun0")),
                "expected ignored: {ignored}"
            );
        }
        for real in ["eth0", "enp1s0", "wlan0", "br-lan", "pppoe-wan", "wan"] {
            assert!(
                !is_ignored_ifname(real, Some("keel0")),
                "real interface must NOT be ignored: {real}"
            );
        }
    }

    #[test]
    fn seed_then_ra_lifetime_refreshes_and_self_tun_table_5280_emit_zero_events() {
        let mut filter = NetlinkStateFilter::new(Some("keel0".to_owned()));
        assert!(!filter.ingest_packet(
            &mk_link(RTM_NEWLINK, 1, IFF_UP | IFF_LOOPBACK | IFF_RUNNING, "lo"),
            false
        ));
        assert!(!filter.ingest_packet(
            &mk_link(RTM_NEWLINK, 2, LINK_STATE_MASK, "pppoe-wan"),
            false
        ));
        assert!(!filter.ingest_packet(&mk_link(RTM_NEWLINK, 3, LINK_STATE_MASK, "br-lan"), false));
        assert!(!filter.ingest_packet(&mk_link(RTM_NEWLINK, 4, LINK_STATE_MASK, "keel0"), false));
        assert!(!filter.ingest_packet(&mk_link(RTM_NEWLINK, 5, LINK_STATE_MASK, "docker0"), false));
        assert!(!filter.ingest_packet(
            &mk_link(RTM_NEWLINK, 6, LINK_STATE_MASK, "br-abcdef012345"),
            false
        ));

        assert!(!filter.ingest_packet(
            &mk_addr(
                RTM_NEWADDR,
                AF_INET,
                32,
                0,
                2,
                Some(&[198, 51, 100, 10]),
                &[198, 51, 100, 1]
            ),
            false,
        ));
        let gua1: [u8; 16] = "2001:db8:1a00:7600::1"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets();
        assert!(!filter.ingest_packet(
            &mk_addr(RTM_NEWADDR, AF_INET6, 64, 0, 2, None, &gua1),
            false
        ));
        let fe80_gw: [u8; 16] = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                0,
                AF_INET6,
                0,
                60,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&fe80_gw),
                None
            ),
            false,
        ));
        filter.mark_addrs_seeded();
        filter.mark_v4_routes_seeded();
        filter.mark_v6_routes_seeded();

        // Noise 1: RA lifetime refresh on identical IPv6 GUA and default route -> ZERO triggers.
        assert!(
            !filter.ingest_packet(&mk_addr(RTM_NEWADDR, AF_INET6, 64, 0, 2, None, &gua1), true)
        );
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                60,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&fe80_gw),
                None
            ),
            true,
        ));

        // Noise 2: periodic interface stats RTM_NEWLINK with unchanged flags -> ZERO triggers.
        assert!(
            !filter.ingest_packet(&mk_link(RTM_NEWLINK, 2, LINK_STATE_MASK, "pppoe-wan"), true)
        );

        // Noise 3: keel0 / docker0 / tailscale0 links, alias labels, and table 5280 routes -> ZERO triggers.
        assert!(!filter.ingest_packet(
            &mk_addr(
                RTM_NEWADDR,
                AF_INET,
                32,
                0,
                4,
                Some(&[100, 64, 0, 1]),
                &[100, 64, 0, 1]
            ),
            true,
        ));
        assert!(!filter.ingest_packet(
            &mk_addr_labeled(
                RTM_NEWADDR,
                AF_INET,
                24,
                0,
                99,
                Some(&[172, 18, 0, 1]),
                &[172, 18, 0, 1],
                "docker0:1"
            ),
            true,
        ));
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                0,
                AF_INET,
                0,
                0,
                5280,
                RTN_UNICAST,
                0,
                Some(4),
                None,
                None
            ),
            true,
        ));
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                0,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                RTM_F_CLONED,
                Some(2),
                Some(&fe80_gw),
                None
            ),
            true,
        ));
        assert!(!filter.ingest_packet(
            &mk_addr(RTM_NEWADDR, AF_INET6, 64, RT_SCOPE_LINK, 2, None, &fe80_gw),
            true,
        ));

        // Real event 1: PPPoE reconnect assigns new IPv4 (even CGNAT 100.64.x WAN) -> TRIGGERS!
        assert!(filter.ingest_packet(
            &mk_addr(
                RTM_NEWADDR,
                AF_INET,
                32,
                0,
                2,
                Some(&[100, 72, 8, 9]),
                &[100, 72, 0, 1]
            ),
            true,
        ));
        assert!(!filter.ingest_packet(
            &mk_addr(
                RTM_NEWADDR,
                AF_INET,
                32,
                0,
                2,
                Some(&[100, 72, 8, 9]),
                &[100, 72, 0, 1]
            ),
            true,
        ));

        // Real event 2: carrier drops on pppoe-wan -> TRIGGERS!
        assert!(filter.ingest_packet(&mk_link(RTM_NEWLINK, 2, IFF_UP, "pppoe-wan"), true));
        assert!(!filter.ingest_packet(&mk_link(RTM_NEWLINK, 2, IFF_UP, "pppoe-wan"), true));

        // Real event 3: br-lan (OpenWrt LAN bridge) gets a new address -> TRIGGERS!
        assert!(filter.ingest_packet(
            &mk_addr(
                RTM_NEWADDR,
                AF_INET,
                24,
                0,
                3,
                Some(&[192, 168, 10, 1]),
                &[192, 168, 10, 1]
            ),
            true,
        ));

        // Real event 4: default IPv4 gateway changes in RT_TABLE_MAIN -> TRIGGERS!
        assert!(filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                0,
                AF_INET,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&[100, 72, 0, 1]),
                Some(100)
            ),
            true,
        ));
    }

    #[test]
    fn ip_route_replace_triggers_on_failover_and_failback_and_suppresses_identical_renewal() {
        let mut filter = NetlinkStateFilter::new(Some("keel0".to_owned()));
        filter.ingest_packet(&mk_link(RTM_NEWLINK, 2, LINK_STATE_MASK, "eth0"), false);
        filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                0,
                AF_INET,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&[192, 0, 2, 1]),
                Some(100),
            ),
            false,
        );
        filter.mark_addrs_seeded();
        filter.mark_v4_routes_seeded();

        assert!(filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&[192, 0, 2, 2]),
                Some(100)
            ),
            true,
        ));
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&[192, 0, 2, 2]),
                Some(100)
            ),
            true,
        ));
        assert!(filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&[192, 0, 2, 1]),
                Some(100)
            ),
            true,
        ));
    }

    #[test]
    fn ecmp_multipath_nh_id_and_rta_via_failover_and_ignored_suppression() {
        let mut filter = NetlinkStateFilter::new(Some("keel0".to_owned()));
        filter.ingest_packet(&mk_link(RTM_NEWLINK, 2, LINK_STATE_MASK, "wan1"), false);
        filter.ingest_packet(&mk_link(RTM_NEWLINK, 3, LINK_STATE_MASK, "wan2"), false);
        filter.ingest_packet(&mk_link(RTM_NEWLINK, 4, LINK_STATE_MASK, "keel0"), false);
        filter.mark_addrs_seeded();
        filter.mark_v4_routes_seeded();
        filter.mark_v6_routes_seeded();

        // ECMP multipath failover A -> B -> identical -> A.
        let mp_a = mk_route_ext(
            RTM_NEWROUTE,
            0,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            None,
            None,
            None,
            None,
            Some(50),
            None,
            Some(&[(2, 0, 1, &[192, 0, 2, 1]), (3, 0, 1, &[198, 51, 100, 1])]),
        );
        let mp_b = mk_route_ext(
            RTM_NEWROUTE,
            NLM_F_REPLACE,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            None,
            None,
            None,
            None,
            Some(50),
            None,
            Some(&[(3, 0, 1, &[198, 51, 100, 1])]),
        );
        assert!(filter.ingest_packet(&mp_a, true));
        assert!(filter.ingest_packet(&mp_b, true));
        assert!(!filter.ingest_packet(&mp_b, true));
        let mp_a_replace = mk_route_ext(
            RTM_NEWROUTE,
            NLM_F_REPLACE,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            None,
            None,
            None,
            None,
            Some(50),
            None,
            Some(&[(2, 0, 1, &[192, 0, 2, 1]), (3, 0, 1, &[198, 51, 100, 1])]),
        );
        assert!(filter.ingest_packet(&mp_a_replace, true));

        // All-ignored multipath (on keel0) must be suppressed.
        let mp_keel = mk_route_ext(
            RTM_NEWROUTE,
            0,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            None,
            None,
            None,
            None,
            Some(60),
            None,
            Some(&[(4, 0, 1, &[100, 64, 0, 1])]),
        );
        assert!(!filter.ingest_packet(&mp_keel, true));

        // RTA_NH_ID failover 10 -> 11 -> 10.
        let nh10 = mk_route_ext(
            RTM_NEWROUTE,
            0,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            None,
            None,
            None,
            None,
            Some(70),
            Some(10),
            None,
        );
        let nh11 = mk_route_ext(
            RTM_NEWROUTE,
            NLM_F_REPLACE,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            None,
            None,
            None,
            None,
            Some(70),
            Some(11),
            None,
        );
        let nh10_rep = mk_route_ext(
            RTM_NEWROUTE,
            NLM_F_REPLACE,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            None,
            None,
            None,
            None,
            Some(70),
            Some(10),
            None,
        );
        assert!(filter.ingest_packet(&nh10, true));
        assert!(filter.ingest_packet(&nh11, true));
        assert!(!filter.ingest_packet(&nh11, true));
        assert!(filter.ingest_packet(&nh10_rep, true));

        // RTA_VIA (IPv4 route via IPv6 next hop) failover.
        let via1: [u8; 16] = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
        let via2: [u8; 16] = "fe80::2".parse::<Ipv6Addr>().unwrap().octets();
        let rvia1 = mk_route_ext(
            RTM_NEWROUTE,
            0,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            Some(2),
            None,
            None,
            Some((u16::from(AF_INET6), &via1)),
            Some(80),
            None,
            None,
        );
        let rvia2 = mk_route_ext(
            RTM_NEWROUTE,
            NLM_F_REPLACE,
            AF_INET,
            0,
            0,
            RT_TABLE_MAIN,
            RTN_UNICAST,
            0,
            Some(2),
            None,
            None,
            Some((u16::from(AF_INET6), &via2)),
            Some(80),
            None,
            None,
        );
        assert!(filter.ingest_packet(&rvia1, true));
        assert!(filter.ingest_packet(&rvia2, true));
        assert!(!filter.ingest_packet(&rvia2, true));
    }

    #[test]
    fn dual_wan_ipv6_sadr_and_multi_ra_suppress_refreshes_and_preserve_siblings() {
        let mut filter = NetlinkStateFilter::new(None);
        filter.ingest_packet(&mk_link(RTM_NEWLINK, 2, LINK_STATE_MASK, "wan1"), false);
        filter.ingest_packet(&mk_link(RTM_NEWLINK, 3, LINK_STATE_MASK, "wan2"), false);
        filter.mark_addrs_seeded();
        filter.mark_v4_routes_seeded();
        filter.mark_v6_routes_seeded();

        let src1: [u8; 16] = "240e:1::".parse::<Ipv6Addr>().unwrap().octets();
        let src2: [u8; 16] = "2409:2::".parse::<Ipv6Addr>().unwrap().octets();
        let gw1: [u8; 16] = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
        let gw2: [u8; 16] = "fe80::2".parse::<Ipv6Addr>().unwrap().octets();
        let gw1_new: [u8; 16] = "fe80::10".parse::<Ipv6Addr>().unwrap().octets();

        // Two distinct SADR source prefixes with identical priority 512.
        assert!(filter.ingest_packet(
            &mk_route_ext(
                RTM_NEWROUTE,
                0,
                AF_INET6,
                0,
                60,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&gw1),
                Some(&src1),
                None,
                Some(512),
                None,
                None
            ),
            true
        ));
        assert!(filter.ingest_packet(
            &mk_route_ext(
                RTM_NEWROUTE,
                0,
                AF_INET6,
                0,
                60,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(3),
                Some(&gw2),
                Some(&src2),
                None,
                Some(512),
                None,
                None
            ),
            true
        ));
        // Periodic NLM_F_REPLACE RA refreshes on both must emit ZERO events and keep both slots intact.
        assert!(!filter.ingest_packet(
            &mk_route_ext(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                60,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&gw1),
                Some(&src1),
                None,
                Some(512),
                None,
                None
            ),
            true
        ));
        assert!(!filter.ingest_packet(
            &mk_route_ext(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                60,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(3),
                Some(&gw2),
                Some(&src2),
                None,
                Some(512),
                None,
                None
            ),
            true
        ));

        // Two equal-metric IPv6 RAs in the same slot (eth0 & wlan0, metric 1024, no src).
        assert!(filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                0,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&gw1),
                Some(1024)
            ),
            true
        ));
        assert!(filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                0,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(3),
                Some(&gw2),
                Some(1024)
            ),
            true
        ));
        // RA refresh on either must NOT trigger or evict the sibling.
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&gw1),
                Some(1024)
            ),
            true
        ));
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(3),
                Some(&gw2),
                Some(1024)
            ),
            true
        ));

        // Real gateway change on dev 2 updates dev 2 (triggers) without evicting dev 3!
        assert!(filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&gw1_new),
                Some(1024)
            ),
            true
        ));
        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(3),
                Some(&gw2),
                Some(1024)
            ),
            true
        ));
        // Failback on dev 2 also triggers!
        assert!(filter.ingest_packet(
            &mk_route(
                RTM_NEWROUTE,
                NLM_F_REPLACE,
                AF_INET6,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&gw1),
                Some(1024)
            ),
            true
        ));
    }

    #[test]
    fn many_veth_ifaces_and_trailing_del_after_ignored_dellink_never_false_trigger() {
        let mut filter = NetlinkStateFilter::new(Some("keel0".to_owned()));
        filter.mark_addrs_seeded();
        filter.mark_v4_routes_seeded();
        filter.mark_v6_routes_seeded();

        for i in 10..610 {
            assert!(!filter.ingest_packet(
                &mk_link(RTM_NEWLINK, i, LINK_STATE_MASK, &format!("veth{i}")),
                true,
            ));
        }

        // Creating `keel0` and assigning Tailscale CGNAT/ULA addresses must still emit zero events.
        assert!(!filter.ingest_packet(&mk_link(RTM_NEWLINK, 900, LINK_STATE_MASK, "keel0"), true));
        assert!(!filter.ingest_packet(
            &mk_addr(
                RTM_NEWADDR,
                AF_INET,
                32,
                0,
                900,
                Some(&[100, 64, 0, 7]),
                &[100, 64, 0, 7]
            ),
            true,
        ));
        let ula: [u8; 16] = "fd7a:115c:a1e0::7".parse::<Ipv6Addr>().unwrap().octets();
        assert!(!filter.ingest_packet(
            &mk_addr(RTM_NEWADDR, AF_INET6, 128, 0, 900, None, &ula),
            true,
        ));

        // Renaming a container-named link (`veth12` -> `eth1`) and bringing it up must trigger.
        assert!(filter.ingest_packet(&mk_link(RTM_NEWLINK, 12, LINK_STATE_MASK, "eth1"), true));

        // Unseeded teardown of an ignored interface (`veth15`) with trailing DELADDR/DELROUTE
        // arriving after RTM_DELLINK must still be suppressed.
        let mut unseeded = NetlinkStateFilter::new(Some("keel0".to_owned()));
        assert!(
            !unseeded.ingest_packet(&mk_link(RTM_NEWLINK, 15, LINK_STATE_MASK, "veth15"), true)
        );
        assert!(
            !unseeded.ingest_packet(&mk_link(RTM_DELLINK, 15, LINK_STATE_MASK, "veth15"), true)
        );
        assert!(!unseeded.ingest_packet(
            &mk_addr(
                RTM_DELADDR,
                AF_INET,
                24,
                0,
                15,
                Some(&[172, 17, 0, 5]),
                &[172, 17, 0, 5]
            ),
            true,
        ));
        assert!(!unseeded.ingest_packet(
            &mk_route(
                RTM_DELROUTE,
                0,
                AF_INET,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(15),
                Some(&[172, 17, 0, 1]),
                None
            ),
            true,
        ));
    }

    #[test]
    fn unseeded_v6_route_family_still_triggers_delroute() {
        let mut filter = NetlinkStateFilter::new(None);
        filter.mark_addrs_seeded();
        filter.mark_v4_routes_seeded();

        assert!(!filter.ingest_packet(
            &mk_route(
                RTM_DELROUTE,
                0,
                AF_INET,
                0,
                0,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&[192, 0, 2, 1]),
                None
            ),
            true,
        ));
        let gw6: [u8; 16] = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
        assert!(filter.ingest_packet(
            &mk_route(
                RTM_DELROUTE,
                0,
                AF_INET6,
                0,
                64,
                RT_TABLE_MAIN,
                RTN_UNICAST,
                0,
                Some(2),
                Some(&gw6),
                None
            ),
            true,
        ));
    }

    #[test]
    fn truncated_and_malformed_packets_never_panic() {
        let mut filter = NetlinkStateFilter::new(None);
        for bad in [
            vec![],
            vec![1, 2, 3],
            vec![0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            vec![255, 255, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(!filter.ingest_packet(&bad, true));
        }
    }
}
