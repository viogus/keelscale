//! Pure-Rust Linux RTNETLINK (`AF_NETLINK` / `NETLINK_ROUTE`) wire codec and thin socket backend.
//!
//! All message serialization, attribute framing, and response parsing live unconditionally at
//! module scope (zero `unsafe`, zero platform gates) so macOS/non-Linux dev machines and CI exercise
//! the exact byte-level wire logic. Only the `AF_NETLINK` socket calls and `if_nametoindex(3)` are
//! gated behind `#[cfg(target_os = "linux")] mod sys`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use ipnet::{Ipv4Net, Ipv6Net};

use crate::HostNetError;

pub(crate) const AF_UNSPEC: u8 = 0;
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;

pub(crate) const NLMSG_NOOP: u16 = 1;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;

pub(crate) const NLM_F_REQUEST: u16 = 0x0001;
#[cfg(test)]
pub(crate) const NLM_F_MULTI: u16 = 0x0002;
pub(crate) const NLM_F_ACK: u16 = 0x0004;
pub(crate) const NLM_F_DUMP_INTR: u16 = 0x0010;
pub(crate) const NLM_F_ROOT: u16 = 0x0100;
pub(crate) const NLM_F_MATCH: u16 = 0x0200;
pub(crate) const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub(crate) const NLM_F_REPLACE: u16 = 0x0100;
pub(crate) const NLM_F_EXCL: u16 = 0x0200;
pub(crate) const NLM_F_CREATE: u16 = 0x0400;
pub(crate) const NLM_F_CAPPED: u16 = 0x0100;
pub(crate) const NLM_F_ACK_TLVS: u16 = 0x0200;

pub(crate) const RTM_NEWLINK: u16 = 16;
pub(crate) const RTM_DELLINK: u16 = 17;
pub(crate) const RTM_NEWADDR: u16 = 20;
pub(crate) const RTM_DELADDR: u16 = 21;
pub(crate) const RTM_GETADDR: u16 = 22;
pub(crate) const RTM_NEWROUTE: u16 = 24;
pub(crate) const RTM_DELROUTE: u16 = 25;
pub(crate) const RTM_GETROUTE: u16 = 26;
pub(crate) const RTM_NEWRULE: u16 = 32;
pub(crate) const RTM_DELRULE: u16 = 33;
pub(crate) const RTM_GETRULE: u16 = 34;

pub(crate) const RT_TABLE_UNSPEC: u8 = 0;
pub(crate) const RT_TABLE_DEFAULT: u32 = 253;
pub(crate) const RT_TABLE_MAIN: u32 = 254;
pub(crate) const RT_TABLE_LOCAL: u32 = 255;

pub(crate) const RTPROT_UNSPEC: u8 = 0;
pub(crate) const RTPROT_BOOT: u8 = 3;

pub(crate) const RT_SCOPE_UNIVERSE: u8 = 0;
pub(crate) const RT_SCOPE_LINK: u8 = 253;
pub(crate) const RT_SCOPE_NOWHERE: u8 = 255;

pub(crate) const RTN_UNICAST: u8 = 1;
pub(crate) const RTN_BLACKHOLE: u8 = 6;
pub(crate) const RTN_THROW: u8 = 9;

pub(crate) const RTM_F_CLONED: u32 = 0x0200;

pub(crate) const RTA_DST: u16 = 1;
pub(crate) const RTA_SRC: u16 = 2;
pub(crate) const RTA_OIF: u16 = 4;
pub(crate) const RTA_GATEWAY: u16 = 5;
pub(crate) const RTA_PRIORITY: u16 = 6;
pub(crate) const RTA_MULTIPATH: u16 = 9;
pub(crate) const RTA_TABLE: u16 = 15;
pub(crate) const RTA_VIA: u16 = 18;
pub(crate) const RTA_NH_ID: u16 = 30;
pub(crate) const IP6_RT_PRIO_USER: u32 = 1024;

pub(crate) const IFA_ADDRESS: u16 = 1;
pub(crate) const IFA_LOCAL: u16 = 2;
pub(crate) const IFA_LABEL: u16 = 3;
pub(crate) const IFA_FLAGS: u16 = 8;
pub(crate) const IFA_F_NODAD: u32 = 0x02;
pub(crate) const IFA_F_DADFAILED: u32 = 0x08;

pub(crate) const IFF_UP: u32 = 0x1;
pub(crate) const RTNLGRP_IPV4_RULE: i32 = 8;
pub(crate) const RTNLGRP_IPV6_RULE: i32 = 19;

pub(crate) const FR_ACT_TO_TBL: u8 = 1;
pub(crate) const FR_ACT_UNREACHABLE: u8 = 7;

#[cfg(test)]
pub(crate) const FRA_DST: u16 = 1;
#[cfg(test)]
pub(crate) const FRA_SRC: u16 = 2;
#[cfg(test)]
pub(crate) const FRA_IIFNAME: u16 = 3;
#[cfg(test)]
pub(crate) const FRA_GOTO: u16 = 4;
pub(crate) const FRA_PRIORITY: u16 = 6;
pub(crate) const FRA_FWMARK: u16 = 10;
#[cfg(test)]
pub(crate) const FRA_FLOW: u16 = 11;
#[cfg(test)]
pub(crate) const FRA_TUN_ID: u16 = 12;
pub(crate) const FRA_SUPPRESS_IFGROUP: u16 = 13;
pub(crate) const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub(crate) const FRA_TABLE: u16 = 15;
pub(crate) const FRA_FWMASK: u16 = 16;
#[cfg(test)]
pub(crate) const FRA_OIFNAME: u16 = 17;
pub(crate) const FRA_PAD: u16 = 18;
#[cfg(test)]
pub(crate) const FRA_L3MDEV: u16 = 19;
#[cfg(test)]
pub(crate) const FRA_UID_RANGE: u16 = 20;
pub(crate) const FRA_PROTOCOL: u16 = 21;
#[cfg(test)]
pub(crate) const FRA_IP_PROTO: u16 = 22;
#[cfg(test)]
pub(crate) const FRA_SPORT_RANGE: u16 = 23;
#[cfg(test)]
pub(crate) const FRA_DPORT_RANGE: u16 = 24;
#[cfg(test)]
pub(crate) const FRA_DSCP: u16 = 25;
#[cfg(test)]
pub(crate) const FRA_FLOWLABEL: u16 = 26;
pub(crate) const FRA_SUPPRESS_PREFIXLEN_NONE: u32 = u32::MAX;

pub(crate) const NLMSGERR_ATTR_MSG: u16 = 1;
pub(crate) const NLA_TYPE_MASK: u16 = 0x3FFF;

pub(crate) const IFLA_IFNAME: u16 = 3;

pub(crate) const NLMSG_HDRLEN: usize = 16;
pub(crate) const IFINFOMSG_HDRLEN: usize = 16;
pub(crate) const RTMSG_HDRLEN: usize = 12;
pub(crate) const FIB_RULE_HDRLEN: usize = 12;
pub(crate) const IFADDRMSG_HDRLEN: usize = 8;
pub(crate) const NLA_HDRLEN: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub(crate) const fn af(self) -> u8 {
        match self {
            Self::V4 => AF_INET,
            Self::V6 => AF_INET6,
        }
    }

    pub(crate) const fn addr_len(self) -> usize {
        match self {
            Self::V4 => 4,
            Self::V6 => 16,
        }
    }

    pub(crate) const fn max_prefix_len(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }

    const fn from_af(af: u8) -> Option<Self> {
        match af {
            AF_INET => Some(Self::V4),
            AF_INET6 => Some(Self::V6),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum IpPrefix {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

impl IpPrefix {
    pub(crate) const fn family(self) -> IpFamily {
        match self {
            Self::V4(_) => IpFamily::V4,
            Self::V6(_) => IpFamily::V6,
        }
    }

    pub(crate) fn truncated_dst_bytes(self) -> (u8, Vec<u8>) {
        match self {
            Self::V4(net) => {
                let trunc = net.trunc();
                (trunc.prefix_len(), trunc.network().octets().to_vec())
            }
            Self::V6(net) => {
                let trunc = net.trunc();
                (trunc.prefix_len(), trunc.network().octets().to_vec())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RouteAction {
    Unicast { oif: u32 },
    Throw,
    Blackhole,
}

impl RouteAction {
    const fn rtm_type(self) -> u8 {
        match self {
            Self::Unicast { .. } => RTN_UNICAST,
            Self::Throw => RTN_THROW,
            Self::Blackhole => RTN_BLACKHOLE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FibRuleSpec {
    pub(crate) family: IpFamily,
    pub(crate) priority: u32,
    pub(crate) action: u8,
    pub(crate) table: Option<u32>,
    pub(crate) fwmark: Option<(u32, u32)>,
    pub(crate) suppress_prefixlen: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FibRule {
    pub(crate) family: IpFamily,
    pub(crate) priority: u32,
    pub(crate) action: u8,
    pub(crate) table: u32,
    pub(crate) fwmark: Option<u32>,
    pub(crate) fwmask: Option<u32>,
    pub(crate) suppress_prefixlen: Option<u32>,
    pub(crate) has_selectors: bool,
}

impl FibRule {
    /// Returns `true` iff this kernel rule has no unrelated selectors and exactly matches `spec`.
    pub(crate) fn matches(&self, spec: &FibRuleSpec) -> bool {
        let mark_matches = match spec.fwmark {
            None => self.fwmark.is_none() && self.fwmask.is_none(),
            Some((mark, mask)) => self.fwmark == Some(mark) && self.fwmask == Some(mask),
        };
        !self.has_selectors
            && self.family == spec.family
            && self.priority == spec.priority
            && self.action == spec.action
            && self.table == spec.table.unwrap_or(0)
            && self.suppress_prefixlen == spec.suppress_prefixlen
            && mark_matches
    }

    /// Models Linux `net/core/fib_rules.c` (`rule_find`) subset-wildcard matching on `RTM_DELRULE`:
    /// any attribute omitted by `spec` (`table`, `fwmark`, `suppress_prefixlen`, or any selector)
    /// matches every value on the kernel rule.
    pub(crate) fn wildcard_matches(&self, spec: &FibRuleSpec) -> bool {
        if self.family != spec.family
            || self.priority != spec.priority
            || self.action != spec.action
        {
            return false;
        }
        if let Some(t) = spec.table
            && self.table != t
        {
            return false;
        }
        if let Some((mark, mask)) = spec.fwmark
            && (self.fwmark != Some(mark) || self.fwmask != Some(mask))
        {
            return false;
        }
        if let Some(sup) = spec.suppress_prefixlen
            && self.suppress_prefixlen != Some(sup)
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DumpedRoute {
    pub(crate) family: IpFamily,
    pub(crate) dst_len: u8,
    pub(crate) src_len: u8,
    pub(crate) tos: u8,
    pub(crate) table: u32,
    pub(crate) route_type: u8,
    pub(crate) dst: Option<Vec<u8>>,
    pub(crate) src: Option<Vec<u8>>,
    pub(crate) oif: Option<u32>,
    pub(crate) gateway: Option<Vec<u8>>,
    pub(crate) via: Option<Vec<u8>>,
    pub(crate) multipath: Option<Vec<u8>>,
    pub(crate) priority: Option<u32>,
    pub(crate) nh_id: Option<u32>,
    pub(crate) has_extra_nexthop: bool,
}

/// Convert a clean Keelscale-compatible [`DumpedRoute`] into its exact `(IpPrefix, RouteAction)`
/// lookup key, or `None` if the route carries gateway/source/TOS/metric/extra-nexthop attributes
/// or non-truncated host bits.
pub(crate) fn dumped_route_to_keep_key(route: &DumpedRoute) -> Option<(IpPrefix, RouteAction)> {
    if route.src_len != 0 || route.tos != 0 || route.gateway.is_some() || route.has_extra_nexthop {
        return None;
    }
    let default_metric = match route.family {
        IpFamily::V4 => matches!(route.priority, None | Some(0)),
        IpFamily::V6 => matches!(route.priority, None | Some(IP6_RT_PRIO_USER)),
    };
    if !default_metric {
        return None;
    }
    let action = match route.route_type {
        RTN_UNICAST => RouteAction::Unicast { oif: route.oif? },
        RTN_THROW => RouteAction::Throw,
        RTN_BLACKHOLE => RouteAction::Blackhole,
        _ => return None,
    };
    let prefix = match route.family {
        IpFamily::V4 => {
            if route.dst_len > 32 {
                return None;
            }
            let bytes: [u8; 4] = if route.dst_len == 0 {
                [0; 4]
            } else {
                route.dst.as_deref()?.try_into().ok()?
            };
            let net = Ipv4Net::new(core::net::Ipv4Addr::from(bytes), route.dst_len)
                .ok()?
                .trunc();
            if route.dst_len > 0 && net.addr().octets() != bytes {
                return None;
            }
            IpPrefix::V4(net)
        }
        IpFamily::V6 => {
            if route.dst_len > 128 {
                return None;
            }
            let bytes: [u8; 16] = if route.dst_len == 0 {
                [0; 16]
            } else {
                route.dst.as_deref()?.try_into().ok()?
            };
            let net = Ipv6Net::new(core::net::Ipv6Addr::from(bytes), route.dst_len)
                .ok()?
                .trunc();
            if route.dst_len > 0 && net.addr().octets() != bytes {
                return None;
            }
            IpPrefix::V6(net)
        }
    };
    Some((prefix, action))
}

/// Returns `true` iff a dumped kernel route matches one of Keelscale's active `keep` entries.
pub(crate) fn dumped_route_matches_keep(
    route: &DumpedRoute,
    keep: &[(IpPrefix, RouteAction)],
) -> bool {
    let Some(key) = dumped_route_to_keep_key(route) else {
        return false;
    };
    keep.contains(&key)
}

/// `O(1)` `HashSet` variant of [`dumped_route_matches_keep`] for large route tables (`PERF-10`).
#[inline]
pub(crate) fn dumped_route_matches_keep_set(
    route: &DumpedRoute,
    keep_set: &std::collections::HashSet<(IpPrefix, RouteAction)>,
) -> bool {
    dumped_route_to_keep_key(route).is_some_and(|key| keep_set.contains(&key))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NlFrame<'a> {
    pub(crate) msg_type: u16,
    pub(crate) flags: u16,
    pub(crate) seq: u32,
    pub(crate) pid: u32,
    pub(crate) payload: &'a [u8],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NlErrorReply {
    pub(crate) errno: i32,
    pub(crate) orig_seq: u32,
    pub(crate) orig_pid: u32,
    pub(crate) extack: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NetlinkDecodeError {
    TruncatedHeader {
        offset: usize,
        remaining: usize,
    },
    InvalidLength {
        offset: usize,
        len: u32,
        remaining: usize,
    },
    TruncatedPayload {
        expected: usize,
        actual: usize,
    },
    InvalidFamily(u8),
    InvalidErrorCode(i32),
    InvalidRoutePrefix {
        family: IpFamily,
        dst_len: u8,
        src_len: u8,
    },
}

impl fmt::Display for NetlinkDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { offset, remaining } => {
                write!(
                    f,
                    "truncated netlink header at offset {offset}: {remaining} bytes left"
                )
            }
            Self::InvalidLength {
                offset,
                len,
                remaining,
            } => write!(
                f,
                "invalid netlink length {len} at offset {offset} ({remaining} bytes left)"
            ),
            Self::TruncatedPayload { expected, actual } => {
                write!(
                    f,
                    "truncated netlink payload: expected >={expected} bytes, got {actual}"
                )
            }
            Self::InvalidFamily(af) => write!(f, "unsupported netlink address family {af}"),
            Self::InvalidErrorCode(code) => write!(f, "invalid positive netlink error code {code}"),
            Self::InvalidRoutePrefix {
                family,
                dst_len,
                src_len,
            } => write!(
                f,
                "invalid netlink route prefix lengths for {family:?}: dst_len={dst_len}, src_len={src_len}"
            ),
        }
    }
}

impl std::error::Error for NetlinkDecodeError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RuleDump {
    Supported(Vec<FibRule>),
    /// Kernel returned `EOPNOTSUPP`, `EAFNOSUPPORT`, or `ENOPROTOOPT` on `RTM_GETRULE`
    /// (`CONFIG_FIB_RULES=n`, `CONFIG_IP_MULTIPLE_TABLES=n`, or `CONFIG_IPV6_MULTIPLE_TABLES=n`).
    /// On such kernels `fib_new_table` / `fib6_new_table` aliases custom table IDs (`5280`)
    /// to `RT_TABLE_MAIN` (`254`), so callers must never write routes to `table 5280` for an
    /// unsupported family.
    Unsupported,
}

pub(crate) trait NetlinkBackend: Send + Sync {
    fn if_index(&mut self, if_name: &str) -> Result<u32, HostNetError>;
    fn link_set_up(&mut self, if_index: u32) -> Result<(), HostNetError>;
    fn list_if_addrs_v4(&mut self, if_index: u32) -> Result<Vec<Ipv4Net>, HostNetError>;
    fn list_if_addrs_v6(&mut self, if_index: u32) -> Result<Vec<Ipv6Net>, HostNetError>;
    fn addr_replace_v4(&mut self, if_index: u32, net: Ipv4Net) -> Result<(), HostNetError>;
    fn addr_del_v4(&mut self, if_index: u32, net: Ipv4Net) -> Result<(), HostNetError>;
    fn route_replace(
        &mut self,
        table: u32,
        prefix: IpPrefix,
        action: RouteAction,
    ) -> Result<(), HostNetError>;
    fn route_del(
        &mut self,
        table: u32,
        prefix: IpPrefix,
        action: RouteAction,
    ) -> Result<(), HostNetError>;
    fn route_flush_table(&mut self, family: IpFamily, table: u32) -> Result<(), HostNetError>;
    fn list_table_routes(
        &mut self,
        family: IpFamily,
        table: u32,
    ) -> Result<Vec<DumpedRoute>, HostNetError>;
    fn route_prune_stale(
        &mut self,
        family: IpFamily,
        table: u32,
        keep: &[(IpPrefix, RouteAction)],
    ) -> Result<(), HostNetError>;
    fn addr_replace_v6(&mut self, if_index: u32, net: Ipv6Net) -> Result<(), HostNetError>;
    fn addr_del_v6(&mut self, if_index: u32, net: Ipv6Net) -> Result<(), HostNetError>;
    fn list_rules(&mut self, family: IpFamily) -> Result<RuleDump, HostNetError>;
    /// Returns `Ok(true)` if newly added, `Ok(false)` if the kernel reported `EEXIST`.
    fn rule_add(&mut self, spec: &FibRuleSpec) -> Result<bool, HostNetError>;
    fn rule_del(&mut self, spec: &FibRuleSpec) -> Result<(), HostNetError>;
    fn link_del(&mut self, if_name: &str) -> Result<(), HostNetError>;
}

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn checked_align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

fn read_u16_ne(b: &[u8]) -> u16 {
    u16::from_ne_bytes([b[0], b[1]])
}

fn read_u32_ne(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

fn read_i32_ne(b: &[u8]) -> i32 {
    i32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

fn begin_nlmsg(msg_type: u16, flags: u16, seq: u32, pid: u32, cap: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + cap);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());
    buf
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, value: &[u8]) {
    let total = NLA_HDRLEN + value.len();
    let nla_len = u16::try_from(total).expect("netlink attribute fits u16");
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(value);
    let pad = align4(value.len()) - value.len();
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

fn finalize_nlmsg(buf: &mut [u8]) {
    let total = u32::try_from(buf.len()).expect("netlink message fits u32");
    buf[0..4].copy_from_slice(&total.to_ne_bytes());
}

fn push_rtmsg(
    buf: &mut Vec<u8>,
    family: IpFamily,
    dst_len: u8,
    src_len: u8,
    tos: u8,
    table: u32,
    protocol: u8,
    scope: u8,
    rtm_type: u8,
) {
    let rtm_table = if table < 256 {
        table as u8
    } else {
        RT_TABLE_UNSPEC
    };
    buf.extend_from_slice(&[
        family.af(),
        dst_len,
        src_len,
        tos,
        rtm_table,
        protocol,
        scope,
        rtm_type,
    ]);
    buf.extend_from_slice(&0u32.to_ne_bytes());
}

pub(crate) fn build_route_replace_msg(
    seq: u32,
    pid: u32,
    table: u32,
    prefix: IpPrefix,
    action: RouteAction,
) -> Vec<u8> {
    let family = prefix.family();
    let (dst_len, dst_bytes) = prefix.truncated_dst_bytes();
    let scope = match (family, action) {
        (IpFamily::V4, RouteAction::Unicast { .. }) => RT_SCOPE_LINK,
        _ => RT_SCOPE_UNIVERSE,
    };
    let mut buf = begin_nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        pid,
        RTMSG_HDRLEN + 48,
    );
    push_rtmsg(
        &mut buf,
        family,
        dst_len,
        0,
        0,
        table,
        RTPROT_BOOT,
        scope,
        action.rtm_type(),
    );
    if table >= 256 {
        push_nla(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    }
    if dst_len > 0 {
        push_nla(&mut buf, RTA_DST, &dst_bytes);
    }
    if let RouteAction::Unicast { oif } = action {
        push_nla(&mut buf, RTA_OIF, &oif.to_ne_bytes());
    }
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_route_del_msg(
    seq: u32,
    pid: u32,
    table: u32,
    prefix: IpPrefix,
    action: RouteAction,
) -> Vec<u8> {
    let family = prefix.family();
    let (dst_len, dst_bytes) = prefix.truncated_dst_bytes();
    let mut buf = begin_nlmsg(
        RTM_DELROUTE,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
        RTMSG_HDRLEN + 48,
    );
    push_rtmsg(
        &mut buf,
        family,
        dst_len,
        0,
        0,
        table,
        RTPROT_UNSPEC,
        RT_SCOPE_NOWHERE,
        action.rtm_type(),
    );
    if table >= 256 {
        push_nla(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    }
    if dst_len > 0 {
        push_nla(&mut buf, RTA_DST, &dst_bytes);
    }
    if let RouteAction::Unicast { oif } = action {
        push_nla(&mut buf, RTA_OIF, &oif.to_ne_bytes());
    }
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_route_dump_msg(seq: u32, pid: u32, family: IpFamily, table: u32) -> Vec<u8> {
    let mut buf = begin_nlmsg(
        RTM_GETROUTE,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        pid,
        RTMSG_HDRLEN + 8,
    );
    buf.push(family.af());
    buf.resize(NLMSG_HDRLEN + RTMSG_HDRLEN, 0);
    push_nla(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_dumped_route_del_msg(seq: u32, pid: u32, route: &DumpedRoute) -> Vec<u8> {
    let mut buf = begin_nlmsg(
        RTM_DELROUTE,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
        RTMSG_HDRLEN + 80,
    );
    push_rtmsg(
        &mut buf,
        route.family,
        route.dst_len,
        route.src_len,
        route.tos,
        route.table,
        RTPROT_UNSPEC,
        RT_SCOPE_NOWHERE,
        route.route_type,
    );
    if route.table >= 256 {
        push_nla(&mut buf, RTA_TABLE, &route.table.to_ne_bytes());
    }
    if route.dst_len > 0
        && let Some(dst) = &route.dst
    {
        push_nla(&mut buf, RTA_DST, dst);
    }
    if route.src_len > 0
        && let Some(src) = &route.src
    {
        push_nla(&mut buf, RTA_SRC, src);
    }
    if let Some(nh_id) = route.nh_id {
        push_nla(&mut buf, RTA_NH_ID, &nh_id.to_ne_bytes());
    } else if let Some(mp) = &route.multipath {
        push_nla(&mut buf, RTA_MULTIPATH, mp);
    } else {
        if let Some(oif) = route.oif {
            push_nla(&mut buf, RTA_OIF, &oif.to_ne_bytes());
        }
        if let Some(gw) = &route.gateway {
            push_nla(&mut buf, RTA_GATEWAY, gw);
        }
        if let Some(via) = &route.via {
            push_nla(&mut buf, RTA_VIA, via);
        }
    }
    if let Some(prio) = route.priority {
        push_nla(&mut buf, RTA_PRIORITY, &prio.to_ne_bytes());
    }
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_link_set_up_msg(
    seq: u32,
    pid: u32,
    if_index: u32,
) -> Result<Vec<u8>, HostNetError> {
    let raw_idx = i32::try_from(if_index)
        .ok()
        .filter(|&idx| idx > 0)
        .ok_or_else(|| HostNetError::Route(format!("invalid interface index {if_index}")))?;
    let mut buf = begin_nlmsg(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
        IFINFOMSG_HDRLEN,
    );
    buf.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    buf.extend_from_slice(&raw_idx.to_ne_bytes());
    buf.extend_from_slice(&IFF_UP.to_ne_bytes());
    buf.extend_from_slice(&IFF_UP.to_ne_bytes());
    finalize_nlmsg(&mut buf);
    Ok(buf)
}

pub(crate) fn build_addr_dump_msg(seq: u32, pid: u32, family: IpFamily, if_index: u32) -> Vec<u8> {
    let mut buf = begin_nlmsg(
        RTM_GETADDR,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        pid,
        IFADDRMSG_HDRLEN,
    );
    buf.extend_from_slice(&[family.af(), 0, 0, 0]);
    buf.extend_from_slice(&if_index.to_ne_bytes());
    finalize_nlmsg(&mut buf);
    buf
}

fn build_addr_v4_msg(seq: u32, pid: u32, if_index: u32, net: Ipv4Net, add: bool) -> Vec<u8> {
    let (msg_type, nl_flags) = if add {
        (
            RTM_NEWADDR,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        )
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
    };
    let mut buf = begin_nlmsg(msg_type, nl_flags, seq, pid, IFADDRMSG_HDRLEN + 24);
    buf.extend_from_slice(&[AF_INET, net.prefix_len(), 0, RT_SCOPE_UNIVERSE]);
    buf.extend_from_slice(&if_index.to_ne_bytes());
    let octets = net.addr().octets();
    push_nla(&mut buf, IFA_LOCAL, &octets);
    push_nla(&mut buf, IFA_ADDRESS, &octets);
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_addr_replace_v4_msg(
    seq: u32,
    pid: u32,
    if_index: u32,
    net: Ipv4Net,
) -> Vec<u8> {
    build_addr_v4_msg(seq, pid, if_index, net, true)
}

pub(crate) fn build_addr_del_v4_msg(seq: u32, pid: u32, if_index: u32, net: Ipv4Net) -> Vec<u8> {
    build_addr_v4_msg(seq, pid, if_index, net, false)
}

fn build_addr_v6_msg(seq: u32, pid: u32, if_index: u32, net: Ipv6Net, add: bool) -> Vec<u8> {
    let (msg_type, nl_flags, ifa_flags) = if add {
        (
            RTM_NEWADDR,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            IFA_F_NODAD,
        )
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, 0u32)
    };
    let mut buf = begin_nlmsg(msg_type, nl_flags, seq, pid, IFADDRMSG_HDRLEN + 48);
    buf.extend_from_slice(&[
        AF_INET6,
        net.prefix_len(),
        ifa_flags as u8,
        RT_SCOPE_UNIVERSE,
    ]);
    buf.extend_from_slice(&if_index.to_ne_bytes());
    let octets = net.addr().octets();
    push_nla(&mut buf, IFA_LOCAL, &octets);
    push_nla(&mut buf, IFA_ADDRESS, &octets);
    if add {
        push_nla(&mut buf, IFA_FLAGS, &IFA_F_NODAD.to_ne_bytes());
    }
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_addr_replace_v6_msg(
    seq: u32,
    pid: u32,
    if_index: u32,
    net: Ipv6Net,
) -> Vec<u8> {
    build_addr_v6_msg(seq, pid, if_index, net, true)
}

pub(crate) fn build_addr_del_v6_msg(seq: u32, pid: u32, if_index: u32, net: Ipv6Net) -> Vec<u8> {
    build_addr_v6_msg(seq, pid, if_index, net, false)
}

pub(crate) fn build_rule_dump_msg(seq: u32, pid: u32, family: IpFamily) -> Vec<u8> {
    let mut buf = begin_nlmsg(
        RTM_GETRULE,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        pid,
        FIB_RULE_HDRLEN,
    );
    buf.push(family.af());
    buf.resize(NLMSG_HDRLEN + FIB_RULE_HDRLEN, 0);
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_rule_msg(seq: u32, pid: u32, add: bool, spec: &FibRuleSpec) -> Vec<u8> {
    let (msg_type, flags) = if add {
        (
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        )
    } else {
        (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let hdr_table = match spec.table {
        Some(t) if t < 256 => t as u8,
        _ => 0,
    };
    let mut buf = begin_nlmsg(msg_type, flags, seq, pid, FIB_RULE_HDRLEN + 48);
    buf.extend_from_slice(&[
        spec.family.af(),
        0, // dst_len
        0, // src_len
        0, // tos
        hdr_table,
        0, // res1
        0, // res2
        spec.action,
    ]);
    buf.extend_from_slice(&0u32.to_ne_bytes()); // flags
    push_nla(&mut buf, FRA_PRIORITY, &spec.priority.to_ne_bytes());
    if let Some((mark, mask)) = spec.fwmark {
        push_nla(&mut buf, FRA_FWMARK, &mark.to_ne_bytes());
        push_nla(&mut buf, FRA_FWMASK, &mask.to_ne_bytes());
    }
    if let Some(sup) = spec.suppress_prefixlen {
        push_nla(&mut buf, FRA_SUPPRESS_PREFIXLEN, &sup.to_ne_bytes());
    }
    if let Some(t) = spec.table
        && t >= 256
    {
        push_nla(&mut buf, FRA_TABLE, &t.to_ne_bytes());
    }
    finalize_nlmsg(&mut buf);
    buf
}

pub(crate) fn build_link_del_msg(
    seq: u32,
    pid: u32,
    if_name: &str,
) -> Result<Vec<u8>, HostNetError> {
    if if_name.is_empty()
        || if_name.len() > 15
        || if_name.starts_with('-')
        || !if_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(HostNetError::Route(format!(
            "refusing netlink link_del for invalid interface name {if_name:?}"
        )));
    }
    let mut buf = begin_nlmsg(
        RTM_DELLINK,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
        IFINFOMSG_HDRLEN + 24,
    );
    // `struct ifinfomsg` is 16 zero bytes (ifi_family = AF_UNSPEC = 0, ifi_index = 0 -> match IFLA_IFNAME).
    buf.resize(NLMSG_HDRLEN + IFINFOMSG_HDRLEN, 0);
    let mut cstr = Vec::with_capacity(if_name.len() + 1);
    cstr.extend_from_slice(if_name.as_bytes());
    cstr.push(0);
    push_nla(&mut buf, IFLA_IFNAME, &cstr);
    finalize_nlmsg(&mut buf);
    Ok(buf)
}

pub(crate) fn parse_nlmsgs(buf: &[u8]) -> Result<Vec<NlFrame<'_>>, NetlinkDecodeError> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        let remaining = buf.len() - offset;
        if remaining < NLMSG_HDRLEN {
            return Err(NetlinkDecodeError::TruncatedHeader { offset, remaining });
        }
        let hdr = &buf[offset..offset + NLMSG_HDRLEN];
        let raw_len = read_u32_ne(&hdr[0..4]);
        let msg_len = raw_len as usize;
        if msg_len < NLMSG_HDRLEN || msg_len > remaining {
            return Err(NetlinkDecodeError::InvalidLength {
                offset,
                len: raw_len,
                remaining,
            });
        }
        let msg_type = read_u16_ne(&hdr[4..6]);
        let flags = read_u16_ne(&hdr[6..8]);
        let seq = read_u32_ne(&hdr[8..12]);
        let pid = read_u32_ne(&hdr[12..16]);
        let payload = &buf[offset + NLMSG_HDRLEN..offset + msg_len];
        frames.push(NlFrame {
            msg_type,
            flags,
            seq,
            pid,
            payload,
        });
        let Some(aligned) = checked_align4(msg_len) else {
            break;
        };
        let Some(next) = offset.checked_add(aligned) else {
            break;
        };
        if next >= buf.len() {
            break;
        }
        offset = next;
    }
    Ok(frames)
}

pub(crate) fn parse_nlas(payload: &[u8]) -> Result<Vec<(u16, &[u8])>, NetlinkDecodeError> {
    let mut nlas = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let remaining = payload.len() - pos;
        if remaining < NLA_HDRLEN {
            return Err(NetlinkDecodeError::TruncatedHeader {
                offset: pos,
                remaining,
            });
        }
        let hdr = &payload[pos..pos + NLA_HDRLEN];
        let raw_len = read_u16_ne(&hdr[0..2]);
        let nla_len = raw_len as usize;
        if nla_len < NLA_HDRLEN || nla_len > remaining {
            return Err(NetlinkDecodeError::InvalidLength {
                offset: pos,
                len: u32::from(raw_len),
                remaining,
            });
        }
        let nla_type = read_u16_ne(&hdr[2..4]) & NLA_TYPE_MASK;
        let val = &payload[pos + NLA_HDRLEN..pos + nla_len];
        nlas.push((nla_type, val));
        let aligned = align4(nla_len);
        let Some(next) = pos.checked_add(aligned) else {
            break;
        };
        if next >= payload.len() {
            break;
        }
        pos = next;
    }
    Ok(nlas)
}

fn extract_extack_msg(tlvs: &[u8]) -> Option<String> {
    let nlas = parse_nlas(tlvs).ok()?;
    for (kind, val) in nlas {
        if kind == NLMSGERR_ATTR_MSG {
            let trimmed = match val.iter().position(|&b| b == 0) {
                Some(idx) => &val[..idx],
                None => val,
            };
            if !trimmed.is_empty() {
                return Some(String::from_utf8_lossy(trimmed).into_owned());
            }
            break;
        }
    }
    None
}

pub(crate) fn parse_nlmsg_error(
    flags: u16,
    payload: &[u8],
) -> Result<NlErrorReply, NetlinkDecodeError> {
    const MIN_LEN: usize = 4 + NLMSG_HDRLEN;
    if payload.len() < MIN_LEN {
        return Err(NetlinkDecodeError::TruncatedPayload {
            expected: MIN_LEN,
            actual: payload.len(),
        });
    }
    let raw_err = read_i32_ne(&payload[0..4]);
    if raw_err > 0 {
        return Err(NetlinkDecodeError::InvalidErrorCode(raw_err));
    }
    let errno = if raw_err < 0 {
        raw_err.checked_neg().unwrap_or(22)
    } else {
        0
    };
    let orig_len = read_u32_ne(&payload[4..8]) as usize;
    let orig_seq = read_u32_ne(&payload[12..16]);
    let orig_pid = read_u32_ne(&payload[16..20]);

    let mut extack = None;
    if (flags & NLM_F_ACK_TLVS) != 0 {
        let tlv_offset = if (flags & NLM_F_CAPPED) != 0 || raw_err == 0 {
            Some(MIN_LEN)
        } else if orig_len >= NLMSG_HDRLEN {
            checked_align4(orig_len).and_then(|aligned| 4usize.checked_add(aligned))
        } else {
            None
        };
        if let Some(off) = tlv_offset
            && off < payload.len()
        {
            extack = extract_extack_msg(&payload[off..]);
        }
    }

    Ok(NlErrorReply {
        errno,
        orig_seq,
        orig_pid,
        extack,
    })
}

pub(crate) fn parse_rule_msg(payload: &[u8]) -> Result<FibRule, NetlinkDecodeError> {
    if payload.len() < FIB_RULE_HDRLEN {
        return Err(NetlinkDecodeError::TruncatedPayload {
            expected: FIB_RULE_HDRLEN,
            actual: payload.len(),
        });
    }
    let family =
        IpFamily::from_af(payload[0]).ok_or(NetlinkDecodeError::InvalidFamily(payload[0]))?;
    let dst_len = payload[1];
    let src_len = payload[2];
    let tos = payload[3];
    let hdr_table = payload[4];
    let action = payload[7];
    let flags = read_u32_ne(&payload[8..12]);

    let mut priority = 0u32;
    let mut table = u32::from(hdr_table);
    let mut fwmark = None;
    let mut fwmask = None;
    let mut suppress_prefixlen = None;
    let mut has_selectors = dst_len != 0 || src_len != 0 || tos != 0 || flags != 0;

    // Strict allowlist: only known non-selector metadata and exact-length core rule attrs are
    // accepted cleanly; any existing/future selector (`FRA_FLOW`, `FRA_TUN_ID`, `FRA_DSCP`,
    // `FRA_FLOWLABEL`, etc.) or length mismatch sets `has_selectors = true`.
    for (kind, val) in parse_nlas(&payload[FIB_RULE_HDRLEN..])? {
        match kind {
            FRA_PRIORITY if val.len() == 4 => priority = read_u32_ne(val),
            FRA_TABLE if val.len() == 4 => table = read_u32_ne(val),
            FRA_FWMARK if val.len() == 4 => fwmark = Some(read_u32_ne(val)),
            FRA_FWMASK if val.len() == 4 => fwmask = Some(read_u32_ne(val)),
            FRA_SUPPRESS_PREFIXLEN if val.len() == 4 => {
                let raw = read_u32_ne(val);
                suppress_prefixlen = (raw != FRA_SUPPRESS_PREFIXLEN_NONE).then_some(raw);
            }
            FRA_SUPPRESS_IFGROUP if val.len() == 4 => {
                if read_u32_ne(val) != u32::MAX {
                    has_selectors = true;
                }
            }
            FRA_PAD => {}
            FRA_PROTOCOL if val.len() == 1 => {}
            _ => has_selectors = true,
        }
    }

    Ok(FibRule {
        family,
        priority,
        action,
        table,
        fwmark,
        fwmask,
        suppress_prefixlen,
        has_selectors,
    })
}

pub(crate) fn parse_route_msg(payload: &[u8]) -> Result<Option<DumpedRoute>, NetlinkDecodeError> {
    if payload.len() < RTMSG_HDRLEN {
        return Err(NetlinkDecodeError::TruncatedPayload {
            expected: RTMSG_HDRLEN,
            actual: payload.len(),
        });
    }
    let family =
        IpFamily::from_af(payload[0]).ok_or(NetlinkDecodeError::InvalidFamily(payload[0]))?;
    let dst_len = payload[1];
    let src_len = payload[2];
    let tos = payload[3];
    let hdr_table = payload[4];
    let route_type = payload[7];
    let flags = read_u32_ne(&payload[8..12]);
    if (flags & RTM_F_CLONED) != 0 {
        return Ok(None);
    }

    let addr_len = family.addr_len();
    let mut table = u32::from(hdr_table);
    let mut dst = None;
    let mut src = None;
    let mut oif = None;
    let mut gateway = None;
    let mut via = None;
    let mut multipath = None;
    let mut priority = None;
    let mut nh_id = None;
    let mut has_extra_nexthop = false;

    for (kind, val) in parse_nlas(&payload[RTMSG_HDRLEN..])? {
        match kind {
            RTA_TABLE if val.len() == 4 => table = read_u32_ne(val),
            RTA_DST if val.len() == addr_len => dst = Some(val.to_vec()),
            RTA_SRC if val.len() == addr_len => src = Some(val.to_vec()),
            RTA_OIF if val.len() == 4 => oif = Some(read_u32_ne(val)),
            RTA_GATEWAY if val.len() == addr_len => gateway = Some(val.to_vec()),
            RTA_PRIORITY if val.len() == 4 => priority = Some(read_u32_ne(val)),
            RTA_NH_ID if val.len() == 4 => {
                nh_id = Some(read_u32_ne(val));
                has_extra_nexthop = true;
            }
            RTA_VIA if !val.is_empty() => {
                via = Some(val.to_vec());
                has_extra_nexthop = true;
            }
            RTA_MULTIPATH if !val.is_empty() => {
                multipath = Some(val.to_vec());
                has_extra_nexthop = true;
            }
            RTA_MULTIPATH | RTA_VIA | RTA_NH_ID => has_extra_nexthop = true,
            _ => {}
        }
    }

    let max_bits = family.max_prefix_len();
    if dst_len > max_bits
        || src_len > max_bits
        || (dst_len > 0 && dst.is_none())
        || (src_len > 0 && src.is_none())
    {
        return Err(NetlinkDecodeError::InvalidRoutePrefix {
            family,
            dst_len,
            src_len,
        });
    }

    Ok(Some(DumpedRoute {
        family,
        dst_len,
        src_len,
        tos,
        table,
        route_type,
        dst,
        src,
        oif,
        gateway,
        via,
        multipath,
        priority,
        nh_id,
        has_extra_nexthop,
    }))
}

pub(crate) fn parse_addr_msg_v4(
    payload: &[u8],
    want_if_index: u32,
) -> Result<Option<Ipv4Net>, NetlinkDecodeError> {
    if payload.len() < IFADDRMSG_HDRLEN {
        return Err(NetlinkDecodeError::TruncatedPayload {
            expected: IFADDRMSG_HDRLEN,
            actual: payload.len(),
        });
    }
    if payload[0] != AF_INET {
        return Ok(None);
    }
    let prefix_len = payload[1];
    let mut ifa_flags = u32::from(payload[2]);
    let if_index = read_u32_ne(&payload[4..8]);
    if if_index != want_if_index {
        return Ok(None);
    }
    let mut local_ip: Option<core::net::Ipv4Addr> = None;
    let mut addr_ip: Option<core::net::Ipv4Addr> = None;
    for (kind, val) in parse_nlas(&payload[IFADDRMSG_HDRLEN..])? {
        match kind {
            IFA_LOCAL if val.len() == 4 => {
                local_ip = Some(core::net::Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            IFA_ADDRESS if val.len() == 4 => {
                addr_ip = Some(core::net::Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            IFA_FLAGS if val.len() == 4 => {
                ifa_flags = read_u32_ne(val);
            }
            _ => {}
        }
    }
    if (ifa_flags & IFA_F_DADFAILED) != 0 {
        return Ok(None);
    }
    let Some(ip) = local_ip.or(addr_ip) else {
        return Ok(None);
    };
    if let (Some(loc), Some(peer)) = (local_ip, addr_ip)
        && loc != peer
    {
        // A point-to-point peer address (`local != address`) does not match a host `/32` self address.
        return Ok(None);
    }
    let Ok(net) = Ipv4Net::new(ip, prefix_len) else {
        return Err(NetlinkDecodeError::InvalidRoutePrefix {
            family: IpFamily::V4,
            dst_len: prefix_len,
            src_len: 0,
        });
    };
    Ok(Some(net))
}

pub(crate) fn parse_addr_msg_v6(
    payload: &[u8],
    want_if_index: u32,
) -> Result<Option<Ipv6Net>, NetlinkDecodeError> {
    if payload.len() < IFADDRMSG_HDRLEN {
        return Err(NetlinkDecodeError::TruncatedPayload {
            expected: IFADDRMSG_HDRLEN,
            actual: payload.len(),
        });
    }
    if payload[0] != AF_INET6 {
        return Ok(None);
    }
    let prefix_len = payload[1];
    let mut ifa_flags = u32::from(payload[2]);
    let if_index = read_u32_ne(&payload[4..8]);
    if if_index != want_if_index {
        return Ok(None);
    }
    let mut local_ip: Option<core::net::Ipv6Addr> = None;
    let mut addr_ip: Option<core::net::Ipv6Addr> = None;
    for (kind, val) in parse_nlas(&payload[IFADDRMSG_HDRLEN..])? {
        match kind {
            IFA_LOCAL if val.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(val);
                local_ip = Some(core::net::Ipv6Addr::from(octets));
            }
            IFA_ADDRESS if val.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(val);
                addr_ip = Some(core::net::Ipv6Addr::from(octets));
            }
            IFA_FLAGS if val.len() == 4 => {
                ifa_flags = read_u32_ne(val);
            }
            _ => {}
        }
    }
    if (ifa_flags & IFA_F_DADFAILED) != 0 {
        return Ok(None);
    }
    let Some(ip) = local_ip.or(addr_ip) else {
        return Ok(None);
    };
    if let (Some(loc), Some(peer)) = (local_ip, addr_ip)
        && loc != peer
    {
        return Ok(None);
    }
    let Ok(net) = Ipv6Net::new(ip, prefix_len) else {
        return Err(NetlinkDecodeError::InvalidRoutePrefix {
            family: IpFamily::V6,
            dst_len: prefix_len,
            src_len: 0,
        });
    };
    Ok(Some(net))
}

fn parse_nlas_lossy(mut slice: &[u8]) -> Vec<(u16, &[u8])> {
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

fn parse_cstr_lossy(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Lock-free ring of `NETLINK_ROUTE` `nl_pid` port IDs bound by our own `LinuxNetlinkBackend`
/// command socket(s).
///
/// When `LinuxNetlinkBackend` mutates routes, addresses, links, or RPDB rules (including stale
/// prunes or partial-failure rollbacks), the Linux kernel broadcasts multicast notifications whose
/// `nlmsghdr.nlmsg_pid` equals the requesting socket's `bound_addr.nl_pid`. Because
/// `HostTamperSocket` is `connect()`ed strictly to the kernel (`nl_pid = 0`) and verifies
/// `src.nl_pid == 0`, user-space processes cannot spoof multicast datagrams onto it; ignoring
/// frames whose `nlmsg_pid` matches our own backend socket eliminates all self-triggered tamper
/// wakeups (`0 Hz`) while never dropping concurrent external or kernel-originated (`nlmsg_pid == 0`)
/// events.
#[derive(Debug, Default)]
pub struct OwnNetlinkPids {
    slots: [AtomicU32; 4],
    next: AtomicUsize,
}

impl OwnNetlinkPids {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record(&self, pid: u32) {
        if pid == 0 || self.contains(pid) {
            return;
        }
        let idx = self.next.fetch_add(1, Ordering::AcqRel) % self.slots.len();
        self.slots[idx].store(pid, Ordering::Release);
    }

    pub(crate) fn contains(&self, pid: u32) -> bool {
        pid != 0 && self.slots.iter().any(|s| s.load(Ordering::Acquire) == pid)
    }

    pub(crate) fn remove(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        for slot in &self.slots {
            let _ = slot.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}

/// Pure-Rust classifier for RTNETLINK multicast tamper/loss notifications affecting the managed
/// TUN interface (`if_name` / `tun_if_index`), `table 5280` routes, or Keelscale RPDB rules
/// (`5240..=5267`). Never fires on `RTM_NEWADDR`, `RTM_NEWROUTE`, `RTM_NEWRULE`, `IFF_UP` link
/// notifications, or self-originated `RTM_DEL*` notifications matching `own_pids`.
#[derive(Clone, Debug)]
pub(crate) struct TamperFilter {
    if_name: String,
    tun_if_index: Option<u32>,
    own_pids: Arc<OwnNetlinkPids>,
}

impl TamperFilter {
    pub(crate) fn new(if_name: String, tun_if_index: Option<u32>) -> Self {
        Self::with_own_pids(if_name, tun_if_index, Arc::new(OwnNetlinkPids::new()))
    }

    pub(crate) fn with_own_pids(
        if_name: String,
        tun_if_index: Option<u32>,
        own_pids: Arc<OwnNetlinkPids>,
    ) -> Self {
        Self {
            if_name,
            tun_if_index: tun_if_index.filter(|&i| i != 0),
            own_pids,
        }
    }

    pub(crate) fn if_name(&self) -> &str {
        &self.if_name
    }

    pub(crate) fn set_if_index(&mut self, tun_if_index: Option<u32>) {
        self.tun_if_index = tun_if_index.filter(|&i| i != 0);
    }

    #[cfg(test)]
    pub(crate) fn if_index(&self) -> Option<u32> {
        self.tun_if_index
    }

    pub(crate) fn ingest_frame(&mut self, msg_type: u16, payload: &[u8], is_own_pid: bool) -> bool {
        match msg_type {
            RTM_NEWLINK => {
                if payload.len() < IFINFOMSG_HDRLEN {
                    return false;
                }
                let raw_idx = read_i32_ne(&payload[4..8]);
                if raw_idx <= 0 {
                    return false;
                }
                let idx = raw_idx as u32;
                let ifi_flags = read_u32_ne(&payload[8..12]);
                let nla_name = parse_nlas_lossy(&payload[IFINFOMSG_HDRLEN..])
                    .into_iter()
                    .find(|(t, _)| *t == IFLA_IFNAME)
                    .map(|(_, v)| parse_cstr_lossy(v));
                if let Some(name) = nla_name.as_deref() {
                    if name == self.if_name {
                        self.tun_if_index = Some(idx);
                        return !is_own_pid && (ifi_flags & IFF_UP) == 0;
                    }
                    if !is_own_pid && self.tun_if_index == Some(idx) {
                        self.tun_if_index = None;
                        return true;
                    }
                    return false;
                }
                !is_own_pid && self.tun_if_index == Some(idx) && (ifi_flags & IFF_UP) == 0
            }
            _ if is_own_pid => false,
            RTM_DELLINK => {
                if payload.len() < IFINFOMSG_HDRLEN {
                    return false;
                }
                let raw_idx = read_i32_ne(&payload[4..8]);
                if raw_idx <= 0 {
                    return false;
                }
                let idx = raw_idx as u32;
                let matches_name = parse_nlas_lossy(&payload[IFINFOMSG_HDRLEN..])
                    .into_iter()
                    .find(|(t, _)| *t == IFLA_IFNAME)
                    .is_some_and(|(_, v)| parse_cstr_lossy(v) == self.if_name);
                if self.tun_if_index == Some(idx) || matches_name {
                    self.tun_if_index = None;
                    return true;
                }
                false
            }
            RTM_DELADDR => {
                if payload.len() < IFADDRMSG_HDRLEN {
                    return false;
                }
                let family = payload[0];
                let scope = payload[3];
                if !matches!(family, AF_INET | AF_INET6) || scope >= RT_SCOPE_LINK {
                    return false;
                }
                let ifa_index = read_u32_ne(&payload[4..8]);
                if ifa_index == 0 {
                    return false;
                }
                if self.tun_if_index == Some(ifa_index) {
                    return true;
                }
                if self.tun_if_index.is_none() && family == AF_INET {
                    let label = parse_nlas_lossy(&payload[IFADDRMSG_HDRLEN..])
                        .into_iter()
                        .find(|(t, _)| *t == IFA_LABEL)
                        .map(|(_, v)| parse_cstr_lossy(v));
                    if let Some(label_str) = label.as_deref() {
                        let base = label_str.split(':').next().unwrap_or(label_str);
                        if base == self.if_name {
                            self.tun_if_index = Some(ifa_index);
                            return true;
                        }
                    }
                }
                false
            }
            RTM_DELROUTE => {
                if payload.len() < RTMSG_HDRLEN {
                    return false;
                }
                let family = payload[0];
                if !matches!(family, AF_INET | AF_INET6) {
                    return false;
                }
                let rtm_flags = read_u32_ne(&payload[8..12]);
                if (rtm_flags & RTM_F_CLONED) != 0 {
                    return false;
                }
                let mut table = u32::from(payload[4]);
                for (t, v) in parse_nlas_lossy(&payload[RTMSG_HDRLEN..]) {
                    if t == RTA_TABLE && v.len() == 4 {
                        table = read_u32_ne(v);
                    }
                }
                table == crate::linux::KEEL_ROUTE_TABLE_ID
            }
            RTM_DELRULE => {
                if payload.len() < FIB_RULE_HDRLEN {
                    return false;
                }
                let family = payload[0];
                if !matches!(family, AF_INET | AF_INET6) {
                    return false;
                }
                let mut priority = 0u32;
                for (t, v) in parse_nlas_lossy(&payload[FIB_RULE_HDRLEN..]) {
                    if t == FRA_PRIORITY && v.len() == 4 {
                        priority = read_u32_ne(v);
                    }
                }
                matches!(priority, 5240 | 5245 | 5260 | 5265 | 5266 | 5267)
            }
            _ => false,
        }
    }

    pub(crate) fn ingest_packet(&mut self, buf: &[u8]) -> bool {
        let mut tampered = false;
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
            let msg_type = read_u16_ne(&hdr[4..6]);
            let nlmsg_pid = read_u32_ne(&hdr[12..16]);
            let payload = &buf[offset + NLMSG_HDRLEN..offset + msg_len];
            if self.ingest_frame(msg_type, payload, self.own_pids.contains(nlmsg_pid)) {
                tampered = true;
            }
            let Some(aligned) = checked_align4(msg_len) else {
                break;
            };
            let Some(next) = offset.checked_add(aligned) else {
                break;
            };
            offset = next;
        }
        tampered
    }
}

/// Unstable fuzzing entry point for the pure-Rust RTNETLINK wire parsers (`ts_host_net-fuzz`).
#[doc(hidden)]
pub mod fuzz {
    use super::*;

    /// Drive all pure-Rust RTNETLINK frame, NLA, route, rule, address, and tamper-detection parsers
    /// on untrusted bytes.
    pub fn fuzz_netlink_wire(data: &[u8]) {
        if let Ok(frames) = parse_nlmsgs(data) {
            for frame in frames {
                assert!(frame.payload.len() <= data.len());
                drop(parse_nlas(frame.payload));
                drop(parse_nlmsg_error(frame.flags, frame.payload));
                drop(parse_rule_msg(frame.payload));
                if let Ok(Some(route)) = parse_route_msg(frame.payload) {
                    let del = build_dumped_route_del_msg(1, 1, &route);
                    assert!(parse_nlmsgs(&del).is_ok());
                }
                drop(parse_addr_msg_v4(frame.payload, 2));
                drop(parse_addr_msg_v6(frame.payload, 2));
            }
        }
        // Direct payload entry points so fuzzing reaches deep NLA decoders immediately.
        drop(parse_nlas(data));
        drop(parse_nlmsg_error(NLM_F_CAPPED | NLM_F_ACK_TLVS, data));
        drop(parse_rule_msg(data));
        drop(parse_route_msg(data));
        drop(parse_addr_msg_v4(data, 2));
        drop(parse_addr_msg_v6(data, 2));

        let mut tamper = TamperFilter::new("keel0".to_string(), Some(2));
        let _ = tamper.ingest_packet(data);
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod sys;

#[cfg(test)]
mod tests;
