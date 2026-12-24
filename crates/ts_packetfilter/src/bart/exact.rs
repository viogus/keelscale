//! Hash-indexed fast path for rules with fully-specified source addresses.
//!
//! A rule whose source prefixes are all single addresses, holds no capabilities, and whose
//! destination sections can be checked directly (including arbitrary port ranges for
//! port-carrying protocols) can be matched from a per-source candidate list instead of walking
//! the BART tries. The index is only used to return an early answer when the matching rule has
//! a lower id than every rule left for the general lookup, preserving first-match ordering.

use core::net::IpAddr;
use core::ops::RangeInclusive;

use alloc::vec::Vec;
use hashbrown::HashMap;
use hashbrown::hash_map::Entry;
use smallvec::SmallVec;

use crate::{DstMatch, IpProto, PacketInfo, Rule};

/// Structural accounting for one source-map entry (key, bucket, bitset metadata).
const SRC_ENTRY_STRUCTURAL_WORDS: usize = 8;
/// Structural accounting for one compiled rule slot.
const RULE_STRUCTURAL_WORDS: usize = 10;
/// Structural accounting per protocol in a compiled rule.
const PROTO_STRUCTURAL_WORDS: usize = 1;
/// Structural accounting for one destination section in a compiled rule.
const DST_STRUCTURAL_WORDS: usize = 4;
/// Structural accounting per destination prefix in a compiled rule.
const PREFIX_STRUCTURAL_WORDS: usize = 5;

fn is_full_prefix(pfx: &ipnet::IpNet) -> bool {
    let full = if pfx.addr().is_ipv4() { 32 } else { 128 };
    pfx.prefix_len() == full
}

/// Whether `rule` can be represented by a compiled destination matcher.
///
/// Rules with capabilities or empty sections stay in the general BART path. Source prefixes
/// may be arbitrary CIDRs; callers route all-exact sources to the hash index and
/// wildcard/CIDR sources to the bounded wildcard list. Destination prefixes and port ranges
/// may also be arbitrary.
pub(super) fn dst_matches_compilable(rule: &Rule) -> bool {
    if !rule.src.caps.is_empty()
        || rule.src.pfxs.is_empty()
        || rule.dst.is_empty()
        || rule.protos.is_empty()
    {
        return false;
    }
    let non_icmp_portless = rule
        .protos
        .iter()
        .any(|proto| *proto != IpProto::ICMP && *proto != IpProto::ICMPV6 && !proto.is_port_ful());
    for dst in &rule.dst {
        if dst.ips.is_empty() {
            return false;
        }
        // Arbitrary port ranges are fine for port-ful protocols; ICMP ignores ports; any
        // other portless protocol only matches an all-ports rule (Go's
        // `matchProtoAndIPsOnlyIfAllPorts`).
        let all_ports = *dst.ports.start() == 0 && *dst.ports.end() == u16::MAX;
        if non_icmp_portless && !all_ports {
            return false;
        }
    }
    true
}

/// Whether `rule` can be represented by the source-keyed exact-address fast index.
pub fn is_exact_rule(rule: &Rule) -> bool {
    dst_matches_compilable(rule) && rule.src.pfxs.iter().all(is_full_prefix)
}

/// Whether `rule` has at least one non-exact source prefix and can be compiled for the
/// bounded wildcard-source fast path.
pub(super) fn is_wildcard_rule(rule: &Rule) -> bool {
    dst_matches_compilable(rule) && rule.src.pfxs.iter().any(|pfx| !is_full_prefix(pfx))
}

#[derive(Debug, Clone)]
struct CompiledDstMatch {
    ports: RangeInclusive<u16>,
    ips: SmallVec<[ipnet::IpNet; 1]>,
}

impl CompiledDstMatch {
    #[inline]
    fn matches(&self, info: &PacketInfo, proto: IpProto) -> bool {
        let port_ok = if proto.is_port_ful() {
            self.ports.contains(&info.port)
        } else if proto == IpProto::ICMP || proto == IpProto::ICMPV6 {
            true
        } else {
            *self.ports.start() == 0 && *self.ports.end() == u16::MAX
        };
        port_ok && self.ips.iter().any(|pfx| pfx.contains(&info.dst))
    }
}

#[derive(Debug, Clone)]
pub(super) struct CompiledRule {
    protos: SmallVec<[IpProto; 4]>,
    dst: SmallVec<[CompiledDstMatch; 2]>,
}

impl CompiledRule {
    pub(super) fn from_rule(rule: &Rule) -> Self {
        Self {
            protos: rule.protos.iter().copied().collect(),
            dst: rule
                .dst
                .iter()
                .map(|dst: &DstMatch| CompiledDstMatch {
                    ports: dst.ports.clone(),
                    ips: dst.ips.iter().copied().collect(),
                })
                .collect(),
        }
    }

    #[inline]
    pub(super) fn matches(&self, info: &PacketInfo) -> bool {
        self.protos.contains(&info.ip_proto)
            && self.dst.iter().any(|dst| dst.matches(info, info.ip_proto))
    }

    pub(super) fn structural_words(&self) -> usize {
        RULE_STRUCTURAL_WORDS
            .saturating_add(self.protos.len().saturating_mul(PROTO_STRUCTURAL_WORDS))
            .saturating_add(
                self.dst
                    .iter()
                    .map(|dst| {
                        DST_STRUCTURAL_WORDS
                            .saturating_add(dst.ips.len().saturating_mul(PREFIX_STRUCTURAL_WORDS))
                    })
                    .fold(0usize, usize::saturating_add),
            )
    }
}

/// Per-source candidate map for rules with exact source addresses.
#[derive(Debug, Clone, Default)]
pub struct ExactRuleIndex {
    /// Maps each exact source address to the sorted rule ids that can match from it.
    srcs: HashMap<IpAddr, SmallVec<[u32; 2]>>,
    /// Compiled matcher per rule id; `None` when the slot has no indexed rule.
    rules: Vec<Option<CompiledRule>>,
    structural_words: usize,
}

impl ExactRuleIndex {
    /// Cumulative allocated words (bitsets plus estimated map overhead) for budget checks.
    pub fn bitset_words(&self) -> usize {
        self.structural_words
    }

    pub fn insert_rule(&mut self, rule_id: usize, rule: &Rule) {
        let compiled = CompiledRule::from_rule(rule);
        self.structural_words = self
            .structural_words
            .saturating_add(compiled.structural_words());
        if self.rules.len() <= rule_id {
            self.rules.resize_with(rule_id + 1, || None);
        }
        self.rules[rule_id] = Some(compiled);

        // Rule ids are bounded by the filter's bitset budget, which is far below `u32::MAX`.
        let rule_u32 = u32::try_from(rule_id).unwrap_or(u32::MAX);
        // A single exact ACL commonly carries thousands of /32 sources; grow the map once
        // rather than paying repeated rehash/reallocation costs during insertion.
        self.srcs.reserve(rule.src.pfxs.len());
        for pfx in &rule.src.pfxs {
            let addr = pfx.addr();
            match self.srcs.entry(addr) {
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    if let Err(pos) = entry.binary_search(&rule_u32) {
                        entry.insert(pos, rule_u32);
                    }
                }
                Entry::Vacant(vacant) => {
                    let mut entry = SmallVec::new();
                    entry.push(rule_u32);
                    self.structural_words = self
                        .structural_words
                        .saturating_add(SRC_ENTRY_STRUCTURAL_WORDS);
                    vacant.insert(entry);
                }
            }
        }
    }

    pub fn remove_rule(&mut self, rule_id: usize, rule: &Rule) {
        let rule_u32 = u32::try_from(rule_id).unwrap_or(u32::MAX);
        for pfx in &rule.src.pfxs {
            let addr = pfx.addr();
            let empty = if let Some(entry) = self.srcs.get_mut(&addr) {
                if let Ok(pos) = entry.binary_search(&rule_u32) {
                    entry.remove(pos);
                }
                entry.is_empty()
            } else {
                false
            };
            if empty {
                self.srcs.remove(&addr);
                self.structural_words = self
                    .structural_words
                    .saturating_sub(SRC_ENTRY_STRUCTURAL_WORDS);
            }
        }

        if let Some(slot) = self.rules.get_mut(rule_id)
            && let Some(compiled) = slot.take()
        {
            self.structural_words = self
                .structural_words
                .saturating_sub(compiled.structural_words());
        }
    }

    /// Return the first fast-matched rule id if it precedes every inexact rule.
    pub fn match_first(&self, info: &PacketInfo, min_inexact_rule_id: usize) -> Option<usize> {
        if self.srcs.is_empty() {
            return None;
        }
        let src_matches = self.srcs.get(&info.src)?;

        // Walk candidates in rule-id order and return the first one whose compiled matcher
        // accepts the packet. Anything at or above the first inexact rule needs the general
        // lookup (which can account for caps and lower-id wildcard-source rules).
        for &rule_id in src_matches {
            let rule_id = rule_id as usize;
            if rule_id >= min_inexact_rule_id {
                break;
            }
            if self
                .rules
                .get(rule_id)
                .and_then(Option::as_ref)
                .is_some_and(|rule| rule.matches(info))
            {
                return Some(rule_id);
            }
        }
        None
    }

    pub fn clear(&mut self) {
        self.srcs.clear();
        self.rules.clear();
        self.structural_words = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;
    use crate::bart::BartFilter;
    use crate::{Filter, L4Header, PacketInfo, Rule};

    fn rule_with_cap(cap: bool, dst: &str, port: u16) -> Rule {
        Rule {
            src: crate::SrcMatch {
                pfxs: vec!["100.64.1.77/32".parse().unwrap()],
                caps: if cap {
                    vec!["example.com/cap".to_string()]
                } else {
                    vec![]
                },
            },
            protos: vec![IpProto::TCP],
            dst: vec![crate::DstMatch {
                ips: vec![dst.parse().unwrap()],
                ports: port..=port,
            }],
        }
    }

    fn info(src: &str, dst: &str, port: u16) -> PacketInfo {
        PacketInfo {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            ip_proto: IpProto::TCP,
            port,
            l4: L4Header::Unknown,
        }
    }

    #[test]
    fn fast_match_orders_against_inexact_rules_and_caps() {
        let mut bart = BartFilter::default();
        let target = info("100.64.1.77", "100.64.122.188", 51394);

        // Exact rule alone takes the fast path.
        assert!(bart.try_insert_ruleset(
            "exact",
            vec![rule_with_cap(false, "100.64.122.188/32", 51394)],
            usize::MAX
        ));
        assert_eq!(bart.fast_match(&target), Some(0));
        assert_eq!(
            bart.match_for(&target, &mut core::iter::empty()),
            Some("exact")
        );

        // A lower-id wildcard rule must win over the exact rule.
        let mut bart = BartFilter::default();
        let wildcard = Rule {
            src: crate::SrcMatch {
                pfxs: vec!["100.64.0.0/10".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::TCP],
            dst: vec![crate::DstMatch {
                ips: vec!["100.64.0.0/10".parse().unwrap()],
                ports: 0..=u16::MAX,
            }],
        };
        assert!(bart.try_insert_ruleset("wild", vec![wildcard], usize::MAX));
        assert!(bart.try_insert_ruleset(
            "exact",
            vec![rule_with_cap(false, "100.64.122.188/32", 51394)],
            usize::MAX
        ));
        // Wildcard-source rules now join the bounded fast path, so the fast lookup returns
        // the lower-id wildcard rule directly.
        assert_eq!(bart.fast_match(&target), Some(0));
        assert_eq!(
            bart.match_for(&target, &mut core::iter::empty()),
            Some("wild")
        );

        // Cap rules stay on the general path and do not require supplied caps.
        let mut bart = BartFilter::default();
        let cap_rule = rule_with_cap(true, "100.64.122.188/32", 51394);
        assert!(!is_exact_rule(&cap_rule));
        assert!(bart.try_insert_ruleset("cap", vec![cap_rule], usize::MAX));
        assert_eq!(bart.fast_match(&target), None);
        // Src IPs and caps are alternative match sources; with no caps the IPs still match.
        assert!(bart.matches(&target, &mut core::iter::empty()));
    }

    #[test]
    fn exact_index_handles_portless_protocols_and_removal() {
        let mut bart = BartFilter::default();
        let icmp_rule = Rule {
            src: crate::SrcMatch {
                pfxs: vec!["100.64.1.77/32".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::ICMP],
            dst: vec![crate::DstMatch {
                ips: vec!["100.64.122.188/32".parse().unwrap()],
                ports: 1234..=1234,
            }],
        };
        let icmp_info = PacketInfo {
            src: "100.64.1.77".parse().unwrap(),
            dst: "100.64.122.188".parse().unwrap(),
            ip_proto: IpProto::ICMP,
            port: 0,
            l4: L4Header::Unknown,
        };
        assert!(is_exact_rule(&icmp_rule));
        assert!(bart.try_insert_ruleset("icmp", vec![icmp_rule], usize::MAX));
        assert_eq!(bart.fast_match(&icmp_info), Some(0));
        assert!(bart.matches(&icmp_info, &mut core::iter::empty()));
        assert!(bart.bitset_words() > 0);

        // Non-ICMP portless protocols only match an all-ports rule.
        let proto = IpProto::new(47);
        let narrow = Rule {
            src: crate::SrcMatch {
                pfxs: vec!["100.64.1.77/32".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![proto],
            dst: vec![crate::DstMatch {
                ips: vec!["100.64.122.188/32".parse().unwrap()],
                ports: 100..=100,
            }],
        };
        let wide = Rule {
            src: narrow.src.clone(),
            protos: vec![proto],
            dst: vec![crate::DstMatch {
                ips: vec!["100.64.122.188/32".parse().unwrap()],
                ports: 0..=u16::MAX,
            }],
        };
        assert!(!is_exact_rule(&narrow));
        assert!(is_exact_rule(&wide));
        let proto_info = PacketInfo {
            src: "100.64.1.77".parse().unwrap(),
            dst: "100.64.122.188".parse().unwrap(),
            ip_proto: proto,
            port: 0,
            l4: L4Header::Unknown,
        };
        let mut bart = BartFilter::default();
        assert!(bart.try_insert_ruleset("narrow", vec![narrow], usize::MAX));
        assert!(!bart.matches(&proto_info, &mut core::iter::empty()));
        assert!(bart.try_insert_ruleset("wide", vec![wide], usize::MAX));
        assert!(bart.matches(&proto_info, &mut core::iter::empty()));

        // Removing a ruleset clears both the exact index and its shared-key entries.
        bart.remove("wide");
        assert!(!bart.matches(&proto_info, &mut core::iter::empty()));
        assert_eq!(bart.fast_match(&proto_info), None);
    }

    #[test]
    fn sample_ruleset_uses_exact_fast_path() {
        let ruleset: crate::wire::Ruleset<'_> =
            serde_json::from_str(include_str!("../../benches/sample_filter.json")).unwrap();
        let mut bart = BartFilter::default();
        crate::serde_state::convert_and_apply_update(
            &mut bart,
            Some(&ruleset),
            &Default::default(),
        );
        let target = info("100.64.1.77", "100.64.122.188", 51394);
        let rule0 = crate::serde_state::rule_to_pf(&ruleset[0]).unwrap();
        assert!(
            is_exact_rule(&rule0),
            "sample rule 0 has exact /32 prefixes and singleton ports"
        );
        assert_eq!(bart.fast_match(&target), Some(0));
        assert!(bart.matches(&target, &mut core::iter::empty()));
        assert!(bart.matches(&target, &mut core::iter::empty()));

        // The other two sample rules have exact source addresses but wildcard ports or a
        // wildcard destination; they now share the same per-source fast path.
        let wildcard_port = info("100.64.30.8", "100.64.244.211", 5678);
        assert_eq!(bart.fast_match(&wildcard_port), Some(1));
        assert!(bart.matches(&wildcard_port, &mut core::iter::empty()));
        let wildcard_dst = info("100.64.33.42", "5.6.7.8", 40709);
        assert_eq!(bart.fast_match(&wildcard_dst), Some(2));
        assert!(bart.matches(&wildcard_dst, &mut core::iter::empty()));
    }

    #[test]
    fn fast_path_walks_candidates_in_rule_order_and_handles_cidr_dst() {
        let mut bart = BartFilter::default();
        // Rule 0 has the same exact source but a different destination; rule 1 has a CIDR
        // destination that matches the probe. The fast path must skip rule 0 and return rule 1.
        let rule0 = rule_with_cap(false, "100.64.122.188/32", 51394);
        let rule1 = Rule {
            src: crate::SrcMatch {
                pfxs: vec!["100.64.1.77/32".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::TCP],
            dst: vec![crate::DstMatch {
                ips: vec!["100.64.0.0/10".parse().unwrap()],
                ports: 51394..=51394,
            }],
        };
        assert!(bart.try_insert_ruleset("r0", vec![rule0], usize::MAX));
        assert!(bart.try_insert_ruleset("r1", vec![rule1], usize::MAX));
        let target = info("100.64.1.77", "100.64.122.188", 51394);
        assert_eq!(bart.fast_match(&target), Some(0));

        let other = info("100.64.1.77", "100.64.122.189", 51394);
        assert_eq!(bart.fast_match(&other), Some(1));
        assert!(bart.matches(&other, &mut core::iter::empty()));
    }

    #[test]
    fn exact_rule_before_wildcard_stops_wildcard_scan() {
        let mut bart = BartFilter::default();
        let exact = rule_with_cap(false, "100.64.122.188/32", 51394);
        let wildcard = Rule {
            src: crate::SrcMatch {
                pfxs: vec!["100.64.0.0/10".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::TCP],
            dst: vec![crate::DstMatch {
                ips: vec!["100.64.0.0/10".parse().unwrap()],
                ports: 0..=u16::MAX,
            }],
        };
        assert!(bart.try_insert_ruleset("exact", vec![exact], usize::MAX));
        assert!(bart.try_insert_ruleset("wild", vec![wildcard], usize::MAX));
        let target = info("100.64.1.77", "100.64.122.188", 51394);
        assert_eq!(bart.fast_match(&target), Some(0));
        assert_eq!(
            bart.match_for(&target, &mut core::iter::empty()),
            Some("exact")
        );
    }
}
