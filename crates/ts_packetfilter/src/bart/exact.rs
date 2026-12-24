//! Hash-indexed fast path for fully-specified rules.
//!
//! A rule whose source prefixes and destination IPs are all single addresses, with
//! singleton port ranges and port-ful protocols, can be matched with a pair of hash
//! lookups instead of walking the BART tries. The index is only used to return an early
//! answer when the matching rule has a lower id than every non-exact rule, preserving
//! the first-set rule ordering of the general lookup.

use core::net::IpAddr;

use hashbrown::HashMap;
use hashbrown::hash_map::Entry;
use ts_bitset::{BitsetDyn, BitsetStatic};

use crate::{IpProto, Rule};

use super::RuleBitset;

/// Hash key for an exact destination ip/protocol/port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ExactDstKey {
    proto: IpProto,
    dst: IpAddr,
    port: u16,
}

/// Hash key for an exact destination ip/protocol when the protocol carries no port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ExactAnyDstKey {
    proto: IpProto,
    dst: IpAddr,
}

/// Structural accounting for one exact source-map entry (key, bucket, bitset metadata).
const SRC_ENTRY_STRUCTURAL_WORDS: usize = 8;
/// Structural accounting for one exact destination-map entry.
const DST_ENTRY_STRUCTURAL_WORDS: usize = 12;

fn is_full_prefix(pfx: &ipnet::IpNet) -> bool {
    let full = if pfx.addr().is_ipv4() { 32 } else { 128 };
    pfx.prefix_len() == full
}

/// Whether `rule` can be represented by the exact-match hash index.
///
/// Rules with capabilities, wildcard/CIDR prefixes, or non-singleton port ranges stay in
/// the general BART path. Portless protocols are indexed when they can match an exact
/// destination (ICMP/ICMPv6 ignore ports; other portless protocols need all-ports).
/// Treating any such rule as inexact is always safe because the fast path falls back
/// whenever a lower-id inexact rule could match.
pub fn is_exact_rule(rule: &Rule) -> bool {
    if !rule.src.caps.is_empty()
        || rule.src.pfxs.is_empty()
        || rule.dst.is_empty()
        || rule.protos.is_empty()
    {
        return false;
    }
    if !rule.src.pfxs.iter().all(is_full_prefix) {
        return false;
    }
    let any_portful = rule.protos.iter().any(|proto| proto.is_port_ful());
    for dst in &rule.dst {
        if dst.ips.is_empty() || !dst.ips.iter().all(is_full_prefix) {
            return false;
        }
        if any_portful {
            if dst.ports.start() != dst.ports.end() {
                return false;
            }
        } else {
            // Preserve Go's per-protocol port semantics: ICMP/ICMPv6 ignore the port,
            // while other portless protocols only match an all-ports rule.
            let all_ports = *dst.ports.start() == 0 && *dst.ports.end() == u16::MAX;
            let non_icmp_portless = rule
                .protos
                .iter()
                .any(|proto| *proto != IpProto::ICMP && *proto != IpProto::ICMPV6);
            if non_icmp_portless && !all_ports {
                return false;
            }
        }
    }
    true
}

/// Whether a portless protocol can match this destination entry. ICMP/ICMPv6 ignore
/// ports entirely; other portless protocols only match an all-ports rule.
fn should_index_proto(proto: IpProto, dst: &crate::DstMatch) -> bool {
    proto.is_port_ful()
        || proto == IpProto::ICMP
        || proto == IpProto::ICMPV6
        || (*dst.ports.start() == 0 && *dst.ports.end() == u16::MAX)
}

/// Two hash maps from exact source and exact destination keys to matching rule ids.
#[derive(Debug, Clone, Default)]
pub struct ExactRuleIndex {
    srcs: HashMap<IpAddr, RuleBitset>,
    dsts: HashMap<ExactDstKey, RuleBitset>,
    dsts_any: HashMap<ExactAnyDstKey, RuleBitset>,
    bitset_words: usize,
    structural_words: usize,
}

impl ExactRuleIndex {
    /// Cumulative allocated words (bitsets plus estimated map overhead) for budget checks.
    pub fn bitset_words(&self) -> usize {
        self.bitset_words.saturating_add(self.structural_words)
    }

    pub fn insert_rule(&mut self, rule_id: usize, rule: &Rule) {
        // A single exact ACL commonly carries thousands of /32 sources; grow each map
        // once rather than paying repeated rehash/reallocation costs during insertion.
        self.srcs.reserve(rule.src.pfxs.len());
        let mut portful_dsts = 0;
        let mut portless_dsts = 0;
        for dst in &rule.dst {
            for proto in &rule.protos {
                if should_index_proto(*proto, dst) {
                    if proto.is_port_ful() {
                        portful_dsts += dst.ips.len();
                    } else {
                        portless_dsts += dst.ips.len();
                    }
                }
            }
        }
        self.dsts.reserve(portful_dsts);
        self.dsts_any.reserve(portless_dsts);
        for pfx in &rule.src.pfxs {
            let addr = pfx.addr();
            match self.srcs.entry(addr) {
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    let before = entry.allocated_words();
                    entry.set(rule_id);
                    self.bitset_words = self
                        .bitset_words
                        .saturating_add(entry.allocated_words())
                        .saturating_sub(before);
                }
                Entry::Vacant(vacant) => {
                    let mut entry = RuleBitset::empty();
                    entry.set(rule_id);
                    self.structural_words = self
                        .structural_words
                        .saturating_add(SRC_ENTRY_STRUCTURAL_WORDS);
                    self.bitset_words = self.bitset_words.saturating_add(entry.allocated_words());
                    vacant.insert(entry);
                }
            }
        }

        for dst in &rule.dst {
            let port = *dst.ports.start();
            for pfx in &dst.ips {
                let dst_addr = pfx.addr();
                for proto in &rule.protos {
                    if should_index_proto(*proto, dst) {
                        self.insert_dst(rule_id, *proto, dst_addr, port);
                    }
                }
            }
        }
    }

    pub fn remove_rule(&mut self, rule_id: usize, rule: &Rule) {
        for pfx in &rule.src.pfxs {
            let addr = pfx.addr();
            let empty = if let Some(entry) = self.srcs.get_mut(&addr) {
                let before = entry.allocated_words();
                entry.clear(rule_id);
                self.bitset_words = self
                    .bitset_words
                    .saturating_add(entry.allocated_words())
                    .saturating_sub(before);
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

        for dst in &rule.dst {
            let port = *dst.ports.start();
            for pfx in &dst.ips {
                let dst_addr = pfx.addr();
                for proto in &rule.protos {
                    if should_index_proto(*proto, dst) {
                        self.remove_dst(rule_id, *proto, dst_addr, port);
                    }
                }
            }
        }
    }

    fn insert_dst(&mut self, rule_id: usize, proto: IpProto, dst: IpAddr, port: u16) {
        if proto.is_port_ful() {
            let key = ExactDstKey { proto, dst, port };
            match self.dsts.entry(key) {
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    let before = entry.allocated_words();
                    entry.set(rule_id);
                    self.bitset_words = self
                        .bitset_words
                        .saturating_add(entry.allocated_words())
                        .saturating_sub(before);
                }
                Entry::Vacant(vacant) => {
                    let mut entry = RuleBitset::empty();
                    entry.set(rule_id);
                    self.structural_words = self
                        .structural_words
                        .saturating_add(DST_ENTRY_STRUCTURAL_WORDS);
                    self.bitset_words = self.bitset_words.saturating_add(entry.allocated_words());
                    vacant.insert(entry);
                }
            }
        } else {
            let key = ExactAnyDstKey { proto, dst };
            match self.dsts_any.entry(key) {
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    let before = entry.allocated_words();
                    entry.set(rule_id);
                    self.bitset_words = self
                        .bitset_words
                        .saturating_add(entry.allocated_words())
                        .saturating_sub(before);
                }
                Entry::Vacant(vacant) => {
                    let mut entry = RuleBitset::empty();
                    entry.set(rule_id);
                    self.structural_words = self
                        .structural_words
                        .saturating_add(DST_ENTRY_STRUCTURAL_WORDS);
                    self.bitset_words = self.bitset_words.saturating_add(entry.allocated_words());
                    vacant.insert(entry);
                }
            }
        }
    }

    fn remove_dst(&mut self, rule_id: usize, proto: IpProto, dst: IpAddr, port: u16) {
        if proto.is_port_ful() {
            let key = ExactDstKey { proto, dst, port };
            let empty = if let Some(entry) = self.dsts.get_mut(&key) {
                let before = entry.allocated_words();
                entry.clear(rule_id);
                self.bitset_words = self
                    .bitset_words
                    .saturating_add(entry.allocated_words())
                    .saturating_sub(before);
                entry.is_empty()
            } else {
                false
            };
            if empty {
                self.dsts.remove(&key);
                self.structural_words = self
                    .structural_words
                    .saturating_sub(DST_ENTRY_STRUCTURAL_WORDS);
            }
        } else {
            let key = ExactAnyDstKey { proto, dst };
            let empty = if let Some(entry) = self.dsts_any.get_mut(&key) {
                let before = entry.allocated_words();
                entry.clear(rule_id);
                self.bitset_words = self
                    .bitset_words
                    .saturating_add(entry.allocated_words())
                    .saturating_sub(before);
                entry.is_empty()
            } else {
                false
            };
            if empty {
                self.dsts_any.remove(&key);
                self.structural_words = self
                    .structural_words
                    .saturating_sub(DST_ENTRY_STRUCTURAL_WORDS);
            }
        }
    }

    /// Return the first exact-matched rule id if it precedes every inexact rule.
    pub fn match_first(
        &self,
        info: &crate::PacketInfo,
        min_inexact_rule_id: usize,
    ) -> Option<usize> {
        if self.srcs.is_empty() {
            return None;
        }
        let src_matches = self.srcs.get(&info.src)?;
        let dst_matches = if info.ip_proto.is_port_ful() {
            self.dsts.get(&ExactDstKey {
                proto: info.ip_proto,
                dst: info.dst,
                port: info.port,
            })?
        } else {
            self.dsts_any.get(&ExactAnyDstKey {
                proto: info.ip_proto,
                dst: info.dst,
            })?
        };

        // Walk the source candidates in rule-id order and stop at the first one the
        // destination set also contains. Anything at or above the first inexact rule
        // needs the general lookup (which can account for caps and lower-id rules).
        let mut rule_id = src_matches.first_set()?;
        while rule_id < min_inexact_rule_id {
            if dst_matches.test(rule_id) {
                return Some(rule_id);
            }
            rule_id = src_matches.next_set(rule_id + 1)?;
        }
        None
    }

    pub fn clear(&mut self) {
        self.srcs.clear();
        self.dsts.clear();
        self.dsts_any.clear();
        self.bitset_words = 0;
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
    fn exact_match_orders_against_inexact_rules_and_caps() {
        let mut bart = BartFilter::default();
        let target = info("100.64.1.77", "100.64.122.188", 51394);

        // Exact rule alone takes the fast path.
        assert!(bart.try_insert_ruleset(
            "exact",
            vec![rule_with_cap(false, "100.64.122.188/32", 51394)],
            usize::MAX
        ));
        assert_eq!(bart.exact_match(&target), Some(0));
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
        assert_eq!(bart.exact_match(&target), None);
        assert_eq!(
            bart.match_for(&target, &mut core::iter::empty()),
            Some("wild")
        );

        // Cap rules stay on the general path and do not require supplied caps.
        let mut bart = BartFilter::default();
        let cap_rule = rule_with_cap(true, "100.64.122.188/32", 51394);
        assert!(!is_exact_rule(&cap_rule));
        assert!(bart.try_insert_ruleset("cap", vec![cap_rule], usize::MAX));
        assert_eq!(bart.exact_match(&target), None);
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
        assert_eq!(bart.exact_match(&icmp_info), Some(0));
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
        assert_eq!(bart.exact_match(&proto_info), None);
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
        assert_eq!(bart.exact_match(&target), Some(0));
        assert!(bart.matches(&target, &mut core::iter::empty()));
        assert!(bart.matches(&target, &mut core::iter::empty()));
    }
}
