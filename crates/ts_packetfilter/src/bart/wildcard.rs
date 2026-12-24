//! Bounded fast path for rules with wildcard/CIDR source prefixes.
//!
//! Rules with exact source addresses are served by [`super::exact::ExactRuleIndex`]. Tailscale
//! ACLs commonly also contain a small number of broad source rules such as `src: ["*"]` or a
//! `/10` tailnet prefix; walking the general BART source trie and bitset intersections for those
//! costs ~170 ns per packet. Compiling up to a small bounded number of them into direct matchers
//! keeps the common case cheap while bounding worst-case linear-scan cost. Anything beyond the
//! bounds stays on the general path; first-match ordering is preserved by [`Self::match_first`].

use alloc::vec::Vec;

use super::exact::{CompiledRule, is_wildcard_rule};
use crate::{PacketInfo, Rule};

/// Maximum number of wildcard-source rules kept in the direct-match list.
const MAX_WILDCARD_RULES: usize = 32;
/// Maximum cumulative source prefixes compiled into the direct-match list.
const MAX_WILDCARD_SOURCE_PREFIXES: usize = 64;
/// Structural accounting per wildcard list entry (rule id, vector slot, source prefix slots).
const WILDCARD_ENTRY_STRUCTURAL_WORDS: usize = 4;

#[derive(Debug, Clone)]
struct CompiledWildcardRule {
    src: Vec<ipnet::IpNet>,
    rule: CompiledRule,
}

impl CompiledWildcardRule {
    fn from_rule(rule: &Rule) -> Self {
        Self {
            src: rule.src.pfxs.clone(),
            rule: CompiledRule::from_rule(rule),
        }
    }

    #[inline]
    fn matches(&self, info: &PacketInfo) -> bool {
        self.src.iter().any(|pfx| pfx.contains(&info.src)) && self.rule.matches(info)
    }

    fn structural_words(&self) -> usize {
        WILDCARD_ENTRY_STRUCTURAL_WORDS
            .saturating_add(self.src.len().saturating_mul(4))
            .saturating_add(self.rule.structural_words())
    }
}

/// Bounded, id-sorted list of compiled wildcard-source rules.
#[derive(Debug, Clone, Default)]
pub struct WildcardRuleIndex {
    rules: Vec<(usize, CompiledWildcardRule)>,
    structural_words: usize,
    source_prefixes: usize,
}

impl WildcardRuleIndex {
    /// Whether no wildcard-source rule is currently compiled into the fast list.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Estimated structural words for budget accounting.
    #[inline]
    pub fn bitset_words(&self) -> usize {
        self.structural_words
    }

    /// Compile and insert `rule`, returning `false` when the bounded fast list is full or the
    /// source prefix count would exceed its limit (the caller then keeps it on the general path).
    pub fn try_insert_rule(&mut self, rule_id: usize, rule: &Rule) -> bool {
        if !is_wildcard_rule(rule) {
            return false;
        }
        if self.rules.len() >= MAX_WILDCARD_RULES
            || self.source_prefixes.saturating_add(rule.src.pfxs.len())
                > MAX_WILDCARD_SOURCE_PREFIXES
        {
            return false;
        }
        // A rule id is unique among active rules, but be defensive if called twice.
        if self.rules.iter().any(|(id, _)| *id == rule_id) {
            return false;
        }
        let compiled = CompiledWildcardRule::from_rule(rule);
        self.source_prefixes = self.source_prefixes.saturating_add(compiled.src.len());
        self.structural_words = self
            .structural_words
            .saturating_add(compiled.structural_words());
        let pos = self
            .rules
            .binary_search_by_key(&rule_id, |(id, _)| *id)
            .unwrap_or_else(|pos| pos);
        self.rules.insert(pos, (rule_id, compiled));
        true
    }

    pub fn remove_rule(&mut self, rule_id: usize, _rule: &Rule) {
        if let Ok(pos) = self.rules.binary_search_by_key(&rule_id, |(id, _)| *id) {
            let (_, compiled) = self.rules.remove(pos);
            self.source_prefixes = self.source_prefixes.saturating_sub(compiled.src.len());
            self.structural_words = self
                .structural_words
                .saturating_sub(compiled.structural_words());
        }
    }

    /// Return the lowest-id compiled wildcard rule that matches `info`, stopping before any
    /// rule id that must be handled by the general path.
    #[inline]
    pub fn match_first(&self, info: &PacketInfo, min_general_rule_id: usize) -> Option<usize> {
        for (rule_id, rule) in &self.rules {
            if *rule_id >= min_general_rule_id {
                break;
            }
            if rule.matches(info) {
                return Some(*rule_id);
            }
        }
        None
    }

    pub fn clear(&mut self) {
        self.rules.clear();
        self.structural_words = 0;
        self.source_prefixes = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;
    use crate::bart::BartFilter;
    use crate::{DstMatch, Filter, IpProto, L4Header, SrcMatch};

    fn wildcard_rule(src: &str, dst: &str, port: u16) -> Rule {
        Rule {
            src: SrcMatch {
                pfxs: vec![src.parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::TCP],
            dst: vec![DstMatch {
                ips: vec![dst.parse().unwrap()],
                ports: port..=u16::MAX,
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
    fn wildcard_source_rule_matches_and_preserves_order() {
        let mut bart = BartFilter::default();
        assert!(bart.try_insert_ruleset(
            "wild",
            vec![wildcard_rule("100.64.0.0/10", "100.64.122.188/32", 22)],
            usize::MAX
        ));
        let target = info("100.64.1.77", "100.64.122.188", 2222);
        assert_eq!(bart.fast_match(&target), Some(0));
        assert!(bart.matches(&target, &mut core::iter::empty()));
        assert_eq!(
            bart.match_for(&target, &mut core::iter::empty()),
            Some("wild")
        );
        let miss = info("1.2.3.4", "100.64.122.188", 2222);
        assert_eq!(bart.fast_match(&miss), None);
        assert!(!bart.matches(&miss, &mut core::iter::empty()));

        bart.remove("wild");
        assert_eq!(bart.fast_match(&target), None);
        assert!(!bart.matches(&target, &mut core::iter::empty()));
    }

    #[test]
    fn wildcard_fast_index_respects_lower_id_general_rules() {
        let mut bart = BartFilter::default();
        // A cap rule has a lower id and cannot be answered by the fast index. Even though the
        // wildcard rule matches the packet, the fast path must stop at the general rule id and
        // let the full lookup decide.
        let mut capped = wildcard_rule("100.64.0.0/10", "100.64.122.188/32", 22);
        capped.src.caps.push("tag:cap".into());
        assert!(bart.try_insert_ruleset("cap", vec![capped], usize::MAX));
        assert!(bart.try_insert_ruleset(
            "wild",
            vec![wildcard_rule("100.64.0.0/10", "100.64.122.188/32", 22)],
            usize::MAX
        ));
        let target = info("100.64.1.77", "100.64.122.188", 2222);
        assert_eq!(bart.fast_match(&target), None);
        assert!(bart.matches(&target, &mut core::iter::empty()));
    }

    #[test]
    fn wildcard_fast_index_is_bounded_and_falls_back() {
        let mut index = WildcardRuleIndex::default();
        let mut rule = wildcard_rule("100.64.0.0/10", "100.64.122.188/32", 22);
        // A single rule with too many source prefixes is left for the general path.
        rule.src.pfxs = (0..65)
            .map(|i| format!("100.64.{i}.0/24").parse().unwrap())
            .collect();
        assert!(!index.try_insert_rule(0, &rule));
        assert_eq!(index.bitset_words(), 0);

        // Fill the rule limit; the next rule must be rejected without changing state.
        let simple = wildcard_rule("100.64.0.0/10", "100.64.122.188/32", 22);
        for id in 0..MAX_WILDCARD_RULES {
            assert!(index.try_insert_rule(id, &simple));
        }
        let before = index.bitset_words();
        assert!(!index.try_insert_rule(MAX_WILDCARD_RULES, &simple));
        assert_eq!(index.bitset_words(), before);
        index.remove_rule(7, &simple);
        assert!(index.try_insert_rule(MAX_WILDCARD_RULES, &simple));
    }
}
