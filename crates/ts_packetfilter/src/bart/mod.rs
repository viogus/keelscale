use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};

use crate::{Filter, FilterStorage, IpProto, PacketInfo, Rule, Ruleset, filter::CapIter};
use ts_bart::{RoutingTable, RoutingTableExt};
use ts_bitset::{BitsetDyn, BitsetStatic, dynbitset::DynBitset};

mod cap_lookup;
mod dst_port;
mod exact;
mod port_trie;
mod wildcard;

use cap_lookup::CapLookup;
use dst_port::DstMatchLookup;
use exact::{ExactRuleIndex, is_exact_rule};
#[doc(inline)]
pub use port_trie::PortTrie;
use wildcard::WildcardRuleIndex;

type RuleId = usize;
type RuleBitset = DynBitset;

/// A filter that stores each of its rule components (src ip, src cap, dst ip/port, and ip
/// proto) independently in data structures which can be queried for all matching rules
/// as bitset results.
///
/// The set of rules matching a packet can be computed by querying all the component
/// structures and taking the bitwise intersection of their results: the surviving bits
/// are the rule ids that matched. The ruleset name is resolved via a reverse index from
/// the rule id.
/// Maximum cumulative `u64` words permitted across [`BartFilter`] bitsets (`16 MiB`),
/// bounding `O(P * D)` heap expansion even within `MapResponse` item caps (`[H-02]`).
pub const MAX_BART_BITSET_WORDS: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct BartFilter {
    caps: CapLookup,
    srcs: ts_bart::Table<RuleBitset>,
    dsts: DstMatchLookup,
    ip_protos: BTreeMap<IpProto, RuleBitset>,

    /// Lookup rule id -> shared ruleset name (`Arc<str>` avoids `O(|name| * |rules|)` clones, `[H-11]`).
    rules_to_rulesets: Vec<Option<Arc<str>>>,

    /// Unallocated rule IDs that should be claimed by new rules.
    rule_freelist: RuleBitset,

    /// Lookup for ruleset info by name.
    rulesets: BTreeMap<String, RulesetEntry>,

    /// Hash-indexed fast path for rules with exact source addresses.
    exact: ExactRuleIndex,

    /// Bounded direct-matching fast path for rules with wildcard/CIDR source prefixes.
    wildcard: WildcardRuleIndex,

    /// Rule ids that cannot be served by the fast indexes; the first set bit bounds fast lookup.
    inexact_rules: RuleBitset,

    /// Cumulative allocated `u64` words across `srcs` and `ip_protos` bitsets.
    bitset_words: usize,

    /// Estimated structural `u64` words across retained rulesets (`[M-13]`).
    structural_words: usize,

    /// Cumulative allocated `u64` words across `RulesetEntry::rule_ids` bitsets.
    rule_id_words: usize,
}

fn ruleset_structural_words(name: &str, rules: &[Rule]) -> usize {
    let name_words = if name.is_empty() {
        0
    } else {
        name.len().saturating_add(32).div_ceil(8)
    };
    rules
        .iter()
        .map(|r| {
            // Base rule metadata + `Option<Arc<str>>` slot (2 words) + 1 word per `IpProto`
            // (8 bytes each) + `DstMatch` vector slots (4 words each even when `ips` is empty)
            // + caps + src/dst prefixes (`[H-11]`).
            10usize
                .saturating_add(r.protos.len())
                .saturating_add(
                    r.dst
                        .iter()
                        .map(|d| 4usize.saturating_add(d.ips.len().saturating_mul(5)))
                        .sum::<usize>(),
                )
                .saturating_add(
                    r.src
                        .caps
                        .iter()
                        .map(|c| c.len().saturating_add(24).div_ceil(8))
                        .sum::<usize>(),
                )
                .saturating_add(r.src.pfxs.len().saturating_mul(4))
        })
        .fold(name_words, usize::saturating_add)
}

fn pop_freelist(b: &mut DynBitset) -> Option<usize> {
    // Want to pop the _first_ id to promote compactness near the beginning of id ranges
    // so it's more likely that our id bitsets will stay small. Ids at the end of the id range
    // will tend to be cleaned up and made implicitly available by compacting operations.
    if let Some(first) = b.first_set() {
        b.clear(first);
        return Some(first);
    }

    None
}

#[derive(Debug, Clone)]
struct RulesetEntry {
    /// The original rule records need to be retained in order to avoid a linear walk of
    /// all the child data structures on ruleset removal. E.g. because we have the
    /// [`DstMatch`] entries, [`DstMatchLookup`] can directly resolve the ids to remove.
    /// Likewise for [`CapLookup`], `srcs`, and `ip_protos`.
    ///
    /// For small filters, it would likely be a favorable tradeoff to just drop this field
    /// and do the linear lookup, as it will be fast enough, and the field can use a
    /// substantial amount of memory. But for large filters that are updated with any
    /// frequency, the linear walk would likely cause substantial pauses in packet
    /// processing.
    ///
    /// This comes at the cost of significant weight of this field.
    ruleset: Ruleset,
    rule_ids: RuleBitset,
    structural_words: usize,
}

impl RulesetEntry {
    fn rules_and_ids(&self) -> impl Iterator<Item = (RuleId, &Rule)> {
        self.rule_ids.bits().zip(&self.ruleset)
    }
}

impl BartFilter {
    /// Number of named rulesets currently stored in this filter.
    pub fn ruleset_len(&self) -> usize {
        self.rulesets.len()
    }

    /// Returns `true` if a ruleset with `name` is currently stored.
    pub fn contains_ruleset(&self, name: &str) -> bool {
        self.rulesets.contains_key(name)
    }

    /// Iterate over all stored `(ruleset_name, rules)` pairs.
    pub fn iter_rulesets(&self) -> impl Iterator<Item = (&str, &[Rule])> {
        self.rulesets
            .iter()
            .map(|(name, ent)| (name.as_str(), ent.ruleset.as_slice()))
    }

    /// Current cumulative allocated `u64` words across `srcs`, `ip_protos`, `caps`, `dsts`,
    /// `rule_freelist`, `rule_ids`, and retained rule structure (`[H-02]`, `[M-13]`, `[L-05]`).
    #[inline]
    pub fn bitset_words(&self) -> usize {
        self.bitset_words
            .saturating_add(self.structural_words)
            .saturating_add(self.rule_id_words)
            .saturating_add(self.rule_freelist.allocated_words())
            .saturating_add(self.caps.bitset_words())
            .saturating_add(self.dsts.bitset_words())
            .saturating_add(self.exact.bitset_words())
            .saturating_add(self.wildcard.bitset_words())
            .saturating_add(self.inexact_rules.allocated_words())
    }

    /// Insert a ruleset under the given name. If it already exists, its state
    /// is cleared before updating.
    fn insert(&mut self, name: &str, ruleset: Ruleset) {
        let _ = self.try_insert_ruleset(name, ruleset, usize::MAX);
    }

    /// Insert `ruleset`, aborting and clearing storage (returning `false`) if cumulative
    /// bitset allocations exceed `max_words` (`[H-02]`).
    pub fn try_insert_ruleset(&mut self, name: &str, ruleset: Ruleset, max_words: usize) -> bool {
        self.remove(name);

        let entry_structural_words = ruleset_structural_words(name, &ruleset);
        let shared_name: Option<Arc<str>> = Some(Arc::from(name));
        let mut ent = RulesetEntry {
            ruleset,
            rule_ids: Default::default(),
            structural_words: entry_structural_words,
        };
        if self.bitset_words().saturating_add(entry_structural_words) > max_words {
            FilterStorage::clear(self);
            return false;
        }
        self.structural_words = self.structural_words.saturating_add(entry_structural_words);

        let mut word_delta: isize = 0;
        let mut exceeded = false;
        let total_with_delta = |this: &Self, delta: isize, ent_words: usize| -> usize {
            this.bitset_words
                .saturating_add_signed(delta)
                .saturating_add(this.structural_words)
                .saturating_add(this.rule_id_words)
                .saturating_add(ent_words)
                .saturating_add(this.rule_freelist.allocated_words())
                .saturating_add(this.caps.bitset_words())
                .saturating_add(this.dsts.bitset_words())
                .saturating_add(this.exact.bitset_words())
                .saturating_add(this.wildcard.bitset_words())
                .saturating_add(this.inexact_rules.allocated_words())
        };
        for rule in &ent.ruleset {
            let rule_id = if let Some(idx) = pop_freelist(&mut self.rule_freelist) {
                idx
            } else {
                let idx = self.rules_to_rulesets.len();
                self.rules_to_rulesets.push(None);
                idx
            };

            ent.rule_ids.set(rule_id);
            self.rules_to_rulesets[rule_id] = shared_name.clone();
            if is_exact_rule(rule) {
                self.inexact_rules.clear(rule_id);
                self.exact.insert_rule(rule_id, rule);
            } else if self.wildcard.try_insert_rule(rule_id, rule) {
                self.inexact_rules.clear(rule_id);
            } else {
                self.inexact_rules.set(rule_id);
            }

            for proto in &rule.protos {
                let entry = self.ip_protos.entry(*proto).or_default();
                let before = entry.allocated_words() as isize;
                entry.set(rule_id);
                word_delta += entry.allocated_words() as isize - before;
                if total_with_delta(self, word_delta, ent.rule_ids.allocated_words()) > max_words {
                    exceeded = true;
                    break;
                }
            }
            if exceeded {
                break;
            }

            for cap in &rule.src.caps {
                self.caps.insert(cap, rule_id);
                if total_with_delta(self, word_delta, ent.rule_ids.allocated_words()) > max_words {
                    exceeded = true;
                    break;
                }
            }
            if exceeded {
                break;
            }

            for &pfx in &rule.src.pfxs {
                self.srcs.modify(pfx, |val| {
                    if let Some(val) = val {
                        let before = val.allocated_words() as isize;
                        val.set(rule_id);
                        word_delta += val.allocated_words() as isize - before;
                        ts_bart::RouteModification::Noop
                    } else {
                        let bs = DynBitset::empty().with_bit(rule_id);
                        word_delta += bs.allocated_words() as isize;
                        ts_bart::RouteModification::Insert(bs)
                    }
                });
                if total_with_delta(self, word_delta, ent.rule_ids.allocated_words()) > max_words {
                    exceeded = true;
                    break;
                }
            }
            if exceeded {
                break;
            }

            for dstport in &rule.dst {
                self.dsts.insert(rule_id, dstport.clone());
                if total_with_delta(self, word_delta, ent.rule_ids.allocated_words()) > max_words {
                    exceeded = true;
                    break;
                }
            }
            if exceeded {
                break;
            }
            if total_with_delta(self, word_delta, ent.rule_ids.allocated_words()) > max_words {
                exceeded = true;
                break;
            }
        }

        if exceeded {
            FilterStorage::clear(self);
            return false;
        }
        self.bitset_words = self.bitset_words.saturating_add_signed(word_delta);
        self.rule_id_words = self
            .rule_id_words
            .saturating_add(ent.rule_ids.allocated_words());
        self.rulesets.insert(name.to_string(), ent);
        self.compact();
        true
    }

    fn remove(&mut self, ruleset_name: &str) {
        let Some(entry) = self.rulesets.remove(ruleset_name) else {
            return;
        };

        self.structural_words = self.structural_words.saturating_sub(entry.structural_words);
        self.rule_id_words = self
            .rule_id_words
            .saturating_sub(entry.rule_ids.allocated_words());
        self.rule_freelist.union_inplace(&entry.rule_ids);

        for rule_id in entry.rule_ids.bits() {
            self.rules_to_rulesets[rule_id] = None;
        }

        let mut word_delta: isize = 0;
        for (rule_id, rule) in entry.rules_and_ids() {
            self.inexact_rules.clear(rule_id);
            if is_exact_rule(rule) {
                self.exact.remove_rule(rule_id, rule);
            } else {
                self.wildcard.remove_rule(rule_id, rule);
            }
            for proto in &rule.protos {
                let remove = if let Some(rules) = self.ip_protos.get_mut(proto) {
                    let before = rules.allocated_words() as isize;
                    rules.clear(rule_id);
                    word_delta += rules.allocated_words() as isize - before;
                    rules.is_empty()
                } else {
                    false
                };

                if remove {
                    self.ip_protos.remove(proto);
                }
            }

            for dst in &rule.dst {
                self.dsts.remove(rule_id, dst);
            }

            for cap in &rule.src.caps {
                self.caps.remove(rule_id, cap);
            }

            for &pfx in &rule.src.pfxs {
                self.srcs.modify(pfx, |val| {
                    if let Some(val) = val {
                        let before = val.allocated_words() as isize;
                        val.clear(rule_id);
                        word_delta += val.allocated_words() as isize - before;

                        if val.is_empty() {
                            return ts_bart::RouteModification::Remove;
                        }
                    }

                    ts_bart::RouteModification::Noop
                });
            }
        }

        self.bitset_words = self.bitset_words.saturating_add_signed(word_delta);
        self.compact();
        if self.rulesets.is_empty() {
            FilterStorage::clear(self);
        }
    }

    fn lookup(&self, info: &PacketInfo, caps: CapIter) -> DynBitset {
        let mut src_matches = self.caps.lookup(caps);

        // src cap OR src ip: union ALL covering source prefixes (not just longest-prefix match),
        // matching `DstMatchLookup::dst_bitset` and Go's ACL semantics where a narrower `/32` rule
        // for one protocol/port never shadows a broader `/10` or `0.0.0.0/0` (`*`) rule.
        for ip_matches in self.srcs.lookup_all(info.src) {
            src_matches.union_inplace(ip_matches);
        }

        // must match src AND ipproto AND dest
        let mut all_matches = src_matches;
        if all_matches.is_empty() {
            return all_matches;
        }

        if let Some(proto_matches) = self.ip_protos.get(&info.ip_proto) {
            all_matches.intersect_inplace(proto_matches);
        } else {
            all_matches.clear_all();
        }

        if all_matches.is_empty() {
            return all_matches;
        }

        // Destination match, with the port test applied per-protocol exactly as the reference
        // `Rule::matches`/`DstMatch::matches` path does (Go `runIn4`/`runIn6`): TCP/UDP/SCTP check
        // the port; ICMP/ICMPv6 match IPs only; any other portless protocol matches IPs only but
        // only against all-ports `DstMatch`es. Keeping this in lockstep with the map filter is
        // required — `CheckingFilter` runs both and flags any divergence.
        let dst_matches = if info.ip_proto.is_port_ful() {
            self.dsts.lookup(&info.dst, info.port)
        } else if info.ip_proto == IpProto::ICMP || info.ip_proto == IpProto::ICMPV6 {
            self.dsts.lookup_ips_only(&info.dst)
        } else {
            self.dsts.lookup_all_ports_ips(&info.dst)
        };
        all_matches.intersect_inplace(&dst_matches);

        all_matches
    }

    fn compact(&mut self) {
        while let Some(None) = self.rules_to_rulesets.last() {
            self.rules_to_rulesets.pop();
        }

        // The freelist only needs to actually hold ids within the rule to ruleset mapping -- ids
        // outside that range are implicitly free.
        self.rule_freelist.zero_from(self.rules_to_rulesets.len());
    }
}

impl FilterStorage for BartFilter {
    fn insert_dyn(&mut self, name: &str, ruleset: &mut dyn Iterator<Item = Rule>) {
        self.insert(name, ruleset.collect());
    }

    fn try_insert_dyn(
        &mut self,
        name: &str,
        ruleset: &mut dyn Iterator<Item = Rule>,
        max_words: usize,
    ) -> bool {
        self.try_insert_ruleset(name, ruleset.collect(), max_words)
    }

    fn remove(&mut self, name: &str) {
        self.remove(name);
    }

    fn clear(&mut self) {
        self.caps.clear();
        self.srcs.clear();
        self.dsts.clear();
        self.ip_protos.clear();
        self.exact.clear();
        self.wildcard.clear();
        self.inexact_rules.clear_all();
        self.rule_freelist.clear_all();
        self.rules_to_rulesets.clear();
        self.rulesets.clear();
        self.bitset_words = 0;
        self.structural_words = 0;
        self.rule_id_words = 0;
    }
}

impl BartFilter {
    #[inline]
    fn fast_match(&self, info: &PacketInfo) -> Option<RuleId> {
        let min_inexact = self.inexact_rules.first_set().unwrap_or(usize::MAX);
        let exact = self.exact.match_first(info, min_inexact);
        if self.wildcard.is_empty() {
            return exact;
        }
        // A wildcard rule with an id at or above an already-matched exact rule cannot win, so
        // stop the wildcard scan at the exact answer instead of checking the whole list.
        let wildcard = self
            .wildcard
            .match_first(info, exact.unwrap_or(min_inexact));
        match (exact, wildcard) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

impl Filter for BartFilter {
    fn match_for(&self, info: &PacketInfo, caps: CapIter) -> Option<&str> {
        if self.rules_to_rulesets.is_empty() {
            return None;
        }
        if let Some(rule_id) = self.fast_match(info) {
            return self.rules_to_rulesets.get(rule_id)?.as_deref();
        }
        // If every active rule is represented in the fast indexes, a fast miss is a
        // definitive miss; avoid the general BART source/destination walk.
        if self.inexact_rules.is_empty() {
            return None;
        }
        let all_matches = self.lookup(info, caps);

        // Grab the first match
        all_matches
            .first_set()
            .and_then(|rule_id| self.rules_to_rulesets.get(rule_id)?.as_deref())
    }

    fn matches(&self, info: &PacketInfo, caps: CapIter) -> bool {
        if self.rules_to_rulesets.is_empty() {
            return false;
        }
        if self.fast_match(info).is_some() {
            return true;
        }
        if self.inexact_rules.is_empty() {
            return false;
        }
        let all_matches = self.lookup(info, caps);

        !all_matches.is_empty()
    }
}

#[cfg(test)]
mod test {
    use alloc::vec;

    use crate as pf;
    use pf::FilterExt;
    use proptest::prelude::*;
    use ts_bitset::array256::ArrayStorageSliceExt;

    use super::*;
    use crate::bart::dst_port::test::bart_bitset;

    #[test]
    fn basic() {
        let mut filter = BartFilter::default();
        filter.verify_integrity();

        filter.insert(
            "abc",
            vec![Rule {
                src: pf::SrcMatch {
                    pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                    caps: vec![String::new()],
                },
                // TCP (a port-ful proto) so the `0..=0` rule matches the port-0 probe below: a
                // bare `IpProto::new(0)` is now treated as an "other" protocol that only matches an
                // all-ports rule (Go `matchProtoAndIPsOnlyIfAllPorts`), so it would not match here.
                protos: vec![IpProto::TCP],
                dst: vec![pf::DstMatch {
                    ips: vec!["0.0.0.0/0".parse().unwrap()],
                    ports: 0..=0,
                }],
            }],
        );
        filter.verify_integrity();

        assert!(filter.can_access(
            &PacketInfo {
                src: "1.2.3.4".parse().unwrap(),
                dst: "5.6.7.8".parse().unwrap(),
                port: 0,
                ip_proto: IpProto::TCP,
                l4: crate::L4Header::Unknown,
            },
            []
        ));

        filter.remove("abc");
        filter.verify_integrity();
    }

    #[test]
    fn repeated_dst() {
        let mut filter = BartFilter::default();

        let rule = Rule {
            src: pf::SrcMatch {
                pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                caps: vec![String::new()],
            },
            protos: vec![IpProto::new(0)],
            dst: vec![
                pf::DstMatch {
                    ports: 0..=0,
                    ips: vec!["128.0.0.0/1".parse().unwrap()],
                },
                pf::DstMatch {
                    ports: 0..=0,
                    ips: vec!["0.0.0.0/0".parse().unwrap()],
                },
            ],
        };

        filter.insert("", vec![rule]);
        filter.verify_integrity();

        filter.remove("");
        filter.verify_integrity();
    }

    #[test]
    fn rules_in_same_ruleset_distinct() {
        let mut filter = BartFilter::default();

        filter.insert(
            "a",
            vec![
                Rule {
                    src: pf::SrcMatch {
                        pfxs: vec!["128.0.0.0/1".parse().unwrap()],
                        ..Default::default()
                    },
                    protos: vec![IpProto::TCP, IpProto::UDP],
                    dst: vec![pf::DstMatch {
                        ports: 80..=80,
                        ips: vec!["0.0.0.0/0".parse().unwrap()],
                    }],
                },
                Rule {
                    src: pf::SrcMatch {
                        caps: vec!["mycap".to_string()],
                        ..Default::default()
                    },
                    protos: vec![IpProto::TCP, IpProto::UDP],
                    dst: vec![pf::DstMatch {
                        ports: 123..=124,
                        ips: vec!["0.0.0.0/0".parse().unwrap()],
                    }],
                },
            ],
        );

        assert!(!filter.can_access(
            &PacketInfo {
                src: "128.1.1.1".parse().unwrap(), // only first
                dst: "1.1.1.1".parse().unwrap(),   // both
                ip_proto: IpProto::UDP,            // both
                port: 123,                         // second
                l4: crate::L4Header::Unknown,
            },
            []
        ));

        assert!(!filter.can_access(
            &PacketInfo {
                src: "0.1.1.1".parse().unwrap(), // neither
                dst: "1.1.1.1".parse().unwrap(), // both
                ip_proto: IpProto::UDP,          // both
                port: 80,                        // first
                l4: crate::L4Header::Unknown,
            },
            ["mycap"] // second
        ));
    }

    #[test]
    fn compaction() {
        let mut filter = BartFilter::default();

        filter.insert("abc", vec![Rule::default()]);
        filter.insert("def", vec![Rule::default()]);
        filter.insert("ghi", vec![Rule::default()]);

        filter.remove("abc");

        assert_eq!(filter.rule_freelist.count_ones(), 1);
        assert_eq!(filter.rules_to_rulesets.len(), 3);
        assert_eq!(filter.rulesets.len(), 2);

        // compaction should trigger here
        filter.remove("ghi");

        assert_eq!(filter.rule_freelist.count_ones(), 1);
        assert_eq!(filter.rules_to_rulesets.len(), 2);
        assert_eq!(filter.rulesets.len(), 1);

        filter.remove("def");

        assert!(filter.rule_freelist.is_empty());
        assert!(filter.rules_to_rulesets.is_empty());
        assert!(filter.rulesets.is_empty());
    }

    impl BartFilter {
        fn verify_integrity(&self) {
            self.dsts.verify_integrity();
            self.caps.verify_integrity();

            let ruleset_stored_rule_ids =
                self.rulesets
                    .values()
                    .fold(DynBitset::default(), |mut acc, x| {
                        acc.union_inplace(&x.rule_ids);
                        acc
                    });

            let ipv4_matches = bart_bitset(self.srcs.root(true));
            let ipv6_matches = bart_bitset(self.srcs.root(false));

            let src_matches = ipv4_matches | ipv6_matches;

            let ipproto_matches =
                self.ip_protos
                    .values()
                    .fold(DynBitset::default(), |mut acc, x| {
                        acc.union_inplace(x);
                        acc
                    });

            let cap_matches = self.caps.dump_rule_ids();
            let dst_matches = self.dsts.dump_rule_ids();

            // PRE: all rules applied actually have a src match defined
            assert_eq!(src_matches, ipproto_matches, "src <-> ipproto");
            assert_eq!(src_matches, dst_matches, "src <-> dst");
            assert_eq!(src_matches, cap_matches, "src <-> cap");
            assert_eq!(src_matches, ruleset_stored_rule_ids, "src <-> ruleset");

            assert!(!self.rule_freelist.intersects(&src_matches));
        }
    }

    /// A rule that grants the source `0.0.0.0/0` access to `dst_ip` on the given protos + port
    /// range — the shape of a typical `tailscale up` ACL ("these peers may reach me on tcp/22").
    fn rule(protos: &[IpProto], dst_ip: &str, ports: core::ops::RangeInclusive<u16>) -> Rule {
        Rule {
            src: pf::SrcMatch {
                pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                // An (empty-string) cap entry so every rule registers in BOTH the src-ip and cap
                // bookkeeping — `BartFilter::verify_integrity` asserts `src <-> cap` parity, matching
                // the convention of the other tests in this module.
                caps: vec![String::new()],
            },
            protos: protos.to_vec(),
            dst: vec![pf::DstMatch {
                ports,
                ips: vec![dst_ip.parse().unwrap()],
            }],
        }
    }

    fn info(proto: IpProto, dst: &str, port: u16) -> PacketInfo {
        PacketInfo {
            src: "1.2.3.4".parse().unwrap(),
            dst: dst.parse().unwrap(),
            ip_proto: proto,
            port,
            l4: crate::L4Header::Unknown,
        }
    }

    /// The iter44 fix: a rule that opens a narrow TCP port to an IP also allows ICMP to that IP
    /// (Go `runIn4`/`runIn6` route ICMP through an IPs-only match — "if any port is open to an IP,
    /// allow ICMP to it"). Before the fix, ICMP (port 0) failed the `22..=22` port test and was
    /// dropped, silently breaking ping to a peer that only opens tcp/22 under a restrictive ACL.
    #[test]
    fn icmp_allowed_by_a_port_scoped_tcp_rule_to_the_same_ip() {
        let mut filter = BartFilter::default();
        // The default protos a portless ACL compiles to include ICMP + TCP (control sends them).
        filter.insert(
            "acl",
            vec![rule(
                &[IpProto::ICMP, IpProto::ICMPV6, IpProto::TCP, IpProto::UDP],
                "5.6.7.8/32",
                22..=22,
            )],
        );
        filter.verify_integrity();

        // ICMP to the granted IP: allowed (IPs-only — the 22..=22 range is ignored for ICMP).
        assert!(
            filter.can_access(&info(IpProto::ICMP, "5.6.7.8", 0), []),
            "ICMP to a granted IP must be allowed regardless of the rule's port range"
        );
        // ICMP to a DIFFERENT IP: still denied (IPs-only does not mean all-IPs).
        assert!(
            !filter.can_access(&info(IpProto::ICMP, "9.9.9.9", 0), []),
            "ICMP to a non-granted IP stays denied"
        );
        // TCP is still port-gated: 22 allowed, 443 denied.
        assert!(filter.can_access(&info(IpProto::TCP, "5.6.7.8", 22), []));
        assert!(
            !filter.can_access(&info(IpProto::TCP, "5.6.7.8", 443), []),
            "TCP must still honor the rule's port range"
        );
    }

    /// A non-ICMP "portless" protocol matches IPs-only ONLY when the rule opens all ports (Go
    /// `matchProtoAndIPsOnlyIfAllPorts`); a narrow port range never opens such a protocol.
    #[test]
    fn other_portless_proto_matches_only_under_an_all_ports_rule() {
        let gre = IpProto::new(47); // GRE: portless, not ICMP.

        // Narrow-port rule: GRE is NOT allowed (the rule doesn't open all ports).
        let mut narrow = BartFilter::default();
        narrow.insert("acl", vec![rule(&[gre], "5.6.7.8/32", 22..=22)]);
        assert!(
            !narrow.can_access(&info(gre, "5.6.7.8", 0), []),
            "a portless non-ICMP proto is not opened by a narrow-port rule"
        );

        // A range that CONTAINS port 0 but is NOT all-ports must also NOT open GRE — guards against a
        // naive `ports.start() == 0` or single-`lookup(0)` regression (the discriminating case for
        // "contains 0 isn't enough; the range must be exactly 0..=65535").
        let mut contains_zero = BartFilter::default();
        contains_zero.insert("acl", vec![rule(&[gre], "5.6.7.8/32", 0..=1024)]);
        assert!(
            !contains_zero.can_access(&info(gre, "5.6.7.8", 0), []),
            "a range containing port 0 but not all ports must not open a portless proto"
        );

        // All-ports rule: GRE IS allowed (IPs-only under all-ports).
        let mut all_ports = BartFilter::default();
        all_ports.insert("acl", vec![rule(&[gre], "5.6.7.8/32", 0..=u16::MAX)]);
        assert!(
            all_ports.can_access(&info(gre, "5.6.7.8", 0), []),
            "an all-ports rule opens a portless non-ICMP proto to the granted IP"
        );
    }

    /// The load-bearing invariant behind the bart `lookup_all_ports_ips` trick (`lookup(0) ∩
    /// lookup(65535)`): two PARTIAL-range `DstMatch`es of the SAME rule that together cover both port
    /// extremes — but where no single `DstMatch` is all-ports — must NOT be treated as all-ports.
    /// The intersection runs at the `DstMatchId` level before resolving to rule ids, so the two
    /// distinct DstMatchIds (`0..=0` in `lookup(0)`, `60000..=65535` in `lookup(65535)`) never
    /// collapse into a false all-ports match. Without this, a portless proto (GRE) would be wrongly
    /// ALLOWED — a silent ACL bypass — so this test guards both the bart trick and the map path's
    /// exact `ports == ALL_PORTS` check, and confirms the two agree.
    #[test]
    fn split_range_dstmatches_do_not_count_as_all_ports() {
        use pf::FilterExt;
        let gre = IpProto::new(47);
        let rules = vec![Rule {
            src: pf::SrcMatch {
                pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                caps: vec![String::new()],
            },
            protos: vec![gre],
            // Two partial ranges covering port 0 and port 65535 separately — neither is all-ports.
            dst: vec![
                pf::DstMatch {
                    ports: 0..=0,
                    ips: vec!["5.6.7.8/32".parse().unwrap()],
                },
                pf::DstMatch {
                    ports: 60000..=u16::MAX,
                    ips: vec!["5.6.7.8/32".parse().unwrap()],
                },
            ],
        }];

        let mut bart = BartFilter::default();
        bart.insert("acl", rules.clone());
        bart.verify_integrity();
        let mut map = pf::HashbrownFilter::default();
        map.insert("acl".to_string(), rules);

        let probe = info(gre, "5.6.7.8", 0);
        assert!(
            !bart.can_access(&probe, []),
            "split partial ranges must not be treated as all-ports (bart)"
        );
        assert!(
            !map.can_access(&probe, []),
            "split partial ranges must not be treated as all-ports (map)"
        );
        assert_eq!(
            bart.can_access(&probe, []),
            map.can_access(&probe, []),
            "bart and map must agree on the split-range non-all-ports verdict"
        );
    }

    /// ICMPv6 takes the same IPs-only path as ICMP and must be exercised distinctly over an IPv6
    /// address (it carries Neighbor Discovery — a regression here breaks v6 connectivity). A port-80
    /// rule over a v6 prefix allows ICMPv6 to a covered address (IPs-only) and denies it elsewhere.
    #[test]
    fn icmpv6_matches_ips_only_over_a_v6_prefix() {
        use pf::FilterExt;
        let rules = vec![rule(
            &[IpProto::ICMPV6, IpProto::TCP],
            "2001:db8::/32",
            80..=80,
        )];

        let mut bart = BartFilter::default();
        bart.insert("acl", rules.clone());
        let mut map = pf::HashbrownFilter::default();
        map.insert("acl".to_string(), rules);

        for probe in [
            info(IpProto::ICMPV6, "2001:db8::1", 0), // granted v6 prefix -> allow (IPs-only)
            info(IpProto::ICMPV6, "2001:dead::1", 0), // other v6 prefix  -> deny
            info(IpProto::TCP, "2001:db8::1", 80),   // TCP in range      -> allow
            info(IpProto::TCP, "2001:db8::1", 443),  // TCP out of range  -> deny
        ] {
            assert_eq!(
                bart.can_access(&probe, []),
                map.can_access(&probe, []),
                "bart and map must agree on the ICMPv6/v6 verdict for {probe:?}"
            );
        }
        assert!(bart.can_access(&info(IpProto::ICMPV6, "2001:db8::1", 0), []));
        assert!(!bart.can_access(&info(IpProto::ICMPV6, "2001:dead::1", 0), []));
    }

    /// The production `BartFilter` and the reference map `Rule::matches` path must agree for every
    /// protocol/port combination — `CheckingFilter` runs both and flags divergence, so the iter44
    /// fix had to land in lockstep. This drives a shared rule set through both and asserts identical
    /// verdicts across ICMP, TCP (in/out of range), and a portless non-ICMP proto.
    #[test]
    fn bart_and_map_agree_on_icmp_and_port_modes() {
        use pf::FilterExt;
        let rules = vec![rule(
            &[IpProto::ICMP, IpProto::TCP, IpProto::UDP],
            "5.6.7.8/32",
            22..=22,
        )];

        let mut bart = BartFilter::default();
        bart.insert("acl", rules.clone());
        let mut map = pf::HashbrownFilter::default();
        map.insert("acl".to_string(), rules);

        for probe in [
            info(IpProto::ICMP, "5.6.7.8", 0),  // ICMP granted IP -> both allow
            info(IpProto::ICMP, "9.9.9.9", 0),  // ICMP other IP   -> both deny
            info(IpProto::TCP, "5.6.7.8", 22),  // TCP in range    -> both allow
            info(IpProto::TCP, "5.6.7.8", 443), // TCP out of range-> both deny
            info(IpProto::UDP, "5.6.7.8", 22),  // UDP in range    -> both allow
            info(IpProto::new(47), "5.6.7.8", 0), // GRE narrow port -> both deny
        ] {
            assert_eq!(
                bart.can_access(&probe, []),
                map.can_access(&probe, []),
                "bart and map filters must agree for {probe:?}"
            );
        }
    }

    prop_compose! {
        fn any_rule()(
            protos in proptest::collection::vec(any::<i64>(), 1..25),
            caps in proptest::collection::vec(any::<String>(), 1..25),
            dstmatches in proptest::collection::vec(dst_port::test::any_dstmatch(), 1..25),
            srcs in proptest::collection::vec(dst_port::test::any_ipnet(), 1..25),
        ) -> Rule {
            Rule {
                dst: dstmatches,
                protos: protos.into_iter().map(IpProto::new).collect(),
                src: pf::SrcMatch {
                    pfxs: srcs,
                    caps,
                }
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn prop_basic(name: String, rule in any_rule()) {
            // Add TCP (a port-ful proto) to the rule's proto set so the self-match probe below can
            // use the port-ful match path: a packet at the rule's port-range start self-matches. A
            // random `any::<i64>()` proto from `any_rule` is usually an "other" protocol, which now
            // matches IPs-only and only under an all-ports rule (Go `matchProtoAndIPsOnlyIfAllPorts`),
            // so probing with the raw generated proto would no longer self-match a narrow-port rule.
            // TCP exercises the same dst/src/proto bookkeeping while keeping the self-match valid.
            let mut rule = rule;
            rule.protos.push(IpProto::TCP);

            let mut filter = BartFilter::default();
            filter.insert(&name, vec![rule.clone()]);
            filter.verify_integrity();

            if let Some(dst) = rule.dst.first() &&
            let Some(dst_pfx) = dst.ips.first() &&
            let Some(src_pfx) = rule.src.pfxs.first()
            {
                let packet_info = PacketInfo {
                    dst: dst_pfx.addr(),
                    port: *dst.ports.start(),
                    src: src_pfx.addr(),
                    ip_proto: IpProto::TCP,
                    l4: crate::L4Header::Unknown,
                };
                let cap = rule.src.caps.iter().map(|cap| cap.as_str()).take(1).collect::<Vec<_>>();

                let rules = filter.lookup(&packet_info, &mut cap.iter().copied());
                prop_assert!(!rules.is_empty());
                prop_assert!(filter.can_access(&packet_info, cap));
            }

            filter.remove(&name);
            filter.verify_integrity();

            assert!(filter.rules_to_rulesets.is_empty());
            assert!(filter.rule_freelist.is_empty());
            assert!(filter.rulesets.is_empty());
            assert_eq!(filter.srcs.size(), 0);
        }
    }

    /// Regression (found by diff_filter_match): a narrower covering source prefix (`/32` in Rule 0)
    /// must not shadow a broader covering source prefix (`0.0.0.0/0` in Rule 1) for `BartFilter`.
    #[test]
    fn overlapping_src_prefixes_do_not_shadow_broader_rules() {
        use pf::FilterStorageExt;

        let rules = vec![
            Rule {
                src: pf::SrcMatch {
                    pfxs: vec!["100.64.0.1/32".parse().unwrap()],
                    caps: vec![],
                },
                protos: vec![IpProto::SCTP],
                dst: vec![pf::DstMatch {
                    ips: vec!["100.64.0.2/32".parse().unwrap()],
                    ports: 5000..=5000,
                }],
            },
            Rule {
                src: pf::SrcMatch {
                    pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                    caps: vec![],
                },
                protos: vec![IpProto::TCP],
                dst: vec![pf::DstMatch {
                    ips: vec!["0.0.0.0/0".parse().unwrap()],
                    ports: 443..=443,
                }],
            },
        ];

        let mut bart = BartFilter::default();
        let mut btree = pf::BTreeFilter::default();
        bart.insert("base", rules.clone());
        FilterStorageExt::insert(&mut btree, "base", rules);

        let tcp_probe = PacketInfo {
            src: "100.64.0.1".parse().unwrap(),
            dst: "100.64.0.9".parse().unwrap(),
            ip_proto: IpProto::TCP,
            port: 443,
            l4: crate::L4Header::Unknown,
        };
        assert!(btree.can_access(&tcp_probe, []));
        assert!(
            bart.can_access(&tcp_probe, []),
            "BartFilter must union all covering source prefixes instead of LPM shadowing"
        );
    }

    /// Regression: `1..=65535` (missing port `0`) and `0..=65534` (missing port `65535`) must not
    /// saturate to `0/0` in `PortPrefixIter`: port `0` TCP and portless non-ICMP protocols must be
    /// denied on `1..=65535`, matching `BTreeFilter`.
    #[test]
    fn near_full_port_ranges_exclude_missing_port_and_other_protos() {
        use pf::FilterStorageExt;

        let rules = vec![Rule {
            src: pf::SrcMatch {
                pfxs: vec!["100.64.0.0/10".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::TCP, IpProto::new(47)],
            dst: vec![pf::DstMatch {
                ips: vec!["100.64.0.0/10".parse().unwrap()],
                ports: 1..=u16::MAX,
            }],
        }];

        let mut bart = BartFilter::default();
        let mut btree = pf::BTreeFilter::default();
        bart.insert("base", rules.clone());
        FilterStorageExt::insert(&mut btree, "base", rules);

        for (ip_proto, port, expect) in [
            (IpProto::TCP, 0, false),
            (IpProto::TCP, 1, true),
            (IpProto::TCP, u16::MAX, true),
            (IpProto::new(47), 0, false),
        ] {
            let probe = PacketInfo {
                src: "100.64.0.1".parse().unwrap(),
                dst: "100.64.0.2".parse().unwrap(),
                ip_proto,
                port,
                l4: crate::L4Header::Unknown,
            };
            assert_eq!(btree.can_access(&probe, []), expect);
            assert_eq!(bart.can_access(&probe, []), expect);
        }
    }

    #[test]
    fn h01_try_insert_ruleset_rejects_excess_bitset_words() {
        let mut bart = BartFilter::default();
        assert!(bart.try_insert_ruleset("ok", vec![], MAX_BART_BITSET_WORDS));
        assert!(bart.bitset_words <= MAX_BART_BITSET_WORDS);
        bart.bitset_words = MAX_BART_BITSET_WORDS;
        let rule = Rule {
            src: pf::SrcMatch {
                pfxs: vec!["100.64.0.1/32".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![IpProto::TCP],
            dst: vec![pf::DstMatch {
                ips: vec!["100.64.0.2/32".parse().unwrap()],
                ports: 80..=80,
            }],
        };
        assert!(!bart.try_insert_ruleset("overflow", vec![rule], MAX_BART_BITSET_WORDS));
    }

    #[test]
    fn h09_cap_lookup_counts_toward_bitset_words_and_compact_stays_exact() {
        let mut bart = BartFilter::default();
        let caps: Vec<String> = (0..64)
            .map(|i| alloc::format!("example.com/cap-{i}"))
            .collect();
        let rule = Rule {
            src: pf::SrcMatch {
                pfxs: vec!["100.64.0.1/32".parse().unwrap()],
                caps,
            },
            protos: vec![IpProto::TCP],
            dst: vec![pf::DstMatch {
                ips: vec!["100.64.0.2/32".parse().unwrap()],
                ports: 443..=443,
            }],
        };
        assert!(bart.try_insert_ruleset("caps", vec![rule.clone()], MAX_BART_BITSET_WORDS));
        assert!(
            bart.bitset_words() > 0,
            "CapLookup words must be included in BartFilter::bitset_words()"
        );
        // Tight budget rejects capability flood inside try_insert_ruleset.
        let mut tiny = BartFilter::default();
        assert!(!tiny.try_insert_ruleset("caps", vec![rule], 4));

        // After removing the ruleset, `CapLookup::compact` must leave accounted words exact (0).
        bart.remove("caps");
        assert_eq!(bart.bitset_words(), 0);
    }

    #[test]
    fn l05_m13_checking_filter_try_insert_dyn_and_structural_accounting() {
        let rule = Rule {
            src: pf::SrcMatch {
                pfxs: vec!["100.64.0.1/32".parse().unwrap()],
                caps: vec!["example.com/long-cap-name".to_string()],
            },
            protos: vec![IpProto::TCP, IpProto::UDP],
            dst: vec![pf::DstMatch {
                ips: vec!["2001:db8::/32".parse().unwrap()],
                ports: 443..=443,
            }],
        };
        let mut cf = pf::CheckingFilter(BartFilter::default(), BartFilter::default());
        assert!(!cf.try_insert_dyn("tiny", &mut alloc::vec![rule.clone()].into_iter(), 4));
        assert_eq!(cf.0.bitset_words(), 0);
        assert_eq!(cf.1.bitset_words(), 0);
        assert!(cf.try_insert_dyn(
            "ok",
            &mut alloc::vec![rule].into_iter(),
            MAX_BART_BITSET_WORDS
        ));
        assert!(cf.0.bitset_words() >= 24);
        cf.remove("ok");
        assert_eq!(cf.0.bitset_words(), 0);
        assert_eq!(cf.1.bitset_words(), 0);
    }

    #[test]
    fn h11_large_ruleset_name_shares_single_arc_and_enforces_budget() {
        let name = "r".repeat(128 * 1024);
        let rules: Vec<Rule> = (0..4u16)
            .map(|p| Rule {
                src: pf::SrcMatch {
                    pfxs: vec!["100.64.0.1/32".parse().unwrap()],
                    caps: Vec::new(),
                },
                protos: vec![IpProto::TCP],
                dst: vec![pf::DstMatch {
                    ips: vec!["100.64.0.2/32".parse().unwrap()],
                    ports: (1000 + p)..=(1000 + p),
                }],
            })
            .collect();
        let mut bart = BartFilter::default();
        assert!(bart.try_insert_ruleset(&name, rules.clone(), MAX_BART_BITSET_WORDS));
        let first_arc = bart.rules_to_rulesets[0].as_ref().unwrap();
        for slot in &bart.rules_to_rulesets[1..] {
            assert!(
                Arc::ptr_eq(first_arc, slot.as_ref().unwrap()),
                "all rules in a ruleset must share a single Arc<str> name allocation"
            );
        }
        // Budget smaller than single name's words must fail closed.
        let mut tiny = BartFilter::default();
        assert!(!tiny.try_insert_ruleset(&name, rules, 1024));
        assert!(tiny.rules_to_rulesets.is_empty());
    }
}
