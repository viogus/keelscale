use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use ts_transport::PeerId;

use crate::expr::ExitHealthView;
use crate::policy::{GroupConfig, GroupMember, GroupStrategy};

/// Minimum RTT improvement (in milliseconds) required before switching a
/// group's active exit winner away from a healthy incumbent.
pub const GROUP_HYSTERESIS_MS: u32 = 12;

static SPLIT_ROUTE_FAIL_CLOSED_DROPS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total number of packets/flows dropped by fail-closed `[exit, block]` groups.
pub fn split_route_fail_closed_drops_total() -> u64 {
    SPLIT_ROUTE_FAIL_CLOSED_DROPS_TOTAL.load(Ordering::Relaxed)
}

/// Record a fail-closed drop in the global monotonic counter.
#[inline]
pub(crate) fn record_fail_closed_drop() {
    SPLIT_ROUTE_FAIL_CLOSED_DROPS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// Resolved routing decision for a packet or 5-tuple flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SplitDecision {
    Exit(PeerId),
    Direct,
    Block,
    DefaultRoute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalFallback {
    None,
    Block,
    Direct,
}

enum ParsedMember<'a> {
    Exit(&'a str),
    Block,
    Direct,
}

fn parse_raw_member(raw: &str) -> ParsedMember<'_> {
    let trimmed = raw.trim();
    if trimmed == "block" {
        return ParsedMember::Block;
    }
    if trimmed == "direct" {
        return ParsedMember::Direct;
    }
    if let Some(name) = trimmed.strip_prefix("exit:") {
        return ParsedMember::Exit(name.trim());
    }
    ParsedMember::Exit(trimmed)
}

/// Stateful exit-node group selector enforcing `>= 12 ms` anti-flap hysteresis
/// and fail-closed `[exit, block]` chains.
#[derive(Debug, Default, Clone)]
pub struct ExitGroupSelector {
    active: HashMap<String, String>,
}

impl ExitGroupSelector {
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
        }
    }

    /// Return the currently selected incumbent exit name for `group_name`, if any.
    pub fn active_member(&self, group_name: &str) -> Option<&str> {
        self.active.get(group_name).map(String::as_str)
    }

    /// Read-only view of all active group selections (`group_name -> exit_name`).
    pub fn active_selections(&self) -> &HashMap<String, String> {
        &self.active
    }

    /// Remove cached incumbent selections for groups that no longer match `keep`.
    pub fn retain_groups<F>(&mut self, mut keep: F)
    where
        F: FnMut(&str) -> bool,
    {
        self.active.retain(|group, _| keep(group));
    }

    /// Clear all cached incumbent selections.
    pub fn reset(&mut self) {
        self.active.clear();
    }

    /// Select an exit (or terminal fallback) for `group_name` from raw member
    /// names (`"tokyo"`, `"exit:tokyo"`, `"block"`, `"direct"`), applying
    /// lowest-RTT selection with `>= 12 ms` hysteresis and fail-closed `[exit, block]`.
    pub fn select_for_group(
        &mut self,
        group_name: &str,
        members: &[String],
        health: &dyn ExitHealthView,
        peers: &HashMap<String, PeerId>,
    ) -> SplitDecision {
        let mut candidates: Vec<&str> = Vec::with_capacity(members.len());
        let mut terminal = TerminalFallback::None;

        for raw in members {
            match parse_raw_member(raw) {
                ParsedMember::Exit(name) => {
                    if !name.is_empty() {
                        candidates.push(name);
                    }
                }
                ParsedMember::Block => {
                    terminal = TerminalFallback::Block;
                    break;
                }
                ParsedMember::Direct => {
                    terminal = TerminalFallback::Direct;
                    break;
                }
            }
        }

        let (winner, decision) = self.evaluate_candidates(
            group_name,
            GroupStrategy::LowestRtt,
            &candidates,
            terminal,
            health,
            peers,
            true,
        );
        self.update_incumbent(group_name, winner);
        decision
    }

    /// Select an exit (or terminal fallback) using a parsed [`GroupConfig`].
    pub fn select_for_config(
        &mut self,
        group_name: &str,
        config: &GroupConfig,
        health: &dyn ExitHealthView,
        peers: &HashMap<String, PeerId>,
    ) -> SplitDecision {
        let (candidates, terminal) = split_config_members(&config.members);
        let (winner, decision) = self.evaluate_candidates(
            group_name,
            config.strategy,
            &candidates,
            terminal,
            health,
            peers,
            true,
        );
        self.update_incumbent(group_name, winner);
        decision
    }

    /// Pure read-only preview of what [`Self::select_for_config`] would return,
    /// without mutating incumbent state or incrementing fail-closed drop counters.
    pub fn preview_for_config(
        &self,
        group_name: &str,
        config: &GroupConfig,
        health: &dyn ExitHealthView,
        peers: &HashMap<String, PeerId>,
    ) -> SplitDecision {
        let (candidates, terminal) = split_config_members(&config.members);
        let (_, decision) = self.evaluate_candidates(
            group_name,
            config.strategy,
            &candidates,
            terminal,
            health,
            peers,
            false,
        );
        decision
    }

    fn update_incumbent(&mut self, group_name: &str, winner: Option<&str>) {
        match winner {
            Some(name) => {
                if self.active.get(group_name).map(String::as_str) != Some(name) {
                    self.active.insert(group_name.to_string(), name.to_string());
                }
            }
            None => {
                self.active.remove(group_name);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_candidates<'a>(
        &self,
        group_name: &str,
        strategy: GroupStrategy,
        candidates: &[&'a str],
        terminal: TerminalFallback,
        health: &dyn ExitHealthView,
        peers: &HashMap<String, PeerId>,
        record_drops: bool,
    ) -> (Option<&'a str>, SplitDecision) {
        let chosen = match strategy {
            GroupStrategy::Failover => select_failover(candidates, health, peers),
            GroupStrategy::LowestRtt => {
                let incumbent = self.active.get(group_name).map(String::as_str);
                select_lowest_rtt_with_hysteresis(incumbent, candidates, health, peers)
            }
        };

        if let Some((name, peer_id)) = chosen {
            return (Some(name), SplitDecision::Exit(peer_id));
        }

        let decision = match terminal {
            TerminalFallback::Block => {
                if record_drops {
                    record_fail_closed_drop();
                }
                SplitDecision::Block
            }
            TerminalFallback::Direct => SplitDecision::Direct,
            TerminalFallback::None => SplitDecision::DefaultRoute,
        };
        (None, decision)
    }
}

fn split_config_members(members: &[GroupMember]) -> (Vec<&str>, TerminalFallback) {
    let mut candidates = Vec::with_capacity(members.len());
    let mut terminal = TerminalFallback::None;

    for member in members {
        match member {
            GroupMember::Exit(name) => candidates.push(name.as_str()),
            GroupMember::Block => {
                terminal = TerminalFallback::Block;
                break;
            }
            GroupMember::Direct => {
                terminal = TerminalFallback::Direct;
                break;
            }
        }
    }

    (candidates, terminal)
}

fn is_usable(name: &str, health: &dyn ExitHealthView, peers: &HashMap<String, PeerId>) -> Option<PeerId> {
    if !health.is_up(name) {
        return None;
    }
    peers.get(name).copied()
}

fn select_failover<'a>(
    candidates: &[&'a str],
    health: &dyn ExitHealthView,
    peers: &HashMap<String, PeerId>,
) -> Option<(&'a str, PeerId)> {
    for &name in candidates {
        if let Some(peer_id) = is_usable(name, health, peers) {
            return Some((name, peer_id));
        }
    }
    None
}

fn select_lowest_rtt_with_hysteresis<'a>(
    incumbent: Option<&str>,
    candidates: &[&'a str],
    health: &dyn ExitHealthView,
    peers: &HashMap<String, PeerId>,
) -> Option<(&'a str, PeerId)> {
    // Find the best healthy & mapped candidate (lowest RTT, ties broken by list order).
    let mut best: Option<(&'a str, PeerId, Option<u32>)> = None;
    let mut healthy_incumbent: Option<(&'a str, PeerId, Option<u32>)> = None;

    for &name in candidates {
        let Some(peer_id) = is_usable(name, health, peers) else {
            continue;
        };
        let rtt = health.rtt_ms(name);

        if incumbent == Some(name) && healthy_incumbent.is_none() {
            healthy_incumbent = Some((name, peer_id, rtt));
        }

        let is_better = match best {
            None => true,
            Some((_, _, best_rtt)) => match (rtt, best_rtt) {
                (Some(r), Some(br)) => r < br,
                (Some(_), None) => true,
                (None, _) => false,
            },
        };
        if is_better {
            best = Some((name, peer_id, rtt));
        }
    }

    let (best_name, best_peer, best_rtt) = best?;

    if let Some((inc_name, inc_peer, inc_rtt)) = healthy_incumbent {
        if inc_name == best_name {
            return Some((inc_name, inc_peer));
        }
        let should_switch = match (inc_rtt, best_rtt) {
            (Some(inc), Some(challenger)) => inc.saturating_sub(challenger) >= GROUP_HYSTERESIS_MS,
            (None, Some(_)) => true,
            (_, None) => false,
        };
        if !should_switch {
            return Some((inc_name, inc_peer));
        }
    }

    Some((best_name, best_peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHealth {
        entries: HashMap<String, (bool, Option<u32>)>,
    }

    impl MockHealth {
        fn new(items: &[(&str, bool, Option<u32>)]) -> Self {
            let mut entries = HashMap::new();
            for &(name, up, rtt) in items {
                entries.insert(name.to_string(), (up, rtt));
            }
            Self { entries }
        }

        fn set(&mut self, name: &str, up: bool, rtt: Option<u32>) {
            self.entries.insert(name.to_string(), (up, rtt));
        }
    }

    impl ExitHealthView for MockHealth {
        fn is_up(&self, name: &str) -> bool {
            self.entries.get(name).is_some_and(|(up, _)| *up)
        }

        fn rtt_ms(&self, name: &str) -> Option<u32> {
            self.entries.get(name).and_then(|(_, rtt)| *rtt)
        }
    }

    #[test]
    fn group_enforces_12ms_hysteresis_and_switches_on_down() {
        let mut selector = ExitGroupSelector::new();
        let members = vec!["tokyo".to_string(), "osaka".to_string()];
        let mut peers = HashMap::new();
        peers.insert("tokyo".to_string(), PeerId(1));
        peers.insert("osaka".to_string(), PeerId(2));

        // Initial selection: tokyo (40 ms) beats osaka (55 ms).
        let mut health = MockHealth::new(&[("tokyo", true, Some(40)), ("osaka", true, Some(55))]);
        assert_eq!(
            selector.select_for_group("fast-asia", &members, &health, &peers),
            SplitDecision::Exit(PeerId(1))
        );
        assert_eq!(selector.active_member("fast-asia"), Some("tokyo"));

        // Challenger osaka drops to 30 ms (diff 10 ms < 12 ms): stays on tokyo.
        health.set("osaka", true, Some(30));
        assert_eq!(
            selector.select_for_group("fast-asia", &members, &health, &peers),
            SplitDecision::Exit(PeerId(1))
        );

        // Challenger osaka drops to 29 ms (diff 11 ms < 12 ms): still stays on tokyo.
        health.set("osaka", true, Some(29));
        assert_eq!(
            selector.select_for_group("fast-asia", &members, &health, &peers),
            SplitDecision::Exit(PeerId(1))
        );

        // Exact boundary: 28 ms (diff 12 ms >= 12 ms) switches to osaka.
        health.set("osaka", true, Some(28));
        assert_eq!(
            selector.select_for_group("fast-asia", &members, &health, &peers),
            SplitDecision::Exit(PeerId(2))
        );
        assert_eq!(selector.active_member("fast-asia"), Some("osaka"));

        // Switch back requires >= 12 ms improvement (tokyo at 15 ms -> diff 13 ms).
        health.set("tokyo", true, Some(15));
        assert_eq!(
            selector.select_for_group("fast-asia", &members, &health, &peers),
            SplitDecision::Exit(PeerId(1))
        );

        // Incumbent tokyo goes down: switches immediately to osaka regardless of RTT.
        health.set("tokyo", false, None);
        health.set("osaka", true, Some(90));
        assert_eq!(
            selector.select_for_group("fast-asia", &members, &health, &peers),
            SplitDecision::Exit(PeerId(2))
        );
    }

    #[test]
    fn group_fail_closed_chain_blocks_when_all_exits_offline() {
        let mut selector = ExitGroupSelector::new();
        let members = vec!["home-isp".to_string(), "block".to_string()];
        let mut peers = HashMap::new();
        peers.insert("home-isp".to_string(), PeerId(10));

        // When home-isp is up, route through home-isp.
        let mut health = MockHealth::new(&[("home-isp", true, Some(15))]);
        assert_eq!(
            selector.select_for_group("clean-home", &members, &health, &peers),
            SplitDecision::Exit(PeerId(10))
        );

        // When home-isp goes offline, MUST return Block and increment fail-closed counter.
        let before = split_route_fail_closed_drops_total();
        health.set("home-isp", false, None);
        assert_eq!(
            selector.select_for_group("clean-home", &members, &health, &peers),
            SplitDecision::Block
        );
        assert!(split_route_fail_closed_drops_total() > before);
        assert_eq!(selector.active_member("clean-home"), None);

        // Also fail-closed when exit is up in health view but unmapped in peers.
        let before_unmapped = split_route_fail_closed_drops_total();
        health.set("home-isp", true, Some(15));
        let empty_peers = HashMap::new();
        assert_eq!(
            selector.select_for_group("clean-home", &members, &health, &empty_peers),
            SplitDecision::Block
        );
        assert!(split_route_fail_closed_drops_total() > before_unmapped);
    }

    #[test]
    fn group_config_failover_direct_and_default_fallbacks() {
        let mut selector = ExitGroupSelector::new();
        let peers = HashMap::from([
            ("primary".to_string(), PeerId(1)),
            ("backup".to_string(), PeerId(2)),
        ]);

        let failover_cfg = GroupConfig {
            strategy: GroupStrategy::Failover,
            members: vec![
                GroupMember::Exit("primary".into()),
                GroupMember::Exit("backup".into()),
                GroupMember::Direct,
            ],
        };

        // Failover prefers primary even if backup has lower RTT.
        let mut health = MockHealth::new(&[
            ("primary", true, Some(80)),
            ("backup", true, Some(10)),
        ]);
        assert_eq!(
            selector.select_for_config("corp", &failover_cfg, &health, &peers),
            SplitDecision::Exit(PeerId(1))
        );

        // Primary down -> backup.
        health.set("primary", false, None);
        assert_eq!(
            selector.select_for_config("corp", &failover_cfg, &health, &peers),
            SplitDecision::Exit(PeerId(2))
        );

        // Both down -> Direct fallback (not Block).
        health.set("backup", false, None);
        assert_eq!(
            selector.select_for_config("corp", &failover_cfg, &health, &peers),
            SplitDecision::Direct
        );

        // Group without terminal falls back to DefaultRoute when all exits are down.
        let no_term = vec!["exit:primary".to_string(), "exit:backup".to_string()];
        assert_eq!(
            selector.select_for_group("open", &no_term, &health, &peers),
            SplitDecision::DefaultRoute
        );
    }
}
