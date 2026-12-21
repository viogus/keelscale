//! Two-generation time-windowed deduplication set for Disco replay protection (`[H-06]`).

use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Two-generation time-windowed deduplication set sized strictly above `32/s * 60s = 1920` so
/// 65-packet cyclic replays cannot evict live entries within the window (`[H-06]`).
pub(super) struct TimedReplaySet<T> {
    prev: HashSet<T>,
    curr: HashSet<T>,
    curr_started: Instant,
    pub(super) last_seen: Instant,
}

impl<T: Eq + core::hash::Hash + Copy> TimedReplaySet<T> {
    const GEN_WINDOW: Duration = Duration::from_secs(60);
    const MAX_PER_GEN: usize = 2_048;

    pub(super) fn new(now: Instant) -> Self {
        Self {
            prev: HashSet::new(),
            curr: HashSet::new(),
            curr_started: now,
            last_seen: now,
        }
    }

    fn advance(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.curr_started);
        if elapsed >= Self::GEN_WINDOW * 2 {
            self.prev.clear();
            self.curr.clear();
            self.curr_started = now;
        } else if elapsed >= Self::GEN_WINDOW {
            self.prev = core::mem::take(&mut self.curr);
            self.curr_started = now;
        }
    }

    pub(super) fn contains(&mut self, item: &T, now: Instant) -> bool {
        self.advance(now);
        self.curr.contains(item) || self.prev.contains(item) || self.curr.len() >= Self::MAX_PER_GEN
    }

    pub(super) fn insert(&mut self, item: T, now: Instant) -> bool {
        self.advance(now);
        self.last_seen = now;
        if self.curr.contains(&item)
            || self.prev.contains(&item)
            || self.curr.len() >= Self::MAX_PER_GEN
        {
            return true;
        }
        self.curr.insert(item);
        false
    }
}
