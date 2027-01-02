use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::group::SplitDecision;

/// Default maximum number of concurrently pinned 5-tuple flows.
pub const MAX_STICKY_FLOWS: usize = 8192;

/// Default idle TTL after which an unrefreshed sticky flow expires.
pub const DEFAULT_FLOW_IDLE_TTL: Duration = Duration::from_secs(300);

const NONE_IDX: u32 = u32::MAX;

static SPLIT_ROUTE_FLOWS_ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// Current number of active pinned 5-tuple flows across split-route tables.
pub fn split_route_flows_active() -> usize {
    SPLIT_ROUTE_FLOWS_ACTIVE.load(Ordering::Relaxed)
}

/// 5-tuple key identifying a transport flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
}

const SLOT_OCCUPIED: u8 = 1 << 0;
const SLOT_SRC_V6: u8 = 1 << 1;
const SLOT_DST_V6: u8 = 1 << 2;
const SLOT_DECISION_SHIFT: u8 = 3;
const SLOT_DECISION_MASK: u8 = 0b11 << SLOT_DECISION_SHIFT;

/// Exact 64-byte (single cache line) flow-table slot using 48-bit `16 µs` relative ticks
/// (~142.8-year span, sub-millisecond TTL accuracy) and packed `SplitDecision` + IPv4/IPv6 bytes.
#[derive(Debug, Clone, Copy)]
struct FlowSlot {
    policy_gen: u64,
    decision_peer: u32,
    prev: u32,
    next: u32,
    src_port: u16,
    dst_port: u16,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    last_seen_ticks_le: [u8; 6],
    proto: u8,
    flags: u8,
}

const _: [(); 64] = [(); core::mem::size_of::<FlowSlot>()];

impl FlowSlot {
    #[inline]
    const fn empty_linked(next_free: u32) -> Self {
        Self {
            policy_gen: 0,
            decision_peer: 0,
            prev: NONE_IDX,
            next: next_free,
            src_port: 0,
            dst_port: 0,
            src_ip: [0; 16],
            dst_ip: [0; 16],
            last_seen_ticks_le: [0; 6],
            proto: 0,
            flags: 0,
        }
    }

    #[inline]
    const fn is_occupied(&self) -> bool {
        (self.flags & SLOT_OCCUPIED) != 0
    }

    #[inline]
    fn clear_occupied(&mut self) {
        self.flags &= !SLOT_OCCUPIED;
    }

    #[inline]
    fn encode_ip(ip: IpAddr) -> ([u8; 16], bool) {
        match ip {
            IpAddr::V4(v4) => {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&v4.octets());
                (b, false)
            }
            IpAddr::V6(v6) => (v6.octets(), true),
        }
    }

    #[inline]
    fn decode_ip(bytes: &[u8; 16], is_v6: bool) -> IpAddr {
        if is_v6 {
            IpAddr::V6(core::net::Ipv6Addr::from(*bytes))
        } else {
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        }
    }

    #[inline]
    fn encode_decision(decision: SplitDecision) -> (u8, u32) {
        match decision {
            SplitDecision::Exit(pid) => (0 << SLOT_DECISION_SHIFT, pid.0),
            SplitDecision::Direct => (1 << SLOT_DECISION_SHIFT, 0),
            SplitDecision::Block => (2 << SLOT_DECISION_SHIFT, 0),
            SplitDecision::DefaultRoute => (3 << SLOT_DECISION_SHIFT, 0),
        }
    }

    #[inline]
    fn decision(&self) -> SplitDecision {
        match (self.flags & SLOT_DECISION_MASK) >> SLOT_DECISION_SHIFT {
            0 => SplitDecision::Exit(ts_transport::PeerId(self.decision_peer)),
            1 => SplitDecision::Direct,
            2 => SplitDecision::Block,
            _ => SplitDecision::DefaultRoute,
        }
    }

    #[inline]
    fn set_decision(&mut self, decision: SplitDecision) {
        let (bits, peer) = Self::encode_decision(decision);
        self.flags = (self.flags & !SLOT_DECISION_MASK) | bits;
        self.decision_peer = peer;
    }

    #[inline]
    fn key(&self) -> FlowKey {
        FlowKey {
            src_ip: Self::decode_ip(&self.src_ip, (self.flags & SLOT_SRC_V6) != 0),
            dst_ip: Self::decode_ip(&self.dst_ip, (self.flags & SLOT_DST_V6) != 0),
            src_port: self.src_port,
            dst_port: self.dst_port,
            proto: self.proto,
        }
    }

    #[inline]
    fn matches_key(&self, key: &FlowKey) -> bool {
        if !self.is_occupied()
            || self.src_port != key.src_port
            || self.dst_port != key.dst_port
            || self.proto != key.proto
        {
            return false;
        }
        let src_ok = match (key.src_ip, (self.flags & SLOT_SRC_V6) != 0) {
            (IpAddr::V4(v4), false) => self.src_ip[..4] == v4.octets(),
            (IpAddr::V6(v6), true) => self.src_ip == v6.octets(),
            _ => false,
        };
        if !src_ok {
            return false;
        }
        match (key.dst_ip, (self.flags & SLOT_DST_V6) != 0) {
            (IpAddr::V4(v4), false) => self.dst_ip[..4] == v4.octets(),
            (IpAddr::V6(v6), true) => self.dst_ip == v6.octets(),
            _ => false,
        }
    }

    #[inline]
    fn pack_tick(tick: u64) -> [u8; 6] {
        let b = tick.to_le_bytes();
        [b[0], b[1], b[2], b[3], b[4], b[5]]
    }

    #[inline]
    fn last_seen_tick(&self) -> u64 {
        let b = self.last_seen_ticks_le;
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], 0, 0])
    }

    #[inline]
    fn set_last_seen_tick(&mut self, tick: u64) {
        self.last_seen_ticks_le = Self::pack_tick(tick);
    }

    #[inline]
    fn new_occupied(
        key: FlowKey,
        decision: SplitDecision,
        policy_gen: u64,
        last_seen_tick: u64,
    ) -> Self {
        let (src_ip, src_v6) = Self::encode_ip(key.src_ip);
        let (dst_ip, dst_v6) = Self::encode_ip(key.dst_ip);
        let (dec_bits, decision_peer) = Self::encode_decision(decision);
        let mut flags = SLOT_OCCUPIED | dec_bits;
        if src_v6 {
            flags |= SLOT_SRC_V6;
        }
        if dst_v6 {
            flags |= SLOT_DST_V6;
        }
        Self {
            policy_gen,
            decision_peer,
            prev: NONE_IDX,
            next: NONE_IDX,
            src_port: key.src_port,
            dst_port: key.dst_port,
            src_ip,
            dst_ip,
            last_seen_ticks_le: Self::pack_tick(last_seen_tick),
            proto: key.proto,
            flags,
        }
    }
}

/// Fixed-capacity, generation-fenced 5-tuple sticky flow slab with O(1) lookup,
/// idle TTL expiry, bounded LRU eviction, lazy initial allocation, and zero steady-state heap allocations.
pub struct StickyFlowTable {
    slots: Box<[FlowSlot]>,
    buckets: Box<[u32]>,
    hasher: RandomState,
    epoch: Instant,
    idle_ttl_ticks: u64,
    idle_ttl: Duration,
    max_capacity: u32,
    len: usize,
    free_head: u32,
    lru_head: u32,
    lru_tail: u32,
}

impl StickyFlowTable {
    /// Maximum 48-bit `16 µs` tick value (~142.8 years of continuous monotonic table uptime;
    /// saturates cleanly beyond that bound).
    const MAX_TICK_48: u64 = (1u64 << 48) - 1;

    #[inline]
    fn duration_to_floor_ticks_16us(d: Duration) -> u64 {
        let ticks = d.as_micros() >> 4;
        if ticks > u128::from(Self::MAX_TICK_48) {
            Self::MAX_TICK_48
        } else {
            ticks as u64
        }
    }

    /// Convert configured `idle_ttl` to `16 µs` ticks, rounding any positive sub-`16 µs` duration
    /// up to `>= 1` tick so non-zero TTLs never expire immediately at insertion instant `t0`.
    #[inline]
    fn idle_ttl_to_ticks_16us(d: Duration) -> u64 {
        if d.is_zero() {
            return 0;
        }
        let ticks = (d.as_micros().saturating_add(15) >> 4).max(1);
        if ticks > u128::from(Self::MAX_TICK_48) {
            Self::MAX_TICK_48
        } else {
            ticks as u64
        }
    }

    #[inline]
    fn tick_at(&self, now: Instant) -> u64 {
        Self::duration_to_floor_ticks_16us(now.saturating_duration_since(self.epoch))
    }

    fn ensure_allocated(&mut self, first_now: Instant) {
        if !self.slots.is_empty() {
            return;
        }
        if first_now < self.epoch {
            self.epoch = first_now;
        }
        let cap = self.max_capacity as usize;
        let bucket_len = (cap.saturating_mul(2)).next_power_of_two().max(4);
        let mut slots = Vec::with_capacity(cap);
        for i in 0..cap {
            let next_free = if i + 1 < cap { (i + 1) as u32 } else { NONE_IDX };
            slots.push(FlowSlot::empty_linked(next_free));
        }
        self.slots = slots.into_boxed_slice();
        self.buckets = vec![NONE_IDX; bucket_len].into_boxed_slice();
        self.free_head = 0;
    }

    /// Create a sticky flow table with [`MAX_STICKY_FLOWS`] capacity and
    /// [`DEFAULT_FLOW_IDLE_TTL`] idle timeout.
    pub fn new() -> Self {
        Self::with_capacity_and_ttl(MAX_STICKY_FLOWS, DEFAULT_FLOW_IDLE_TTL)
    }

    /// Create a sticky flow table with bounded `capacity` (`>= 1`) and `idle_ttl`.
    /// Backing slabs allocate lazily on the first [`Self::insert`], and zero heap allocations occur thereafter.
    pub fn with_capacity_and_ttl(capacity: usize, idle_ttl: Duration) -> Self {
        let cap = capacity.clamp(1, (u32::MAX - 1) as usize) as u32;
        Self {
            slots: Box::new([]),
            buckets: Box::new([]),
            hasher: RandomState::new(),
            epoch: Instant::now(),
            idle_ttl_ticks: Self::idle_ttl_to_ticks_16us(idle_ttl),
            idle_ttl,
            max_capacity: cap,
            len: 0,
            free_head: NONE_IDX,
            lru_head: NONE_IDX,
            lru_tail: NONE_IDX,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.max_capacity as usize
    }

    #[cfg(test)]
    pub(crate) fn allocated_slots_for_test(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    pub fn idle_ttl(&self) -> Duration {
        self.idle_ttl
    }

    /// O(1) zero-alloc lookup. Refreshes `last_seen` and promotes the flow to
    /// MRU on hit; lazily evicts and returns `None` if expired.
    pub fn lookup(&mut self, key: &FlowKey, now: Instant) -> Option<SplitDecision> {
        self.lookup_entry(key, now).map(|(decision, _)| decision)
    }

    /// O(1) zero-alloc lookup returning `(SplitDecision, policy_gen)`.
    pub fn lookup_entry(&mut self, key: &FlowKey, now: Instant) -> Option<(SplitDecision, u64)> {
        if self.slots.is_empty() {
            return None;
        }
        let bucket_pos = self.find_bucket(key)?;
        let slot_idx = self.buckets[bucket_pos];
        let slot = self.slots[slot_idx as usize];
        let now_tick = self.tick_at(now);

        if self.is_expired_ticks(slot.last_seen_tick(), now_tick) {
            self.remove_slot_at_bucket(bucket_pos, slot_idx);
            return None;
        }

        self.slots[slot_idx as usize].set_last_seen_tick(now_tick);
        self.lru_move_to_head(slot_idx);
        Some((slot.decision(), slot.policy_gen))
    }

    /// Refresh an existing non-expired flow's `last_seen` timestamp without
    /// altering its pinned decision. Returns `true` if the flow was active.
    pub fn refresh(&mut self, key: &FlowKey, now: Instant) -> bool {
        self.lookup_entry(key, now).is_some()
    }

    /// Pin `key` to `decision` at `policy_gen`. If `key` already exists, its
    /// decision, generation, and timestamp are updated in place. If the table is
    /// at capacity, the least-recently-used (oldest idle) flow is evicted in O(1)
    /// with zero steady-state heap allocations.
    pub fn insert(
        &mut self,
        key: FlowKey,
        decision: SplitDecision,
        policy_gen: u64,
        now: Instant,
    ) {
        self.ensure_allocated(now);
        let now_tick = self.tick_at(now);
        if let Some(bucket_pos) = self.find_bucket(&key) {
            let slot_idx = self.buckets[bucket_pos];
            let slot = &mut self.slots[slot_idx as usize];
            slot.set_decision(decision);
            slot.policy_gen = policy_gen;
            slot.set_last_seen_tick(now_tick);
            self.lru_move_to_head(slot_idx);
            return;
        }

        // Acquire a slot: pop from free list or evict LRU tail in O(1).
        let slot_idx = if self.free_head != NONE_IDX {
            let idx = self.free_head;
            self.free_head = self.slots[idx as usize].next;
            self.len += 1;
            SPLIT_ROUTE_FLOWS_ACTIVE.fetch_add(1, Ordering::Relaxed);
            idx
        } else {
            // Table is full: evict LRU tail and reuse its slot (net len delta = 0).
            let victim = self.lru_tail;
            debug_assert!(victim != NONE_IDX);
            let victim_key = self.slots[victim as usize].key();
            if let Some(victim_bucket) = self.find_bucket(&victim_key) {
                self.remove_bucket_at(victim_bucket);
            }
            self.lru_detach(victim);
            victim
        };

        self.slots[slot_idx as usize] =
            FlowSlot::new_occupied(key, decision, policy_gen, now_tick);

        self.insert_bucket(slot_idx, &key);
        self.lru_push_head(slot_idx);
    }

    /// Explicitly remove a flow by key.
    pub fn remove(&mut self, key: &FlowKey) -> Option<SplitDecision> {
        if self.slots.is_empty() {
            return None;
        }
        let bucket_pos = self.find_bucket(key)?;
        let slot_idx = self.buckets[bucket_pos];
        let decision = self.slots[slot_idx as usize].decision();
        self.remove_slot_at_bucket(bucket_pos, slot_idx);
        Some(decision)
    }

    /// Purge all flows whose idle duration at `now` is `>= idle_ttl`.
    /// Walks from the LRU tail so it visits only expired entries + 1.
    pub fn purge_expired(&mut self, now: Instant) -> usize {
        if self.slots.is_empty() {
            return 0;
        }
        let now_tick = self.tick_at(now);
        let mut purged = 0;
        while self.lru_tail != NONE_IDX {
            let tail = self.lru_tail;
            let slot = self.slots[tail as usize];
            if !self.is_expired_ticks(slot.last_seen_tick(), now_tick) {
                break;
            }
            let key = slot.key();
            if let Some(bucket_pos) = self.find_bucket(&key) {
                self.remove_slot_at_bucket(bucket_pos, tail);
            } else {
                // Defensive: should never happen, but keep list consistent.
                self.lru_detach(tail);
                self.release_slot(tail);
            }
            purged += 1;
        }
        purged
    }

    /// Remove all entries from the table without deallocating backing storage.
    pub fn clear(&mut self) {
        if self.len == 0 {
            return;
        }
        let prev_len = self.len;
        self.buckets.fill(NONE_IDX);
        let cap = self.slots.len();
        for i in 0..cap {
            let next_free = if i + 1 < cap { (i + 1) as u32 } else { NONE_IDX };
            self.slots[i].clear_occupied();
            self.slots[i].prev = NONE_IDX;
            self.slots[i].next = next_free;
        }
        self.len = 0;
        self.free_head = 0;
        self.lru_head = NONE_IDX;
        self.lru_tail = NONE_IDX;
        SPLIT_ROUTE_FLOWS_ACTIVE.fetch_sub(prev_len, Ordering::Relaxed);
    }

    #[inline]
    fn is_expired_ticks(&self, last_seen_tick: u64, now_tick: u64) -> bool {
        now_tick.saturating_sub(last_seen_tick) >= self.idle_ttl_ticks
    }

    #[inline]
    fn bucket_index(&self, key: &FlowKey) -> usize {
        let hash = self.hasher.hash_one(key) as usize;
        hash & (self.buckets.len() - 1)
    }

    fn find_bucket(&self, key: &FlowKey) -> Option<usize> {
        let mask = self.buckets.len() - 1;
        let mut pos = self.bucket_index(key);
        loop {
            let slot_idx = self.buckets[pos];
            if slot_idx == NONE_IDX {
                return None;
            }
            let slot = &self.slots[slot_idx as usize];
            if slot.matches_key(key) {
                return Some(pos);
            }
            pos = (pos + 1) & mask;
        }
    }

    fn insert_bucket(&mut self, slot_idx: u32, key: &FlowKey) {
        let mask = self.buckets.len() - 1;
        let mut pos = self.bucket_index(key);
        while self.buckets[pos] != NONE_IDX {
            pos = (pos + 1) & mask;
        }
        self.buckets[pos] = slot_idx;
    }

    /// Tombstone-free backward-shift deletion for linear probing.
    fn remove_bucket_at(&mut self, mut hole: usize) {
        let mask = self.buckets.len() - 1;
        let mut scan = (hole + 1) & mask;
        loop {
            let slot_idx = self.buckets[scan];
            if slot_idx == NONE_IDX {
                self.buckets[hole] = NONE_IDX;
                return;
            }
            let ideal = self.bucket_index(&self.slots[slot_idx as usize].key());
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            let dist_scan = scan.wrapping_sub(ideal) & mask;
            if dist_hole < dist_scan {
                self.buckets[hole] = slot_idx;
                hole = scan;
            }
            scan = (scan + 1) & mask;
        }
    }

    fn remove_slot_at_bucket(&mut self, bucket_pos: usize, slot_idx: u32) {
        self.remove_bucket_at(bucket_pos);
        self.lru_detach(slot_idx);
        self.release_slot(slot_idx);
    }

    fn release_slot(&mut self, slot_idx: u32) {
        let slot = &mut self.slots[slot_idx as usize];
        slot.clear_occupied();
        slot.prev = NONE_IDX;
        slot.next = self.free_head;
        self.free_head = slot_idx;
        self.len -= 1;
        SPLIT_ROUTE_FLOWS_ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }

    fn lru_push_head(&mut self, slot_idx: u32) {
        self.slots[slot_idx as usize].prev = NONE_IDX;
        self.slots[slot_idx as usize].next = self.lru_head;
        if self.lru_head != NONE_IDX {
            self.slots[self.lru_head as usize].prev = slot_idx;
        } else {
            self.lru_tail = slot_idx;
        }
        self.lru_head = slot_idx;
    }

    fn lru_detach(&mut self, slot_idx: u32) {
        let prev = self.slots[slot_idx as usize].prev;
        let next = self.slots[slot_idx as usize].next;

        if prev != NONE_IDX {
            self.slots[prev as usize].next = next;
        } else {
            self.lru_head = next;
        }

        if next != NONE_IDX {
            self.slots[next as usize].prev = prev;
        } else {
            self.lru_tail = prev;
        }

        self.slots[slot_idx as usize].prev = NONE_IDX;
        self.slots[slot_idx as usize].next = NONE_IDX;
    }

    fn lru_move_to_head(&mut self, slot_idx: u32) {
        if self.lru_head == slot_idx {
            return;
        }
        self.lru_detach(slot_idx);
        self.lru_push_head(slot_idx);
    }
}

impl Default for StickyFlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StickyFlowTable {
    fn drop(&mut self) {
        if self.len > 0 {
            SPLIT_ROUTE_FLOWS_ACTIVE.fetch_sub(self.len, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use ts_transport::PeerId;

    use crate::expr::ExitHealthView;
    use crate::group::ExitGroupSelector;

    struct SimpleHealth(HashMap<String, (bool, Option<u32>)>);
    impl ExitHealthView for SimpleHealth {
        fn is_up(&self, name: &str) -> bool {
            self.0.get(name).is_some_and(|(up, _)| *up)
        }
        fn rtt_ms(&self, name: &str) -> Option<u32> {
            self.0.get(name).and_then(|(_, rtt)| *rtt)
        }
    }

    fn make_key(src_port: u16, dst_port: u16) -> FlowKey {
        FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            src_port,
            dst_port,
            proto: 6,
        }
    }

    #[test]
    fn sticky_flow_table_pins_existing_flow_across_group_switch_and_bounds_capacity() {
        let mut selector = ExitGroupSelector::new();
        let mut table = StickyFlowTable::new();
        let members = vec!["tokyo".to_string(), "osaka".to_string()];
        let mut peers = HashMap::new();
        peers.insert("tokyo".to_string(), PeerId(1));
        peers.insert("osaka".to_string(), PeerId(2));

        let now = Instant::now();
        let mut health = SimpleHealth(HashMap::from([
            ("tokyo".to_string(), (true, Some(40))),
            ("osaka".to_string(), (true, Some(50))),
        ]));

        // Flow A opens when tokyo is active -> pinned to tokyo.
        let flow_a = make_key(40000, 443);
        let decision_a = selector.select_for_group("asia", &members, &health, &peers);
        assert_eq!(decision_a, SplitDecision::Exit(PeerId(1)));
        table.insert(flow_a, decision_a, 1, now);

        // Group switches to osaka (>= 12 ms improvement).
        health.0.insert("osaka".to_string(), (true, Some(20)));
        let new_group_winner = selector.select_for_group("asia", &members, &health, &peers);
        assert_eq!(new_group_winner, SplitDecision::Exit(PeerId(2)));

        // Existing flow A MUST stay pinned to tokyo.
        assert_eq!(
            table.lookup(&flow_a, now + Duration::from_secs(1)),
            Some(SplitDecision::Exit(PeerId(1)))
        );

        // New flow B misses sticky table and pins to osaka.
        let flow_b = make_key(40001, 443);
        assert_eq!(table.lookup(&flow_b, now + Duration::from_secs(1)), None);
        table.insert(flow_b, new_group_winner, 1, now + Duration::from_secs(1));
        assert_eq!(
            table.lookup(&flow_b, now + Duration::from_secs(2)),
            Some(SplitDecision::Exit(PeerId(2)))
        );

        // Saturate beyond MAX_STICKY_FLOWS by +500 flows and verify strict capacity bound.
        let base_t = now + Duration::from_secs(5);
        for i in 0..(MAX_STICKY_FLOWS + 500) {
            let key = FlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(
                    10,
                    0,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                )),
                dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                src_port: (1024 + (i % 50_000)) as u16,
                dst_port: 443,
                proto: 6,
            };
            table.insert(
                key,
                SplitDecision::Exit(PeerId(2)),
                1,
                base_t + Duration::from_millis(i as u64),
            );
        }
        assert!(table.len() <= MAX_STICKY_FLOWS);
        assert_eq!(table.len(), MAX_STICKY_FLOWS);
    }

    #[test]
    fn sticky_flow_table_lru_eviction_and_idle_ttl_expiry() {
        let mut table = StickyFlowTable::with_capacity_and_ttl(3, Duration::from_secs(60));
        let t0 = Instant::now();

        let k1 = make_key(1001, 443);
        let k2 = make_key(1002, 443);
        let k3 = make_key(1003, 443);
        let k4 = make_key(1004, 443);

        table.insert(k1, SplitDecision::Exit(PeerId(1)), 1, t0);
        table.insert(k2, SplitDecision::Exit(PeerId(2)), 1, t0 + Duration::from_secs(1));
        table.insert(k3, SplitDecision::Exit(PeerId(3)), 1, t0 + Duration::from_secs(2));

        // Refresh k1 so k2 becomes the least-recently-used flow.
        assert_eq!(
            table.lookup(&k1, t0 + Duration::from_secs(3)),
            Some(SplitDecision::Exit(PeerId(1)))
        );

        // Inserting k4 must evict k2, keeping k1, k3, k4.
        table.insert(k4, SplitDecision::Direct, 1, t0 + Duration::from_secs(4));
        assert_eq!(table.len(), 3);
        assert_eq!(table.lookup(&k2, t0 + Duration::from_secs(5)), None);
        assert_eq!(
            table.lookup(&k1, t0 + Duration::from_secs(5)),
            Some(SplitDecision::Exit(PeerId(1)))
        );
        assert_eq!(
            table.lookup(&k3, t0 + Duration::from_secs(5)),
            Some(SplitDecision::Exit(PeerId(3)))
        );
        assert_eq!(
            table.lookup(&k4, t0 + Duration::from_secs(5)),
            Some(SplitDecision::Direct)
        );

        // Advance past idle TTL (60 s): k1/k3/k4 expire.
        let t_expired = t0 + Duration::from_secs(70);
        assert_eq!(table.purge_expired(t_expired), 3);
        assert!(table.is_empty());
    }

    #[test]
    fn sticky_flow_table_churn_maintains_probe_integrity() {
        let mut table = StickyFlowTable::with_capacity_and_ttl(64, Duration::from_secs(300));
        let now = Instant::now();

        for round in 0..4u16 {
            for i in 0..64u16 {
                let k = make_key(round * 100 + i, 443);
                table.insert(k, SplitDecision::Exit(PeerId(u32::from(i))), 1, now);
            }
            assert_eq!(table.len(), 64);

            // Remove every even key and verify every odd key is still findable.
            for i in (0..64u16).step_by(2) {
                let k = make_key(round * 100 + i, 443);
                assert_eq!(table.remove(&k), Some(SplitDecision::Exit(PeerId(u32::from(i)))));
            }
            assert_eq!(table.len(), 32);

            for i in (1..64u16).step_by(2) {
                let k = make_key(round * 100 + i, 443);
                assert_eq!(
                    table.lookup(&k, now),
                    Some(SplitDecision::Exit(PeerId(u32::from(i))))
                );
            }
            table.clear();
            assert!(table.is_empty());
        }
    }

    #[test]
    fn sticky_flow_table_starts_unallocated_and_packs_flow_slot_within_64b() {
        assert!(
            core::mem::size_of::<FlowSlot>() <= 64,
            "FlowSlot must fit within one 64-byte cache line, got {} B",
            core::mem::size_of::<FlowSlot>()
        );
        let mut tbl = StickyFlowTable::with_capacity_and_ttl(512, Duration::from_millis(5));
        assert_eq!(tbl.capacity(), 512);
        assert_eq!(
            tbl.allocated_slots_for_test(),
            0,
            "StickyFlowTable must not allocate slots/buckets before first insert"
        );
        let t0 = Instant::now();
        let k_v6 = FlowKey {
            src_ip: "fd7a:115c:a1e0::1".parse().unwrap(),
            dst_ip: "2001:4860:4860::8888".parse().unwrap(),
            src_port: 53000,
            dst_port: 443,
            proto: 17,
        };
        assert_eq!(tbl.lookup(&k_v6, t0), None);
        assert_eq!(tbl.allocated_slots_for_test(), 0);

        tbl.insert(k_v6, SplitDecision::Exit(PeerId(7)), 42, t0);
        assert_eq!(tbl.allocated_slots_for_test(), 512);
        assert_eq!(
            tbl.lookup_entry(&k_v6, t0 + Duration::from_millis(2)),
            Some((SplitDecision::Exit(PeerId(7)), 42))
        );
        // Sub-10ms TTL expiry (+7 ms >= 5 ms after the +2 ms lookup refresh).
        assert_eq!(tbl.lookup(&k_v6, t0 + Duration::from_millis(8)), None);
    }

    #[test]
    fn sub_16us_nonzero_idle_ttl_keeps_flow_alive_at_insertion_instant_and_zero_ttl_expires() {
        let t0 = Instant::now();
        let k = make_key(1, 443);

        let mut short_tbl = StickyFlowTable::with_capacity_and_ttl(16, Duration::from_micros(5));
        short_tbl.insert(k, SplitDecision::Exit(PeerId(3)), 1, t0);
        assert_eq!(
            short_tbl.lookup(&k, t0),
            Some(SplitDecision::Exit(PeerId(3))),
            "positive <16us idle_ttl must round up to >=1 tick so flow does not expire at t0"
        );
        assert_eq!(short_tbl.lookup(&k, t0 + Duration::from_micros(32)), None);

        let mut zero_tbl = StickyFlowTable::with_capacity_and_ttl(16, Duration::ZERO);
        zero_tbl.insert(k, SplitDecision::Exit(PeerId(3)), 1, t0);
        assert_eq!(zero_tbl.lookup(&k, t0), None);
    }
}
