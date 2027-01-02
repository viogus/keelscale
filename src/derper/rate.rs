//! Rate-limiting constants, token-bucket helpers, inflight queues, and route caching for the DERP server.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use tokio::sync::mpsc;
use ts_derp::frame::PeerGoneReason;
use ts_keys::NodePublicKey;

use super::{RATE_SHARDS, ROUTE_CACHE_SLOTS};

pub(super) const DERP_DISCO_TX_BURST_MT: u64 = 16_000;
pub(super) const DERP_DISCO_TX_REFILL_PER_SEC: u64 = 16;
pub(super) const DERP_DISCO_S48_BURST_MT: u64 = 32_000;
pub(super) const DERP_DISCO_S48_REFILL_PER_SEC: u64 = 32;
pub(super) const DERP_CONN_PKT_BURST_MT: u64 = 2_048_000;
pub(super) const DERP_CONN_PKT_REFILL_PER_SEC: u64 = 2_048;
pub(super) const DERP_DATA_TX_BURST_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const DERP_DATA_TX_BYTES_PER_SEC: u64 = 2 * 1024 * 1024;
pub(super) const DERP_DATA_MIN_FRAME_BYTES: u64 = 64;
pub(super) const MAX_DISCO_INFLIGHT_PER_SENDER: u8 = 8;
pub(super) const MAX_DATA_INFLIGHT_PER_SENDER: u8 = 16;
pub(super) const MAX_OPEN_ORIGIN_DISCO_INFLIGHT: u8 = 8;
pub(super) const MAX_OPEN_ORIGIN_DATA_INFLIGHT: u8 = 8;
pub(super) const MAX_OPEN_SESSIONS_PER_IP: usize = 32;
pub(super) const MAX_OPEN_SESSIONS_PER_V6_SLASH48: usize = 64;
pub(super) const MAX_DISCO_WRITE_STREAK: u8 = 4;
pub(super) const MAX_DISCO_RATE_ENTRIES: usize = 4_096;
pub(super) const MAX_PRIORITY_DISCO_BYTES: usize = 1_536;

pub(super) fn refill_bucket(
    state: &mut (u64, std::time::Instant),
    burst: u64,
    rate_per_sec: u64,
    now: std::time::Instant,
) {
    let raw_ms = now.saturating_duration_since(state.1).as_millis();
    let elapsed_ms = raw_ms.min(60_000) as u64;
    if elapsed_ms > 0 {
        let added = elapsed_ms
            .saturating_mul(rate_per_sec)
            .saturating_div(1_000);
        if added > 0 {
            state.0 = state.0.saturating_add(added).min(burst);
            if state.0 >= burst || raw_ms >= 60_000 {
                state.1 = now;
            } else {
                state.1 += Duration::from_millis(elapsed_ms);
            }
        } else if raw_ms >= 60_000 {
            state.1 = now;
        }
    }
}

pub(super) fn refill_and_take_disco_tx_rate(
    state: &mut (u64, std::time::Instant),
    burst_mt: u64,
    refill_per_sec: u64,
    now: std::time::Instant,
) -> bool {
    refill_disco_bucket_mt(state, burst_mt, refill_per_sec, now);
    if state.0 < 1_000 {
        return false;
    }
    state.0 -= 1_000;
    true
}

pub(super) fn refill_disco_bucket_mt(
    state: &mut (u64, std::time::Instant),
    burst_mt: u64,
    refill_per_sec: u64,
    now: std::time::Instant,
) {
    let raw_ms = now.saturating_duration_since(state.1).as_millis();
    let elapsed_ms = raw_ms.min(60_000) as u64;
    if elapsed_ms > 0 {
        let added = elapsed_ms.saturating_mul(refill_per_sec);
        state.0 = state.0.saturating_add(added).min(burst_mt);
        if state.0 >= burst_mt || raw_ms >= 60_000 {
            state.1 = now;
        } else {
            state.1 += Duration::from_millis(elapsed_ms);
        }
    }
}

#[cfg(test)]
pub(super) fn refill_and_take_disco_tx(
    state: &mut (u64, std::time::Instant),
    now: std::time::Instant,
) -> bool {
    refill_and_take_disco_tx_rate(
        state,
        DERP_DISCO_TX_BURST_MT,
        DERP_DISCO_TX_REFILL_PER_SEC,
        now,
    )
}

pub(super) fn maybe_shrink_hash_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    if map.capacity() > MAX_DISCO_RATE_ENTRIES && map.len() < map.capacity() / 4 {
        map.shrink_to(map.len().max(1_024));
    }
}

pub(super) fn prune_rate_map<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, (u64, std::time::Instant)>,
    key: &K,
    now: std::time::Instant,
) {
    if !map.contains_key(key) && map.len() >= MAX_DISCO_RATE_ENTRIES {
        map.retain(|_, (_, last)| now.saturating_duration_since(*last) < Duration::from_secs(120));
        if map.len() >= MAX_DISCO_RATE_ENTRIES
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (_, last))| *last)
                .map(|(&k, _)| k)
        {
            map.remove(&oldest);
        }
        maybe_shrink_hash_map(map);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum InflightKey {
    Sender(NodePublicKey),
    OpenIp(IpAddr),
    OpenS48([u8; 6]),
}

pub(super) struct InflightTracker {
    counts: Mutex<HashMap<InflightKey, u8>>,
}

impl InflightTracker {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::new()),
        })
    }

    pub(super) fn try_acquire_batch(
        self: &Arc<Self>,
        specs: &[(InflightKey, u8)],
    ) -> Option<InflightBatchGuard> {
        debug_assert!(specs.len() <= 3);
        if specs.len() > 3 {
            return None;
        }
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (idx, &(key, cap)) in specs.iter().enumerate() {
            let pending_dup = specs[..idx]
                .iter()
                .filter(|&&(prev_k, _)| prev_k == key)
                .count() as u8;
            let cur = counts
                .get(&key)
                .copied()
                .unwrap_or(0)
                .saturating_add(pending_dup);
            if cur >= cap {
                return None;
            }
        }
        let mut keys = [None; 3];
        for (idx, &(key, _)) in specs.iter().enumerate() {
            let cur = counts.get(&key).copied().unwrap_or(0);
            counts.insert(key, cur.saturating_add(1));
            keys[idx] = Some(key);
        }
        Some(InflightBatchGuard {
            tracker: Some(Arc::clone(self)),
            keys,
            len: specs.len() as u8,
        })
    }

    #[cfg(test)]
    pub(super) fn len_for_test(&self) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

#[derive(Default)]
pub(super) struct InflightBatchGuard {
    tracker: Option<Arc<InflightTracker>>,
    keys: [Option<InflightKey>; 3],
    len: u8,
}

impl Drop for InflightBatchGuard {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        let Some(ref tracker) = self.tracker else {
            return;
        };
        let mut counts = tracker
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in self.keys[..usize::from(self.len)].iter().flatten() {
            if let Some(cnt) = counts.get_mut(key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    counts.remove(key);
                }
            }
        }
        maybe_shrink_hash_map(&mut counts);
    }
}

pub(super) struct OutboundPacket {
    pub(super) src: NodePublicKey,
    pub(super) data: Bytes,
    pub(super) _slots: InflightBatchGuard,
}

#[derive(Debug)]
pub(super) enum ControlFrame {
    ServerPing([u8; 8]),
    Pong([u8; 8]),
    PeerGone {
        key: NodePublicKey,
        reason: PeerGoneReason,
    },
}

#[derive(Clone)]
pub(super) struct TargetHandles {
    pub(super) send_tx: mpsc::Sender<OutboundPacket>,
    pub(super) data_inflight: Arc<InflightTracker>,
    pub(super) disco_tx: mpsc::Sender<OutboundPacket>,
    pub(super) disco_inflight: Arc<InflightTracker>,
}

impl TargetHandles {
    pub(super) fn enqueue(
        &self,
        src: NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
        is_disco: bool,
        data: Bytes,
    ) -> bool {
        let (tx, tracker, sender_cap, open_origin_cap) = if is_disco {
            (
                &self.disco_tx,
                &self.disco_inflight,
                MAX_DISCO_INFLIGHT_PER_SENDER,
                MAX_OPEN_ORIGIN_DISCO_INFLIGHT,
            )
        } else {
            (
                &self.send_tx,
                &self.data_inflight,
                MAX_DATA_INFLIGHT_PER_SENDER,
                MAX_OPEN_ORIGIN_DATA_INFLIGHT,
            )
        };
        let mut specs = [(InflightKey::Sender(src), sender_cap); 3];
        let mut spec_len = 1usize;
        if let Some((ip_b, opt_s48)) = src_open_ip_bucket {
            specs[spec_len] = (InflightKey::OpenIp(ip_b), open_origin_cap);
            spec_len += 1;
            if let Some(s48) = opt_s48 {
                specs[spec_len] = (InflightKey::OpenS48(s48), open_origin_cap);
                spec_len += 1;
            }
        }
        let Some(_slots) = tracker.try_acquire_batch(&specs[..spec_len]) else {
            return false;
        };
        tx.try_send(OutboundPacket { src, data, _slots }).is_ok()
    }
}

#[derive(Clone)]
struct CachedRoute {
    dst: NodePublicKey,
    epoch: u64,
    handles: TargetHandles,
}

#[derive(Default)]
pub(crate) struct RouteCache {
    slots: [Option<CachedRoute>; ROUTE_CACHE_SLOTS],
    cursor: usize,
    hits: u64,
}

impl RouteCache {
    #[inline]
    pub(super) fn lookup(&mut self, dst: &NodePublicKey, cur_epoch: u64) -> Option<TargetHandles> {
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if entry.epoch != cur_epoch {
                    *slot = None;
                } else if entry.dst == *dst {
                    self.hits = self.hits.wrapping_add(1);
                    return Some(entry.handles.clone());
                }
            }
        }
        None
    }

    #[inline]
    pub(super) fn insert(&mut self, dst: NodePublicKey, epoch: u64, handles: TargetHandles) {
        for slot in &mut self.slots {
            if let Some(entry) = slot
                && entry.dst == dst
            {
                entry.epoch = epoch;
                entry.handles = handles;
                return;
            }
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                *slot = Some(CachedRoute {
                    dst,
                    epoch,
                    handles,
                });
                return;
            }
        }
        let idx = self.cursor % ROUTE_CACHE_SLOTS;
        self.cursor = self.cursor.wrapping_add(1);
        self.slots[idx] = Some(CachedRoute {
            dst,
            epoch,
            handles,
        });
    }

    #[cfg(test)]
    pub(crate) fn hits(&self) -> u64 {
        self.hits
    }
}

#[derive(Default)]
struct RateShard {
    disco_sender_rates: HashMap<NodePublicKey, (u64, std::time::Instant)>,
    disco_ip_rates: HashMap<IpAddr, (u64, std::time::Instant)>,
    disco_s48_rates: HashMap<[u8; 6], (u64, std::time::Instant)>,
    data_sender_rates: HashMap<NodePublicKey, (u64, std::time::Instant)>,
    data_ip_rates: HashMap<IpAddr, (u64, std::time::Instant)>,
    data_s48_rates: HashMap<[u8; 6], (u64, std::time::Instant)>,
}

pub(crate) struct ShardedRateTable {
    shards: [Mutex<RateShard>; RATE_SHARDS],
}

impl Default for ShardedRateTable {
    fn default() -> Self {
        Self {
            shards: core::array::from_fn(|_| Mutex::new(RateShard::default())),
        }
    }
}

impl ShardedRateTable {
    #[inline]
    fn shard_index(
        src: &NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
    ) -> usize {
        let mut h: u64 = 0xcbf29ce484222325;
        let feed = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x100000001b3);
            }
        };
        match src_open_ip_bucket {
            Some((_, Some(s48))) => feed(&mut h, &s48),
            Some((IpAddr::V4(v4), None)) => feed(&mut h, &v4.octets()),
            Some((IpAddr::V6(v6), None)) => feed(&mut h, &v6.octets()),
            None => feed(&mut h, &src.to_bytes()),
        }
        (h as usize) & (RATE_SHARDS - 1)
    }

    pub(super) fn check_and_debit(
        &self,
        src: NodePublicKey,
        src_open_ip_bucket: Option<(IpAddr, Option<[u8; 6]>)>,
        is_disco: bool,
        data_len: usize,
        now: std::time::Instant,
    ) -> bool {
        let idx = Self::shard_index(&src, src_open_ip_bucket);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if is_disco {
            if let Some((ip_bucket, opt_s48)) = src_open_ip_bucket {
                if let Some(s48) = opt_s48 {
                    prune_rate_map(&mut shard.disco_s48_rates, &s48, now);
                    let s48_st = shard
                        .disco_s48_rates
                        .entry(s48)
                        .or_insert((DERP_DISCO_S48_BURST_MT, now));
                    refill_disco_bucket_mt(
                        s48_st,
                        DERP_DISCO_S48_BURST_MT,
                        DERP_DISCO_S48_REFILL_PER_SEC,
                        now,
                    );
                    if s48_st.0 < 1_000 {
                        return false;
                    }
                }
                prune_rate_map(&mut shard.disco_ip_rates, &ip_bucket, now);
                let ip_st = shard
                    .disco_ip_rates
                    .entry(ip_bucket)
                    .or_insert((DERP_DISCO_TX_BURST_MT, now));
                refill_disco_bucket_mt(
                    ip_st,
                    DERP_DISCO_TX_BURST_MT,
                    DERP_DISCO_TX_REFILL_PER_SEC,
                    now,
                );
                if ip_st.0 < 1_000 {
                    return false;
                }
            }
            prune_rate_map(&mut shard.disco_sender_rates, &src, now);
            let src_st = shard
                .disco_sender_rates
                .entry(src)
                .or_insert((DERP_DISCO_TX_BURST_MT, now));
            refill_disco_bucket_mt(
                src_st,
                DERP_DISCO_TX_BURST_MT,
                DERP_DISCO_TX_REFILL_PER_SEC,
                now,
            );
            if src_st.0 < 1_000 {
                return false;
            }
            src_st.0 -= 1_000;
            if let Some((ip_b, opt_s48)) = src_open_ip_bucket {
                if let Some(st) = shard.disco_ip_rates.get_mut(&ip_b) {
                    st.0 -= 1_000;
                }
                if let Some(s48) = opt_s48
                    && let Some(st) = shard.disco_s48_rates.get_mut(&s48)
                {
                    st.0 -= 1_000;
                }
            }
            true
        } else {
            let billed = (data_len as u64)
                .saturating_add(DERP_DATA_MIN_FRAME_BYTES)
                .max(DERP_DATA_MIN_FRAME_BYTES);
            if let Some((ip_bucket, opt_s48)) = src_open_ip_bucket {
                if let Some(s48) = opt_s48 {
                    prune_rate_map(&mut shard.data_s48_rates, &s48, now);
                    let s48_st = shard
                        .data_s48_rates
                        .entry(s48)
                        .or_insert((DERP_DATA_TX_BURST_BYTES.saturating_mul(2), now));
                    refill_bucket(
                        s48_st,
                        DERP_DATA_TX_BURST_BYTES.saturating_mul(2),
                        DERP_DATA_TX_BYTES_PER_SEC.saturating_mul(2),
                        now,
                    );
                    if s48_st.0 < billed {
                        return false;
                    }
                }
                prune_rate_map(&mut shard.data_ip_rates, &ip_bucket, now);
                let ip_st = shard
                    .data_ip_rates
                    .entry(ip_bucket)
                    .or_insert((DERP_DATA_TX_BURST_BYTES, now));
                refill_bucket(
                    ip_st,
                    DERP_DATA_TX_BURST_BYTES,
                    DERP_DATA_TX_BYTES_PER_SEC,
                    now,
                );
                if ip_st.0 < billed {
                    return false;
                }
            }
            prune_rate_map(&mut shard.data_sender_rates, &src, now);
            let src_st = shard
                .data_sender_rates
                .entry(src)
                .or_insert((DERP_DATA_TX_BURST_BYTES, now));
            refill_bucket(
                src_st,
                DERP_DATA_TX_BURST_BYTES,
                DERP_DATA_TX_BYTES_PER_SEC,
                now,
            );
            if src_st.0 < billed {
                return false;
            }
            src_st.0 -= billed;
            if let Some((ip_b, opt_s48)) = src_open_ip_bucket {
                if let Some(st) = shard.data_ip_rates.get_mut(&ip_b) {
                    st.0 -= billed;
                }
                if let Some(s48) = opt_s48
                    && let Some(st) = shard.data_s48_rates.get_mut(&s48)
                {
                    st.0 -= billed;
                }
            }
            true
        }
    }

    #[cfg(test)]
    pub(crate) fn set_disco_sender_for_test(
        &self,
        src: NodePublicKey,
        val: (u64, std::time::Instant),
    ) {
        let idx = Self::shard_index(&src, None);
        self.shards[idx]
            .lock()
            .unwrap()
            .disco_sender_rates
            .insert(src, val);
    }

    #[cfg(test)]
    pub(crate) fn disco_sender_tokens_for_test(&self, src: &NodePublicKey) -> u64 {
        let idx = Self::shard_index(src, None);
        self.shards[idx].lock().unwrap().disco_sender_rates[src].0
    }

    #[cfg(test)]
    pub(crate) fn data_sender_tokens_for_test(&self, src: &NodePublicKey) -> u64 {
        let idx = Self::shard_index(src, None);
        self.shards[idx].lock().unwrap().data_sender_rates[src].0
    }

    #[cfg(test)]
    pub(crate) fn disco_ip_tokens_for_test(
        &self,
        ip: IpAddr,
        s48: Option<[u8; 6]>,
        src: &NodePublicKey,
    ) -> u64 {
        let idx = Self::shard_index(src, Some((ip, s48)));
        self.shards[idx].lock().unwrap().disco_ip_rates[&ip].0
    }

    #[cfg(test)]
    pub(crate) fn disco_s48_tokens_for_test(
        &self,
        s48: [u8; 6],
        ip: IpAddr,
        src: &NodePublicKey,
    ) -> u64 {
        let idx = Self::shard_index(src, Some((ip, Some(s48))));
        self.shards[idx].lock().unwrap().disco_s48_rates[&s48].0
    }
}
