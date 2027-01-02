//! Per-IP/prefix-64 token-bucket rate limiters, grace-protected evicting stage pools
//! (`preauth` and `unauth-h2`), and per-prefix dynamic body-read dwell limiters for
//! [`crate::admission`].

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use ts_keys::MachinePublicKey;

use crate::{
    admission::{
        MAX_AUTHED_BODY_DWELL_BUDGET_MS, MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48,
        MAX_STAGE_SLOTS_PER_IPV6_SLASH48, MIN_STAGE_EVICT_GRACE,
    },
    state::PreflightAuth,
};

const MAX_TRACKED_IP_BUCKETS: usize = 4096;
const BUCKET_IDLE_TTL: Duration = Duration::from_secs(60);
pub(crate) const PREAUTH_BURST_PER_IP: u32 = 48;
pub(crate) const PREAUTH_REFILL_PER_SEC: u32 = 16;
pub(crate) const UNAUTH_H2_BURST_PER_IP: u32 = 16;
pub(crate) const UNAUTH_H2_REFILL_PER_SEC: u32 = 4;
const BUCKET_WARN_INTERVAL_SECS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IpBucket {
    V4([u8; 4]),
    V6Prefix64([u8; 8]),
}

impl IpBucket {
    pub(crate) fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => {
                let oct = v6.octets();
                let mut pfx = [0u8; 8];
                pfx.copy_from_slice(&oct[..8]);
                Self::V6Prefix64(pfx)
            }
        }
    }

    pub(crate) fn v6_slash48(self) -> Option<[u8; 6]> {
        match self {
            Self::V4(_) => None,
            Self::V6Prefix64(pfx) => {
                let mut s48 = [0u8; 6];
                s48.copy_from_slice(&pfx[..6]);
                Some(s48)
            }
        }
    }
}

pub(crate) struct BucketEntry {
    pub(crate) active: usize,
    millitokens: u64,
    last_refill: Instant,
}

#[derive(Default)]
pub(crate) struct HandshakeLimiterInner {
    pub(crate) per_bucket: HashMap<IpBucket, BucketEntry>,
    pub(crate) active_v6_slash48: HashMap<[u8; 6], usize>,
    pub(crate) per_v6_slash48: HashMap<[u8; 6], (u64, Instant)>,
    dropped_total: u64,
    last_warn: Option<Instant>,
}

pub(crate) struct HandshakeRateLimiter {
    limit: usize,
    max_active_v6_slash48: Option<usize>,
    max_millitokens: u64,
    refill_per_sec: u32,
    label: &'static str,
    dropped_atomic: AtomicU64,
    pub(crate) inner: Mutex<HandshakeLimiterInner>,
}

pub(crate) struct BucketGuard {
    limiter: Arc<HandshakeRateLimiter>,
    bucket: IpBucket,
    v6_prefix: Option<[u8; 6]>,
    refund_on_drop: bool,
}

impl BucketGuard {
    pub(crate) fn refund(mut self) {
        self.refund_on_drop = true;
    }
}

impl Drop for BucketGuard {
    fn drop(&mut self) {
        let mut g = self
            .limiter
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remove_now = if let Some(entry) = g.per_bucket.get_mut(&self.bucket) {
            entry.active = entry.active.saturating_sub(1);
            if self.refund_on_drop && self.limiter.refill_per_sec > 0 {
                entry.millitokens = entry
                    .millitokens
                    .saturating_add(1000)
                    .min(self.limiter.max_millitokens);
            }
            entry.active == 0
                && (self.limiter.refill_per_sec == 0
                    || entry.millitokens >= self.limiter.max_millitokens)
        } else {
            false
        };
        if remove_now {
            g.per_bucket.remove(&self.bucket);
        }
        if let Some(s48) = self.v6_prefix
            && let Some(cnt) = g.active_v6_slash48.get_mut(&s48)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                g.active_v6_slash48.remove(&s48);
            }
        }
        if self.refund_on_drop
            && self.limiter.refill_per_sec > 0
            && let Some(s48) = self.bucket.v6_slash48()
            && let Some((mt, _)) = g.per_v6_slash48.get_mut(&s48)
        {
            let max_s48_mt = self.limiter.max_millitokens.saturating_mul(4);
            *mt = mt.saturating_add(1000).min(max_s48_mt);
            if *mt >= max_s48_mt {
                g.per_v6_slash48.remove(&s48);
            }
        }
    }
}

impl HandshakeRateLimiter {
    pub(crate) fn new(limit: usize, label: &'static str) -> Self {
        Self::with_token_bucket(limit, 0, 0, label)
    }

    pub(crate) fn with_token_bucket(
        limit: usize,
        burst: u32,
        refill_per_sec: u32,
        label: &'static str,
    ) -> Self {
        Self {
            limit,
            max_active_v6_slash48: None,
            max_millitokens: u64::from(burst).saturating_mul(1000),
            refill_per_sec,
            label,
            dropped_atomic: AtomicU64::new(0),
            inner: Mutex::new(HandshakeLimiterInner::default()),
        }
    }

    pub(crate) fn with_max_active_v6_slash48(mut self, cap: usize) -> Self {
        self.max_active_v6_slash48 = Some(cap);
        self
    }

    #[inline]
    pub(crate) fn dropped_total(&self) -> u64 {
        self.dropped_atomic.load(Ordering::Relaxed)
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<BucketGuard> {
        self.try_acquire_at(peer_ip, Instant::now())
    }

    pub(crate) fn try_acquire_at(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        now: Instant,
    ) -> Option<BucketGuard> {
        let bucket = IpBucket::from_ip(peer_ip);
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let max_mt = self.max_millitokens;
        let refill_rate = self.refill_per_sec;
        let limit = self.limit;

        let drop_s48_if_rejected = if refill_rate > 0
            && let Some(s48) = bucket.v6_slash48()
        {
            let max_s48_mt = max_mt.saturating_mul(4);
            let s48_refill = refill_rate.saturating_mul(4);
            let was_absent = !g.per_v6_slash48.contains_key(&s48);
            if was_absent && g.per_v6_slash48.len() >= MAX_TRACKED_IP_BUCKETS {
                g.per_v6_slash48
                    .retain(|_, (_, last)| now.saturating_duration_since(*last) < BUCKET_IDLE_TTL);
                if g.per_v6_slash48.len() >= MAX_TRACKED_IP_BUCKETS
                    && let Some(oldest) = g
                        .per_v6_slash48
                        .iter()
                        .min_by_key(|(_, (_, last))| *last)
                        .map(|(&k, _)| k)
                {
                    g.per_v6_slash48.remove(&oldest);
                }
            }
            let (s48_mt, s48_last) = g.per_v6_slash48.entry(s48).or_insert((max_s48_mt, now));
            let raw_elapsed = now.saturating_duration_since(*s48_last);
            let raw_ms = raw_elapsed.as_millis();
            let elapsed_ms = raw_ms.min(60_000) as u64;
            if elapsed_ms > 0 {
                let added = elapsed_ms.saturating_mul(u64::from(s48_refill));
                *s48_mt = s48_mt.saturating_add(added).min(max_s48_mt);
                if *s48_mt >= max_s48_mt || raw_ms >= 60_000 {
                    *s48_last = now;
                } else {
                    *s48_last += Duration::from_millis(elapsed_ms);
                }
            }
            if *s48_mt < 1000 {
                self.note_drop(&mut g, peer_ip, limit, now);
                return None;
            }
            was_absent.then_some(s48)
        } else {
            None
        };

        let v6_prefix = (limit > 0 && self.max_active_v6_slash48.is_some())
            .then(|| bucket.v6_slash48())
            .flatten();
        if let Some(cap) = self.max_active_v6_slash48
            && let Some(s48) = v6_prefix
            && g.active_v6_slash48.get(&s48).copied().unwrap_or(0) >= cap
        {
            if refill_rate > 0
                && let Some((s48_mt, _)) = g.per_v6_slash48.get_mut(&s48)
            {
                *s48_mt = s48_mt.saturating_sub(1000);
            } else if let Some(s48_new) = drop_s48_if_rejected {
                g.per_v6_slash48.remove(&s48_new);
            }
            self.note_drop(&mut g, peer_ip, limit, now);
            return None;
        }

        if !g.per_bucket.contains_key(&bucket) && g.per_bucket.len() >= MAX_TRACKED_IP_BUCKETS {
            g.per_bucket.retain(|_, st| {
                st.active > 0 || now.saturating_duration_since(st.last_refill) < BUCKET_IDLE_TTL
            });
            if g.per_bucket.len() >= MAX_TRACKED_IP_BUCKETS {
                // Evict the stalest idle bucket (oldest `last_refill`) rather than arbitrary hash order.
                if let Some(idle_key) = g
                    .per_bucket
                    .iter()
                    .filter(|(_, st)| st.active == 0)
                    .min_by_key(|(_, st)| st.last_refill)
                    .map(|(&k, _)| k)
                {
                    g.per_bucket.remove(&idle_key);
                } else {
                    if let Some(s48) = drop_s48_if_rejected {
                        g.per_v6_slash48.remove(&s48);
                    }
                    self.note_drop(&mut g, peer_ip, self.limit, now);
                    return None;
                }
            }
        }

        let entry = g.per_bucket.entry(bucket).or_insert(BucketEntry {
            active: 0,
            millitokens: max_mt,
            last_refill: now,
        });

        if refill_rate > 0 {
            let raw_elapsed = now.saturating_duration_since(entry.last_refill);
            let raw_ms = raw_elapsed.as_millis();
            let elapsed_ms = raw_ms.min(60_000) as u64;
            if elapsed_ms > 0 {
                let added = elapsed_ms.saturating_mul(u64::from(refill_rate));
                entry.millitokens = entry.millitokens.saturating_add(added).min(max_mt);
                if entry.millitokens >= max_mt || raw_ms >= 60_000 {
                    entry.last_refill = now;
                } else {
                    entry.last_refill += Duration::from_millis(elapsed_ms);
                }
            }
        }

        let over_concurrent = entry.active >= limit;
        let over_rate = refill_rate > 0 && entry.millitokens < 1000;
        let drop_idle_if_rejected =
            entry.active == 0 && (refill_rate == 0 || entry.millitokens >= max_mt);
        if over_concurrent || over_rate {
            if drop_idle_if_rejected {
                g.per_bucket.remove(&bucket);
            }
            if let Some(s48) = drop_s48_if_rejected {
                g.per_v6_slash48.remove(&s48);
            }
            self.note_drop(&mut g, peer_ip, limit, now);
            return None;
        }

        if refill_rate > 0
            && let Some(s48) = bucket.v6_slash48()
            && let Some((s48_mt, _)) = g.per_v6_slash48.get_mut(&s48)
        {
            *s48_mt -= 1000;
        }

        if refill_rate > 0 {
            let entry = g.per_bucket.get_mut(&bucket).expect("bucket present");
            entry.millitokens -= 1000;
        }
        let entry = g.per_bucket.get_mut(&bucket).expect("bucket present");
        entry.active += 1;
        if let Some(s48) = v6_prefix {
            *g.active_v6_slash48.entry(s48).or_insert(0) += 1;
        }
        Some(BucketGuard {
            limiter: Arc::clone(self),
            bucket,
            v6_prefix,
            refund_on_drop: false,
        })
    }

    fn note_drop(
        &self,
        g: &mut HandshakeLimiterInner,
        peer_ip: IpAddr,
        limit: usize,
        now: Instant,
    ) {
        g.dropped_total = g.dropped_total.saturating_add(1);
        self.dropped_atomic.store(g.dropped_total, Ordering::Relaxed);
        let should_warn = g.last_warn.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(BUCKET_WARN_INTERVAL_SECS)
        });
        if should_warn {
            g.last_warn = Some(now);
            tracing::warn!(
                %peer_ip,
                dropped_total = g.dropped_total,
                limit,
                stage = self.label,
                "rate-limited TS2021 control connections from IP bucket"
            );
        }
    }
}

struct StageSlotEntry {
    bucket: IpBucket,
    is_loopback: bool,
    inserted_at: Instant,
    cancel_tx: watch::Sender<bool>,
}

struct EvictingPoolInner {
    next_id: u64,
    slots: BTreeMap<u64, StageSlotEntry>,
    bucket_counts: HashMap<IpBucket, usize>,
    slash48_counts: HashMap<[u8; 6], usize>,
    slash48_hard_counts: HashMap<[u8; 6], usize>,
    evicted_total: u64,
    last_warn: Option<Instant>,
}

/// Bounded unauthenticated stage admission pool (`preauth` and `unauth-h2`) that prevents BOTH
/// distributed `/64` slot-holding DoS and `/48` rapid-eviction churn:
/// 1. Acquires `hard_sem` *before* `ip_limiter` so FD-backstop saturation never burns per-IP tokens.
/// 2. When `live_capacity` is full, evicts the oldest multi-connection bucket (`count > 1`) first;
///    otherwise evicts the oldest slot that has exceeded [`MIN_STAGE_EVICT_GRACE`] (`1.5s`),
///    protecting fresh `< 1.5s` in-flight TLS/`Noise_IK` handshakes from rapid churn (while always
///    admitting loopback `127.0.0.1`/`[::1]` health/admin probes).
pub(crate) struct EvictingStagePool {
    live_capacity: usize,
    hard_sem: Arc<Semaphore>,
    evict_grace: Duration,
    label: &'static str,
    active_slots_atomic: AtomicUsize,
    evicted_atomic: AtomicU64,
    inner: Mutex<EvictingPoolInner>,
}

pub(crate) struct StageCancelRx(pub(crate) watch::Receiver<bool>);

impl StageCancelRx {
    #[cfg(test)]
    pub(crate) fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    pub(crate) async fn cancelled(&mut self) {
        if *self.0.borrow() {
            return;
        }
        while self.0.changed().await.is_ok() {
            if *self.0.borrow() {
                return;
            }
        }
        std::future::pending::<()>().await;
    }
}

pub(crate) struct StageSlotGuard {
    pool: Arc<EvictingStagePool>,
    slot_id: u64,
    slash48: Option<[u8; 6]>,
    _hard_permit: OwnedSemaphorePermit,
    _ip_guard: BucketGuard,
}

impl Drop for StageSlotGuard {
    fn drop(&mut self) {
        let mut g = self
            .pool
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(s48) = self.slash48
            && let Some(cnt) = g.slash48_hard_counts.get_mut(&s48)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                g.slash48_hard_counts.remove(&s48);
            }
        }
        if let Some(removed) = g.slots.remove(&self.slot_id) {
            if let Some(cnt) = g.bucket_counts.get_mut(&removed.bucket) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    g.bucket_counts.remove(&removed.bucket);
                }
            }
            if let Some(s48) = removed.bucket.v6_slash48()
                && let Some(cnt) = g.slash48_counts.get_mut(&s48)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    g.slash48_counts.remove(&s48);
                }
            }
            self.pool
                .active_slots_atomic
                .store(g.slots.len(), Ordering::Relaxed);
        }
    }
}

impl EvictingStagePool {
    pub(crate) fn new(live_capacity: usize, hard_inflight: usize, label: &'static str) -> Self {
        Self::with_grace(live_capacity, hard_inflight, MIN_STAGE_EVICT_GRACE, label)
    }

    pub(crate) fn with_grace(
        live_capacity: usize,
        hard_inflight: usize,
        evict_grace: Duration,
        label: &'static str,
    ) -> Self {
        Self {
            live_capacity: live_capacity.max(1),
            hard_sem: Arc::new(Semaphore::new(hard_inflight.max(live_capacity).max(1))),
            evict_grace,
            label,
            active_slots_atomic: AtomicUsize::new(0),
            evicted_atomic: AtomicU64::new(0),
            inner: Mutex::new(EvictingPoolInner {
                next_id: 1,
                slots: BTreeMap::new(),
                bucket_counts: HashMap::new(),
                slash48_counts: HashMap::new(),
                slash48_hard_counts: HashMap::new(),
                evicted_total: 0,
                last_warn: None,
            }),
        }
    }

    pub(crate) fn try_acquire(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        ip_limiter: &Arc<HandshakeRateLimiter>,
    ) -> Option<(StageSlotGuard, StageCancelRx)> {
        self.try_acquire_at(peer_ip, ip_limiter, Instant::now())
    }

    #[inline]
    pub(crate) fn stats(&self) -> (usize, u64) {
        (
            self.active_slots_atomic.load(Ordering::Relaxed),
            self.evicted_atomic.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn try_acquire_at(
        self: &Arc<Self>,
        peer_ip: IpAddr,
        ip_limiter: &Arc<HandshakeRateLimiter>,
        now: Instant,
    ) -> Option<(StageSlotGuard, StageCancelRx)> {
        // Acquire `hard_sem` BEFORE `ip_limiter` so hitting the FD backstop never consumes
        // legitimate clients' per-IP token-bucket allowance.
        let hard_permit = Arc::clone(&self.hard_sem).try_acquire_owned().ok()?;
        let is_loopback = peer_ip.to_canonical().is_loopback();
        let bucket = IpBucket::from_ip(peer_ip);
        let incoming_s48 = bucket.v6_slash48();
        if !is_loopback
            && let Some(s48) = incoming_s48
            && self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .slash48_hard_counts
                .get(&s48)
                .copied()
                .unwrap_or(0)
                >= MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48
        {
            return None;
        }
        let ip_guard = ip_limiter.try_acquire_at(peer_ip, now)?;
        let (slot_id, cancel_rx, evicted_tx) = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !is_loopback
                && let Some(s48) = incoming_s48
                && g.slash48_hard_counts.get(&s48).copied().unwrap_or(0)
                    >= MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48
            {
                return None;
            }
            let mut victim_cancel = None;
            let caller_s48_full = !is_loopback
                && incoming_s48.is_some_and(|s48| {
                    g.slash48_counts.get(&s48).copied().unwrap_or(0)
                        >= MAX_STAGE_SLOTS_PER_IPV6_SLASH48
                });
            if caller_s48_full || g.slots.len() >= self.live_capacity {
                let caller_s48_victim = if caller_s48_full {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (!entry.is_loopback && entry.bucket.v6_slash48() == incoming_s48)
                            .then_some(id)
                    })
                } else {
                    None
                };
                let over_s48_non_loop = caller_s48_victim.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (!entry.is_loopback
                            && entry.bucket.v6_slash48().is_some_and(|s48| {
                                g.slash48_counts.get(&s48).copied().unwrap_or(0)
                                    >= MAX_STAGE_SLOTS_PER_IPV6_SLASH48
                            }))
                        .then_some(id)
                    })
                });
                let multi_non_loop = over_s48_non_loop.or_else(|| {
                    g.slots
                        .iter()
                        .filter_map(|(&id, entry)| {
                            if entry.is_loopback {
                                return None;
                            }
                            let b_cnt = g.bucket_counts.get(&entry.bucket).copied().unwrap_or(0);
                            let s48_cnt = entry
                                .bucket
                                .v6_slash48()
                                .and_then(|s48| g.slash48_counts.get(&s48).copied())
                                .unwrap_or(0);
                            let group_cnt = b_cnt.max(s48_cnt);
                            (group_cnt > 1).then_some((group_cnt, id))
                        })
                        .max_by_key(|&(cnt, id)| (cnt, std::cmp::Reverse(id)))
                        .map(|(_, id)| id)
                });
                let multi_any = multi_non_loop.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (g.bucket_counts.get(&entry.bucket).copied().unwrap_or(0) > 1).then_some(id)
                    })
                });
                let aged_non_loop = multi_any.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (!entry.is_loopback
                            && now.saturating_duration_since(entry.inserted_at) >= self.evict_grace)
                            .then_some(id)
                    })
                });
                let aged_any = aged_non_loop.or_else(|| {
                    g.slots.iter().find_map(|(&id, entry)| {
                        (now.saturating_duration_since(entry.inserted_at) >= self.evict_grace)
                            .then_some(id)
                    })
                });
                let loopback_emergency = if aged_any.is_none() && is_loopback {
                    g.slots
                        .iter()
                        .find_map(|(&id, entry)| (!entry.is_loopback).then_some(id))
                        .or_else(|| g.slots.keys().next().copied())
                } else {
                    None
                };
                let Some(vid) = aged_any.or(loopback_emergency) else {
                    // All live slots belong to distinct single-connection buckets still within
                    // their 1.5s handshake grace window; refund the caller's token-bucket debit
                    // and drop incoming churn without penalizing legitimate retries.
                    drop(g);
                    ip_guard.refund();
                    return None;
                };
                if let Some(evicted) = g.slots.remove(&vid) {
                    if let Some(cnt) = g.bucket_counts.get_mut(&evicted.bucket) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            g.bucket_counts.remove(&evicted.bucket);
                        }
                    }
                    if let Some(s48) = evicted.bucket.v6_slash48()
                        && let Some(cnt) = g.slash48_counts.get_mut(&s48)
                    {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            g.slash48_counts.remove(&s48);
                        }
                    }
                    g.evicted_total = g.evicted_total.saturating_add(1);
                    self.evicted_atomic.store(g.evicted_total, Ordering::Relaxed);
                    let should_warn = g.last_warn.is_none_or(|t| {
                        now.saturating_duration_since(t)
                            >= Duration::from_secs(BUCKET_WARN_INTERVAL_SECS)
                    });
                    if should_warn {
                        g.last_warn = Some(now);
                        tracing::warn!(
                            stage = self.label,
                            live_capacity = self.live_capacity,
                            evicted_total = g.evicted_total,
                            "evicted oldest stalled unauthenticated control connection under pool pressure"
                        );
                    }
                    victim_cancel = Some(evicted.cancel_tx);
                }
            }
            let id = g.next_id;
            g.next_id = g.next_id.wrapping_add(1);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            g.slots.insert(
                id,
                StageSlotEntry {
                    bucket,
                    is_loopback,
                    inserted_at: now,
                    cancel_tx,
                },
            );
            *g.bucket_counts.entry(bucket).or_insert(0) += 1;
            if let Some(s48) = incoming_s48 {
                *g.slash48_counts.entry(s48).or_insert(0) += 1;
                if !is_loopback {
                    *g.slash48_hard_counts.entry(s48).or_insert(0) += 1;
                }
            }
            self.active_slots_atomic
                .store(g.slots.len(), Ordering::Relaxed);
            (id, cancel_rx, victim_cancel)
        };
        if let Some(tx) = evicted_tx {
            tx.send_replace(true);
        }
        Some((
            StageSlotGuard {
                pool: Arc::clone(self),
                slot_id,
                slash48: (!is_loopback).then_some(incoming_s48).flatten(),
                _hard_permit: hard_permit,
                _ip_guard: ip_guard,
            },
            StageCancelRx(cancel_rx),
        ))
    }
}

pub(crate) const MAX_DWELL_BUDGET_US: i64 = (MAX_AUTHED_BODY_DWELL_BUDGET_MS * 1_000) as i64;
pub(crate) const MIN_DWELL_DEBT_US: i64 = -2 * MAX_DWELL_BUDGET_US;
pub(crate) const MACHINE_SLOT_RESERVE_US: i64 = 2_000_000;
const PREFIX_SLOT_RESERVE_US: i64 = 1_000_000;
const MAX_DYNAMIC_BODY_INFLIGHT_PER_PREFIX: usize = 16;
const PREFIX_MAX_DWELL_BUDGET_US: i64 = 16_000_000;
const PREFIX_MIN_DWELL_DEBT_US: i64 = -2 * PREFIX_MAX_DWELL_BUDGET_US;

pub(crate) struct MachineSlotState {
    pub(crate) inflight_total: usize,
    pub(crate) dynamic_body_inflight: usize,
    pub(crate) dwell_budget_us: i64,
    pub(crate) dwell_last: Instant,
    pub(crate) idle_since: Instant,
    pub(crate) active_slots: BTreeMap<u64, (PreflightAuth, watch::Sender<bool>)>,
}

pub(crate) const MAX_IDLE_DWELL_ENTRIES: usize = 4_096;

impl MachineSlotState {
    pub(crate) fn is_idle(&self) -> bool {
        self.inflight_total == 0 && self.active_slots.is_empty() && self.dynamic_body_inflight == 0
    }

    pub(crate) fn refill_dwell(&mut self, now: Instant) {
        if self.dynamic_body_inflight > 0 {
            self.dwell_last = now;
            return;
        }
        if self.dwell_budget_us >= MAX_DWELL_BUDGET_US {
            self.dwell_budget_us = MAX_DWELL_BUDGET_US;
            self.dwell_last = now;
            return;
        }
        let since_us = u64::try_from(now.saturating_duration_since(self.dwell_last).as_micros())
            .unwrap_or(60_000_000)
            .min(60_000_000);
        // Exact 400 ms/s == 2 us / 5 us so frequent polling cannot overshoot the refill rate.
        let steps = since_us / 5;
        if steps == 0 {
            return;
        }
        let refill_us = steps.saturating_mul(2);
        let next = self
            .dwell_budget_us
            .saturating_add(i64::try_from(refill_us).unwrap_or(MAX_DWELL_BUDGET_US))
            .min(MAX_DWELL_BUDGET_US);
        if next >= MAX_DWELL_BUDGET_US {
            self.dwell_last = now;
        } else {
            self.dwell_last += Duration::from_micros(steps.saturating_mul(5));
        }
        self.dwell_budget_us = next;
    }

    pub(crate) fn should_prune_when_idle(&mut self, now: Instant) -> bool {
        if !self.is_idle() {
            return false;
        }
        self.refill_dwell(now);
        self.dwell_budget_us >= MAX_DWELL_BUDGET_US
    }
}

pub(crate) fn prune_idle_dwell_entries(
    by_machine: &mut HashMap<MachinePublicKey, MachineSlotState>,
    idle_count_out: &mut usize,
    now: Instant,
) {
    by_machine.retain(|_, st| !st.should_prune_when_idle(now));
    let idle_count = by_machine.values().filter(|st| st.is_idle()).count();
    if idle_count <= MAX_IDLE_DWELL_ENTRIES {
        *idle_count_out = idle_count;
        return;
    }
    let to_drop = idle_count - MAX_IDLE_DWELL_ENTRIES;
    let mut victims: Vec<(std::cmp::Reverse<i64>, Instant, MachinePublicKey)> = by_machine
        .iter()
        .filter(|(_, st)| st.is_idle())
        .map(|(mk, st)| (std::cmp::Reverse(st.dwell_budget_us), st.idle_since, *mk))
        .collect();
    victims.sort_by_key(|(budget, idle_since, _)| (*budget, *idle_since));
    for (_, _, mk) in victims.into_iter().take(to_drop) {
        by_machine.remove(&mk);
    }
    *idle_count_out = MAX_IDLE_DWELL_ENTRIES;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PrefixRateKey {
    V4([u8; 4]),
    V6Prefix48([u8; 6]),
}

fn prefix_rate_key(ip: IpAddr) -> PrefixRateKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => PrefixRateKey::V4(v4.octets()),
        IpAddr::V6(v6) => {
            let mut s48 = [0u8; 6];
            s48.copy_from_slice(&v6.octets()[..6]);
            PrefixRateKey::V6Prefix48(s48)
        }
    }
}

struct PrefixBodyState {
    inflight: usize,
    dwell_budget_us: i64,
    dwell_last: Instant,
    idle_since: Instant,
}

impl PrefixBodyState {
    fn is_idle(&self) -> bool {
        self.inflight == 0
    }

    fn refill_dwell(&mut self, now: Instant) {
        if self.inflight > 0 {
            self.dwell_last = now;
            return;
        }
        if self.dwell_budget_us >= PREFIX_MAX_DWELL_BUDGET_US {
            self.dwell_budget_us = PREFIX_MAX_DWELL_BUDGET_US;
            self.dwell_last = now;
            return;
        }
        let since_us = u64::try_from(now.saturating_duration_since(self.dwell_last).as_micros())
            .unwrap_or(60_000_000)
            .min(60_000_000);
        // Exact 1600 ms/s == 8 us / 5 us.
        let steps = since_us / 5;
        if steps == 0 {
            return;
        }
        let refill_us = steps.saturating_mul(8);
        let next = self
            .dwell_budget_us
            .saturating_add(i64::try_from(refill_us).unwrap_or(PREFIX_MAX_DWELL_BUDGET_US))
            .min(PREFIX_MAX_DWELL_BUDGET_US);
        if next >= PREFIX_MAX_DWELL_BUDGET_US {
            self.dwell_last = now;
        } else {
            self.dwell_last += Duration::from_micros(steps.saturating_mul(5));
        }
        self.dwell_budget_us = next;
    }

    fn should_prune_when_idle(&mut self, now: Instant) -> bool {
        if !self.is_idle() {
            return false;
        }
        self.refill_dwell(now);
        self.dwell_budget_us >= PREFIX_MAX_DWELL_BUDGET_US
    }
}

struct DynamicPrefixBodyInner {
    idle_count: usize,
    last_idle_prune: Instant,
    by_prefix: HashMap<PrefixRateKey, PrefixBodyState>,
}

/// Per-source-prefix (IPv4 `/32`, IPv6 `/48`) dynamic body-read concurrency and dwell budget so a
/// single caller rotating ephemeral `MachinePublicKey`s under a reusable bootstrap key cannot
/// starve `dynamic_authed_body_sem` (`[H-03]`).
pub(crate) struct DynamicPrefixBodyLimiter {
    inner: Mutex<DynamicPrefixBodyInner>,
}

impl DynamicPrefixBodyLimiter {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(DynamicPrefixBodyInner {
                idle_count: 0,
                last_idle_prune: Instant::now(),
                by_prefix: HashMap::new(),
            }),
        }
    }

    fn prune_idle(inner: &mut DynamicPrefixBodyInner, now: Instant) {
        inner
            .by_prefix
            .retain(|_, st| !st.should_prune_when_idle(now));
        let idle_count = inner.by_prefix.values().filter(|st| st.is_idle()).count();
        if idle_count <= MAX_IDLE_DWELL_ENTRIES {
            inner.idle_count = idle_count;
            return;
        }
        let to_drop = idle_count - MAX_IDLE_DWELL_ENTRIES;
        let mut victims: Vec<(std::cmp::Reverse<i64>, Instant, PrefixRateKey)> = inner
            .by_prefix
            .iter()
            .filter(|(_, st)| st.is_idle())
            .map(|(k, st)| (std::cmp::Reverse(st.dwell_budget_us), st.idle_since, *k))
            .collect();
        victims.sort_by_key(|(budget, idle_since, _)| (*budget, *idle_since));
        for (_, _, k) in victims.into_iter().take(to_drop) {
            inner.by_prefix.remove(&k);
        }
        inner.idle_count = MAX_IDLE_DWELL_ENTRIES;
    }

    pub(crate) fn has_budget(&self, peer_ip: IpAddr) -> bool {
        let key = prefix_rate_key(peer_ip);
        let now = Instant::now();
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(st) = g.by_prefix.get_mut(&key) else {
            return true;
        };
        st.refill_dwell(now);
        st.dwell_budget_us > 0
    }

    pub(crate) fn try_take_slot(&self, peer_ip: IpAddr) -> bool {
        let key = prefix_rate_key(peer_ip);
        let now = Instant::now();
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was_present = g.by_prefix.contains_key(&key);
        let (remove_new, dec_idle) = {
            let st = g.by_prefix.entry(key).or_insert(PrefixBodyState {
                inflight: 0,
                dwell_budget_us: PREFIX_MAX_DWELL_BUDGET_US,
                dwell_last: now,
                idle_since: now,
            });
            let was_idle = was_present && st.is_idle();
            st.refill_dwell(now);
            let has_slot_budget = (st.inflight == 0 && st.dwell_budget_us > 0)
                || st.dwell_budget_us > (st.inflight as i64) * PREFIX_SLOT_RESERVE_US;
            if !has_slot_budget || st.inflight >= MAX_DYNAMIC_BODY_INFLIGHT_PER_PREFIX {
                (true, false)
            } else {
                st.inflight += 1;
                (false, was_idle)
            }
        };
        if remove_new {
            if !was_present {
                g.by_prefix.remove(&key);
            }
            return false;
        }
        if dec_idle {
            g.idle_count = g.idle_count.saturating_sub(1);
        }
        true
    }

    pub(crate) fn release_slot(&self, peer_ip: IpAddr) {
        let key = prefix_rate_key(peer_ip);
        let now = Instant::now();
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (remove, became_idle) = if let Some(st) = g.by_prefix.get_mut(&key) {
            let was_idle = st.is_idle();
            st.inflight = st.inflight.saturating_sub(1);
            let idle = st.is_idle();
            let became = idle && !was_idle;
            if became {
                st.idle_since = now;
            }
            (st.should_prune_when_idle(now), became)
        } else {
            (false, false)
        };
        if became_idle {
            g.idle_count += 1;
        }
        if remove {
            g.by_prefix.remove(&key);
            g.idle_count = g.idle_count.saturating_sub(1);
        } else if g.idle_count > MAX_IDLE_DWELL_ENTRIES
            || (became_idle
                && now.saturating_duration_since(g.last_idle_prune) >= Duration::from_secs(1))
        {
            g.last_idle_prune = now;
            Self::prune_idle(&mut g, now);
        }
    }

    pub(crate) fn record_dwell(&self, peer_ip: IpAddr, elapsed: Duration) {
        let key = prefix_rate_key(peer_ip);
        let charge_us =
            i64::try_from(elapsed.as_micros().max(1_000)).unwrap_or(PREFIX_MAX_DWELL_BUDGET_US * 2);
        let now = Instant::now();
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was_present = g.by_prefix.contains_key(&key);
        {
            let st = g.by_prefix.entry(key).or_insert(PrefixBodyState {
                inflight: 0,
                dwell_budget_us: PREFIX_MAX_DWELL_BUDGET_US,
                dwell_last: now,
                idle_since: now,
            });
            st.refill_dwell(now);
            st.dwell_budget_us = (st.dwell_budget_us - charge_us).max(PREFIX_MIN_DWELL_DEBT_US);
            if st.is_idle() {
                st.idle_since = now;
            }
        }
        if !was_present {
            g.idle_count += 1;
        }
        if g.idle_count > MAX_IDLE_DWELL_ENTRIES {
            g.last_idle_prune = now;
            Self::prune_idle(&mut g, now);
        }
    }
}
