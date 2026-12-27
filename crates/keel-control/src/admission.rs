//! Bounded connection admission, per-IP/prefix-64 token-bucket rate limiting, grace-protected
//! stage eviction (`preauth` and `unauth-h2`), single-flight unauthenticated RPC gating,
//! static-reserved authenticated session quotas, and per-`MachinePublicKey` session limits.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use ts_keys::MachinePublicKey;

use crate::sys::{MAX_HANDSHAKES_PER_IP, MAX_SESSIONS_PER_IP, MAX_UNAUTH_H2_PER_IP};

use super::state::PreflightAuth;

pub const MAX_PREAUTH_HANDSHAKES: usize = 512;
pub(crate) const MAX_PREAUTH_HARD_INFLIGHT: usize = 640;
pub const MAX_UNAUTH_H2_SESSIONS: usize = 512;
pub(crate) const MAX_UNAUTH_H2_HARD_INFLIGHT: usize = 640;
pub const MAX_ACTIVE_NOISE_SESSIONS: usize = 1024;
/// Dedicated authenticated Noise HTTP/2 slots reserved exclusively for declarative static
/// `tailnet.hujson` nodes so dynamic `bootstrap_keys` enrollments (`<= 896`) can never starve
/// static infrastructure nodes.
pub const STATIC_RESERVED_NOISE_SESSIONS: usize = 128;
pub const MAX_DYNAMIC_NOISE_SESSIONS: usize =
    MAX_ACTIVE_NOISE_SESSIONS - STATIC_RESERVED_NOISE_SESSIONS;
pub const MAX_SESSIONS_PER_MACHINE: usize = 4;
pub const HARD_MAX_SESSIONS_PER_MACHINE: usize = 8;
/// Tight body size cap (`32 KiB`) enforced while a Noise HTTP/2 connection is still in the
/// unauthenticated quarantine stage (upgraded to `256 KiB` once authenticated).
pub const MAX_UNAUTH_RPC_BODY_BYTES: usize = 32 * 1024;
/// Global concurrent unauthenticated RPC body budget (`512 * 32 KiB = 16 MiB` total RAM ceiling).
pub const MAX_CONCURRENT_UNAUTH_BODY_READS: usize = MAX_UNAUTH_H2_HARD_INFLIGHT;
/// Global concurrent authenticated RPC body budget (`256 * 256 KiB = 64 MiB` total RAM ceiling).
pub const MAX_CONCURRENT_AUTHED_BODY_READS: usize = 256;
/// Dedicated authenticated RPC body-read permits reserved for static `tailnet.hujson` nodes so
/// dynamic slowloris body reads cannot starve static infrastructure RPCs (`[H-04]`).
pub const STATIC_RESERVED_AUTHED_BODY_READS: usize = 64;
pub const MAX_DYNAMIC_AUTHED_BODY_READS: usize =
    MAX_CONCURRENT_AUTHED_BODY_READS - STATIC_RESERVED_AUTHED_BODY_READS;
pub const MAX_AUTHED_BODY_TIMEOUTS_PER_CONN: u8 = 2;
pub const MAX_AUTHED_BODY_INFLIGHT_PER_CONN: u8 = 2;
pub const MAX_AUTHED_BODY_INFLIGHT_PER_DYNAMIC_MACHINE: usize = 2;
pub const MAX_AUTHED_BODY_STRIKES_PER_CONN: u8 = 4;
pub const MAX_AUTHED_PREFLIGHT_REJECTS_PER_CONN: u8 = 8;
const SLOW_BODY_FAILURE_THRESHOLD: Duration = Duration::from_millis(500);
/// Minimum grace window (`1.5s`) during which a newly admitted single-connection `/64` bucket
/// cannot be evicted by other single-connection `/64` buckets, defeating `/48` handshake churn DoS
/// while still evicting multi-connection buckets immediately and stalled connections after `1.5s`.
pub const MIN_STAGE_EVICT_GRACE: Duration = Duration::from_millis(1500);
/// Aggregate concurrent pre-auth / unauth-H2 slot cap per IPv6 `/48` allocation so a single `/48`
/// cycling across its 65,536 `/64` buckets cannot fill `live_capacity` (`512`) within
/// [`MIN_STAGE_EVICT_GRACE`]; slots from `/48`s at or above this threshold are evicted immediately
/// without waiting for `MIN_STAGE_EVICT_GRACE`.
pub const MAX_STAGE_SLOTS_PER_IPV6_SLASH48: usize = 32;
/// Hard ceiling on live + cancelling slots held by a single IPv6 `/48` across `/64`s so rapid
/// self-eviction cannot drain `hard_sem` headroom (`[M-03]`).
pub const MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48: usize = MAX_STAGE_SLOTS_PER_IPV6_SLASH48 + 8;
pub const MAX_AUTHED_BODY_DWELL_BUDGET_MS: u64 = 4_000;
pub const MAX_UNAUTH_FAILURES_PER_CONN: u8 = 2;

const MAX_TRACKED_IP_BUCKETS: usize = 4096;
const BUCKET_IDLE_TTL: Duration = Duration::from_secs(60);
const PREAUTH_BURST_PER_IP: u32 = 48;
const PREAUTH_REFILL_PER_SEC: u32 = 16;
const UNAUTH_H2_BURST_PER_IP: u32 = 16;
const UNAUTH_H2_REFILL_PER_SEC: u32 = 4;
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

struct BucketEntry {
    active: usize,
    millitokens: u64,
    last_refill: Instant,
}

#[derive(Default)]
struct HandshakeLimiterInner {
    per_bucket: HashMap<IpBucket, BucketEntry>,
    active_v6_slash48: HashMap<[u8; 6], usize>,
    per_v6_slash48: HashMap<[u8; 6], (u64, Instant)>,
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
    inner: Mutex<HandshakeLimiterInner>,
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

pub(crate) struct StageCancelRx(watch::Receiver<bool>);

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

const MAX_DWELL_BUDGET_US: i64 = (MAX_AUTHED_BODY_DWELL_BUDGET_MS * 1_000) as i64;
const MIN_DWELL_DEBT_US: i64 = -2 * MAX_DWELL_BUDGET_US;
const MACHINE_SLOT_RESERVE_US: i64 = 2_000_000;
const PREFIX_SLOT_RESERVE_US: i64 = 1_000_000;
const MAX_DYNAMIC_BODY_INFLIGHT_PER_PREFIX: usize = 16;
const PREFIX_MAX_DWELL_BUDGET_US: i64 = 16_000_000;
const PREFIX_MIN_DWELL_DEBT_US: i64 = -2 * PREFIX_MAX_DWELL_BUDGET_US;

struct MachineSlotState {
    inflight_total: usize,
    dynamic_body_inflight: usize,
    dwell_budget_us: i64,
    dwell_last: Instant,
    idle_since: Instant,
    active_slots: BTreeMap<u64, (PreflightAuth, watch::Sender<bool>)>,
}

pub(crate) const MAX_IDLE_DWELL_ENTRIES: usize = 4_096;

impl MachineSlotState {
    fn is_idle(&self) -> bool {
        self.inflight_total == 0 && self.active_slots.is_empty() && self.dynamic_body_inflight == 0
    }

    fn refill_dwell(&mut self, now: Instant) {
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

    fn should_prune_when_idle(&mut self, now: Instant) -> bool {
        if !self.is_idle() {
            return false;
        }
        self.refill_dwell(now);
        self.dwell_budget_us >= MAX_DWELL_BUDGET_US
    }
}

fn prune_idle_dwell_entries(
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

struct MachineLimiterInner {
    next_id: u64,
    idle_count: usize,
    last_idle_prune: Instant,
    by_machine: HashMap<MachinePublicKey, MachineSlotState>,
}

/// Per-`MachinePublicKey` quota for authenticated Noise HTTP/2 connections so no single valid
/// machine can exhaust `MAX_ACTIVE_NOISE_SESSIONS` (`1024`) across multiple `/64`s.
pub(crate) struct MachineSessionLimiter {
    max_active: usize,
    hard_max_inflight: usize,
    inner: Mutex<MachineLimiterInner>,
}

pub(crate) struct MachineReservation {
    limiter: Arc<MachineSessionLimiter>,
    machine_key: MachinePublicKey,
    activated: bool,
}

impl Drop for MachineReservation {
    fn drop(&mut self) {
        if self.activated {
            return;
        }
        let now = Instant::now();
        let mut g = self
            .limiter
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (remove, became_idle) = if let Some(st) = g.by_machine.get_mut(&self.machine_key) {
            let was_idle = st.is_idle();
            st.inflight_total = st.inflight_total.saturating_sub(1);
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
            g.by_machine.remove(&self.machine_key);
            g.idle_count = g.idle_count.saturating_sub(1);
        } else if g.idle_count > MAX_IDLE_DWELL_ENTRIES
            || (became_idle
                && now.saturating_duration_since(g.last_idle_prune) >= Duration::from_secs(1))
        {
            g.last_idle_prune = now;
            let MachineLimiterInner {
                by_machine,
                idle_count,
                ..
            } = &mut *g;
            prune_idle_dwell_entries(by_machine, idle_count, now);
        }
    }
}

pub(crate) struct MachineSessionGuard {
    limiter: Arc<MachineSessionLimiter>,
    machine_key: MachinePublicKey,
    slot_id: u64,
}

impl Drop for MachineSessionGuard {
    fn drop(&mut self) {
        let now = Instant::now();
        let mut g = self
            .limiter
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (remove, became_idle) = if let Some(st) = g.by_machine.get_mut(&self.machine_key) {
            let was_idle = st.is_idle();
            st.active_slots.remove(&self.slot_id);
            st.inflight_total = st.inflight_total.saturating_sub(1);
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
            g.by_machine.remove(&self.machine_key);
            g.idle_count = g.idle_count.saturating_sub(1);
        } else if g.idle_count > MAX_IDLE_DWELL_ENTRIES
            || (became_idle
                && now.saturating_duration_since(g.last_idle_prune) >= Duration::from_secs(1))
        {
            g.last_idle_prune = now;
            let MachineLimiterInner {
                by_machine,
                idle_count,
                ..
            } = &mut *g;
            prune_idle_dwell_entries(by_machine, idle_count, now);
        }
    }
}

impl MachineSessionLimiter {
    pub(crate) fn new(max_active: usize, hard_max_inflight: usize) -> Self {
        Self {
            max_active: max_active.max(1),
            hard_max_inflight: hard_max_inflight.max(max_active).max(1),
            inner: Mutex::new(MachineLimiterInner {
                next_id: 1,
                idle_count: 0,
                last_idle_prune: Instant::now(),
                by_machine: HashMap::new(),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked_machine_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_machine
            .len()
    }

    pub(crate) fn has_dynamic_dwell_budget(&self, machine_key: &MachinePublicKey) -> bool {
        let now = Instant::now();
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(st) = g.by_machine.get_mut(machine_key) else {
            return true;
        };
        st.refill_dwell(now);
        st.dwell_budget_us > 0
    }

    pub(crate) fn try_take_dynamic_body_slot(&self, machine_key: &MachinePublicKey) -> bool {
        let now = Instant::now();
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dec_idle = {
            let Some(st) = g.by_machine.get_mut(machine_key) else {
                return false;
            };
            let was_idle = st.is_idle();
            st.refill_dwell(now);
            let has_slot_budget = (st.dynamic_body_inflight == 0 && st.dwell_budget_us > 0)
                || st.dwell_budget_us > (st.dynamic_body_inflight as i64) * MACHINE_SLOT_RESERVE_US;
            if !has_slot_budget
                || st.dynamic_body_inflight >= MAX_AUTHED_BODY_INFLIGHT_PER_DYNAMIC_MACHINE
            {
                return false;
            }
            st.dynamic_body_inflight += 1;
            was_idle
        };
        if dec_idle {
            g.idle_count = g.idle_count.saturating_sub(1);
        }
        true
    }

    pub(crate) fn release_dynamic_body_slot(&self, machine_key: &MachinePublicKey) {
        let now = Instant::now();
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (remove, became_idle) = if let Some(st) = g.by_machine.get_mut(machine_key) {
            let was_idle = st.is_idle();
            st.dynamic_body_inflight = st.dynamic_body_inflight.saturating_sub(1);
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
            g.by_machine.remove(machine_key);
            g.idle_count = g.idle_count.saturating_sub(1);
        } else if g.idle_count > MAX_IDLE_DWELL_ENTRIES
            || (became_idle
                && now.saturating_duration_since(g.last_idle_prune) >= Duration::from_secs(1))
        {
            g.last_idle_prune = now;
            let MachineLimiterInner {
                by_machine,
                idle_count,
                ..
            } = &mut *g;
            prune_idle_dwell_entries(by_machine, idle_count, now);
        }
    }

    /// Charge body-read elapsed time to a dynamic machine's dwell bucket (`[H-04]`, `[H-01]`).
    /// Returns `true` (and cancels the machine's active sessions) if cumulative slow-body dwell
    /// pushes the machine's signed dwell budget below zero.
    pub(crate) fn record_dynamic_body_dwell(
        &self,
        machine_key: &MachinePublicKey,
        elapsed: Duration,
    ) -> bool {
        let charge_us =
            i64::try_from(elapsed.as_micros().max(1_000)).unwrap_or(MAX_DWELL_BUDGET_US * 2);
        let now = Instant::now();
        let cancels: Vec<watch::Sender<bool>> = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let was_present = g.by_machine.contains_key(machine_key);
            let (exceeded, active_cancels) = {
                let st = g
                    .by_machine
                    .entry(*machine_key)
                    .or_insert_with(|| MachineSlotState {
                        inflight_total: 0,
                        dynamic_body_inflight: 0,
                        dwell_budget_us: MAX_DWELL_BUDGET_US,
                        dwell_last: now,
                        idle_since: now,
                        active_slots: BTreeMap::new(),
                    });
                st.refill_dwell(now);
                st.dwell_budget_us = (st.dwell_budget_us - charge_us).max(MIN_DWELL_DEBT_US);
                if st.is_idle() {
                    st.idle_since = now;
                }
                let exceeded = st.dwell_budget_us < 0;
                let active_cancels = if exceeded {
                    st.active_slots.values().map(|(_, tx)| tx.clone()).collect()
                } else {
                    Vec::new()
                };
                (exceeded, active_cancels)
            };
            if !was_present {
                g.idle_count += 1;
            }
            if g.idle_count > MAX_IDLE_DWELL_ENTRIES {
                g.last_idle_prune = now;
                let MachineLimiterInner {
                    by_machine,
                    idle_count,
                    ..
                } = &mut *g;
                prune_idle_dwell_entries(by_machine, idle_count, now);
            }
            if !exceeded {
                return false;
            }
            active_cancels
        };
        for tx in cancels {
            tx.send_replace(true);
        }
        true
    }

    /// Cancel all active authenticated Noise H2 connections whose `(MachinePublicKey, tier)` fails
    /// `is_authorized` (e.g. after `SIGHUP` revocation or dynamic expiry, `[H-04]`, `[M-02]`).
    pub(crate) fn evict_unauthorized<F>(&self, mut is_authorized: F) -> usize
    where
        F: FnMut(&MachinePublicKey, PreflightAuth) -> bool,
    {
        let cancels: Vec<watch::Sender<bool>> = {
            let g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut out = Vec::new();
            for (mk, st) in &g.by_machine {
                for &(tier, ref tx) in st.active_slots.values() {
                    if !is_authorized(mk, tier) {
                        out.push(tx.clone());
                    }
                }
            }
            out
        };
        let count = cancels.len();
        for tx in cancels {
            tx.send_replace(true);
        }
        count
    }

    pub(crate) fn try_reserve(
        self: &Arc<Self>,
        machine_key: MachinePublicKey,
    ) -> Option<MachineReservation> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let was_present = g.by_machine.contains_key(&machine_key);
        let dec_idle = {
            let st = g
                .by_machine
                .entry(machine_key)
                .or_insert_with(|| MachineSlotState {
                    inflight_total: 0,
                    dynamic_body_inflight: 0,
                    dwell_budget_us: MAX_DWELL_BUDGET_US,
                    dwell_last: now,
                    idle_since: now,
                    active_slots: BTreeMap::new(),
                });
            let was_idle = was_present && st.is_idle();
            if st.inflight_total >= self.hard_max_inflight {
                tracing::warn!(
                    %machine_key,
                    hard_max = self.hard_max_inflight,
                    "per-machine authenticated Noise HTTP/2 hard in-flight session cap reached"
                );
                return None;
            }
            st.inflight_total += 1;
            was_idle
        };
        if dec_idle {
            g.idle_count = g.idle_count.saturating_sub(1);
        }
        Some(MachineReservation {
            limiter: Arc::clone(self),
            machine_key,
            activated: false,
        })
    }
}

impl MachineReservation {
    pub(crate) fn activate(
        mut self,
        tier: PreflightAuth,
        cancel_tx: watch::Sender<bool>,
    ) -> MachineSessionGuard {
        self.activated = true;
        let (slot_id, evicted_tx) = {
            let mut g = self
                .limiter
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = g.next_id;
            g.next_id = g.next_id.wrapping_add(1);
            let mut evicted = None;
            if let Some(st) = g.by_machine.get_mut(&self.machine_key) {
                while st.active_slots.len() >= self.limiter.max_active {
                    let Some(oldest_id) = st.active_slots.keys().next().copied() else {
                        break;
                    };
                    if let Some((_, tx)) = st.active_slots.remove(&oldest_id) {
                        evicted = Some(tx);
                        break;
                    }
                }
                st.active_slots.insert(id, (tier, cancel_tx));
            }
            (id, evicted)
        };
        if let Some(tx) = evicted_tx {
            tx.send_replace(true);
        }
        MachineSessionGuard {
            limiter: Arc::clone(&self.limiter),
            machine_key: self.machine_key,
            slot_id,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PoolMetricsSnapshot {
    pub(crate) preauth_active: usize,
    pub(crate) unauth_h2_active: usize,
    pub(crate) authed_static_active: usize,
    pub(crate) authed_dynamic_active: usize,
    pub(crate) preauth_evicted_total: u64,
    pub(crate) unauth_h2_evicted_total: u64,
    pub(crate) preauth_rate_limited_total: u64,
    pub(crate) unauth_h2_rate_limited_total: u64,
    pub(crate) session_ip_rate_limited_total: u64,
}

struct CommittedTierGuard(Arc<std::sync::atomic::AtomicUsize>);

impl CommittedTierGuard {
    fn enter(counter: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for CommittedTierGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone)]
pub(crate) struct ConnectionPools {
    pub(crate) preauth_pool: Arc<EvictingStagePool>,
    pub(crate) preauth_ip_limiter: Arc<HandshakeRateLimiter>,
    pub(crate) unauth_h2_pool: Arc<EvictingStagePool>,
    pub(crate) unauth_h2_ip_limiter: Arc<HandshakeRateLimiter>,
    pub(crate) unauth_body_sem: Arc<Semaphore>,
    pub(crate) authed_body_sem: Arc<Semaphore>,
    pub(crate) dynamic_authed_body_sem: Arc<Semaphore>,
    pub(crate) session_sem: Arc<Semaphore>,
    pub(crate) dynamic_session_sem: Arc<Semaphore>,
    pub(crate) session_ip_limiter: Arc<HandshakeRateLimiter>,
    pub(crate) machine_limiter: Arc<MachineSessionLimiter>,
    pub(crate) prefix_body_limiter: Arc<DynamicPrefixBodyLimiter>,
    pub(crate) committed_static_sessions: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) committed_dynamic_sessions: Arc<std::sync::atomic::AtomicUsize>,
}

impl ConnectionPools {
    pub(crate) fn new() -> Self {
        Self {
            preauth_pool: Arc::new(EvictingStagePool::new(
                MAX_PREAUTH_HANDSHAKES,
                MAX_PREAUTH_HARD_INFLIGHT,
                "preauth",
            )),
            preauth_ip_limiter: Arc::new(HandshakeRateLimiter::with_token_bucket(
                MAX_HANDSHAKES_PER_IP,
                PREAUTH_BURST_PER_IP,
                PREAUTH_REFILL_PER_SEC,
                "preauth",
            )),
            unauth_h2_pool: Arc::new(EvictingStagePool::new(
                MAX_UNAUTH_H2_SESSIONS,
                MAX_UNAUTH_H2_HARD_INFLIGHT,
                "unauth-h2",
            )),
            unauth_h2_ip_limiter: Arc::new(HandshakeRateLimiter::with_token_bucket(
                MAX_UNAUTH_H2_PER_IP,
                UNAUTH_H2_BURST_PER_IP,
                UNAUTH_H2_REFILL_PER_SEC,
                "unauth-h2",
            )),
            unauth_body_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_UNAUTH_BODY_READS)),
            authed_body_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_AUTHED_BODY_READS)),
            dynamic_authed_body_sem: Arc::new(Semaphore::new(MAX_DYNAMIC_AUTHED_BODY_READS)),
            session_sem: Arc::new(Semaphore::new(MAX_ACTIVE_NOISE_SESSIONS)),
            dynamic_session_sem: Arc::new(Semaphore::new(MAX_DYNAMIC_NOISE_SESSIONS)),
            session_ip_limiter: Arc::new(
                HandshakeRateLimiter::new(MAX_SESSIONS_PER_IP, "authed-noise-h2")
                    .with_max_active_v6_slash48(MAX_SESSIONS_PER_IP.saturating_mul(2)),
            ),
            machine_limiter: Arc::new(MachineSessionLimiter::new(
                MAX_SESSIONS_PER_MACHINE,
                HARD_MAX_SESSIONS_PER_MACHINE,
            )),
            prefix_body_limiter: Arc::new(DynamicPrefixBodyLimiter::new()),
            committed_static_sessions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            committed_dynamic_sessions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub(crate) fn metrics_snapshot(&self) -> PoolMetricsSnapshot {
        let (preauth_active, preauth_evicted_total) = self.preauth_pool.stats();
        let (unauth_h2_active, unauth_h2_evicted_total) = self.unauth_h2_pool.stats();
        PoolMetricsSnapshot {
            preauth_active,
            unauth_h2_active,
            authed_static_active: self.committed_static_sessions.load(Ordering::Acquire),
            authed_dynamic_active: self.committed_dynamic_sessions.load(Ordering::Acquire),
            preauth_evicted_total,
            unauth_h2_evicted_total,
            preauth_rate_limited_total: self.preauth_ip_limiter.dropped_total(),
            unauth_h2_rate_limited_total: self.unauth_h2_ip_limiter.dropped_total(),
            session_ip_rate_limited_total: self.session_ip_limiter.dropped_total(),
        }
    }
}

enum ConnPermitStage {
    Unauthed {
        _unauth_slot: StageSlotGuard,
    },
    Authed {
        tier: PreflightAuth,
        _session_permit: OwnedSemaphorePermit,
        _dynamic_permit: Option<OwnedSemaphorePermit>,
        _session_ip_guard: BucketGuard,
        _machine_guard: MachineSessionGuard,
        _committed_tier_guard: CommittedTierGuard,
    },
    Closed,
}

pub(crate) enum AuthReservation {
    AlreadyAuthed,
    Reserved {
        tier: PreflightAuth,
        session_permit: OwnedSemaphorePermit,
        dynamic_permit: Option<OwnedSemaphorePermit>,
        session_ip_guard: BucketGuard,
        machine_res: MachineReservation,
    },
}

struct GateInner {
    stage: ConnPermitStage,
    unauth_rpc_inflight: bool,
    failed_attempts: u8,
}

/// Per-connection lifecycle and single-flight unauthenticated RPC gate for post-`101` Noise HTTP/2.
///
/// Guarantees:
/// - At most **one** unauthenticated RPC can execute at a time on an unauthenticated connection
///   (defeating HTTP/2 stream-multiplexed memory & reservation amplification).
/// - After [`MAX_UNAUTH_FAILURES_PER_CONN`] (`2`) failed auth attempts, signals immediate H2 close.
/// - [`Self::close_on_disconnect`] immediately drops the held stage permit (`_unauth_slot` or
///   `_session_permit`) when `handle_outer_stream` exits so detached Hyper stream tasks can never
///   pin `hard_sem` or late-promote a closed connection.
pub(crate) struct ActiveMapStreamGuard(Arc<ConnAuthTracker>);

impl Drop for ActiveMapStreamGuard {
    fn drop(&mut self) {
        self.0.active_map_streams.fetch_sub(1, Ordering::AcqRel);
        self.0.touch_activity();
    }
}

pub(crate) struct ConnAuthTracker {
    peer_ip: IpAddr,
    client_machine_key: MachinePublicKey,
    authed: AtomicBool,
    committed_tier: AtomicU8,
    authed_cancel_tx: watch::Sender<bool>,
    authed_body_timeouts: AtomicU8,
    authed_body_inflight: AtomicU8,
    authed_body_strikes: AtomicU8,
    authed_preflight_rejects: AtomicU8,
    active_map_streams: std::sync::atomic::AtomicUsize,
    last_activity: Mutex<Instant>,
    gate: Mutex<GateInner>,
    unauth_body_sem: Arc<Semaphore>,
    authed_body_sem: Arc<Semaphore>,
    dynamic_authed_body_sem: Arc<Semaphore>,
    session_sem: Arc<Semaphore>,
    dynamic_session_sem: Arc<Semaphore>,
    session_ip_limiter: Arc<HandshakeRateLimiter>,
    machine_limiter: Arc<MachineSessionLimiter>,
    prefix_body_limiter: Arc<DynamicPrefixBodyLimiter>,
    committed_static_sessions: Arc<std::sync::atomic::AtomicUsize>,
    committed_dynamic_sessions: Arc<std::sync::atomic::AtomicUsize>,
}

pub(crate) enum RpcFlightTicket {
    AlreadyAuthed {
        tracker: Arc<ConnAuthTracker>,
        body_permit: Option<OwnedSemaphorePermit>,
        dynamic_body_permit: Option<OwnedSemaphorePermit>,
        body_slot_held: bool,
        machine_body_slot_held: bool,
        prefix_body_slot_held: bool,
    },
    Unauthed {
        tracker: Arc<ConnAuthTracker>,
        body_permit: Option<OwnedSemaphorePermit>,
        succeeded: bool,
    },
}

impl RpcFlightTicket {
    pub(crate) fn release_body_permit(&mut self) {
        match self {
            Self::AlreadyAuthed {
                tracker,
                body_permit,
                dynamic_body_permit,
                body_slot_held,
                machine_body_slot_held,
                prefix_body_slot_held,
            } => {
                drop(body_permit.take());
                drop(dynamic_body_permit.take());
                if *prefix_body_slot_held {
                    *prefix_body_slot_held = false;
                    tracker.prefix_body_limiter.release_slot(tracker.peer_ip);
                }
                if *machine_body_slot_held {
                    *machine_body_slot_held = false;
                    tracker
                        .machine_limiter
                        .release_dynamic_body_slot(&tracker.client_machine_key);
                }
                if *body_slot_held {
                    *body_slot_held = false;
                    tracker.release_authed_body_slot();
                }
            }
            Self::Unauthed { body_permit, .. } => {
                drop(body_permit.take());
            }
        }
    }

    pub(crate) fn mark_succeeded(&mut self) {
        match self {
            Self::AlreadyAuthed { tracker, .. } => tracker.touch_activity(),
            Self::Unauthed {
                tracker, succeeded, ..
            } => {
                *succeeded = true;
                tracker.touch_activity();
            }
        }
    }
}

impl Drop for RpcFlightTicket {
    fn drop(&mut self) {
        match self {
            Self::AlreadyAuthed {
                tracker,
                body_slot_held,
                machine_body_slot_held,
                prefix_body_slot_held,
                ..
            } => {
                if *prefix_body_slot_held {
                    *prefix_body_slot_held = false;
                    tracker.prefix_body_limiter.release_slot(tracker.peer_ip);
                }
                if *machine_body_slot_held {
                    *machine_body_slot_held = false;
                    tracker
                        .machine_limiter
                        .release_dynamic_body_slot(&tracker.client_machine_key);
                }
                if *body_slot_held {
                    *body_slot_held = false;
                    tracker.release_authed_body_slot();
                }
            }
            Self::Unauthed {
                tracker, succeeded, ..
            } => {
                tracker.finish_unauth_rpc(*succeeded);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnauthFlightReject {
    BusyOrClosed,
    BodyBudgetExhausted,
}

impl ConnAuthTracker {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        peer_ip: IpAddr,
        client_machine_key: MachinePublicKey,
        unauth_slot: StageSlotGuard,
        authed_cancel_tx: watch::Sender<bool>,
        pools: &ConnectionPools,
    ) -> Arc<Self> {
        Arc::new(Self {
            peer_ip,
            client_machine_key,
            authed: AtomicBool::new(false),
            committed_tier: AtomicU8::new(0),
            authed_cancel_tx,
            authed_body_timeouts: AtomicU8::new(0),
            authed_body_inflight: AtomicU8::new(0),
            authed_body_strikes: AtomicU8::new(0),
            authed_preflight_rejects: AtomicU8::new(0),
            active_map_streams: std::sync::atomic::AtomicUsize::new(0),
            last_activity: Mutex::new(Instant::now()),
            gate: Mutex::new(GateInner {
                stage: ConnPermitStage::Unauthed {
                    _unauth_slot: unauth_slot,
                },
                unauth_rpc_inflight: false,
                failed_attempts: 0,
            }),
            unauth_body_sem: Arc::clone(&pools.unauth_body_sem),
            authed_body_sem: Arc::clone(&pools.authed_body_sem),
            dynamic_authed_body_sem: Arc::clone(&pools.dynamic_authed_body_sem),
            session_sem: Arc::clone(&pools.session_sem),
            dynamic_session_sem: Arc::clone(&pools.dynamic_session_sem),
            session_ip_limiter: Arc::clone(&pools.session_ip_limiter),
            machine_limiter: Arc::clone(&pools.machine_limiter),
            prefix_body_limiter: Arc::clone(&pools.prefix_body_limiter),
            committed_static_sessions: Arc::clone(&pools.committed_static_sessions),
            committed_dynamic_sessions: Arc::clone(&pools.committed_dynamic_sessions),
        })
    }

    pub(crate) fn is_authed(&self) -> bool {
        self.authed.load(Ordering::Acquire)
    }

    pub(crate) fn force_close_conn(&self) {
        self.authed_cancel_tx.send_replace(true);
    }

    pub(crate) fn touch_activity(&self) {
        *self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    pub(crate) fn is_streamless_idle(&self, max_idle: Duration) -> bool {
        if !self.is_authed()
            || self.active_map_streams.load(Ordering::Acquire) > 0
            || self.authed_body_inflight.load(Ordering::Acquire) > 0
        {
            return false;
        }
        let last = *self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        last.elapsed() >= max_idle
    }

    pub(crate) fn enter_map_stream(self: &Arc<Self>) -> ActiveMapStreamGuard {
        self.touch_activity();
        self.active_map_streams.fetch_add(1, Ordering::AcqRel);
        ActiveMapStreamGuard(Arc::clone(self))
    }

    pub(crate) fn record_authed_body_dwell(&self, elapsed: Duration) {
        if !self.is_authed() {
            return;
        }
        if self.committed_tier.load(Ordering::Acquire) == 2 {
            self.prefix_body_limiter.record_dwell(self.peer_ip, elapsed);
            if self
                .machine_limiter
                .record_dynamic_body_dwell(&self.client_machine_key, elapsed)
            {
                self.force_close_conn();
            }
        }
    }

    /// Ensure a connection authenticated as `PreflightAuth::Static` cannot run a `Dynamic` RPC
    /// without passing dynamic body/session admission (`[L-01]`).
    pub(crate) fn check_rpc_tier(&self, tier: PreflightAuth) -> bool {
        let g = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !matches!(
            g.stage,
            ConnPermitStage::Authed {
                tier: PreflightAuth::Static,
                ..
            } if tier == PreflightAuth::Dynamic
        )
    }

    pub(crate) fn record_body_timeout(&self) {
        if self.is_authed() {
            let prev = self.authed_body_timeouts.fetch_add(1, Ordering::AcqRel);
            if prev.saturating_add(1) >= MAX_AUTHED_BODY_TIMEOUTS_PER_CONN {
                self.force_close_conn();
            }
        }
    }

    pub(crate) fn record_body_read_failure(&self, _elapsed: Duration) {
        if self.is_authed() {
            let prev = self.authed_body_strikes.fetch_add(1, Ordering::AcqRel);
            if prev.saturating_add(1) >= MAX_AUTHED_BODY_STRIKES_PER_CONN {
                self.force_close_conn();
            }
        }
    }

    pub(crate) fn record_authed_preflight_reject(&self, elapsed: Duration) {
        if !self.is_authed() {
            return;
        }
        if elapsed >= SLOW_BODY_FAILURE_THRESHOLD {
            let prev = self.authed_body_strikes.fetch_add(1, Ordering::AcqRel);
            if prev.saturating_add(1) >= MAX_AUTHED_BODY_STRIKES_PER_CONN {
                self.force_close_conn();
                return;
            }
        }
        let prev = self.authed_preflight_rejects.fetch_add(1, Ordering::AcqRel);
        if prev.saturating_add(1) >= MAX_AUTHED_PREFLIGHT_REJECTS_PER_CONN {
            self.force_close_conn();
        }
    }

    fn try_take_authed_body_slot(&self) -> bool {
        let mut cur = self.authed_body_inflight.load(Ordering::Acquire);
        loop {
            if cur >= MAX_AUTHED_BODY_INFLIGHT_PER_CONN {
                return false;
            }
            match self.authed_body_inflight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    fn release_authed_body_slot(&self) {
        let mut cur = self.authed_body_inflight.load(Ordering::Acquire);
        loop {
            match self.authed_body_inflight.compare_exchange_weak(
                cur,
                cur.saturating_sub(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(next) => cur = next,
            }
        }
    }

    fn acquire_authed_body_permits(
        &self,
        tier: PreflightAuth,
    ) -> Result<
        (
            OwnedSemaphorePermit,
            Option<OwnedSemaphorePermit>,
            bool,
            bool,
        ),
        UnauthFlightReject,
    > {
        if !self.try_take_authed_body_slot() {
            return Err(UnauthFlightReject::BusyOrClosed);
        }
        let (dynamic_permit, machine_slot_held, prefix_slot_held) = match tier {
            PreflightAuth::Static => (None, false, false),
            PreflightAuth::Dynamic => {
                if !self
                    .machine_limiter
                    .try_take_dynamic_body_slot(&self.client_machine_key)
                {
                    self.release_authed_body_slot();
                    return Err(UnauthFlightReject::BusyOrClosed);
                }
                if !self.prefix_body_limiter.try_take_slot(self.peer_ip) {
                    self.machine_limiter
                        .release_dynamic_body_slot(&self.client_machine_key);
                    self.release_authed_body_slot();
                    return Err(UnauthFlightReject::BusyOrClosed);
                }
                match Arc::clone(&self.dynamic_authed_body_sem).try_acquire_owned() {
                    Ok(p) => (Some(p), true, true),
                    Err(_) => {
                        self.prefix_body_limiter.release_slot(self.peer_ip);
                        self.machine_limiter
                            .release_dynamic_body_slot(&self.client_machine_key);
                        self.release_authed_body_slot();
                        return Err(UnauthFlightReject::BodyBudgetExhausted);
                    }
                }
            }
        };
        let Ok(body_permit) = Arc::clone(&self.authed_body_sem).try_acquire_owned() else {
            drop(dynamic_permit);
            if prefix_slot_held {
                self.prefix_body_limiter.release_slot(self.peer_ip);
            }
            if machine_slot_held {
                self.machine_limiter
                    .release_dynamic_body_slot(&self.client_machine_key);
            }
            self.release_authed_body_slot();
            return Err(UnauthFlightReject::BodyBudgetExhausted);
        };
        Ok((
            body_permit,
            dynamic_permit,
            machine_slot_held,
            prefix_slot_held,
        ))
    }

    /// Acquire the single-flight unauthenticated RPC ticket (and optional `32 KiB` body memory
    /// permit from the global `16 MiB` unauth budget) if this connection is not yet authenticated.
    pub(crate) fn begin_rpc(
        self: &Arc<Self>,
        needs_body_budget: bool,
    ) -> Result<RpcFlightTicket, UnauthFlightReject> {
        if self.is_authed() {
            let g = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let ConnPermitStage::Authed { tier, .. } = g.stage else {
                return Err(UnauthFlightReject::BusyOrClosed);
            };
            let (
                body_permit,
                dynamic_body_permit,
                body_slot_held,
                machine_body_slot_held,
                prefix_body_slot_held,
            ) = if needs_body_budget {
                let (bp, dp, mh, ph) = self.acquire_authed_body_permits(tier)?;
                (Some(bp), dp, true, mh, ph)
            } else {
                (None, None, false, false, false)
            };
            return Ok(RpcFlightTicket::AlreadyAuthed {
                tracker: Arc::clone(self),
                body_permit,
                dynamic_body_permit,
                body_slot_held,
                machine_body_slot_held,
                prefix_body_slot_held,
            });
        }

        let body_permit = if needs_body_budget {
            let Ok(p) = Arc::clone(&self.unauth_body_sem).try_acquire_owned() else {
                return Err(UnauthFlightReject::BodyBudgetExhausted);
            };
            Some(p)
        } else {
            None
        };

        let mut g = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match g.stage {
            ConnPermitStage::Authed { tier, .. } => {
                drop(body_permit);
                let (
                    authed_permit,
                    dynamic_body_permit,
                    body_slot_held,
                    machine_body_slot_held,
                    prefix_body_slot_held,
                ) = if needs_body_budget {
                    let (bp, dp, mh, ph) = self.acquire_authed_body_permits(tier)?;
                    (Some(bp), dp, true, mh, ph)
                } else {
                    (None, None, false, false, false)
                };
                Ok(RpcFlightTicket::AlreadyAuthed {
                    tracker: Arc::clone(self),
                    body_permit: authed_permit,
                    dynamic_body_permit,
                    body_slot_held,
                    machine_body_slot_held,
                    prefix_body_slot_held,
                })
            }
            ConnPermitStage::Closed => Err(UnauthFlightReject::BusyOrClosed),
            ConnPermitStage::Unauthed { .. } => {
                if g.unauth_rpc_inflight || g.failed_attempts >= MAX_UNAUTH_FAILURES_PER_CONN {
                    return Err(UnauthFlightReject::BusyOrClosed);
                }
                g.unauth_rpc_inflight = true;
                Ok(RpcFlightTicket::Unauthed {
                    tracker: Arc::clone(self),
                    body_permit,
                    succeeded: false,
                })
            }
        }
    }

    fn finish_unauth_rpc(&self, succeeded: bool) {
        let mut trip_close = false;
        {
            let mut g = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.unauth_rpc_inflight = false;
            if !succeeded && matches!(g.stage, ConnPermitStage::Unauthed { .. }) {
                g.failed_attempts = g.failed_attempts.saturating_add(1);
                if g.failed_attempts >= MAX_UNAUTH_FAILURES_PER_CONN {
                    trip_close = true;
                }
            }
        }
        if trip_close {
            self.authed_cancel_tx.send_replace(true);
        }
    }

    pub(crate) fn try_reserve(&self, tier: PreflightAuth) -> Option<AuthReservation> {
        {
            let g = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match g.stage {
                ConnPermitStage::Closed => return None,
                ConnPermitStage::Authed { .. } => return Some(AuthReservation::AlreadyAuthed),
                ConnPermitStage::Unauthed { .. } => {}
            }
        }
        let dynamic_permit = match tier {
            PreflightAuth::Static => None,
            PreflightAuth::Dynamic => {
                if !self
                    .machine_limiter
                    .has_dynamic_dwell_budget(&self.client_machine_key)
                    || !self.prefix_body_limiter.has_budget(self.peer_ip)
                {
                    tracing::warn!("dynamic authenticated Noise HTTP/2 dwell budget exhausted");
                    return None;
                }
                let Ok(p) = Arc::clone(&self.dynamic_session_sem).try_acquire_owned() else {
                    tracing::warn!(
                        "dynamic authenticated Noise HTTP/2 session cap reached (static reserve preserved)"
                    );
                    return None;
                };
                Some(p)
            }
        };
        let Ok(session_permit) = Arc::clone(&self.session_sem).try_acquire_owned() else {
            tracing::warn!("active authenticated Noise HTTP/2 session cap reached");
            return None;
        };
        let machine_res = self.machine_limiter.try_reserve(self.client_machine_key)?;
        let session_ip_guard = self.session_ip_limiter.try_acquire(self.peer_ip)?;
        Some(AuthReservation::Reserved {
            tier,
            session_permit,
            dynamic_permit,
            session_ip_guard,
            machine_res,
        })
    }

    pub(crate) fn commit(&self, reservation: AuthReservation) -> bool {
        let mut g = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match g.stage {
            ConnPermitStage::Closed => false,
            ConnPermitStage::Authed { .. } => {
                self.authed.store(true, Ordering::Release);
                true
            }
            ConnPermitStage::Unauthed { .. } => {
                if let AuthReservation::Reserved {
                    tier,
                    session_permit,
                    dynamic_permit,
                    session_ip_guard,
                    machine_res,
                } = reservation
                {
                    let (tier_code, committed_tier_guard) = match tier {
                        PreflightAuth::Static => (
                            1,
                            CommittedTierGuard::enter(&self.committed_static_sessions),
                        ),
                        PreflightAuth::Dynamic => (
                            2,
                            CommittedTierGuard::enter(&self.committed_dynamic_sessions),
                        ),
                    };
                    self.committed_tier.store(tier_code, Ordering::Release);
                    let machine_guard = machine_res.activate(tier, self.authed_cancel_tx.clone());
                    g.stage = ConnPermitStage::Authed {
                        tier,
                        _session_permit: session_permit,
                        _dynamic_permit: dynamic_permit,
                        _session_ip_guard: session_ip_guard,
                        _machine_guard: machine_guard,
                        _committed_tier_guard: committed_tier_guard,
                    };
                    self.authed.store(true, Ordering::Release);
                }
                true
            }
        }
    }

    /// Immediately release all stage/session permits when the outer H2 connection loop terminates.
    pub(crate) fn close_on_disconnect(&self) {
        let mut g = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.stage = ConnPermitStage::Closed;
        g.unauth_rpc_inflight = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m03_v6_slash48_short_circuits_before_per_bucket_and_evicts_over_s48_first() {
        let lim = Arc::new(HandshakeRateLimiter::with_token_bucket(
            64, 2, 1, "test-s48",
        ));
        let t0 = Instant::now();
        // Burst for `/48` is 4x per-`/64` burst = 8 tokens. Drain across 8 distinct `/64`s.
        for i in 0..8u16 {
            let ip: IpAddr = format!("2001:db8:cafe:{i:x}::1").parse().unwrap();
            let g = lim.try_acquire_at(ip, t0).expect("s48 token");
            drop(g);
        }
        let before_len = lim.inner.lock().unwrap().per_bucket.len();
        assert_eq!(before_len, 8);
        // 9th distinct `/64` in the exhausted `/48` must short-circuit without inserting into `per_bucket`.
        let blocked: IpAddr = "2001:db8:cafe:ffff::1".parse().unwrap();
        assert!(lim.try_acquire_at(blocked, t0).is_none());
        assert_eq!(lim.inner.lock().unwrap().per_bucket.len(), before_len);

        // `EvictingStagePool` must evict `over_s48_non_loop` ahead of `multi_non_loop`.
        let cap = MAX_STAGE_SLOTS_PER_IPV6_SLASH48 + 2;
        let pool = Arc::new(EvictingStagePool::new(cap, cap + 8, "test-evict"));
        let ip_lim = Arc::new(HandshakeRateLimiter::with_token_bucket(
            64, 64, 10, "evict-ip",
        ));
        let mut guards = Vec::new();
        let mut rxs = Vec::new();
        // 2 slots from same IPv4 (`multi_non_loop`).
        let v4_multi: IpAddr = "198.51.100.10".parse().unwrap();
        for _ in 0..2 {
            let (g, rx) = pool.try_acquire_at(v4_multi, &ip_lim, t0).unwrap();
            guards.push(g);
            rxs.push(rx);
        }
        // `MAX_STAGE_SLOTS_PER_IPV6_SLASH48` slots across distinct `/64`s in one IPv6 `/48`.
        let mut v6_rxs = Vec::new();
        for i in 0..MAX_STAGE_SLOTS_PER_IPV6_SLASH48 {
            let ip: IpAddr = format!("2001:db8:beef:{i:x}::1").parse().unwrap();
            let (g, rx) = pool.try_acquire_at(ip, &ip_lim, t0).unwrap();
            guards.push(g);
            v6_rxs.push(rx);
        }
        // Incoming distinct IPv4 must evict one of the over-cap `/48` slots, NOT the 2-slot IPv4.
        let newcomer: IpAddr = "203.0.113.5".parse().unwrap();
        let (_ng, _nrx) = pool.try_acquire_at(newcomer, &ip_lim, t0).unwrap();
        assert!(
            rxs.iter().all(|rx| !*rx.0.borrow()),
            "multi_non_loop IPv4 must not be evicted before over_s48_non_loop"
        );
        assert!(
            v6_rxs.iter().any(|rx| *rx.0.borrow()),
            "an over_s48_non_loop slot must be evicted first"
        );
    }

    #[test]
    fn h04_overlap_predebit_paused_refill_idle_count_and_prefix_limiter() {
        let m_lim = Arc::new(MachineSessionLimiter::new(2, 4));
        let mk = MachinePublicKey::from([0x42u8; 32]);
        let _res = m_lim.try_reserve(mk).expect("reserve");
        assert!(m_lim.try_take_dynamic_body_slot(&mk));
        assert!(m_lim.try_take_dynamic_body_slot(&mk));
        // Non-mutating slot reservation keeps budget intact until actual dwell is charged.
        assert!(!m_lim.try_take_dynamic_body_slot(&mk));
        assert!(m_lim.has_dynamic_dwell_budget(&mk));
        let before = m_lim.inner.lock().unwrap().by_machine[&mk].dwell_budget_us;
        assert_eq!(before, MAX_DWELL_BUDGET_US);
        // Wait briefly: refill must stay PAUSED while `dynamic_body_inflight > 0`!
        {
            let mut g = m_lim.inner.lock().unwrap();
            let st = g.by_machine.get_mut(&mk).unwrap();
            st.dwell_budget_us = 1_500_000;
            st.dwell_last = Instant::now() - Duration::from_secs(5);
            st.refill_dwell(Instant::now());
            assert_eq!(
                st.dwell_budget_us, 1_500_000,
                "refill must pause while inflight > 0"
            );
            st.dwell_budget_us = MAX_DWELL_BUDGET_US;
        }
        m_lim.release_dynamic_body_slot(&mk);
        m_lim.release_dynamic_body_slot(&mk);

        // Charging 2.5s leaves 1.5s: 1 slot allowed (`inflight == 0 && budget > 0`), 2nd blocked.
        assert!(!m_lim.record_dynamic_body_dwell(&mk, Duration::from_millis(2_500)));
        assert_eq!(
            m_lim.inner.lock().unwrap().by_machine[&mk].dwell_budget_us,
            1_500_000
        );
        assert!(m_lim.try_take_dynamic_body_slot(&mk));
        assert!(!m_lim.try_take_dynamic_body_slot(&mk));
        m_lim.release_dynamic_body_slot(&mk);

        // Exact 5us quanta refill when idle.
        {
            let mut g = m_lim.inner.lock().unwrap();
            let st = g.by_machine.get_mut(&mk).unwrap();
            let t0 = Instant::now();
            st.dwell_budget_us = 0;
            st.dwell_last = t0;
            st.refill_dwell(t0 + Duration::from_micros(10_000));
            assert_eq!(st.dwell_budget_us, 4_000);
        }

        // `/48` prefix body limiter enforces aggregate 16_000_000us reserve (16 slots * 1s).
        let p_lim = DynamicPrefixBodyLimiter::new();
        let mut taken = 0usize;
        for i in 0..20u16 {
            let ip: IpAddr = format!("2001:db8:abcd:{i:x}::1").parse().unwrap();
            if p_lim.try_take_slot(ip) {
                taken += 1;
            }
        }
        assert_eq!(taken, 16);
        for i in 0..16u16 {
            let ip: IpAddr = format!("2001:db8:abcd:{i:x}::1").parse().unwrap();
            p_lim.release_slot(ip);
        }
    }

    #[test]
    fn post_93fc38e_ipv6_slash48_session_cap_and_two_fast_streams_do_not_self_kill() {
        let ip_lim = Arc::new(HandshakeRateLimiter::new(2, "test").with_max_active_v6_slash48(4));
        let mut guards = Vec::new();
        for i in 0..6u16 {
            let ip: IpAddr = format!("2001:db8:9999:{i:x}::1").parse().unwrap();
            if let Some(g) = ip_lim.try_acquire(ip) {
                guards.push(g);
            }
        }
        assert_eq!(guards.len(), 4);
        drop(guards);

        let m_lim = Arc::new(MachineSessionLimiter::new(2, 4));
        let mk = MachinePublicKey::from([0x77u8; 32]);
        let res = m_lim.try_reserve(mk).expect("reserve");
        let (tx, rx) = watch::channel(false);
        let _guard = res.activate(PreflightAuth::Dynamic, tx);
        assert!(m_lim.try_take_dynamic_body_slot(&mk));
        assert!(m_lim.try_take_dynamic_body_slot(&mk));
        assert!(!m_lim.record_dynamic_body_dwell(&mk, Duration::from_millis(5)));
        assert!(!m_lim.record_dynamic_body_dwell(&mk, Duration::from_millis(5)));
        m_lim.release_dynamic_body_slot(&mk);
        m_lim.release_dynamic_body_slot(&mk);
        assert!(!*rx.borrow());
    }

    #[test]
    fn post_e7ead44_stage_pool_s48_evicts_and_session_s48_cap_leaks_no_buckets() {
        // Unauth stage pool limiter does NOT enable `max_active_v6_slash48`, so aged slots in a
        // full `/48` can still be evicted by a newcomer from the same `/48`.
        let preauth_lim = Arc::new(HandshakeRateLimiter::new(8, "preauth"));
        let pool = Arc::new(EvictingStagePool::new(4, 16, "preauth"));
        let t0 = Instant::now();
        let mut guards = Vec::new();
        for i in 0..4u16 {
            let ip: IpAddr = format!("2001:db8:aaaa:{i:x}::1").parse().unwrap();
            guards.push(pool.try_acquire_at(ip, &preauth_lim, t0).unwrap());
        }
        let newcomer: IpAddr = "2001:db8:aaaa:99::1".parse().unwrap();
        let (_g, _rx) = pool
            .try_acquire_at(
                newcomer,
                &preauth_lim,
                t0 + MIN_STAGE_EVICT_GRACE + Duration::from_secs(1),
            )
            .expect("evicting stage pool must evict aged slot in same /48");
        drop(guards);

        // Session limiter with `max_active_v6_slash48 = 4` rejects the 5th connection BEFORE
        // inserting into `per_bucket` / incrementing `per_v6_slash48`.
        let sess_lim =
            Arc::new(HandshakeRateLimiter::new(2, "session").with_max_active_v6_slash48(4));
        let mut held = Vec::new();
        for i in 0..4u16 {
            let ip: IpAddr = format!("2001:db8:bbbb:{i:x}::1").parse().unwrap();
            held.push(sess_lim.try_acquire(ip).unwrap());
        }
        let rejected_ip: IpAddr = "2001:db8:bbbb:55::1".parse().unwrap();
        let rejected_bucket = IpBucket::from_ip(rejected_ip);
        assert!(sess_lim.try_acquire(rejected_ip).is_none());
        let st = sess_lim.inner.lock().unwrap();
        assert!(!st.per_bucket.contains_key(&rejected_bucket));
        assert_eq!(
            st.active_v6_slash48
                .get(&rejected_bucket.v6_slash48().unwrap())
                .copied(),
            Some(4)
        );
    }
}
