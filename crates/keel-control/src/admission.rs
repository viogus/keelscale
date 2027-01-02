//! Bounded connection admission, per-IP/prefix-64 token-bucket rate limiting, grace-protected
//! stage eviction (`preauth` and `unauth-h2`), single-flight unauthenticated RPC gating,
//! static-reserved authenticated session quotas, and per-`MachinePublicKey` session limits.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use ts_keys::MachinePublicKey;

#[allow(unused_imports)]
pub(crate) use crate::admission_limits::{
    BucketGuard, DynamicPrefixBodyLimiter, EvictingStagePool, HandshakeRateLimiter, IpBucket,
    MAX_IDLE_DWELL_ENTRIES, StageCancelRx, StageSlotGuard,
};
use crate::admission_limits::{
    MACHINE_SLOT_RESERVE_US, MAX_DWELL_BUDGET_US, MIN_DWELL_DEBT_US, MachineSlotState,
    PREAUTH_BURST_PER_IP, PREAUTH_REFILL_PER_SEC, UNAUTH_H2_BURST_PER_IP,
    UNAUTH_H2_REFILL_PER_SEC, prune_idle_dwell_entries,
};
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

    #[cfg(test)]
    pub(crate) fn is_force_closed(&self) -> bool {
        *self.authed_cancel_tx.borrow()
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
