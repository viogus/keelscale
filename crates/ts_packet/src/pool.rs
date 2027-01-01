//! Bounded, lock-minimal recycle pool for standard MTU-sized [`PacketMut`] buffers.
//!
//! Eliminates `mmap`/`munmap` + minor page fault churn under musl `mallocng` on steady-state
//! Linux TX (`TUN -> WireGuard -> UDP`) and RX (`UDP_GRO -> WireGuard -> TUN`) hot paths while
//! keeping startup memory at zero bytes and bounding peak pool memory to at most
//! `MAX_POOLED_BUFFERS * MAX_RECYCLE_CAP` (~5 MiB worst case, ~3.25 MiB typical at
//! `DEFAULT_BUF_CAP`).
//!
//! Buffers are stored in LIFO order with per-entry timestamps (`(BytesMut, Instant)`), so the
//! coldest unused buffers at the front of the vector expire after `POOL_IDLE_TRIM` even under
//! low-rate trickle traffic, and silent idle trims all retained buffers back to zero bytes.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::{
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use bytes::BytesMut;
use zeroize::Zeroize;

use crate::PacketMut;

/// Maximum number of recycled packet buffers retained in the pool during active traffic.
/// Absorbs multi-batch `UDP_GRO` `recvmmsg` bursts plus in-flight dataplane/TUN pipeline queues
/// (`~3.25 MiB` typical at peak, `<= 5 MiB` worst case) without spilling to musl `mmap`/`munmap`,
/// then shrinks back to zero on idle.
pub const MAX_POOLED_BUFFERS: usize = 2048;

/// Idle interval after which cold pool buffers are released back to the allocator (`0 B` idle).
pub const POOL_IDLE_TRIM: Duration = Duration::from_secs(10);

/// Minimum interval between `PoolTier::Reject`-triggered `maybe_trim_idle()` scans
/// (`POOL_IDLE_TRIM / 2`, i.e. `5s`).
const REJECT_TRIM_INTERVAL_MS: u64 = (POOL_IDLE_TRIM.as_secs() * 1_000) / 2;

/// Fixed stack chunk size for zero-heap batch acquisition and recycling.
const STACK_BATCH_CHUNK: usize = 128;

/// Default backing capacity for newly allocated pool buffers (fits `32 B` headroom + `1600 B`
/// payload + `32 B` WireGuard/tail headroom in one allocation without ever growing).
pub const DEFAULT_BUF_CAP: usize = 1664;

/// Minimum `BytesMut` capacity eligible for recycling. Matches `DEFAULT_BUF_CAP` so popped
/// buffers never trigger `BytesMut::reserve` capacity doubling past `MAX_RECYCLE_CAP`, and
/// excludes tiny ACK/control buffers and `<= 1500 B` sub-slices.
const MIN_RECYCLE_CAP: usize = DEFAULT_BUF_CAP;

/// Maximum `BytesMut` capacity eligible for recycling (excludes 64 KiB GRO slabs).
pub const MAX_RECYCLE_CAP: usize = 2560;

/// Maximum number of recycled small (ACK/control) packet buffers retained during active traffic
/// (`~640 KiB` peak at `SMALL_BUF_CAP`, trimmed back to `0 B` after `POOL_IDLE_TRIM`).
pub const MAX_POOLED_SMALL_BUFFERS: usize = 2048;

/// Default backing capacity for pooled small packets (fits `32 B` headroom + `256 B` payload +
/// `32 B` WireGuard/tail headroom without reallocating).
pub const SMALL_BUF_CAP: usize = 320;

/// Maximum slice length routed to the small-packet pool (`SMALL_BUF_CAP - 64` leaves room for
/// WireGuard/Geneve/virtio headers and AEAD tag without growing out of the small tier).
pub const SMALL_SLICE_MAX: usize = 256;

/// Minimum `BytesMut` capacity eligible for small-tier recycling (strictly above `256 B` so
/// `split_to` sub-slices of tight `<= 256 B` GRO buffers are never recycled).
const SMALL_MIN_RECYCLE_CAP: usize = SMALL_BUF_CAP;

/// Maximum `BytesMut` capacity eligible for small-tier recycling.
pub const SMALL_MAX_RECYCLE_CAP: usize = 512;

struct TimedPool<T> {
    /// LIFO stack of `(item, recycled_at)` pairs; monotonically non-decreasing in timestamp so
    /// expired cold entries always form a contiguous prefix `0..cutoff`.
    bufs: Vec<(T, Instant)>,
}

impl<T> TimedPool<T> {
    const fn new() -> Self {
        Self { bufs: Vec::new() }
    }

    #[inline]
    fn monotonic_ts(&self, now: Instant) -> Instant {
        self.bufs.last().map_or(now, |(_, last)| now.max(*last))
    }

    /// Remaining duration until the oldest retained entry expires, or `None` when empty.
    #[inline]
    fn next_expiry(&self, now: Instant) -> Option<Duration> {
        let (_, oldest) = self.bufs.first()?;
        let age = now.saturating_duration_since(*oldest);
        Some(
            POOL_IDLE_TRIM
                .saturating_sub(age)
                .max(Duration::from_millis(1)),
        )
    }

    /// Remove and return all cold entries whose age is `>= POOL_IDLE_TRIM`, so the caller drops
    /// them outside the mutex.
    fn take_expired(&mut self, now: Instant) -> Vec<(T, Instant)> {
        if self.bufs.is_empty() {
            return Vec::new();
        }
        // Fast path: if the oldest entry (front) is still fresh, nothing has expired.
        if now.saturating_duration_since(self.bufs[0].1) < POOL_IDLE_TRIM {
            return Vec::new();
        }
        // Fast path: if the newest entry (back) has also expired, drain everything cleanly.
        if now.saturating_duration_since(self.bufs[self.bufs.len() - 1].1) >= POOL_IDLE_TRIM {
            return core::mem::take(&mut self.bufs);
        }
        let cutoff = self
            .bufs
            .partition_point(|(_, ts)| now.saturating_duration_since(*ts) >= POOL_IDLE_TRIM);
        let expired: Vec<_> = self.bufs.drain(..cutoff).collect();
        if self.bufs.len() * 4 < self.bufs.capacity() && self.bufs.capacity() > 64 {
            self.bufs.shrink_to(self.bufs.len().max(64));
        }
        expired
    }
}

type PoolState = TimedPool<BytesMut>;

static POOL: Mutex<PoolState> = Mutex::new(PoolState::new());
/// Fast-path hint indicating whether `POOL` currently holds at least one entry. Updated inside
/// `POOL.lock()` so rejected tiny-packet trickle only acquires the lock when cold entries exist.
static POOL_NON_EMPTY: AtomicBool = AtomicBool::new(false);

static SMALL_POOL: Mutex<PoolState> = Mutex::new(PoolState::new());
static SMALL_POOL_NON_EMPTY: AtomicBool = AtomicBool::new(false);

/// Monotonic epoch for coarse millisecond timestamps used to throttle reject-path idle trims.
static REJECT_TRIM_EPOCH: OnceLock<Instant> = OnceLock::new();

/// Coarse monotonic millisecond timestamp (1-based; `0` means never trimmed) of the last
/// `PoolTier::Reject`-triggered `maybe_trim_idle()` scan.
static LAST_REJECT_TRIM_MS: AtomicU64 = AtomicU64::new(0);

#[inline]
fn try_claim_reject_trim_slot(now_ms: u64) -> bool {
    let last = LAST_REJECT_TRIM_MS.load(Ordering::Relaxed);
    if last != 0 && now_ms.saturating_sub(last) < REJECT_TRIM_INTERVAL_MS {
        return false;
    }
    LAST_REJECT_TRIM_MS
        .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// Throttled `maybe_trim_idle()` for the `PoolTier::Reject` path so bursts of rejected packets
/// lock the 3 global pools at most once per `POOL_IDLE_TRIM / 2` (`5s`).
#[inline]
fn maybe_trim_idle_on_reject() {
    if !POOL_NON_EMPTY.load(Ordering::Relaxed)
        && !SMALL_POOL_NON_EMPTY.load(Ordering::Relaxed)
        && !PACKET_VEC_POOL_NON_EMPTY.load(Ordering::Relaxed)
    {
        return;
    }
    let epoch = *REJECT_TRIM_EPOCH.get_or_init(Instant::now);
    let elapsed_ms =
        u64::try_from(Instant::now().saturating_duration_since(epoch).as_millis())
            .unwrap_or(u64::MAX);
    let now_ms = elapsed_ms.saturating_add(1);
    if try_claim_reject_trim_slot(now_ms) {
        let _ = maybe_trim_idle();
    }
}

/// Flush a stack-buffered chunk of ready `BytesMut` buffers into `target_pool`, dropping any
/// expired or overflow buffers outside the pool lock.
fn flush_recycle_chunk(
    target_pool: &Mutex<PoolState>,
    flag: &AtomicBool,
    max_cap: usize,
    bufs: &mut [Option<BytesMut>; STACK_BATCH_CHUNK],
    count: &mut usize,
) {
    let len = *count;
    if len == 0 {
        return;
    }
    *count = 0;
    let expired = {
        let mut pool = target_pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let expired = pool.take_expired(now);
        let ts = pool.monotonic_ts(now);
        let room = max_cap.saturating_sub(pool.bufs.len());
        let keep = room.min(len);
        if keep > 0 {
            let split = len - keep;
            for slot in &mut bufs[split..len] {
                if let Some(buf) = slot.take() {
                    pool.bufs.push((buf, ts));
                }
            }
        }
        flag.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        expired
    };
    drop(expired);
    for slot in &mut bufs[..len] {
        drop(slot.take());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolTier {
    Reject,
    Small,
    Default,
}

/// Clear `buf`, reclaim any front offset on unique `KIND_VEC` buffers, and classify its true
/// backing capacity into the standard MTU tier (`[1664, 2560]`), the small ACK tier (`[320, 512]`),
/// or `Reject`.
///
/// Note: `bytes::BytesMut` does not expose a public `is_unique()` check for non-unique `KIND_ARC`
/// slices whose visible capacity already falls inside a tier; callers must not recycle `split_to` /
/// `split_off` sub-slices carved out of larger slabs.
#[inline]
fn classify_for_pool(buf: &mut BytesMut) -> PoolTier {
    buf.clear();
    // Reject any unique backing allocation larger than `MAX_RECYCLE_CAP` (e.g. a front-advanced
    // 64 KiB buffer whose remaining visible capacity happens to sit in `[320, 2560]`).
    if buf.try_reclaim(MAX_RECYCLE_CAP + 1) {
        return PoolTier::Reject;
    }
    // Rewind any leading offset on unique `KIND_VEC` buffers so full capacity is restored.
    let probe = buf.capacity().saturating_add(1);
    let _ = buf.try_reclaim(probe);
    let cap = buf.capacity();
    if (MIN_RECYCLE_CAP..=MAX_RECYCLE_CAP).contains(&cap) {
        PoolTier::Default
    } else if (SMALL_MIN_RECYCLE_CAP..=SMALL_MAX_RECYCLE_CAP).contains(&cap) {
        PoolTier::Small
    } else {
        PoolTier::Reject
    }
}

#[cfg(test)]
#[inline]
fn prepare_for_pool(buf: &mut BytesMut) -> bool {
    classify_for_pool(buf) == PoolTier::Default
}

/// Acquire `count` [`PacketMut`] buffers with `(headroom, len, tailroom)` using at most one pool
/// lock per [`STACK_BATCH_CHUNK`] chunk and zero temporary heap allocations, appending them to
/// `out`. Zero-filling and any capacity growth happen outside the lock.
pub fn acquire_batch_with_space(
    out: &mut Vec<PacketMut>,
    count: usize,
    headroom: usize,
    len: usize,
    tailroom: usize,
) {
    if count == 0 {
        return;
    }
    let active_len = headroom
        .checked_add(len)
        .expect("packet headroom + len overflow");
    let total_need = active_len
        .checked_add(tailroom)
        .expect("packet headroom + len + tailroom overflow");
    let min_cap = total_need.max(DEFAULT_BUF_CAP);
    out.reserve(count);

    let mut remaining = count;
    if min_cap <= DEFAULT_BUF_CAP {
        let mut chunk: [Option<BytesMut>; STACK_BATCH_CHUNK] = [const { None }; STACK_BATCH_CHUNK];
        while remaining > 0 {
            let want = remaining.min(STACK_BATCH_CHUNK);
            let (taken, expired, pool_empty) = {
                let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let expired = pool.take_expired(now);
                let take = want.min(pool.bufs.len());
                if take > 0 {
                    let split = pool.bufs.len() - take;
                    for (slot, (buf, _)) in chunk[..take].iter_mut().zip(pool.bufs.drain(split..)) {
                        *slot = Some(buf);
                    }
                }
                let empty = pool.bufs.is_empty();
                POOL_NON_EMPTY.store(!empty, Ordering::Relaxed);
                (take, expired, empty)
            };
            drop(expired);

            for slot in &mut chunk[..taken] {
                if let Some(mut buf) = slot.take() {
                    buf.clear();
                    if buf.capacity() < min_cap {
                        buf.reserve(min_cap);
                    }
                    buf.resize(active_len, 0);
                    out.push(PacketMut::from_bytes_mut_with_headroom(buf, headroom));
                }
            }
            remaining -= taken;
            if pool_empty || taken < want {
                break;
            }
        }
    }
    for _ in 0..remaining {
        let mut buf = BytesMut::with_capacity(min_cap);
        buf.resize(active_len, 0);
        out.push(PacketMut::from_bytes_mut_with_headroom(buf, headroom));
    }
}

/// Acquire a single [`PacketMut`] populated with `src`, reserving `headroom` zeroed leading bytes
/// and at least `tailroom` trailing spare capacity without zero-filling payload or tailroom bytes.
pub fn acquire_with_headroom_from_slice(headroom: usize, src: &[u8], tailroom: usize) -> PacketMut {
    let active_len = headroom
        .checked_add(src.len())
        .expect("packet headroom + len overflow");
    let total_need = active_len
        .checked_add(tailroom)
        .expect("packet headroom + len + tailroom overflow");
    if total_need <= SMALL_BUF_CAP {
        let (maybe_buf, expired) = {
            let mut pool = SMALL_POOL.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let expired = pool.take_expired(now);
            let popped = pool.bufs.pop().map(|(b, _)| b);
            SMALL_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
            (popped, expired)
        };
        drop(expired);
        let mut buf = match maybe_buf {
            Some(mut b) => {
                b.clear();
                if b.capacity() < SMALL_BUF_CAP {
                    b.reserve(SMALL_BUF_CAP);
                }
                b
            }
            None => BytesMut::with_capacity(SMALL_BUF_CAP),
        };
        if headroom > 0 {
            buf.resize(headroom, 0);
        }
        buf.extend_from_slice(src);
        return PacketMut::from_bytes_mut_with_headroom(buf, headroom);
    }
    if total_need <= DEFAULT_BUF_CAP {
        let (maybe_buf, expired) = {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let expired = pool.take_expired(now);
            let popped = pool.bufs.pop().map(|(b, _)| b);
            POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
            (popped, expired)
        };
        drop(expired);
        let mut buf = match maybe_buf {
            Some(mut b) => {
                b.clear();
                if b.capacity() < DEFAULT_BUF_CAP {
                    b.reserve(DEFAULT_BUF_CAP);
                }
                b
            }
            None => BytesMut::with_capacity(DEFAULT_BUF_CAP),
        };
        if headroom > 0 {
            buf.resize(headroom, 0);
        }
        buf.extend_from_slice(src);
        return PacketMut::from_bytes_mut_with_headroom(buf, headroom);
    }
    let mut buf = BytesMut::with_capacity(total_need);
    if headroom > 0 {
        buf.resize(headroom, 0);
    }
    buf.extend_from_slice(src);
    PacketMut::from_bytes_mut_with_headroom(buf, headroom)
}

/// Acquire a single [`PacketMut`] populated with `src` (zero leading headroom), reusing a pooled
/// small buffer when `src.len() <= SMALL_SLICE_MAX` or a standard MTU buffer when
/// `src.len() <= DEFAULT_BUF_CAP`.
pub fn acquire_from_slice(src: &[u8]) -> PacketMut {
    if src.len() <= SMALL_SLICE_MAX {
        let (maybe_buf, expired) = {
            let mut pool = SMALL_POOL.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let expired = pool.take_expired(now);
            let popped = pool.bufs.pop().map(|(b, _)| b);
            SMALL_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
            (popped, expired)
        };
        drop(expired);
        if let Some(mut buf) = maybe_buf {
            buf.clear();
            if buf.capacity() < SMALL_BUF_CAP {
                buf.reserve(SMALL_BUF_CAP);
            }
            buf.extend_from_slice(src);
            return PacketMut::from_bytes_mut(buf);
        }
        let mut buf = BytesMut::with_capacity(SMALL_BUF_CAP);
        buf.extend_from_slice(src);
        return PacketMut::from_bytes_mut(buf);
    }
    if src.len() <= DEFAULT_BUF_CAP {
        let (maybe_buf, expired) = {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let expired = pool.take_expired(now);
            let popped = pool.bufs.pop().map(|(b, _)| b);
            POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
            (popped, expired)
        };
        drop(expired);
        if let Some(mut buf) = maybe_buf {
            buf.clear();
            if buf.capacity() < src.len() {
                buf.reserve(src.len());
            }
            buf.extend_from_slice(src);
            return PacketMut::from_bytes_mut(buf);
        }
        let mut buf = BytesMut::with_capacity(src.len().max(DEFAULT_BUF_CAP));
        buf.extend_from_slice(src);
        return PacketMut::from_bytes_mut(buf);
    }
    PacketMut::from(src)
}

/// Acquire `count` recycled small-tier [`BytesMut`] buffers (with `len == 0` and capacity
/// `>= SMALL_BUF_CAP`) in a single lock acquisition, filling any shortfall outside the lock.
pub fn acquire_small_raw_batch(out: &mut Vec<BytesMut>, count: usize) {
    if count == 0 {
        return;
    }
    out.reserve(count);
    let start_len = out.len();
    let expired = {
        let mut pool = SMALL_POOL.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let expired = pool.take_expired(now);
        let take = count.min(pool.bufs.len());
        if take > 0 {
            let split = pool.bufs.len() - take;
            out.extend(pool.bufs.drain(split..).map(|(b, _)| b));
        }
        SMALL_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        expired
    };
    drop(expired);

    let reused = out.len() - start_len;
    for buf in &mut out[start_len..] {
        buf.clear();
        if buf.capacity() < SMALL_BUF_CAP {
            buf.reserve(SMALL_BUF_CAP);
        }
    }
    for _ in reused..count {
        out.push(BytesMut::with_capacity(SMALL_BUF_CAP));
    }
}

/// Acquire `count` recycled [`BytesMut`] buffers (with `len == 0` and capacity `>= min_cap`) in a
/// single pool lock, filling any shortfall with fresh allocations outside the lock.
pub fn acquire_raw_batch(out: &mut Vec<BytesMut>, count: usize, min_cap: usize) {
    if count == 0 {
        return;
    }
    let alloc_cap = min_cap.max(DEFAULT_BUF_CAP);
    out.reserve(count);
    let start_len = out.len();
    let mut expired = Vec::new();
    if alloc_cap <= DEFAULT_BUF_CAP {
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        expired = pool.take_expired(now);
        let take = count.min(pool.bufs.len());
        if take > 0 {
            let split = pool.bufs.len() - take;
            out.extend(pool.bufs.drain(split..).map(|(b, _)| b));
        }
        POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
    }
    drop(expired);

    let reused = out.len() - start_len;
    for buf in &mut out[start_len..] {
        buf.clear();
        if buf.capacity() < alloc_cap {
            buf.reserve(alloc_cap);
        }
    }
    for _ in reused..count {
        out.push(BytesMut::with_capacity(alloc_cap));
    }
}

/// Return a batch of finished [`PacketMut`]s to the recycle pools with zero temporary heap
/// allocations, using at most one lock acquisition per [`STACK_BATCH_CHUNK`] chunk per non-empty
/// tier.
///
/// Iterator advancement, buffer preparation, and dropping of rejected/overflow buffers all occur
/// outside the pool mutexes. Callers must not pass `split_to` / `split_off` sub-slices of large slabs.
pub fn recycle_batch<I: IntoIterator<Item = PacketMut>>(packets: I) {
    let mut ready_default: [Option<BytesMut>; STACK_BATCH_CHUNK] =
        [const { None }; STACK_BATCH_CHUNK];
    let mut default_len: usize = 0;
    let mut ready_small: [Option<BytesMut>; STACK_BATCH_CHUNK] =
        [const { None }; STACK_BATCH_CHUNK];
    let mut small_len: usize = 0;
    let mut accepted_any = false;
    let mut rejected_any = false;

    for pkt in packets {
        let mut buf = pkt.into_bytes_mut();
        match classify_for_pool(&mut buf) {
            PoolTier::Default => {
                accepted_any = true;
                ready_default[default_len] = Some(buf);
                default_len += 1;
                if default_len == STACK_BATCH_CHUNK {
                    flush_recycle_chunk(
                        &POOL,
                        &POOL_NON_EMPTY,
                        MAX_POOLED_BUFFERS,
                        &mut ready_default,
                        &mut default_len,
                    );
                }
            }
            PoolTier::Small => {
                accepted_any = true;
                ready_small[small_len] = Some(buf);
                small_len += 1;
                if small_len == STACK_BATCH_CHUNK {
                    flush_recycle_chunk(
                        &SMALL_POOL,
                        &SMALL_POOL_NON_EMPTY,
                        MAX_POOLED_SMALL_BUFFERS,
                        &mut ready_small,
                        &mut small_len,
                    );
                }
            }
            PoolTier::Reject => {
                rejected_any = true;
            }
        }
    }
    if default_len > 0 {
        flush_recycle_chunk(
            &POOL,
            &POOL_NON_EMPTY,
            MAX_POOLED_BUFFERS,
            &mut ready_default,
            &mut default_len,
        );
    }
    if small_len > 0 {
        flush_recycle_chunk(
            &SMALL_POOL,
            &SMALL_POOL_NON_EMPTY,
            MAX_POOLED_SMALL_BUFFERS,
            &mut ready_small,
            &mut small_len,
        );
    }
    if !accepted_any && rejected_any {
        maybe_trim_idle_on_reject();
    }
}

/// Return a single finished [`PacketMut`] to the recycle pool if eligible.
///
/// Callers must not pass `split_to` / `split_off` sub-slices of large slabs.
pub fn recycle_packet(pkt: PacketMut) {
    let mut buf = pkt.into_bytes_mut();
    let (target_pool, flag, max_cap) = match classify_for_pool(&mut buf) {
        PoolTier::Default => (&POOL, &POOL_NON_EMPTY, MAX_POOLED_BUFFERS),
        PoolTier::Small => (&SMALL_POOL, &SMALL_POOL_NON_EMPTY, MAX_POOLED_SMALL_BUFFERS),
        PoolTier::Reject => {
            maybe_trim_idle_on_reject();
            return;
        }
    };
    let (expired, overflow) = {
        let mut pool = target_pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let expired = pool.take_expired(now);
        let ts = pool.monotonic_ts(now);
        let overflow = if pool.bufs.len() < max_cap {
            pool.bufs.push((buf, ts));
            None
        } else {
            Some(buf)
        };
        flag.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        (expired, overflow)
    };
    drop(expired);
    drop(overflow);
}

#[inline]
fn min_opt_duration(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

/// Release any pooled packet buffers or batch containers whose idle age is at least
/// [`POOL_IDLE_TRIM`].
///
/// Returns `Some(remaining)` if fresh entries remain (indicating when the oldest remaining entry
/// will expire), or `None` when all pools are empty.
pub fn maybe_trim_idle() -> Option<Duration> {
    let now = Instant::now();
    let (exp_default, next_default) = {
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        let expired = pool.take_expired(now);
        let next = pool.next_expiry(now);
        POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        (expired, next)
    };
    drop(exp_default);

    let (exp_small, next_small) = {
        let mut pool = SMALL_POOL.lock().unwrap_or_else(|e| e.into_inner());
        let expired = pool.take_expired(now);
        let next = pool.next_expiry(now);
        SMALL_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        (expired, next)
    };
    drop(exp_small);

    let (exp_vecs, next_vecs) = {
        let mut pool = PACKET_VEC_POOL.lock().unwrap_or_else(|e| e.into_inner());
        let expired = pool.take_expired(now);
        let next = pool.next_expiry(now);
        PACKET_VEC_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        (expired, next)
    };
    drop(exp_vecs);

    min_opt_duration(min_opt_duration(next_default, next_small), next_vecs)
}

/// Maximum number of recycled `Vec<PacketMut>` batch containers kept for reuse.
///
/// Each 64–128-element `Vec<PacketMut>` backing array is ~6–13 KiB (right at or above musl
/// `mallocng`'s `mmap`/`munmap` threshold). Retaining up to 64 active containers across TUN,
/// dataplane, router, tunnel, and direct TX/RX tasks eliminates steady-state `mmap`/`munmap`
/// page-fault churn while trimming back to `0 B` after [`POOL_IDLE_TRIM`] of inactivity.
pub const MAX_POOLED_PACKET_VECS: usize = 64;

/// Maximum capacity eligible for `Vec<PacketMut>` recycling.
const MAX_POOLED_PACKET_VEC_CAPACITY: usize = 512;

static PACKET_VEC_POOL: Mutex<TimedPool<Vec<PacketMut>>> = Mutex::new(TimedPool::new());
static PACKET_VEC_POOL_NON_EMPTY: AtomicBool = AtomicBool::new(false);

/// Acquire an empty `Vec<PacketMut>` with at least `capacity` slots, reusing a pooled allocation
/// when available.
pub fn acquire_packet_vec(capacity: usize) -> Vec<PacketMut> {
    if capacity > MAX_POOLED_PACKET_VEC_CAPACITY {
        return Vec::with_capacity(capacity);
    }
    let (popped, expired) = {
        let mut pool = PACKET_VEC_POOL.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let expired = pool.take_expired(now);
        let popped = pool.bufs.pop().map(|(v, _)| v);
        PACKET_VEC_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        (popped, expired)
    };
    drop(expired);
    if let Some(mut vec) = popped {
        vec.clear();
        if vec.capacity() < capacity {
            vec.reserve(capacity);
        }
        return vec;
    }
    Vec::with_capacity(capacity)
}

/// Overwrite `buf` with zeroes using `zeroize::Zeroize` (SIMD-accelerated volatile stores +
/// compiler fence, immune to dead-store elimination).
#[inline]
pub fn zeroize_slice(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(debug_assertions)]
static ZEROIZE_OBSERVERS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(debug_assertions)]
static ZEROIZE_RECORDS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

#[cfg(debug_assertions)]
#[inline]
fn record_zeroized_packet(pkt: &PacketMut) {
    let slice = pkt.as_ref();
    if slice.is_empty() || ZEROIZE_OBSERVERS.load(Ordering::Acquire) == 0 {
        return;
    }
    debug_assert!(
        slice.iter().all(|&b| b == 0),
        "record_zeroized_packet called before zeroizing active packet bytes"
    );
    let mut records = ZEROIZE_RECORDS.lock().unwrap_or_else(|e| e.into_inner());
    if ZEROIZE_OBSERVERS.load(Ordering::Relaxed) > 0 && records.len() < 65_536 {
        records.push((slice.as_ptr() as usize, slice.len()));
    }
}

/// Debug/test-only observer recording `(data_ptr, wiped_len)` of every non-empty [`PacketMut`]
/// wiped via [`zeroize_and_recycle_packet`], [`zeroize_and_recycle_tail`], or
/// [`zeroize_and_recycle_packet_vec`] (after verifying all active slice bytes are `0` prior to
/// `truncate(0)`). Hot-path hooks are compiled out completely when `debug_assertions` is off.
#[doc(hidden)]
pub struct ZeroizeObserver {
    #[cfg(debug_assertions)]
    start_idx: usize,
}

impl Default for ZeroizeObserver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(debug_assertions)]
impl ZeroizeObserver {
    /// Begin observing non-empty packet zeroization events from the current log offset.
    pub fn new() -> Self {
        let mut records = ZEROIZE_RECORDS.lock().unwrap_or_else(|e| e.into_inner());
        let prev = ZEROIZE_OBSERVERS.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            records.clear();
        }
        Self {
            start_idx: records.len(),
        }
    }

    /// Return whether a packet with active slice pointer `data_ptr` and length `wiped_len` was
    /// verified all-zero and recycled since this observer was created.
    pub fn was_zeroized(&self, data_ptr: usize, wiped_len: usize) -> bool {
        let records = ZEROIZE_RECORDS.lock().unwrap_or_else(|e| e.into_inner());
        records
            .get(self.start_idx..)
            .is_some_and(|s| s.contains(&(data_ptr, wiped_len)))
    }

    /// Count how many observed wiped packets had active length `wiped_len` since creation.
    pub fn count_with_len(&self, wiped_len: usize) -> usize {
        let records = ZEROIZE_RECORDS.lock().unwrap_or_else(|e| e.into_inner());
        records
            .get(self.start_idx..)
            .map_or(0, |s| s.iter().filter(|&&(_, l)| l == wiped_len).count())
    }
}

#[cfg(not(debug_assertions))]
impl ZeroizeObserver {
    /// No-op observer stub in release/bench test builds (`zeroize_and_recycle_*` hot-path hooks
    /// are compiled out completely when `debug_assertions` is false).
    pub fn new() -> Self {
        Self {}
    }

    pub fn was_zeroized(&self, _data_ptr: usize, _wiped_len: usize) -> bool {
        true
    }

    pub fn count_with_len(&self, _wiped_len: usize) -> usize {
        0
    }
}

#[cfg(debug_assertions)]
impl Drop for ZeroizeObserver {
    fn drop(&mut self) {
        let mut records = ZEROIZE_RECORDS.lock().unwrap_or_else(|e| e.into_inner());
        if ZEROIZE_OBSERVERS.fetch_sub(1, Ordering::AcqRel) == 1 {
            records.clear();
            records.shrink_to_fit();
        }
    }
}

/// Zeroize a single [`PacketMut`]'s active slice and return it to the recycle pool.
///
/// Use whenever `pkt` may contain unencrypted outbound or decrypted inbound plaintext.
#[inline]
pub fn zeroize_and_recycle_packet(mut pkt: PacketMut) {
    pkt.as_mut().zeroize();
    #[cfg(debug_assertions)]
    record_zeroized_packet(&pkt);
    pkt.truncate(0);
    recycle_packet(pkt);
}

/// Zeroize and recycle trailing packets `packets[from..]` in place.
#[inline]
pub fn zeroize_and_recycle_tail(packets: &mut Vec<PacketMut>, from: usize) {
    if from < packets.len() {
        for pkt in &mut packets[from..] {
            pkt.as_mut().zeroize();
            #[cfg(debug_assertions)]
            record_zeroized_packet(pkt);
            pkt.truncate(0);
        }
        recycle_batch(packets.drain(from..));
    }
}

/// Zeroize every packet in `vec` before recycling both the packets and their `Vec` container.
#[inline]
pub fn zeroize_and_recycle_packet_vec(mut vec: Vec<PacketMut>) {
    for pkt in &mut vec {
        pkt.as_mut().zeroize();
        #[cfg(debug_assertions)]
        record_zeroized_packet(pkt);
        pkt.truncate(0);
    }
    recycle_packet_vec(vec);
}

/// Single-packet RAII zeroization guard for a decrypted [`PacketMut`] held across `.await`
/// boundaries or fallible classification branches.
///
/// Unless disarmed via [`Self::into_inner`], dropping [`PlaintextPacket`] volatile-zeroizes all
/// initialized bytes and returns the buffer to [`recycle_packet`].
pub struct PlaintextPacket(Option<PacketMut>);

impl PlaintextPacket {
    /// Wrap a plaintext packet in a drop-zeroizing handle.
    #[inline]
    pub fn new(pkt: PacketMut) -> Self {
        Self(Some(pkt))
    }

    /// Take ownership of the inner [`PacketMut`], disarming the `Drop` zeroizer.
    #[inline]
    pub fn into_inner(mut self) -> PacketMut {
        self.0
            .take()
            .unwrap_or_else(|| PacketMut::from(&[][..]))
    }
}

impl core::ops::Deref for PlaintextPacket {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().map_or(&[], PacketMut::as_ref)
    }
}

impl Drop for PlaintextPacket {
    fn drop(&mut self) {
        if let Some(pkt) = self.0.take() {
            zeroize_and_recycle_packet(pkt);
        }
    }
}

/// Drop-zeroizing drain iterator produced by [`PlaintextBatch::drain`].
///
/// Any unyielded packets remaining when the drain iterator is dropped early (for example on panic
/// or short-circuit return) are volatile-zeroized and returned to the packet pool.
pub struct PlaintextBatchDrain<'a>(alloc::vec::Drain<'a, PacketMut>);

impl Iterator for PlaintextBatchDrain<'_> {
    type Item = PacketMut;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl DoubleEndedIterator for PlaintextBatchDrain<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        self.0.next_back()
    }
}

impl ExactSizeIterator for PlaintextBatchDrain<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for PlaintextBatchDrain<'_> {
    fn drop(&mut self) {
        for pkt in self.0.by_ref() {
            zeroize_and_recycle_packet(pkt);
        }
    }
}

/// Drop-zeroizing owning iterator produced by [`PlaintextBatch::into_iter`].
pub struct PlaintextBatchIntoIter(alloc::vec::IntoIter<PacketMut>);

impl Iterator for PlaintextBatchIntoIter {
    type Item = PacketMut;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl DoubleEndedIterator for PlaintextBatchIntoIter {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        self.0.next_back()
    }
}

impl ExactSizeIterator for PlaintextBatchIntoIter {
    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for PlaintextBatchIntoIter {
    fn drop(&mut self) {
        for pkt in self.0.by_ref() {
            zeroize_and_recycle_packet(pkt);
        }
    }
}

/// RAII wrapper around a plaintext `Vec<PacketMut>` batch travelling across bounded `mpsc`
/// channels (`DataplaneFromOverlay` / `OverlayFromDataplane`, `tx_lane`, `priority_rx`, and
/// `direct_rx`).
///
/// Guarantees deterministic volatile zeroization and pool return even if a concurrent
/// `mpsc::Sender::try_send` acquires a channel permit before `Receiver::close()` and commits its
/// batch into the ring slot after the consumer's `try_recv()` drain loop finishes.
pub struct PlaintextBatch(Vec<PacketMut>);

impl PlaintextBatch {
    /// Wrap a plaintext packet vector in a drop-zeroizing batch handle.
    #[inline]
    pub fn new(vec: Vec<PacketMut>) -> Self {
        Self(vec)
    }

    /// Append a plaintext packet to the guarded batch.
    #[inline]
    pub fn push(&mut self, pkt: PacketMut) {
        self.0.push(pkt);
    }

    /// Take ownership of the inner `Vec<PacketMut>`, disarming the `Drop` zeroizer.
    #[inline]
    pub fn into_vec(mut self) -> Vec<PacketMut> {
        core::mem::take(&mut self.0)
    }

    /// Drain a range of packets out of the batch while retaining the backing vector capacity and
    /// zeroizing any unconsumed elements if the returned iterator is dropped early.
    #[inline]
    pub fn drain<R: core::ops::RangeBounds<usize>>(
        &mut self,
        range: R,
    ) -> PlaintextBatchDrain<'_> {
        PlaintextBatchDrain(self.0.drain(range))
    }
}

impl core::ops::Deref for PlaintextBatch {
    type Target = [PacketMut];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for PlaintextBatch {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl From<Vec<PacketMut>> for PlaintextBatch {
    #[inline]
    fn from(vec: Vec<PacketMut>) -> Self {
        Self(vec)
    }
}

impl IntoIterator for PlaintextBatch {
    type Item = PacketMut;
    type IntoIter = PlaintextBatchIntoIter;

    #[inline]
    fn into_iter(mut self) -> Self::IntoIter {
        PlaintextBatchIntoIter(core::mem::take(&mut self.0).into_iter())
    }
}

impl Drop for PlaintextBatch {
    fn drop(&mut self) {
        let vec = core::mem::take(&mut self.0);
        if !vec.is_empty() || vec.capacity() > 0 {
            zeroize_and_recycle_packet_vec(vec);
        }
    }
}

/// Return a `Vec<PacketMut>` to the batch-container pool. Any packets still inside it are
/// recycled as a single batch first; oversized containers are simply dropped.
pub fn recycle_packet_vec(mut vec: Vec<PacketMut>) {
    if !vec.is_empty() {
        recycle_batch(vec.drain(..));
    }
    let capacity = vec.capacity();
    if capacity == 0 || capacity > MAX_POOLED_PACKET_VEC_CAPACITY {
        return;
    }
    let (expired, overflow) = {
        let mut pool = PACKET_VEC_POOL.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let expired = pool.take_expired(now);
        let ts = pool.monotonic_ts(now);
        let overflow = if pool.bufs.len() < MAX_POOLED_PACKET_VECS {
            pool.bufs.push((vec, ts));
            None
        } else {
            Some(vec)
        };
        PACKET_VEC_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
        (expired, overflow)
    };
    drop(expired);
    drop(overflow);
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use bytes::Buf;

    use super::*;

    /// Serialize unit tests that observe the global `POOL`.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn recycle_and_reacquire_reuses_allocation_and_bounds_pool() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            pool.bufs.clear();
            POOL_NON_EMPTY.store(false, Ordering::Relaxed);
        }

        let mut pkts = Vec::new();
        acquire_batch_with_space(&mut pkts, 8, 16, 1280, 48);
        assert_eq!(pkts.len(), 8);
        assert_eq!(pkts[0].len(), 1280);
        assert_eq!(pkts[0].headroom(), 16);
        let ptr_before = pkts[7].as_ref().as_ptr();
        recycle_batch(pkts);

        let mut again = Vec::new();
        acquire_batch_with_space(&mut again, 1, 16, 1280, 48);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].len(), 1280);
        assert_eq!(again[0].as_ref().as_ptr(), ptr_before);
        recycle_batch(again);

        // Oversized and tiny buffers must never be retained.
        let tiny = PacketMut::from(&[1u8, 2, 3][..]);
        let huge = PacketMut::new(8192);
        recycle_packet(tiny);
        recycle_packet(huge);

        // Exceeding MAX_POOLED_BUFFERS stays bounded.
        let mut flood = Vec::new();
        for _ in 0..(MAX_POOLED_BUFFERS + 32) {
            flood.push(PacketMut::with_space(32, 1600, 32));
        }
        recycle_batch(flood);
        let pool_len = POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len();
        assert_eq!(pool_len, MAX_POOLED_BUFFERS);
    }

    #[test]
    fn acquire_batch_appends_exact_count_to_non_empty_vec() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut pkts = vec![PacketMut::with_space(16, 100, 16)];
        acquire_batch_with_space(&mut pkts, 5, 16, 1280, 48);
        assert_eq!(pkts.len(), 6);
        recycle_batch(pkts);
    }

    #[test]
    fn prepare_for_pool_rejects_advanced_oversized_slab_and_rewinds_standard_buf() {
        // An advanced 64 KiB slab whose remaining visible capacity is 2000 B must be rejected.
        let mut huge = BytesMut::zeroed(65536);
        huge.advance(63536);
        assert_eq!(huge.capacity(), 2000);
        assert!(!prepare_for_pool(&mut huge));

        // A standard 1664 B buffer with 64 B front offset must rewind back to full 1664 B.
        let mut std_buf = BytesMut::zeroed(DEFAULT_BUF_CAP);
        std_buf.advance(64);
        assert_eq!(std_buf.capacity(), DEFAULT_BUF_CAP - 64);
        assert!(prepare_for_pool(&mut std_buf));
        assert_eq!(std_buf.capacity(), DEFAULT_BUF_CAP);
    }

    #[test]
    fn lifo_expiry_trims_cold_prefix_under_trickle_and_all_on_idle() {
        let mut state = PoolState::new();
        let t0 = Instant::now();
        let t_hot = t0 + Duration::from_secs(9);
        // 3 cold entries recycled at t0, plus 1 hot entry recycled at t0 + 9s.
        for _ in 0..3 {
            state
                .bufs
                .push((BytesMut::with_capacity(DEFAULT_BUF_CAP), t0));
        }
        state
            .bufs
            .push((BytesMut::with_capacity(DEFAULT_BUF_CAP), t_hot));

        // At t0 + 11s: the 3 cold entries expire while the 1 hot entry (2s old) remains.
        let t1 = t0 + Duration::from_secs(11);
        let expired = state.take_expired(t1);
        assert_eq!(expired.len(), 3);
        assert_eq!(state.bufs.len(), 1);
        let next = state.next_expiry(t1).expect("remaining hot entry");
        assert_eq!(next, Duration::from_secs(8));

        // At t_hot + 10s: the final entry expires too -> 0 B idle and next_expiry == None.
        let t2 = t_hot + POOL_IDLE_TRIM;
        let expired2 = state.take_expired(t2);
        assert_eq!(expired2.len(), 1);
        assert!(state.bufs.is_empty());
        assert_eq!(state.bufs.capacity(), 0);
        assert!(state.next_expiry(t2).is_none());
    }

    #[test]
    fn oversized_acquire_does_not_pop_or_evict_healthy_default_pool_buffers() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            pool.bufs.clear();
            pool.bufs
                .push((BytesMut::with_capacity(DEFAULT_BUF_CAP), Instant::now()));
            POOL_NON_EMPTY.store(true, Ordering::Relaxed);
        }

        // One byte above DEFAULT_BUF_CAP must bypass the pool instead of popping and doubling a
        // 1664 B buffer past MAX_RECYCLE_CAP.
        let pkt = acquire_from_slice(&[0xAB; DEFAULT_BUF_CAP + 1]);
        assert_eq!(pkt.len(), DEFAULT_BUF_CAP + 1);
        assert_eq!(
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
            1,
            "acquire_from_slice(> DEFAULT_BUF_CAP) must leave pooled 1664 B buffers intact"
        );

        let mut raw = Vec::new();
        acquire_raw_batch(&mut raw, 1, DEFAULT_BUF_CAP + 1);
        assert_eq!(raw.len(), 1);
        assert_eq!(
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
            1,
            "acquire_raw_batch(> DEFAULT_BUF_CAP) must leave pooled 1664 B buffers intact"
        );

        let mut pkts = Vec::new();
        acquire_batch_with_space(&mut pkts, 1, 0, DEFAULT_BUF_CAP + 1, 0);
        assert_eq!(pkts.len(), 1);
        assert_eq!(
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
            1,
            "acquire_batch_with_space(> DEFAULT_BUF_CAP) must leave pooled 1664 B buffers intact"
        );

        // Clean up test entry.
        POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.clear();
        POOL_NON_EMPTY.store(false, Ordering::Relaxed);
    }
    #[test]
    fn packet_vec_pool_reuses_empty_vec_and_recycles_remaining_packets() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut pool = PACKET_VEC_POOL.lock().unwrap_or_else(|e| e.into_inner());
            pool.bufs.clear();
            PACKET_VEC_POOL_NON_EMPTY.store(false, Ordering::Relaxed);
        }
        let mut v = acquire_packet_vec(64);
        v.push(PacketMut::new(32));
        let ptr = v.as_ptr();
        let cap = v.capacity();
        recycle_packet_vec(v);
        let again = acquire_packet_vec(1);
        assert_eq!(again.capacity(), cap);
        assert_eq!(again.as_ptr(), ptr);
        assert!(again.is_empty());
        recycle_packet_vec(again);
    }

    #[test]
    fn small_pool_reuses_ack_buffers_without_touching_default_pool() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.clear();
            POOL_NON_EMPTY.store(false, Ordering::Relaxed);
            SMALL_POOL
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .bufs
                .clear();
            SMALL_POOL_NON_EMPTY.store(false, Ordering::Relaxed);
        }

        let mut ack = acquire_from_slice(&[0x5A; 84]);
        assert_eq!(ack.len(), 84);
        assert_eq!(ack.capacity(), SMALL_BUF_CAP);
        let ptr_before = ack.as_ref().as_ptr();
        // Simulate WireGuard decrypt + virtio header prepend in place.
        ack.truncate_front(16);
        ack.grow_front(10);
        recycle_packet(ack);

        assert_eq!(
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
            0,
            "small ACK buffers must not enter the 1664 B MTU pool"
        );
        assert_eq!(
            SMALL_POOL
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .bufs
                .len(),
            1
        );

        let again = acquire_from_slice(&[0xA5; 64]);
        assert_eq!(again.as_ref().as_ptr(), ptr_before);
        recycle_packet(again);

        SMALL_POOL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bufs
            .clear();
        SMALL_POOL_NON_EMPTY.store(false, Ordering::Relaxed);
    }

    #[test]
    fn oversized_acquire_packet_vec_returns_requested_capacity_without_evicting_pooled_vec() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut pool = PACKET_VEC_POOL.lock().unwrap_or_else(|e| e.into_inner());
            pool.bufs.clear();
            pool.bufs.push((Vec::with_capacity(64), Instant::now()));
            PACKET_VEC_POOL_NON_EMPTY.store(true, Ordering::Relaxed);
        }

        let oversized = acquire_packet_vec(MAX_POOLED_PACKET_VEC_CAPACITY + 88);
        assert!(
            oversized.capacity() >= MAX_POOLED_PACKET_VEC_CAPACITY + 88,
            "acquire_packet_vec(600) must satisfy its >= capacity contract (got {})",
            oversized.capacity()
        );

        let preserved = acquire_packet_vec(32);
        assert_eq!(
            preserved.capacity(),
            64,
            "oversized acquire_packet_vec must leave the 64-slot pooled Vec intact"
        );
        recycle_packet_vec(preserved);

        PACKET_VEC_POOL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bufs
            .clear();
        PACKET_VEC_POOL_NON_EMPTY.store(false, Ordering::Relaxed);
    }

    #[test]
    fn recycle_reject_trim_is_throttled_and_batch_has_zero_leak() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let clear_pools = || {
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.clear();
            POOL_NON_EMPTY.store(false, Ordering::Relaxed);
            SMALL_POOL
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .bufs
                .clear();
            SMALL_POOL_NON_EMPTY.store(false, Ordering::Relaxed);
        };
        clear_pools();

        // 1. Verify acquire_batch_with_space and recycle_batch across 0, 1, 64, 128, and 200
        //    packets (spanning 0, 1, and 2 stack chunks) with zero leaks and exact accounting.
        for &count in &[0usize, 1, 64, 128, 200] {
            let mut batch = Vec::new();
            acquire_batch_with_space(&mut batch, count, 16, 1280, 48);
            assert_eq!(batch.len(), count);

            let mut orig_ptrs: Vec<usize> = Vec::with_capacity(count);
            for pkt in &batch {
                assert_eq!(pkt.headroom(), 16);
                assert_eq!(pkt.len(), 1280);
                assert!(pkt.as_ref().iter().all(|&b| b == 0));
                orig_ptrs.push(pkt.as_ref().as_ptr() as usize);
            }
            orig_ptrs.sort_unstable();

            recycle_batch(batch);
            assert_eq!(
                POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
                count,
                "pool count mismatch after recycling batch of {count}"
            );
            assert_eq!(POOL_NON_EMPTY.load(Ordering::Relaxed), count > 0);

            let mut reacquired = Vec::new();
            acquire_batch_with_space(&mut reacquired, count, 16, 1280, 48);
            assert_eq!(reacquired.len(), count);
            assert_eq!(
                POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
                0,
                "pool should be empty after reacquiring all {count} buffers"
            );
            assert!(!POOL_NON_EMPTY.load(Ordering::Relaxed));

            let mut reacquired_ptrs: Vec<usize> = reacquired
                .iter()
                .map(|p| p.as_ref().as_ptr() as usize)
                .collect();
            reacquired_ptrs.sort_unstable();
            assert_eq!(
                reacquired_ptrs, orig_ptrs,
                "all {count} recycled buffers must be reused with zero leaks"
            );

            recycle_batch(reacquired);
            clear_pools();
        }

        // 2. Mixed multi-chunk recycle (> STACK_BATCH_CHUNK per tier + rejected buffers).
        let mut mixed = Vec::with_capacity(310);
        for _ in 0..150 {
            mixed.push(PacketMut::with_space(32, 1600, 32));
        }
        for _ in 0..150 {
            mixed.push(acquire_from_slice(&[0x5Au8; 64]));
        }
        for _ in 0..10 {
            mixed.push(PacketMut::new(8192));
        }
        recycle_batch(mixed);
        assert_eq!(
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
            150
        );
        assert_eq!(
            SMALL_POOL
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .bufs
                .len(),
            150
        );
        clear_pools();

        // 3. Verify PoolTier::Reject idle-trim throttling.
        LAST_REJECT_TRIM_MS.store(0, Ordering::Relaxed);
        let expired_ts = Instant::now() - POOL_IDLE_TRIM - Duration::from_secs(1);

        // First rejected packet triggers a trim and records LAST_REJECT_TRIM_MS.
        {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            pool.bufs
                .push((BytesMut::with_capacity(DEFAULT_BUF_CAP), expired_ts));
            POOL_NON_EMPTY.store(true, Ordering::Relaxed);
        }
        recycle_packet(PacketMut::new(8192));
        assert_eq!(
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
            0,
            "first PoolTier::Reject recycle should run maybe_trim_idle()"
        );
        let recorded_ms = LAST_REJECT_TRIM_MS.load(Ordering::Relaxed);
        assert_ne!(recorded_ms, 0);

        // Subsequent rejected packets (single + batch) within POOL_IDLE_TRIM / 2 must be
        // throttled and leave the newly inserted expired entry untouched.
        {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            pool.bufs
                .push((BytesMut::with_capacity(DEFAULT_BUF_CAP), expired_ts));
            POOL_NON_EMPTY.store(true, Ordering::Relaxed);
        }
        for _ in 0..64 {
            recycle_packet(PacketMut::new(8192));
        }
        let reject_batch: Vec<PacketMut> = (0..16).map(|_| PacketMut::new(8192)).collect();
        recycle_batch(reject_batch);
        assert_eq!(
            POOL.lock().unwrap_or_else(|e| e.into_inner()).bufs.len(),
            1,
            "repeated PoolTier::Reject recycles within throttle window must not re-scan pools"
        );

        // Exact boundary check on REJECT_TRIM_INTERVAL_MS (POOL_IDLE_TRIM / 2 = 5000 ms).
        assert_eq!(REJECT_TRIM_INTERVAL_MS, 5_000);
        assert!(!try_claim_reject_trim_slot(
            recorded_ms.saturating_add(REJECT_TRIM_INTERVAL_MS - 1)
        ));
        assert!(try_claim_reject_trim_slot(
            recorded_ms.saturating_add(REJECT_TRIM_INTERVAL_MS)
        ));

        clear_pools();
        LAST_REJECT_TRIM_MS.store(0, Ordering::Relaxed);
    }
}
