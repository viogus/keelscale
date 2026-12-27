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
use core::sync::atomic::{AtomicBool, Ordering};
use std::{
    sync::Mutex,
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
/// lock, appending them to `out`. Zero-filling and any capacity growth happen outside the lock.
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

    let mut popped: Vec<BytesMut> = if min_cap <= DEFAULT_BUF_CAP {
        Vec::with_capacity(count)
    } else {
        Vec::new()
    };
    let mut expired = Vec::new();
    if min_cap <= DEFAULT_BUF_CAP {
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        expired = pool.take_expired(now);
        let take = count.min(pool.bufs.len());
        if take > 0 {
            let split = pool.bufs.len() - take;
            popped.extend(pool.bufs.drain(split..).map(|(b, _)| b));
        }
        POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
    }
    drop(expired);

    let reused = popped.len();
    for mut buf in popped {
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve(min_cap);
        }
        buf.resize(active_len, 0);
        out.push(PacketMut::from_bytes_mut_with_headroom(buf, headroom));
    }
    for _ in reused..count {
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

/// Return a batch of finished [`PacketMut`]s to the recycle pools in at most one lock acquisition
/// per non-empty tier.
///
/// Iterator advancement, buffer preparation, and dropping of rejected/overflow buffers all occur
/// outside the pool mutexes. Callers must not pass `split_to` / `split_off` sub-slices of large slabs.
pub fn recycle_batch<I: IntoIterator<Item = PacketMut>>(packets: I) {
    let mut ready_default: Vec<BytesMut> = Vec::new();
    let mut ready_small: Vec<BytesMut> = Vec::new();
    for pkt in packets {
        let mut buf = pkt.into_bytes_mut();
        match classify_for_pool(&mut buf) {
            PoolTier::Default => {
                if ready_default.len() < MAX_POOLED_BUFFERS {
                    ready_default.push(buf);
                }
            }
            PoolTier::Small => {
                if ready_small.len() < MAX_POOLED_SMALL_BUFFERS {
                    ready_small.push(buf);
                }
            }
            PoolTier::Reject => {}
        }
    }
    if ready_default.is_empty() && ready_small.is_empty() {
        if POOL_NON_EMPTY.load(Ordering::Relaxed)
            || SMALL_POOL_NON_EMPTY.load(Ordering::Relaxed)
            || PACKET_VEC_POOL_NON_EMPTY.load(Ordering::Relaxed)
        {
            let _ = maybe_trim_idle();
        }
        return;
    }
    if !ready_default.is_empty() {
        let expired = {
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let expired = pool.take_expired(now);
            let ts = pool.monotonic_ts(now);
            let room = MAX_POOLED_BUFFERS.saturating_sub(pool.bufs.len());
            let keep = room.min(ready_default.len());
            if keep > 0 {
                let split = ready_default.len() - keep;
                pool.bufs
                    .extend(ready_default.drain(split..).map(|b| (b, ts)));
            }
            POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
            expired
        };
        drop(expired);
        drop(ready_default);
    }
    if !ready_small.is_empty() {
        let expired = {
            let mut pool = SMALL_POOL.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let expired = pool.take_expired(now);
            let ts = pool.monotonic_ts(now);
            let room = MAX_POOLED_SMALL_BUFFERS.saturating_sub(pool.bufs.len());
            let keep = room.min(ready_small.len());
            if keep > 0 {
                let split = ready_small.len() - keep;
                pool.bufs
                    .extend(ready_small.drain(split..).map(|b| (b, ts)));
            }
            SMALL_POOL_NON_EMPTY.store(!pool.bufs.is_empty(), Ordering::Relaxed);
            expired
        };
        drop(expired);
        drop(ready_small);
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
            if POOL_NON_EMPTY.load(Ordering::Relaxed)
                || SMALL_POOL_NON_EMPTY.load(Ordering::Relaxed)
                || PACKET_VEC_POOL_NON_EMPTY.load(Ordering::Relaxed)
            {
                let _ = maybe_trim_idle();
            }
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

/// Zeroize a single [`PacketMut`]'s active slice and return it to the recycle pool.
///
/// Use whenever `pkt` may contain unencrypted outbound or decrypted inbound plaintext.
#[inline]
pub fn zeroize_and_recycle_packet(mut pkt: PacketMut) {
    pkt.as_mut().zeroize();
    pkt.truncate(0);
    recycle_packet(pkt);
}

/// Zeroize and recycle trailing packets `packets[from..]` in place.
#[inline]
pub fn zeroize_and_recycle_tail(packets: &mut Vec<PacketMut>, from: usize) {
    if from < packets.len() {
        for pkt in &mut packets[from..] {
            pkt.as_mut().zeroize();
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
        pkt.truncate(0);
    }
    recycle_packet_vec(vec);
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
}
