//! Bounded, panic-safe scoped worker pool for multi-core WireGuard transport AEAD.
//!
//! Spawns up to 3 helper threads lazily (for up to 4 total execution lanes including the caller)
//! only when an actual batch meets [`PARALLEL_AEAD_THRESHOLD`]. All slice partitioning stays
//! disjoint in memory and every worker is awaited cleanly via a stack RAII [`WaitGuard`] even if
//! a task unwinds, preserving Rust's aliasing and lifetime invariants with zero external dependencies.

use core::{cell::UnsafeCell, hint::spin_loop, marker::PhantomData, panic::AssertUnwindSafe};
use std::{
    any::Any,
    panic::{catch_unwind, resume_unwind},
    sync::{
        Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Minimum batch size before considering worker threads; smaller batches always run inline.
pub(crate) const PARALLEL_AEAD_THRESHOLD: usize = 12;

/// Fixed per-packet ChaCha20-Poly1305 overhead in ChaCha20-equivalent bytes (Block 0 Poly1305 key
/// derivation + tag finalize/verify + header framing).
pub(crate) const AEAD_FIXED_OVERHEAD_BYTES: usize = 256;

/// Minimum effective batch work (`payload_bytes + pkt_count * 256`) when helper 0 is warm or part
/// of an active multi-batch stream (`<= 200 us` inter-batch gap). Keeps `12..32 x 64B` ACK bursts
/// (`3.8..10.2 KiB` effective) inline on L1 cache while parallelizing `>= 64 x 64B` (`20.5 KiB`)
/// and `>= 12 x 1280B` (`18.4 KiB`).
#[cfg(feature = "ring-aead")]
const STREAM_PARALLEL_MIN_WORK: usize = 18 * 1024;
#[cfg(not(feature = "ring-aead"))]
const STREAM_PARALLEL_MIN_WORK: usize = 6 * 1024;

/// Minimum effective batch work to wake a cold (`Condvar`-parked) helper immediately on the very
/// first isolated burst without waiting for a second consecutive batch.
#[cfg(feature = "ring-aead")]
const COLD_SINGLE_BURST_MIN_WORK: usize = 36 * 1024;
#[cfg(not(feature = "ring-aead"))]
const COLD_SINGLE_BURST_MIN_WORK: usize = 14 * 1024;

/// Inter-batch window within which two consecutive medium bursts (`>= STREAM_PARALLEL_MIN_WORK`)
/// indicate an active stream worth waking a sleeping helper thread.
#[cfg_attr(miri, allow(dead_code))]
const STREAM_STREAK_WINDOW_NS: u64 = 200_000;

/// Maximum total execution lanes (1 caller + up to 3 helper threads). Keeps thread count/RSS lean
/// on 2-core routers (MT7981B Cortex-A53) and 2-4 vCPU VPS nodes.
const MAX_THREADS: usize = 4;
const MAX_HELPER_THREADS: usize = MAX_THREADS - 1;
const WORKER_STACK_BYTES: usize = 256 * 1024;
/// Bounded spin iterations before parking on a `Condvar`. 2048 kept the caller busy for ~10% of
/// total CPU under sustained load; 256 still absorbs wake-up latency but parks promptly once a
/// helper is slow or preempted, cutting crypto-path CPU by ~6-8% in 4-vCPU forwarding tests.
const CALLER_SPIN_ITERS: u32 = 256;
#[cfg_attr(miri, allow(dead_code))]
const WORKER_SPIN_CHUNK: u32 = 64;
/// Time window a woken worker stays warm to bridge consecutive `recvmmsg`/`sendmmsg` dataplane
/// turns (~25-45 us) during active bulk transfers before parking to 0% idle CPU.
#[cfg_attr(miri, allow(dead_code))]
const WORKER_WARM_HOLD: Duration = Duration::from_micros(55);

#[derive(Clone, Copy)]
struct Task {
    run: unsafe fn(*const (), usize, *mut u8, usize, *mut u8),
    env: *const (),
    base_idx: usize,
    a_ptr: *mut u8,
    len: usize,
    b_ptr: *mut u8,
}

impl Default for Task {
    fn default() -> Self {
        unsafe fn noop(_: *const (), _: usize, _: *mut u8, _: usize, _: *mut u8) {}
        Self {
            run: noop,
            env: core::ptr::null(),
            base_idx: 0,
            a_ptr: core::ptr::null_mut(),
            len: 0,
            b_ptr: core::ptr::null_mut(),
        }
    }
}

// SAFETY: `Task` is executed only while the dispatcher holds `&mut [A]`, `&mut [B]`, and `&F`
// pinned on its stack under `WaitGuard`, with `A: Send`, `B: Send`, and `F: Sync`, across
// pairwise disjoint sub-slices.
unsafe impl Send for Task {}

#[repr(align(64))]
struct WorkerSlot {
    generation: AtomicU64,
    sleeping: AtomicBool,
    shutdown: AtomicBool,
    /// Written exclusively by the dispatcher before publishing a new `generation`, and read
    /// exclusively by worker `idx` after observing that `generation` and before decrementing
    /// `Shared::done.remaining` (which the dispatcher awaits before any subsequent write).
    task: UnsafeCell<Task>,
    mu: Mutex<()>,
    cv: Condvar,
}

// SAFETY: `task` access is strictly single-writer/single-reader and non-overlapping, ordered by
// `generation` (`Release`/`SeqCst` -> `Acquire`/`SeqCst`) on dispatch and `done.remaining`
// (`SeqCst` -> `Acquire`) on completion. All other fields are `Sync`.
unsafe impl Sync for WorkerSlot {}

impl WorkerSlot {
    fn new() -> Self {
        let s = Self {
            generation: AtomicU64::new(0),
            sleeping: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            task: UnsafeCell::new(Task::default()),
            mu: Mutex::new(()),
            cv: Condvar::new(),
        };
        // Eagerly materialize platform `LazyBox<pthread_mutex_t>` / `LazyBox<pthread_cond_t>`
        // backing storage at pool initialization time so the first contended batch never
        // performs a one-time heap allocation on the steady-state packet hot path.
        drop(s.mu.lock());
        s.cv.notify_one();
        s
    }
}

#[repr(align(64))]
struct DoneState {
    remaining: AtomicUsize,
    caller_waiting: AtomicBool,
    has_panic: AtomicBool,
    mu: Mutex<Option<Box<dyn Any + Send>>>,
    cv: Condvar,
}

impl DoneState {
    fn new() -> Self {
        let d = Self {
            remaining: AtomicUsize::new(0),
            caller_waiting: AtomicBool::new(false),
            has_panic: AtomicBool::new(false),
            mu: Mutex::new(None),
            cv: Condvar::new(),
        };
        // Eagerly initialize `LazyBox<pthread_mutex_t>` / `LazyBox<pthread_cond_t>` on pthread
        // targets so the first caller wait past `CALLER_SPIN_ITERS` stays 100% zero-allocation.
        drop(d.mu.lock());
        d.cv.notify_one();
        d
    }
}

struct Shared {
    workers: [WorkerSlot; MAX_HELPER_THREADS],
    done: DoneState,
}

impl Shared {
    fn new() -> Self {
        Self {
            workers: core::array::from_fn(|_| WorkerSlot::new()),
            done: DoneState::new(),
        }
    }

    fn wait_until_done(&self) -> Option<Box<dyn Any + Send>> {
        // Fast path: helpers run equal-sized chunks concurrently with the caller, so when the
        // caller finishes chunk 0 the helpers are typically within tens of microseconds of done.
        for _ in 0..CALLER_SPIN_ITERS {
            if self.done.remaining.load(Ordering::Acquire) == 0 {
                if !self.done.has_panic.load(Ordering::Acquire) {
                    return None;
                }
                let mut guard = self
                    .done
                    .mu
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.done.has_panic.store(false, Ordering::Relaxed);
                return guard.take();
            }
            spin_loop();
        }
        let mut guard = self
            .done
            .mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.done.caller_waiting.store(true, Ordering::SeqCst);
        while self.done.remaining.load(Ordering::SeqCst) > 0 {
            guard = self
                .done
                .cv
                .wait(guard)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        self.done.caller_waiting.store(false, Ordering::Relaxed);
        self.done.has_panic.store(false, Ordering::Relaxed);
        guard.take()
    }
}

struct WaitGuard<'a> {
    shared: &'a Shared,
    waited: bool,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if !self.waited {
            drop(self.shared.wait_until_done());
        }
    }
}

fn worker_loop(shared: &'static Shared, idx: usize) {
    let slot = &shared.workers[idx];
    let mut last_seen_gen = 0u64;
    loop {
        let mut next_gen = slot.generation.load(Ordering::Acquire);
        if next_gen == last_seen_gen {
            #[cfg(miri)]
            {
                for _ in 0..8 {
                    if slot.shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    next_gen = slot.generation.load(Ordering::Acquire);
                    if next_gen != last_seen_gen {
                        break;
                    }
                    spin_loop();
                }
            }
            #[cfg(not(miri))]
            if last_seen_gen != 0 {
                let spin_start = Instant::now();
                'spin: loop {
                    for _ in 0..WORKER_SPIN_CHUNK {
                        if slot.shutdown.load(Ordering::Acquire) {
                            return;
                        }
                        next_gen = slot.generation.load(Ordering::Acquire);
                        if next_gen != last_seen_gen {
                            break 'spin;
                        }
                        spin_loop();
                    }
                    if spin_start.elapsed() >= WORKER_WARM_HOLD {
                        break;
                    }
                }
            }
        }
        if next_gen == last_seen_gen {
            let mut guard = slot
                .mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot.sleeping.store(true, Ordering::SeqCst);
            loop {
                if slot.shutdown.load(Ordering::SeqCst) {
                    slot.sleeping.store(false, Ordering::Relaxed);
                    return;
                }
                next_gen = slot.generation.load(Ordering::SeqCst);
                if next_gen != last_seen_gen {
                    break;
                }
                guard = slot
                    .cv
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            slot.sleeping.store(false, Ordering::Relaxed);
            drop(guard);
        }
        last_seen_gen = next_gen;

        // SAFETY: `generation` advanced with `SeqCst` after the dispatcher wrote `slot.task`,
        // and the dispatcher will not overwrite `slot.task` until we decrement `done.remaining`.
        let task = unsafe { *slot.task.get() };

        let result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `task` points to a unique disjoint slice partition and live `Sync` closure
            // guarded by the caller's `WaitGuard` until all workers decrement `remaining`.
            unsafe { (task.run)(task.env, task.base_idx, task.a_ptr, task.len, task.b_ptr) };
        }));

        if let Err(payload) = result {
            let mut guard = shared
                .done
                .mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_none() {
                *guard = Some(payload);
            }
            shared.done.has_panic.store(true, Ordering::Release);
        }

        if shared.done.remaining.fetch_sub(1, Ordering::SeqCst) == 1
            && shared.done.caller_waiting.load(Ordering::SeqCst)
        {
            // Acquire/release `done.mu` before notifying so `wait_until_done` can never miss the
            // wakeup between observing `remaining > 0` and sleeping on `done.cv`.
            let _guard = shared
                .done
                .mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            drop(_guard);
            shared.done.cv.notify_one();
        }
    }
}

struct DispatchGuard<'a>(&'a AtomicBool);

impl Drop for DispatchGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg_attr(miri, allow(dead_code))]
pub(crate) struct CryptoPool {
    threads: usize,
    dispatch_busy: AtomicBool,
    epoch: Instant,
    last_medium_cold_ns: AtomicU64,
    shared: &'static Shared,
}

static POOL: OnceLock<Option<CryptoPool>> = OnceLock::new();

impl CryptoPool {
    /// Returns the process-wide AEAD worker pool, or `None` on single-core hosts or when
    /// `KEEL_DISABLE_PARALLEL_AEAD=1`.
    pub(crate) fn get() -> Option<&'static Self> {
        POOL.get_or_init(|| {
            if std::env::var("KEEL_DISABLE_PARALLEL_AEAD").as_deref() == Ok("1") {
                return None;
            }
            let avail = thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1);
            // Reserve 1 core for OS/TUN/socket syscalls on 3-4 vCPU hosts so barrier-synchronized
            // crypto does not stall on hypervisor/IRQ preemption of the 4th vCPU, while keeping 2
            // lanes on 2-core routers and 4 lanes on >=5-core machines.
            let default_threads = match avail {
                0 | 1 => 1,
                2 => 2,
                3 | 4 => avail - 1,
                _ => MAX_THREADS,
            };
            let threads = std::env::var("KEEL_AEAD_THREADS")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .map(|n| n.clamp(1, MAX_THREADS))
                .unwrap_or(default_threads);
            Self::new(threads)
        })
        .as_ref()
    }

    fn new(threads: usize) -> Option<Self> {
        let threads = threads.clamp(1, MAX_THREADS);
        if threads <= 1 {
            return None;
        }
        let helpers = threads - 1;
        let shared: &'static Shared = Box::leak(Box::new(Shared::new()));
        let mut spawned = 0usize;
        for idx in 0..helpers {
            match thread::Builder::new()
                .name(format!("keel-aead-{idx}"))
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || worker_loop(shared, idx))
            {
                Ok(_) => spawned += 1,
                Err(err) => {
                    tracing::warn!(error = %err, worker = idx, "failed to spawn AEAD worker thread");
                    break;
                }
            }
        }
        if spawned == 0 {
            // Best-effort cleanup unreachable workers; `shared` was empty anyway.
            return None;
        }
        Some(Self {
            threads: spawned + 1,
            dispatch_busy: AtomicBool::new(false),
            epoch: Instant::now(),
            last_medium_cold_ns: AtomicU64::new(0),
            shared,
        })
    }

    /// Returns `true` when `pkt_count` and `effective_work` (`payload_bytes + pkt_count * 256`)
    /// justify multi-core dispatch given helper 0's warm/cold state and stream continuity.
    #[inline]
    pub(crate) fn should_parallelize(&self, pkt_count: usize, effective_work: usize) -> bool {
        if pkt_count < PARALLEL_AEAD_THRESHOLD
            || self.threads <= 1
            || effective_work < STREAM_PARALLEL_MIN_WORK
        {
            return false;
        }
        if !self.shared.workers[0].sleeping.load(Ordering::Relaxed)
            || effective_work >= COLD_SINGLE_BURST_MIN_WORK
        {
            return true;
        }
        // Helper 0 is cold and this is a medium batch (`18..36 KiB` effective, e.g. `12..24 x
        // 1280B` or `64 x 64B`): stay inline on an isolated one-off burst, but wake helper 0 on the
        // second burst within `200 us` so sustained medium-batch streams run at full warm speed.
        #[cfg(miri)]
        {
            false
        }
        #[cfg(not(miri))]
        {
            let now_ns = (Instant::now()
                .saturating_duration_since(self.epoch)
                .as_nanos() as u64)
                .max(1);
            let prev_ns = self.last_medium_cold_ns.swap(now_ns, Ordering::Relaxed);
            prev_ns != 0 && now_ns.saturating_sub(prev_ns) <= STREAM_STREAK_WINDOW_NS
        }
    }

    #[inline]
    fn choose_active_lanes(&self, len: usize, work_hint: Option<usize>) -> usize {
        let Some(effective_work) = work_hint else {
            return if len < 48 {
                self.threads.min(2)
            } else if len < 96 {
                self.threads.min(3)
            } else {
                self.threads
            };
        };
        let mut lanes = 2usize.min(self.threads);
        if self.threads >= 3 && len >= 48 {
            let w1_cold = self.shared.workers[1].sleeping.load(Ordering::Relaxed);
            let min_w = if w1_cold { 92 * 1024 } else { 64 * 1024 };
            if effective_work >= min_w {
                lanes = 3;
            }
        }
        if self.threads >= 4 && len >= 96 && lanes == 3 {
            let w2_cold = self.shared.workers[2].sleeping.load(Ordering::Relaxed);
            let min_w = if w2_cold { 148 * 1024 } else { 112 * 1024 };
            if effective_work >= min_w {
                lanes = 4;
            }
        }
        lanes
    }

    /// Execute `f(index, &mut slice[index])` across up to `self.threads` lanes, preserving
    /// completion barriers before returning.
    #[allow(dead_code)]
    pub(crate) fn for_each_mut<T, F>(&self, slice: &mut [T], f: F)
    where
        T: Send,
        F: Fn(usize, &mut T) + Sync,
    {
        self.for_each_mut_inner(slice, None, f);
    }

    /// Like [`Self::for_each_mut`], using `total_bytes` to avoid waking cold secondary helpers on
    /// medium-sized batches.
    pub(crate) fn for_each_mut_bytes<T, F>(&self, slice: &mut [T], total_bytes: usize, f: F)
    where
        T: Send,
        F: Fn(usize, &mut T) + Sync,
    {
        self.for_each_mut_inner(slice, Some(total_bytes), f);
    }

    /// Execute `f(index, &mut items[index])` across worker lanes scaled by `effective_work`.
    #[inline]
    pub(crate) fn for_each_mut_with_work<T, F>(&self, items: &mut [T], effective_work: usize, f: F)
    where
        T: Send,
        F: Fn(usize, &mut T) + Sync,
    {
        self.for_each_mut_bytes(items, effective_work, f);
    }

    fn for_each_mut_inner<T, F>(&self, slice: &mut [T], byte_hint: Option<usize>, f: F)
    where
        T: Send,
        F: Fn(usize, &mut T) + Sync,
    {
        let len = slice.len();
        if len < 2 || self.threads <= 1 {
            for (idx, item) in slice.iter_mut().enumerate() {
                f(idx, item);
            }
            return;
        }
        if self
            .dispatch_busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            for (idx, item) in slice.iter_mut().enumerate() {
                f(idx, item);
            }
            return;
        }
        let _dispatch_guard = DispatchGuard(&self.dispatch_busy);

        let active_lanes = self.choose_active_lanes(len, byte_hint);
        let chunk_size = len.div_ceil(active_lanes).max(1);
        let first_len = chunk_size.min(len);
        let (head, mut tail) = slice.split_at_mut(first_len);
        if tail.is_empty() {
            for (idx, item) in head.iter_mut().enumerate() {
                f(idx, item);
            }
            return;
        }

        unsafe fn invoke_single<T, F: Fn(usize, &mut T) + Sync>(
            env: *const (),
            base_idx: usize,
            a_ptr: *mut u8,
            len: usize,
            _b_ptr: *mut u8,
        ) {
            // SAFETY: caller ensures `env` points to live `F` and `a_ptr` points to a unique
            // disjoint `[T; len]` sub-slice until `WaitGuard` completes.
            let func = unsafe { &*env.cast::<F>() };
            // SAFETY: `a_ptr` came from `ca.as_mut_ptr()` of a disjoint `&mut [T]` chunk of `len`
            // elements guarded by `WaitGuard`.
            let sub = unsafe { core::slice::from_raw_parts_mut(a_ptr.cast::<T>(), len) };
            for (offset, item) in sub.iter_mut().enumerate() {
                func(base_idx + offset, item);
            }
        }

        let env_ptr = (&raw const f).cast::<()>();
        let mut worker_tasks = [Task::default(); MAX_HELPER_THREADS];
        let mut num_worker_tasks = 0usize;
        let mut base_idx = first_len;
        while !tail.is_empty() && num_worker_tasks < MAX_HELPER_THREADS {
            let take = chunk_size.min(tail.len());
            let (ca, next_a) = tail.split_at_mut(take);
            worker_tasks[num_worker_tasks] = Task {
                run: invoke_single::<T, F>,
                env: env_ptr,
                base_idx,
                a_ptr: ca.as_mut_ptr().cast(),
                len: take,
                b_ptr: core::ptr::null_mut(),
            };
            num_worker_tasks += 1;
            base_idx += take;
            tail = next_a;
        }
        debug_assert!(tail.is_empty());

        let _marker: PhantomData<(&mut [T], &F)> = PhantomData;
        self.run_dispatched_tasks(&worker_tasks[..num_worker_tasks], || {
            for (offset, item) in head.iter_mut().enumerate() {
                f(offset, item);
            }
        });
    }

    /// Execute `f(index, &mut a[index], &mut b[index])` in parallel on matching-length slices.
    #[allow(dead_code)]
    pub(crate) fn for_each_zip_mut<A, B, F>(&self, a: &mut [A], b: &mut [B], f: F)
    where
        A: Send,
        B: Send,
        F: Fn(usize, &mut A, &mut B) + Sync,
    {
        self.for_each_zip_mut_inner(a, b, None, f);
    }

    /// Like [`Self::for_each_zip_mut`], using `total_bytes` for warm/cold helper lane scaling.
    pub(crate) fn for_each_zip_mut_bytes<A, B, F>(
        &self,
        a: &mut [A],
        b: &mut [B],
        total_bytes: usize,
        f: F,
    ) where
        A: Send,
        B: Send,
        F: Fn(usize, &mut A, &mut B) + Sync,
    {
        self.for_each_zip_mut_inner(a, b, Some(total_bytes), f);
    }

    fn for_each_zip_mut_inner<A, B, F>(
        &self,
        a: &mut [A],
        b: &mut [B],
        byte_hint: Option<usize>,
        f: F,
    ) where
        A: Send,
        B: Send,
        F: Fn(usize, &mut A, &mut B) + Sync,
    {
        assert_eq!(a.len(), b.len(), "parallel slice lengths must match");
        let len = a.len();
        if len < 2 || self.threads <= 1 {
            for (idx, (item_a, item_b)) in a.iter_mut().zip(b.iter_mut()).enumerate() {
                f(idx, item_a, item_b);
            }
            return;
        }

        // Non-blocking atomic claim: cannot poison on panic, falls back inline when contended.
        if self
            .dispatch_busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            for (idx, (item_a, item_b)) in a.iter_mut().zip(b.iter_mut()).enumerate() {
                f(idx, item_a, item_b);
            }
            return;
        }
        let _dispatch_guard = DispatchGuard(&self.dispatch_busy);

        let active_lanes = self.choose_active_lanes(len, byte_hint);
        let chunk_size = len.div_ceil(active_lanes).max(1);
        let first_len = chunk_size.min(len);
        let (head_a, mut tail_a) = a.split_at_mut(first_len);
        let (head_b, mut tail_b) = b.split_at_mut(first_len);
        if tail_a.is_empty() {
            for (idx, (item_a, item_b)) in head_a.iter_mut().zip(head_b.iter_mut()).enumerate() {
                f(idx, item_a, item_b);
            }
            return;
        }

        unsafe fn invoke_zip<A, B, F: Fn(usize, &mut A, &mut B) + Sync>(
            env: *const (),
            base_idx: usize,
            a_ptr: *mut u8,
            len: usize,
            b_ptr: *mut u8,
        ) {
            // SAFETY: caller ensures `env` points to live `F` and `(a_ptr, b_ptr)` point to
            // unique disjoint `[A; len]` and `[B; len]` slices until `WaitGuard` completes.
            let func = unsafe { &*env.cast::<F>() };
            // SAFETY: `a_ptr` came from `ca.as_mut_ptr()` of a `&mut [A]` chunk of exactly `len`
            // elements (see the task construction below), so it is non-null, aligned for `A`, and
            // valid for `len` reads/writes; the chunk is disjoint from every other lane's chunk
            // and from `slice_b`, so this `&mut` is unique until the caller's `WaitGuard` returns.
            let slice_a = unsafe { core::slice::from_raw_parts_mut(a_ptr.cast::<A>(), len) };
            // SAFETY: same argument as `slice_a`, for the `B` chunk (`b_ptr` from `cb.as_mut_ptr()`
            // of a `&mut [B]` chunk with exactly `len` elements, disjoint from all other chunks).
            let slice_b = unsafe { core::slice::from_raw_parts_mut(b_ptr.cast::<B>(), len) };
            for (offset, (item_a, item_b)) in slice_a.iter_mut().zip(slice_b.iter_mut()).enumerate()
            {
                func(base_idx + offset, item_a, item_b);
            }
        }

        let env_ptr = (&raw const f).cast::<()>();
        let mut worker_tasks = [Task::default(); MAX_HELPER_THREADS];
        let mut num_worker_tasks = 0usize;
        let mut base_idx = first_len;

        while !tail_a.is_empty() && num_worker_tasks < MAX_HELPER_THREADS {
            let take = chunk_size.min(tail_a.len());
            let (ca, next_a) = tail_a.split_at_mut(take);
            let (cb, next_b) = tail_b.split_at_mut(take);
            worker_tasks[num_worker_tasks] = Task {
                run: invoke_zip::<A, B, F>,
                env: env_ptr,
                base_idx,
                a_ptr: ca.as_mut_ptr().cast(),
                len: take,
                b_ptr: cb.as_mut_ptr().cast(),
            };
            num_worker_tasks += 1;
            base_idx += take;
            tail_a = next_a;
            tail_b = next_b;
        }
        debug_assert!(tail_a.is_empty() && tail_b.is_empty());

        let _marker: PhantomData<(&mut [A], &mut [B], &F)> = PhantomData;
        self.run_dispatched_tasks(&worker_tasks[..num_worker_tasks], || {
            for (offset, (item_a, item_b)) in head_a.iter_mut().zip(head_b.iter_mut()).enumerate() {
                f(offset, item_a, item_b);
            }
        });
    }

    fn run_dispatched_tasks(&self, tasks: &[Task], run_head: impl FnOnce()) {
        self.shared
            .done
            .remaining
            .store(tasks.len(), Ordering::Release);

        // Install WaitGuard BEFORE notifying workers so even a panic on chunk 0 waits for all
        // started workers to finish before unwinding.
        let mut wait_guard = WaitGuard {
            shared: self.shared,
            waited: false,
        };
        for (idx, task) in tasks.iter().enumerate() {
            let slot = &self.shared.workers[idx];
            // SAFETY: exclusive writer — previous batch completed (`done.remaining == 0`), so
            // worker `idx` will not read `slot.task` until `slot.generation` advances below.
            unsafe {
                *slot.task.get() = *task;
            }
            let next_gen = slot.generation.load(Ordering::Relaxed).wrapping_add(1);
            slot.generation.store(next_gen, Ordering::SeqCst);
            if slot.sleeping.load(Ordering::SeqCst) {
                let _guard = slot
                    .mu
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                drop(_guard);
                slot.cv.notify_one();
            }
        }

        run_head();

        wait_guard.waited = true;
        if let Some(payload) = self.shared.wait_until_done() {
            resume_unwind(payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn parallel_for_each_mut_updates_every_element_in_order() {
        let pool = CryptoPool::new(4).expect("pool creates helper threads");
        let mut items: Vec<usize> = (0..137).collect();
        pool.for_each_mut(&mut items, |idx, val| {
            *val = *val * 3 + idx;
        });
        for (idx, val) in items.iter().enumerate() {
            assert_eq!(*val, idx * 4);
        }
    }

    #[test]
    fn parallel_for_each_zip_mut_processes_all_items_concurrently() {
        let pool = CryptoPool::new(4).expect("pool creates helper threads");
        let mut a = vec![10u64; 64];
        let mut b = vec![20u64; 64];
        let visited = AtomicUsize::new(0);
        pool.for_each_zip_mut(&mut a, &mut b, |idx, x, y| {
            *x += idx as u64;
            *y += *x;
            visited.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(visited.load(Ordering::Relaxed), 64);
        for i in 0..64 {
            assert_eq!(a[i], 10 + i as u64);
            assert_eq!(b[i], 30 + i as u64);
        }
    }

    #[test]
    fn worker_panic_waits_for_all_lanes_and_propagates_cleanly() {
        let pool = CryptoPool::new(4).expect("pool creates helper threads");
        let completed = AtomicUsize::new(0);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let mut items = vec![0usize; 32];
            pool.for_each_mut(&mut items, |idx, val| {
                if idx == 18 {
                    panic!("simulated worker panic");
                }
                *val = idx + 1;
                completed.fetch_add(1, Ordering::Relaxed);
            });
        }));
        assert!(res.is_err(), "worker panic must propagate to dispatcher");

        // Subsequent dispatches on the same pool remain healthy and still run across multiple threads.
        let caller_tid = std::thread::current().id();
        let worker_hits = AtomicUsize::new(0);
        let mut ok_items = vec![0usize; 16];
        pool.for_each_mut(&mut ok_items, |idx, val| {
            *val = idx + 7;
            if std::thread::current().id() != caller_tid {
                worker_hits.fetch_add(1, Ordering::Relaxed);
            }
        });
        assert_eq!(ok_items[15], 22);
        assert!(
            worker_hits.load(Ordering::Relaxed) > 0,
            "pool must continue dispatching across worker threads after a panic"
        );
    }

    #[test]
    fn dispatcher_panic_still_waits_for_workers_before_unwinding() {
        let pool = CryptoPool::new(4).expect("pool creates helper threads");
        let finished_workers = AtomicUsize::new(0);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let mut items = vec![0usize; 96];
            pool.for_each_mut(&mut items, |idx, val| {
                if idx == 2 {
                    panic!("simulated chunk-0 panic");
                }
                if idx == 24 || idx == 48 || idx == 72 {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                *val = idx + 1;
                if idx >= 24 {
                    finished_workers.fetch_add(1, Ordering::Relaxed);
                }
            });
        }));
        assert!(res.is_err());
        // Worker chunks (indices 24..96 = 72 items across all 3 helpers) all completed before
        // WaitGuard allowed unwinding.
        assert_eq!(finished_workers.load(Ordering::Relaxed), 72);
    }

    #[test]
    fn spin_and_sleep_wake_transitions_never_lose_wakeup() {
        let pool = CryptoPool::new(4).expect("pool creates helper threads");
        for round in 0..80usize {
            // Mix adaptive lane sizes (<48, 48..96, >=96) and insert periodic pauses to force
            // workers through both the spin fast path and Condvar sleep/wake transitions.
            let len = match round % 4 {
                0 => 16,
                1 => 48,
                2 => 96,
                _ => 128,
            };
            if round % 17 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let mut items = vec![0usize; len];
            pool.for_each_mut(&mut items, |idx, val| {
                *val = round * 1000 + idx;
            });
            for (idx, &val) in items.iter().enumerate() {
                assert_eq!(val, round * 1000 + idx);
            }
        }
    }

    #[test]
    fn partial_worker_dispatch_only_wakes_needed_helpers() {
        let pool = CryptoPool::new(4).expect("pool creates helper threads");
        for len in [2usize, 3, 5] {
            let mut items = vec![0usize; len];
            pool.for_each_mut(&mut items, |idx, val| {
                *val = idx + 11;
            });
            for (idx, &val) in items.iter().enumerate() {
                assert_eq!(val, idx + 11);
            }
        }
    }

    #[test]
    fn should_parallelize_gates_tiny_ack_batches_and_promotes_sustained_medium_streams() {
        let pool = CryptoPool::new(4).expect("pool creates helper threads");
        // Wait briefly so worker 0 parks into `sleeping == true`.
        #[cfg(not(miri))]
        for _ in 0..50 {
            if pool.shared.workers[0].sleeping.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_micros(100));
        }

        // Below packet-count threshold always runs inline regardless of work size.
        assert!(!pool.should_parallelize(PARALLEL_AEAD_THRESHOLD - 1, 128 * 1024));
        // Tiny 64B ACK burst (`16 * (64 + 256) = 5,120 B`) stays inline on L1 cache.
        assert!(!pool.should_parallelize(16, 16 * (64 + AEAD_FIXED_OVERHEAD_BYTES)));
        // Large burst (`>= COLD_SINGLE_BURST_MIN_WORK`) dispatches immediately even when cold.
        assert!(pool.should_parallelize(32, COLD_SINGLE_BURST_MIN_WORK));

        #[cfg(not(miri))]
        if pool.shared.workers[0].sleeping.load(Ordering::Acquire) {
            let medium_work = STREAM_PARALLEL_MIN_WORK + 1024;
            // First isolated medium burst while cold stays inline (`0` futex wakeups).
            assert!(!pool.should_parallelize(16, medium_work));
            // Immediate second medium burst within `STREAM_STREAK_WINDOW_NS` promotes to parallel.
            assert!(pool.should_parallelize(16, medium_work));
        }
    }
}
