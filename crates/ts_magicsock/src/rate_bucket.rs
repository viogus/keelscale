//! Lock-free 64-bit packed atomic token bucket (`RES-07`).
//!
//! Packs `(millitokens_u32 << 32) | tick_16ms_u32` into a single [`portable_atomic::AtomicU64`]
//! (`8 B` per slot, `8 KiB` per 1024-entry striped table vs `24–32 KiB` + coarse `Mutex`), giving a
//! ~2.17-year wraparound span at 16 ms resolution while clamping out-of-order cross-core clock
//! reads (`now_tick < last_tick`) to `delta_ticks = 0` so negative tick deltas never underflow and
//! refill an exhausted bucket.

use std::time::Instant;

use portable_atomic::{AtomicU64, Ordering};

/// Maximum backwards tick skew (`~4.66 hours` at 16 ms/tick) treated as an out-of-order cross-core
/// clock read (`delta = 0`), leaving up to `~2.17 years` of forward elapsed ticks unsigned.
const BACKWARD_SKEW_GUARD_TICKS: u32 = 1 << 20;

/// Lock-free 64-bit token bucket packing `(millitokens: u32) << 32 | (tick_16ms: u32)`.
#[derive(Debug)]
pub(crate) struct PackedTokenBucket {
    state: AtomicU64,
}

impl PackedTokenBucket {
    #[inline]
    pub(crate) fn tick_at(now: Instant, epoch: Instant) -> u32 {
        let elapsed_ms = now.saturating_duration_since(epoch).as_millis();
        (elapsed_ms >> 4) as u32
    }

    #[inline]
    const fn pack(mt: u32, tick: u32) -> u64 {
        ((mt as u64) << 32) | (tick as u64)
    }

    #[inline]
    const fn unpack(word: u64) -> (u32, u32) {
        ((word >> 32) as u32, word as u32)
    }

    /// Construct a bucket initialized to `initial_mt` millitokens at `now` relative to `epoch`.
    #[inline]
    pub(crate) fn new(initial_mt: u32, now: Instant, epoch: Instant) -> Self {
        Self {
            state: AtomicU64::new(Self::pack(initial_mt, Self::tick_at(now, epoch))),
        }
    }

    /// Allocate a boxed 1024-slot striped array initialized to `initial_mt` at `now`.
    pub(crate) fn new_boxed_1024(initial_mt: u32, now: Instant, epoch: Instant) -> Box<[Self; 1024]> {
        let init_word = Self::pack(initial_mt, Self::tick_at(now, epoch));
        let vec: Vec<Self> = (0..1024)
            .map(|_| Self {
                state: AtomicU64::new(init_word),
            })
            .collect();
        match vec.into_boxed_slice().try_into() {
            Ok(arr) => arr,
            Err(_) => unreachable!("1024 elements always convert into Box<[Self; 1024]>"),
        }
    }

    /// Read the currently stored millitokens without refilling (for diagnostics and unit tests).
    #[inline]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn millitokens(&self) -> u64 {
        u64::from(Self::unpack(self.state.load(Ordering::Relaxed)).0)
    }

    #[cfg(test)]
    pub(crate) fn set_millitokens_at(&self, mt: u32, now: Instant, epoch: Instant) {
        self.state
            .store(Self::pack(mt, Self::tick_at(now, epoch)), Ordering::Relaxed);
    }

    #[inline]
    fn compute_refilled(
        cur_mt: u32,
        last_tick: u32,
        now_tick: u32,
        burst_mt: u32,
        refill_per_sec: u32,
    ) -> (u32, u32) {
        let clamped_cur = cur_mt.min(burst_mt);
        let raw_diff = now_tick.wrapping_sub(last_tick);
        if raw_diff == 0 || raw_diff > u32::MAX - BACKWARD_SKEW_GUARD_TICKS {
            // Same tick or out-of-order cross-core timestamp (`now_tick < last_tick`):
            // clamp delta to 0 and preserve `last_tick` so it never moves backwards.
            return (clamped_cur, last_tick);
        }
        let added_mt = u64::from(raw_diff)
            .saturating_mul(16)
            .saturating_mul(u64::from(refill_per_sec));
        let eff_mt = u64::from(clamped_cur)
            .saturating_add(added_mt)
            .min(u64::from(burst_mt)) as u32;
        (eff_mt, now_tick)
    }

    /// Read-only check whether at least `min_mt` millitokens are available at `now`.
    #[inline]
    pub(crate) fn has_at(
        &self,
        now: Instant,
        epoch: Instant,
        burst_mt: u32,
        refill_per_sec: u32,
        min_mt: u32,
    ) -> bool {
        let now_tick = Self::tick_at(now, epoch);
        let (cur_mt, last_tick) = Self::unpack(self.state.load(Ordering::Relaxed));
        let (eff_mt, _) =
            Self::compute_refilled(cur_mt, last_tick, now_tick, burst_mt, refill_per_sec);
        eff_mt >= min_mt
    }

    /// Atomically refill at `now` and debit `cost_mt` if `eff_mt >= reserve_mt + cost_mt`.
    #[inline]
    pub(crate) fn try_take(
        &self,
        now: Instant,
        epoch: Instant,
        burst_mt: u32,
        refill_per_sec: u32,
        cost_mt: u32,
        reserve_mt: u32,
    ) -> bool {
        let now_tick = Self::tick_at(now, epoch);
        let needed = u64::from(reserve_mt).saturating_add(u64::from(cost_mt));
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let (cur_mt, last_tick) = Self::unpack(cur);
            let (eff_mt, next_tick) =
                Self::compute_refilled(cur_mt, last_tick, now_tick, burst_mt, refill_per_sec);
            if u64::from(eff_mt) < needed {
                // Persist any positive refill so subsequent reads don't lose accrued ticks,
                // unless nothing changed (zero cache-line write under flood).
                let next_word = Self::pack(eff_mt, next_tick);
                if next_word != cur {
                    let _ = self.state.compare_exchange_weak(
                        cur,
                        next_word,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                return false;
            }
            let next_mt = eff_mt - cost_mt;
            let next_word = Self::pack(next_mt, next_tick);
            match self.state.compare_exchange_weak(
                cur,
                next_word,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Refund `amount_mt` millitokens (clamped to `burst_mt`), preserving the current tick.
    #[inline]
    pub(crate) fn refund(&self, amount_mt: u32, burst_mt: u32) {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let (cur_mt, tick) = Self::unpack(cur);
            let next_mt = cur_mt.saturating_add(amount_mt).min(burst_mt);
            if next_mt == cur_mt {
                return;
            }
            match self.state.compare_exchange_weak(
                cur,
                Self::pack(next_mt, tick),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::time::Instant;

    use super::*;

    #[test]
    fn packed_token_bucket_negative_clock_race_and_long_uptime() {
        let epoch = Instant::now();
        let bucket = PackedTokenBucket::new(16_000, epoch, epoch);

        // Drain all 16 tokens (16_000 millitokens) at t = +320 ms (tick = 20).
        let t_later = epoch + Duration::from_millis(320);
        for _ in 0..16 {
            assert!(bucket.try_take(t_later, epoch, 16_000, 8, 1_000, 0));
        }
        assert!(!bucket.try_take(t_later, epoch, 16_000, 8, 1_000, 0));
        assert_eq!(bucket.millitokens(), 0);

        // Review Focus #3: Thread B arrives slightly out-of-order with `now_tick = 19 < last_tick = 20`.
        // Signed negative tick difference MUST clamp to `delta = 0`, NEVER wrap around to `u32::MAX`
        // and refill an exhausted attacker bucket!
        let t_earlier = epoch + Duration::from_millis(304);
        assert!(
            !bucket.try_take(t_earlier, epoch, 16_000, 8, 1_000, 0),
            "out-of-order earlier timestamp must not underflow and refill exhausted bucket"
        );
        assert_eq!(bucket.millitokens(), 0);

        // Advancing > 60 days (exceeding 32-bit 1 ms wraparound of 49.7 days) must cleanly refill
        // to `burst_mt` under 16 ms tick packing (~2.17-year span).
        let t_65_days = epoch + Duration::from_secs(65 * 86_400);
        assert!(bucket.try_take(t_65_days, epoch, 16_000, 8, 1_000, 0));
        assert_eq!(bucket.millitokens(), 15_000);
    }

    #[test]
    fn compute_refilled_advances_tick_to_now_tick_for_partial_and_full_refills() {
        // Partial refill across wraparound boundary (`u32::MAX - 2 -> 3`, `raw_diff = 6` ticks):
        // `added_mt = 6 * 16 * 10 = 960`, `eff_mt = 1_960 < burst_mt (16_000)`, `next_tick == 3`.
        let (eff_partial, tick_partial) =
            PackedTokenBucket::compute_refilled(1_000, u32::MAX - 2, 3, 16_000, 10);
        assert_eq!(eff_partial, 1_960);
        assert_eq!(tick_partial, 3);

        // Full saturation refill (`eff_mt == burst_mt`, `next_tick == now_tick`).
        let (eff_full, tick_full) =
            PackedTokenBucket::compute_refilled(1_000, 10, 5_000, 16_000, 10);
        assert_eq!(eff_full, 16_000);
        assert_eq!(tick_full, 5_000);
    }
}
