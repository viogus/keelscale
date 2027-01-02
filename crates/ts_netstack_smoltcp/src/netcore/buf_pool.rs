//! Safe-Rust (`#[forbid(unsafe_code)]`) sharded slab pool for transient netstack `Bytes` buffers.
//!
//! Uses `KIND_ARC`-backed [`BytesMut`] slots paired with [`BytesMut::try_reclaim`] (`bytes 1.6+`)
//! so `split().freeze()` and external `Bytes` drops perform **zero heap allocations** in steady
//! state without custom `Box`ed owners or `unsafe` code.
#![forbid(unsafe_code)]

use bytes::{Bytes, BytesMut};

#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolTier {
    Small,
    Mtu,
    Bulk,
}

impl PoolTier {
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    #[inline]
    pub(crate) const fn for_len(len: usize) -> Option<Self> {
        if len <= 320 {
            Some(Self::Small)
        } else if len <= 2048 {
            Some(Self::Mtu)
        } else if len <= 65_536 {
            Some(Self::Bulk)
        } else {
            None
        }
    }

    #[cfg(feature = "std")]
    #[inline]
    const fn capacity(self) -> usize {
        match self {
            Self::Small => 320,
            Self::Mtu => 2048,
            Self::Bulk => 65_536,
        }
    }

    #[cfg(feature = "std")]
    #[inline]
    const fn max_slots_per_shard(self) -> usize {
        match self {
            Self::Small => 32,
            Self::Mtu => 32,
            Self::Bulk => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PoolTag {
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    pub(crate) tier: PoolTier,
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    pub(crate) shard: u8,
}

#[cfg(feature = "std")]
mod std_pool {
    use alloc::collections::VecDeque;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};

    use bytes::{Bytes, BytesMut};

    use super::{PoolTag, PoolTier};

    const SHARDS: usize = 8;
    const MAX_PROBES: usize = 6;

    #[derive(Default)]
    struct ShardRings {
        small: VecDeque<BytesMut>,
        mtu: VecDeque<BytesMut>,
        bulk: VecDeque<BytesMut>,
        last_used: Option<std::time::Instant>,
    }

    impl ShardRings {
        #[inline]
        fn ring_mut(&mut self, tier: PoolTier) -> &mut VecDeque<BytesMut> {
            match tier {
                PoolTier::Small => &mut self.small,
                PoolTier::Mtu => &mut self.mtu,
                PoolTier::Bulk => &mut self.bulk,
            }
        }
    }

    #[repr(align(64))]
    struct CacheAlignedShard(Mutex<ShardRings>);

    struct GlobalBufPool {
        cursor: AtomicUsize,
        shards: [CacheAlignedShard; SHARDS],
    }

    static POOL: OnceLock<GlobalBufPool> = OnceLock::new();

    #[inline]
    fn pool() -> &'static GlobalBufPool {
        POOL.get_or_init(|| GlobalBufPool {
            cursor: AtomicUsize::new(0),
            shards: core::array::from_fn(|_| CacheAlignedShard(Mutex::new(ShardRings::default()))),
        })
    }

    #[inline]
    pub(super) fn acquire_bytes_mut(min_cap: usize) -> (BytesMut, Option<PoolTag>) {
        let Some(tier) = PoolTier::for_len(min_cap) else {
            return (BytesMut::with_capacity(min_cap), None);
        };
        let tier_cap = tier.capacity();
        let max_slots = tier.max_slots_per_shard();
        let p = pool();
        let shard_idx = p.cursor.fetch_add(1, Ordering::Relaxed) & (SHARDS - 1);
        let shard_candidates = if tier == PoolTier::Bulk {
            [shard_idx, (shard_idx + 1) & (SHARDS - 1)]
        } else {
            [shard_idx, shard_idx]
        };
        for (attempt, &candidate_idx) in shard_candidates.iter().enumerate() {
            if attempt > 0 && candidate_idx == shard_idx {
                break;
            }
            let tag = Some(PoolTag {
                tier,
                shard: candidate_idx as u8,
            });
            let mut guard = p.shards[candidate_idx]
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let ring = guard.ring_mut(tier);
            let probes = ring.len().min(MAX_PROBES);
            for _ in 0..probes {
                let Some(mut cand) = ring.pop_front() else {
                    break;
                };
                if cand.try_reclaim(tier_cap) {
                    guard.last_used = Some(std::time::Instant::now());
                    cand.clear();
                    return (cand, tag);
                }
                if ring.len() < max_slots {
                    ring.push_back(cand);
                }
            }
        }

        let tag = Some(PoolTag {
            tier,
            shard: shard_idx as u8,
        });
        let mut fresh = BytesMut::with_capacity(tier_cap);
        // Promote once to `KIND_ARC` so subsequent `split().freeze()` calls allocate zero boxes.
        drop(fresh.split_to(0));
        (fresh, tag)
    }

    #[inline]
    pub(super) fn freeze_and_recycle(mut slab: BytesMut, tag: Option<PoolTag>) -> Bytes {
        if slab.is_empty() {
            if let Some(tag) = tag {
                return_handle(slab, tag);
            }
            return Bytes::new();
        }
        let Some(tag) = tag else {
            return slab.freeze();
        };
        let out = slab.split().freeze();
        return_handle(slab, tag);
        out
    }

    #[inline]
    pub(super) fn release_bytes_mut(mut slab: BytesMut, tag: Option<PoolTag>) {
        slab.clear();
        if let Some(tag) = tag {
            return_handle(slab, tag);
        }
    }

    #[inline]
    fn return_handle(slab: BytesMut, tag: PoolTag) {
        let max_slots = tag.tier.max_slots_per_shard();
        let p = pool();
        let idx = usize::from(tag.shard) & (SHARDS - 1);
        let mut guard = p.shards[idx]
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ring = guard.ring_mut(tag.tier);
        if ring.len() < max_slots {
            ring.push_back(slab);
            guard.last_used = Some(std::time::Instant::now());
        }
    }

    /// Release all cached slabs from shards that have been idle for at least `idle_ttl` as of
    /// `now`, dropping the freed [`BytesMut`] buffers strictly outside each shard's lock.
    ///
    /// Returns `(reclaimed_slabs, earliest_remaining)` where `earliest_remaining` is `Some(rem)`
    /// (clamped to `>= 1 ms`) if any non-empty shard remains with `< idle_ttl` elapsed, or `None`
    /// when all shards are empty.
    pub(super) fn maybe_trim_idle_at(
        now: std::time::Instant,
        idle_ttl: core::time::Duration,
    ) -> (usize, Option<core::time::Duration>) {
        let Some(p) = POOL.get() else {
            return (0, None);
        };
        let min_rem = core::time::Duration::from_millis(1);
        let mut reclaimed = 0usize;
        let mut earliest_remaining: Option<core::time::Duration> = None;
        for shard in &p.shards {
            let drained = {
                let mut guard = shard
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let has_slabs =
                    !guard.small.is_empty() || !guard.mtu.is_empty() || !guard.bulk.is_empty();
                if !has_slabs {
                    guard.last_used = None;
                    None
                } else {
                    let elapsed = guard
                        .last_used
                        .map_or(idle_ttl, |ts| now.saturating_duration_since(ts));
                    if elapsed >= idle_ttl {
                        let small = core::mem::take(&mut guard.small);
                        let mtu = core::mem::take(&mut guard.mtu);
                        let bulk = core::mem::take(&mut guard.bulk);
                        guard.last_used = None;
                        Some((small, mtu, bulk))
                    } else {
                        let rem = idle_ttl.saturating_sub(elapsed).max(min_rem);
                        earliest_remaining = Some(earliest_remaining.map_or(rem, |cur| cur.min(rem)));
                        None
                    }
                }
            };
            if let Some((small, mtu, bulk)) = drained {
                reclaimed += small.len() + mtu.len() + bulk.len();
                drop(small);
                drop(mtu);
                drop(bulk);
            }
        }
        (reclaimed, earliest_remaining)
    }

    pub(super) fn trim_idle_at(now: std::time::Instant, idle_ttl: core::time::Duration) -> usize {
        maybe_trim_idle_at(now, idle_ttl).0
    }

    pub(super) fn trim_idle(idle_ttl: core::time::Duration) -> usize {
        trim_idle_at(std::time::Instant::now(), idle_ttl)
    }

    pub(super) fn maybe_trim_idle(idle_ttl: core::time::Duration) -> Option<core::time::Duration> {
        maybe_trim_idle_at(std::time::Instant::now(), idle_ttl).1
    }

    #[cfg(test)]
    pub(super) fn reclaimable_in_tier(tier: PoolTier) -> usize {
        let p = pool();
        let tier_cap = tier.capacity();
        let mut count = 0usize;
        for shard in &p.shards {
            let mut guard = shard
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for slot in guard.ring_mut(tier).iter_mut() {
                if slot.try_reclaim(tier_cap) {
                    count += 1;
                }
            }
        }
        count
    }
}

/// Reclaim cached 320 B / 2 KiB / 64 KiB slabs from pool shards that have been idle for at least
/// `idle_ttl`, releasing their memory back to the OS. Returns the total number of slabs reclaimed.
pub fn trim_idle(idle_ttl: core::time::Duration) -> usize {
    #[cfg(feature = "std")]
    {
        std_pool::trim_idle(idle_ttl)
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = idle_ttl;
        0
    }
}

/// Reclaim cached slabs from pool shards idle for at least `idle_ttl`.
///
/// Returns `Some(earliest_remaining)` (clamped to `>= 1 ms`) if any non-empty shard remains with
/// `< idle_ttl` elapsed, or `None` once all shards are empty.
pub fn maybe_trim_idle(idle_ttl: core::time::Duration) -> Option<core::time::Duration> {
    #[cfg(feature = "std")]
    {
        std_pool::maybe_trim_idle(idle_ttl)
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = idle_ttl;
        None
    }
}

/// Copy `src` into a pooled [`Bytes`] buffer (zero heap allocations on steady-state pool hits).
#[inline]
pub fn copy_to_pooled_bytes(src: &[u8]) -> Bytes {
    if src.is_empty() {
        return Bytes::new();
    }
    #[cfg(feature = "std")]
    {
        let (mut slab, tag) = std_pool::acquire_bytes_mut(src.len());
        slab.extend_from_slice(src);
        std_pool::freeze_and_recycle(slab, tag)
    }
    #[cfg(not(feature = "std"))]
    {
        Bytes::copy_from_slice(src)
    }
}

/// Acquire a writable [`BytesMut`] with at least `min_cap` bytes of spare capacity, paired with an
/// optional [`PoolTag`] to pass to [`freeze_pooled_bytes_mut`].
#[inline]
pub(crate) fn acquire_pooled_bytes_mut(min_cap: usize) -> (BytesMut, Option<PoolTag>) {
    #[cfg(feature = "std")]
    {
        std_pool::acquire_bytes_mut(min_cap)
    }
    #[cfg(not(feature = "std"))]
    {
        (BytesMut::with_capacity(min_cap), None)
    }
}

/// Freeze `slab` into [`Bytes`] and return its handle to the originating pool shard.
#[inline]
pub(crate) fn freeze_pooled_bytes_mut(slab: BytesMut, tag: Option<PoolTag>) -> Bytes {
    #[cfg(feature = "std")]
    {
        std_pool::freeze_and_recycle(slab, tag)
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = tag;
        slab.freeze()
    }
}

/// RAII mutable scratch buffer leased on demand from the sharded slab pool (`320 B` / `2 KiB` /
/// `64 KiB` tiers) and automatically cleared and returned to its originating shard on [`Drop`].
pub struct PooledScratchBuf {
    buf: BytesMut,
    tag: Option<PoolTag>,
}

impl PooledScratchBuf {
    /// Lease a zero-initialized scratch buffer of exact length `len`.
    #[inline]
    pub fn acquire(len: usize) -> Self {
        let (mut buf, tag) = acquire_pooled_bytes_mut(len);
        buf.resize(len, 0);
        Self { buf, tag }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for PooledScratchBuf {
    fn drop(&mut self) {
        let slab = core::mem::take(&mut self.buf);
        #[cfg(feature = "std")]
        {
            std_pool::release_bytes_mut(slab, self.tag.take());
        }
        #[cfg(not(feature = "std"))]
        {
            drop((slab, self.tag.take()));
        }
    }
}

#[cfg(all(test, feature = "std"))]
pub(crate) fn total_pooled_in_tier(tier: PoolTier) -> usize {
    std_pool::reclaimable_in_tier(tier)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// Serialize tests that inspect the process-global `POOL` so concurrent tests cannot
    /// observe each other's trims or allocations.
    static TEST_POOL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn split_to_and_clone_keep_backing_slab_intact_until_last_drop() {
        let _guard = TEST_POOL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pattern = [0u8; 1024];
        for (i, byte) in pattern.iter_mut().enumerate() {
            *byte = (i * 37 % 251) as u8;
        }

        let mut b = copy_to_pooled_bytes(&pattern);
        let head = b.split_to(300);
        let tail2 = b.clone();
        assert_eq!(&head[..], &pattern[..300]);
        drop(head);
        drop(b);

        // Overwrite fresh slabs across all shards while `tail2` still holds a slice of the
        // original slab: `tail2` must not have been reclaimed or overwritten prematurely.
        let mut churn = Vec::with_capacity(64);
        for _ in 0..64 {
            churn.push(copy_to_pooled_bytes(&[0xFFu8; 1024]));
        }
        assert_eq!(&tail2[..], &pattern[300..]);
        drop(churn);

        drop(tail2);
        let after = total_pooled_in_tier(PoolTier::Mtu);
        assert!(
            after > 0,
            "dropping last Bytes slice must make Mtu slabs reclaimable in pool (after={after})"
        );
    }

    #[test]
    fn oversized_payload_above_64k_bypasses_pool_without_retaining_slab() {
        let _guard = TEST_POOL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let big = alloc::vec![0xA5u8; 70_000];
        let before = total_pooled_in_tier(PoolTier::Bulk);
        let b = copy_to_pooled_bytes(&big);
        assert_eq!(b.len(), 70_000);
        assert_eq!(b[0], 0xA5);
        assert_eq!(b[69_999], 0xA5);
        drop(b);
        let after = total_pooled_in_tier(PoolTier::Bulk);
        assert_eq!(
            after, before,
            "oversized > 64 KiB buffer must bypass Bulk pool without retaining oversized slab"
        );
    }

    #[cfg(not(miri))]
    #[test]
    fn docs_match_buf_pool_shard_and_tier_constants() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let changelog = std::fs::read_to_string(root.join("CHANGELOG.md")).expect("CHANGELOG.md");
        let arch =
            std::fs::read_to_string(root.join("docs/ARCHITECTURE.md")).expect("ARCHITECTURE.md");
        assert_eq!(PoolTier::Small.capacity(), 320);
        assert_eq!(PoolTier::Mtu.capacity(), 2048);
        assert_eq!(PoolTier::Bulk.capacity(), 65_536);
        assert!(
            changelog.contains("8-way sharded 3-tier (`320 B` / `2,048 B` / `65,536 B`)"),
            "CHANGELOG.md must match buf_pool SHARDS=8 and 320/2048/65536 tiers"
        );
        assert!(
            arch.contains("8-way sharded `320 B` / `2,048 B` / `65,536 B`"),
            "docs/ARCHITECTURE.md must match buf_pool SHARDS=8 and 320/2048/65536 tiers"
        );
    }

    #[test]
    fn global_buf_pool_trim_idle_reclaims_expired_slabs() {
        let _guard = TEST_POOL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Populate all three tiers (Small <= 320 B, Mtu <= 2 KiB, Bulk <= 64 KiB) across shards.
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(copy_to_pooled_bytes(&[0x11u8; 128]));
            held.push(copy_to_pooled_bytes(&[0x22u8; 1024]));
            held.push(copy_to_pooled_bytes(&[0x33u8; 32_768]));
        }
        drop(held);

        assert!(
            total_pooled_in_tier(PoolTier::Small) > 0
                && total_pooled_in_tier(PoolTier::Mtu) > 0
                && total_pooled_in_tier(PoolTier::Bulk) > 0,
            "all tiers should hold pooled slabs before trim"
        );

        // A long TTL must not reclaim freshly used shards.
        let early = trim_idle(core::time::Duration::from_secs(60));
        assert_eq!(early, 0, "fresh shards must not be trimmed before idle_ttl");

        // Advancing past idle_ttl must reclaim all expired slabs across all three tiers.
        let reclaimed = std_pool::trim_idle_at(
            std::time::Instant::now() + core::time::Duration::from_secs(31),
            core::time::Duration::from_secs(30),
        );
        assert!(
            reclaimed >= 48,
            "expected all 48 slabs across Small/Mtu/Bulk tiers to be reclaimed, got {reclaimed}"
        );

        // Fresh allocations across all tiers must succeed cleanly after trimming, and the public
        // `trim_idle` entry point must reclaim them once idle_ttl elapses.
        let small = copy_to_pooled_bytes(&[0xAAu8; 64]);
        let mtu = copy_to_pooled_bytes(&[0xBBu8; 1500]);
        let bulk = copy_to_pooled_bytes(&[0xCCu8; 16_384]);
        assert_eq!(&small[..], &[0xAAu8; 64]);
        assert_eq!(&mtu[..], &[0xBBu8; 1500]);
        assert_eq!(&bulk[..], &[0xCCu8; 16_384]);
        drop((small, mtu, bulk));
        assert!(
            trim_idle(core::time::Duration::ZERO) >= 3,
            "public trim_idle must reclaim freshly returned slabs at idle_ttl = 0"
        );
        assert_eq!(
            maybe_trim_idle(core::time::Duration::from_secs(30)),
            None,
            "maybe_trim_idle must return None once all shards are empty"
        );

        // Freshly used shard returns Some(remaining) clamped to [1 ms, idle_ttl] and returns None
        // once trimmed.
        let pkt = copy_to_pooled_bytes(&[0xDDu8; 256]);
        drop(pkt);
        let ttl = core::time::Duration::from_secs(30);
        let rem = maybe_trim_idle(ttl)
            .expect("maybe_trim_idle must return Some(remaining) for recently-used shard");
        assert!(
            rem >= core::time::Duration::from_millis(1) && rem <= ttl,
            "remaining {rem:?} must be within [1 ms, {ttl:?}]"
        );
        let (reclaimed_after, next_after) =
            std_pool::maybe_trim_idle_at(std::time::Instant::now() + ttl, ttl);
        assert!(reclaimed_after >= 1);
        assert_eq!(next_after, None);
    }
}
