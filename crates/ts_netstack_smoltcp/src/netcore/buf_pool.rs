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
        }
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

#[cfg(all(test, feature = "std"))]
pub(crate) fn total_pooled_in_tier(tier: PoolTier) -> usize {
    std_pool::reclaimable_in_tier(tier)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn split_to_and_clone_keep_backing_slab_intact_until_last_drop() {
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
}
