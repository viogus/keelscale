//! A dynamically-growable bitset built around a [`smallvec::SmallVec`] of [`Bitset`]s.

use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use crate::{Bitset, BitsetDyn, BitsetStatic, ConstBitset};

/// A dynamically-growable bitset of `WORDS * VEC_SIZE` 64-bit words.
///
/// Only allocates if a bit is set with an index greater than `64 * WORDS * VEC_SIZE`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynBitset<const WORDS: usize = 1, const VEC_SIZE: usize = 1> {
    offset: usize,
    inner: smallvec::SmallVec<[Bitset<WORDS>; VEC_SIZE]>,
}

impl<const WORDS: usize, const VEC_SIZE: usize> DynBitset<WORDS, VEC_SIZE> {
    const BITSET_WIDTH: usize = WORDS * 64;

    /// Number of allocated 64-bit words currently backing this bitset (counting actual spilled
    /// heap capacity so retained allocations cannot hide behind logical `len`, `[H-10]`).
    #[inline]
    pub fn allocated_words(&self) -> usize {
        let chunks = if self.inner.spilled() {
            self.inner.capacity()
        } else {
            self.inner.len()
        };
        chunks * WORDS
    }

    /// Shrink the backing storage to fit the actual set bits.
    ///
    /// This method may trigger a heap-to-inline copy or heap allocation resize.
    pub fn shrink_to_fit(&mut self) {
        self.inner.shrink_to_fit();
    }

    /// Clear all set bits.
    pub fn clear_all(&mut self) {
        self.offset = 0;
        self.inner.clear();
        if self.inner.spilled() {
            self.inner.shrink_to_fit();
        }
    }

    /// Zero all bits after and including the specified bit.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use ts_bitset::dynbitset::DynBitset;
    /// # use ts_bitset::{BitsetDyn, BitsetStatic};
    /// let mut bs = DynBitset::<1, 1>::empty().with_bits(&[1, 2, 3, 4]);
    ///
    /// bs.zero_from(4);
    /// assert!(!bs.test(4));
    /// assert!(bs.test(3));
    ///
    /// bs.zero_from(0);
    /// assert!(!bs.test(1));
    ///
    /// bs.set(65);
    /// bs.zero_from(0);
    /// assert!(bs.is_empty());
    /// ```
    pub fn zero_from(&mut self, bit_inclusive: usize) {
        let (chunk, idx) = Self::bitset_and_idx(bit_inclusive);
        if chunk < self.offset {
            self.clear_all();
            return;
        }
        let rel = chunk - self.offset;
        if rel >= self.inner.len() {
            return;
        }
        self.inner.truncate(rel + 1);
        let mask = Bitset::with_bits_upto(idx);
        self.inner[rel].intersect_inplace(&mask);
        self.normalize();
    }

    fn bitset_and_idx(bit: usize) -> (usize, usize) {
        let bitset = bit / Self::BITSET_WIDTH;
        let idx = bit % Self::BITSET_WIDTH;

        (bitset, idx)
    }

    fn normalize(&mut self) {
        while self.inner.last().is_some_and(|x| x.is_empty()) {
            self.inner.pop();
        }
        let lead = self.inner.iter().take_while(|x| x.is_empty()).count();
        if lead > 0 {
            self.inner.drain(..lead);
            self.offset += lead;
        }
        if self.inner.is_empty() {
            self.offset = 0;
        }
        if self.inner.spilled()
            && (self.inner.len() <= VEC_SIZE
                || self.inner.capacity() > self.inner.len().saturating_mul(2).max(VEC_SIZE * 2))
        {
            self.inner.shrink_to_fit();
        }
    }
}

impl<const WORDS: usize, const VEC_SIZE: usize> BitsetDyn for DynBitset<WORDS, VEC_SIZE> {
    fn n_bits(&self) -> Option<usize> {
        None
    }

    fn set(&mut self, bit: usize) {
        let (chunk, idx) = Self::bitset_and_idx(bit);
        if self.inner.is_empty() {
            self.offset = chunk;
            let mut bs = Bitset::default();
            bs.set(idx);
            self.inner.push(bs);
            return;
        }
        if chunk < self.offset {
            let prepend = self.offset - chunk;
            let mut next = smallvec::SmallVec::with_capacity(self.inner.len() + prepend);
            next.resize(prepend, Bitset::default());
            next.extend_from_slice(&self.inner);
            self.inner = next;
            self.offset = chunk;
            self.inner[0].set(idx);
            return;
        }
        let rel = chunk - self.offset;
        while self.inner.len() <= rel {
            self.inner.push(Default::default());
        }
        self.inner[rel].set(idx);
    }

    fn clear(&mut self, bit: usize) {
        let (chunk, idx) = Self::bitset_and_idx(bit);
        let Some(rel) = chunk.checked_sub(self.offset) else {
            return;
        };
        let Some(bitset) = self.inner.get_mut(rel) else {
            return;
        };
        bitset.clear(idx);
        self.normalize();
    }

    fn test(&self, bit: usize) -> bool {
        let (chunk, idx) = Self::bitset_and_idx(bit);
        let Some(rel) = chunk.checked_sub(self.offset) else {
            return false;
        };
        let Some(bitset) = self.inner.get(rel) else {
            return false;
        };
        bitset.test(idx)
    }

    fn first_set(&self) -> Option<usize> {
        for (i, bitset) in self.inner.iter().enumerate() {
            if let Some(s) = bitset.first_set() {
                return Some((self.offset + i) * Self::BITSET_WIDTH + s);
            }
        }

        None
    }

    fn next_set(&self, bit: usize) -> Option<usize> {
        let (start_chunk, start_idx) = Self::bitset_and_idx(bit);
        let start_rel = start_chunk.saturating_sub(self.offset);

        for i in start_rel..self.inner.len() {
            let bitset = &self.inner[i];
            let query = if self.offset + i == start_chunk {
                start_idx
            } else {
                0
            };

            if let Some(x) = bitset.next_set(query) {
                return Some(x + (self.offset + i) * Self::BITSET_WIDTH);
            }
        }

        None
    }

    fn last_set(&self) -> Option<usize> {
        self.inner.iter().enumerate().rev().find_map(|(i, x)| {
            x.last_set()
                .map(|x| x + (self.offset + i) * Self::BITSET_WIDTH)
        })
    }

    fn is_empty(&self) -> bool {
        self.inner.iter().all(|x| x.is_empty())
    }

    fn count_ones(&self) -> usize {
        self.inner.iter().map(|x| x.count_ones()).sum()
    }

    fn invert_inplace(&mut self) {
        self.inner.iter_mut().for_each(|x| x.invert_inplace());
        if self.offset > 0 {
            let mut next = smallvec::SmallVec::with_capacity(self.offset + self.inner.len());
            next.resize(self.offset, Bitset::FULL);
            next.extend_from_slice(&self.inner);
            self.inner = next;
            self.offset = 0;
        }
        self.normalize();
    }
}

impl<const WORDS: usize, const VEC_SIZE: usize> BitsetStatic for DynBitset<WORDS, VEC_SIZE> {
    fn empty() -> Self {
        Self {
            offset: 0,
            inner: smallvec::SmallVec::new_const(),
        }
    }

    fn with_bit(mut self, bit: usize) -> Self {
        self.set(bit);
        self
    }

    fn with_bits(mut self, bits: &[usize]) -> Self {
        for &bit in bits {
            self.set(bit);
        }

        self
    }

    fn without_bit(mut self, bit: usize) -> Self {
        self.clear(bit);
        self.normalize();

        self
    }

    fn without_bits(mut self, bits: &[usize]) -> Self {
        for &bit in bits {
            self.clear(bit);
        }

        self.normalize();

        self
    }

    fn intersection_top(&self, other: &Self) -> Option<usize> {
        let start = self.offset.max(other.offset);
        let end = (self.offset + self.inner.len()).min(other.offset + other.inner.len());
        if start >= end {
            return None;
        }
        for chunk in (start..end).rev() {
            let this = &self.inner[chunk - self.offset];
            let that = &other.inner[chunk - other.offset];
            if let Some(top) = this.intersection_top(that) {
                return Some(chunk * Self::BITSET_WIDTH + top);
            }
        }
        None
    }

    fn intersects(&self, other: &Self) -> bool {
        let start = self.offset.max(other.offset);
        let end = (self.offset + self.inner.len()).min(other.offset + other.inner.len());
        if start >= end {
            return false;
        }
        (start..end).any(|chunk| {
            self.inner[chunk - self.offset].intersects(&other.inner[chunk - other.offset])
        })
    }

    fn union_inplace(&mut self, other: &Self) {
        if other.inner.is_empty() {
            return;
        }
        if self.inner.is_empty() {
            *self = other.clone();
            return;
        }
        let new_off = self.offset.min(other.offset);
        let new_end = (self.offset + self.inner.len()).max(other.offset + other.inner.len());
        let new_len = new_end - new_off;
        if new_off == self.offset {
            if self.inner.len() < new_len {
                self.inner.resize(new_len, Bitset::default());
            }
            for (j, y) in other.inner.iter().enumerate() {
                let dst = other.offset + j - new_off;
                self.inner[dst].union_inplace(y);
            }
        } else {
            let mut next: smallvec::SmallVec<[Bitset<WORDS>; VEC_SIZE]> =
                smallvec::SmallVec::with_capacity(new_len);
            next.resize(new_len, Bitset::default());
            for (i, x) in self.inner.iter().enumerate() {
                next[self.offset + i - new_off] = *x;
            }
            for (j, y) in other.inner.iter().enumerate() {
                next[other.offset + j - new_off].union_inplace(y);
            }
            self.inner = next;
            self.offset = new_off;
        }
        self.normalize();
    }

    fn intersect_inplace(&mut self, other: &Self) {
        let start = self.offset.max(other.offset);
        let end = (self.offset + self.inner.len()).min(other.offset + other.inner.len());
        if start >= end {
            self.clear_all();
            return;
        }
        self.inner.truncate(end - self.offset);
        let drop_lead = start - self.offset;
        if drop_lead > 0 {
            self.inner.drain(..drop_lead);
            self.offset = start;
        }
        let other_start = start - other.offset;
        for (i, x) in self.inner.iter_mut().enumerate() {
            x.intersect_inplace(&other.inner[other_start + i]);
        }
        self.normalize();
    }

    fn bits(&self) -> impl Iterator<Item = usize> {
        let base_off = self.offset;
        self.inner
            .iter()
            .enumerate()
            .flat_map(move |(idx, bitset)| {
                bitset
                    .bits()
                    .map(move |x| x + (base_off + idx) * Self::BITSET_WIDTH)
            })
    }
}

impl<const WORDS: usize, const VEC_SIZE: usize> ConstBitset for DynBitset<WORDS, VEC_SIZE> {
    const EMPTY: Self = Self {
        offset: 0,
        inner: smallvec::SmallVec::new_const(),
    };

    const BITS: Option<usize> = None;
}

impl<const WORDS: usize, const VEC_SIZE: usize> FromIterator<usize> for DynBitset<WORDS, VEC_SIZE> {
    fn from_iter<T: IntoIterator<Item = usize>>(iter: T) -> Self {
        let mut out = DynBitset::EMPTY;

        for bit in iter {
            out.set(bit);
        }

        out.normalize();

        out
    }
}

impl<'a, const WORDS: usize, const VEC_SIZE: usize> FromIterator<&'a usize>
    for DynBitset<WORDS, VEC_SIZE>
{
    fn from_iter<T: IntoIterator<Item = &'a usize>>(iter: T) -> Self {
        Self::from_iter(iter.into_iter().copied())
    }
}

impl<const WORDS: usize, const VEC_SIZE: usize> BitAnd for DynBitset<WORDS, VEC_SIZE> {
    type Output = Self;

    fn bitand(mut self, rhs: Self) -> Self::Output {
        self.intersect_inplace(&rhs);
        self
    }
}

impl<const WORDS: usize, const VEC_SIZE: usize> BitOr for DynBitset<WORDS, VEC_SIZE> {
    type Output = Self;

    fn bitor(mut self, rhs: Self) -> Self::Output {
        self.union_inplace(&rhs);
        self
    }
}

impl<const WORDS: usize, const VEC_SIZE: usize> BitAndAssign for DynBitset<WORDS, VEC_SIZE> {
    fn bitand_assign(&mut self, rhs: Self) {
        self.intersect_inplace(&rhs);
    }
}

impl<const WORDS: usize, const VEC_SIZE: usize> BitOrAssign for DynBitset<WORDS, VEC_SIZE> {
    fn bitor_assign(&mut self, rhs: Self) {
        self.union_inplace(&rhs);
    }
}

#[cfg(test)]
mod test {
    use alloc::vec::Vec;

    use proptest::prelude::{RngExt, Strategy};

    use super::*;
    use crate::{Bitset, BitsetDyn, BitsetStatic, ConstBitset};

    type TestBitset = DynBitset<1, 4>;

    #[test]
    fn basic() {
        let mut bitset = TestBitset::EMPTY.with_bit(1);
        assert!(bitset.test(1));
        assert!(!bitset.test(2));
        assert!(!bitset.test(4096));

        bitset.set(4096);
        assert!(bitset.test(4096));
    }

    #[test]
    fn is_empty() {
        let bs = TestBitset::EMPTY;
        assert!(bs.is_empty());
        assert_eq!(0, bs.count_ones());

        for w in bs.inner.iter() {
            assert!(w.is_empty());
        }
    }

    #[test]
    fn first_last_set() {
        assert_eq!(None, TestBitset::EMPTY.first_set());
        assert_eq!(Some(0), TestBitset::EMPTY.with_bit(0).first_set());

        assert_eq!(None, TestBitset::EMPTY.last_set());
        assert_eq!(Some(0), TestBitset::EMPTY.with_bit(0).last_set());
    }

    #[test]
    fn first_set_multi_word_bitset() {
        let bs = DynBitset::<2, 2>::EMPTY.with_bit(130);
        assert_eq!(Some(130), bs.first_set());
    }

    #[test]
    fn debug_impl() {
        // Run tests with `cargo test -- --nocapture` to see this output
        std::println!("{:?}", TestBitset::EMPTY);
        std::println!(
            "{:?}",
            TestBitset::EMPTY
                .with_bit(0)
                .with_bit(8)
                .with_bit(64)
                .with_bit(63)
        );
    }

    #[test]
    fn next_set_64() {
        let bs = TestBitset::EMPTY.with_bit(64 as _);

        for j in 0..=64 {
            assert_eq!(Some(64), bs.next_set(j as usize), "next_set({j})");
        }
    }

    #[test]
    fn set_on_boundary() {
        let bs = TestBitset::EMPTY.with_bit(64);

        assert!(bs.test(64));
        assert_eq!(bs.offset, 1);
        assert_eq!(bs.inner.len(), 1);
        assert_eq!(bs.allocated_words(), 1);
    }

    #[test]
    fn intersection_top_multi_word() {
        let bs = TestBitset::EMPTY.with_bits(&[0, 64]);
        std::println!("{bs:?}");

        let intersection = bs.intersection_top(&bs);
        assert_eq!(Some(64), intersection);
    }

    proptest::prop_compose! {
        fn bitset()(bs: [u64; 4]) -> TestBitset {
            let mut out = TestBitset {
                offset: 0,
                inner: smallvec::smallvec![
                    Bitset::from([bs[0]]),
                    Bitset::from([bs[1]]),
                    Bitset::from([bs[2]]),
                    Bitset::from([bs[3]]),
                ]
            };

            out.normalize();

            out
        }
    }

    proptest::prop_compose! {
        fn bitvec()(elts: Vec<u8>) -> Vec<usize> {
            let mut elts: Vec<usize>  = elts.into_iter().map(Into::into).collect();

            elts.sort();
            elts.dedup();

            elts
        }
    }

    fn nonempty_bitvec() -> impl Strategy<Value = Vec<usize>> {
        bitvec().prop_perturb(|mut v, mut rng| {
            if v.is_empty() {
                v.push(rng.random::<u8>() as usize);
            }

            v
        })
    }

    proptest::proptest! {
        #[test]
        fn is_empty_size_exhaustive(bits in bitvec()) {
            let bs  = TestBitset::from_iter(&bits);
            proptest::prop_assert_eq!(bits.len(), bs.count_ones());

            if bits.is_empty() {
                proptest::prop_assert!(bs.is_empty());
            } else {
                proptest::prop_assert!(!bs.is_empty());
            }
        }

        #[test]
        fn set(i: u8) {
            let mut bs = TestBitset::EMPTY;
            bs.set(i as _);

            proptest::prop_assert_eq!(1, bs.count_ones());
            proptest::prop_assert!(!bs.is_empty());

            proptest::prop_assert_eq!(TestBitset::EMPTY.with_bit(i as _), bs);
        }

        #[test]
        fn first_last_set_multi(bits in nonempty_bitvec()) {
            let bs = TestBitset::from_iter(&bits);

            proptest::prop_assert!(!bs.is_empty());
            proptest::prop_assert_eq!(bits.len(), bs.count_ones());

            proptest::prop_assert_eq!(bits.first().copied(), bs.first_set());
            proptest::prop_assert_eq!(bits.last().copied(), bs.last_set());
        }

        #[test]
        fn bits(bits in bitvec()) {
            let bs = TestBitset::from_iter(&bits);

            proptest::prop_assert_eq!(bits.len(), bs.count_ones());
            proptest::prop_assert_eq!(bits, bs.bits().collect::<Vec<usize>>());
        }

        #[test]
        fn next_set_empty(i: u8) {
            proptest::prop_assert_eq!(None, TestBitset::EMPTY.next_set(i as _));
        }

        #[test]
        fn next_set_single(i: u8) {
            let bs = TestBitset::EMPTY.with_bit(i as _);

            for j in 0..=i {
                proptest::prop_assert_eq!(Some(i as usize), bs.next_set(j as usize));
            }

            let Some(upper) = i.checked_add(1) else {
                // i == 255, so can't check any further values
                return Ok(());
            };

            for j in upper..=255 {
                proptest::prop_assert_eq!(None, bs.next_set(j as usize));
            }
        }

        #[test]
        fn next_set_multi(bits in nonempty_bitvec()) {
            let bs = TestBitset::from_iter(&bits);

            for i in 0..=bits[0] {
                proptest::prop_assert_eq!(Some(bits[0]), bs.next_set(i));
            }

            for window in bits.windows(2) {
                let &[this, next] = window else {
                    unreachable!();
                };

                for i in (this + 1)..=next {
                    proptest::prop_assert_eq!(Some(next), bs.next_set(i));
                }
            }

            let Some(last) = bits.last().unwrap().checked_add(1) else {
                // last == 255
                return Ok(());
            };

            for i in last..=255 {
                proptest::prop_assert_eq!(None, bs.next_set(i));
            }
        }

        #[test]
        fn union(mut bits in bitvec(), other in bitvec()) {
            let union = TestBitset::from_iter(&bits) | TestBitset::from_iter(&other);

            bits.extend(other);
            bits.sort();
            bits.dedup();

            proptest::prop_assert_eq!(bits, union.bits().collect::<Vec<usize>>());
        }

        #[test]
        fn intersection(bits in bitvec(), other in bitvec()) {
            let bs1 = TestBitset::from_iter(&bits);
            let bs2 = TestBitset::from_iter(&other);

            let intersect = bs1.clone() & bs2.clone();

            let mut calced_intersect = std::collections::BTreeSet::from_iter(bits).intersection(&std::collections::BTreeSet::from_iter(other))
            .copied()
            .collect::<Vec<usize>>();
            calced_intersect.sort();

            let should_intersect = !calced_intersect.is_empty();
            let does_intersect = bs1.intersects(&bs2);
            proptest::prop_assert!(should_intersect == does_intersect);

            proptest::prop_assert_eq!(calced_intersect, intersect.bits().collect::<Vec<usize>>());
        }

        #[test]
        fn intersection_top(i: u8, mut bits in bitset(), mut other in bitset()) {
            for j in i..=255 {
                bits.clear(j as usize);
                other.clear(j as usize);
            }

            bits.set(i as _);
            other.set(i as _);

            proptest::prop_assert_eq!(Some(i as usize), bits.intersection_top(&other));
        }
    }

    #[test]
    fn h01_sparse_high_index_keeps_bounded_words() {
        let mut a = TestBitset::EMPTY;
        a.set(65_535);
        assert!(a.allocated_words() <= 4);
        assert_eq!(a.bits().collect::<Vec<_>>(), alloc::vec![65_535]);

        let mut b = TestBitset::EMPTY;
        b.set(65_534);
        let u = a.clone() | b.clone();
        assert!(u.allocated_words() <= 4);
        assert_eq!(u.bits().collect::<Vec<_>>(), alloc::vec![65_534, 65_535]);
        assert!((a.clone() & b.clone()).is_empty());
        assert_eq!((a.clone() & b).allocated_words(), 0);

        a.clear(65_535);
        assert!(a.is_empty());
        assert_eq!(a.allocated_words(), 0);
    }

    #[test]
    fn h10_allocated_words_tracks_spilled_capacity_and_normalizes() {
        let mut bs = TestBitset::EMPTY;
        for idx in (0..256).step_by(64) {
            bs.set(idx);
        }
        let words_before = bs.allocated_words();
        assert!(
            words_before >= 1,
            "spilled chunks must report allocated words"
        );
        for idx in (64..256).step_by(64) {
            bs.clear(idx);
        }
        assert!(
            bs.allocated_words() <= words_before,
            "normalize/clear must shrink excess capacity"
        );
        bs.clear_all();
        assert_eq!(bs.allocated_words(), 0);
    }
}
