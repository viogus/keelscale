//! Fixed-capacity (`32`-slot) zero-delay-in-order, `<= 12 ms` bounded-hold jitter reorder buffer.
//!
//! - In-order packets (`seq == next_expected`) bypass the ring buffer immediately (`0 ms` delay).
//! - Out-of-order packets wait at most [`MAX_REORDER_HOLD`] (`12 ms`) before flushing in sequence
//!   order so a permanently lost packet never causes head-of-line deadlock.
//! - Uses wraparound-safe `u32::wrapping_sub` sequence comparison and a single pre-allocated ring
//!   buffer (zero steady-state heap allocations).

use core::time::Duration;
use std::time::Instant;

use crate::fec::MAX_FEC_SHARD_LEN;

/// Fixed slot count of [`JitterReorderBuffer`] (power of two for bitmask indexing).
pub const REORDER_CAPACITY: usize = 32;
const REORDER_MASK: usize = REORDER_CAPACITY - 1;

/// Maximum time an out-of-order packet may be held waiting for a missing predecessor (`12 ms`).
pub const MAX_REORDER_HOLD: Duration = Duration::from_millis(12);

/// Maximum forward sequence jump accepted on a single packet without two-packet confirmation.
/// Larger jumps require a second consecutive/nearby packet before advancing `next_expected`,
/// preventing a single replayed or spoofed far-future sequence number from blackholing the stream.
const REORDER_MAX_SINGLE_JUMP: usize = 256;

#[derive(Clone)]
struct ReorderSlot {
    occupied: bool,
    seq: u32,
    arrived_at: Option<Instant>,
    len: usize,
    data: [u8; MAX_FEC_SHARD_LEN],
}

impl ReorderSlot {
    fn empty() -> Self {
        Self {
            occupied: false,
            seq: 0,
            arrived_at: None,
            len: 0,
            data: [0u8; MAX_FEC_SHARD_LEN],
        }
    }
}

/// Fixed-capacity `32`-slot jitter reorder buffer with `0 ms` in-order fast path and `<= 12 ms`
/// bounded out-of-order hold.
pub struct JitterReorderBuffer {
    slots: Box<[ReorderSlot]>,
    initialized: bool,
    next_expected: u32,
    buffered: usize,
    pending_resync_seq: Option<u32>,
}

impl Default for JitterReorderBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl JitterReorderBuffer {
    /// Allocate a pre-sized `32`-slot reorder ring (zero steady-state heap allocations).
    pub fn new() -> Self {
        Self {
            slots: vec![ReorderSlot::empty(); REORDER_CAPACITY].into_boxed_slice(),
            initialized: false,
            next_expected: 0,
            buffered: 0,
            pending_resync_seq: None,
        }
    }

    /// Push a packet with sequence number `seq` arriving at `now`.
    ///
    /// - If `seq == next_expected` (or this is the first packet), invokes `emit` immediately with
    ///   `0 ms` delay and drains any now-contiguous buffered successors.
    /// - If `seq` is ahead within the 32-slot window, buffers it until predecessors arrive or
    ///   [`Self::flush_expired`] fires after `<= 12 ms`.
    /// - If `seq` is already past (duplicate/late), drops it safely.
    pub fn push<F>(&mut self, seq: u32, payload: &[u8], now: Instant, mut emit: F)
    where
        F: FnMut(u32, &[u8]),
    {
        if !self.initialized {
            self.initialized = true;
            self.next_expected = seq.wrapping_add(1);
            emit(seq, payload);
            return;
        }

        let dist = seq.wrapping_sub(self.next_expected) as i32;
        if dist < 0 {
            // Already delivered or flushed; drop duplicate/stale packet.
            return;
        }

        if dist == 0 {
            // Zero-delay in-order fast path: bypass ring buffer completely.
            self.pending_resync_seq = None;
            emit(seq, payload);
            self.next_expected = self.next_expected.wrapping_add(1);
            self.drain_contiguous(&mut emit);
            return;
        }

        let ahead = dist as usize;
        if ahead > REORDER_MAX_SINGLE_JUMP {
            // Far-future jump: require a second consecutive/nearby packet before advancing
            // `next_expected` so a single replayed packet cannot blackhole the active stream.
            if let Some(prev_cand) = self.pending_resync_seq {
                let cand_dist = seq.wrapping_sub(prev_cand) as i32;
                if cand_dist > 0 && (cand_dist as usize) <= REORDER_CAPACITY {
                    self.pending_resync_seq = None;
                    self.flush_all(&mut emit);
                    emit(seq, payload);
                    self.next_expected = seq.wrapping_add(1);
                    return;
                }
            }
            self.pending_resync_seq = Some(seq);
            return;
        }
        if ahead >= REORDER_CAPACITY || payload.len() > MAX_FEC_SHARD_LEN {
            // Moderate gap (<= REORDER_MAX_SINGLE_JUMP) or oversized payload: flush buffered
            // packets in sequence order so we never drop valid data or overflow the ring, then
            // emit `seq` directly.
            self.pending_resync_seq = None;
            self.flush_all(&mut emit);
            emit(seq, payload);
            self.next_expected = seq.wrapping_add(1);
            return;
        }

        self.pending_resync_seq = None;

        let idx = (seq as usize) & REORDER_MASK;
        let slot = &mut self.slots[idx];
        if slot.occupied && slot.seq == seq {
            // Duplicate future packet already buffered.
            return;
        }
        if !slot.occupied {
            self.buffered += 1;
        }
        slot.occupied = true;
        slot.seq = seq;
        slot.arrived_at = Some(now);
        slot.len = payload.len();
        slot.data[..payload.len()].copy_from_slice(payload);
    }

    /// Flush any buffered packets whose hold time has reached [`MAX_REORDER_HOLD`] (`12 ms`),
    /// along with their contiguous successors, in strict sequence order.
    pub fn flush_expired<F>(&mut self, now: Instant, mut emit: F)
    where
        F: FnMut(u32, &[u8]),
    {
        while self.buffered > 0 {
            let mut any_expired = false;
            for slot in self.slots.iter() {
                if slot.occupied
                    && slot
                        .arrived_at
                        .is_some_and(|t| now.saturating_duration_since(t) >= MAX_REORDER_HOLD)
                {
                    any_expired = true;
                    break;
                }
            }
            if !any_expired {
                break;
            }

            // Advance `next_expected` to the earliest buffered sequence number and drain all
            // contiguous slots from there.
            let mut advanced = false;
            for offset in 0..REORDER_CAPACITY {
                let cand = self.next_expected.wrapping_add(offset as u32);
                let idx = (cand as usize) & REORDER_MASK;
                if self.slots[idx].occupied && self.slots[idx].seq == cand {
                    self.next_expected = cand;
                    self.drain_contiguous(&mut emit);
                    advanced = true;
                    break;
                }
            }
            if !advanced {
                // Defensive guard: never spin if ring metadata were inconsistent.
                self.flush_all(&mut emit);
                break;
            }
        }
    }

    /// Earliest instant at which [`Self::flush_expired`] will have work to emit, or `None` when
    /// no packets are buffered.
    pub fn next_flush_deadline(&self) -> Option<Instant> {
        if self.buffered == 0 {
            return None;
        }
        let mut earliest: Option<Instant> = None;
        for slot in self.slots.iter() {
            if slot.occupied
                && let Some(t) = slot.arrived_at
            {
                earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
            }
        }
        earliest.map(|t| t + MAX_REORDER_HOLD)
    }

    /// Number of out-of-order packets currently held in the ring.
    #[inline]
    pub const fn buffered_len(&self) -> usize {
        self.buffered
    }

    /// Next in-order sequence number expected, or `None` before the first packet arrives.
    #[inline]
    pub const fn next_expected(&self) -> Option<u32> {
        if self.initialized {
            Some(self.next_expected)
        } else {
            None
        }
    }

    fn drain_contiguous<F>(&mut self, emit: &mut F)
    where
        F: FnMut(u32, &[u8]),
    {
        while self.buffered > 0 {
            let seq = self.next_expected;
            let idx = (seq as usize) & REORDER_MASK;
            if !self.slots[idx].occupied || self.slots[idx].seq != seq {
                break;
            }
            let len = self.slots[idx].len;
            emit(seq, &self.slots[idx].data[..len]);
            self.slots[idx].occupied = false;
            self.slots[idx].arrived_at = None;
            self.buffered -= 1;
            self.next_expected = self.next_expected.wrapping_add(1);
        }
    }

    fn flush_all<F>(&mut self, emit: &mut F)
    where
        F: FnMut(u32, &[u8]),
    {
        if self.buffered == 0 {
            return;
        }
        for offset in 0..REORDER_CAPACITY {
            let cand = self.next_expected.wrapping_add(offset as u32);
            let idx = (cand as usize) & REORDER_MASK;
            if self.slots[idx].occupied && self.slots[idx].seq == cand {
                let len = self.slots[idx].len;
                emit(cand, &self.slots[idx].data[..len]);
                self.slots[idx].occupied = false;
                self.slots[idx].arrived_at = None;
                self.buffered -= 1;
            }
        }
        // Clear any leftover slots defensively.
        if self.buffered != 0 {
            for slot in self.slots.iter_mut() {
                slot.occupied = false;
                slot.arrived_at = None;
            }
            self.buffered = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_reorder_buffer_delivers_in_order_zero_delay_and_flushes_within_12ms() {
        let t0 = Instant::now();
        let mut buf = JitterReorderBuffer::new();
        let mut out: Vec<(u32, Vec<u8>)> = Vec::new();

        // 1) In-order packets deliver immediately with 0 ms delay and 0 buffered slots.
        buf.push(10, b"pkt10", t0, |s, p| out.push((s, p.to_vec())));
        buf.push(11, b"pkt11", t0, |s, p| out.push((s, p.to_vec())));
        assert_eq!(out, vec![(10, b"pkt10".to_vec()), (11, b"pkt11".to_vec())]);
        assert_eq!(buf.buffered_len(), 0);
        assert_eq!(buf.next_expected(), Some(12));
        out.clear();

        // 2) Out-of-order: 13 and 14 arrive while 12 is missing -> buffered; when 12 arrives
        //    within 12 ms, 12, 13, 14 all flush immediately in sequence order.
        buf.push(13, b"pkt13", t0 + Duration::from_millis(1), |s, p| {
            out.push((s, p.to_vec()));
        });
        buf.push(14, b"pkt14", t0 + Duration::from_millis(2), |s, p| {
            out.push((s, p.to_vec()));
        });
        assert!(out.is_empty());
        assert_eq!(buf.buffered_len(), 2);

        buf.push(12, b"pkt12", t0 + Duration::from_millis(4), |s, p| {
            out.push((s, p.to_vec()));
        });
        assert_eq!(
            out,
            vec![
                (12, b"pkt12".to_vec()),
                (13, b"pkt13".to_vec()),
                (14, b"pkt14".to_vec()),
            ]
        );
        assert_eq!(buf.buffered_len(), 0);
        assert_eq!(buf.next_expected(), Some(15));
        out.clear();

        // 3) Permanently lost packet 15: 16 arrives at t+10ms, 17 at t+12ms.
        //    At t+21ms (< 12ms hold for 16): still held.
        //    At t+22ms (== 12ms hold for 16): 16 and 17 flush in order, no deadlock!
        let t_gap = t0 + Duration::from_millis(10);
        buf.push(16, b"pkt16", t_gap, |s, p| out.push((s, p.to_vec())));
        buf.push(17, b"pkt17", t_gap + Duration::from_millis(2), |s, p| {
            out.push((s, p.to_vec()));
        });
        assert!(out.is_empty());
        assert_eq!(buf.next_flush_deadline(), Some(t_gap + MAX_REORDER_HOLD));

        buf.flush_expired(t_gap + Duration::from_millis(11), |s, p| {
            out.push((s, p.to_vec()));
        });
        assert!(out.is_empty());

        buf.flush_expired(t_gap + MAX_REORDER_HOLD, |s, p| {
            out.push((s, p.to_vec()));
        });
        assert_eq!(out, vec![(16, b"pkt16".to_vec()), (17, b"pkt17".to_vec())]);
        assert_eq!(buf.buffered_len(), 0);
        assert_eq!(buf.next_expected(), Some(18));
        out.clear();

        // 4) Wraparound-safe sequence numbers across u32::MAX -> 0 -> 1.
        let mut wrap = JitterReorderBuffer::new();
        wrap.push(u32::MAX - 1, b"m1", t0, |s, p| out.push((s, p.to_vec())));
        wrap.push(0, b"z0", t0 + Duration::from_millis(1), |s, p| {
            out.push((s, p.to_vec()));
        });
        wrap.push(1, b"p1", t0 + Duration::from_millis(2), |s, p| {
            out.push((s, p.to_vec()));
        });
        assert_eq!(out, vec![(u32::MAX - 1, b"m1".to_vec())]);
        out.clear();

        wrap.push(u32::MAX, b"max", t0 + Duration::from_millis(3), |s, p| {
            out.push((s, p.to_vec()));
        });
        assert_eq!(
            out,
            vec![
                (u32::MAX, b"max".to_vec()),
                (0, b"z0".to_vec()),
                (1, b"p1".to_vec()),
            ]
        );
        assert_eq!(wrap.buffered_len(), 0);
        assert_eq!(wrap.next_expected(), Some(2));
    }

    #[test]
    fn jitter_reorder_buffer_drops_duplicates_and_handles_large_jumps() {
        let t0 = Instant::now();
        let mut buf = JitterReorderBuffer::new();
        let mut out: Vec<u32> = Vec::new();

        buf.push(1, b"a", t0, |s, _| out.push(s));
        // Duplicate / past seq is ignored.
        buf.push(0, b"old", t0, |s, _| out.push(s));
        buf.push(1, b"dup", t0, |s, _| out.push(s));
        assert_eq!(out, vec![1]);
        out.clear();

        // Buffer seq 3, duplicate seq 3, then jump ahead by > 32 slots to seq 50.
        buf.push(3, b"c", t0, |s, _| out.push(s));
        buf.push(3, b"c_dup", t0, |s, _| out.push(s));
        assert_eq!(buf.buffered_len(), 1);

        buf.push(50, b"jump", t0 + Duration::from_millis(1), |s, _| out.push(s));
        assert_eq!(out, vec![3, 50]);
        assert_eq!(buf.buffered_len(), 0);
        assert_eq!(buf.next_expected(), Some(51));
    }

    #[test]
    fn jitter_reorder_buffer_blocks_single_packet_far_jump_and_allows_two_packet_resync() {
        let t0 = Instant::now();
        let mut buf = JitterReorderBuffer::new();
        let mut out: Vec<u32> = Vec::new();

        buf.push(10, b"p10", t0, |s, _| out.push(s));
        assert_eq!(out, vec![10]);
        out.clear();

        // A single far-future spoofed/replayed packet must NOT advance `next_expected`.
        buf.push(50_000, b"spoof", t0, |s, _| out.push(s));
        assert!(out.is_empty());
        assert_eq!(buf.next_expected(), Some(11));

        // Legitimate in-order stream continues uninterrupted (and clears pending resync).
        buf.push(11, b"p11", t0, |s, _| out.push(s));
        assert_eq!(out, vec![11]);
        assert_eq!(buf.next_expected(), Some(12));
        out.clear();

        // A legitimate two-packet consecutive epoch jump resyncs cleanly on the second packet.
        buf.push(100_000, b"r0", t0, |s, _| out.push(s));
        assert!(out.is_empty());
        assert_eq!(buf.next_expected(), Some(12));
        buf.push(100_001, b"r1", t0, |s, _| out.push(s));
        assert_eq!(out, vec![100_001]);
        assert_eq!(buf.next_expected(), Some(100_002));
    }
}
