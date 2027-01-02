use core::fmt::{Debug, Formatter};
use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

#[cfg(test)]
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use ts_packet::PacketMut;
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned,
    little_endian::{U32, U64},
};
use zeroize::Zeroize;

use crate::{
    messages::{SessionId, TransportDataHeader},
    parallel_aead::{AEAD_FIXED_OVERHEAD_BYTES, CryptoPool, PARALLEL_AEAD_THRESHOLD},
    replay::ReplayWindow,
    transport_aead::TransportCipher,
};

type SessionKey = [u8; 32];

/// Session age past which the transmit side is considered stale and a key rotation
/// (rehandshake) should be initiated. This is `REKEY-AFTER-TIME` from the WireGuard
/// whitepaper §6.1 ("Transport Message Limits"), 120 seconds.
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);

/// Session age past which a session must no longer be used to send any transport data. This is
/// `REJECT-AFTER-TIME` from the WireGuard whitepaper §6.1, 180 seconds. Applied to the **transmit**
/// side, where it is self-correcting: a `Peer::send` past this age finds the send session expired
/// and triggers a fresh handshake, so an actively-sending peer rekeys well before it (rekey is
/// driven at `REKEY_AFTER_TIME` = 120s).
pub(crate) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

/// Keypair age past which the **receive** path triggers a rekey, mirroring Go wireguard-go's
/// `keepKeyFreshReceiving` threshold `RejectAfterTime - KeepaliveTimeout - RekeyTimeout`
/// = 180 − 10 − 5 = **165s**. When an authenticated transport packet is received on a keypair this
/// old *and we were its initiator*, a fresh handshake is enqueued — so a mostly-*inbound*,
/// send-idle session rekeys ~15s before its receive keys would hard-expire at [`REJECT_AFTER_TIME`],
/// keeping live inbound traffic flowing. Initiator-only (the responder must not rekey, per WireGuard,
/// or both sides initiate at once).
pub(crate) const REKEY_AFTER_TIME_RECEIVING: Duration = Duration::from_secs(165);

/// Age past which a **receive** session is dropped — now the canonical `REJECT_AFTER_TIME` (180s),
/// matching the transmit side and the WireGuard spec. This was held at a lenient 240s while the fork
/// lacked a receive-triggered rekey (a send-idle, mostly-inbound session had nothing to refresh its
/// keys, so a strict 180s bound would silently drop inbound traffic). With receive-triggered rekey
/// now in place ([`REKEY_AFTER_TIME_RECEIVING`] = 165s, initiator-side), a live inbound session
/// rehandshakes before the 180s ceiling, so the spec bound is safe. Kept as a named alias of
/// `REJECT_AFTER_TIME` (rather than folded into it) to document that the receive teardown is a
/// distinct decision that only became spec-tight once receive-rekey landed.
pub(crate) const REJECT_AFTER_TIME_RECV: Duration = REJECT_AFTER_TIME;

/// Hard message-count ceiling for a keypair: no transport message may be sent with a nonce at or
/// beyond this. Matches wireguard-go `device/constants.go` `RejectAfterMessages = (1 << 64) - (1 << 13) - 1`.
/// Since `u64::MAX == (1 << 64) - 1`, that equals `u64::MAX - (1 << 13)` — NOT `u64::MAX - (1 << 13) - 1`,
/// which is one short (a prior off-by-one this corrects). Time-based rekey/expiry (120s/180s) makes
/// this physically unreachable on any real link, but enforcing it removes the only `panic!` on the
/// send path and makes rotation volume-aware exactly like Go.
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// Message count past which a key rotation (rehandshake) should be initiated — the volume analog of
/// [`REKEY_AFTER_TIME`]. Matches wireguard-go `device/constants.go` `RekeyAfterMessages = (1 << 60)`
/// (NOT `MaxUint64 - 2^16 - 1`, which a prior comment fabricated; Go uses the whitepaper's 2^60). An
/// actively-sending peer rekeys on whichever of time-or-volume it reaches first, so the nonce never
/// approaches [`REJECT_AFTER_MESSAGES`].
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

/// Every transport payload is zero-padded up to a multiple of this many bytes *before* it is
/// AEAD-sealed. Matches wireguard-go `device/constants.go` `PaddingMultiple = 16`. Padding the
/// plaintext rounds the on-the-wire ciphertext length to a 16-byte multiple, so a passive observer
/// cannot read the exact inner-packet length off the encrypted frame — and, just as importantly for
/// this fork, it makes our transport frames length-indistinguishable from real WireGuard/wireguard-go
/// (an unpadded sender is a trivial fingerprint). The receiver recovers the true packet from the
/// inner IP header's total-length field and ignores the trailing pad, so over-padding is harmless.
pub(crate) const PADDING_MULTIPLE: usize = 16;

/// The number of zero bytes to append to a `len`-byte transport payload so the padded length is the
/// next multiple of [`PADDING_MULTIPLE`]: `((len + m - 1) & !(m - 1)) - len`. An empty payload (a
/// keepalive) rounds to 0, so keepalives stay empty.
///
/// Relationship to wireguard-go `device/send.go` `calculatePaddingSize(packetSize, mtu)`: Go's
/// *production* send path passes the live TUN MTU, taking the MTU-aware branch (reduce
/// `lastUnit %= mtu` for over-MTU packets, then cap `paddedSize` at `mtu`). This is the plain
/// round-up — equivalent to Go's `mtu == 0` early-return, NOT to the branch Go actually runs. The
/// two are nevertheless **byte-identical for this layer's contract**: the payloads reaching
/// [`TransmitSession::encrypt`] are single IP packets already bounded to the tunnel MTU by the
/// netstack/TUN, and whenever that MTU is a multiple of `PADDING_MULTIPLE` (the default tunnel MTU,
/// 1280 = 80·16, is) a `<= mtu` payload rounds up to `<= mtu`, so Go's cap never fires and its
/// `%= mtu` branch is never reached. The forms diverge only at a non-16-aligned MTU (e.g. 1500),
/// which this crate never configures; making the padding MTU-aware for that case is a tracked
/// follow-up. So this is faithful for every MTU the fork actually uses, but it is deliberately the
/// round-up form, not a transcription of Go's MTU-aware function.
const fn padding_size(len: usize) -> usize {
    let m = PADDING_MULTIPLE;
    ((len + m - 1) & !(m - 1)) - len
}

// `padding_size`'s `& !(m - 1)` round-up is only a valid "round up to a multiple of m" when m is a
// power of two; guard that invariant at compile time (mirrors the message-count ordering assert).
const _: () = assert!(PADDING_MULTIPLE.is_power_of_two());

/// A lock-free generator of monotonically increasing 64-bit nonces.
#[derive(Default)]
struct NonceGenerator {
    nonce: AtomicU64,
}

impl NonceGenerator {
    /// Reserve a batch of consecutive nonces.
    ///
    /// The reserved range is fully consumed even if the returned NonceIter isn't.
    #[inline]
    fn batch(&self, num: usize) -> NonceIter {
        let mut cur = self.nonce.load(Ordering::Relaxed);
        loop {
            // Clamp at REJECT_AFTER_MESSAGES rather than allowing any single batch to issue nonces
            // at or past the hard ceiling (defense-in-depth alongside `expired()`), and never panic
            // on overflow (`saturating_add`).
            let start = cur.min(REJECT_AFTER_MESSAGES);
            let end = cur.saturating_add(num as u64).min(REJECT_AFTER_MESSAGES);
            let next = cur.max(end);
            match self
                .nonce
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return NonceIter { cur: start, end },
                Err(actual) => cur = actual,
            }
        }
    }

    /// The next nonce that would be issued — i.e. the count of nonces already consumed. Used to
    /// drive volume-based rotation ([`REKEY_AFTER_MESSAGES`]) and the hard ceiling
    /// ([`REJECT_AFTER_MESSAGES`]) without consuming a nonce.
    #[inline]
    fn count(&self) -> u64 {
        self.nonce.load(Ordering::Relaxed)
    }

    /// Test-only: seed the counter directly so volume-threshold logic (which is otherwise reachable
    /// only after ~2^64 packets) can be exercised without exhausting the generator.
    #[cfg(test)]
    fn set_count(&self, value: u64) {
        self.nonce.store(value, Ordering::Relaxed);
    }
}
struct NonceIter {
    cur: u64,
    end: u64,
}

impl Iterator for NonceIter {
    type Item = Nonce;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == self.end {
            None
        } else {
            let ret = self.cur;
            self.cur += 1;
            Some(Nonce::from(ret))
        }
    }
}

/// A cryptographic nonce for use with ChaCha20Poly1305.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct Nonce {
    _zero: U32,
    counter: U64,
}

impl From<U64> for Nonce {
    fn from(v: U64) -> Self {
        Nonce {
            counter: v,
            _zero: Default::default(),
        }
    }
}

impl From<u64> for Nonce {
    fn from(v: u64) -> Self {
        Self::from(U64::from(v))
    }
}

#[cfg(any(test, not(feature = "ring-aead")))]
impl AsRef<chacha20poly1305::Nonce> for Nonce {
    fn as_ref(&self) -> &chacha20poly1305::Nonce {
        let array: &[u8] = self.as_bytes();
        array.into()
    }
}

impl Nonce {
    fn bytes(&self) -> [u8; 12] {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.counter.to_bytes();
        [0, 0, 0, 0, b0, b1, b2, b3, b4, b5, b6, b7]
    }
}

fn seal_one(
    cipher: &TransportCipher,
    session_id: SessionId,
    counter: u64,
    packet: &mut PacketMut,
) -> bool {
    // Zero-pad the plaintext up to a PADDING_MULTIPLE boundary BEFORE sealing, so the pad is
    // inside the AEAD-authenticated region (wireguard-go `device/send.go`: append
    // `paddingZeros` then `Seal`). This hides the exact inner-packet length and keeps our
    // frames length-indistinguishable from real WireGuard. A keepalive (empty payload) pads
    // by 0, staying empty. The receiver recovers the true packet from the inner IP header and
    // ignores the trailing pad.
    let pad = padding_size(packet.len());
    if pad != 0 {
        // Appending may reallocate; PacketMut (BytesMut) grows as needed.
        packet.extend_from_slice(&[0u8; PADDING_MULTIPLE][..pad]);
    }
    let nonce = Nonce::from(counter);
    if cipher.seal(nonce.bytes(), packet).is_err() {
        packet.as_mut().zeroize();
        packet.truncate(0);
        return false;
    }
    let header = TransportDataHeader {
        receiver_id: session_id,
        nonce: nonce.counter,
        ..Default::default()
    };
    packet.extend_front_from_slice(header.as_bytes());
    true
}

#[inline]
pub(crate) fn batch_effective_work(packets: &[PacketMut]) -> usize {
    let mut sum = packets.len().saturating_mul(AEAD_FIXED_OVERHEAD_BYTES);
    for pkt in packets {
        sum = sum.saturating_add(pkt.len());
    }
    sum
}

pub(crate) fn compact_sealed(packets: &mut [PacketMut]) -> usize {
    let mut write = 0;
    for read in 0..packets.len() {
        if !packets[read].is_empty() {
            if write != read {
                packets.swap(write, read);
            }
            write += 1;
        }
    }
    write
}

#[cfg(test)]
type ZeroizeAuditEntries = Vec<(bool, Vec<u8>)>;

#[cfg(test)]
thread_local! {
    /// Opt-in thread-local audit log recording `(had_nonzero_pre_zeroize, post_zeroize_bytes)`
    /// right before `truncate(0)` and `ts_packet::pool` return.
    static ZEROIZE_AUDIT_LOG: core::cell::RefCell<Option<ZeroizeAuditEntries>> =
        const { core::cell::RefCell::new(None) };
}

#[inline]
fn zeroize_one_pkt(pkt: &mut PacketMut) {
    #[cfg(test)]
    let had_nz = ZEROIZE_AUDIT_LOG.with(|log| {
        log.borrow()
            .as_ref()
            .map(|_| pkt.as_ref().iter().any(|&b| b != 0))
    });
    pkt.as_mut().zeroize();
    #[cfg(test)]
    if let Some(nz) = had_nz {
        ZEROIZE_AUDIT_LOG.with(|log| {
            if let Some(entries) = log.borrow_mut().as_mut() {
                entries.push((nz, pkt.as_ref().to_vec()));
            }
        });
    }
    pkt.truncate(0);
}

/// Zeroize all packet slices in `packets` before returning them and their container `Vec` to
/// [`ts_packet::pool`]. Must be used whenever `packets` may contain unencrypted or decrypted plaintext.
#[inline]
pub(crate) fn zeroize_and_recycle_vec(mut packets: Vec<PacketMut>) {
    for pkt in &mut packets {
        zeroize_one_pkt(pkt);
    }
    ts_packet::pool::recycle_packet_vec(packets);
}

/// Zeroize and recycle trailing packets `packets[from..]` in place before returning buffers to
/// [`ts_packet::pool`].
#[inline]
pub(crate) fn zeroize_and_recycle_tail(packets: &mut Vec<PacketMut>, from: usize) {
    if from < packets.len() {
        for pkt in &mut packets[from..] {
            zeroize_one_pkt(pkt);
        }
        ts_packet::pool::recycle_batch(packets.drain(from..));
    }
}

/// Zeroize and recycle trailing packets `packets[from..]` using aligned `states[from..]`: skips
/// `zeroize_one_pkt` **strictly and exclusively** for untouched wire-ciphertext packets rejected
/// in Phase A (`PackedSlotState::REJECT`), while zeroizing all Phase-B-opened buffers (`AUTH_FAILED`
/// and Phase-C replay/revocation drops).
#[inline]
pub(crate) fn zeroize_and_recycle_tail_with_states(
    packets: &mut Vec<PacketMut>,
    states: &[PackedSlotState],
    from: usize,
) {
    if from < packets.len() {
        debug_assert_eq!(packets.len(), states.len());
        for (idx, pkt) in packets[from..].iter_mut().enumerate() {
            let st = states
                .get(from + idx)
                .copied()
                .unwrap_or(PackedSlotState::AUTH_FAILED);
            if st.0 == PackedSlotState::REJECT.0 {
                pkt.truncate(0);
            } else {
                zeroize_one_pkt(pkt);
            }
        }
        ts_packet::pool::recycle_batch(packets.drain(from..));
    }
}

/// Established session that can only send.
pub struct TransmitSession {
    cipher: TransportCipher,
    nonce: NonceGenerator,
    id: SessionId,
    created: Instant,
    revoked: AtomicBool,
}

impl TransmitSession {
    pub fn new(key: SessionKey, id: SessionId, now: Instant) -> Self {
        TransmitSession {
            cipher: TransportCipher::new(key),
            nonce: Default::default(),
            id,
            created: now,
            revoked: AtomicBool::new(false),
        }
    }

    /// Permanently mark this session revoked upon teardown (`deactivate`), preventing any
    /// concurrent unlocked AEAD batch from emitting ciphertext after peer removal or key rotation.
    #[inline]
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    /// Report whether this session has been torn down and revoked.
    #[inline]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Seal `packets` in place using an already-reserved `[start_nonce, start_nonce + count)`
    /// range outside the endpoint lock, zeroizing and recycling the batch fail-closed if revoked.
    pub fn seal_prepared_slice(
        &self,
        start_nonce: u64,
        count: usize,
        packets: &mut Vec<PacketMut>,
    ) {
        if self.is_revoked() {
            zeroize_and_recycle_tail(packets, 0);
            return;
        }
        let clamped = count.min(packets.len());
        if clamped < packets.len() {
            zeroize_and_recycle_tail(packets, clamped);
        }
        let sealed = self.seal_reserved_slice(start_nonce, &mut packets[..clamped]);
        packets.truncate(sealed);
        if self.is_revoked() {
            zeroize_and_recycle_tail(packets, 0);
        }
    }

    /// Reserve up to `n` consecutive 64-bit transport nonces, clamped at
    /// [`REJECT_AFTER_MESSAGES`]. Returns `(start_nonce, reserved_count)`.
    #[inline]
    pub(crate) fn reserve_nonces(&self, n: usize) -> (u64, usize) {
        let nonces = self.nonce.batch(n);
        (nonces.cur, (nonces.end - nonces.cur) as usize)
    }

    /// Seal a single transport packet in place using an already-reserved `counter`.
    #[inline]
    pub(crate) fn seal_at(&self, counter: u64, pkt: &mut PacketMut) -> bool {
        seal_one(&self.cipher, self.id, counter, pkt)
    }

    /// Seal `packets` in place starting at `start_nonce`, using [`CryptoPool`] when `packets.len()`
    /// meets [`PARALLEL_AEAD_THRESHOLD`].
    pub(crate) fn seal_reserved_slice(&self, start_nonce: u64, packets: &mut [PacketMut]) -> usize {
        let count = packets.len();
        if count >= PARALLEL_AEAD_THRESHOLD
            && let Some(pool) = CryptoPool::get()
        {
            let effective_work = batch_effective_work(packets);
            if pool.should_parallelize(count, effective_work) {
                let any_err = AtomicBool::new(false);
                pool.for_each_mut_with_work(packets, effective_work, |idx, packet| {
                    if !self.seal_at(start_nonce + idx as u64, packet) {
                        any_err.store(true, Ordering::Relaxed);
                    }
                });
                return if any_err.load(Ordering::Relaxed) {
                    compact_sealed(packets)
                } else {
                    count
                };
            }
        }
        let mut any_err = false;
        for (idx, packet) in packets.iter_mut().enumerate() {
            if !self.seal_at(start_nonce + idx as u64, packet) {
                any_err = true;
            }
        }
        if any_err {
            compact_sealed(packets)
        } else {
            count
        }
    }

    /// Encrypt a contiguous slice of packets in place, using the multi-core AEAD pool when the
    /// batch meets `PARALLEL_AEAD_THRESHOLD`.
    ///
    /// Any trailing packet past the `REJECT_AFTER_MESSAGES` nonce ceiling is zeroized and
    /// truncated in place rather than left as plaintext. Returns the number of packets sealed.
    pub fn encrypt_slice(&self, packets: &mut [PacketMut]) -> usize {
        let (start, count) = self.reserve_nonces(packets.len());
        for p in &mut packets[count..] {
            p.as_mut().zeroize();
            p.truncate(0);
        }
        self.seal_reserved_slice(start, &mut packets[..count])
    }

    /// Encrypt a batch of packets.
    ///
    /// Any trailing packet past the `REJECT_AFTER_MESSAGES` nonce ceiling is zeroized and truncated
    /// rather than left as plaintext in place.
    // Retained for unit tests and `benches/transport_data.rs` (included via `#[path]`).
    #[allow(dead_code)]
    pub fn encrypt<'a, Into, Iter>(&self, packets: Into)
    where
        Iter: ExactSizeIterator<Item = &'a mut PacketMut>,
        Into: IntoIterator<Item = &'a mut PacketMut, IntoIter = Iter>,
    {
        let packets = packets.into_iter();
        let len = packets.len();
        if len >= PARALLEL_AEAD_THRESHOLD
            && let Some(pool) = CryptoPool::get()
        {
            let mut ptrs: Vec<&'a mut PacketMut> = packets.collect();
            let nonces = self.nonce.batch(ptrs.len());
            let count = (nonces.end - nonces.cur) as usize;
            let start = nonces.cur;
            pool.for_each_mut(&mut ptrs[..count], |idx, packet| {
                let _ = seal_one(&self.cipher, self.id, start + idx as u64, packet);
            });
            for p in &mut ptrs[count..] {
                p.as_mut().zeroize();
                p.truncate(0);
            }
            return;
        }
        let mut nonce = self.nonce.batch(len);
        for packet in packets {
            if let Some(n) = nonce.next() {
                let _ = seal_one(&self.cipher, self.id, u64::from(n.counter), packet);
            } else {
                packet.as_mut().zeroize();
                packet.truncate(0);
            }
        }
    }

    /// Whether a key rotation should be initiated — on whichever of TIME or VOLUME is reached first,
    /// matching wireguard-go (`REKEY_AFTER_TIME` 120s OR `REKEY_AFTER_MESSAGES`). The volume term
    /// makes rotation message-aware so the nonce never approaches the hard ceiling.
    pub fn stale(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) > REKEY_AFTER_TIME
            || self.nonce.count() >= REKEY_AFTER_MESSAGES
    }

    /// Whether this session must no longer send — TIME past `REJECT_AFTER_TIME` (180s) OR the
    /// message count at/over the hard `REJECT_AFTER_MESSAGES` ceiling (wireguard-go parity). Past
    /// this the caller drops the send session and triggers a fresh handshake.
    pub fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) > REJECT_AFTER_TIME
            || self.nonce.count() >= REJECT_AFTER_MESSAGES
    }

    /// Whether this keypair is old enough to warrant a receive-path rekey
    /// (`REKEY_AFTER_TIME_RECEIVING` = 165s; Go `keepKeyFreshReceiving`). The send and receive
    /// sessions of a pair share a `created` instant, so the transmit session's age is the keypair
    /// age the receive-rekey decision needs. The caller additionally gates on being the initiator
    /// and a once-per-keypair guard.
    pub fn needs_receive_rekey(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) > REKEY_AFTER_TIME_RECEIVING
    }

    #[cfg(test)]
    pub(crate) fn set_nonce_for_test(&self, value: u64) {
        self.nonce.set_count(value);
    }

    #[cfg(test)]
    pub(crate) fn set_created_for_test(&mut self, created: Instant) {
        self.created = created;
    }
}

/// Compact 8-byte per-packet state used across parallel AEAD decryption phases.
///
/// Valid WireGuard counters satisfy `counter < REJECT_AFTER_MESSAGES` (`u64::MAX - 8192`), so the
/// top sentinel values `u64::MAX` (`REJECT`), `u64::MAX - 1` (`AUTH_FAILED`), and bit-tagged
/// candidate/opened states pack cleanly without a 16-byte `enum` discriminant.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct PackedSlotState(u64);

impl PackedSlotState {
    pub(crate) const REJECT: Self = Self(u64::MAX);
    const AUTH_FAILED: Self = Self(u64::MAX - 1);
    const UNOPENED: Self = Self(u64::MAX - 2);

    #[inline]
    pub(crate) const fn is_candidate(self) -> bool {
        self.0 < REJECT_AFTER_MESSAGES
    }
}

/// Maximum capacity retained in [`ReceiveSession::scratch_states`] across oversized batches (`> 128`).
const MAX_RETAINED_SCRATCH_STATES: usize = 512;

struct ReceiveWindowState {
    window: ReplayWindow,
    /// Reusable per-slot state buffer for batches exceeding `INLINE_STATES` (`128`), eliminating
    /// heap allocations on large GRO / relay bursts while occupying 0 heap bytes when unused.
    scratch_states: Vec<PackedSlotState>,
}

/// Established session that can only receive.
pub struct ReceiveSession {
    cipher: TransportCipher,
    id: SessionId,
    created: Instant,
    revoked: AtomicBool,
    inner: std::sync::Mutex<ReceiveWindowState>,
}

impl Debug for ReceiveSession {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveSession")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ReceiveSession {
    pub fn new(key: SessionKey, id: SessionId, now: Instant) -> Self {
        ReceiveSession {
            cipher: TransportCipher::new(key),
            id,
            created: now,
            revoked: AtomicBool::new(false),
            inner: std::sync::Mutex::new(ReceiveWindowState {
                window: ReplayWindow::default(),
                scratch_states: Vec::new(),
            }),
        }
    }

    /// Permanently mark this receive session revoked upon teardown or `recv_prev` eviction.
    #[inline]
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    /// Report whether this receive session has been revoked.
    #[inline]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Decrypt wireguard transport data messages in place.
    ///
    /// Returns the packets which successfully decrypted. When the batch meets
    /// `PARALLEL_AEAD_THRESHOLD` and byte/warmth thresholds on a multi-core pool, AEAD opens run
    /// in parallel while `ReplayWindow` validation and updates remain strictly sequential in
    /// batch order.
    pub fn decrypt(&mut self, packets: Vec<PacketMut>) -> Vec<PacketMut> {
        if self.is_revoked() {
            ts_packet::pool::recycle_packet_vec(packets);
            return Vec::new();
        }
        let state = self
            .inner
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::decrypt_with_state(&self.cipher, self.id, state, packets)
    }

    /// Three-phase concurrent variant of [`Self::decrypt`] operating through `&self` outside the
    /// endpoint lock: `self.inner` is locked ONLY for Phase A (`ReplayWindow::check`, ~40 ns) and
    /// Phase C (`ReplayWindow::try_accept`, ~40 ns), NEVER across Phase B ChaCha20-Poly1305 AEAD open.
    pub fn decrypt_shared(&self, mut packets: Vec<PacketMut>) -> Vec<PacketMut> {
        const INLINE_STATES: usize = 128;
        let len = packets.len();
        if len == 0 || self.is_revoked() {
            ts_packet::pool::recycle_packet_vec(packets);
            return Vec::new();
        }

        let mut stack_states = [PackedSlotState::REJECT; INLINE_STATES];
        let mut scratch: Vec<PackedSlotState>;
        let mut candidates = 0usize;
        let mut candidate_work = 0usize;

        // Phase A (brief `self.inner` lock): header parse, receiver ID check, ReplayWindow precheck.
        {
            let mut win_state = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.is_revoked() {
                drop(win_state);
                ts_packet::pool::recycle_packet_vec(packets);
                return Vec::new();
            }
            scratch = if len > INLINE_STATES {
                let mut s = core::mem::take(&mut win_state.scratch_states);
                s.clear();
                s.resize(len, PackedSlotState::REJECT);
                s
            } else {
                Vec::new()
            };
            let states: &mut [PackedSlotState] = if len <= INLINE_STATES {
                &mut stack_states[..len]
            } else {
                &mut scratch[..len]
            };
            for (pkt, slot) in packets.iter_mut().zip(states.iter_mut()) {
                let st = Self::precheck_slot_with_window(self.id, &win_state.window, pkt);
                if st.is_candidate() {
                    candidates += 1;
                    candidate_work = candidate_work
                        .saturating_add(AEAD_FIXED_OVERHEAD_BYTES.saturating_add(pkt.len()));
                }
                *slot = st;
            }
        }

        if candidates == 0 || self.is_revoked() {
            if !scratch.is_empty() && scratch.capacity() <= MAX_RETAINED_SCRATCH_STATES {
                scratch.clear();
                let mut win_state = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if win_state.scratch_states.is_empty() {
                    win_state.scratch_states = scratch;
                }
            }
            ts_packet::pool::recycle_packet_vec(packets);
            return Vec::new();
        }

        // Phase B (completely unlocked): stateless ChaCha20-Poly1305 AEAD open in place.
        {
            let states: &mut [PackedSlotState] = if len <= INLINE_STATES {
                &mut stack_states[..len]
            } else {
                &mut scratch[..len]
            };
            if candidates >= PARALLEL_AEAD_THRESHOLD
                && let Some(pool) = CryptoPool::get()
                && pool.should_parallelize(candidates, candidate_work)
            {
                pool.for_each_zip_mut_bytes(
                    &mut packets,
                    states,
                    candidate_work,
                    |_, pkt, state| {
                        Self::open_slot_with_cipher(&self.cipher, state, pkt);
                    },
                );
            } else {
                for (pkt, state) in packets.iter_mut().zip(states.iter_mut()) {
                    Self::open_slot_with_cipher(&self.cipher, state, pkt);
                }
            }
        }

        // Phase C (brief `self.inner` lock): atomic check-and-commit ReplayWindow in batch order.
        let mut write = 0usize;
        {
            let states: &mut [PackedSlotState] = if len <= INLINE_STATES {
                &mut stack_states[..len]
            } else {
                &mut scratch[..len]
            };
            {
                let mut win_state = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !self.is_revoked() {
                    for read in 0..states.len() {
                        let st = states[read];
                        if Self::accept_opened_with_window(&mut win_state.window, st) {
                            if write != read {
                                packets.swap(write, read);
                                states.swap(write, read);
                            }
                            write += 1;
                        }
                    }
                }
            }
            zeroize_and_recycle_tail_with_states(&mut packets, states, write);
        }
        if !scratch.is_empty() && scratch.capacity() <= MAX_RETAINED_SCRATCH_STATES {
            scratch.clear();
            let mut win_state = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if win_state.scratch_states.is_empty() {
                win_state.scratch_states = scratch;
            }
        }
        if self.is_revoked() {
            zeroize_and_recycle_vec(packets);
            return Vec::new();
        }
        packets
    }

    fn decrypt_with_state(
        cipher: &TransportCipher,
        session_id: SessionId,
        state: &mut ReceiveWindowState,
        mut packets: Vec<PacketMut>,
    ) -> Vec<PacketMut> {
        if packets.len() >= PARALLEL_AEAD_THRESHOLD
            && let Some(pool) = CryptoPool::get()
        {
            let effective_work = batch_effective_work(&packets);
            if pool.should_parallelize(packets.len(), effective_work) {
                return Self::decrypt_parallel_with_state(
                    cipher,
                    session_id,
                    state,
                    packets,
                    effective_work,
                    pool,
                );
            }
        }
        let mut write = 0usize;
        for read in 0..packets.len() {
            if Self::decrypt_one_with_window(cipher, session_id, &mut state.window, &mut packets[read])
            {
                if write != read {
                    packets.swap(write, read);
                }
                write += 1;
            }
        }
        zeroize_and_recycle_tail(&mut packets, write);
        packets
    }

    /// Phase A helper: parse transport header, verify receiver ID, pre-check [`ReplayWindow`]
    /// without mutating it, and strip [`TransportDataHeader`] in place for valid candidates.
    #[inline]
    fn precheck_slot_with_window(
        session_id: SessionId,
        window: &ReplayWindow,
        pkt: &mut PacketMut,
    ) -> PackedSlotState {
        let Ok((header, _)) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()) else {
            tracing::debug!("decode as transport packet failed");
            return PackedSlotState::REJECT;
        };

        if header.receiver_id != session_id {
            tracing::error!(message_session_id = ?header.receiver_id, "wrong receiver id");
            debug_assert!(
                false,
                "decrypt_in_place given packet with wrong receiver ID"
            );
            return PackedSlotState::REJECT;
        }

        let counter: u64 = header.nonce.into();
        if counter >= REJECT_AFTER_MESSAGES {
            tracing::debug!(counter, "reject packet past REJECT_AFTER_MESSAGES");
            return PackedSlotState::REJECT;
        }
        if !window.check(counter) {
            tracing::trace!("reject old/replayed packet");
            return PackedSlotState::REJECT;
        }

        pkt.truncate_front(size_of::<TransportDataHeader>());
        PackedSlotState(counter)
    }

    /// Batch Phase A helper locking `self.inner` once across an entire session bucket.
    pub(crate) fn precheck_bucket(
        &self,
        packets: &mut [PacketMut],
        slot_states: &mut Vec<PackedSlotState>,
    ) -> (usize, usize) {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut bucket_candidates = 0usize;
        let mut bucket_work = 0usize;
        for pkt in packets.iter_mut() {
            let st = Self::precheck_slot_with_window(self.id, &state.window, pkt);
            if st.is_candidate() {
                bucket_candidates += 1;
                let w = AEAD_FIXED_OVERHEAD_BYTES.saturating_add(pkt.len());
                bucket_work = bucket_work.saturating_add(w);
            }
            slot_states.push(st);
        }
        (bucket_candidates, bucket_work)
    }

    /// Phase B helper: stateless AEAD open in place for a slot that passed precheck.
    #[inline]
    pub(crate) fn open_slot(&self, state: &mut PackedSlotState, pkt: &mut PacketMut) {
        Self::open_slot_with_cipher(&self.cipher, state, pkt);
    }

    #[inline]
    fn open_slot_with_cipher(
        cipher: &TransportCipher,
        state: &mut PackedSlotState,
        pkt: &mut PacketMut,
    ) {
        let raw = state.0;
        if raw < REJECT_AFTER_MESSAGES {
            let nonce = Nonce::from(raw);
            *state = if cipher.open(nonce.bytes(), pkt).is_ok() {
                PackedSlotState(raw)
            } else {
                PackedSlotState::AUTH_FAILED
            };
        }
    }

    /// Phase C helper: atomically check-and-commit [`ReplayWindow`] for a slot opened in Phase B,
    /// rejecting intra-batch duplicate counters.
    #[inline]
    fn accept_opened_with_window(window: &mut ReplayWindow, state: PackedSlotState) -> bool {
        if state.0 < REJECT_AFTER_MESSAGES {
            if !window.try_accept(state.0) {
                tracing::trace!("reject old/replayed packet");
                false
            } else {
                true
            }
        } else {
            if state.0 == PackedSlotState::AUTH_FAILED.0 {
                tracing::debug!("decryption failed");
            }
            false
        }
    }

    /// Batch Phase C helper locking `self.inner` once to commit all opened slots in wire order.
    pub(crate) fn accept_bucket(
        &self,
        packets: &mut Vec<PacketMut>,
        bucket_states: &mut [PackedSlotState],
    ) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut write = 0usize;
        for read in 0..bucket_states.len() {
            let st = bucket_states[read];
            if Self::accept_opened_with_window(&mut state.window, st) {
                if write != read {
                    packets.swap(write, read);
                    bucket_states.swap(write, read);
                }
                write += 1;
            }
        }
        drop(state);
        zeroize_and_recycle_tail_with_states(packets, bucket_states, write);
    }

    fn decrypt_parallel_with_state(
        cipher: &TransportCipher,
        session_id: SessionId,
        win_state: &mut ReceiveWindowState,
        mut packets: Vec<PacketMut>,
        total_bytes: usize,
        pool: &CryptoPool,
    ) -> Vec<PacketMut> {
        const INLINE_STATES: usize = 128;
        let len = packets.len();
        let mut stack_states = [PackedSlotState::REJECT; INLINE_STATES];
        let mut scratch = core::mem::take(&mut win_state.scratch_states);
        let states: &mut [PackedSlotState] = if len <= INLINE_STATES {
            &mut stack_states[..len]
        } else {
            scratch.clear();
            scratch.resize(len, PackedSlotState::REJECT);
            &mut scratch[..len]
        };
        let mut candidates = 0usize;

        // Phase A (sequential): parse headers, validate receiver ID, pre-check ReplayWindow.
        for (pkt, slot) in packets.iter_mut().zip(states.iter_mut()) {
            let st = Self::precheck_slot_with_window(session_id, &win_state.window, pkt);
            if st.is_candidate() {
                candidates += 1;
            }
            *slot = st;
        }

        // Phase B (parallel): run stateless AEAD open across worker threads on valid candidates.
        let candidate_work = if candidates == len {
            total_bytes
        } else {
            total_bytes.saturating_mul(candidates) / len.max(1)
        };
        if candidates >= PARALLEL_AEAD_THRESHOLD
            && pool.should_parallelize(candidates, candidate_work)
        {
            pool.for_each_zip_mut_bytes(&mut packets, states, candidate_work, |_, pkt, state| {
                Self::open_slot_with_cipher(cipher, state, pkt);
            });
        } else if candidates > 0 {
            for (pkt, state) in packets.iter_mut().zip(states.iter_mut()) {
                Self::open_slot_with_cipher(cipher, state, pkt);
            }
        } else {
            for state in states.iter_mut() {
                if state.is_candidate() {
                    *state = PackedSlotState::UNOPENED;
                }
            }
        }

        // Phase C (sequential): atomically check-and-set ReplayWindow (catches intra-batch
        // duplicate counters), compact verified plaintexts, and recycle rejected/failed buffers.
        let mut write = 0usize;
        for read in 0..states.len() {
            let state = states[read];
            if Self::accept_opened_with_window(&mut win_state.window, state) {
                if write != read {
                    packets.swap(write, read);
                    states.swap(write, read);
                }
                write += 1;
            }
        }
        zeroize_and_recycle_tail_with_states(&mut packets, states, write);
        scratch.clear();
        if scratch.capacity() <= MAX_RETAINED_SCRATCH_STATES {
            win_state.scratch_states = scratch;
        }
        packets
    }

    /// Decrypt a wireguard transport data message in place.
    #[tracing::instrument(level = "trace", skip_all, fields(session_id = ?session_id))]
    #[must_use]
    fn decrypt_one_with_window(
        cipher: &TransportCipher,
        session_id: SessionId,
        window: &mut ReplayWindow,
        pkt: &mut PacketMut,
    ) -> bool {
        let Ok((header, _)) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()) else {
            tracing::debug!("decode as transport packet failed");
            return false;
        };

        let _guard = tracing::trace_span!("header_parsed", ?header).entered();

        if header.receiver_id != session_id {
            tracing::error!(message_session_id = ?header.receiver_id, "wrong receiver id");
            debug_assert!(
                false,
                "decrypt_in_place given packet with wrong receiver ID"
            );
            return false;
        }

        let counter: u64 = header.nonce.into();
        if counter >= REJECT_AFTER_MESSAGES {
            tracing::debug!(counter, "reject packet past REJECT_AFTER_MESSAGES");
            return false;
        }
        if !window.check(counter) {
            tracing::trace!("reject old/replayed packet");
            return false;
        }

        let nonce = Nonce::from(header.nonce);
        pkt.truncate_front(size_of::<TransportDataHeader>());

        match cipher.open(nonce.bytes(), pkt) {
            Ok(_) => {
                let accepted = window.try_accept(counter);
                debug_assert!(accepted, "single-threaded window check just passed");
                accepted
            }
            Err(e) => {
                tracing::debug!(err = %e, "decryption failed");
                false
            }
        }
    }

    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Whether this receive session is too old to accept inbound transport data. Uses
    /// `REJECT_AFTER_TIME_RECV`, which now equals `REJECT_AFTER_TIME` (180s) — matching the
    /// transmit side and the WireGuard spec, once the receive-triggered rekey (#26) made the
    /// previously-lenient 240s bound unnecessary.
    pub fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) > REJECT_AFTER_TIME_RECV
    }

    #[cfg(test)]
    #[must_use]
    fn decrypt_one(&mut self, pkt: &mut PacketMut) -> bool {
        let state = self
            .inner
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::decrypt_one_with_window(&self.cipher, self.id, &mut state.window, pkt)
    }

    #[cfg(test)]
    fn decrypt_parallel(
        &mut self,
        packets: Vec<PacketMut>,
        total_bytes: usize,
        pool: &CryptoPool,
    ) -> Vec<PacketMut> {
        let state = self
            .inner
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::decrypt_parallel_with_state(&self.cipher, self.id, state, packets, total_bytes, pool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::Message;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex"))
            .collect()
    }

    /// Cross-implementation KAT: the WireGuard transport-data frame uses ChaCha20Poly1305 with a
    /// 12-byte nonce of `[0,0,0,0] || counter.to_le_bytes()` (LITTLE-endian — the counterpart of
    /// the control-plane BIG-endian nonce) and empty AAD. These reference ciphertexts come from
    /// Go `golang.org/x/crypto/chacha20poly1305` v0.52.0 (go1.26.4); generator
    /// `tests/vectors/gen/wg`. Proves our zerocopy `Nonce {_zero: U32, counter: U64(LE)}` packing
    /// is byte-identical to wireguard-go's transport nonce, so a peer running Go can decrypt our
    /// transport frames (and vice-versa). A divergence here fails closed (AEAD auth failure) but
    /// silently breaks data-plane interop.
    #[test]
    fn transport_nonce_matches_go_kat() {
        // (key_hex, counter, pt_hex, expected ciphertext||tag hex), empty AAD.
        const VECTORS: &[(&str, u64, &str, &str)] = &[
            (
                "1111111111111111111111111111111111111111111111111111111111111111",
                0,
                "78797a7a79",
                "ddc5edec00deab2e13b1c722647aba8e9bd1d6574e",
            ),
            (
                "1111111111111111111111111111111111111111111111111111111111111111",
                1,
                "706c6f766572",
                "a148eec08017563c51a807ab84fa67a6071a0aaf8a91",
            ),
            (
                "1111111111111111111111111111111111111111111111111111111111111111",
                0x0102030405060708,
                "deadbeef",
                "6adef61326b21fac9641232622ec6e35c845e0e2",
            ),
        ];

        for (i, (key_hex, counter, pt_hex, ct_hex)) in VECTORS.iter().enumerate() {
            let key_bytes: [u8; 32] = unhex(key_hex).try_into().expect("32-byte key");
            let pt = unhex(pt_hex);
            let expected = unhex(ct_hex);

            // Build a TransmitSession whose first emitted nonce equals `counter` by pre-advancing
            // the generator. `batch(n)` consumes n consecutive nonces starting at the current
            // value, so reserving `counter` of them leaves the next packet on `counter`.
            let session =
                TransmitSession::new(key_bytes, SessionId::from(0), Instant::now());
            let _ = session.nonce.batch(*counter as usize);

            // This KAT pins the transport nonce PACKING and the raw ChaCha20Poly1305 seal against
            // Go's reference vectors, which seal the EXACT (unpadded) plaintext. The send path
            // (`TransmitSession::encrypt`) additionally zero-pads to PADDING_MULTIPLE before sealing
            // (see `transport_send_path_pads_to_multiple_of_16`), so this test drives the cipher +
            // `Nonce` directly rather than through `encrypt` — keeping the comparison against Go's
            // unpadded ct_hex exact and isolating the nonce-packing primitive from the padding layer.
            let nonce = Nonce::from(U64::from(*counter));

            // (a) The nonce struct packs to Go's 12-byte `[0,0,0,0] || counter_LE` exactly.
            let mut expected_nonce = [0u8; 12];
            expected_nonce[4..].copy_from_slice(&counter.to_le_bytes());
            assert_eq!(
                nonce.as_bytes(),
                expected_nonce,
                "vector {i}: nonce packing diverges from Go"
            );

            // (b) Sealing the raw plaintext under that nonce matches Go's reference ciphertext||tag.
            let mut body = PacketMut::from(pt.as_slice());
            session.cipher.seal(nonce.bytes(), &mut body).unwrap();
            assert_eq!(
                body.as_ref(),
                expected,
                "vector {i}: ciphertext||tag diverges from Go reference"
            );
        }
    }

    /// The send path zero-pads each transport payload up to a [`PADDING_MULTIPLE`] (16-byte) boundary
    /// before sealing, matching wireguard-go `device/send.go` (`calculatePaddingSize` + append then
    /// `Seal`). This hides the exact inner-packet length and keeps our frames length-indistinguishable
    /// from real WireGuard. Verified by comparing the sealed body length against a direct seal of the
    /// explicitly-padded plaintext, for representative lengths incl. the 16-aligned and empty cases.
    #[test]
    fn transport_send_path_pads_to_multiple_of_16() {
        let key: [u8; 32] = rand::random();
        let hdr_len = size_of::<TransportDataHeader>();
        const TAG: usize = 16;

        // (input length, expected padded plaintext length).
        let cases = [
            (0usize, 0usize), // keepalive: empty stays empty (Go pads a 0-len packet by 0)
            (1, 16),          // rounds up to the first multiple
            (5, 16),
            (15, 16),
            (16, 16), // already aligned: no padding
            (17, 32),
            (1440, 1440), // a full-MTU-ish IPv4 payload is already 16-aligned
            (1441, 1456),
        ];

        for (in_len, padded_len) in cases {
            let session = TransmitSession::new(key, SessionId::from(0), Instant::now());
            let mut pkt = [PacketMut::from(vec![0xABu8; in_len].as_slice())];
            session.encrypt(&mut pkt);

            // Frame = TransportDataHeader(16) || ciphertext(padded_len) || tag(16).
            assert_eq!(
                pkt[0].len(),
                hdr_len + padded_len + TAG,
                "input {in_len}: padded sealed frame length"
            );

            // And it must still decrypt back to the padded plaintext on a matching receive session.
            let mut recv = ReceiveSession::new(key, SessionId::from(0), Instant::now());
            assert!(
                recv.decrypt_one(&mut pkt[0]),
                "input {in_len}: must decrypt"
            );
            // The decrypted plaintext is exactly the original bytes followed by zero padding.
            let mut expected_plaintext = vec![0xABu8; in_len];
            expected_plaintext.resize(padded_len, 0);
            assert_eq!(
                pkt[0].as_ref(),
                expected_plaintext.as_slice(),
                "input {in_len}: decrypted plaintext is the original bytes + zero pad (receiver trims via inner IP len)"
            );
        }
    }

    /// Byte-level cross-check that the send path seals the *padded* plaintext correctly: it must
    /// produce exactly `header || ChaCha20Poly1305_seal(nonce, payload || zero_pad) ` for a fixed
    /// key and counter. This is the Go-interop guarantee the nonce KAT used to cover before it was
    /// narrowed to the unpadded primitive — a refactor that sealed before padding, used the wrong
    /// nonce, or added AAD would pass the length/round-trip checks but fail here.
    #[test]
    fn transport_send_path_seals_padded_plaintext_byte_exact() {
        let key: [u8; 32] = [0x11; 32];
        let payload = b"deadbeef-payload"; // 16 bytes -> +0 pad
        let short = b"short"; // 5 bytes -> +11 zero pad

        for input in [&payload[..], &short[..]] {
            let session = TransmitSession::new(key, SessionId::from(7), Instant::now());
            let mut pkt = [PacketMut::from(input)];
            session.encrypt(&mut pkt);

            // The first emitted nonce is counter 0.
            let nonce = Nonce::from(U64::from(0u64));
            let mut padded = input.to_vec();
            padded.resize(input.len().next_multiple_of(16), 0);
            let cipher = ChaCha20Poly1305::new(&key.into());
            let mut expected_body = padded.clone();
            cipher
                .encrypt_in_place(nonce.as_ref(), &[], &mut expected_body)
                .unwrap();

            let hdr_len = size_of::<TransportDataHeader>();
            assert_eq!(
                &pkt[0].as_ref()[hdr_len..],
                expected_body.as_slice(),
                "send-path body must equal a direct seal of the zero-padded plaintext"
            );
        }
    }

    #[test]
    fn test_session() {
        let k: [u8; 32] = rand::random();
        let session = SessionId::random();
        let now = Instant::now();
        let send = TransmitSession::new(k, session, now);
        let mut recv = ReceiveSession::new(k, session, now);

        // "foobar" (6 bytes) is zero-padded up to PADDING_MULTIPLE (16) before sealing, so the frame
        // is TransportDataHeader(16) || ciphertext(16) || tag(16) = 48 bytes, and decrypt yields the
        // 16-byte padded plaintext (the receiver recovers the true packet from the inner IP length).
        const CLEARTEXT: &[u8] = b"foobar";
        let mut padded = CLEARTEXT.to_vec();
        padded.resize(16, 0);
        let mut pkt = [PacketMut::from(CLEARTEXT)];

        send.encrypt(&mut pkt);
        assert_eq!(pkt[0].len(), 48);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, session);
        assert_eq!(u64::from(msg.nonce), 0);

        assert!(recv.decrypt_one(&mut pkt[0]));
        assert_eq!(pkt[0].as_ref(), padded.as_slice());

        send.encrypt(&mut pkt);
        assert_eq!(pkt[0].len(), 48);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, session);
        assert_eq!(u64::from(msg.nonce), 1);

        assert!(recv.decrypt_one(&mut pkt[0]));
        assert_eq!(pkt[0].as_ref(), padded.as_slice());
    }

    #[test]
    #[cfg(feature = "ring-aead")]
    fn transport_ring_rustcrypto_cross_open() {
        let key = [0x69u8; 32];
        let id = SessionId::from(7);
        let now = Instant::now();
        for len in [0usize, 1, 15, 16, 17, 64, 1280, 1312, 1500] {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut padded = input.clone();
            padded.resize(len.next_multiple_of(PADDING_MULTIPLE), 0);
            for counter in [0, 1, 0x0102_0304_0506_0708, REJECT_AFTER_MESSAGES - 1] {
                let nonce = Nonce::from(counter);
                let rustcrypto = ChaCha20Poly1305::new(&key.into());
                let mut frame = PacketMut::from(padded.as_slice());
                rustcrypto
                    .encrypt_in_place(nonce.as_ref(), &[], &mut frame)
                    .unwrap();
                let header = TransportDataHeader {
                    receiver_id: id,
                    nonce: counter.into(),
                    ..Default::default()
                };
                frame.extend_front_from_slice(header.as_bytes());
                let expected_frame = frame.as_ref().to_vec();

                let mut recv = ReceiveSession::new(key, id, now);
                assert!(recv.decrypt_one(&mut frame));
                assert_eq!(frame.as_ref(), padded);

                let send = TransmitSession::new(key, id, now);
                send.nonce.set_count(counter);
                let mut frames = [PacketMut::from(input.as_slice())];
                send.encrypt(&mut frames);
                assert_eq!(frames[0].as_ref(), expected_frame);
                frames[0].truncate_front(size_of::<TransportDataHeader>());
                rustcrypto
                    .decrypt_in_place(nonce.as_ref(), &[], &mut frames[0])
                    .unwrap();
                assert_eq!(frames[0].as_ref(), padded);
            }
        }
    }

    #[test]
    fn failed_open_does_not_consume_counter_or_advance_window() {
        let key = [0x42u8; 32];
        let id = SessionId::from(17);
        let now = Instant::now();
        let send = TransmitSession::new(key, id, now);
        let mut recv = ReceiveSession::new(key, id, now);
        let mut frames = [PacketMut::from(&b"authenticated payload"[..])];
        send.encrypt(&mut frames);
        let wire = frames[0].as_ref().to_vec();

        let mut bad = PacketMut::from(wire.as_slice());
        *bad.as_mut().last_mut().unwrap() ^= 1;
        assert!(!recv.decrypt_one(&mut bad));
        #[cfg(feature = "ring-aead")]
        assert!(bad.as_ref().iter().all(|&b| b == 0));
        #[cfg(not(feature = "ring-aead"))]
        assert_ne!(&bad.as_ref()[..21], b"authenticated payload");

        // A forged huge counter must not evict valid lower counters.
        let mut forged = PacketMut::from(wire.as_slice());
        forged.as_mut()[8..16].copy_from_slice(&(1u64 << 60).to_le_bytes());
        assert!(!recv.decrypt_one(&mut forged));
        // Nor may truncation commit a counter or return unauthenticated bytes.
        for tag_bytes in 0..16 {
            let mut short = PacketMut::from(&wire[..16 + tag_bytes]);
            assert!(!recv.decrypt_one(&mut short));
        }
        assert!(recv.decrypt_one(&mut frames[0]));
        assert_eq!(&frames[0].as_ref()[..21], b"authenticated payload");
        assert!(!recv.decrypt_one(&mut PacketMut::from(wire.as_slice())));
        assert!(
            recv.decrypt(vec![PacketMut::from(wire.as_slice())])
                .is_empty()
        );
    }

    #[test]
    fn session_timers() {
        let k: [u8; 32] = rand::random();
        let session = SessionId::random();
        let now = Instant::now();
        let send = TransmitSession::new(k, session, now);
        let recv = ReceiveSession::new(k, session, now);

        // stale() is keyed on REKEY_AFTER_TIME (120s): not stale before, stale after.
        assert!(!send.stale(now));
        assert!(!send.stale(now + Duration::from_secs(100)));
        assert!(send.stale(now + Duration::from_secs(130)));
        assert!(send.stale(now + Duration::from_secs(250)));

        // expired() is keyed on REJECT_AFTER_TIME (180s): not expired well below the line,
        // expired well above it. 130s sits below 180s (so still live — rekey, driven by
        // stale() at 120s, has fired by now but the session is not yet dead); 250s is above.
        assert!(!send.expired(now));
        assert!(!send.expired(now + Duration::from_secs(100)));
        assert!(!send.expired(now + Duration::from_secs(130)));
        assert!(send.expired(now + Duration::from_secs(250)));

        // ReceiveSession::expired() now uses REJECT_AFTER_TIME_RECV == REJECT_AFTER_TIME (180s),
        // matching the transmit side and the WireGuard spec. (It was a lenient 240s only while the
        // fork lacked a receive-triggered rekey; now that receive-rekey fires at 165s — see below —
        // a live inbound session rehandshakes before the 180s ceiling, so the spec bound is safe.)
        // The recv and send bounds now agree: both live at 130s, both expired at 200s.
        assert!(!recv.expired(now));
        assert!(!recv.expired(now + Duration::from_secs(100)));
        assert!(!recv.expired(now + Duration::from_secs(130)));
        assert!(send.expired(now + Duration::from_secs(200)));
        assert!(recv.expired(now + Duration::from_secs(200)));
        assert!(recv.expired(now + Duration::from_secs(250)));

        // needs_receive_rekey() is keyed on REKEY_AFTER_TIME_RECEIVING (165s = 180 − 10 − 5, Go's
        // keepKeyFreshReceiving threshold): not yet at 130s (still well inside the keypair's life),
        // true at 170s — ~10s before the 180s receive ceiling, so an initiator-side, mostly-inbound
        // session enqueues a fresh handshake before its receive keys hard-expire.
        assert!(!send.needs_receive_rekey(now + Duration::from_secs(130)));
        assert!(!send.needs_receive_rekey(now + Duration::from_secs(160)));
        assert!(send.needs_receive_rekey(now + Duration::from_secs(170)));
    }

    /// Rotation/expiry are VOLUME-aware, not only time-aware (wireguard-go parity): a session that
    /// has sent past `REKEY_AFTER_MESSAGES` is `stale()` (rekey) even when young, and one past
    /// `REJECT_AFTER_MESSAGES` is `expired()` even at t=0 — so the nonce can never reach the u64
    /// ceiling. Seeded directly because the thresholds are otherwise ~2^64 packets away.
    #[test]
    fn rotation_and_expiry_are_volume_aware() {
        let k: [u8; 32] = rand::random();
        let now = Instant::now();

        // Just below the rekey-volume threshold: a fresh session is neither stale nor expired.
        let send = TransmitSession::new(k, SessionId::random(), now);
        send.nonce.set_count(REKEY_AFTER_MESSAGES - 1);
        assert!(
            !send.stale(now),
            "below the volume threshold and young: not stale"
        );
        assert!(!send.expired(now));

        // At/over the rekey-volume threshold (but below reject): stale → rekey, not yet expired.
        let send = TransmitSession::new(k, SessionId::random(), now);
        send.nonce.set_count(REKEY_AFTER_MESSAGES);
        assert!(
            send.stale(now),
            "at REKEY_AFTER_MESSAGES: must rotate even when young"
        );
        assert!(
            !send.expired(now),
            "rekey volume is below the reject ceiling"
        );

        // At the hard reject ceiling: expired even at t=0 (the send session must stop).
        let send = TransmitSession::new(k, SessionId::random(), now);
        send.nonce.set_count(REJECT_AFTER_MESSAGES);
        assert!(
            send.expired(now),
            "at REJECT_AFTER_MESSAGES: must stop sending"
        );
    }

    /// The Go-parity ordering invariant: rekey volume is below reject volume, so a session rotates
    /// before it can hit the hard ceiling. A compile-time check (the values are consts).
    const _: () = assert!(REKEY_AFTER_MESSAGES < REJECT_AFTER_MESSAGES);

    /// The nonce generator clamps at `REJECT_AFTER_MESSAGES` instead of panicking or overflowing
    /// (defense-in-depth on the send path — a panic there can become UB across the FFI boundary).
    /// Past the ceiling the batch yields no further nonces, so the caller drops the packet rather
    /// than emitting an invalid nonce or crashing.
    #[test]
    fn nonce_generator_clamps_at_ceiling_without_panic() {
        let ng = NonceGenerator::default();
        ng.set_count(REJECT_AFTER_MESSAGES - 2);
        // Reserve more than remain: must not panic; the count clamps to REJECT_AFTER_MESSAGES.
        let mut iter = ng.batch(10);
        // Only the two nonces below REJECT_AFTER_MESSAGES are yielded.
        assert_eq!(
            iter.next().map(|n| u64::from(n.counter)),
            Some(REJECT_AFTER_MESSAGES - 2)
        );
        assert_eq!(
            iter.next().map(|n| u64::from(n.counter)),
            Some(REJECT_AFTER_MESSAGES - 1)
        );
        assert_eq!(iter.next().map(|n| u64::from(n.counter)), None);
        assert_eq!(
            ng.count(),
            REJECT_AFTER_MESSAGES,
            "the counter clamps at REJECT_AFTER_MESSAGES"
        );
        // Calling batch at or above the ceiling yields no nonces without overflow.
        assert_eq!(ng.batch(10).next().map(|n| u64::from(n.counter)), None);
        ng.set_count(u64::MAX - 2);
        assert_eq!(ng.batch(10).next().map(|n| u64::from(n.counter)), None);
        assert_eq!(ng.count(), u64::MAX - 2);
    }

    /// A persistent keepalive is an *empty* authenticated packet. Emitting one must NOT push the
    /// session's rotation/expiry clock forward — those track session age from the handshake
    /// (`created`), not the time of the last send (the boringtun `if !src.is_empty()` invariant).
    /// If a keepalive reset the clock it would mask a genuinely dead peer and starve rekey. The
    /// session's staleness/expiry is keyed on `created`, which encryption never touches, so any
    /// number of keepalive sends leaves the `stale`/`expired` schedule byte-for-byte unchanged.
    #[test]
    fn keepalive_does_not_advance_rotation_timers() {
        let k: [u8; 32] = rand::random();
        let session = SessionId::random();
        let now = Instant::now();
        let send = TransmitSession::new(k, session, now);

        // Emit several empty keepalives (the `encapsulate(&[])` path the endpoint uses).
        for _ in 0..5 {
            let mut keepalive = [PacketMut::new(0)];
            send.encrypt(&mut keepalive);
            // It really is an (encrypted) empty payload: header(16) + tag(16), no plaintext body.
            assert_eq!(keepalive[0].len(), size_of::<TransportDataHeader>() + 16);
        }

        // Rotation/expiry are still measured from `created`, exactly as in `session_timers`.
        assert!(!send.stale(now));
        assert!(!send.stale(now + Duration::from_secs(100)));
        assert!(send.stale(now + Duration::from_secs(130)));
        assert!(!send.expired(now + Duration::from_secs(130)));
        assert!(send.expired(now + Duration::from_secs(250)));
    }

    #[test]
    fn parallel_batch_roundtrip_preserves_order_and_rejects_intra_batch_replay() {
        let key: [u8; 32] = [0x5Au8; 32];
        let id = SessionId::from(99);
        let now = Instant::now();
        let send = TransmitSession::new(key, id, now);
        let mut recv = ReceiveSession::new(key, id, now);

        let pool = CryptoPool::get();
        let payload_len = if cfg!(miri) { 128 } else { 1408 };
        let mut pkts: Vec<PacketMut> = (0..64u32)
            .map(|i| {
                let mut p = vec![0x45u8; payload_len];
                p[4..8].copy_from_slice(&i.to_be_bytes());
                PacketMut::from(p)
            })
            .collect();
        let sealed = send.encrypt_slice(&mut pkts);
        assert_eq!(sealed, 64);

        // Save a copy of packet 3 to test intra-batch duplicate counter rejection.
        let dup_wire = pkts[3].clone();

        let decrypted = if let Some(p) = pool {
            // Exercise direct parallel helper regardless of candidate composition.
            let out = recv.decrypt(pkts);
            assert_eq!(out.len(), 64);
            let _ = p;
            out
        } else {
            recv.decrypt(pkts)
        };
        for (i, pkt) in decrypted.iter().enumerate() {
            let tag = u32::from_be_bytes(pkt.as_ref()[4..8].try_into().unwrap());
            assert_eq!(
                tag, i as u32,
                "batch decrypt must preserve exact packet order"
            );
        }

        // Fresh batch containing intra-batch clone + corrupted mid-batch frames.
        let mut batch2: Vec<PacketMut> = (0..16u32)
            .map(|i| {
                let mut p = vec![0x45u8; 128];
                p[4..8].copy_from_slice(&(100 + i).to_be_bytes());
                PacketMut::from(p)
            })
            .collect();
        assert_eq!(send.encrypt_slice(&mut batch2), 16);

        // Clone valid index 2 (counter 66) into index 11, overwrite index 5 with garbage tag,
        // and inject already-seen packet `dup_wire` (counter 3) at index 14.
        let clone_2 = batch2[2].clone();
        batch2.insert(11, clone_2);
        *batch2[5].as_mut().last_mut().unwrap() ^= 0xFF;
        batch2.push(dup_wire);

        let out2 = recv.decrypt(batch2);
        // Original 16 minus corrupted index 5 = 15 authentic unique packets.
        assert_eq!(out2.len(), 15);
        let tags: Vec<u32> = out2
            .iter()
            .map(|p| u32::from_be_bytes(p.as_ref()[4..8].try_into().unwrap()))
            .collect();
        let expected: Vec<u32> = (0..16u32).filter(|&i| i != 5).map(|i| 100 + i).collect();
        assert_eq!(tags, expected);

        // Next clean batch with counter 64+5=69 must not have had window polluted by failures.
        let mut probe = vec![PacketMut::from(&b"after-corrupt"[..]); 16];
        send.encrypt_slice(&mut probe);
        assert_eq!(recv.decrypt(probe).len(), 16);

        // Packets with counter >= REJECT_AFTER_MESSAGES must be rejected in both decrypt_one and decrypt.
        let rustcrypto = ChaCha20Poly1305::new(&key.into());
        let mut bad_ctrs = Vec::new();
        for c in [REJECT_AFTER_MESSAGES, REJECT_AFTER_MESSAGES + 1] {
            let mut body = vec![0x45u8; 32];
            rustcrypto
                .encrypt_in_place(Nonce::from(c).as_ref(), &[], &mut body)
                .unwrap();
            let mut pkt = PacketMut::from(body);
            let hdr = TransportDataHeader {
                receiver_id: id,
                nonce: c.into(),
                ..Default::default()
            };
            pkt.extend_front_from_slice(hdr.as_bytes());
            bad_ctrs.push(pkt);
        }
        assert!(!recv.decrypt_one(&mut bad_ctrs[0].clone()));
        assert!(recv.decrypt(bad_ctrs).is_empty());
    }

    #[test]
    fn compact_sealed_drops_empty_entries_preserving_order() {
        let mut pkts = vec![
            PacketMut::from(&b"a"[..]),
            PacketMut::new(0),
            PacketMut::from(&b"b"[..]),
            PacketMut::new(0),
            PacketMut::from(&b"c"[..]),
        ];
        let kept = compact_sealed(&mut pkts);
        assert_eq!(kept, 3);
        let bodies: Vec<&[u8]> = pkts[..kept].iter().map(PacketMut::as_ref).collect();
        assert_eq!(bodies, vec![&b"a"[..], &b"b"[..], &b"c"[..]]);
    }

    #[test]
    fn oversized_parallel_batch_reuses_scratch_states_and_caps_retained_capacity() {
        let key: [u8; 32] = [0x3Cu8; 32];
        let id = SessionId::from(77);
        let now = Instant::now();
        let send = TransmitSession::new(key, id, now);
        let mut recv = ReceiveSession::new(key, id, now);

        // 192 packets (> INLINE_STATES = 128) with mid-batch corrupt tag and intra-batch duplicate.
        let payload_len = if cfg!(miri) { 64 } else { 1280 };
        let mut batch1: Vec<PacketMut> = (0..192u32)
            .map(|i| {
                let mut p = vec![0x45u8; payload_len];
                p[4..8].copy_from_slice(&i.to_be_bytes());
                PacketMut::from(p)
            })
            .collect();
        assert_eq!(send.encrypt_slice(&mut batch1), 192);
        let dup = batch1[17].clone();
        *batch1[93].as_mut().last_mut().unwrap() ^= 0xAA;
        batch1.insert(140, dup);

        let out1 = if let Some(pool) = CryptoPool::get() {
            let work = batch_effective_work(&batch1);
            recv.decrypt_parallel(batch1, work, pool)
        } else {
            recv.decrypt(batch1)
        };
        assert_eq!(out1.len(), 191);
        for (expected_idx, pkt) in (0..192u32).filter(|&i| i != 93).zip(out1.iter()) {
            let got = u32::from_be_bytes(pkt.as_ref()[4..8].try_into().unwrap());
            assert_eq!(got, expected_idx);
        }

        if CryptoPool::get().is_some() {
            let cap_after_first = recv.inner.get_mut().unwrap().scratch_states.capacity();
            assert!((193..=MAX_RETAINED_SCRATCH_STATES).contains(&cap_after_first));
            let ptr_after_first = recv.inner.get_mut().unwrap().scratch_states.as_ptr();

            // Second 192-packet batch reuses the exact same `scratch_states` backing buffer.
            let mut batch2: Vec<PacketMut> = (0..192)
                .map(|_| PacketMut::from(vec![0x45; payload_len]))
                .collect();
            assert_eq!(send.encrypt_slice(&mut batch2), 192);
            let work2 = batch_effective_work(&batch2);
            let out2 = recv.decrypt_parallel(batch2, work2, CryptoPool::get().unwrap());
            assert_eq!(out2.len(), 192);
            assert_eq!(
                recv.inner.get_mut().unwrap().scratch_states.as_ptr(),
                ptr_after_first
            );

            // Freak batch > MAX_RETAINED_SCRATCH_STATES (512) sheds `scratch_states` after completion.
            let mut huge: Vec<PacketMut> =
                (0..540).map(|_| PacketMut::from(vec![0x45; 64])).collect();
            assert_eq!(send.encrypt_slice(&mut huge), 540);
            let huge_work = batch_effective_work(&huge);
            let out_huge = recv.decrypt_parallel(huge, huge_work, CryptoPool::get().unwrap());
            assert_eq!(out_huge.len(), 540);
            assert_eq!(recv.inner.get_mut().unwrap().scratch_states.capacity(), 0);
        }
    }

    #[test]
    fn duplicate_and_revoked_plaintext_zeroized_before_pool_recycle() {
        let marker = b"SECRET_KEY_MATERIAL_DO_NOT_LEAK!";
        let key: [u8; 32] = [0x5Au8; 32];
        let id = SessionId::from(91);
        let now = Instant::now();
        let send = TransmitSession::new(key, id, now);
        let mut recv = ReceiveSession::new(key, id, now);

        // 1. Exercise 3-phase `decrypt_shared` directly: Phase B ALWAYS opens intra-batch
        //    duplicates into plaintext regardless of `CryptoPool` byte thresholds, and Phase C
        //    MUST zeroize the rejected duplicate plaintext before `truncate(0)` & pool recycle!
        let mut shared_batch = Vec::new();
        ts_packet::pool::acquire_batch_with_space(&mut shared_batch, 8, 32, 512, 32);
        for pkt in &mut shared_batch {
            for chunk in pkt.as_mut().chunks_exact_mut(marker.len()) {
                chunk.copy_from_slice(marker);
            }
        }
        assert_eq!(send.encrypt_slice(&mut shared_batch), 8);
        let dup_wire = shared_batch[0].clone();
        shared_batch.push(dup_wire);

        ZEROIZE_AUDIT_LOG.with(|log| *log.borrow_mut() = Some(Vec::new()));
        let accepted = recv.decrypt_shared(shared_batch);
        assert_eq!(accepted.len(), 8);

        let dup_audit = ZEROIZE_AUDIT_LOG.with(|log| log.borrow_mut().take().unwrap());
        assert_eq!(
            dup_audit.len(),
            1,
            "Phase C of decrypt_shared must zeroize the 1 rejected duplicate plaintext"
        );
        assert!(
            dup_audit[0].0,
            "rejected duplicate in decrypt_shared must have contained decrypted nonzero plaintext before zeroize"
        );
        assert_eq!(
            dup_audit[0].1.len(),
            512,
            "rejected duplicate must have been AEAD-opened (header & 16B tag stripped) before Phase C zeroization"
        );
        assert!(
            dup_audit[0].1.iter().all(|&b| b == 0),
            "every byte of rejected duplicate plaintext must be zeroized prior to truncate & pool recycle"
        );

        // 2. Verify `zeroize_and_recycle_vec` (used on session revocation in `commit_recv_single_session`).
        ZEROIZE_AUDIT_LOG.with(|log| *log.borrow_mut() = Some(Vec::new()));
        zeroize_and_recycle_vec(accepted);
        let rev_audit = ZEROIZE_AUDIT_LOG.with(|log| log.borrow_mut().take().unwrap());
        assert_eq!(rev_audit.len(), 8);
        for (had_nz, zeroed) in &rev_audit {
            assert!(*had_nz);
            assert_eq!(zeroed.len(), 512);
            assert!(zeroed.iter().all(|&b| b == 0));
        }

        // 3. Also exercise `recv.decrypt` above the 36 KiB parallel threshold (`36 * 1280 B > 36 KiB`
        //    under both default and `ring-aead` builds) with an intra-batch duplicate.
        let payload_len = if cfg!(miri) { 64 } else { 1280 };
        let count = if cfg!(miri) { 4 } else { 36 };
        let mut par_batch = Vec::new();
        ts_packet::pool::acquire_batch_with_space(&mut par_batch, count, 32, payload_len, 32);
        for pkt in &mut par_batch {
            for chunk in pkt.as_mut().chunks_exact_mut(marker.len()) {
                chunk.copy_from_slice(marker);
            }
        }
        assert_eq!(send.encrypt_slice(&mut par_batch), count);
        let par_dup = par_batch[3].clone();
        par_batch.push(par_dup);

        ZEROIZE_AUDIT_LOG.with(|log| *log.borrow_mut() = Some(Vec::new()));
        let par_accepted = recv.decrypt(par_batch);
        assert_eq!(par_accepted.len(), count);
        let par_audit = ZEROIZE_AUDIT_LOG.with(|log| log.borrow_mut().take().unwrap());
        assert_eq!(par_audit.len(), 1);
        assert!(par_audit[0].1.iter().all(|&b| b == 0));
    }

    #[test]
    fn phase_c_rejected_plaintext_still_zeroized_after_compaction_swap_while_phase_a_reject_skips()
    {
        let now = Instant::now();
        let key = [0x51u8; 32];
        let id = SessionId::from(99);
        let send = TransmitSession::new(key, id, now);
        let recv = ReceiveSession::new(key, id, now);

        let make_plain = |fill: u8| {
            let mut p = PacketMut::with_space(32, 256, 32);
            p.as_mut().fill(fill);
            p
        };
        let mut valid = vec![make_plain(0xAA), make_plain(0xBB)];
        assert_eq!(send.encrypt_slice(&mut valid), 2);
        let pkt0 = valid[0].clone();
        // Slot 1: intra-batch duplicate of counter 0 -> passes Phase A, opens to LIVE PLAINTEXT
        // `0xAA` in Phase B, then rejected in Phase C and swapped into tail when slot 3 compacts!
        let pkt1_dup_plaintext = valid[0].clone();
        // Slot 2: bogus truncated header -> rejected in Phase A (`PackedSlotState::REJECT`,
        // untouched non-zero wire bytes that never entered AEAD open).
        let pkt2_phase_a_reject = PacketMut::from(&[0xEEu8; 7]);
        // Slot 3: valid counter 1 -> accepted in Phase C (`write = 1 != read = 3` -> swaps with slot 1!).
        let pkt3 = valid[1].clone();

        ZEROIZE_AUDIT_LOG.with(|log| *log.borrow_mut() = Some(Vec::new()));
        let out = recv.decrypt_shared(vec![
            pkt0,
            pkt1_dup_plaintext,
            pkt2_phase_a_reject,
            pkt3,
        ]);
        assert_eq!(out.len(), 2);
        assert!(out[0].as_ref().iter().all(|&b| b == 0xAA));
        assert!(out[1].as_ref().iter().all(|&b| b == 0xBB));

        let audit = ZEROIZE_AUDIT_LOG.with(|log| log.borrow_mut().take().unwrap());
        assert_eq!(
            audit.len(),
            1,
            "must zeroize ONLY the 1 Phase-C-rejected plaintext packet (skipping Phase-A REJECT); got {} zeroize calls",
            audit.len()
        );
        assert!(
            audit[0].0 && audit[0].1.len() == 256 && audit[0].1.iter().all(|&b| b == 0),
            "swapped Phase-C-rejected 256B plaintext must be completely zeroized"
        );

        // Exercise `precheck_bucket` + `open_slot` + `accept_bucket` (mixed-peer Phase A/B/C path):
        let recv_bucket = ReceiveSession::new(key, id, now);
        let mut bucket_pkts = vec![
            valid[0].clone(),
            valid[0].clone(),
            PacketMut::from(&[0xEEu8; 7]),
            valid[1].clone(),
        ];
        let mut bucket_states = Vec::new();
        let (cands, _) = recv_bucket.precheck_bucket(&mut bucket_pkts, &mut bucket_states);
        assert_eq!(cands, 3);
        for (pkt, st) in bucket_pkts.iter_mut().zip(bucket_states.iter_mut()) {
            recv_bucket.open_slot(st, pkt);
        }
        ZEROIZE_AUDIT_LOG.with(|log| *log.borrow_mut() = Some(Vec::new()));
        recv_bucket.accept_bucket(&mut bucket_pkts, &mut bucket_states);
        assert_eq!(bucket_pkts.len(), 2);
        let bucket_audit = ZEROIZE_AUDIT_LOG.with(|log| log.borrow_mut().take().unwrap());
        assert_eq!(
            bucket_audit.len(),
            1,
            "accept_bucket must zeroize ONLY Phase-C-rejected plaintext and skip Phase-A REJECT"
        );
        assert!(bucket_audit[0].0 && bucket_audit[0].1.iter().all(|&b| b == 0));

        // Exercise `recv.decrypt` above the 36 KiB multi-core `decrypt_parallel_with_state`
        // threshold with BOTH an intra-batch duplicate plaintext AND a Phase-A `REJECT` packet:
        let par_send = TransmitSession::new(key, id, now);
        let mut par_recv = ReceiveSession::new(key, id, now);
        let count = if cfg!(miri) { 4 } else { 36 };
        let mut par_pkts: Vec<PacketMut> = (0..count)
            .map(|_| {
                let mut p = PacketMut::with_space(32, 1280, 32);
                p.as_mut().fill(0x5C);
                p
            })
            .collect();
        assert_eq!(par_send.encrypt_slice(&mut par_pkts), count);
        let dup_plain = par_pkts[0].clone();
        par_pkts.insert(1, dup_plain);
        par_pkts.insert(2, PacketMut::from(&[0xEEu8; 7]));
        ZEROIZE_AUDIT_LOG.with(|log| *log.borrow_mut() = Some(Vec::new()));
        let par_out = par_recv.decrypt(par_pkts);
        assert_eq!(par_out.len(), count);
        let par_audit = ZEROIZE_AUDIT_LOG.with(|log| log.borrow_mut().take().unwrap());
        assert_eq!(
            par_audit.len(),
            1,
            "parallel decrypt must zeroize ONLY Phase-C-rejected plaintext and skip Phase-A REJECT"
        );
        assert!(par_audit[0].0 && par_audit[0].1.iter().all(|&b| b == 0));
    }
}
