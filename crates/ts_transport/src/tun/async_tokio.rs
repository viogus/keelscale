use core::fmt;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};
use std::{io::ErrorKind, string::String, sync::Mutex, vec::Vec};

#[cfg(target_os = "linux")]
use bytes::BytesMut;
use ts_packet::PacketMut;

#[cfg(target_os = "linux")]
use super::offload::{
    GroBuffer, GroTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN, estimate_rx_slots, handle_gro,
    handle_virtio_read_packets,
};
use super::{AsyncTunDevice, Error, MAX_TUN_QUEUES};

/// Leading headroom reserved on TUN reads so `ts_tunnel` can prepend the 16-byte WireGuard
/// transport header (plus optional framing) in O(1) without shifting or reallocating.
const TUN_HEADROOM: usize = 32;
/// Trailing capacity reserved on TUN reads so `ts_tunnel` can append up to 15-byte WireGuard
/// zero-padding plus the 16-byte Poly1305 tag without reallocating.
const TUN_TAILROOM: usize = 32;
/// Maximum packets drained from the nonblocking TUN fd per readiness wakeup.
const MAX_TUN_BATCH: usize = 64;
/// Standard-MTU GSO segment slots (`0..256`), sufficient for every GSO packet with `gso_size >= 256B`.
#[cfg(target_os = "linux")]
const INITIAL_STD_OFFLOAD_SLOTS: usize = 256;
/// Extended RX GSO slots (`ceil(65535 / 48) = 1366`) covering tiny peer TCP MSS values (`48..255B`).
#[cfg(target_os = "linux")]
const MAX_RX_OFFLOAD_SLOTS: usize = 1408;
/// Tail slot capacity for segments when `gso_size < 256B` (headers + payload <= 512B).
#[cfg(target_os = "linux")]
const SMALL_GSO_SLOT_LEN: usize = 512;
#[cfg(target_os = "linux")]
const GRO_BUF_CAP: usize = 2 * VIRTIO_NET_HDR_LEN + 65535;
/// Global ceiling on warm 64 KiB GRO head buffers retained across all active queues of an
/// [`AsyncTunTransport`] (`<= 2 MiB` total, trimmed back to zero after `WARM_GRO_IDLE_TRIM`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const MAX_WARM_GRO_HEADS: usize = 32;
/// Idle timeout after which warm 64 KiB GRO head buffers are released back to the allocator.
#[cfg(target_os = "linux")]
const WARM_GRO_IDLE_TRIM: Duration = Duration::from_secs(10);

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[inline]
pub(crate) const fn per_queue_max_warm_gro_heads(queue_count: usize) -> usize {
    let q = if queue_count == 0 {
        1
    } else if queue_count > MAX_TUN_QUEUES {
        MAX_TUN_QUEUES
    } else {
        queue_count
    };
    let div = MAX_WARM_GRO_HEADS / q;
    if div < 4 { 4 } else { div }
}

/// Deterministic zero-allocation inner IP/L4 flow hash selecting a TUN TX queue in
/// `0..queue_count`.
///
/// Maps non-fragmented TCP/UDP/SCTP packets by `(src_ip, dst_ip, proto, sport, dport)` and
/// fragmented IPv4/IPv6 datagrams (including the first fragment carrying `MF=1` or an IPv6
/// Fragment Extension Header) by `(src_ip, dst_ip, proto)` so all fragments of a datagram and
/// all segments of a L4 flow land on the exact same TUN queue in FIFO order.
#[inline]
pub fn select_tun_tx_queue(pkt: &[u8], queue_count: usize) -> usize {
    if queue_count <= 1 || pkt.len() < 20 {
        return 0;
    }

    #[inline]
    fn mix64(h: u64, x: u64) -> u64 {
        (h ^ x).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }

    #[inline]
    fn finish64(mut h: u64) -> u64 {
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^ (h >> 31)
    }

    let version = pkt[0] >> 4;
    let mut h = 0x517c_c1b7_2722_0a95u64;
    if version == 4 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return 0;
        }
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        // Co-locate BOTH first fragment (`MF = 0x2000, offset = 0`) and tail fragments (`offset > 0`)
        // on the 3-tuple `(src, dst, proto)` without L4 ports.
        let is_fragment = (flags_frag & 0x3fff) != 0;
        let proto = pkt[9];
        let src = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        let dst = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        let ports = if !is_fragment && matches!(proto, 6 | 17 | 132) && pkt.len() >= ihl + 4 {
            u32::from_be_bytes([pkt[ihl], pkt[ihl + 1], pkt[ihl + 2], pkt[ihl + 3]])
        } else {
            0
        };
        h = mix64(h, (u64::from(src) << 32) | u64::from(dst));
        h = mix64(h, (u64::from(proto) << 32) | u64::from(ports));
        (finish64(h) as usize) % queue_count
    } else if version == 6 && pkt.len() >= 40 {
        let s0 = u64::from_be_bytes([
            pkt[8], pkt[9], pkt[10], pkt[11], pkt[12], pkt[13], pkt[14], pkt[15],
        ]);
        let s1 = u64::from_be_bytes([
            pkt[16], pkt[17], pkt[18], pkt[19], pkt[20], pkt[21], pkt[22], pkt[23],
        ]);
        let d0 = u64::from_be_bytes([
            pkt[24], pkt[25], pkt[26], pkt[27], pkt[28], pkt[29], pkt[30], pkt[31],
        ]);
        let d1 = u64::from_be_bytes([
            pkt[32], pkt[33], pkt[34], pkt[35], pkt[36], pkt[37], pkt[38], pkt[39],
        ]);
        h = mix64(h, s0);
        h = mix64(h, s1);
        h = mix64(h, d0);
        h = mix64(h, d1);

        let mut next_hdr = pkt[6];
        let mut off = 40usize;
        let mut is_fragment = false;
        for _ in 0..4 {
            match next_hdr {
                // Hop-by-Hop (0), Routing (43), Destination Options (60)
                0 | 43 | 60 => {
                    if pkt.len() < off + 2 {
                        break;
                    }
                    let ext_len = (usize::from(pkt[off + 1]) + 1) * 8;
                    if pkt.len() < off + ext_len {
                        break;
                    }
                    next_hdr = pkt[off];
                    off += ext_len;
                }
                // IPv6 Fragment Header (fixed 8 bytes): omit L4 ports for all fragments!
                44 => {
                    is_fragment = true;
                    if pkt.len() >= off + 8 {
                        next_hdr = pkt[off];
                        off += 8;
                    }
                    break;
                }
                _ => break,
            }
        }
        let ports = if !is_fragment && matches!(next_hdr, 6 | 17 | 132) && pkt.len() >= off + 4 {
            u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]])
        } else {
            0
        };
        h = mix64(h, (u64::from(next_hdr) << 32) | u64::from(ports));
        (finish64(h) as usize) % queue_count
    } else {
        0
    }
}

/// Trim trailing WireGuard 16-byte AEAD zero-padding down to the exact IP header total length.
///
/// Linux GRO rejects any segment whose `buf.len() != ip_total_len`; trimming trailing pad bytes
/// allows kernel-style TCP/UDP coalescing in userspace before writing to the TUN device.
fn trim_ip_padding(packet: &mut PacketMut) {
    let b = packet.as_ref();
    if b.len() >= 20 && (b[0] >> 4) == 4 {
        let ihl = ((b[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([b[2], b[3]]) as usize;
        if ihl >= 20 && total_len >= ihl && total_len < b.len() {
            packet.truncate(total_len);
        }
    } else if b.len() >= 40 && (b[0] >> 4) == 6 {
        let payload_len = u16::from_be_bytes([b[4], b[5]]) as usize;
        if let Some(total_len) = 40usize.checked_add(payload_len)
            && total_len < b.len()
        {
            packet.truncate(total_len);
        }
    }
}

#[cfg(target_os = "linux")]
enum GroSlotBuf {
    /// Uncoalesced packet operating directly in-place on the decrypted `PacketMut` (zero copy).
    Packet(PacketMut),
    /// Promoted flow-head buffer holding a warm 64 KiB `BytesMut`.
    Coalesced(BytesMut),
}

#[cfg(target_os = "linux")]
type WarmHeads = Vec<(BytesMut, Instant)>;

#[cfg(target_os = "linux")]
fn take_expired_warm_heads(heads: &mut WarmHeads, now: Instant) -> WarmHeads {
    if heads.is_empty() || now.saturating_duration_since(heads[0].1) < WARM_GRO_IDLE_TRIM {
        return Vec::new();
    }
    if now.saturating_duration_since(heads[heads.len() - 1].1) >= WARM_GRO_IDLE_TRIM {
        return core::mem::take(heads);
    }
    let cutoff =
        heads.partition_point(|(_, ts)| now.saturating_duration_since(*ts) >= WARM_GRO_IDLE_TRIM);
    heads.drain(..cutoff).collect()
}

#[cfg(target_os = "linux")]
fn next_warm_head_expiry(heads: &[(BytesMut, Instant)], now: Instant) -> Option<Duration> {
    let (_, oldest) = heads.first()?;
    let age = now.saturating_duration_since(*oldest);
    Some(
        WARM_GRO_IDLE_TRIM
            .saturating_sub(age)
            .max(Duration::from_millis(1)),
    )
}

#[cfg(target_os = "linux")]
struct GroSlot {
    buf: GroSlotBuf,
}

#[cfg(target_os = "linux")]
impl GroSlot {
    #[inline]
    fn from_packet(mut pkt: PacketMut) -> Self {
        pkt.grow_front(VIRTIO_NET_HDR_LEN);
        Self {
            buf: GroSlotBuf::Packet(pkt),
        }
    }

    #[inline]
    fn into_buf(self) -> GroSlotBuf {
        self.buf
    }

    fn promote_to_coalesced(&mut self, warm_heads: &mut WarmHeads) -> &mut BytesMut {
        if let GroSlotBuf::Coalesced(ref mut buf) = self.buf {
            return buf;
        }
        let mut head = warm_heads
            .pop()
            .map(|(b, _)| b)
            .unwrap_or_else(|| BytesMut::with_capacity(GRO_BUF_CAP));
        head.clear();
        if head.capacity() < GRO_BUF_CAP {
            head.reserve(GRO_BUF_CAP);
        }
        let old = core::mem::replace(&mut self.buf, GroSlotBuf::Coalesced(head));
        if let GroSlotBuf::Packet(pkt) = old {
            if let GroSlotBuf::Coalesced(ref mut dst) = self.buf {
                dst.extend_from_slice(pkt.as_ref());
            }
            ts_packet::pool::recycle_packet(pkt);
        }
        match self.buf {
            GroSlotBuf::Coalesced(ref mut buf) => buf,
            GroSlotBuf::Packet(_) => unreachable!(),
        }
    }
}

#[cfg(target_os = "linux")]
impl AsRef<[u8]> for GroSlot {
    fn as_ref(&self) -> &[u8] {
        match &self.buf {
            GroSlotBuf::Packet(pkt) => pkt.as_ref(),
            GroSlotBuf::Coalesced(buf) => buf.as_ref(),
        }
    }
}

#[cfg(target_os = "linux")]
impl AsMut<[u8]> for GroSlot {
    fn as_mut(&mut self) -> &mut [u8] {
        match &mut self.buf {
            GroSlotBuf::Packet(pkt) => pkt.as_mut(),
            GroSlotBuf::Coalesced(buf) => buf.as_mut(),
        }
    }
}

#[cfg(target_os = "linux")]
impl GroBuffer for GroSlot {
    type Pool = WarmHeads;

    fn buf_capacity(&self) -> usize {
        // Advertise capacity up to 64 KiB so GRO accepts coalescing into an unpromoted `Packet`
        // slot and promotes it on the first `buf_extend_from_slice` into a warm 64 KiB head buffer.
        let cap = match &self.buf {
            GroSlotBuf::Packet(pkt) => pkt.capacity(),
            GroSlotBuf::Coalesced(buf) => buf.capacity(),
        };
        cap.max(GRO_BUF_CAP)
    }

    fn buf_extend_from_slice(&mut self, src: &[u8], pool: &mut WarmHeads) {
        self.promote_to_coalesced(pool).extend_from_slice(src);
    }
}

#[cfg(target_os = "linux")]
struct LinuxRxOffload {
    orig_buf: Vec<u8>,
    raw_slots: Vec<BytesMut>,
    slot_len: usize,
    last_used: Instant,
}

#[cfg(target_os = "linux")]
impl LinuxRxOffload {
    fn new(mtu: usize) -> Self {
        let slot_len = mtu.max(1600);
        // Allocate RX offload buffers lazily on first read instead of eagerly touching 1,408
        // slots (~1.1 MiB RSS) at startup on every Linux node.
        Self {
            orig_buf: Vec::new(),
            raw_slots: Vec::new(),
            slot_len,
            last_used: Instant::now(),
        }
    }

    fn ensure_orig_buf(&mut self) {
        if self.orig_buf.is_empty() {
            self.orig_buf.resize(VIRTIO_NET_HDR_LEN + 65536, 0);
        }
    }

    fn prepare_raw_slots(&mut self, needed: usize) {
        if needed <= 1 {
            // Non-GSO frames (`needed == 1`) acquire their exact small/MTU buffer directly inside
            // `handle_virtio_read_packets` without pre-popping an MTU slot.
            return;
        }
        let std_min_cap = TUN_HEADROOM + self.slot_len + TUN_TAILROOM;
        if needed <= INITIAL_STD_OFFLOAD_SLOTS {
            let missing = needed.saturating_sub(self.raw_slots.len());
            if missing > 0 {
                ts_packet::pool::acquire_raw_batch(&mut self.raw_slots, missing, std_min_cap);
            }
        } else {
            let std_target = INITIAL_STD_OFFLOAD_SLOTS.min(needed);
            let std_missing = std_target.saturating_sub(self.raw_slots.len());
            if std_missing > 0 {
                ts_packet::pool::acquire_raw_batch(&mut self.raw_slots, std_missing, std_min_cap);
            }
            let small_cap = TUN_HEADROOM + SMALL_GSO_SLOT_LEN + TUN_TAILROOM;
            while self.raw_slots.len() < needed {
                self.raw_slots.push(BytesMut::with_capacity(small_cap));
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct TxStagingGuard<'a>(&'a mut LinuxTxOffload);

#[cfg(target_os = "linux")]
impl Drop for TxStagingGuard<'_> {
    fn drop(&mut self) {
        self.0.recycle_scratch.clear();
        let now = Instant::now();
        let expired = take_expired_warm_heads(&mut self.0.warm_heads, now);
        let ts = self
            .0
            .warm_heads
            .last()
            .map_or(now, |(_, last)| now.max(*last));
        let max_warm_heads = self.0.max_warm_heads;
        for slot in self.0.staging.drain(..) {
            match slot.into_buf() {
                GroSlotBuf::Coalesced(mut buf) => {
                    if self.0.warm_heads.len() < max_warm_heads && buf.capacity() >= GRO_BUF_CAP {
                        buf.clear();
                        self.0.warm_heads.push((buf, ts));
                    }
                }
                GroSlotBuf::Packet(pkt) => {
                    self.0.recycle_scratch.push(pkt);
                }
            }
        }
        drop(expired);
        if !self.0.recycle_scratch.is_empty() {
            ts_packet::pool::recycle_batch(self.0.recycle_scratch.drain(..));
        } else {
            let _ = ts_packet::pool::maybe_trim_idle();
        }
    }
}

#[cfg(target_os = "linux")]
struct LinuxTxOffload {
    gro_table: GroTable,
    staging: Vec<GroSlot>,
    recycle_scratch: Vec<PacketMut>,
    warm_heads: WarmHeads,
    max_warm_heads: usize,
}

#[cfg(target_os = "linux")]
impl LinuxTxOffload {
    fn new(max_warm_heads: usize) -> Self {
        Self {
            gro_table: GroTable::new(),
            staging: Vec::new(),
            recycle_scratch: Vec::new(),
            warm_heads: Vec::new(),
            max_warm_heads,
        }
    }

    fn maybe_trim_idle(&mut self) -> Option<Duration> {
        let now = Instant::now();
        let expired = take_expired_warm_heads(&mut self.warm_heads, now);
        let next_warm = next_warm_head_expiry(&self.warm_heads, now);
        drop(expired);
        let next_pool = ts_packet::pool::maybe_trim_idle();
        match (next_warm, next_pool) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

struct TunQueue {
    device: AsyncTunDevice,
    /// Stashes the unused `WouldBlock`-terminating read buffer across plain `recv_many` calls.
    scratch: Mutex<Option<PacketMut>>,
    #[cfg(target_os = "linux")]
    rx_offload: Option<tokio::sync::Mutex<LinuxRxOffload>>,
    #[cfg(target_os = "linux")]
    tx_offload: Option<tokio::sync::Mutex<LinuxTxOffload>>,
}

/// Asynchronous TUN transport exposed as a network interface on the local machine.
///
/// Supports `1..=MAX_TUN_QUEUES` independent kernel queues (`IFF_MULTI_QUEUE` on Linux), each
/// owning disjoint `AsyncTunDevice`, `LinuxRxOffload`, and `LinuxTxOffload` state so concurrent
/// multi-core readers and flow-hashed writers experience zero cross-queue lock contention.
pub struct AsyncTunTransport {
    queues: Vec<TunQueue>,
    mtu: usize,
    #[cfg(target_os = "linux")]
    offload: bool,
}

impl fmt::Debug for AsyncTunTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncTunTransport")
            .field("device", &self.queues[0].device.name())
            .field("queues", &self.queues.len())
            .finish()
    }
}

#[cfg(target_os = "linux")]
fn build_tun_devices(
    config: &super::Config,
    try_offload: bool,
    queues: usize,
) -> Result<(Vec<AsyncTunDevice>, bool), Error> {
    let build_once = |with_offload: bool| {
        AsyncTunDevice::open_queues(
            Some(&config.name),
            config.mtu.get(),
            with_offload,
            Some(config.prefix),
            config.prefix_v6,
            queues,
        )
    };

    if try_offload {
        match build_once(true) {
            Ok(devs) => return Ok((devs, true)),
            Err(Error::RootUserRequired) => return Err(Error::RootUserRequired),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "TUN IFF_VNET_HDR offload setup failed; falling back to plain TUN"
                );
            }
        }
    }

    match build_once(false) {
        Ok(devs) => Ok((devs, false)),
        Err(e) => Err(e),
    }
}

#[cfg(not(target_os = "linux"))]
fn build_tun_devices(
    config: &super::Config,
    _try_offload: bool,
    queues: usize,
) -> Result<(Vec<AsyncTunDevice>, bool), Error> {
    let devs = AsyncTunDevice::open_queues(
        Some(&config.name),
        config.mtu.get(),
        false,
        Some(config.prefix),
        config.prefix_v6,
        queues,
    )?;
    Ok((devs, false))
}

impl AsyncTunTransport {
    /// Create a new single-queue async TUN transport on the local machine. Requires root
    /// permissions (`CAP_NET_ADMIN`) to call.
    pub fn new(config: &super::Config) -> Result<Self, Error> {
        Self::new_with_queues(config, 1)
    }

    /// Create a new async TUN transport with up to `queues` (`1..=MAX_TUN_QUEUES`) parallel
    /// kernel queues (`IFF_MULTI_QUEUE` on Linux; 1 queue on macOS/FreeBSD).
    ///
    /// Callers configuring `queues > 1` must drain every queue `0..self.queue_count()` via
    /// [`Self::recv_batch_queue_into`] so kernel flow-hashed inbound packets on all queues are
    /// serviced.
    pub fn new_with_queues(config: &super::Config, queues: usize) -> Result<Self, Error> {
        let mtu = usize::from(config.mtu.get());
        let requested_queues = queues.clamp(1, MAX_TUN_QUEUES);
        let want_offload = cfg!(target_os = "linux")
            && std::env::var("KEEL_DISABLE_TUN_OFFLOAD").as_deref() != Ok("1");

        let (devs, offload) = build_tun_devices(config, want_offload, requested_queues)?;
        debug_assert!(!devs.is_empty(), "open_queues always returns >= 1 device");
        let actual_queues = devs.len();
        #[cfg(target_os = "linux")]
        let max_warm_heads = per_queue_max_warm_gro_heads(actual_queues);
        tracing::info!(
            tun = %devs[0].name(),
            mtu,
            offload,
            queues = actual_queues,
            "TUN device initialized"
        );
        #[cfg(not(target_os = "linux"))]
        let _ = offload;

        let mut tun_queues = Vec::with_capacity(actual_queues);
        for dev in devs {
            tun_queues.push(TunQueue {
                device: dev,
                scratch: Mutex::new(None),
                #[cfg(target_os = "linux")]
                rx_offload: offload.then(|| tokio::sync::Mutex::new(LinuxRxOffload::new(mtu))),
                #[cfg(target_os = "linux")]
                tx_offload: offload
                    .then(|| tokio::sync::Mutex::new(LinuxTxOffload::new(max_warm_heads))),
            });
        }

        Ok(Self {
            queues: tun_queues,
            mtu,
            #[cfg(target_os = "linux")]
            offload,
        })
    }

    /// Number of active kernel TUN queues (`>= 1`).
    #[inline]
    pub fn queue_count(&self) -> usize {
        self.queues.len()
    }

    /// Deterministic zero-allocation inner IP/L4 flow hash selecting a TUN TX queue in
    /// `0..self.queue_count()`.
    #[inline]
    pub fn select_tx_queue(&self, pkt: &[u8]) -> usize {
        select_tun_tx_queue(pkt, self.queues.len())
    }

    /// Reports the name of the TUN device.
    pub fn name(&self) -> String {
        let name = self.queues[0].device.name();
        if name.is_empty() {
            "<unnamed tun device>".into()
        } else {
            name.into()
        }
    }

    /// Releases idle warm GRO head buffers, leftover RX offload slots, and expired pooled packet
    /// buffers across all queues back to the allocator. Returns the remaining duration until the
    /// next retained buffer expires, or `None` when all pools are empty.
    pub async fn trim_idle_buffers(&self) -> Option<std::time::Duration> {
        #[cfg(target_os = "linux")]
        {
            #[inline]
            fn min_opt(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
                match (a, b) {
                    (Some(x), Some(y)) => Some(x.min(y)),
                    (x, y) => x.or(y),
                }
            }

            let mut next_due: Option<Duration> = None;
            let mut trimmed_pool = false;
            for q in &self.queues {
                if let Some(rx_lock) = &q.rx_offload {
                    match rx_lock.try_lock() {
                        Ok(mut rx) if !rx.raw_slots.is_empty() => {
                            let now = Instant::now();
                            let age = now.saturating_duration_since(rx.last_used);
                            if age >= WARM_GRO_IDLE_TRIM {
                                rx.raw_slots.clear();
                                rx.raw_slots.shrink_to_fit();
                            } else {
                                next_due = min_opt(
                                    next_due,
                                    Some(
                                        WARM_GRO_IDLE_TRIM
                                            .saturating_sub(age)
                                            .max(Duration::from_millis(1)),
                                    ),
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            next_due = min_opt(next_due, Some(WARM_GRO_IDLE_TRIM));
                        }
                    }
                }
                if let Some(tx_lock) = &q.tx_offload {
                    match tx_lock.try_lock() {
                        Ok(mut tx) => {
                            next_due = min_opt(next_due, tx.maybe_trim_idle());
                            trimmed_pool = true;
                        }
                        Err(_) => {
                            next_due = min_opt(next_due, Some(WARM_GRO_IDLE_TRIM));
                        }
                    }
                }
            }
            if !trimmed_pool {
                next_due = min_opt(next_due, ts_packet::pool::maybe_trim_idle());
            }
            next_due
        }
        #[cfg(not(target_os = "linux"))]
        ts_packet::pool::maybe_trim_idle()
    }

    /// Read a batch of TUN packets from queue `0` directly into caller-owned `out`.
    pub async fn recv_batch_into(&self, out: &mut Vec<PacketMut>) -> Result<(), Error> {
        self.recv_batch_queue_into(0, out).await
    }

    /// Read a batch of TUN packets from `queue_idx` (`0..self.queue_count()`) directly into
    /// caller-owned `out` without cross-queue lock contention.
    pub async fn recv_batch_queue_into(
        &self,
        queue_idx: usize,
        out: &mut Vec<PacketMut>,
    ) -> Result<(), Error> {
        let queue = &self.queues[queue_idx % self.queues.len()];
        #[cfg(target_os = "linux")]
        if self.offload
            && let Some(res) = Self::recv_many_offload_queue_into(queue, out).await
        {
            return res;
        }
        let start_len = out.len();
        let mut first_err: Option<Error> = None;
        for item in self.recv_many_queue(queue).await {
            match item {
                Ok(pkt) => out.push(pkt),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if out.len() == start_len
            && let Some(err) = first_err
        {
            Err(err)
        } else {
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    async fn recv_many_offload_queue_into(
        queue: &TunQueue,
        out: &mut Vec<PacketMut>,
    ) -> Option<Result<(), Error>> {
        let rx_lock = queue.rx_offload.as_ref()?;
        let start_len = out.len();
        let mut pending_err: Option<Error> = None;
        loop {
            let mut guard = match queue.device.wait_ready_read().await {
                Ok(g) => g,
                Err(e) => {
                    pending_err = Some(e.into());
                    break;
                }
            };
            let mut rx = rx_lock.lock().await;
            rx.ensure_orig_buf();
            let mut saw_eof = false;
            let mut hit_would_block = false;
            while out.len() - start_len < MAX_TUN_BATCH {
                match guard.try_io(|fd_ref| fd_ref.get_ref().try_recv(&mut rx.orig_buf)) {
                    Ok(Ok(0)) => {
                        saw_eof = true;
                        break;
                    }
                    Ok(Ok(raw_len)) => {
                        rx.last_used = Instant::now();
                        let needed =
                            estimate_rx_slots(&rx.orig_buf[..raw_len], MAX_RX_OFFLOAD_SLOTS);
                        rx.prepare_raw_slots(needed);
                        let LinuxRxOffload {
                            orig_buf,
                            raw_slots,
                            slot_len,
                            ..
                        } = &mut *rx;
                        let max_seg_cap = if needed > INITIAL_STD_OFFLOAD_SLOTS {
                            (*slot_len).max(SMALL_GSO_SLOT_LEN)
                        } else {
                            *slot_len
                        };
                        let res = handle_virtio_read_packets(
                            &mut orig_buf[..raw_len],
                            raw_slots,
                            max_seg_cap,
                            TUN_HEADROOM,
                            TUN_TAILROOM,
                            out,
                        );
                        match res {
                            Ok(_n) => {
                                if needed > INITIAL_STD_OFFLOAD_SLOTS {
                                    raw_slots.clear();
                                    raw_slots.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                }
                            }
                            Err(e) => {
                                if needed > INITIAL_STD_OFFLOAD_SLOTS {
                                    raw_slots.clear();
                                    raw_slots.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                }
                                tracing::debug!(error = %e, "dropping invalid TUN offload RX frame");
                                continue;
                            }
                        }
                    }
                    Ok(Err(e)) if e.kind() == ErrorKind::InvalidInput => {
                        tracing::debug!(error = %e, "dropping invalid TUN offload RX frame");
                        continue;
                    }
                    Ok(Err(e)) => {
                        pending_err = Some(e.into());
                        break;
                    }
                    Err(_would_block) => {
                        hit_would_block = true;
                        break;
                    }
                }
            }
            if !hit_would_block && !saw_eof && out.len() - start_len >= MAX_TUN_BATCH {
                guard.retain_ready();
            }
            if out.len() > start_len || saw_eof || pending_err.is_some() {
                break;
            }
        }
        if out.len() == start_len
            && let Some(err) = pending_err
        {
            Some(Err(err))
        } else {
            Some(Ok(()))
        }
    }

    #[cfg(target_os = "linux")]
    async fn recv_many_offload(&self) -> Option<std::vec::IntoIter<Result<PacketMut, Error>>> {
        let queue = &self.queues[0];
        queue.rx_offload.as_ref()?;
        let mut pkts = Vec::with_capacity(MAX_TUN_BATCH);
        match Self::recv_many_offload_queue_into(queue, &mut pkts).await? {
            Ok(()) => Some(pkts.into_iter().map(Ok).collect::<Vec<_>>().into_iter()),
            Err(e) => Some(std::vec![Err(e)].into_iter()),
        }
    }

    async fn recv_many_queue<'a>(
        &'a self,
        queue: &'a TunQueue,
    ) -> impl Iterator<Item = Result<PacketMut, Error>> + 'a {
        let mut guard = match queue.device.wait_ready_read().await {
            Ok(g) => Some(g),
            Err(e) => return TunPlainRecvIter::Err(Some(Err(e.into()))),
        };
        let mtu = self.mtu;
        let mut count = 0usize;

        TunPlainRecvIter::Iter(
            core::iter::from_fn(move || {
                let g = guard.as_mut()?;
                if count >= MAX_TUN_BATCH {
                    g.retain_ready();
                    guard = None;
                    return None;
                }

                let mut buf = queue
                    .scratch
                    .lock()
                    .ok()
                    .and_then(|mut s| s.take())
                    .filter(|b| b.len() == mtu)
                    .unwrap_or_else(|| PacketMut::with_space(TUN_HEADROOM, mtu, TUN_TAILROOM));

                match g.try_io(|fd_ref| fd_ref.get_ref().try_recv(buf.as_mut())) {
                    // A zero-length read carries no packet; stash the unused buffer and end batch.
                    Ok(Ok(0)) => {
                        if let Ok(mut s) = queue.scratch.lock() {
                            *s = Some(buf);
                        }
                        guard = None;
                        None
                    }
                    Ok(Ok(n)) => {
                        buf.truncate(n);
                        count += 1;
                        Some(Ok(buf))
                    }
                    Ok(Err(e)) => {
                        guard = None;
                        Some(Err(e.into()))
                    }
                    Err(_would_block) => {
                        if let Ok(mut s) = queue.scratch.lock() {
                            *s = Some(buf);
                        }
                        guard = None;
                        None
                    }
                }
            })
            .fuse(),
        )
    }
}

enum TunPlainRecvIter<I> {
    Err(Option<Result<PacketMut, Error>>),
    Iter(I),
}

impl<I: Iterator<Item = Result<PacketMut, Error>>> Iterator for TunPlainRecvIter<I> {
    type Item = Result<PacketMut, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Err(slot) => slot.take(),
            Self::Iter(it) => it.next(),
        }
    }
}

enum TunRecvIter<Plain> {
    Plain(Plain),
    #[cfg(target_os = "linux")]
    Offload(std::vec::IntoIter<Result<PacketMut, Error>>),
}

impl<Plain: Iterator<Item = Result<PacketMut, Error>>> Iterator for TunRecvIter<Plain> {
    type Item = Result<PacketMut, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Plain(it) => it.next(),
            #[cfg(target_os = "linux")]
            Self::Offload(it) => it.next(),
        }
    }
}

#[cfg(target_os = "linux")]
fn is_skippable_tun_send_error(err: &std::io::Error) -> bool {
    const LINUX_EINVAL: i32 = 22;
    const LINUX_EMSGSIZE: i32 = 90;
    const LINUX_EAFNOSUPPORT: i32 = 97;
    err.kind() == ErrorKind::InvalidInput
        || matches!(
            err.raw_os_error(),
            Some(LINUX_EINVAL | LINUX_EMSGSIZE | LINUX_EAFNOSUPPORT)
        )
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_skippable_tun_send_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::InvalidInput
        || matches!(
            err.raw_os_error(),
            Some(libc::EINVAL | libc::EMSGSIZE | libc::EAFNOSUPPORT | libc::ENOBUFS)
        )
}

#[cfg(not(unix))]
fn is_skippable_tun_send_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::InvalidInput
}

impl AsyncTunTransport {
    async fn send_single_raw_on(&self, queue: &TunQueue, bytes: &[u8]) -> Result<(), Error> {
        loop {
            match queue.device.try_send(bytes) {
                Ok(bytes_sent) => {
                    tracing::trace!(transport = self.name(), bytes_sent, "sent TUN packet");
                    return Ok(());
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    queue.device.writable().await?;
                }
                Err(e) if is_skippable_tun_send_error(&e) => {
                    tracing::debug!(
                        transport = self.name(),
                        error = %e,
                        len = bytes.len(),
                        "dropping unroutable TUN packet"
                    );
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Write a batch of decrypted IP packets to TUN queue `queue_idx` (`0..self.queue_count()`),
    /// using that queue's dedicated userspace GRO coalescing context (`LinuxTxOffload`) with zero
    /// cross-queue lock contention.
    pub async fn send_queue<Iter>(&self, queue_idx: usize, packets: Iter) -> Result<(), Error>
    where
        Iter: IntoIterator<Item = PacketMut> + Send,
        Iter::IntoIter: Send,
    {
        let queue = &self.queues[queue_idx % self.queues.len()];
        #[cfg(target_os = "linux")]
        if self.offload
            && let Some(tx_lock) = &queue.tx_offload
        {
            let mut iter = packets.into_iter().filter_map(|mut p| {
                trim_ip_padding(&mut p);
                let b = p.as_ref();
                if (b.len() >= 20 && (b[0] >> 4) == 4) || (b.len() >= 40 && (b[0] >> 4) == 6) {
                    Some(p)
                } else {
                    ts_packet::pool::zeroize_and_recycle_packet(p);
                    None
                }
            });
            let Some(first) = iter.next() else {
                return Ok(());
            };
            let Some(second) = iter.next() else {
                let mut pkt = first;
                pkt.grow_front(VIRTIO_NET_HDR_LEN);
                let res = self.send_single_raw_on(queue, pkt.as_ref()).await;
                if let Ok(mut tx) = tx_lock.try_lock() {
                    let _ = tx.maybe_trim_idle();
                }
                ts_packet::pool::recycle_packet(pkt);
                return res;
            };

            let mut tx = tx_lock.lock().await;
            let mut pending_first = Some(first);
            let mut pending_second = Some(second);
            loop {
                let Some(first_in_chunk) = pending_first.take().or_else(|| iter.next()) else {
                    break;
                };
                let guard = TxStagingGuard(&mut tx);
                guard.0.staging.clear();
                guard.0.staging.push(GroSlot::from_packet(first_in_chunk));
                if let Some(p) = pending_second.take() {
                    guard.0.staging.push(GroSlot::from_packet(p));
                }
                while guard.0.staging.len() < IDEAL_BATCH_SIZE {
                    let Some(p) = iter.next() else {
                        break;
                    };
                    guard.0.staging.push(GroSlot::from_packet(p));
                }
                let chunk_len = guard.0.staging.len();
                let LinuxTxOffload {
                    gro_table,
                    staging,
                    warm_heads,
                    ..
                } = &mut *guard.0;
                gro_table.reset();
                handle_gro(
                    &mut staging[..chunk_len],
                    VIRTIO_NET_HDR_LEN,
                    gro_table,
                    queue.device.udp_gso(),
                    warm_heads,
                )?;
                for &buf_idx in &guard.0.gro_table.to_write {
                    self.send_single_raw_on(queue, guard.0.staging[buf_idx].as_ref())
                        .await?;
                }
                drop(guard);
                if chunk_len < IDEAL_BATCH_SIZE {
                    break;
                }
            }
            return Ok(());
        }

        for mut packet in packets {
            trim_ip_padding(&mut packet);
            if packet.is_empty() {
                ts_packet::pool::zeroize_and_recycle_packet(packet);
                continue;
            }
            let res = self.send_single_raw_on(queue, packet.as_ref()).await;
            ts_packet::pool::recycle_packet(packet);
            res?;
        }

        Ok(())
    }
}

impl crate::OverlayTransport for AsyncTunTransport {
    type Error = Error;

    async fn recv(&self) -> impl IntoIterator<Item = Result<PacketMut, Self::Error>> {
        #[cfg(target_os = "linux")]
        if self.offload
            && let Some(offload_iter) = self.recv_many_offload().await
        {
            return TunRecvIter::Offload(offload_iter);
        }
        TunRecvIter::Plain(self.recv_many_queue(&self.queues[0]).await)
    }

    async fn send<Iter>(&self, packets: Iter) -> Result<(), Self::Error>
    where
        Iter: IntoIterator<Item = PacketMut> + Send,
        Iter::IntoIter: Send,
    {
        if self.queues.len() <= 1 {
            return self.send_queue(0, packets).await;
        }
        struct BucketsRecycleGuard([Vec<PacketMut>; MAX_TUN_QUEUES]);
        impl Drop for BucketsRecycleGuard {
            fn drop(&mut self) {
                for b in &mut self.0 {
                    if !b.is_empty() {
                        let taken = core::mem::take(b);
                        ts_packet::pool::zeroize_and_recycle_packet_vec(taken);
                    } else if b.capacity() > 0 {
                        let taken = core::mem::take(b);
                        ts_packet::pool::recycle_packet_vec(taken);
                    }
                }
            }
        }
        let mut guard = BucketsRecycleGuard(core::array::from_fn(|_| Vec::new()));
        let n_queues = self.queues.len();
        for pkt in packets {
            let q = select_tun_tx_queue(pkt.as_ref(), n_queues);
            if guard.0[q].is_empty() {
                guard.0[q] = ts_packet::pool::acquire_packet_vec(16);
            }
            guard.0[q].push(pkt);
        }
        for (q, slot) in guard.0.iter_mut().take(n_queues).enumerate() {
            if !slot.is_empty() {
                let mut batch = core::mem::take(slot);
                let res = self.send_queue(q, batch.drain(..)).await;
                ts_packet::pool::recycle_packet_vec(batch);
                res?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::vec;

    use bytes::BytesMut;

    use super::*;

    #[test]
    fn recv_buffer_is_mtu_sized_then_split_to_n() {
        const MTU: usize = 1280;

        let mut reserved = BytesMut::new();
        reserved.reserve(MTU);
        assert_eq!(reserved.as_mut().len(), 0);

        let mut buf = BytesMut::zeroed(MTU);
        assert_eq!(buf.len(), MTU);

        let packet = [0x45u8, 0x00, 0x00, 0x1c, 0xde, 0xad, 0xbe, 0xef];
        let n = packet.len();
        buf[..n].copy_from_slice(&packet);
        let pkt = buf.split_to(n);

        assert_eq!(pkt.len(), n);
        assert_eq!(pkt.as_ref(), &packet);
    }

    #[test]
    fn trim_ip_padding_strips_wireguard_zero_pad_v4_and_v6() {
        let mut v4 = vec![0u8; 64];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&52u16.to_be_bytes());
        let mut pkt4 = PacketMut::from(v4.as_slice());
        trim_ip_padding(&mut pkt4);
        assert_eq!(pkt4.len(), 52);

        let mut v6 = vec![0u8; 80];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&24u16.to_be_bytes());
        let mut pkt6 = PacketMut::from(v6.as_slice());
        trim_ip_padding(&mut pkt6);
        assert_eq!(pkt6.len(), 64);

        let mut bad = vec![0u8; 32];
        bad[0] = 0x45;
        bad[2..4].copy_from_slice(&8u16.to_be_bytes());
        let mut pkt_bad = PacketMut::from(bad.as_slice());
        trim_ip_padding(&mut pkt_bad);
        assert_eq!(pkt_bad.len(), 32);
    }

    #[test]
    fn select_tx_queue_hashes_flows_deterministically_and_keeps_ip_fragments_colocated() {
        fn build_ipv4_tcp(
            src: [u8; 4],
            dst: [u8; 4],
            sport: u16,
            dport: u16,
            flags_frag: u16,
        ) -> std::vec::Vec<u8> {
            let mut p = vec![0u8; 44];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&44u16.to_be_bytes());
            p[6..8].copy_from_slice(&flags_frag.to_be_bytes());
            p[9] = 6; // TCP
            p[12..16].copy_from_slice(&src);
            p[16..20].copy_from_slice(&dst);
            p[20..22].copy_from_slice(&sport.to_be_bytes());
            p[22..24].copy_from_slice(&dport.to_be_bytes());
            p
        }

        // Single queue always selects 0.
        let p0 = build_ipv4_tcp([100, 64, 0, 1], [100, 64, 0, 2], 40000, 5201, 0);
        assert_eq!(select_tun_tx_queue(&p0, 1), 0);

        // Identical 4-tuple deterministically selects the same queue across calls.
        let q_a = select_tun_tx_queue(&p0, 4);
        assert!(q_a < 4);
        assert_eq!(select_tun_tx_queue(&p0, 4), q_a);

        // Distinct client ephemeral ports fan out across multiple queues.
        let mut seen = [false; 4];
        for port in 40000..40032u16 {
            let pkt = build_ipv4_tcp([100, 64, 0, 1], [100, 64, 0, 2], port, 5201, 0);
            let q = select_tun_tx_queue(&pkt, 4);
            assert!(q < 4);
            seen[q] = true;
        }
        assert!(
            seen.iter().filter(|&&x| x).count() >= 3,
            "32 distinct TCP flows must spread across >= 3 of 4 TUN queues: {seen:?}"
        );

        // Fragmented IPv4 datagram: first fragment (MF=1, offset=0, carries L4 header) and
        // non-zero offset fragment (MF=0, offset=185, no L4 ports) MUST hash to the exact same queue!
        for dst_last in 2..18u8 {
            let first_frag = build_ipv4_tcp(
                [100, 64, 0, 1],
                [100, 64, 0, dst_last],
                55555,
                9100,
                0x2000, // MF = 1, frag_offset = 0
            );
            let mut tail_frag = build_ipv4_tcp(
                [100, 64, 0, 1],
                [100, 64, 0, dst_last],
                0xdead, // payload bytes where L4 ports would have been
                0xbeef,
                185, // MF = 0, frag_offset = 185 * 8
            );
            tail_frag.truncate(28);
            assert_eq!(
                select_tun_tx_queue(&first_frag, 4),
                select_tun_tx_queue(&tail_frag, 4),
                "first and subsequent IPv4 fragments must always land on the same TUN queue"
            );
        }

        // IPv6 TCP + IPv6 Fragment Extension Header (next_header = 44) co-location.
        let mut v6_frag1 = vec![0u8; 56];
        v6_frag1[0] = 0x60;
        v6_frag1[4..6].copy_from_slice(&16u16.to_be_bytes());
        v6_frag1[6] = 44; // IPv6 Fragment Header
        v6_frag1[8..24].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6_frag1[24..40].copy_from_slice(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6_frag1[40] = 6; // inner TCP
        v6_frag1[48..50].copy_from_slice(&12345u16.to_be_bytes());
        v6_frag1[50..52].copy_from_slice(&443u16.to_be_bytes());

        let mut v6_frag2 = v6_frag1.clone();
        v6_frag2[42..44].copy_from_slice(&0x00b8u16.to_be_bytes()); // non-zero fragment offset
        v6_frag2[48..52].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(
            select_tun_tx_queue(&v6_frag1, 4),
            select_tun_tx_queue(&v6_frag2, 4),
            "IPv6 fragments sharing (src, dst, inner_next_hdr) must land on the same TUN queue"
        );
    }

    #[test]
    fn warm_gro_head_budget_scales_inversely_with_queue_count() {
        for queues in 1..=super::MAX_TUN_QUEUES {
            let per_q = per_queue_max_warm_gro_heads(queues);
            assert!(per_q >= 4);
            assert!(
                per_q * queues <= 32,
                "total warm 64 KiB GRO heads across {queues} queues ({}) must never exceed 32 (2 MiB)",
                per_q * queues
            );
        }
    }
}
