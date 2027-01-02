//! Bounded, nonblocking UDP receive batches. Buffers belong to the pump across awaits;
//! no syscall can consume data and then return Pending before handing it to the caller.
use core::net::IpAddr;
use std::{io, net::SocketAddr};

use bytes::BytesMut;
#[cfg(any(target_vendor = "apple", target_os = "linux"))]
use tokio::io::Interest;
use tokio::net::UdpSocket;

pub(crate) const MAX_BATCH: usize = 64;
pub(crate) const BUFFER_LEN: usize = 1600;
#[cfg_attr(
    not(any(target_vendor = "apple", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) const GRO_MAX_BATCH: usize = 16;
pub(crate) const GRO_BUFFER_LEN: usize = 65536;
#[cfg_attr(
    not(any(target_vendor = "apple", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) const GRO_INITIAL_BATCH: usize = 2;
#[cfg_attr(
    not(any(target_vendor = "apple", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) const GRO_IDLE_TRIM_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Partition [`GRO_MAX_BATCH`] across `queue_count` (`1..=MAX_UDP_QUEUES`) so multi-queue
/// `SO_REUSEPORT` sockets never multiply aggregate 64 KiB `UDP_GRO` buffer memory past `1.0 MiB`.
#[inline]
pub(crate) const fn per_queue_gro_max_batch(queue_count: usize) -> usize {
    let q = if queue_count == 0 {
        1
    } else if queue_count > crate::MAX_UDP_QUEUES {
        crate::MAX_UDP_QUEUES
    } else {
        queue_count
    };
    let div = GRO_MAX_BATCH / q;
    if div < 2 { 2 } else { div }
}

/// Shared per-`MagicSock` budget capping aggregate 64 KiB `UDP_GRO` `recvmmsg` slots across all
/// `1..=MAX_UDP_QUEUES` `SO_REUSEPORT` sockets strictly at [`GRO_MAX_BATCH`] (`16` slots = `1.0 MiB`),
/// while allowing the first active socket to claim `16 - 2 * (M - 1)` slots (e.g. `10` slots at
/// `M = 4` instead of `4` when peer-to-peer traffic hashes onto one `SO_REUSEPORT` 4-tuple).
pub(crate) struct GroSlotBudget {
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    state: std::sync::Mutex<(usize, usize)>,
}

impl GroSlotBudget {
    pub(crate) fn new(queue_count: usize) -> std::sync::Arc<Self> {
        let q = queue_count.clamp(1, GRO_MAX_BATCH / 2);
        std::sync::Arc::new(Self {
            state: std::sync::Mutex::new((GRO_MAX_BATCH, q)),
        })
    }

    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    pub(crate) fn claim_one_queue(&self) -> usize {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (rem_slots, rem_queues) = &mut *guard;
        if *rem_queues <= 1 {
            let taken = (*rem_slots).max(2);
            *rem_slots = 0;
            *rem_queues = 0;
            return taken;
        }
        let reserve_for_others = (*rem_queues - 1) * 2;
        let claim = rem_slots
            .saturating_sub(reserve_for_others)
            .max(2)
            .min(*rem_slots);
        *rem_slots = rem_slots.saturating_sub(claim);
        *rem_queues -= 1;
        claim
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Datagram {
    pub(crate) data: ts_packet::PacketMut,
    pub(crate) from: SocketAddr,
    pub(crate) local_ip: Option<IpAddr>,
    pub(crate) cmsg_truncated: bool,
    pub(crate) from_retiring: bool,
}

impl Datagram {
    pub(crate) fn new(
        data: ts_packet::PacketMut,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Self {
        Self {
            data,
            from,
            local_ip,
            cmsg_truncated: false,
            from_retiring: false,
        }
    }

    pub(crate) fn new_retiring(
        data: ts_packet::PacketMut,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
    ) -> Self {
        Self {
            data,
            from,
            local_ip,
            cmsg_truncated: false,
            from_retiring: true,
        }
    }

    pub(crate) fn new_with_trunc(
        data: ts_packet::PacketMut,
        from: SocketAddr,
        local_ip: Option<IpAddr>,
        cmsg_truncated: bool,
    ) -> Self {
        Self {
            data,
            from,
            local_ip,
            cmsg_truncated,
            from_retiring: false,
        }
    }

    #[cfg_attr(
        not(all(test, any(target_vendor = "apple", target_os = "linux"))),
        allow(dead_code)
    )]
    pub(crate) fn plain(data: ts_packet::PacketMut, from: SocketAddr) -> Self {
        Self::new(data, from, None)
    }
}

/// Single-packet handoffs keep the default path allocation-free at the envelope level.
pub(crate) enum Received<T> {
    One(T),
    Batch(Vec<T>),
}
impl<T> Received<T> {
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, Self::Batch(items) if items.is_empty())
    }
}
pub(crate) enum ReceivedIter<T> {
    One(core::option::IntoIter<T>),
    Batch(std::vec::IntoIter<T>),
}
impl<T> Iterator for ReceivedIter<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        match self {
            Self::One(i) => i.next(),
            Self::Batch(i) => i.next(),
        }
    }
}
impl<T> IntoIterator for Received<T> {
    type Item = T;
    type IntoIter = ReceivedIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::One(item) => ReceivedIter::One(Some(item).into_iter()),
            Self::Batch(items) => ReceivedIter::Batch(items.into_iter()),
        }
    }
}

use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(target_vendor = "apple", target_os = "linux"))]
static METRICS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static BATCHES: [AtomicU64; MAX_BATCH + 1] = [const { AtomicU64::new(0) }; MAX_BATCH + 1];
static FALLBACKS: AtomicU64 = AtomicU64::new(0);
static TRUNCATED: AtomicU64 = AtomicU64::new(0);
/// Only the kernel batch path counts anything; elsewhere the counters stay at zero.
#[cfg(any(target_vendor = "apple", target_os = "linux"))]
fn metrics_enabled() -> bool {
    *METRICS.get_or_init(|| std::env::var("TS_DEBUG_PIPELINE_METRICS").as_deref() == Ok("1"))
}
/// Cumulative receive counters, enabled by TS_DEBUG_PIPELINE_METRICS.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Successful kernel batches by exact datagram count, 0..=MAX_BATCH; excludes ordinary fallback.
    pub kernel_batches: [u64; MAX_BATCH + 1],
    /// Receiver instances that disabled the kernel batch syscall after an unsupported error.
    pub fallbacks: u64,
    /// Truncated datagrams reported by the kernel batch syscall.
    pub truncated: u64,
}
/// Read counters without socket or actor locks.
pub fn snapshot() -> Snapshot {
    Snapshot {
        kernel_batches: core::array::from_fn(|i| BATCHES[i].load(Ordering::Relaxed)),
        fallbacks: FALLBACKS.load(Ordering::Relaxed),
        truncated: TRUNCATED.load(Ordering::Relaxed),
    }
}

/// Whether kernel receive batching is enabled:
/// - **Linux**: **on by default** (`recvmmsg` with `TS_DISABLE_RX_BATCH=1` killswitch).
/// - **macOS / other targets**: off unless `TS_EXPERIMENT_RX_BATCH=1` (Apple `recvmsg_x` is private).
pub(crate) fn enabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var("TS_DISABLE_RX_BATCH").as_deref() != Ok("1")
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::env::var("TS_EXPERIMENT_RX_BATCH").as_deref() == Ok("1")
    }
}

/// Threshold (bytes) below which received datagrams are copied into small tight buffers rather
/// than taking a full MTU-sized pooled buffer (avoids wasting 1664 B pool slots on tiny ACKs).
pub(crate) const INPLACE_COPY_THRESHOLD: usize = 256;
/// Maximum segments accepted from a single `UDP_GRO` super-packet (`128`, matching `MAX_DEMUX_BATCH`
/// and `UdpRelayServer`'s `MAX_BATCH_PKTS`), bounding per-slot `Datagram` fan-out against synthetic
/// tiny-stride (`gro_stride = 1`) envelope explosions while accommodating 128-segment bursts.
pub(crate) const MAX_GRO_SEGMENTS_PER_SLOT: usize = 128;
/// Minimum `UDP_GRO` stride routed to `DEFAULT_BUF_CAP` (`1664 B`) pool slots (`<= 2x` overhead);
/// smaller strides (`257..=320 B` via `SMALL_POOL`, `321..=831 B` via tight unique allocations)
/// never deplete or 6x-amplify the global MTU buffer pool.
const GRO_POOL_MIN_STRIDE: usize = ts_packet::pool::DEFAULT_BUF_CAP / 2;

/// Copy a received datagram slice (optionally coalesced via `UDP_GRO`) into `out`, keeping any
/// caller-owned receive buffer resident and avoiding both tiny-stride pool amplification and
/// shared 64 KiB `KIND_ARC` slices for normal-stride GRO segments.
#[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
pub(crate) fn push_received_slice(
    raw: &[u8],
    gro_stride: Option<u16>,
    from: SocketAddr,
    local_ip: Option<IpAddr>,
    scratch_bufs: &mut Vec<BytesMut>,
    out: &mut Vec<Datagram>,
) {
    push_received_slice_bounded(
        raw,
        gro_stride,
        usize::MAX,
        from,
        local_ip,
        scratch_bufs,
        out,
    );
}

pub(crate) fn push_received_slice_bounded(
    raw: &[u8],
    gro_stride: Option<u16>,
    max_dgram_len: usize,
    from: SocketAddr,
    local_ip: Option<IpAddr>,
    scratch_bufs: &mut Vec<BytesMut>,
    out: &mut Vec<Datagram>,
) {
    let len = raw.len();
    if let Some(stride) = gro_stride.map(usize::from).filter(|&s| s > 0)
        && len > stride
    {
        let n_segs = (len - 1) / stride + 1;
        if stride > max_dgram_len || n_segs > MAX_GRO_SEGMENTS_PER_SLOT {
            return;
        }
        if stride <= INPLACE_COPY_THRESHOLD {
            // Tiny coalesced segments (e.g. unauthenticated small-stride UDP_GRO): copy into ONE
            // tight buffer and slice tightly so we never amplify tiny datagrams into 1664 B pool
            // allocations or bloat `scratch_bufs`.
            out.reserve(n_segs);
            let tight = BytesMut::from(raw);
            split_datagram_bytes(tight, gro_stride, from, local_ip, out);
            return;
        }
        out.reserve(n_segs);
        if stride <= ts_packet::pool::SMALL_BUF_CAP {
            scratch_bufs.clear();
            ts_packet::pool::acquire_small_raw_batch(scratch_bufs, n_segs);
            let mut off = 0usize;
            for mut buf in scratch_bufs.drain(..) {
                let end = (off + stride).min(len);
                buf.extend_from_slice(&raw[off..end]);
                out.push(Datagram::new(
                    ts_packet::PacketMut::from_bytes_mut(buf),
                    from,
                    local_ip,
                ));
                off = end;
            }
            if scratch_bufs.capacity() > 64 {
                scratch_bufs.shrink_to(64);
            }
            return;
        }
        if !(GRO_POOL_MIN_STRIDE..=ts_packet::pool::DEFAULT_BUF_CAP).contains(&stride) {
            let mut off = 0usize;
            while off < len {
                let end = (off + stride).min(len);
                out.push(Datagram::new(
                    ts_packet::PacketMut::from(&raw[off..end]),
                    from,
                    local_ip,
                ));
                off = end;
            }
            return;
        }
        // Copy each normal-stride GRO segment (`832..=1664 B`) into an independent pooled buffer
        // (single lock per batch) so 64 KiB receive slabs are never detached or pinned downstream.
        scratch_bufs.clear();
        ts_packet::pool::acquire_raw_batch(scratch_bufs, n_segs, stride);
        let mut off = 0usize;
        for mut buf in scratch_bufs.drain(..) {
            let end = (off + stride).min(len);
            buf.extend_from_slice(&raw[off..end]);
            out.push(Datagram::new(
                ts_packet::PacketMut::from_bytes_mut(buf),
                from,
                local_ip,
            ));
            off = end;
        }
        if scratch_bufs.capacity() > 64 {
            scratch_bufs.shrink_to(64);
        }
        return;
    }

    if (len == 0 && gro_stride.is_some()) || len > max_dgram_len {
        return;
    }
    let copy = ts_packet::pool::acquire_from_slice(raw);
    out.push(Datagram::new(copy, from, local_ip));
}

#[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
fn push_received_slot(
    slot: &mut BytesMut,
    gro_stride: Option<u16>,
    from: SocketAddr,
    local_ip: Option<IpAddr>,
    scratch_bufs: &mut Vec<BytesMut>,
    out: &mut Vec<Datagram>,
) {
    push_received_slice(slot.as_ref(), gro_stride, from, local_ip, scratch_bufs, out);
    slot.clear();
}

/// Split a potentially coalesced `UDP_GRO` datagram buffer into individual [`Datagram`]s via
/// zero-copy `BytesMut::split_to`, preserving `from` and `local_ip` across all slices.
fn split_datagram_bytes(
    mut buf: bytes::BytesMut,
    gro_stride: Option<u16>,
    from: SocketAddr,
    local_ip: Option<IpAddr>,
    out: &mut Vec<Datagram>,
) {
    if let Some(stride) = gro_stride.map(usize::from).filter(|&s| s > 0)
        && buf.len() > stride
    {
        while buf.len() > stride {
            let chunk = buf.split_to(stride);
            out.push(Datagram::new(
                ts_packet::PacketMut::from_bytes_mut(chunk),
                from,
                local_ip,
            ));
        }
    }
    if !buf.is_empty() || gro_stride.is_none() {
        out.push(Datagram::new(
            ts_packet::PacketMut::from_bytes_mut(buf),
            from,
            local_ip,
        ));
    }
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
#[derive(Clone, Copy)]
struct ParsedMeta {
    len: usize,
    from: SocketAddr,
    local_ip: Option<IpAddr>,
    gro_stride: Option<u16>,
    cmsg_truncated: bool,
    payload_truncated: bool,
}

#[cfg(target_os = "linux")]
struct LinuxBatchScratch {
    // Plain heap-allocated scratch buffers (never self-referential across moves).
    // `headers[i].msg_hdr.{msg_name, msg_iov, msg_control}` are populated from fresh raw pointers
    // inside `batch_into_linux` right before each synchronous `recvmmsg` call.
    headers: Box<[libc::mmsghdr; MAX_BATCH]>,
    addresses: Box<[libc::sockaddr_storage; MAX_BATCH]>,
    iovs: Box<[libc::iovec; MAX_BATCH]>,
    cmsgs: Box<[crate::pktinfo::AlignedCmsgBuf; MAX_BATCH]>,
}

#[cfg(target_os = "linux")]
// SAFETY: `LinuxBatchScratch` is exclusively owned by `Receiver` (behind `ReceiveState` mutex) and
// stores no live cross-field pointers between calls; all pointers inside `headers` / `iovs` are
// freshly derived and only dereferenced during the synchronous `recvmmsg` call in `batch_into_linux`.
unsafe impl Send for LinuxBatchScratch {}

#[cfg(target_os = "linux")]
impl LinuxBatchScratch {
    fn new() -> Self {
        // SAFETY: zeroed `sockaddr_storage`, `iovec`, and `mmsghdr` are valid initial values.
        Self {
            // SAFETY: `libc::mmsghdr` is a plain C struct of integers and raw pointers, for which
            // the all-zero bit pattern is valid (null pointers, zero lengths).
            headers: Box::new(unsafe { core::mem::zeroed() }),
            // SAFETY: `libc::sockaddr_storage` is plain-old-data integers/arrays; all-zero is its
            // canonical "unspecified family" value and is valid.
            addresses: Box::new(unsafe { core::mem::zeroed() }),
            iovs: Box::new(
                [libc::iovec {
                    iov_base: core::ptr::null_mut(),
                    iov_len: 0,
                }; MAX_BATCH],
            ),
            cmsgs: Box::new([crate::pktinfo::AlignedCmsgBuf::default(); MAX_BATCH]),
        }
    }
}

pub(crate) struct Receiver {
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    buffers: Vec<BytesMut>,
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    scratch_bufs: Vec<BytesMut>,
    #[cfg(target_os = "linux")]
    linux_scratch: LinuxBatchScratch,
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    slot_len: usize,
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    gro: bool,
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    gro_max_batch: usize,
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    gro_budget: Option<std::sync::Arc<GroSlotBudget>>,
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    last_gro_recv_at: Option<std::time::Instant>,
    max_dgram_len: usize,
    fallback_buf: Vec<u8>,
    /// Whether the kernel batch syscall is still worth trying; cleared on the first unsupported
    /// error. Only the platforms with such a syscall read it.
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    kernel: bool,
}
impl Receiver {
    #[cfg_attr(
        not(all(test, any(target_vendor = "apple", target_os = "linux"))),
        allow(dead_code)
    )]
    pub(crate) fn new() -> Self {
        Self::with_gro(false)
    }

    #[cfg_attr(
        not(all(test, any(target_vendor = "apple", target_os = "linux"))),
        allow(dead_code)
    )]
    pub(crate) fn with_gro(gro: bool) -> Self {
        let slot_len = Self::slot_len_for(gro, usize::MAX);
        Self::with_gro_slot_and_max_inner(gro, GRO_MAX_BATCH, None, false, slot_len, usize::MAX)
    }

    /// Construct a `Receiver` whose `UDP_GRO` slot ceiling is governed by `gro_budget` across
    /// `queue_count` sockets and whose 64 KiB slot buffers allocate lazily (`2 -> 4 -> 8 -> max`)
    /// on first readable data and trim back to 0 after 60 s idle.
    pub(crate) fn with_gro_budget(
        gro: bool,
        queue_count: usize,
        gro_budget: Option<std::sync::Arc<GroSlotBudget>>,
    ) -> Self {
        let slot_len = Self::slot_len_for(gro, BUFFER_LEN);
        let gro_cap = per_queue_gro_max_batch(queue_count);
        let lazy = gro || queue_count > 1;
        Self::with_gro_slot_and_max_inner(
            gro,
            gro_cap,
            if lazy { gro_budget } else { None },
            lazy,
            slot_len,
            BUFFER_LEN,
        )
    }

    /// Construct a `Receiver` (optionally `UDP_GRO`-capable) that drops individual datagrams (or
    /// GRO segments) exceeding `max_dgram_len` — and any `MSG_TRUNC`-flagged datagrams — strictly
    /// before allocating or copying `PacketMut` buffers. Starts lazy (`0 B`) when `gro == true`.
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    pub(crate) fn with_gro_and_max_datagram(gro: bool, max_dgram_len: usize) -> Self {
        Self::with_gro_budget_and_max_datagram(gro, 1, None, max_dgram_len)
    }

    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    pub(crate) fn with_gro_budget_and_max_datagram(
        gro: bool,
        socket_count: usize,
        gro_budget: Option<std::sync::Arc<GroSlotBudget>>,
        max_dgram_len: usize,
    ) -> Self {
        let slot_len = Self::slot_len_for(gro, max_dgram_len);
        let gro_cap = (GRO_MAX_BATCH / socket_count.clamp(1, GRO_MAX_BATCH / 2)).max(2);
        let lazy = gro || socket_count > 1;
        Self::with_gro_slot_and_max_inner(
            gro,
            gro_cap,
            if lazy { gro_budget } else { None },
            lazy,
            slot_len,
            max_dgram_len,
        )
    }

    #[inline]
    fn slot_len_for(gro: bool, max_dgram_len: usize) -> usize {
        if gro {
            GRO_BUFFER_LEN
        } else if max_dgram_len < usize::MAX {
            max_dgram_len.saturating_add(1).min(GRO_BUFFER_LEN)
        } else {
            BUFFER_LEN
        }
    }

    #[allow(dead_code)]
    pub(crate) fn with_slot_len(slot_len: usize) -> Self {
        Self::with_gro_slot_and_max_inner(false, GRO_MAX_BATCH, None, false, slot_len, usize::MAX)
    }

    fn with_gro_slot_and_max_inner(
        gro: bool,
        gro_max_batch: usize,
        gro_budget: Option<std::sync::Arc<GroSlotBudget>>,
        lazy: bool,
        slot_len: usize,
        max_dgram_len: usize,
    ) -> Self {
        let batch_cap = if gro { gro_max_batch } else { MAX_BATCH };
        #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
        let _ = (slot_len, batch_cap, lazy);
        Self {
            #[cfg(any(target_vendor = "apple", target_os = "linux"))]
            buffers: if lazy {
                Vec::new()
            } else {
                (0..batch_cap)
                    .map(|_| BytesMut::with_capacity(slot_len))
                    .collect()
            },
            #[cfg(any(target_vendor = "apple", target_os = "linux"))]
            scratch_bufs: Vec::new(),
            #[cfg(target_os = "linux")]
            linux_scratch: LinuxBatchScratch::new(),
            #[cfg(any(target_vendor = "apple", target_os = "linux"))]
            slot_len,
            gro,
            gro_max_batch,
            gro_budget,
            #[cfg(any(target_vendor = "apple", target_os = "linux"))]
            last_gro_recv_at: None,
            max_dgram_len,
            // Allocated lazily only if the batch syscall falls back to single recvmsg.
            fallback_buf: Vec::new(),
            #[cfg(any(target_vendor = "apple", target_os = "linux"))]
            kernel: true,
        }
    }

    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    pub(crate) fn set_gro(&mut self, gro: bool) {
        if self.gro == gro {
            return;
        }
        self.gro = gro;
        let slot_len = Self::slot_len_for(gro, self.max_dgram_len);
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        {
            if gro && let Some(budget) = self.gro_budget.take() {
                self.gro_max_batch = budget.claim_one_queue();
            }
            let batch_cap = if gro {
                GRO_INITIAL_BATCH.min(self.gro_max_batch)
            } else {
                MAX_BATCH
            };
            self.slot_len = slot_len;
            if !gro {
                self.last_gro_recv_at = None;
            }
            if self.kernel && !self.buffers.is_empty() {
                if gro && self.last_gro_recv_at.is_none() {
                    self.last_gro_recv_at = Some(std::time::Instant::now());
                }
                self.buffers = (0..batch_cap)
                    .map(|_| BytesMut::with_capacity(slot_len))
                    .collect();
            }
        }
        if !self.fallback_buf.is_empty() && self.fallback_buf.len() < slot_len {
            self.fallback_buf.resize(slot_len, 0);
        }
    }

    #[cfg(test)]
    pub(crate) fn allocated_slabs(&self) -> usize {
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        {
            self.buffers.len()
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
        {
            0
        }
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[inline]
    fn allocate_initial_batch_buffers(&mut self) {
        if self.gro
            && let Some(budget) = self.gro_budget.take()
        {
            self.gro_max_batch = budget.claim_one_queue();
        }
        if self.gro && self.last_gro_recv_at.is_none() {
            self.last_gro_recv_at = Some(std::time::Instant::now());
        }
        let batch_cap = if self.gro {
            GRO_INITIAL_BATCH.min(self.gro_max_batch)
        } else {
            MAX_BATCH
        };
        self.buffers = (0..batch_cap)
            .map(|_| BytesMut::with_capacity(self.slot_len))
            .collect();
    }

    #[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
    pub(crate) fn ensure_initial_gro_buffers_for_test(&mut self) {
        if self.buffers.is_empty() {
            self.allocate_initial_batch_buffers();
        }
    }

    #[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
    pub(crate) fn ensure_gro_slabs_for_test(&mut self, min_slabs: usize) {
        self.ensure_initial_gro_buffers_for_test();
        while self.buffers.len() < min_slabs {
            self.buffers.push(BytesMut::with_capacity(self.slot_len));
        }
    }

    /// Double allocated 64 KiB `UDP_GRO` slots (`2 -> 4 -> 8 -> gro_max_batch`) when a batch read
    /// saturates all currently allocated slots.
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[inline]
    pub(crate) fn grow_on_saturation(&mut self, filled_slots: usize) {
        if self.gro
            && !self.buffers.is_empty()
            && filled_slots >= self.buffers.len()
            && self.buffers.len() < self.gro_max_batch
        {
            let target = self.buffers.len().saturating_mul(2).min(self.gro_max_batch);
            self.buffers.reserve(target - self.buffers.len());
            while self.buffers.len() < target {
                self.buffers.push(BytesMut::with_capacity(self.slot_len));
            }
        }
    }

    /// Drop all retained 64 KiB `UDP_GRO` slabs back to 0 B while preserving `self.gro_max_batch`
    /// so subsequent traffic can ramp back up without re-claiming `GroSlotBudget`.
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    pub(crate) fn trim_idle_gro_buffers(&mut self) {
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        if self.gro && !self.buffers.is_empty() {
            self.buffers = Vec::new();
            self.last_gro_recv_at = None;
        }
    }

    /// One-shot deadline at which allocated 64 KiB `UDP_GRO` slabs should be trimmed back to 0 B,
    /// or `None` when no GRO slabs are currently allocated (`0` idle timers once trimmed).
    #[cfg_attr(
        not(any(target_vendor = "apple", target_os = "linux")),
        allow(dead_code)
    )]
    #[inline]
    pub(crate) fn next_gro_idle_trim_deadline(&self) -> Option<std::time::Instant> {
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        {
            if self.gro && !self.buffers.is_empty() {
                let base = self.last_gro_recv_at.unwrap_or_else(std::time::Instant::now);
                return Some(base + GRO_IDLE_TRIM_TTL);
            }
            None
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
        {
            None
        }
    }

    pub(crate) async fn recv(
        &mut self,
        socket: &UdpSocket,
        remote: Option<SocketAddr>,
    ) -> io::Result<Vec<Datagram>> {
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        {
            socket
                .async_io(Interest::READABLE, || self.try_recv(socket, remote))
                .await
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
        {
            let cap = Self::slot_len_for(false, self.max_dgram_len);
            if self.fallback_buf.len() < cap {
                self.fallback_buf.resize(cap, 0);
            }
            let buf_slice = &mut self.fallback_buf[..cap];
            let dgram = match remote {
                Some(r) => {
                    let (n, info, cmsg_truncated, payload_truncated) =
                        crate::pktinfo::recv_connected_cmsg_flags(socket, buf_slice).await?;
                    if (self.max_dgram_len < usize::MAX && (payload_truncated || cmsg_truncated))
                        || n > self.max_dgram_len
                    {
                        return Ok(Vec::new());
                    }
                    let pkt = if n <= INPLACE_COPY_THRESHOLD {
                        ts_packet::PacketMut::from(&buf_slice[..n])
                    } else {
                        ts_packet::pool::acquire_from_slice(&buf_slice[..n])
                    };
                    Datagram::new_with_trunc(pkt, r, info.local_ip, cmsg_truncated)
                }
                None => {
                    let (n, peer, info, cmsg_truncated, payload_truncated) =
                        crate::pktinfo::recv_from_info_flags(socket, buf_slice).await?;
                    if (self.max_dgram_len < usize::MAX && (payload_truncated || cmsg_truncated))
                        || n > self.max_dgram_len
                    {
                        return Ok(Vec::new());
                    }
                    let pkt = if n <= INPLACE_COPY_THRESHOLD {
                        ts_packet::PacketMut::from(&buf_slice[..n])
                    } else {
                        ts_packet::pool::acquire_from_slice(&buf_slice[..n])
                    };
                    Datagram::new_with_trunc(pkt, peer, info.local_ip, cmsg_truncated)
                }
            };
            Ok(vec![dgram])
        }
    }

    /// Non-blocking receive into caller-owned `out`, appending all received (and GRO-split)
    /// datagrams and returning the count added. Returns `WouldBlock` when the socket is empty.
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    pub(crate) fn try_recv_into(
        &mut self,
        socket: &UdpSocket,
        remote: Option<SocketAddr>,
        out: &mut Vec<Datagram>,
    ) -> io::Result<usize> {
        let before = out.len();
        if self.kernel {
            if self.buffers.is_empty() {
                // Probe readability with a zero-byte nonblocking `MSG_PEEK` before allocating
                // 64 KiB `UDP_GRO` slots so idle sibling `SO_REUSEPORT` sockets consume 0 B of
                // `buffers` heap across their entire idle lifetime.
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd as _;
                    let mut dummy = 0u8;
                    loop {
                        // SAFETY: `socket` owns a live open fd and `dummy` is a valid 1-byte stack
                        // location; a 0-length `MSG_PEEK | MSG_DONTWAIT` consumes nothing and
                        // returns `EAGAIN` immediately when empty.
                        let rc = unsafe {
                            libc::recv(
                                socket.as_raw_fd(),
                                (&raw mut dummy).cast(),
                                0,
                                libc::MSG_PEEK | libc::MSG_DONTWAIT,
                            )
                        };
                        if rc >= 0 {
                            break;
                        }
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                }
                self.allocate_initial_batch_buffers();
            }
            #[cfg(target_os = "linux")]
            let res = sys::batch_into_linux(
                socket,
                &mut self.buffers,
                &mut self.scratch_bufs,
                &mut self.linux_scratch,
                self.slot_len,
                self.max_dgram_len,
                remote,
                out,
            );
            #[cfg(target_vendor = "apple")]
            let res = sys::batch_into_apple(
                socket,
                &mut self.buffers,
                &mut self.scratch_bufs,
                self.slot_len,
                self.max_dgram_len,
                remote,
                out,
            );
            match res {
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
                    ) =>
                {
                    self.kernel = false;
                    self.buffers = Vec::new();
                    self.last_gro_recv_at = None;
                    if metrics_enabled() {
                        FALLBACKS.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::debug!(error = %e, "magicsock: receive batching unavailable; using recvfrom");
                }
                Ok(filled_slots) => {
                    if self.gro && filled_slots > 0 {
                        self.last_gro_recv_at = Some(std::time::Instant::now());
                        self.grow_on_saturation(filled_slots);
                    }
                    return Ok(out.len() - before);
                }
                Err(e) => return Err(e),
            }
        }
        let need = self.slot_len;
        if self.fallback_buf.len() < need {
            self.fallback_buf.resize(need, 0);
        }
        sys::single_into(
            socket,
            &mut self.fallback_buf[..need],
            self.max_dgram_len,
            &mut self.scratch_bufs,
            remote,
            out,
        )?;
        Ok(out.len() - before)
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    fn try_recv(
        &mut self,
        socket: &UdpSocket,
        remote: Option<SocketAddr>,
    ) -> io::Result<Vec<Datagram>> {
        let mut out = Vec::new();
        let _ = self.try_recv_into(socket, remote, &mut out)?;
        Ok(out)
    }

    #[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
    fn try_recv_with(
        &mut self,
        socket: &UdpSocket,
        remote: Option<SocketAddr>,
        kernel: impl FnOnce(
            &UdpSocket,
            &mut [BytesMut],
            &mut Vec<BytesMut>,
            Option<SocketAddr>,
        ) -> io::Result<Vec<Datagram>>,
    ) -> io::Result<Vec<Datagram>> {
        if self.kernel {
            if self.buffers.is_empty() {
                self.allocate_initial_batch_buffers();
            }
            match kernel(socket, &mut self.buffers, &mut self.scratch_bufs, remote) {
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
                    ) =>
                {
                    self.kernel = false;
                    self.buffers = Vec::new();
                    if metrics_enabled() {
                        FALLBACKS.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::debug!(error = %e, "magicsock: receive batching unavailable; using recvfrom");
                }
                result => return result,
            }
        }
        let need = self.slot_len;
        if self.fallback_buf.len() < need {
            self.fallback_buf.resize(need, 0);
        }
        let mut out = Vec::with_capacity(1);
        sys::single_into(
            socket,
            &mut self.fallback_buf[..need],
            self.max_dgram_len,
            &mut self.scratch_bufs,
            remote,
            &mut out,
        )?;
        Ok(out)
    }
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
mod sys {
    use std::os::fd::AsRawFd;

    use super::*;

    pub(super) fn single_into(
        socket: &UdpSocket,
        buffer: &mut [u8],
        max_dgram_len: usize,
        scratch_bufs: &mut Vec<BytesMut>,
        remote: Option<SocketAddr>,
        out: &mut Vec<Datagram>,
    ) -> io::Result<()> {
        let (n, from, info, cmsg_truncated, payload_truncated) = match remote {
            Some(r) => {
                let (n, info, c_trunc, p_trunc) =
                    crate::pktinfo::try_recv_connected_cmsg_flags(socket, buffer)?;
                (n, r, info, c_trunc, p_trunc)
            }
            None => {
                let (n, peer, info, c_trunc, p_trunc) =
                    crate::pktinfo::try_recv_from_info_flags(socket, buffer)?;
                (n, peer, info, c_trunc, p_trunc)
            }
        };
        if payload_truncated && metrics_enabled() {
            TRUNCATED.fetch_add(1, Ordering::Relaxed);
        }
        if max_dgram_len < usize::MAX && (payload_truncated || cmsg_truncated) {
            return Ok(());
        }
        let before = out.len();
        push_received_slice_bounded(
            &buffer[..n],
            info.gro_stride,
            max_dgram_len,
            from,
            info.local_ip,
            scratch_bufs,
            out,
        );
        if cmsg_truncated {
            for d in &mut out[before..] {
                d.cmsg_truncated = true;
            }
        }
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct Header {
        name: *mut libc::c_void,
        namelen: libc::socklen_t,
        iov: *mut libc::iovec,
        iovlen: libc::c_int,
        control: *mut libc::c_void,
        controllen: libc::socklen_t,
        flags: libc::c_int,
        datalen: libc::size_t,
    }
    #[cfg(target_vendor = "apple")]
    unsafe extern "C" {
        fn recvmsg_x(
            fd: libc::c_int,
            messages: *mut Header,
            count: libc::c_uint,
            flags: libc::c_int,
        ) -> isize;
    }

    /// Copy parsed `recvmmsg` / `recvmsg_x` datagrams into `out`, acquiring all pool-eligible
    /// buffers (`(INPLACE_COPY_THRESHOLD + 1)..=DEFAULT_BUF_CAP`) across the entire kernel batch in
    /// ONE single `ts_packet::pool::acquire_raw_batch` lock instead of locking per datagram.
    ///
    /// Datagrams larger than `DEFAULT_BUF_CAP` (1664 B, above `RECV_BUF = 1600`) bypass the pool so
    /// a single oversized UDP packet cannot inflate `max_pooled_len` and evict healthy pooled buffers.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn materialize_batch(
        buffers: &mut [BytesMut],
        metas: &[Option<ParsedMeta>],
        scratch_bufs: &mut Vec<BytesMut>,
        out: &mut Vec<Datagram>,
    ) {
        materialize_batch_bounded(buffers, metas, usize::MAX, scratch_bufs, out);
    }

    pub(super) fn materialize_batch_bounded(
        buffers: &mut [BytesMut],
        metas: &[Option<ParsedMeta>],
        max_dgram_len: usize,
        scratch_bufs: &mut Vec<BytesMut>,
        out: &mut Vec<Datagram>,
    ) {
        let reject_truncated = max_dgram_len < usize::MAX;
        let meta_allowed = |meta: &ParsedMeta| -> bool {
            if reject_truncated && (meta.payload_truncated || meta.cmsg_truncated) {
                return false;
            }
            if let Some(stride) = meta.gro_stride.map(usize::from).filter(|&s| s > 0)
                && meta.len > stride
            {
                let n_segs = (meta.len - 1) / stride + 1;
                stride <= max_dgram_len && n_segs <= MAX_GRO_SEGMENTS_PER_SLOT
            } else {
                meta.len <= max_dgram_len
            }
        };

        let mut total_pooled = 0usize;
        let mut max_pooled_len = 0usize;
        let mut total_small_pooled = 0usize;
        let mut total_dgrams = 0usize;
        for meta in metas.iter().flatten() {
            if !meta_allowed(meta) {
                continue;
            }
            let len = meta.len;
            if let Some(stride) = meta.gro_stride.map(usize::from).filter(|&s| s > 0)
                && len > stride
            {
                let n_segs = (len - 1) / stride + 1;
                total_dgrams += n_segs;
                if stride > INPLACE_COPY_THRESHOLD && stride <= ts_packet::pool::SMALL_BUF_CAP {
                    total_small_pooled += n_segs;
                } else if (GRO_POOL_MIN_STRIDE..=ts_packet::pool::DEFAULT_BUF_CAP).contains(&stride)
                {
                    total_pooled += n_segs;
                    max_pooled_len = max_pooled_len.max(stride);
                }
            } else if len > 0 || meta.gro_stride.is_none() {
                total_dgrams += 1;
                if len <= INPLACE_COPY_THRESHOLD {
                    total_small_pooled += 1;
                } else if len <= ts_packet::pool::DEFAULT_BUF_CAP {
                    total_pooled += 1;
                    max_pooled_len = max_pooled_len.max(len);
                }
            }
        }

        scratch_bufs.clear();
        if total_pooled > 0 {
            ts_packet::pool::acquire_raw_batch(scratch_bufs, total_pooled, max_pooled_len);
        }
        let small_base = scratch_bufs.len();
        if total_small_pooled > 0 {
            ts_packet::pool::acquire_small_raw_batch(scratch_bufs, total_small_pooled);
        }
        let mut mtu_cursor = 0usize;
        let mut small_cursor = small_base;
        out.reserve(total_dgrams);

        for (slot, maybe_meta) in buffers.iter_mut().zip(metas.iter()) {
            let Some(meta) = maybe_meta else {
                slot.clear();
                continue;
            };
            if !meta_allowed(meta) {
                slot.clear();
                continue;
            }
            let raw = slot.as_ref();
            let len = raw.len();
            if let Some(stride) = meta.gro_stride.map(usize::from).filter(|&s| s > 0)
                && len > stride
            {
                if stride <= INPLACE_COPY_THRESHOLD {
                    let before = out.len();
                    let tight = BytesMut::from(raw);
                    split_datagram_bytes(tight, meta.gro_stride, meta.from, meta.local_ip, out);
                    if meta.cmsg_truncated {
                        for d in &mut out[before..] {
                            d.cmsg_truncated = true;
                        }
                    }
                } else if stride <= ts_packet::pool::SMALL_BUF_CAP {
                    let mut off = 0usize;
                    while off < len {
                        let end = (off + stride).min(len);
                        let mut buf = if small_cursor < scratch_bufs.len() {
                            let b = core::mem::take(&mut scratch_bufs[small_cursor]);
                            small_cursor += 1;
                            b
                        } else {
                            BytesMut::with_capacity(ts_packet::pool::SMALL_BUF_CAP)
                        };
                        buf.extend_from_slice(&raw[off..end]);
                        out.push(Datagram::new_with_trunc(
                            ts_packet::PacketMut::from_bytes_mut(buf),
                            meta.from,
                            meta.local_ip,
                            meta.cmsg_truncated,
                        ));
                        off = end;
                    }
                } else if (GRO_POOL_MIN_STRIDE..=ts_packet::pool::DEFAULT_BUF_CAP).contains(&stride)
                {
                    let mut off = 0usize;
                    while off < len {
                        let end = (off + stride).min(len);
                        let mut buf = if mtu_cursor < small_base {
                            let b = core::mem::take(&mut scratch_bufs[mtu_cursor]);
                            mtu_cursor += 1;
                            b
                        } else {
                            BytesMut::with_capacity(stride)
                        };
                        buf.extend_from_slice(&raw[off..end]);
                        out.push(Datagram::new_with_trunc(
                            ts_packet::PacketMut::from_bytes_mut(buf),
                            meta.from,
                            meta.local_ip,
                            meta.cmsg_truncated,
                        ));
                        off = end;
                    }
                } else {
                    let mut off = 0usize;
                    while off < len {
                        let end = (off + stride).min(len);
                        out.push(Datagram::new_with_trunc(
                            ts_packet::PacketMut::from(&raw[off..end]),
                            meta.from,
                            meta.local_ip,
                            meta.cmsg_truncated,
                        ));
                        off = end;
                    }
                }
            } else if len > 0 || meta.gro_stride.is_none() {
                let pkt = if len <= INPLACE_COPY_THRESHOLD {
                    let mut buf = if small_cursor < scratch_bufs.len() {
                        let b = core::mem::take(&mut scratch_bufs[small_cursor]);
                        small_cursor += 1;
                        b
                    } else {
                        BytesMut::with_capacity(ts_packet::pool::SMALL_BUF_CAP)
                    };
                    buf.extend_from_slice(raw);
                    ts_packet::PacketMut::from_bytes_mut(buf)
                } else if len <= ts_packet::pool::DEFAULT_BUF_CAP {
                    let mut buf = if mtu_cursor < small_base {
                        let b = core::mem::take(&mut scratch_bufs[mtu_cursor]);
                        mtu_cursor += 1;
                        b
                    } else {
                        BytesMut::with_capacity(len)
                    };
                    buf.extend_from_slice(raw);
                    ts_packet::PacketMut::from_bytes_mut(buf)
                } else {
                    ts_packet::PacketMut::from(raw)
                };
                out.push(Datagram::new_with_trunc(
                    pkt,
                    meta.from,
                    meta.local_ip,
                    meta.cmsg_truncated,
                ));
            }
            slot.clear();
        }
        scratch_bufs.clear();
        if scratch_bufs.capacity() > 256 {
            scratch_bufs.shrink_to(256);
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn batch_into_linux(
        socket: &UdpSocket,
        buffers: &mut [BytesMut],
        scratch_bufs: &mut Vec<BytesMut>,
        scratch: &mut LinuxBatchScratch,
        slot_len: usize,
        max_dgram_len: usize,
        remote: Option<SocketAddr>,
        out: &mut Vec<Datagram>,
    ) -> io::Result<usize> {
        let batch_cap = buffers.len().min(MAX_BATCH);
        let namelen_init = core::mem::size_of::<libc::sockaddr_storage>() as _;
        let controllen_init = crate::pktinfo::CMSG_BUF_LEN as _;
        // Derive all raw base pointers once before the loop so no intermediate `Box` deref
        // invalidates pointers stored in `headers[i].msg_hdr` before `libc::recvmmsg`.
        let addrs_ptr = scratch.addresses.as_mut_ptr();
        let iovs_ptr = scratch.iovs.as_mut_ptr();
        let cmsgs_ptr = scratch.cmsgs.as_mut_ptr();
        let headers_ptr = scratch.headers.as_mut_ptr();
        for (i, buf) in buffers.iter_mut().enumerate().take(batch_cap) {
            buf.clear();
            if buf.capacity() < slot_len {
                buf.reserve(slot_len);
            }
            let spare = buf.spare_capacity_mut();
            assert!(
                spare.len() >= slot_len,
                "BytesMut capacity ({}) smaller than slot_len ({slot_len})",
                spare.len()
            );
            // SAFETY: `i < batch_cap <= MAX_BATCH`, and each array has length `MAX_BATCH`.
            unsafe {
                let iov = iovs_ptr.add(i);
                (*iov).iov_base = spare.as_mut_ptr().cast();
                (*iov).iov_len = slot_len;

                let hdr = headers_ptr.add(i);
                (*hdr).msg_len = 0;
                (*hdr).msg_hdr.msg_name = addrs_ptr.add(i).cast();
                (*hdr).msg_hdr.msg_namelen = namelen_init;
                (*hdr).msg_hdr.msg_iov = iov;
                (*hdr).msg_hdr.msg_iovlen = 1 as _;
                (*hdr).msg_hdr.msg_control = (*cmsgs_ptr.add(i)).buf.as_mut_ptr().cast();
                (*hdr).msg_hdr.msg_controllen = controllen_init;
                (*hdr).msg_hdr.msg_flags = 0;
            }
        }
        // SAFETY: `headers_ptr[..batch_cap]`, `iovs_ptr`, `addrs_ptr`, `cmsgs_ptr`, and
        // `buffers[..batch_cap]` spare capacities are disjoint, freshly derived, and live for this
        // synchronous nonblocking syscall.
        let n = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                headers_ptr,
                batch_cap as _,
                libc::MSG_DONTWAIT as _,
                core::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = (n as usize).min(batch_cap);
        let metrics = metrics_enabled();
        if metrics {
            BATCHES[count].fetch_add(1, Ordering::Relaxed);
        }
        let mut metas: [Option<ParsedMeta>; MAX_BATCH] = [None; MAX_BATCH];
        for i in 0..count {
            // SAFETY: `i < count <= batch_cap <= MAX_BATCH`; kernel wrote `headers_ptr[i]`,
            // `addrs_ptr[i]`, and `cmsgs_ptr[i]` via the pointers derived above.
            let (len, namelen, flags) = unsafe {
                let hdr = &*headers_ptr.add(i);
                (
                    (hdr.msg_len as usize).min(slot_len),
                    hdr.msg_hdr.msg_namelen,
                    hdr.msg_hdr.msg_flags,
                )
            };
            let payload_truncated = flags & libc::MSG_TRUNC != 0;
            if metrics && payload_truncated {
                TRUNCATED.fetch_add(1, Ordering::Relaxed);
            }
            if max_dgram_len < usize::MAX && payload_truncated {
                continue;
            }
            let (from, local_ip, gro_stride, cmsg_truncated) = {
                let cmsg_truncated = flags & libc::MSG_CTRUNC != 0;
                let (local_ip, gro_stride) = if cmsg_truncated {
                    tracing::debug!(
                        slot = i,
                        "magicsock: ancillary cmsg truncated (MSG_CTRUNC); skipping cmsgs"
                    );
                    (None, None)
                } else {
                    // SAFETY: `recvmmsg` populated `headers_ptr[i].msg_hdr` and `cmsgs_ptr[i]`.
                    let info =
                        unsafe { crate::pktinfo::parse_cmsg_info(&(*headers_ptr.add(i)).msg_hdr) };
                    (info.local_ip, info.gro_stride)
                };
                match remote {
                    Some(r) => (r, local_ip, gro_stride, cmsg_truncated),
                    None => {
                        // SAFETY: `recvmmsg` initialized `namelen` bytes of `addrs_ptr[i]`.
                        let addr_storage = unsafe { *addrs_ptr.add(i) };
                        let from = match crate::pktinfo::sockaddr_to_socket_addr(
                            addr_storage,
                            namelen,
                        ) {
                            Ok(addr) => addr,
                            Err(err) => {
                                tracing::debug!(slot = i, error = %err, "magicsock: skipping batch datagram with invalid source address");
                                continue;
                            }
                        };
                        (from, local_ip, gro_stride, cmsg_truncated)
                    }
                }
            };
            // SAFETY: kernel initialized the first `len` bytes of `buffers[i]`'s spare capacity.
            unsafe { buffers[i].set_len(len) };
            metas[i] = Some(ParsedMeta {
                len,
                from,
                local_ip,
                gro_stride,
                cmsg_truncated,
                payload_truncated,
            });
        }
        materialize_batch_bounded(
            &mut buffers[..count],
            &metas[..count],
            max_dgram_len,
            scratch_bufs,
            out,
        );
        Ok(count)
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn batch_into_apple(
        socket: &UdpSocket,
        buffers: &mut [BytesMut],
        scratch_bufs: &mut Vec<BytesMut>,
        slot_len: usize,
        max_dgram_len: usize,
        remote: Option<SocketAddr>,
        out: &mut Vec<Datagram>,
    ) -> io::Result<usize> {
        if buffers.len() <= GRO_MAX_BATCH {
            batch_apple_with::<GRO_MAX_BATCH>(
                socket,
                buffers,
                scratch_bufs,
                slot_len,
                max_dgram_len,
                remote,
                out,
            )
        } else {
            batch_apple_with::<MAX_BATCH>(
                socket,
                buffers,
                scratch_bufs,
                slot_len,
                max_dgram_len,
                remote,
                out,
            )
        }
    }

    #[cfg(target_vendor = "apple")]
    fn batch_apple_with<const CAP: usize>(
        socket: &UdpSocket,
        buffers: &mut [BytesMut],
        scratch_bufs: &mut Vec<BytesMut>,
        slot_len: usize,
        max_dgram_len: usize,
        remote: Option<SocketAddr>,
        out: &mut Vec<Datagram>,
    ) -> io::Result<usize> {
        let batch_cap = buffers.len().min(CAP);
        // SAFETY: all-zero sockaddr_storage is valid output storage; the syscall fills each source.
        let mut addresses: [libc::sockaddr_storage; CAP] = unsafe { core::mem::zeroed() };
        let mut iovs: [libc::iovec; CAP] = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; CAP];
        for (buf, iov) in buffers[..batch_cap]
            .iter_mut()
            .zip(iovs[..batch_cap].iter_mut())
        {
            buf.clear();
            if buf.capacity() < slot_len {
                buf.reserve(slot_len);
            }
            let spare = buf.spare_capacity_mut();
            assert!(
                spare.len() >= slot_len,
                "BytesMut capacity ({}) smaller than slot_len ({slot_len})",
                spare.len()
            );
            iov.iov_base = spare.as_mut_ptr().cast();
            iov.iov_len = slot_len;
        }
        let mut cmsgs: [crate::pktinfo::AlignedCmsgBuf; CAP] =
            [crate::pktinfo::AlignedCmsgBuf::default(); CAP];
        let mut headers: [Header; CAP] = core::array::from_fn(|i| Header {
            name: (&raw mut addresses[i]).cast(),
            namelen: core::mem::size_of::<libc::sockaddr_storage>() as _,
            iov: &raw mut iovs[i],
            iovlen: 1,
            control: cmsgs[i].buf.as_mut_ptr().cast(),
            controllen: crate::pktinfo::CMSG_BUF_LEN as _,
            flags: 0,
            datalen: 0,
        });
        // SAFETY: headers[..batch_cap], iovs[..batch_cap], addresses, cmsgs and buffers outlive syscall.
        let n = unsafe {
            recvmsg_x(
                socket.as_raw_fd(),
                headers.as_mut_ptr(),
                batch_cap as _,
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = (n as usize).min(batch_cap);
        let metrics = metrics_enabled();
        if metrics {
            BATCHES[count].fetch_add(1, Ordering::Relaxed);
        }
        let mut metas: [Option<ParsedMeta>; CAP] = [None; CAP];
        for i in 0..count {
            let (len, namelen, flags) = (
                headers[i].datalen.min(slot_len),
                headers[i].namelen,
                headers[i].flags,
            );
            let payload_truncated = flags & libc::MSG_TRUNC != 0;
            if metrics && payload_truncated {
                TRUNCATED.fetch_add(1, Ordering::Relaxed);
            }
            if max_dgram_len < usize::MAX && payload_truncated {
                continue;
            }
            let from = match remote {
                Some(r) => r,
                None => match crate::pktinfo::sockaddr_to_socket_addr(addresses[i], namelen) {
                    Ok(addr) => addr,
                    Err(err) => {
                        tracing::debug!(slot = i, error = %err, "magicsock: skipping batch datagram with invalid source address");
                        continue;
                    }
                },
            };
            let cmsg_truncated = flags & libc::MSG_CTRUNC != 0;
            let local_ip = if cmsg_truncated {
                None
            } else {
                // SAFETY: zeroed `msghdr` avoids platform private padding fields.
                let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
                hdr.msg_control = headers[i].control;
                hdr.msg_controllen = headers[i].controllen as _;
                hdr.msg_flags = flags;
                // SAFETY: `recvmsg_x` populated `cmsgs[i]` up to `headers[i].controllen`.
                unsafe { crate::pktinfo::parse_cmsg_info(&hdr) }.local_ip
            };
            // SAFETY: kernel initialized the first `len` bytes of `buffers[i]`'s spare capacity.
            unsafe { buffers[i].set_len(len) };
            metas[i] = Some(ParsedMeta {
                len,
                from,
                local_ip,
                gro_stride: None,
                cmsg_truncated,
                payload_truncated,
            });
        }
        materialize_batch_bounded(
            &mut buffers[..count],
            &metas[..count],
            max_dgram_len,
            scratch_bufs,
            out,
        );
        Ok(count)
    }
}

#[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mixed_sources_boundaries_and_truncation() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = rx.local_addr().unwrap();
        for i in 0..75u8 {
            let tx = if i % 2 == 0 { &a } else { &b };
            let payload = if i == 17 {
                vec![i; 2000]
            } else if i == 70 {
                // Larger than INPLACE_COPY_THRESHOLD (256B) to exercise zero-copy buffer swap.
                vec![i; 1200]
            } else {
                vec![i; i as usize]
            };
            tx.send_to(&payload, dst).await.unwrap();
        }
        let mut receiver = Receiver::new();
        let mut got = Vec::new();
        while got.len() < 75 {
            let batch =
                tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&rx, None))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(!batch.is_empty() && batch.len() <= MAX_BATCH);
            got.extend(batch);
        }
        assert!(receiver.kernel, "the test must exercise the native syscall");
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        // Two independent sender sockets (`a` and `b`) may interleave across each other when a
        // host-level NetworkExtension UDP filter is active on macOS, while preserving strict
        // per-socket FIFO order, source attribution, truncation, and zero-copy buffer swap.
        let mut next_even = 0u8;
        let mut next_odd = 1u8;
        for dgram in &got {
            let i = if dgram.from == a_addr {
                let cur = next_even;
                next_even += 2;
                cur
            } else if dgram.from == b_addr {
                let cur = next_odd;
                next_odd += 2;
                cur
            } else {
                panic!("unexpected datagram source {}", dgram.from);
            };
            let want_len = if i == 17 {
                BUFFER_LEN
            } else if i == 70 {
                1200
            } else {
                i as usize
            };
            assert_eq!(dgram.data.len(), want_len);
            assert!(dgram.data.iter().all(|v| *v == i));
        }
        assert_eq!(next_even, 76);
        assert_eq!(next_odd, 75);
    }

    #[tokio::test]
    async fn unavailable_syscall_falls_back_without_losing_datagrams() {
        for errno in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP] {
            let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            tx.send_to(b"first", rx.local_addr().unwrap())
                .await
                .unwrap();
            tx.send_to(b"second", rx.local_addr().unwrap())
                .await
                .unwrap();
            let mut receiver = Receiver::new();
            let got = rx
                .async_io(Interest::READABLE, || {
                    receiver.try_recv_with(&rx, None, |_, _, _, _| {
                        Err(io::Error::from_raw_os_error(errno))
                    })
                })
                .await
                .unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].data, ts_packet::PacketMut::from(&b"first"[..]));
            assert_eq!(got[0].from, tx.local_addr().unwrap());
            assert!(!receiver.kernel);
            let got = rx
                .async_io(Interest::READABLE, || {
                    receiver
                        .try_recv_with(&rx, None, |_, _, _, _| panic!("disabled kernel retried"))
                })
                .await
                .unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].data, ts_packet::PacketMut::from(&b"second"[..]));
            assert_eq!(got[0].from, tx.local_addr().unwrap());
        }
    }

    #[tokio::test]
    async fn cancelled_empty_receive_and_connected_attribution() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        rx.connect(tx.local_addr().unwrap()).await.unwrap();
        let mut receiver = Receiver::new();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                receiver.recv(&rx, Some(tx.local_addr().unwrap()))
            )
            .await
            .is_err()
        );
        for i in 0..4u8 {
            tx.send_to(&[i], rx.local_addr().unwrap()).await.unwrap();
        }
        let mut got = Vec::new();
        while got.len() < 4 {
            got.extend(
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    receiver.recv(&rx, Some(tx.local_addr().unwrap())),
                )
                .await
                .unwrap()
                .unwrap(),
            );
        }
        assert_eq!(
            got,
            (0..4u8)
                .map(|i| Datagram::plain(
                    ts_packet::PacketMut::from(&[i]),
                    tx.local_addr().unwrap()
                ))
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn would_block_does_not_disable_batching() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut receiver = Receiver::new();
        let error = receiver
            .try_recv_with(
                &rx,
                None,
                |_, _, _, _| Err(io::ErrorKind::WouldBlock.into()),
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(receiver.kernel);
    }

    #[tokio::test]
    async fn inplace_copy_threshold_and_bytes_mut_swap() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer: SocketAddr = "198.51.100.10:41641".parse().unwrap();
        let mut receiver = Receiver::new();
        let small_slot_ptr = receiver.buffers[0].as_ptr();
        let large_slot_ptr = receiver.buffers[1].as_ptr();

        let got = receiver
            .try_recv_with(&rx, None, |_, buffers, _, _| {
                // Slot 0: small payload (<= INPLACE_COPY_THRESHOLD): should copy and keep slot allocation.
                buffers[0].clear();
                buffers[0].reserve(BUFFER_LEN);
                for (i, slot) in buffers[0].spare_capacity_mut()[..64].iter_mut().enumerate() {
                    slot.write((i & 0xff) as u8);
                }
                // SAFETY: `reserve(BUFFER_LEN)` guarantees capacity >= 1600 >= 64, and the loop
                // above initialised the first 64 bytes of spare capacity, so `set_len(64)` only
                // exposes initialised bytes.
                unsafe { buffers[0].set_len(64) };
                let small_pkt = ts_packet::PacketMut::from(buffers[0].as_ref());
                buffers[0].clear();

                // Slot 1: large payload (> INPLACE_COPY_THRESHOLD): should swap slot allocation zero-copy.
                buffers[1].clear();
                buffers[1].reserve(BUFFER_LEN);
                for slot in buffers[1].spare_capacity_mut()[..1200].iter_mut() {
                    slot.write(0x5a);
                }
                // SAFETY: `reserve(BUFFER_LEN)` guarantees capacity >= 1600 >= 1200, and the loop
                // above initialised the first 1200 bytes of spare capacity, so `set_len(1200)` only
                // exposes initialised bytes.
                unsafe { buffers[1].set_len(1200) };
                let owned =
                    core::mem::replace(&mut buffers[1], BytesMut::with_capacity(BUFFER_LEN));
                let large_pkt = ts_packet::PacketMut::from_bytes_mut(owned);

                Ok(vec![
                    Datagram::plain(small_pkt, peer),
                    Datagram::plain(large_pkt, peer),
                ])
            })
            .unwrap();

        assert_eq!(got.len(), 2);
        assert_eq!(got[0].data.len(), 64);
        assert_ne!(got[0].data.as_ref().as_ptr(), small_slot_ptr);
        assert_eq!(receiver.buffers[0].as_ptr(), small_slot_ptr);

        assert_eq!(got[1].data.len(), 1200);
        assert_eq!(got[1].data.as_ref().as_ptr(), large_slot_ptr);
        assert_ne!(receiver.buffers[1].as_ptr(), large_slot_ptr);
    }

    #[test]
    fn split_datagram_bytes_slices_gro_super_packet_zero_copy() {
        let mut raw = BytesMut::with_capacity(4096);
        raw.extend_from_slice(&vec![0x11u8; 1456]);
        raw.extend_from_slice(&vec![0x22u8; 1456]);
        raw.extend_from_slice(&vec![0x33u8; 256]);
        let base_ptr = raw.as_ptr();
        let peer: SocketAddr = "198.51.100.10:41641".parse().unwrap();
        let local_ip: IpAddr = "192.0.2.1".parse().unwrap();

        let mut out = Vec::new();
        split_datagram_bytes(raw, Some(1456), peer, Some(local_ip), &mut out);

        assert_eq!(out.len(), 3);
        assert_eq!(out[0].data.len(), 1456);
        assert_eq!(out[0].data.as_ref().as_ptr(), base_ptr);
        assert!(out[0].data.iter().all(|&b| b == 0x11));

        assert_eq!(out[1].data.len(), 1456);
        // SAFETY: `raw` holds 1456 + 1456 + 256 = 3168 bytes, so `base_ptr + 1456` is in bounds
        // of the same allocation (and `base_ptr` is only used for pointer comparison, never
        // dereferenced here).
        assert_eq!(out[1].data.as_ref().as_ptr(), unsafe { base_ptr.add(1456) });
        assert!(out[1].data.iter().all(|&b| b == 0x22));

        assert_eq!(out[2].data.len(), 256);
        // SAFETY: `raw` holds 3168 bytes, so `base_ptr + 2912` is in bounds of the same
        // allocation (256 bytes remain), and the pointer is only compared, never dereferenced.
        assert_eq!(out[2].data.as_ref().as_ptr(), unsafe { base_ptr.add(2912) });
        assert!(out[2].data.iter().all(|&b| b == 0x33));
        assert!(
            out.iter()
                .all(|d| d.from == peer && d.local_ip == Some(local_ip))
        );
    }

    #[tokio::test]
    async fn gro_slot_is_retained_for_uncoalesced_mtu_packet() {
        let mut receiver = Receiver::with_gro(true);
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = vec![0x7Au8; 1456];
        tx.send_to(&payload, rx.local_addr().unwrap())
            .await
            .unwrap();

        let slot0_ptr = receiver.buffers[0].as_ptr();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&rx, None))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data.as_ref(), payload.as_slice());
        // The 64 KiB GRO slab stays pinned in `receiver.buffers[0]` for uncoalesced packets <= BUFFER_LEN.
        assert_eq!(receiver.buffers[0].as_ptr(), slot0_ptr);
    }

    #[test]
    fn coalesced_small_gro_batch_retains_64k_slot_and_preserves_headroom() {
        let mut receiver = Receiver::with_gro(true);
        let slot0_ptr = receiver.buffers[0].as_ptr();
        let peer: SocketAddr = "198.51.100.10:41641".parse().unwrap();

        // Simulate a 4-packet coalesced UDP_GRO batch.
        receiver.buffers[0].clear();
        for n in 0..4u8 {
            receiver.buffers[0].extend_from_slice(&vec![0x10 + n; 1280]);
        }
        let mut out = Vec::new();
        let mut scratch = Vec::new();
        push_received_slot(
            &mut receiver.buffers[0],
            Some(1280),
            peer,
            None,
            &mut scratch,
            &mut out,
        );

        assert_eq!(receiver.buffers[0].as_ptr(), slot0_ptr);
        assert_eq!(receiver.buffers[0].capacity(), GRO_BUFFER_LEN);
        assert_eq!(out.len(), 4);
        for (i, mut d) in out.into_iter().enumerate() {
            assert_eq!(d.data.len(), 1280);
            assert!(d.data.iter().all(|&b| b == 0x10 + i as u8));
            assert_ne!(d.data.as_ref().as_ptr(), slot0_ptr);
            // Verify WireGuard decrypt + TUN VIRTIO_NET_HDR headroom still works on split slices.
            d.data.truncate_front(16);
            d.data.grow_front(12);
            assert_eq!(d.data.len(), 1280 - 16 + 12);
            ts_packet::pool::recycle_packet(d.data);
        }
    }

    #[test]
    fn coalesced_large_gro_batch_retains_64k_slot_without_detaching() {
        let mut receiver = Receiver::with_gro(true);
        let slot0_ptr = receiver.buffers[0].as_ptr();
        let peer: SocketAddr = "198.51.100.11:41641".parse().unwrap();

        // Simulate a 44-packet (56 KiB) coalesced UDP_GRO super-packet.
        receiver.buffers[0].clear();
        for n in 0..44u8 {
            receiver.buffers[0].extend_from_slice(&vec![0x40 + n; 1312]);
        }
        let len = receiver.buffers[0].len();
        assert!(len > 50 * 1024);
        let mut out = Vec::new();
        let mut scratch = Vec::new();
        push_received_slot(
            &mut receiver.buffers[0],
            Some(1312),
            peer,
            None,
            &mut scratch,
            &mut out,
        );

        assert_eq!(receiver.buffers[0].as_ptr(), slot0_ptr);
        assert_eq!(receiver.buffers[0].capacity(), GRO_BUFFER_LEN);
        assert_eq!(out.len(), 44);
        let mut pkts = Vec::with_capacity(out.len());
        for (i, d) in out.into_iter().enumerate() {
            assert_eq!(d.data.len(), 1312);
            assert!(d.data.iter().all(|&b| b == 0x40 + i as u8));
            assert_ne!(d.data.as_ref().as_ptr(), slot0_ptr);
            pkts.push(d.data);
        }
        ts_packet::pool::recycle_batch(pkts);
    }

    #[test]
    fn small_stride_gro_batch_does_not_amplify_into_mtu_pool_buffers() {
        let mut receiver = Receiver::with_gro(true);
        let slot0_ptr = receiver.buffers[0].as_ptr();
        let peer: SocketAddr = "198.51.100.12:41641".parse().unwrap();

        // Simulate 128 tiny 16-byte coalesced UDP_GRO segments (stride <= INPLACE_COPY_THRESHOLD).
        receiver.buffers[0].clear();
        for n in 0..128u8 {
            receiver.buffers[0].extend_from_slice(&[n; 16]);
        }
        let mut out = Vec::new();
        let mut scratch = Vec::new();
        push_received_slot(
            &mut receiver.buffers[0],
            Some(16),
            peer,
            None,
            &mut scratch,
            &mut out,
        );

        assert_eq!(receiver.buffers[0].as_ptr(), slot0_ptr);
        assert_eq!(
            scratch.capacity(),
            0,
            "small-stride GRO must not touch scratch_bufs/pool"
        );
        assert_eq!(out.len(), 128);
        for (i, d) in out.into_iter().enumerate() {
            assert_eq!(d.data.len(), 16);
            assert!(
                d.data.capacity() <= INPLACE_COPY_THRESHOLD,
                "tiny segment must not allocate MTU-sized pool buffer"
            );
            assert!(d.data.iter().all(|&b| b == i as u8));
        }
    }

    #[test]
    fn materialize_batch_single_lock_handles_mixed_small_pool_jumbo_and_gro_slots() {
        let mut receiver = Receiver::with_gro(true);
        let peer_a: SocketAddr = "198.51.100.20:41641".parse().unwrap();
        let peer_b: SocketAddr = "198.51.100.21:41641".parse().unwrap();

        // Slot 0: small datagram (<= INPLACE_COPY_THRESHOLD = 256), no pool buffer.
        receiver.buffers[0].clear();
        receiver.buffers[0].extend_from_slice(&[0x11; 64]);
        // Slot 1: 3-segment UDP_GRO coalesced WireGuard payload (3 * 1280 B, pool-eligible).
        receiver.buffers[1].clear();
        for seg in 0..3u8 {
            receiver.buffers[1].extend_from_slice(&vec![0x20 + seg; 1280]);
        }
        // Slot 2: single pool-eligible datagram (1312 B).
        receiver.buffers[2].clear();
        receiver.buffers[2].extend_from_slice(&vec![0x33; 1312]);
        // Slot 3: oversized datagram (1665 B, just above DEFAULT_BUF_CAP = 1664) must bypass
        // pool acquisition so it cannot inflate `max_pooled_len` and evict healthy 1664 B pool
        // buffers for the legitimate 1280 B / 1312 B WireGuard slots in the same batch.
        receiver.buffers[3].clear();
        receiver.buffers[3].extend_from_slice(&vec![0x44; 1665]);

        let metas = [
            Some(ParsedMeta {
                len: 64,
                from: peer_a,
                local_ip: None,
                gro_stride: None,
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 3 * 1280,
                from: peer_b,
                local_ip: None,
                gro_stride: Some(1280),
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 1312,
                from: peer_a,
                local_ip: None,
                gro_stride: None,
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 1665,
                from: peer_b,
                local_ip: None,
                gro_stride: None,
                cmsg_truncated: false,
                payload_truncated: false,
            }),
        ];

        let mut out = Vec::new();
        let Receiver {
            buffers,
            scratch_bufs,
            ..
        } = &mut receiver;
        sys::materialize_batch(buffers, &metas, scratch_bufs, &mut out);

        assert_eq!(
            out.len(),
            6,
            "1 small + 3 GRO + 1 pool + 1 oversized = 6 datagrams"
        );
        assert_eq!(out[0].from, peer_a);
        assert_eq!(out[0].data.len(), 64);
        assert!(out[0].data.iter().all(|&b| b == 0x11));

        for seg in 0..3usize {
            assert_eq!(out[1 + seg].from, peer_b);
            assert_eq!(out[1 + seg].data.len(), 1280);
            assert!(
                out[1 + seg].data.capacity() <= ts_packet::pool::MAX_RECYCLE_CAP,
                "1665 B peer datagram must not poison pooled GRO segment capacity (got {})",
                out[1 + seg].data.capacity()
            );
            assert!(out[1 + seg].data.iter().all(|&b| b == 0x20 + seg as u8));
        }

        assert_eq!(out[4].from, peer_a);
        assert_eq!(out[4].data.len(), 1312);
        assert!(
            out[4].data.capacity() <= ts_packet::pool::MAX_RECYCLE_CAP,
            "1665 B peer datagram must not poison pooled datagram capacity"
        );
        assert!(out[4].data.iter().all(|&b| b == 0x33));

        assert_eq!(out[5].from, peer_b);
        assert_eq!(out[5].data.len(), 1665);
        assert!(out[5].data.iter().all(|&b| b == 0x44));
        ts_packet::pool::recycle_batch(out.into_iter().map(|d| d.data));
    }

    #[test]
    fn materialize_batch_drops_oversized_non_gro_oversized_stride_and_payload_truncated() {
        let mut receiver = Receiver::with_gro_and_max_datagram(true, 4096);
        receiver.ensure_gro_slabs_for_test(5);
        let peer_ok: SocketAddr = "198.51.100.30:41641".parse().unwrap();
        let peer_bad: SocketAddr = "198.51.100.31:41641".parse().unwrap();

        // Slot 0: 20_000 B un-coalesced IP-fragmented UDP bomb (gro_stride = None > 4096) -> drop.
        receiver.buffers[0].clear();
        receiver.buffers[0].extend_from_slice(&vec![0xEE; 20_000]);

        // Slot 1: malformed/hostile gro_stride = 5000 (> 4096) -> drop.
        receiver.buffers[1].clear();
        receiver.buffers[1].extend_from_slice(&vec![0xDD; 10_000]);

        // Slot 2: legitimate 44-segment UDP_GRO burst (44 * 1320 = 58_080 B, stride 1320 <= 4096).
        receiver.buffers[2].clear();
        for seg in 0..44u8 {
            receiver.buffers[2].extend_from_slice(&vec![seg; 1320]);
        }

        // Slot 3: payload-truncated (MSG_TRUNC) datagram -> drop.
        receiver.buffers[3].clear();
        receiver.buffers[3].extend_from_slice(&vec![0x77; 1320]);

        // Slot 4: ancillary-truncated (MSG_CTRUNC) datagram -> drop prior to PacketMut allocation.
        receiver.buffers[4].clear();
        receiver.buffers[4].extend_from_slice(&vec![0x88; 1320]);

        let metas = [
            Some(ParsedMeta {
                len: 20_000,
                from: peer_bad,
                local_ip: None,
                gro_stride: None,
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 10_000,
                from: peer_bad,
                local_ip: None,
                gro_stride: Some(5000),
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 44 * 1320,
                from: peer_ok,
                local_ip: None,
                gro_stride: Some(1320),
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 1320,
                from: peer_ok,
                local_ip: None,
                gro_stride: None,
                cmsg_truncated: false,
                payload_truncated: true,
            }),
            Some(ParsedMeta {
                len: 1320,
                from: peer_ok,
                local_ip: None,
                gro_stride: None,
                cmsg_truncated: true,
                payload_truncated: false,
            }),
        ];

        let mut out = Vec::new();
        let Receiver {
            buffers,
            scratch_bufs,
            max_dgram_len,
            ..
        } = &mut receiver;
        sys::materialize_batch_bounded(buffers, &metas, *max_dgram_len, scratch_bufs, &mut out);

        assert_eq!(out.len(), 44, "only the 44 valid GRO segments must survive");
        for (i, d) in out.iter().enumerate() {
            assert_eq!(d.from, peer_ok);
            assert_eq!(d.data.len(), 1320);
            assert!(d.data.iter().all(|&b| b == i as u8));
        }
        ts_packet::pool::recycle_batch(out.into_iter().map(|d| d.data));
    }

    #[test]
    fn materialize_batch_caps_max_gro_segments_and_avoids_257b_pool_amplification() {
        let mut receiver = Receiver::with_gro_and_max_datagram(true, 4096);
        receiver.ensure_gro_slabs_for_test(4);
        let peer_bad: SocketAddr = "198.51.100.50:41641".parse().unwrap();
        let peer_ok: SocketAddr = "198.51.100.51:41641".parse().unwrap();

        // Slot 0: gro_stride = 1 across 65_536 B (65_536 segments > MAX_GRO_SEGMENTS_PER_SLOT = 128) -> drop!
        receiver.buffers[0].clear();
        receiver.buffers[0].extend_from_slice(&vec![0xAA; 65_536]);

        // Slot 1: 129 x 100 B (129 segments > MAX_GRO_SEGMENTS_PER_SLOT = 128) -> drop!
        receiver.buffers[1].clear();
        receiver.buffers[1].extend_from_slice(&vec![0xBB; 129 * 100]);

        // Slot 2: 64 x 257 B (just above INPLACE_COPY_THRESHOLD = 256, <= SMALL_BUF_CAP = 320) ->
        // must use SMALL_POOL (<= 320 B capacity), NEVER 1664 B DEFAULT_BUF_CAP (6.47x amplification)!
        receiver.buffers[2].clear();
        for i in 0..64u8 {
            receiver.buffers[2].extend_from_slice(&vec![i; 257]);
        }

        // Slot 3: 16 x 500 B (< GRO_POOL_MIN_STRIDE = 832) -> must NOT allocate 1664 B pool buffers!
        receiver.buffers[3].clear();
        for i in 0..16u8 {
            receiver.buffers[3].extend_from_slice(&vec![0x80 + i; 500]);
        }

        let metas = [
            Some(ParsedMeta {
                len: 65_536,
                from: peer_bad,
                local_ip: None,
                gro_stride: Some(1),
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 129 * 100,
                from: peer_bad,
                local_ip: None,
                gro_stride: Some(100),
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 64 * 257,
                from: peer_ok,
                local_ip: None,
                gro_stride: Some(257),
                cmsg_truncated: false,
                payload_truncated: false,
            }),
            Some(ParsedMeta {
                len: 16 * 500,
                from: peer_ok,
                local_ip: None,
                gro_stride: Some(500),
                cmsg_truncated: false,
                payload_truncated: false,
            }),
        ];

        let mut out = Vec::new();
        let Receiver {
            buffers,
            scratch_bufs,
            max_dgram_len,
            ..
        } = &mut receiver;
        sys::materialize_batch_bounded(buffers, &metas, *max_dgram_len, scratch_bufs, &mut out);

        assert_eq!(
            out.len(),
            64 + 16,
            "65_536-seg and 129-seg slots must be dropped"
        );
        for (i, d) in out.iter().enumerate().take(64) {
            assert_eq!(d.data.len(), 257);
            assert!(
                d.data.capacity() <= ts_packet::pool::SMALL_MAX_RECYCLE_CAP,
                "257 B GRO segment must not allocate 1664 B DEFAULT_BUF_CAP buffer (got cap {})",
                d.data.capacity()
            );
            assert!(d.data.iter().all(|&b| b == i as u8));
        }
        for i in 0..16usize {
            let d = &out[64 + i];
            assert_eq!(d.data.len(), 500);
            assert!(
                d.data.capacity() < ts_packet::pool::DEFAULT_BUF_CAP,
                "500 B GRO segment must not allocate 1664 B DEFAULT_BUF_CAP buffer (got cap {})",
                d.data.capacity()
            );
            assert!(d.data.iter().all(|&b| b == 0x80 + i as u8));
        }
        ts_packet::pool::recycle_batch(out.into_iter().map(|d| d.data));
    }

    #[tokio::test]
    async fn single_into_fallback_drops_oversized_and_releases_batch_buffers_and_set_gro_respects_max()
     {
        let mut r_toggle = Receiver::with_gro_and_max_datagram(true, 4096);
        assert_eq!(r_toggle.slot_len, GRO_BUFFER_LEN);
        r_toggle.set_gro(false);
        assert_eq!(
            r_toggle.slot_len, 4097,
            "set_gro(false) must preserve max_dgram_len + 1 rather than shrinking to 1600"
        );

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&tx);
        let dst = rx.local_addr().unwrap();

        // Send a 5000 B oversized datagram (> 4096) followed by a valid 512 B datagram.
        tx.send_to(&vec![0xFEu8; 5000], dst).await.unwrap();
        tx.send_to(&vec![0x42u8; 512], dst).await.unwrap();

        let mut receiver = Receiver::with_gro_and_max_datagram(false, 4096);
        let first = rx
            .async_io(Interest::READABLE, || {
                receiver.try_recv_with(&rx, None, |_, _, _, _| {
                    Err(io::Error::from_raw_os_error(libc::ENOSYS))
                })
            })
            .await
            .unwrap();
        assert!(!receiver.kernel);
        assert!(
            receiver.buffers.is_empty(),
            "batch slot buffers must be released once kernel batching is disabled"
        );
        assert!(
            first.is_empty(),
            "oversized 5000 B datagram on single_into fallback must be dropped"
        );

        let second = receiver.recv(&rx, None).await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].data.len(), 512);
        assert!(second[0].data.iter().all(|&b| b == 0x42));
    }

    #[test]
    fn set_gro_claims_gro_slot_budget_when_toggling_from_non_gro() {
        let budget = GroSlotBudget::new(4);
        let mut q0 = Receiver::with_gro_budget(true, 4, Some(budget.clone()));
        let mut q1 = Receiver::with_gro_budget(false, 4, Some(budget.clone()));
        let mut q2 = Receiver::with_gro_budget(true, 4, Some(budget.clone()));
        let mut q3 = Receiver::with_gro_budget(true, 4, Some(budget));

        // Simulate q0 claiming first (10 slots), while q1 initially allocated non-GRO buffers
        // (64 * 1601 B, 0 GRO budget slots claimed), then q2 and q3 claiming (3 and 3 or 2 and 2),
        // OR q1 toggling `set_gro(true)` after q0/q2/q3 already claimed 10 + 2 + 2 = 14 slots!
        q0.gro_max_batch = q0.gro_budget.take().unwrap().claim_one_queue();
        q0.buffers = (0..q0.gro_max_batch)
            .map(|_| BytesMut::with_capacity(q0.slot_len))
            .collect();
        // q1 allocates non-GRO buffers first without claiming GRO budget:
        q1.buffers = (0..MAX_BATCH)
            .map(|_| BytesMut::with_capacity(q1.slot_len))
            .collect();
        q2.gro_max_batch = q2.gro_budget.take().unwrap().claim_one_queue();
        q2.buffers = (0..q2.gro_max_batch)
            .map(|_| BytesMut::with_capacity(q2.slot_len))
            .collect();
        q3.gro_max_batch = q3.gro_budget.take().unwrap().claim_one_queue();
        q3.buffers = (0..q3.gro_max_batch)
            .map(|_| BytesMut::with_capacity(q3.slot_len))
            .collect();

        // Later rebind enables `UDP_GRO` on q1: `set_gro(true)` MUST claim from `gro_budget`
        // so aggregate 64 KiB GRO slots across all 4 queues never exceed 16 (1.0 MiB)!
        q1.set_gro(true);
        let total_gro_slots = q0.buffers.len() + q1.buffers.len() + q2.buffers.len() + q3.buffers.len();
        assert_eq!(
            total_gro_slots, GRO_MAX_BATCH,
            "aggregate 64 KiB GRO slots across 4 queues must stay capped at {GRO_MAX_BATCH}, got {total_gro_slots}"
        );
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[test]
    fn single_queue_gro_starts_lazy_ramps_and_trims_idle() {
        let budget = GroSlotBudget::new(1);
        let mut r1 = Receiver::with_gro_budget(true, 1, Some(budget));
        assert_eq!(r1.allocated_slabs(), 0, "single-queue GRO must start lazy");
        let r2 = Receiver::with_gro_and_max_datagram(true, 2048);
        assert_eq!(r2.allocated_slabs(), 0, "relay/connected GRO must start lazy");

        r1.ensure_initial_gro_buffers_for_test();
        assert_eq!(r1.allocated_slabs(), 2);
        r1.grow_on_saturation(2);
        assert_eq!(r1.allocated_slabs(), 4);
        r1.grow_on_saturation(4);
        assert_eq!(r1.allocated_slabs(), 8);
        r1.grow_on_saturation(8);
        assert_eq!(r1.allocated_slabs(), 16);
        r1.grow_on_saturation(16);
        assert_eq!(r1.allocated_slabs(), 16);

        r1.trim_idle_gro_buffers();
        assert_eq!(r1.allocated_slabs(), 0);
        // Re-warming after idle trim must still be able to ramp back to 16 without re-claiming GroSlotBudget.
        r1.ensure_initial_gro_buffers_for_test();
        assert_eq!(r1.allocated_slabs(), 2);
        r1.grow_on_saturation(2);
        r1.grow_on_saturation(4);
        r1.grow_on_saturation(8);
        assert_eq!(r1.allocated_slabs(), 16);
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    #[test]
    fn set_gro_true_with_preallocated_buffers_anchors_fixed_idle_trim_deadline() {
        let budget = GroSlotBudget::new(1);
        let mut rx = Receiver::with_gro_budget(false, 1, Some(budget));
        rx.ensure_initial_gro_buffers_for_test();
        assert_eq!(rx.allocated_slabs(), MAX_BATCH);

        rx.set_gro(true);
        assert_eq!(rx.allocated_slabs(), GRO_INITIAL_BATCH);

        let d1 = rx
            .next_gro_idle_trim_deadline()
            .expect("GRO slabs must arm idle trim deadline");
        std::thread::sleep(std::time::Duration::from_millis(5));
        let d2 = rx
            .next_gro_idle_trim_deadline()
            .expect("GRO slabs must keep fixed idle trim deadline");
        assert_eq!(
            d1, d2,
            "set_gro(true) with preallocated buffers must set last_gro_recv_at so deadline does not slide"
        );
    }
}
