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
    handle_virtio_read,
};
use super::{AsyncTunDevice, Error};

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
/// Maximum number of warm 64 KiB GRO head buffers retained across active batches (`<= 2 MiB`,
/// trimmed back to zero after `WARM_GRO_IDLE_TRIM` of inactivity).
#[cfg(target_os = "linux")]
const MAX_WARM_GRO_HEADS: usize = 32;
/// Idle timeout after which warm 64 KiB GRO head buffers are released back to the allocator.
#[cfg(target_os = "linux")]
const WARM_GRO_IDLE_TRIM: Duration = Duration::from_secs(10);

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
    slots: Vec<PacketMut>,
    sizes: Vec<usize>,
    slot_len: usize,
}

#[cfg(target_os = "linux")]
impl LinuxRxOffload {
    fn new(mtu: usize) -> Self {
        let slot_len = mtu.max(1600);
        // Allocate RX offload buffers lazily on first read instead of eagerly touching 1,408
        // slots (~1.1 MiB RSS) at startup on every Linux node.
        Self {
            orig_buf: Vec::new(),
            slots: Vec::new(),
            sizes: Vec::new(),
            slot_len,
        }
    }

    fn ensure_orig_buf(&mut self) {
        if self.orig_buf.is_empty() {
            self.orig_buf.resize(VIRTIO_NET_HDR_LEN + 65536, 0);
        }
    }

    fn prepare_slots(&mut self, needed: usize) {
        if self.sizes.len() < needed {
            self.sizes.resize(needed, 0);
        }
        if needed <= INITIAL_STD_OFFLOAD_SLOTS {
            let missing = needed.saturating_sub(self.slots.len());
            if missing > 0 {
                ts_packet::pool::acquire_batch_with_space(
                    &mut self.slots,
                    missing,
                    TUN_HEADROOM,
                    self.slot_len,
                    TUN_TAILROOM,
                );
            }
        } else {
            let std_target = INITIAL_STD_OFFLOAD_SLOTS.min(needed);
            let std_missing = std_target.saturating_sub(self.slots.len());
            if std_missing > 0 {
                ts_packet::pool::acquire_batch_with_space(
                    &mut self.slots,
                    std_missing,
                    TUN_HEADROOM,
                    self.slot_len,
                    TUN_TAILROOM,
                );
            }
            while self.slots.len() < needed {
                self.slots.push(PacketMut::with_space(
                    TUN_HEADROOM,
                    SMALL_GSO_SLOT_LEN,
                    TUN_TAILROOM,
                ));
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
        for slot in self.0.staging.drain(..) {
            match slot.into_buf() {
                GroSlotBuf::Coalesced(mut buf) => {
                    if self.0.warm_heads.len() < MAX_WARM_GRO_HEADS && buf.capacity() >= GRO_BUF_CAP
                    {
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
}

#[cfg(target_os = "linux")]
impl LinuxTxOffload {
    fn new() -> Self {
        Self {
            gro_table: GroTable::new(),
            staging: Vec::new(),
            recycle_scratch: Vec::new(),
            warm_heads: Vec::new(),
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

/// Asynchronous TUN transport exposed as a network interface on the local machine.
pub struct AsyncTunTransport {
    device: AsyncTunDevice,
    mtu: usize,
    /// Stashes the unused `WouldBlock`-terminating read buffer across `recv_many` calls.
    scratch: Mutex<Option<PacketMut>>,
    #[cfg(target_os = "linux")]
    offload: bool,
    #[cfg(target_os = "linux")]
    rx_offload: Option<tokio::sync::Mutex<LinuxRxOffload>>,
    #[cfg(target_os = "linux")]
    tx_offload: Option<tokio::sync::Mutex<LinuxTxOffload>>,
}

impl fmt::Debug for AsyncTunTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncTunTransport")
            .field("device", &self.device.name())
            .finish()
    }
}

#[cfg(target_os = "linux")]
fn build_tun_device(
    config: &super::Config,
    try_offload: bool,
) -> Result<(AsyncTunDevice, bool), Error> {
    let build_once = |with_offload: bool| {
        AsyncTunDevice::open(
            Some(&config.name),
            config.mtu.get(),
            with_offload,
            Some(config.prefix),
            config.prefix_v6,
        )
    };

    if try_offload {
        match build_once(true) {
            Ok(dev) => return Ok((dev, true)),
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
        Ok(dev) => Ok((dev, false)),
        Err(e) => Err(e),
    }
}

#[cfg(not(target_os = "linux"))]
fn build_tun_device(
    config: &super::Config,
    _try_offload: bool,
) -> Result<(AsyncTunDevice, bool), Error> {
    let dev = AsyncTunDevice::open(
        Some(&config.name),
        config.mtu.get(),
        false,
        Some(config.prefix),
        config.prefix_v6,
    )?;
    Ok((dev, false))
}

impl AsyncTunTransport {
    /// Create a new async TUN transport on the local machine. Requires root permissions to call.
    pub fn new(config: &super::Config) -> Result<Self, Error> {
        let mtu = usize::from(config.mtu.get());
        let want_offload = cfg!(target_os = "linux")
            && std::env::var("KEEL_DISABLE_TUN_OFFLOAD").as_deref() != Ok("1");

        let (tun, offload) = build_tun_device(config, want_offload)?;
        tracing::info!(
            tun = %tun.name(),
            mtu,
            offload,
            "TUN device initialized"
        );
        #[cfg(not(target_os = "linux"))]
        let _ = offload;

        Ok(Self {
            device: tun,
            mtu,
            scratch: Mutex::new(None),
            #[cfg(target_os = "linux")]
            offload,
            #[cfg(target_os = "linux")]
            rx_offload: offload.then(|| tokio::sync::Mutex::new(LinuxRxOffload::new(mtu))),
            #[cfg(target_os = "linux")]
            tx_offload: offload.then(|| tokio::sync::Mutex::new(LinuxTxOffload::new())),
        })
    }

    /// Reports the name of the TUN device.
    pub fn name(&self) -> String {
        let name = self.device.name();
        if name.is_empty() {
            "<unnamed tun device>".into()
        } else {
            name.into()
        }
    }

    /// Releases idle warm GRO head buffers, leftover RX offload slots, and expired pooled packet
    /// buffers back to the allocator. Returns the remaining duration until the next retained buffer
    /// expires, or `None` when all pools are empty.
    pub async fn trim_idle_buffers(&self) -> Option<std::time::Duration> {
        #[cfg(target_os = "linux")]
        {
            if let Some(rx_lock) = &self.rx_offload
                && let Ok(mut rx) = rx_lock.try_lock()
            {
                rx.slots.clear();
                rx.slots.shrink_to_fit();
            }
            if let Some(tx_lock) = &self.tx_offload {
                return tx_lock.lock().await.maybe_trim_idle();
            }
        }
        ts_packet::pool::maybe_trim_idle()
    }

    /// Read a batch of TUN packets directly into caller-owned `out` without allocating an
    /// intermediate `Vec<Result<PacketMut, Error>>`.
    pub async fn recv_batch_into(&self, out: &mut Vec<PacketMut>) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        if self.offload
            && let Some(res) = self.recv_many_offload_into(out).await
        {
            return res;
        }
        let start_len = out.len();
        let mut first_err: Option<Error> = None;
        for item in self.recv_many().await {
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
    async fn recv_many_offload_into(&self, out: &mut Vec<PacketMut>) -> Option<Result<(), Error>> {
        let rx_lock = self.rx_offload.as_ref()?;
        let start_len = out.len();
        let mut pending_err: Option<Error> = None;
        loop {
            let mut guard = match self.device.wait_ready_read().await {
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
                        let needed =
                            estimate_rx_slots(&rx.orig_buf[..raw_len], MAX_RX_OFFLOAD_SLOTS);
                        rx.prepare_slots(needed);
                        let LinuxRxOffload {
                            orig_buf,
                            slots,
                            sizes,
                            ..
                        } = &mut *rx;
                        let res = handle_virtio_read(
                            &mut orig_buf[..raw_len],
                            &mut slots[..needed],
                            &mut sizes[..needed],
                            0,
                        );
                        match res {
                            Ok(n) => {
                                out.reserve(n);
                                for (mut pkt, &len) in slots.drain(..n).zip(&sizes[..n]) {
                                    pkt.truncate(len);
                                    out.push(pkt);
                                }
                                if needed > INITIAL_STD_OFFLOAD_SLOTS {
                                    slots.clear();
                                    slots.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.truncate(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                }
                            }
                            Err(e) => {
                                if needed > INITIAL_STD_OFFLOAD_SLOTS {
                                    slots.clear();
                                    slots.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.truncate(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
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
        let rx_lock = self.rx_offload.as_ref()?;
        let mut out = Vec::with_capacity(MAX_TUN_BATCH);
        loop {
            let mut guard = match self.device.wait_ready_read().await {
                Ok(g) => g,
                Err(e) => {
                    out.push(Err(e.into()));
                    break;
                }
            };
            let mut rx = rx_lock.lock().await;
            rx.ensure_orig_buf();
            let mut saw_eof = false;
            let mut hit_would_block = false;
            while out.len() < MAX_TUN_BATCH {
                match guard.try_io(|fd_ref| fd_ref.get_ref().try_recv(&mut rx.orig_buf)) {
                    Ok(Ok(0)) => {
                        saw_eof = true;
                        break;
                    }
                    Ok(Ok(raw_len)) => {
                        let needed =
                            estimate_rx_slots(&rx.orig_buf[..raw_len], MAX_RX_OFFLOAD_SLOTS);
                        rx.prepare_slots(needed);
                        let LinuxRxOffload {
                            orig_buf,
                            slots,
                            sizes,
                            ..
                        } = &mut *rx;
                        let res = handle_virtio_read(
                            &mut orig_buf[..raw_len],
                            &mut slots[..needed],
                            &mut sizes[..needed],
                            0,
                        );
                        match res {
                            Ok(n) => {
                                out.reserve(n);
                                for (mut pkt, &len) in slots.drain(..n).zip(&sizes[..n]) {
                                    pkt.truncate(len);
                                    out.push(Ok(pkt));
                                }
                                if needed > INITIAL_STD_OFFLOAD_SLOTS {
                                    // Drop any remaining 512B small-GSO slots so standard reads
                                    // only ever see full-MTU slots.
                                    slots.clear();
                                    slots.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.truncate(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                }
                            }
                            Err(e) => {
                                if needed > INITIAL_STD_OFFLOAD_SLOTS {
                                    slots.clear();
                                    slots.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.truncate(INITIAL_STD_OFFLOAD_SLOTS);
                                    sizes.shrink_to(INITIAL_STD_OFFLOAD_SLOTS);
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
                        out.push(Err(e.into()));
                        break;
                    }
                    Err(_would_block) => {
                        hit_would_block = true;
                        break;
                    }
                }
            }
            if !hit_would_block && !saw_eof && out.len() >= MAX_TUN_BATCH {
                guard.retain_ready();
            }
            if !out.is_empty() || saw_eof {
                break;
            }
        }
        Some(out.into_iter())
    }

    async fn recv_many(&self) -> impl Iterator<Item = Result<PacketMut, Error>> {
        let mut guard = match self.device.wait_ready_read().await {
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

                let mut buf = self
                    .scratch
                    .lock()
                    .ok()
                    .and_then(|mut s| s.take())
                    .filter(|b| b.len() == mtu)
                    .unwrap_or_else(|| PacketMut::with_space(TUN_HEADROOM, mtu, TUN_TAILROOM));

                match g.try_io(|fd_ref| fd_ref.get_ref().try_recv(buf.as_mut())) {
                    // A zero-length read carries no packet; stash the unused buffer and end batch.
                    Ok(Ok(0)) => {
                        if let Ok(mut s) = self.scratch.lock() {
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
                        if let Ok(mut s) = self.scratch.lock() {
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
    async fn send_single_raw(&self, bytes: &[u8]) -> Result<(), Error> {
        loop {
            match self.device.try_send(bytes) {
                Ok(bytes_sent) => {
                    tracing::trace!(transport = self.name(), bytes_sent, "sent TUN packet");
                    return Ok(());
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    self.device.writable().await?;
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
        TunRecvIter::Plain(self.recv_many().await)
    }

    async fn send<Iter>(&self, packets: Iter) -> Result<(), Self::Error>
    where
        Iter: IntoIterator<Item = PacketMut> + Send,
        Iter::IntoIter: Send,
    {
        #[cfg(target_os = "linux")]
        if self.offload
            && let Some(tx_lock) = &self.tx_offload
        {
            let mut iter = packets.into_iter().filter_map(|mut p| {
                trim_ip_padding(&mut p);
                let b = p.as_ref();
                if (b.len() >= 20 && (b[0] >> 4) == 4) || (b.len() >= 40 && (b[0] >> 4) == 6) {
                    Some(p)
                } else {
                    ts_packet::pool::recycle_packet(p);
                    None
                }
            });
            let Some(first) = iter.next() else {
                return Ok(());
            };
            let Some(second) = iter.next() else {
                let mut pkt = first;
                pkt.grow_front(VIRTIO_NET_HDR_LEN);
                let res = self.send_single_raw(pkt.as_ref()).await;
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
                    self.device.udp_gso(),
                    warm_heads,
                )?;
                for &buf_idx in &guard.0.gro_table.to_write {
                    self.send_single_raw(guard.0.staging[buf_idx].as_ref())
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
                ts_packet::pool::recycle_packet(packet);
                continue;
            }
            let res = self.send_single_raw(packet.as_ref()).await;
            ts_packet::pool::recycle_packet(packet);
            res?;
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
}
