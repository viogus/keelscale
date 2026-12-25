use alloc::sync::Arc;
use core::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
};

use crate::netcore::{
    Pipe, flume, smoltcp,
    smoltcp::{
        phy::{ChecksumCapabilities, DeviceCapabilities, Medium},
        time::Instant,
    },
};
use bytes::{Bytes, BytesMut};
use futures_util::task::AtomicWaker;

/// Bidirectional pipe carrying byte buffer payloads.
///
/// This is like [`crate::netcore::Pipe`], except that it also implements
/// [`AsyncWakeDevice`][crate::netcore::AsyncWakeDevice], which needs a bit of fiddling to adapt.
pub struct WakingPipe {
    /// The send side of the pipe.
    pub rx: WakingPipeReceiver,
    /// The transmit side of the pipe.
    pub tx: WakingPipeSender,
}

/// A [`flume::Receiver`] wrapped to support [`AsyncWakeDevice`][crate::netcore::AsyncWakeDevice].
///
/// It wakes the remote [`WakingPipeSender`] when a message is received.
pub struct WakingPipeReceiver {
    rx: flume::Receiver<Bytes>,
    /// [`flume::Receiver`] doesn't expose a way to poll until a value is ready without
    /// consuming it. This holds the consumed value.
    buffered_rx: Option<Bytes>,

    /// The waker that this end of the pipe polls on in `poll_rx`.
    ///
    /// It is woken by the remote (tx) end of the pipe when a packet is sent, i.e. the
    /// readiness state of `poll_rx` changes.
    self_waker: Arc<AtomicWaker>,

    /// The waker for the remote (tx) end of the pipe.
    ///
    /// We wake this when we receive a packet (i.e. make room in the pipe). That only
    /// matters if `rx` is a bounded channel.
    remote_waker: Arc<AtomicWaker>,

    /// The byte budget of this direction of the pipe, if it has one. Every packet taken out of
    /// `rx` gives its length back to it.
    budget: Option<Arc<ByteBudget>>,
    /// Whether the remote sender side is bounded (and therefore can block in `poll_tx`).
    remote_bounded: bool,
}

/// A [`flume::Sender`] that wakes a remote [`WakingPipeReceiver`] when a message is sent.
#[derive(Clone)]
pub struct WakingPipeSender {
    tx: flume::Sender<Bytes>,
    bounded: bool,

    /// The waker this end of the pipe polls on in `poll_tx`.
    ///
    /// It is woken by the remote (rx) end of the pipe when a packet is received, i.e. the
    /// readiness state of `poll_tx` changes.
    ///
    /// This only matters if `self.tx` is a bounded channel, otherwise in the unbounded case
    /// we're always ready to send.
    self_waker: Arc<AtomicWaker>,

    /// The waker for the remote (rx) end of the pipe.
    ///
    /// We wake this when we send a packet.
    remote_waker: Arc<AtomicWaker>,

    /// The byte budget of this direction of the pipe, if it has one. Every packet put into `tx`
    /// charges its length to it.
    budget: Option<Arc<ByteBudget>>,
}

/// A cap on the bytes queued in one direction of a [`WakingPipe`], shared by the sender and the
/// receiver of that direction.
///
/// A packet-count bound alone does not cap memory: a packet's buffer is as long as the packet, and
/// what arrives from a peer is not limited to the stack's MTU (a DERP frame carries up to 64 KiB).
#[derive(Debug)]
struct ByteBudget {
    queued: AtomicUsize,
    max: usize,
    packets: AtomicUsize,
    max_packets: Option<usize>,
}

impl ByteBudget {
    /// Charge `len` bytes (and 1 packet when `max_packets` is set) if that keeps the queue within
    /// bounds; report whether it did.
    fn try_charge(&self, len: usize) -> bool {
        if let Some(max_pkts) = self.max_packets {
            let mut pkts = self.packets.load(Ordering::Acquire);
            loop {
                let Some(next_pkts) = pkts.checked_add(1).filter(|&n| n <= max_pkts) else {
                    return false;
                };
                match self.packets.compare_exchange_weak(
                    pkts,
                    next_pkts,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(cur) => pkts = cur,
                }
            }
        }
        let mut queued = self.queued.load(Ordering::Acquire);
        loop {
            let Some(next) = queued.checked_add(len).filter(|&n| n <= self.max) else {
                if self.max_packets.is_some() {
                    self.packets.fetch_sub(1, Ordering::AcqRel);
                }
                return false;
            };
            match self.queued.compare_exchange_weak(
                queued,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(cur) => queued = cur,
            }
        }
    }

    /// Charge `len` bytes whether or not that exceeds `max`, for the blocking senders, which are
    /// already bounded by the channel's packet count.
    fn charge(&self, len: usize) {
        if self.max_packets.is_some() {
            self.packets.fetch_add(1, Ordering::AcqRel);
        }
        self.queued.fetch_add(len, Ordering::AcqRel);
    }

    /// Give back `len` bytes (and 1 packet when tracked) previously charged.
    fn release(&self, len: usize) {
        if self.max_packets.is_some() {
            self.packets.fetch_sub(1, Ordering::AcqRel);
        }
        self.queued.fetch_sub(len, Ordering::AcqRel);
    }
}

fn charge(budget: &Option<Arc<ByteBudget>>, len: usize) {
    if let Some(budget) = budget {
        budget.charge(len);
    }
}

fn release(budget: &Option<Arc<ByteBudget>>, len: usize) {
    if let Some(budget) = budget {
        budget.release(len);
    }
}

/// Align small and MTU-sized pipe allocations with `ts_packet::pool` bucket capacities (`320` /
/// `1664`) so production `NetstackActor` / `ForwarderActor` packets reserve space for WireGuard
/// tags without reallocation and recycle cleanly into the packet pool.
#[inline]
const fn pipe_alloc_cap(len: usize) -> usize {
    if len <= 256 {
        320
    } else if len <= 1600 {
        1664
    } else {
        len
    }
}

#[inline]
fn copy_into_pipe_bytes(buf: &[u8]) -> Bytes {
    if buf.len() > 1600 {
        Bytes::copy_from_slice(buf)
    } else {
        let mut b = BytesMut::with_capacity(pipe_alloc_cap(buf.len()));
        b.extend_from_slice(buf);
        b.freeze()
    }
}

impl WakingPipe {
    /// Construct a new pipe with the given optional capacity `limit`.
    pub fn new(limit: Option<usize>) -> (Self, Self) {
        if let Some(limit) = limit {
            Self::bounded(limit)
        } else {
            Self::unbounded()
        }
    }

    /// Construct a new unbounded pipe.
    pub fn unbounded() -> (Self, Self) {
        let (pipe1, pipe2) = Pipe::unbounded();

        Self::_new(pipe1, pipe2)
    }

    /// Construct a new pipe that can carry at most `limit` packets.
    pub fn bounded(limit: usize) -> (Self, Self) {
        let (pipe1, pipe2) = Pipe::bounded(limit);

        Self::_new(pipe1, pipe2)
    }

    /// Construct a pipe for a netstack device whose *ingress* is bounded and whose *egress* uses
    /// a non-blocking tail-drop byte+packet budget (`post-35f8b10` Slice 3) so synchronous
    /// [`TxToken::consume`](smoltcp::phy::TxToken::consume) never blocks the poll loop or grows
    /// memory without bound under stalled consumers.
    pub fn ingress_bounded(max_packets: usize, max_bytes: usize) -> (Self, Self) {
        let (to_device, device_rx) = flume::bounded(max_packets);
        let (device_tx, from_device) = flume::unbounded();

        let ingress_budget = Arc::new(ByteBudget {
            queued: AtomicUsize::new(0),
            max: max_bytes,
            packets: AtomicUsize::new(0),
            max_packets: None,
        });
        let egress_budget = Arc::new(ByteBudget {
            queued: AtomicUsize::new(0),
            max: max_bytes.saturating_mul(2).max(1 << 20),
            packets: AtomicUsize::new(0),
            max_packets: Some(max_packets.saturating_mul(2).max(1024)),
        });

        let (mut device, mut caller) = Self::_new(
            Pipe {
                tx: device_tx,
                rx: device_rx,
            },
            Pipe {
                tx: to_device,
                rx: from_device,
            },
        );
        device.rx.budget = Some(ingress_budget.clone());
        caller.tx.budget = Some(ingress_budget);
        device.tx.budget = Some(egress_budget.clone());
        device.tx.bounded = false;
        caller.rx.budget = Some(egress_budget);

        (device, caller)
    }

    fn _new(pipe1: Pipe, pipe2: Pipe) -> (Self, Self) {
        let pipe1_rx_waker = Arc::new(AtomicWaker::new());
        let pipe2_rx_waker = Arc::new(AtomicWaker::new());

        let pipe1_tx_waker = Arc::new(AtomicWaker::new());
        let pipe2_tx_waker = Arc::new(AtomicWaker::new());

        let pipe1_tx_bounded = pipe1.tx.capacity().is_some();
        let pipe2_tx_bounded = pipe2.tx.capacity().is_some();

        (
            Self {
                rx: WakingPipeReceiver {
                    rx: pipe1.rx,
                    buffered_rx: None,
                    self_waker: pipe1_rx_waker.clone(),
                    remote_waker: pipe2_tx_waker.clone(),
                    budget: None,
                    remote_bounded: pipe2_tx_bounded,
                },
                tx: WakingPipeSender {
                    bounded: pipe1_tx_bounded,
                    tx: pipe1.tx,
                    remote_waker: pipe2_rx_waker.clone(),
                    self_waker: pipe1_tx_waker.clone(),
                    budget: None,
                },
            },
            Self {
                rx: WakingPipeReceiver {
                    rx: pipe2.rx,
                    buffered_rx: None,
                    self_waker: pipe2_rx_waker,
                    remote_waker: pipe1_tx_waker,
                    budget: None,
                    remote_bounded: pipe1_tx_bounded,
                },
                tx: WakingPipeSender {
                    bounded: pipe2_tx_bounded,
                    tx: pipe2.tx,
                    remote_waker: pipe1_rx_waker,
                    self_waker: pipe2_tx_waker,
                    budget: None,
                },
            },
        )
    }
}

impl WakingPipeReceiver {
    /// Receive a packet.
    pub fn recv(&mut self) -> Option<Bytes> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.recv().ok();
        self.taken(ret.as_ref());

        ret
    }

    /// Receive a packet asynchronously.
    pub async fn recv_async(&mut self) -> Option<Bytes> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.recv_async().await.ok();
        self.taken(ret.as_ref());

        ret
    }

    /// Receive a packet if it's possible to do so without blocking.
    pub fn try_recv(&mut self) -> Option<Bytes> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.try_recv().ok();
        self.taken(ret.as_ref());

        ret
    }

    /// Report whether there is a packet ready to be received.
    pub fn rx_ready(&self) -> bool {
        self.buffered_rx.is_some() || !self.rx.is_empty()
    }

    /// Account for a packet just taken out of the channel: give its bytes back to the budget and
    /// wake the sender, which may now have room.
    fn taken(&self, buf: Option<&Bytes>) {
        if let Some(buf) = buf {
            release(&self.budget, buf.len());
        }
        if self.remote_bounded {
            self.remote_waker.wake();
        }
    }
}

impl WakingPipeSender {
    /// Send a packet, blocking until complete.
    pub fn send(&self, buf: &[u8]) {
        charge(&self.budget, buf.len());
        if let Err(_e) = self.tx.send(copy_into_pipe_bytes(buf)) {
            release(&self.budget, buf.len());
            tracing::warn!("send dropped: remote end of pipe is gone");
            return;
        }

        self.remote_waker.wake();
    }

    /// Send a packet asynchronously (cancel-safe: dropping the returned future before the channel
    /// accepts the packet automatically refunds any reserved `ByteBudget` charge).
    pub async fn send_async(&self, buf: &[u8]) {
        struct BudgetChargeGuard<'a> {
            budget: &'a Option<Arc<ByteBudget>>,
            len: usize,
            armed: bool,
        }
        impl Drop for BudgetChargeGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    release(self.budget, self.len);
                }
            }
        }

        charge(&self.budget, buf.len());
        let mut guard = BudgetChargeGuard {
            budget: &self.budget,
            len: buf.len(),
            armed: true,
        };
        if let Err(_e) = self.tx.send_async(copy_into_pipe_bytes(buf)).await {
            tracing::warn!("send dropped: remote end of pipe is gone");
            return;
        }
        guard.armed = false;

        self.remote_waker.wake();
    }

    /// Send a packet if it's possible to do so without blocking.
    ///
    /// Returns whether the packet was actually sent. On a pipe built by
    /// [`WakingPipe::ingress_bounded`], a packet that would take the queue past its byte budget is
    /// refused the same way as one that finds the queue full.
    pub fn try_send(&self, buf: &[u8]) -> bool {
        self.try_send_inner(buf, true)
    }

    /// Admit a packet without waking the device. Call `notify_receive` before yielding,
    /// returning or waiting, including when some of the batch's packets were refused.
    pub fn try_send_deferred(&self, buf: &[u8]) -> bool {
        self.try_send_inner(buf, false)
    }

    /// Publish receive readiness after synchronous batch admission.
    pub fn notify_receive(&self) {
        self.remote_waker.wake();
    }

    fn try_send_inner(&self, buf: &[u8], wake: bool) -> bool {
        if let Some(budget) = &self.budget
            && !budget.try_charge(buf.len())
        {
            return false;
        }

        match self.tx.try_send(copy_into_pipe_bytes(buf)) {
            Ok(()) => {
                if wake {
                    self.remote_waker.wake();
                }
                true
            }
            Err(flume::TrySendError::Full(..)) => {
                release(&self.budget, buf.len());
                false
            }
            Err(flume::TrySendError::Disconnected(..)) => {
                release(&self.budget, buf.len());
                tracing::warn!("send dropped: remote end of pipe is gone");

                // Semantically, that the remote end was dropped can be thought of as deciding to
                // ignore all of our messages
                true
            }
        }
    }

    /// Report whether we can currently transmit.
    pub fn tx_ready(&self) -> bool {
        !self.bounded || !self.tx.is_full()
    }
}

impl crate::netcore::AsyncWakeDevice for WakingPipeDev {
    #[tracing::instrument(name = "WakingPipeDev::poll_tx", skip_all, level = "trace", ret)]
    fn poll_tx<'cx>(self: Pin<&mut Self>, cx: &mut Context<'cx>) -> Poll<()> {
        if !self.pipe.tx.bounded {
            return Poll::Ready(());
        }

        self.pipe.tx.self_waker.register(cx.waker());

        if self.pipe.tx.tx_ready() {
            return Poll::Ready(());
        }

        Poll::Pending
    }

    #[tracing::instrument(name = "WakingPipeDev::poll_rx", skip_all, level = "trace", ret)]
    fn poll_rx<'cx>(mut self: Pin<&mut Self>, cx: &mut Context<'cx>) -> Poll<()> {
        self.pipe.rx.self_waker.register(cx.waker());

        if self.pipe.rx.rx_ready() {
            // Check tx readiness so that we return Poll::Ready when Device::receive is actually
            // ready, which only occurs when both TxToken and RxToken can be constructed.
            core::task::ready!(self.as_mut().poll_tx(cx));

            return Poll::Ready(());
        }

        Poll::Pending
    }
}

impl smoltcp::phy::TxToken for &mut WakingPipeSender {
    #[tracing::instrument(
        name = "WakingPipeSender::consume",
        skip_all,
        fields(len),
        level = "trace"
    )]
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut b = if len > 1600 {
            BytesMut::zeroed(len)
        } else {
            let mut b = BytesMut::with_capacity(pipe_alloc_cap(len));
            b.resize(len, 0);
            b
        };

        let ret = f(&mut b);
        if let Some(budget) = &self.budget
            && !budget.try_charge(len)
        {
            tracing::trace!(len, "egress pipe full; tail-dropping frame");
            return ret;
        }
        if self.tx.send(b.freeze()).is_err() {
            release(&self.budget, len);
            tracing::warn!("remote end of dropped on send");
        }

        self.remote_waker.wake();

        ret
    }
}

// Preserve the existing by-value TxToken API while the device borrows its sender.
impl smoltcp::phy::TxToken for WakingPipeSender {
    fn consume<R, F>(mut self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        smoltcp::phy::TxToken::consume(&mut self, len, f)
    }
}

pub struct RxToken(Bytes);

impl smoltcp::phy::RxToken for RxToken {
    #[tracing::instrument(name = "WakingPipeRx::consume", skip_all, level = "trace")]
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

/// Wrapper around [`WakingPipe`] to implement [`smoltcp::phy::Device`].
///
/// Like [`crate::netcore::PipeDev`] except that it implements
/// [`AsyncWakeDevice`][crate::netcore::AsyncWakeDevice].
pub struct WakingPipeDev {
    /// End of a pipe that will be directly connected to the netstack, receiving packets
    /// to be sent and supplying packets to be received.
    pub pipe: WakingPipe,

    /// The type of network frame the pipe will carry.
    ///
    /// For our purposes, this will typically be [`Medium::Ip`].
    pub medium: Medium,
    /// The maximum packet size to be transmitted through the pipe.
    ///
    /// The implementation does not check or limit the actual size of packets flowing
    /// through it, this field is just informational for
    /// [`smoltcp::phy::Device::capabilities`].
    pub mtu: usize,
}

impl smoltcp::phy::Device for WakingPipeDev {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;

    type TxToken<'a>
        = &'a mut WakingPipeSender
    where
        Self: 'a;

    #[tracing::instrument(skip(self), level = "trace")]
    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let _ = timestamp;
        if self.pipe.tx.tx.is_disconnected() {
            return None;
        }

        let b = if let Some(buf) = self.pipe.rx.buffered_rx.take() {
            buf
        } else {
            let buf = self.pipe.rx.rx.try_recv().ok()?;
            release(&self.pipe.rx.budget, buf.len());
            if self.pipe.rx.remote_bounded {
                self.pipe.rx.remote_waker.wake();
            }
            buf
        };

        Some((RxToken(b), &mut self.pipe.tx))
    }

    #[tracing::instrument(skip(self), level = "trace")]
    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.pipe.tx.tx.is_disconnected() {
            return None;
        }

        Some(&mut self.pipe.tx)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();

        caps.max_transmission_unit = self.mtu;
        caps.medium = self.medium;
        caps.checksum = ChecksumCapabilities::ignored();

        caps
    }
}

#[cfg(test)]
mod tests {
    /// `try_recv` on an empty pipe returns `None` instead of blocking.
    #[test]
    fn try_recv_does_not_block_on_empty_pipe() {
        let (mut a, b) = WakingPipe::unbounded();
        assert!(a.rx.try_recv().is_none());
        b.tx.send(b"x");
        assert_eq!(a.rx.try_recv().as_deref(), Some(&b"x"[..]));
        assert!(a.rx.try_recv().is_none());
    }

    use crate::netcore::{
        AsyncWakeDevice,
        smoltcp::phy::{Device, RxToken as _, TxToken as _},
    };

    use super::*;

    fn device(pipe: WakingPipe) -> WakingPipeDev {
        WakingPipeDev {
            pipe,
            medium: Medium::Ip,
            mtu: 1280,
        }
    }

    /// Hand the device one packet and report its length, as the netstack's poll loop would.
    fn device_takes(dev: &mut WakingPipeDev) -> Option<usize> {
        let (rx, _tx) = dev.receive(Instant::from_millis(0))?;
        Some(rx.consume(|buf| buf.len()))
    }

    /// The ingress direction refuses past its packet count, and taking a packet makes room again.
    #[test]
    fn ingress_refuses_past_packet_count() {
        let (dev, caller) = WakingPipe::ingress_bounded(2, usize::MAX);
        let mut dev = device(dev);

        assert!(caller.tx.try_send(&[1]));
        assert!(caller.tx.try_send(&[2]));
        assert!(
            !caller.tx.try_send(&[3]),
            "a third packet overflows the ring"
        );

        assert!(!caller.tx.tx_ready());
        assert_eq!(device_takes(&mut dev), Some(1));
        assert!(caller.tx.tx_ready());
        assert!(caller.tx.try_send(&[4]), "taking a packet frees its slot");
    }

    /// The ingress direction refuses a packet that would exceed its byte budget, even with free
    /// slots, and the device taking a packet gives its bytes back.
    #[test]
    fn ingress_refuses_past_byte_budget() {
        let (dev, caller) = WakingPipe::ingress_bounded(100, 3000);
        let mut dev = device(dev);

        assert!(caller.tx.try_send(&[0; 1000]));
        assert!(caller.tx.try_send(&[0; 1000]));
        assert!(
            !caller.tx.try_send(&[0; 1001]),
            "would be 3001 bytes queued"
        );
        assert!(caller.tx.try_send(&[0; 1000]), "exactly at the budget fits");
        assert!(!caller.tx.try_send(&[0; 1]));

        assert_eq!(device_takes(&mut dev), Some(1000));
        assert!(
            caller.tx.try_send(&[0; 1000]),
            "taking a packet frees its bytes"
        );
        assert!(!caller.tx.try_send(&[0; 1]));
    }

    /// A refused packet charges nothing: refusals on a full ring must not leak budget, or the queue
    /// would eventually refuse everything.
    #[test]
    fn refused_packet_does_not_consume_budget() {
        let (dev, caller) = WakingPipe::ingress_bounded(1, 1000);
        let mut dev = device(dev);

        assert!(caller.tx.try_send(&[0; 10]));
        for _ in 0..1000 {
            assert!(!caller.tx.try_send(&[0; 10]), "the one slot is taken");
        }

        assert_eq!(device_takes(&mut dev), Some(10));
        assert!(
            caller.tx.try_send(&[0; 1000]),
            "the whole budget is free again"
        );
    }

    #[test]
    fn deferred_ingress_wakes_once_and_preserves_queue_limits() {
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (dev, caller) = WakingPipe::ingress_bounded(2, 3);
        let mut dev = device(dev);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut dev).poll_rx(&mut cx).is_pending());
        assert!(caller.tx.try_send_deferred(&[1]));
        assert!(caller.tx.try_send_deferred(&[2, 3]));
        assert!(!caller.tx.try_send_deferred(&[4]));
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        caller.tx.notify_receive();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert_eq!(dev.pipe.rx.try_recv().unwrap().as_ref(), &[1]);
        assert_eq!(dev.pipe.rx.try_recv().unwrap().as_ref(), &[2, 3]);
        assert!(caller.tx.try_send_deferred(&[0; 3]), "all budget returned");
        caller.tx.notify_receive();
    }

    /// Egress stays non-blocking so smoltcp's synchronous `TxToken::consume` never stalls the poll
    /// loop, while enforcing a tail-drop byte+packet budget (`max_bytes * 2` min 1 MiB,
    /// `max_packets * 2` min 1024) so stalled consumers cannot grow memory without bound.
    #[test]
    fn post_35f8b10_egress_tail_drops_above_budget_without_blocking() {
        let (dev, mut caller) = WakingPipe::ingress_bounded(2, 100);
        let mut dev = device(dev);

        for i in 0..1000u32 {
            let tx = dev
                .transmit(Instant::from_millis(0))
                .expect("egress is always non-blocking");
            tx.consume(1280, |buf| buf[..4].copy_from_slice(&i.to_be_bytes()));
        }

        assert!(dev.pipe.tx.tx_ready(), "egress never reports backpressure");
        let mut received = 0usize;
        while let Some(buf) = caller.rx.try_recv() {
            assert_eq!(buf.len(), 1280);
            assert_eq!(buf[..4], (received as u32).to_be_bytes());
            received += 1;
        }
        assert_eq!(received, (1 << 20) / 1280);
    }

    #[test]
    fn cancelling_blocked_send_async_refunds_byte_budget() {
        let (dev, caller) = WakingPipe::ingress_bounded(1, 100);
        let mut dev = device(dev);

        // Fill the 1-packet bounded channel with 40 bytes.
        assert!(caller.tx.try_send(&[1u8; 40]));

        // Poll `send_async` with a 50-byte packet once (it blocks on the full 1-slot channel),
        // then drop/cancel the future repeatedly — none of the cancelled futures may leak budget!
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        for _ in 0..10 {
            let mut fut = core::pin::pin!(caller.tx.send_async(&[2u8; 50]));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
        }

        // Drain the original 40-byte packet: the full 100-byte budget MUST be available again!
        assert_eq!(device_takes(&mut dev), Some(40));
        assert!(
            caller.tx.try_send(&[3u8; 100]),
            "cancelled send_async futures must refund 100% of their ByteBudget charge"
        );
    }
}
