//! Bounded, ready-only coalescing around Tokio's bidirectional EOF/shutdown state machine.
use std::{
    io,
    pin::Pin,
    sync::OnceLock,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Sized to match `ts_netstack_smoltcp::netcore::buf_pool::PoolTier::Bulk` (`65,536 B`) so every
/// coalesced `RecvCoalesced` and `Send` hits the zero-allocation `KIND_ARC` slab pool even when
/// `tcp_buffer_size` exceeds `64 KiB`.
const COALESCE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct CopyPolicy {
    overlay_bytes: usize,
    host_bytes: usize,
    drain: bool,
}
impl CopyPolicy {
    const APPLE: Self = Self {
        overlay_bytes: COALESCE_BYTES,
        host_bytes: COALESCE_BYTES,
        drain: true,
    };
    // Non-Apple platforms (Linux, Android, FreeBSD, Windows): uploads take one ready netstack
    // snapshot up to 64 KiB (including ring wrap); downloads publish 32 KiB Send commands to the
    // stack/WG owner, halving syscall/flume churn relative to 16 KiB (and 4x relative to
    // uncoalesced 8 KiB) while pipelining ACKs within each window without speculative re-polls.
    const DEFAULT: Self = Self {
        overlay_bytes: COALESCE_BYTES,
        host_bytes: 32 * 1024,
        drain: false,
    };
}

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(ts_netstack_smoltcp::netcore::experiment::splice_coalesce_enabled)
}

/// No extra storage: reads fill Tokio's bounded copy buffer. A pending overlay command stays
/// owned by the stream (including its read remainder), rather than being cancelled or awaited.
struct Io<T> {
    inner: T,
    drain: bool,
    eof: bool,
    host_metrics: bool,
}
impl<T> Io<T> {
    fn new(inner: T, drain: bool, host_metrics: bool) -> Self {
        Self {
            inner,
            drain,
            eof: false,
            host_metrics,
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Io<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = buf.filled().len();
        loop {
            let before = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == before {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    if !self.drain || buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                // Match copy_bidirectional: any I/O error terminates both directions immediately.
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Io<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if self.host_metrics {
            crate::splice_metrics::record(&result, buf.len());
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) async fn copy<A, B>(
    overlay: &mut A,
    host: &mut B,
    coalesce: bool,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    const UNCOALESCED_BYTES: usize = 8 * 1024;
    let metrics = crate::splice_metrics::enabled();
    if coalesce {
        let policy = if cfg!(target_vendor = "apple") {
            CopyPolicy::APPLE
        } else {
            CopyPolicy::DEFAULT
        };
        copy_coalesced(overlay, host, policy, metrics).await
    } else if metrics {
        let mut wrapped_host = Io::new(host, false, true);
        copy_pooled_with_sizes(overlay, &mut wrapped_host, UNCOALESCED_BYTES, UNCOALESCED_BYTES)
            .await
    } else {
        copy_pooled_with_sizes(overlay, host, UNCOALESCED_BYTES, UNCOALESCED_BYTES).await
    }
}

async fn copy_coalesced<A, B>(
    overlay: &mut A,
    host: &mut B,
    policy: CopyPolicy,
    metrics: bool,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut overlay = Io::new(overlay, policy.drain, false);
    let mut host = Io::new(host, policy.drain, metrics);
    copy_pooled_with_sizes(&mut overlay, &mut host, policy.overlay_bytes, policy.host_bytes).await
}

struct DirCopyBuf {
    slab: Option<ts_netstack_smoltcp::netcore::buf_pool::PooledScratchBuf>,
    buf_cap: usize,
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
}

impl DirCopyBuf {
    const MAX_CHUNKS_PER_POLL: usize = 32;

    const fn new(buf_cap: usize) -> Self {
        Self {
            slab: None,
            buf_cap,
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
        }
    }

    #[cfg(test)]
    const fn holds_slab(&self) -> bool {
        self.slab.is_some()
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        let mut chunks = 0usize;
        loop {
            if self.pos == self.cap && !self.read_done {
                if chunks >= Self::MAX_CHUNKS_PER_POLL {
                    // Cooperative budget yield during active streaming: retain `self.slab` across
                    // the immediate self-wake so high-throughput streams avoid pool mutex + memset
                    // churn; if the next poll finds the reader idle (`Pending`), `self.slab` is
                    // released there immediately.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                chunks += 1;
                let buf_cap = self.buf_cap;
                let slab = self.slab.get_or_insert_with(|| {
                    ts_netstack_smoltcp::netcore::buf_pool::PooledScratchBuf::acquire(buf_cap)
                });
                let mut read_buf = ReadBuf::new(&mut slab.as_mut_slice()[..buf_cap]);
                match reader.as_mut().poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                            self.slab = None;
                        } else {
                            self.pos = 0;
                            self.cap = n;
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        self.slab = None;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        // Connection direction is idle with 0 buffered bytes: immediately return
                        // the slab to `buf_pool` so idle connections hold 0 B!
                        self.slab = None;
                        if self.need_flush {
                            match writer.as_mut().poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.need_flush = false,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        return Poll::Pending;
                    }
                }
            }

            while self.pos < self.cap {
                let Some(slab) = self.slab.as_ref() else {
                    unreachable!("pooled splice slab is retained whenever pos < cap");
                };
                match writer
                    .as_mut()
                    .poll_write(cx, &slab.as_slice()[self.pos..self.cap])
                {
                    Poll::Ready(Ok(0)) => {
                        self.slab = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        )));
                    }
                    Poll::Ready(Ok(written)) => {
                        self.pos += written;
                        self.amt += written as u64;
                        self.need_flush = true;
                    }
                    Poll::Ready(Err(e)) => {
                        self.slab = None;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        // Partial write pending (`pos < cap`): retain `self.slab`.
                        return Poll::Pending;
                    }
                }
            }

            // If we just drained the chunk completely (`pos == cap`) and more reads aren't
            // immediately guaranteed, keeping `self.slab` for the next loop iteration avoids
            // lock churn during active streaming; if the next `poll_read` returns `Pending` or
            // `EOF`, `self.slab = None` above releases it immediately.
            if self.pos == self.cap && self.read_done {
                self.slab = None;
                match writer.as_mut().poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.need_flush = false;
                        return Poll::Ready(Ok(self.amt));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

enum TransferState {
    Running(DirCopyBuf),
    ShuttingDown(u64),
    Done(u64),
}

impl TransferState {
    #[cfg(test)]
    const fn holds_slab(&self) -> bool {
        match self {
            Self::Running(buf) => buf.holds_slab(),
            Self::ShuttingDown(_) | Self::Done(_) => false,
        }
    }
}

fn poll_one_direction<R, W>(
    cx: &mut Context<'_>,
    state: &mut TransferState,
    mut reader: Pin<&mut R>,
    mut writer: Pin<&mut W>,
) -> Poll<io::Result<u64>>
where
    R: AsyncRead + ?Sized,
    W: AsyncWrite + ?Sized,
{
    loop {
        match state {
            TransferState::Running(buf) => match buf.poll_copy(cx, reader.as_mut(), writer.as_mut())
            {
                Poll::Ready(Ok(amt)) => *state = TransferState::ShuttingDown(amt),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            },
            TransferState::ShuttingDown(amt) => {
                let total = *amt;
                match writer.as_mut().poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        *state = TransferState::Done(total);
                        return Poll::Ready(Ok(total));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            TransferState::Done(amt) => return Poll::Ready(Ok(*amt)),
        }
    }
}

struct PooledBidirectionalSplice<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: TransferState,
    b_to_a: TransferState,
    #[cfg(test)]
    held_observer: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl<A, B> core::future::Future for PooledBidirectionalSplice<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = io::Result<(u64, u64)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let ab_res = poll_one_direction(
            cx,
            &mut this.a_to_b,
            Pin::new(&mut *this.a),
            Pin::new(&mut *this.b),
        );
        if let Poll::Ready(Err(e)) = ab_res {
            this.a_to_b = TransferState::Done(0);
            this.b_to_a = TransferState::Done(0);
            #[cfg(test)]
            if let Some(ref obs) = this.held_observer {
                obs.store(0, std::sync::atomic::Ordering::Relaxed);
            }
            return Poll::Ready(Err(e));
        }

        let ba_res = poll_one_direction(
            cx,
            &mut this.b_to_a,
            Pin::new(&mut *this.b),
            Pin::new(&mut *this.a),
        );
        if let Poll::Ready(Err(e)) = ba_res {
            this.a_to_b = TransferState::Done(0);
            this.b_to_a = TransferState::Done(0);
            #[cfg(test)]
            if let Some(ref obs) = this.held_observer {
                obs.store(0, std::sync::atomic::Ordering::Relaxed);
            }
            return Poll::Ready(Err(e));
        }

        #[cfg(test)]
        if let Some(ref obs) = this.held_observer {
            let held = (this.a_to_b.holds_slab() as usize) + (this.b_to_a.holds_slab() as usize);
            obs.store(held, std::sync::atomic::Ordering::Relaxed);
        }

        match (ab_res, ba_res) {
            (Poll::Ready(Ok(ab)), Poll::Ready(Ok(ba))) => Poll::Ready(Ok((ab, ba))),
            _ => Poll::Pending,
        }
    }
}

#[cfg(test)]
impl<A: ?Sized, B: ?Sized> Drop for PooledBidirectionalSplice<'_, A, B> {
    fn drop(&mut self) {
        if let Some(ref obs) = self.held_observer {
            obs.store(0, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

fn copy_pooled_with_sizes<'a, A, B>(
    a: &'a mut A,
    b: &'a mut B,
    a_to_b_bytes: usize,
    b_to_a_bytes: usize,
) -> PooledBidirectionalSplice<'a, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    PooledBidirectionalSplice {
        a,
        b,
        a_to_b: TransferState::Running(DirCopyBuf::new(a_to_b_bytes.max(1))),
        b_to_a: TransferState::Running(DirCopyBuf::new(b_to_a_bytes.max(1))),
        #[cfg(test)]
        held_observer: None,
    }
}

#[cfg(test)]
type BoxedSpliceFuture<'a> = Pin<Box<dyn core::future::Future<Output = io::Result<(u64, u64)>> + 'a>>;

#[cfg(test)]
fn inspectable_splice_for_test<'a, A, B>(
    overlay: &'a mut A,
    host: &'a mut B,
    overlay_bytes: usize,
    host_bytes: usize,
) -> (
    BoxedSpliceFuture<'a>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let held = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut fut = copy_pooled_with_sizes(overlay, host, overlay_bytes, host_bytes);
    fut.held_observer = Some(std::sync::Arc::clone(&held));
    (Box::pin(fut), held)
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Mutex, task::Waker};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Serializes direct inspections of the process-global `buf_pool` across forwarder splice tests.
    static TEST_FORWARDER_POOL_LOCK: Mutex<()> = Mutex::new(());

    enum Read {
        Data(Vec<u8>),
        Pending,
        Error,
    }
    struct Script(VecDeque<Read>);
    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.0.pop_front() {
                Some(Read::Data(mut data)) => {
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        self.0.push_front(Read::Data(data.split_off(n)));
                    }
                    Poll::Ready(Ok(()))
                }
                Some(Read::Pending) => Poll::Pending,
                Some(Read::Error) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                None => Poll::Ready(Ok(())),
            }
        }
    }
    #[test]
    fn linux_returns_each_ready_snapshot_without_polling_the_next_read() {
        let mut io = Io::new(
            Script(VecDeque::from([
                Read::Data(b"ab".to_vec()),
                Read::Data(b"cd".to_vec()),
                Read::Pending,
                Read::Error,
            ])),
            CopyPolicy::DEFAULT.drain,
            false,
        );
        let mut cx = Context::from_waker(Waker::noop());
        let mut storage = [0; 16];
        let mut buf = ReadBuf::new(&mut storage);
        for expected in [b"ab", b"cd"] {
            buf.clear();
            assert!(matches!(
                Pin::new(&mut io).poll_read(&mut cx, &mut buf),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(buf.filled(), expected);
        }
        buf.clear();
        assert!(Pin::new(&mut io).poll_read(&mut cx, &mut buf).is_pending());
        assert!(
            matches!(Pin::new(&mut io).poll_read(&mut cx, &mut buf), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset)
        );
    }

    #[tokio::test]
    async fn linux_bounds_download_commands_and_writes_before_the_next_snapshot() {
        struct Endpoint {
            data: Vec<u8>,
            offset: usize,
            written: Vec<u8>,
            reads: Vec<usize>,
            events: std::sync::Arc<std::sync::Mutex<Vec<char>>>,
            id: char,
        }
        impl AsyncRead for Endpoint {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.reads.push(buf.remaining());
                let n = buf.remaining().min(self.data.len() - self.offset);
                if n > 0 {
                    self.events.lock().unwrap().push(self.id);
                    buf.put_slice(&self.data[self.offset..self.offset + n]);
                    self.offset += n;
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for Endpoint {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.events
                    .lock()
                    .unwrap()
                    .push(self.id.to_ascii_uppercase());
                self.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let endpoint = |id, value| Endpoint {
            data: vec![value; 2 * COALESCE_BYTES + 37],
            offset: 0,
            written: Vec::new(),
            reads: Vec::new(),
            events: events.clone(),
            id,
        };
        let mut overlay = endpoint('o', 3);
        let mut host = endpoint('h', 7);
        let lengths = copy_coalesced(&mut overlay, &mut host, CopyPolicy::DEFAULT, false)
            .await
            .unwrap();
        assert_eq!(lengths, (overlay.data.len() as u64, host.data.len() as u64));
        assert_eq!(overlay.written, host.data);
        assert_eq!(host.written, overlay.data);
        assert_eq!(COALESCE_BYTES, 64 * 1024, "must fit buf_pool::PoolTier::Bulk (65536)");
        assert_eq!(
            enabled(),
            ts_netstack_smoltcp::netcore::experiment::splice_coalesce_enabled()
        );
        assert!(overlay.reads.iter().all(|n| *n <= COALESCE_BYTES));
        assert!(host.reads.iter().all(|n| *n <= 32 * 1024));
        assert_eq!(overlay.reads[0], 64 * 1024);
        assert_eq!(host.reads[0], 32 * 1024);
        for pair in events.lock().unwrap().as_chunks::<2>().0 {
            assert!(*pair == ['o', 'H'] || *pair == ['h', 'O']);
        }
    }
    #[test]
    fn drains_ready_data_but_returns_immediately_on_pending() {
        let mut io = Io::new(
            Script(VecDeque::from([
                Read::Data(b"ab".to_vec()),
                Read::Data(b"cd".to_vec()),
                Read::Pending,
                Read::Data(b"ef".to_vec()),
            ])),
            true,
            false,
        );
        let mut cx = Context::from_waker(Waker::noop());
        let mut storage = [0; 16];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"abcd");
        buf.clear();
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"ef");
        buf.clear();
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert!(buf.filled().is_empty());
    }
    #[test]
    fn bounded_drain_preserves_tail_and_read_errors_are_immediate() {
        let mut io = Io::new(
            Script(VecDeque::from([Read::Data(vec![7; COALESCE_BYTES + 13])])),
            true,
            false,
        );
        let mut cx = Context::from_waker(Waker::noop());
        let mut storage = vec![0; COALESCE_BYTES];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled().len(), COALESCE_BYTES);
        buf.clear();
        assert!(matches!(
            Pin::new(&mut io).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), &[7; 13]);
        let mut io = Io::new(
            Script(VecDeque::from([Read::Data(vec![1]), Read::Error])),
            true,
            false,
        );
        buf.clear();
        assert!(
            matches!(Pin::new(&mut io).poll_read(&mut cx, &mut buf), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset)
        );
    }
    #[test]
    fn host_metrics_count_actual_short_writes_and_exclude_retries_errors_and_zero() {
        struct Writer(VecDeque<Poll<io::Result<usize>>>);
        impl AsyncWrite for Writer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.pop_front().unwrap()
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let enabled = crate::splice_metrics::enabled();
        let mut io = Io::new(
            Writer(VecDeque::from([
                Poll::Ready(Ok(3)),
                Poll::Pending,
                Poll::Ready(Ok(9)),
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Ready(Ok(0)),
            ])),
            false,
            enabled,
        );
        let before = crate::splice_metrics::snapshot();
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..5 {
            drop(Pin::new(&mut io).poll_write(&mut cx, &[0; 9]));
        }
        let after = crate::splice_metrics::snapshot();
        if enabled {
            // Other splice tests can update the process-wide counters concurrently.
            assert!(after.host_write_bytes >= before.host_write_bytes + 12);
            assert!(after.host_write_sizes[0] >= before.host_write_sizes[0] + 2);
            assert!(after.host_write_pending > before.host_write_pending);
            assert!(after.host_write_partial > before.host_write_partial);
        } else {
            assert_eq!(after.host_write_bytes, 0);
            assert_eq!(after.host_write_sizes, [0; 9]);
            assert_eq!(after.host_write_pending, 0);
            assert_eq!(after.host_write_partial, 0);
        }
    }
    /// Tiny duplex capacities force repeated short writes / Pending, and the payload crosses
    /// many copy-buffer boundaries. The response begins only after the first FIN is received.
    #[tokio::test]
    async fn backpressure_and_both_fin_orders_are_lossless() {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            for policy in [None, Some(CopyPolicy::APPLE), Some(CopyPolicy::DEFAULT)] {
                for host_first in [false, true] {
                    let (peer, mut overlay) = tokio::io::duplex(517);
                    let (mut host, backend) = tokio::io::duplex(1031);
                    let payload: Vec<_> = (0..(2 * COALESCE_BYTES + 37))
                        .map(|i| (i % 251) as u8)
                        .collect();
                    let expected = payload.clone();
                    let splice = tokio::spawn(async move {
                        if let Some(policy) = policy {
                            copy_coalesced(&mut overlay, &mut host, policy, false).await
                        } else {
                            copy(&mut overlay, &mut host, false).await
                        }
                    });
                    let (mut initiator, mut responder) = if host_first {
                        (backend, peer)
                    } else {
                        (peer, backend)
                    };
                    let sender = tokio::spawn(async move {
                        initiator.write_all(&payload).await.unwrap();
                        initiator.shutdown().await.unwrap();
                        let mut reply = Vec::new();
                        initiator.read_to_end(&mut reply).await.unwrap();
                        assert_eq!(reply, b"reply-after-fin");
                    });
                    let mut received = Vec::new();
                    responder.read_to_end(&mut received).await.unwrap();
                    assert_eq!(received, expected);
                    responder.write_all(b"reply-after-fin").await.unwrap();
                    responder.shutdown().await.unwrap();
                    sender.await.unwrap();
                    let lengths = (expected.len() as u64, 15);
                    assert_eq!(
                        splice.await.unwrap().unwrap(),
                        if host_first {
                            (lengths.1, lengths.0)
                        } else {
                            lengths
                        }
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pooled_splice_zero_idle_slabs_partial_writes_flush_and_half_close() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        struct ControlledPeer {
            rx_chunks: VecDeque<Option<Vec<u8>>>, // Some(bytes) => Ready, None => Pending; empty => Pending until allow_eof
            allow_eof: Arc<AtomicBool>,
            tx_written: Vec<u8>,
            tx_written_len: Arc<AtomicUsize>,
            max_write_step: usize,
            write_gate_pause_next: bool,
            flushes: Arc<AtomicUsize>,
            shutdown_done: bool,
        }

        impl AsyncRead for ControlledPeer {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                match self.rx_chunks.pop_front() {
                    Some(Some(mut data)) => {
                        let n = data.len().min(buf.remaining());
                        buf.put_slice(&data[..n]);
                        if n < data.len() {
                            self.rx_chunks.push_front(Some(data.split_off(n)));
                        }
                        Poll::Ready(Ok(()))
                    }
                    Some(None) => Poll::Pending,
                    None if self.allow_eof.load(Ordering::Relaxed) => Poll::Ready(Ok(())),
                    None => Poll::Pending,
                }
            }
        }

        impl AsyncWrite for ControlledPeer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.write_gate_pause_next {
                    self.write_gate_pause_next = false;
                    return Poll::Pending;
                }
                let take = buf.len().min(self.max_write_step);
                self.tx_written.extend_from_slice(&buf[..take]);
                self.tx_written_len.fetch_add(take, Ordering::Relaxed);
                if take < buf.len() {
                    self.write_gate_pause_next = true;
                }
                Poll::Ready(Ok(take))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flushes.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                self.shutdown_done = true;
                Poll::Ready(Ok(()))
            }
        }

        // 1. Idle connection (`Pending` on both sides): MUST hold 0 pooled slabs (`0 B`).
        let mut idle_a = ControlledPeer {
            rx_chunks: VecDeque::new(),
            allow_eof: Arc::new(AtomicBool::new(false)),
            tx_written: Vec::new(),
            tx_written_len: Arc::new(AtomicUsize::new(0)),
            max_write_step: usize::MAX,
            write_gate_pause_next: false,
            flushes: Arc::new(AtomicUsize::new(0)),
            shutdown_done: false,
        };
        let mut idle_b = ControlledPeer {
            rx_chunks: VecDeque::new(),
            allow_eof: Arc::new(AtomicBool::new(false)),
            tx_written: Vec::new(),
            tx_written_len: Arc::new(AtomicUsize::new(0)),
            max_write_step: usize::MAX,
            write_gate_pause_next: false,
            flushes: Arc::new(AtomicUsize::new(0)),
            shutdown_done: false,
        };
        {
            let (mut fut, held) =
                inspectable_splice_for_test(&mut idle_a, &mut idle_b, 64 * 1024, 32 * 1024);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                held.load(Ordering::Relaxed),
                0,
                "idle TCP splice must hold 0 pooled slabs while Pending on both directions"
            );
        }

        // 2. Partial 7-byte writes + `poll_flush` before parking on reader `Pending`:
        let payload_100k: Vec<u8> = (0..(100 * 1024 + 19)).map(|i| (i % 251) as u8).collect();
        let b_flushes = Arc::new(AtomicUsize::new(0));
        let b_written_len = Arc::new(AtomicUsize::new(0));
        let b_allow_eof = Arc::new(AtomicBool::new(false));
        let mut src_a = ControlledPeer {
            rx_chunks: VecDeque::from([
                Some(payload_100k[..40_000].to_vec()),
                None, // pause reader after 40 KB
                Some(payload_100k[40_000..].to_vec()),
            ]),
            allow_eof: Arc::new(AtomicBool::new(true)),
            tx_written: Vec::new(),
            tx_written_len: Arc::new(AtomicUsize::new(0)),
            max_write_step: usize::MAX,
            write_gate_pause_next: false,
            flushes: Arc::new(AtomicUsize::new(0)),
            shutdown_done: false,
        };
        let mut dst_b = ControlledPeer {
            rx_chunks: VecDeque::new(),
            allow_eof: Arc::clone(&b_allow_eof),
            tx_written: Vec::new(),
            tx_written_len: Arc::clone(&b_written_len),
            max_write_step: 7,
            write_gate_pause_next: false,
            flushes: Arc::clone(&b_flushes),
            shutdown_done: false,
        };
        {
            let (mut fut, held) =
                inspectable_splice_for_test(&mut src_a, &mut dst_b, 64 * 1024, 32 * 1024);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(
                held.load(Ordering::Relaxed),
                1,
                "pooled slab must remain retained while partial write (pos < cap) is pending"
            );
            while b_written_len.load(Ordering::Relaxed) < 40_000 {
                assert!(fut.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(
                held.load(Ordering::Relaxed),
                0,
                "once chunk is fully written and reader returns Pending, slab must return to pool"
            );
            assert!(
                b_flushes.load(Ordering::Relaxed) > 0,
                "writer.poll_flush must be driven before parking on reader Pending"
            );
            b_allow_eof.store(true, Ordering::Relaxed);
            loop {
                if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                    let (ab, ba) = res.unwrap();
                    assert_eq!(ab, payload_100k.len() as u64);
                    assert_eq!(ba, 0);
                    break;
                }
            }
        }
        assert_eq!(dst_b.tx_written, payload_100k);
        assert!(dst_b.shutdown_done);

        // 3. Unidirectional `FIN` half-close: A sends 32 B + FIN immediately while B streams 160 KiB back.
        let (mut client, mut overlay_side) = tokio::io::duplex(4096);
        let (mut host_side, mut server) = tokio::io::duplex(4096);
        let reply_160k: Vec<u8> = (0..(160 * 1024)).map(|i| ((i * 11) % 253) as u8).collect();
        let expected_reply = reply_160k.clone();
        let srv_task = tokio::spawn(async move {
            let mut req = Vec::new();
            server.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"GET /stream HTTP/1.0\r\n\r\n12345678");
            server.write_all(&reply_160k).await.unwrap();
            server.shutdown().await.unwrap();
        });
        let cli_task = tokio::spawn(async move {
            client
                .write_all(b"GET /stream HTTP/1.0\r\n\r\n12345678")
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            resp
        });
        let (ab, ba) = copy(&mut overlay_side, &mut host_side, true).await.unwrap();
        srv_task.await.unwrap();
        let got_resp = cli_task.await.unwrap();
        assert_eq!(ab, 32);
        assert_eq!(ba, 160 * 1024);
        assert_eq!(got_resp, expected_reply);

        // 4. Mid-flight abort / future drop returns retained slab cleanly to `buf_pool`:
        let _pool_guard = TEST_FORWARDER_POOL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = ts_netstack_smoltcp::netcore::buf_pool::trim_idle(std::time::Duration::ZERO);
        let mut abort_a = ControlledPeer {
            rx_chunks: VecDeque::from([Some(vec![0x5Au8; 1024])]),
            allow_eof: Arc::new(AtomicBool::new(false)),
            tx_written: Vec::new(),
            tx_written_len: Arc::new(AtomicUsize::new(0)),
            max_write_step: usize::MAX,
            write_gate_pause_next: false,
            flushes: Arc::new(AtomicUsize::new(0)),
            shutdown_done: false,
        };
        let mut abort_b = ControlledPeer {
            rx_chunks: VecDeque::new(),
            allow_eof: Arc::new(AtomicBool::new(false)),
            tx_written: Vec::new(),
            tx_written_len: Arc::new(AtomicUsize::new(0)),
            max_write_step: 4,
            write_gate_pause_next: false,
            flushes: Arc::new(AtomicUsize::new(0)),
            shutdown_done: false,
        };
        let (mut abort_fut, abort_held) =
            inspectable_splice_for_test(&mut abort_a, &mut abort_b, 64 * 1024, 32 * 1024);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(abort_fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(abort_held.load(Ordering::Relaxed), 1);
        drop(abort_fut);
        assert_eq!(abort_held.load(Ordering::Relaxed), 0);
        assert!(
            ts_netstack_smoltcp::netcore::buf_pool::maybe_trim_idle(
                std::time::Duration::from_secs(30)
            )
            .is_some(),
            "dropping mid-flight splice future must return its leased slab to buf_pool"
        );
    }

    #[tokio::test]
    async fn pooled_splice_retains_slab_across_cooperative_budget_yield_and_releases_on_idle() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        struct BurstPeer {
            ready_chunks_remaining: usize,
            tx_bytes: usize,
        }
        impl AsyncRead for BurstPeer {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.ready_chunks_remaining > 0 {
                    self.ready_chunks_remaining -= 1;
                    let n = buf.remaining().min(1024);
                    buf.put_slice(&[0x42u8; 1024][..n]);
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }
        }
        impl AsyncWrite for BurstPeer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.tx_bytes += buf.len();
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let woke = Arc::new(AtomicBool::new(false));
        let mut a = BurstPeer {
            ready_chunks_remaining: 40, // > DirCopyBuf::MAX_CHUNKS_PER_POLL (32)
            tx_bytes: 0,
        };
        let mut b = BurstPeer {
            ready_chunks_remaining: 0,
            tx_bytes: 0,
        };
        struct FlagWaker(Arc<AtomicBool>);
        impl std::task::Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }
        let waker = Waker::from(Arc::new(FlagWaker(Arc::clone(&woke))));
        let mut cx = Context::from_waker(&waker);
        let (mut fut, held) = inspectable_splice_for_test(&mut a, &mut b, 64 * 1024, 32 * 1024);

        // First poll hits `MAX_CHUNKS_PER_POLL` (32 chunks) and yields cooperatively via self-wake:
        // stream is actively transferring, so it MUST retain `self.slab` instead of churning pool + memset.
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert!(woke.load(Ordering::Acquire));
        assert_eq!(
            held.load(Ordering::Relaxed),
            1,
            "cooperative MAX_CHUNKS_PER_POLL yield must retain active slab without pool/memset churn"
        );

        // Second poll drains remaining 8 chunks and hits actual reader `Poll::Pending`: MUST release slab!
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            held.load(Ordering::Relaxed),
            0,
            "once burst finishes and reader returns Pending, slab must return to buf_pool"
        );
        drop(fut);
        assert_eq!(b.tx_bytes, 40 * 1024);
    }
}
