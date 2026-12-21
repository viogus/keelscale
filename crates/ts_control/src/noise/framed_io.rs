use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::Buf;
use futures_util::{Sink, Stream};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

pin_project_lite::pin_project! {
    /// Simultaneous implementation of [`tokio_util::io::StreamReader`] and
    /// [`tokio_util::io::SinkWriter`], a wrapper that turns an inner `Stream<B1>` +
    /// `Sink<B2>` into `AsyncRead` + `AsyncWrite` (for bytes-like types `B1`, `B2`).
    ///
    /// This avoids interposing the superfluous mutexes required to split the original
    /// `Stream` + `Sink` then re-`join` them into a combined `AsyncRead` + `AsyncWrite`.
    /// We know the mutexes are superfluous because only one of `poll_read` and
    /// `poll_write` can be called at a time, as they take `Pin<&mut Self>`.
    ///
    /// This is a direct copy-paste of the `tokio_util` implementations; there's no
    /// clear reason that they're not the same type there.
    pub struct FramedIo<T, B> {
        #[pin]
        inner: T,
        chunk: Option<B>,
        consecutive_empty_chunks: usize,
        empty_chunk_debt: usize,
    }
}

impl<T, B> FramedIo<T, B> {
    /// Construct a new `FramedIo` around the inner `Stream` + `Sink`.
    pub const fn new(inner: T) -> Self {
        Self {
            inner,
            chunk: None,
            consecutive_empty_chunks: 0,
            empty_chunk_debt: 0,
        }
    }

    /// Convert this into the inner I
    pub fn into_inner(self) -> (T, Option<B>) {
        (self.inner, self.chunk)
    }
}

impl<T, B> FramedIo<T, B>
where
    B: Buf,
{
    /// Do we have a chunk and is it non-empty?
    fn has_chunk(&self) -> bool {
        if let Some(ref chunk) = self.chunk {
            chunk.remaining() > 0
        } else {
            false
        }
    }
}

impl<T, B, E> AsyncRead for FramedIo<T, B>
where
    T: Stream<Item = Result<B, E>>,
    B: Buf,
    E: Into<std::io::Error>,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let inner_buf = match self.as_mut().poll_fill_buf(cx) {
            Poll::Ready(Ok(buf)) => buf,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        };
        let len = std::cmp::min(inner_buf.len(), buf.remaining());
        buf.put_slice(&inner_buf[..len]);

        self.consume(len);
        Poll::Ready(Ok(()))
    }
}

impl<T, B, E> AsyncBufRead for FramedIo<T, B>
where
    T: Stream<Item = Result<B, E>>,
    B: Buf,
    E: Into<std::io::Error>,
{
    fn poll_fill_buf(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<&[u8]>> {
        const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 32;
        const MAX_EMPTY_CHUNK_DEBT: usize = 64;
        loop {
            if self.as_mut().has_chunk() {
                let buf = self.project().chunk.as_ref().map_or(&[][..], |c| c.chunk());
                return Poll::Ready(Ok(buf));
            } else {
                match self.as_mut().project().inner.poll_next(cx) {
                    Poll::Ready(Some(Ok(chunk))) => {
                        if chunk.remaining() == 0 {
                            let this = self.as_mut().project();
                            *this.consecutive_empty_chunks =
                                this.consecutive_empty_chunks.saturating_add(1);
                            *this.empty_chunk_debt = this.empty_chunk_debt.saturating_add(1);
                            if *this.consecutive_empty_chunks >= MAX_CONSECUTIVE_EMPTY_CHUNKS
                                || *this.empty_chunk_debt > MAX_EMPTY_CHUNK_DEBT
                            {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "excessive consecutive empty Noise records",
                                )));
                            }
                            continue;
                        }
                        let this = self.as_mut().project();
                        *this.consecutive_empty_chunks = 0;
                        *this.empty_chunk_debt = this.empty_chunk_debt.saturating_sub(1);
                        *this.chunk = Some(chunk);
                    }
                    Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err.into())),
                    Poll::Ready(None) => return Poll::Ready(Ok(&[])),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        if amt > 0 {
            self.project()
                .chunk
                .as_mut()
                .expect("No chunk present")
                .advance(amt);
        }
    }
}

impl<T, B, E> AsyncWrite for FramedIo<T, B>
where
    T: for<'a> Sink<&'a [u8], Error = E>,
    E: Into<std::io::Error>,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut this = self.project();

        ready!(this.inner.as_mut().poll_ready(cx).map_err(Into::into))?;
        match this.inner.as_mut().start_send(buf) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) => Poll::Ready(Err(e.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_flush(cx).map_err(Into::into)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_close(cx).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use tokio::io::AsyncReadExt as _;

    use super::*;

    struct EmptyChunkStream {
        chunks: VecDeque<std::io::Result<bytes::Bytes>>,
    }

    impl futures_util::Stream for EmptyChunkStream {
        type Item = std::io::Result<bytes::Bytes>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.chunks.pop_front())
        }
    }

    #[tokio::test]
    async fn m04_rejects_excessive_consecutive_empty_chunks() {
        let chunks = (0..=32).map(|_| Ok(bytes::Bytes::new())).collect();
        let mut io = FramedIo::new(EmptyChunkStream { chunks });
        let mut buf = [0u8; 16];
        let err = io
            .read(&mut buf)
            .await
            .expect_err("must reject empty-chunk flood");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    struct PendingInterleavedStream {
        events: VecDeque<Option<bytes::Bytes>>,
    }

    impl futures_util::Stream for PendingInterleavedStream {
        type Item = std::io::Result<bytes::Bytes>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            match self.events.pop_front() {
                Some(Some(b)) => Poll::Ready(Some(Ok(b))),
                Some(None) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                None => Poll::Ready(None),
            }
        }
    }

    #[tokio::test]
    async fn h02_pending_interleaved_empty_chunks_reject_and_data_resets_counter() {
        let mut events = VecDeque::new();
        for _ in 0..31 {
            events.push_back(Some(bytes::Bytes::new()));
            events.push_back(None);
        }
        // Non-empty chunk resets consecutive counter.
        events.push_back(Some(bytes::Bytes::from_static(b"ok")));
        let mut io_ok = FramedIo::new(PendingInterleavedStream { events });
        let mut buf = [0u8; 16];
        let n = io_ok.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ok");
        assert_eq!(io_ok.consecutive_empty_chunks, 0);

        let mut flood = VecDeque::new();
        for _ in 0..=32 {
            flood.push_back(Some(bytes::Bytes::new()));
            flood.push_back(None);
        }
        let mut io_bad = FramedIo::new(PendingInterleavedStream { events: flood });
        let err = io_bad
            .read(&mut buf)
            .await
            .expect_err("32+ empty chunks interleaved with Pending must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn post_44e71b3_interleaved_empty_chunks_exceed_debt_cap() {
        let mut chunks = VecDeque::new();
        for _ in 0..4 {
            for _ in 0..31 {
                chunks.push_back(Ok(bytes::Bytes::new()));
            }
            chunks.push_back(Ok(bytes::Bytes::from_static(b"x")));
        }
        let mut io = FramedIo::new(EmptyChunkStream { chunks });
        let mut out = Vec::new();
        let err = io
            .read_to_end(&mut out)
            .await
            .expect_err("interleaved empty chunks must exceed debt cap");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
