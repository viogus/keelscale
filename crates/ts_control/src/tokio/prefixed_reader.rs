use core::task::Context;
use std::{io, pin::Pin, task::Poll};

use bytes::{Buf as _, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pin_project_lite::pin_project! {
    /// I/O wrapper that has data prefixed before the inner reader.
    ///
    /// This can't use [`tokio::io::Chain`] because it doesn't impl `AsyncWrite` for the inner type,
    /// and we need both.
    pub struct PrefixedReader<T> {
        prefix: Bytes,
        #[pin]
        inner: T,
    }
}

impl<T> PrefixedReader<T> {
    pub fn new(inner: T, prefix: Bytes) -> PrefixedReader<T> {
        PrefixedReader { prefix, inner }
    }
}

impl<T: AsyncRead> AsyncRead for PrefixedReader<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let slf = self.project();

        if slf.prefix.is_empty() {
            return slf.inner.poll_read(cx, buf);
        }

        let to_copy = slf.prefix.len().min(buf.remaining());
        buf.put_slice(&slf.prefix[..to_copy]);
        slf.prefix.advance(to_copy);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite> AsyncWrite for PrefixedReader<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    #[tokio::test]
    async fn prefixed_reader_handles_small_caller_buffers_without_panicking() {
        let inner: &[u8] = b"-world";
        let mut reader = PrefixedReader::new(inner, Bytes::from_static(b"hello"));
        let mut out = Vec::new();
        let mut tiny = [0u8; 2];
        loop {
            let n = reader.read(&mut tiny).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tiny[..n]);
        }
        assert_eq!(out, b"hello-world");
    }
}
