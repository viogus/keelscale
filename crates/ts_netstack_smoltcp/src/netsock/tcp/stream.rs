use core::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
};

use crate::netcore::{DisplayExt, HasChannel, Response, SocketId, tcp};
#[cfg(any(feature = "tokio", feature = "futures-io"))]
use crate::netcore::{InFlightRequest, ReusableReply};
use bytes::Bytes;

/// A TCP stream.
pub struct TcpStream {
    sender: crate::netcore::Channel,
    handle: SocketId,

    local: SocketAddr,
    remote: SocketAddr,

    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    read_op: Option<InFlightRequest>,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    read_slot: Option<ReusableReply>,
    /// Bytes received from a completed `Recv` that did not fit the caller's buffer on the poll that
    /// produced them, carried to the next `poll_read`. A `Recv` is sized by the buffer length at
    /// future-creation, but the `AsyncRead` contract permits the caller to re-poll with a *smaller*
    /// buffer, so the response can exceed the live buffer — copying it whole would panic
    /// (`copy_from_slice` length mismatch). We copy what fits and stash the tail here (lossless),
    /// draining it before issuing the next `Recv`.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    read_remainder: Option<Bytes>,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    coalesced_reads: bool,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    write_op: Option<InFlightRequest>,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    write_slot: Option<ReusableReply>,
}

impl TcpStream {
    pub(crate) const fn new(
        sender: crate::netcore::Channel,
        handle: SocketId,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Self {
        Self {
            sender,
            handle,
            remote,
            local,

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            read_op: None,

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            read_slot: None,

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            read_remainder: None,

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            coalesced_reads: false,

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            write_op: None,

            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            write_slot: None,
        }
    }
}

impl Debug for TcpStream {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpStream")
            .field("handle", &self.handle.as_display_debug())
            .field("local_endpoint", &self.local)
            .field("remote_endpoint", &self.remote)
            .finish()
    }
}

impl TcpStream {
    /// Make future AsyncRead requests collect all ready RX bytes up to the caller's capacity,
    /// including a wrapped ring. No wait to fill; pending requests and remainders are retained.
    /// Existing in-flight requests keep their original semantics.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub fn set_coalesced_reads(&mut self, enabled: bool) {
        self.coalesced_reads = enabled;
    }
    /// Report the local endpoint to which this stream is connected.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Report the remote endpoint to which this stream is connected.
    pub const fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Half-close the write side: send a FIN to the peer (`shutdown(SHUT_WR)` / `CloseWrite`) while
    /// keeping the read side open so the peer's remaining data can still be received. Fire-and-forget
    /// (non-blocking, like the `Drop`-time `Close`): the FIN is emitted by the netstack in the
    /// background, so this returns immediately and a caller using shutdown for signaling (e.g. a
    /// bidirectional splice half-closing one direction) no longer hangs waiting for a FIN that was
    /// never sent.
    ///
    /// After this, **writes fail** (`InvalidState`): the socket has left the sendable state — this is
    /// the intended `shutdown(SHUT_WR)` POSIX behavior (previously, when this was a no-op, a write
    /// after shutdown still succeeded). Reads continue until the peer's FIN.
    ///
    /// Delivery is guaranteed with the default unbounded command channel. With an explicitly bounded
    /// one (`Config::command_channel_capacity`), a full channel drops the command (logged), the FIN
    /// is never sent, and the socket waits for the idle/keep-alive timeout reaper. A channel-*closed*
    /// error means the netstack is gone; the socket is already moot.
    pub fn shutdown_write(&self) {
        if let Err(e) = self
            .sender
            .request_nonblocking(Some(self.handle), tcp::stream::Command::ShutdownWrite)
        {
            tracing::debug!(err = %e, "shutdown_write: netstack channel closed");
        }
    }

    /// Send bytes to the remote.
    ///
    /// Blocks until at least one byte can be queued. The return value is the number of
    /// bytes actually sent.
    pub fn send_blocking(&self, b: &[u8]) -> Result<usize, crate::netcore::Error> {
        let resp = self.request_blocking(tcp::stream::Command::Send {
            buf: Bytes::copy_from_slice(b),
        })?;

        self._send(resp)
    }

    /// Send bytes to the remote.
    ///
    /// Blocks until at least one byte can be queued. The return value is the number of
    /// bytes actually sent.
    pub async fn send(&self, b: &[u8]) -> Result<usize, crate::netcore::Error> {
        let resp = self
            .request(tcp::stream::Command::Send {
                buf: Bytes::copy_from_slice(b),
            })
            .await?;

        self._send(resp)
    }

    fn _send(&self, resp: Response) -> Result<usize, crate::netcore::Error> {
        crate::netcore::try_response_as!(resp, tcp::stream::Response::Sent { n });
        Ok(n)
    }

    /// Receive bytes from the remote.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub fn recv_blocking(&self, b: &mut [u8]) -> Result<usize, crate::netcore::Error> {
        let resp = self.request_blocking(tcp::stream::Command::Recv {
            max_len: Some(b.len()),
        })?;

        self._recv(resp, b)
    }

    /// Receive bytes from the remote into the supplied buffer.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub async fn recv(&self, b: &mut [u8]) -> Result<usize, crate::netcore::Error> {
        let resp = self
            .request(tcp::stream::Command::Recv {
                max_len: Some(b.len()),
            })
            .await?;

        self._recv(resp, b)
    }

    /// Receive bytes from the remote.
    ///
    /// Returns the number of bytes actually received (blocks until there is at least one).
    pub fn recv_bytes_blocking(&self) -> Result<Bytes, crate::netcore::Error> {
        let resp = self.request_blocking(tcp::stream::Command::Recv { max_len: None })?;

        self._recv_bytes(resp)
    }

    /// Receive bytes from the remote.
    pub async fn recv_bytes(&self) -> Result<Bytes, crate::netcore::Error> {
        let resp = self
            .request(tcp::stream::Command::Recv { max_len: None })
            .await?;

        self._recv_bytes(resp)
    }

    fn _recv(&self, resp: Response, b: &mut [u8]) -> Result<usize, crate::netcore::Error> {
        let buf = self._recv_bytes(resp)?;

        let n = buf.len().min(b.len());
        b[..n].copy_from_slice(&buf[..n]);

        Ok(n)
    }

    fn _recv_bytes(&self, resp: Response) -> Result<Bytes, crate::netcore::Error> {
        if matches!(resp, Response::TcpStream(tcp::stream::Response::Finished)) {
            return Ok(Bytes::new());
        }

        crate::netcore::try_response_as!(resp, tcp::stream::Response::Recv { buf });
        Ok(buf)
    }

    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_read(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        // A zero-length read buffer must resolve immediately with `Ok(0)` without consuming
        // stashed bytes or issuing an endless 0-byte `Recv` to `Netstack`.
        if buf.is_empty() {
            return core::task::Poll::Ready(Ok(0));
        }

        // Copy up to `buf.len()` bytes out of `data` into `buf`, returning `(written, remainder)`
        // where `remainder` is the unwritten tail (empty if it all fit). `Bytes::split_to` is a
        // cheap refcount split, so carrying a remainder is allocation-free. Free fn (not a
        // self-capturing closure) so it doesn't conflict with the `&mut self.read_fut` borrow below.
        fn copy_into_buf(mut data: Bytes, buf: &mut [u8]) -> (usize, Bytes) {
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data.split_to(n));
            (n, data)
        }

        // Drain any stashed remainder first — never issue a fresh `Recv` while bytes are buffered.
        if let Some(rem) = self.read_remainder.take() {
            let (n, tail) = copy_into_buf(rem, buf);
            if !tail.is_empty() {
                self.read_remainder = Some(tail);
            }
            return core::task::Poll::Ready(Ok(n));
        }

        if buf.is_empty() && self.write_op.is_none() {
            return core::task::Poll::Ready(Ok(0));
        }

        let handle = self.handle;
        let cap = buf.len();

        loop {
            match self.read_op.as_mut() {
                None => {
                    let command = if self.coalesced_reads {
                        tcp::stream::Command::RecvCoalesced { max_len: cap }
                    } else {
                        tcp::stream::Command::Recv { max_len: Some(cap) }
                    };
                    let slot = self.read_slot.take().unwrap_or_default();
                    match slot.start_in_flight(&self.sender, Some(handle), command) {
                        Ok(op) => {
                            self.read_op = Some(op);
                        }
                        Err((slot, err)) => {
                            self.read_slot = Some(slot);
                            return core::task::Poll::Ready(Err(err.into()));
                        }
                    }
                }

                Some(op) => {
                    let poll_result = core::task::ready!(op.poll(cx));
                    if let Some(finished_op) = self.read_op.take() {
                        self.read_slot = finished_op.into_reusable();
                    }
                    let resp = poll_result?;

                    // A reaped socket (tsr-9ue: the netstack autonomously closed + freed an
                    // idle/dead accepted stream) answers a first-touch `Recv` with
                    // `missing_socket`. Surface it as a clean end-of-stream — an empty `Bytes`,
                    // exactly like `Finished` — so it reads as a normal `Ok(0)` EOF rather than
                    // a confusing generic internal `io::Error`.
                    let ret = if matches!(
                        resp,
                        crate::netcore::Response::Error(crate::netcore::Error::Internal(
                            crate::netcore::InternalErrorKind::BadSocketHandle
                        ))
                    ) {
                        Bytes::new()
                    } else {
                        match resp.try_into()? {
                            tcp::stream::Response::Recv { buf } => buf,
                            tcp::stream::Response::Finished => Bytes::new(),
                            _ => {
                                return core::task::Poll::Ready(Err(
                                    crate::netcore::Error::wrong_type().into(),
                                ));
                            }
                        }
                    };

                    // Copy what fits into the CURRENT buffer (which the caller may have shrunk since
                    // the `Recv` was issued at `cap`); stash any tail. A whole-`ret` copy would panic
                    // when `ret.len() > buf.len()`.
                    let (n, tail) = copy_into_buf(ret, buf);
                    if !tail.is_empty() {
                        self.read_remainder = Some(tail);
                    }

                    break core::task::Poll::Ready(Ok(n));
                }
            }
        }
    }

    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        if buf.is_empty() && self.write_op.is_none() {
            return core::task::Poll::Ready(Ok(0));
        }

        let handle = self.handle;

        loop {
            match self.write_op.as_mut() {
                None => {
                    let b = Bytes::copy_from_slice(buf);
                    let slot = self.write_slot.take().unwrap_or_default();
                    match slot.start_in_flight(
                        &self.sender,
                        Some(handle),
                        tcp::stream::Command::Send { buf: b },
                    ) {
                        Ok(op) => {
                            self.write_op = Some(op);
                        }
                        Err((slot, err)) => {
                            self.write_slot = Some(slot);
                            return core::task::Poll::Ready(Err(err.into()));
                        }
                    }
                }

                Some(op) => {
                    let poll_result = core::task::ready!(op.poll(cx));
                    if let Some(finished_op) = self.write_op.take() {
                        self.write_slot = finished_op.into_reusable();
                    }
                    let resp = poll_result?;

                    // A reaped socket (tsr-9ue) answers a first-touch `Send` with
                    // `missing_socket`. Writing to a torn-down connection is POSIX
                    // `ECONNRESET`, so remap to `ConnectionReset` — `From<Error> for
                    // io::Error` then yields `ErrorKind::ConnectionReset` — instead of letting
                    // it fall through `try_response_as!` as a generic internal error.
                    if matches!(
                        resp,
                        crate::netcore::Response::Error(crate::netcore::Error::Internal(
                            crate::netcore::InternalErrorKind::BadSocketHandle
                        ))
                    ) {
                        return core::task::Poll::Ready(Err(
                            crate::netcore::Error::ConnectionReset.into(),
                        ));
                    }

                    let res: Result<usize, crate::netcore::Error> = (|| {
                        crate::netcore::try_response_as!(resp, tcp::stream::Response::Sent { n });
                        Ok(n)
                    })();
                    break core::task::Poll::Ready(res.map_err(Into::into));
                }
            }
        }
    }

    socket_requestor_impl!();
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if let Err(e) = self
            .sender
            .request_nonblocking(Some(self.handle), tcp::stream::Command::Close)
        {
            tracing::warn!(err = %e, "possible socket leak");
        }
    }
}

#[cfg(feature = "std")]
impl std::io::Read for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.recv_blocking(buf).map_err(crate::netcore::Error::into)
    }
}

#[cfg(feature = "std")]
impl std::io::Write for TcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.send_blocking(buf).map_err(crate::netcore::Error::into)
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        let mut buf = Bytes::copy_from_slice(buf);

        while !buf.is_empty() {
            let resp = self.request_blocking(tcp::stream::Command::Send { buf: buf.clone() })?;
            crate::netcore::try_response_as!(resp, tcp::stream::Response::Sent { n });

            let _consumed = buf.split_to(n);
        }

        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for TcpStream {
    fn poll_read(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> core::task::Poll<tokio::io::Result<()>> {
        let n = core::task::ready!(self.poll_read(cx, buf.initialize_unfilled()))?;
        buf.advance(n);

        core::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for TcpStream {
    fn poll_write(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_write(cx, buf)
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        self.shutdown_write();
        core::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncRead for TcpStream {
    fn poll_read(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_read(cx, buf)
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncWrite for TcpStream {
    fn poll_write(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.poll_write(cx, buf)
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::task::Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        self.shutdown_write();
        core::task::Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tokio")]
#[cfg(test)]
mod reaped_socket_mapping_tests {
    use core::net::SocketAddr;

    use crate::netcore::{HasChannel, Netstack, SocketId, udp};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::TcpStream;

    /// Spawn a real netstack on a background thread that continuously processes commands, and return
    /// a `TcpStream` wired to a freed `SocketId`.
    fn stream_over_reaped_handle() -> TcpStream {
        let mut stack = Netstack::new(
            crate::netcore::Config::default(),
            crate::netcore::smoltcp::time::Instant::ZERO,
        );
        let chan = stack.command_channel();

        std::thread::spawn(move || {
            while let Ok(cmd) = stack.wait_for_cmd_blocking(None) {
                stack.process_one_cmd(cmd);
            }
        });

        let handle: SocketId = match chan
            .request_blocking(
                None,
                udp::Command::Bind {
                    endpoint: SocketAddr::from(([127, 0, 0, 1], 0)),
                },
            )
            .expect("channel open")
        {
            crate::netcore::Response::Udp(udp::Response::Bound { handle, local }) => {
                assert!(local.port() >= 49152, "ephemeral UDP port must be >= 49152");
                handle
            }
            other => panic!("expected Bound, got {other:?}"),
        };
        // ...then close it so the slot is freed: the handle now refers to nothing — the reaped state
        // a first-touch TCP command then sees as `missing_socket`.
        assert!(matches!(
            chan.request_blocking(Some(handle), udp::Command::Close)
                .expect("channel open"),
            crate::netcore::Response::Ok
        ));

        let local = SocketAddr::from(([127, 0, 0, 1], 50100));
        let remote = SocketAddr::from(([127, 0, 0, 1], 9200));
        TcpStream::new(chan, handle, remote, local)
    }

    /// Part 3: a reaped socket's `Recv` resolves to `missing_socket`, which `poll_read` maps to a
    /// clean end-of-stream — `Ok(0)` — not a generic internal `io::Error`.
    #[tokio::test]
    async fn poll_read_on_reaped_socket_is_eof() {
        let mut stream = stream_over_reaped_handle();
        let mut buf = [0u8; 64];
        let n = stream
            .read(&mut buf)
            .await
            .expect("read on a reaped socket must be Ok(0), not an error");
        assert_eq!(n, 0, "a reaped socket must read as EOF (Ok(0))");
    }

    /// Part 3: a reaped socket's `Send` resolves to `missing_socket`, which `poll_write` maps to
    /// `ErrorKind::ConnectionReset` (POSIX `ECONNRESET` for writing to a torn-down connection).
    #[tokio::test]
    async fn poll_write_on_reaped_socket_is_connection_reset() {
        let mut stream = stream_over_reaped_handle();
        let err = stream
            .write(b"payload")
            .await
            .expect_err("write to a reaped socket must error");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::ConnectionReset,
            "writing to a reaped socket must surface as ConnectionReset"
        );
        // [M-19] Re-polling write after an error must NOT panic on a completed future, and 0-byte
        // reads/writes must resolve cleanly without livelocking.
        let err2 = stream
            .write(b"second-write-after-error")
            .await
            .expect_err("second write to a reaped socket must also error without panic");
        assert_eq!(err2.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(stream.read(&mut []).await.expect("0-byte read"), 0);
        assert_eq!(stream.write(&[]).await.expect("0-byte write"), 0);
    }
}
