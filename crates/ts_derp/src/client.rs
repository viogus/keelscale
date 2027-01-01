use core::fmt;

use crypto_box::aead::{Aead, AeadCore, AeadMutInPlace, OsRng};
use futures::{SinkExt, Stream as _, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf},
    sync::Mutex,
};
use tokio_util::codec::{FramedRead, FramedWrite};
use ts_http_util::Client as _;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, BatchSendIter, UnderlayTransport};
use url::Url;

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use crate::{
    Error, ServerConnInfo, frame,
    frame::{
        ClientInfo, FrameType, Health, PeerGoneReason, Ping, RawFrame, Restarting, ServerInfo,
        ServerKey,
    },
    rate_limit::RateLimiter,
};

type DefaultIo = DerpStream;

/// Max outbound DERP frames encoded into `FramedWrite` before forcing an intermediate `flush()`.
pub const MAX_WRITE_COALESCE_FRAMES: usize = 32;
/// Max outbound wire bytes queued in `FramedWrite` before forcing an intermediate `flush()`.
pub const MAX_WRITE_COALESCE_BYTES: usize = 16 * 1024;
/// Max already-buffered inbound DERP frames drained under one `read_conn` lock wakeup.
pub const MAX_READ_BATCH_FRAMES: usize = 32;
/// Minimum staggered reconnect delay enforced after a DERP `FrameType::Restarting` frame
/// so `reconnect_in_ms = 0, try_for_ms = 0` can never spin-loop.
pub const RESTARTING_DELAY_MIN: core::time::Duration = core::time::Duration::from_millis(100);
/// Maximum staggered reconnect delay / component bound enforced for DERP `FrameType::Restarting`
/// so absurd values (e.g. `u32::MAX`) can never hang reconnect indefinitely.
pub const RESTARTING_DELAY_MAX: core::time::Duration = core::time::Duration::from_secs(60);

/// Structured control event decoded from a DERP server stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceivedMessage {
    /// Server announced a graceful restart (`FrameType::Restarting`, `0x15`).
    ///
    /// Both `reconnect_in` and `try_for` are clamped to `<= RESTARTING_DELAY_MAX` (`60s`).
    Restarting {
        reconnect_in: core::time::Duration,
        try_for: core::time::Duration,
    },
}

impl ReceivedMessage {
    /// Build a clamped [`ReceivedMessage::Restarting`] from raw wire millisecond fields.
    pub fn restarting_from_ms(reconnect_in_ms: u32, try_for_ms: u32) -> Self {
        let max_ms = RESTARTING_DELAY_MAX.as_millis() as u64;
        let reconnect_in =
            core::time::Duration::from_millis(u64::from(reconnect_in_ms).min(max_ms));
        let try_for = core::time::Duration::from_millis(u64::from(try_for_ms).min(max_ms));
        Self::Restarting {
            reconnect_in,
            try_for,
        }
    }

    /// Compute the bounded staggered sleep duration given a uniform `jitter_fraction` in
    /// `[0.0, 1.0]`: `(reconnect_in + try_for * jitter_fraction).clamp(100ms, 60s)`.
    pub fn staggered_reconnect_delay(
        reconnect_in: core::time::Duration,
        try_for: core::time::Duration,
        jitter_fraction: f64,
    ) -> core::time::Duration {
        let clamped_reconnect = reconnect_in.min(RESTARTING_DELAY_MAX);
        let clamped_try_for = try_for.min(RESTARTING_DELAY_MAX);
        let frac = if jitter_fraction.is_finite() {
            jitter_fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let jitter = clamped_try_for.mul_f64(frac);
        clamped_reconnect
            .saturating_add(jitter)
            .clamp(RESTARTING_DELAY_MIN, RESTARTING_DELAY_MAX)
    }
}

/// Upgraded DERP transport stream, downcasting `hyper::upgrade::Upgraded` to the concrete
/// [`ts_http_util::tls::TlsStream<tokio::net::TcpStream>`] when possible so framed DERP reads
/// and writes avoid virtual dispatch.
#[derive(Debug)]
pub struct DerpStream {
    io: DerpIo,
    read_buf: bytes::Bytes,
}

#[derive(Debug)]
// Keep the hot TLS variant inline instead of boxing it solely to shrink this long-lived stream enum.
#[allow(clippy::large_enum_variant)]
enum DerpIo {
    Downcast(ts_http_util::tls::TlsStream<tokio::net::TcpStream>),
    Boxed(ts_http_util::Upgraded),
}

impl DerpStream {
    fn from_upgraded(upgraded: ts_http_util::Upgraded) -> Self {
        match ts_http_util::try_downcast_upgraded::<
            ts_http_util::tls::TlsStream<tokio::net::TcpStream>,
        >(upgraded)
        {
            Ok((tls, read_buf)) => Self {
                io: DerpIo::Downcast(tls),
                read_buf,
            },
            Err(upgraded) => Self {
                io: DerpIo::Boxed(upgraded),
                read_buf: bytes::Bytes::new(),
            },
        }
    }
}

impl AsyncRead for DerpStream {
    fn poll_read(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            let head = self.read_buf.split_to(n);
            buf.put_slice(&head);
            return core::task::Poll::Ready(Ok(()));
        }
        match &mut self.io {
            DerpIo::Downcast(s) => core::pin::Pin::new(s).poll_read(cx, buf),
            DerpIo::Boxed(s) => core::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DerpStream {
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        match &mut self.io {
            DerpIo::Downcast(s) => core::pin::Pin::new(s).poll_write(cx, buf),
            DerpIo::Boxed(s) => core::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        match &mut self.io {
            DerpIo::Downcast(s) => core::pin::Pin::new(s).poll_flush(cx),
            DerpIo::Boxed(s) => core::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        match &mut self.io {
            DerpIo::Downcast(s) => core::pin::Pin::new(s).poll_shutdown(cx),
            DerpIo::Boxed(s) => core::pin::Pin::new(s).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> core::task::Poll<std::io::Result<usize>> {
        match &mut self.io {
            DerpIo::Downcast(s) => core::pin::Pin::new(s).poll_write_vectored(cx, bufs),
            DerpIo::Boxed(s) => core::pin::Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.io {
            DerpIo::Downcast(s) => s.is_write_vectored(),
            DerpIo::Boxed(s) => s.is_write_vectored(),
        }
    }
}

/// Type alias for the default derp client over upgraded HTTP on a tokio executor.
pub type DefaultClient = Client<DefaultIo>;

/// Single-region DERP client.
pub struct Client<Io> {
    read_conn: Mutex<FramedRead<ReadHalf<Io>, frame::Codec>>,
    write_conn: Mutex<FramedWrite<WriteHalf<Io>, frame::Codec>>,
    /// Send rate-limiter from the server's `ServerInfo` token-bucket advertisement, or `None` when
    /// the server advertised no limit. Gates the data-packet send path ([`send_one`](Self::send_one))
    /// so we honor the server's `TokenBucketBytesPerSecond` directive — mirroring Go
    /// `derp.Client.send`'s `rate.AllowN` drop.
    ///
    /// A **`std::sync::Mutex`** (not the async `tokio::Mutex` used for the conns): [`allow_n`] is a
    /// tiny synchronous float computation with no `.await`, so a blocking mutex is the right tool —
    /// and crucially its `!Send` guard makes "never held across an await" a *compile-time* guarantee
    /// rather than a property maintained by hand. Held only across the cheap token check, never the
    /// socket write (Go holds one `wmu` for both; splitting keeps the limiter check off the write
    /// critical section while preserving correctness — tokens are debited atomically here and a
    /// dropped packet never reaches the write).
    ///
    /// [`allow_n`]: crate::rate_limit::RateLimiter::allow_n
    rate_limiter: std::sync::Mutex<Option<RateLimiter>>,
    /// Incremented whenever any frame is received on the stream (including KeepAlive/Ping/Pong).
    /// Monotonic counter incremented on every decoded DERP frame (including KeepAlive/Ping/Pong).
    rx_seq: Arc<AtomicU64>,
    /// Notified whenever `rx_seq` advances, so the home DERP watchdog wakes promptly.
    rx_notify: Arc<tokio::sync::Notify>,
    /// Bounded non-blocking queue of server `Ping` payloads waiting to be answered with `Pong`
    /// without blocking `recv_one` across `select!` cancellation points.
    pong_tx: tokio::sync::mpsc::Sender<[u8; 8]>,
    pong_rx: std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<[u8; 8]>>>,
    last_health_warn: std::sync::Mutex<Option<Instant>>,
    /// Latest [`ReceivedMessage::Restarting`] hint sent by the DERP server before closing.
    restarting: std::sync::Mutex<Option<ReceivedMessage>>,
    /// Deferred decode/EOF error encountered after `>= 1` valid data packets in [`Self::recv_batch`],
    /// surfaced on the immediately following receive call so valid prefix packets are never lost.
    pending_recv_err: std::sync::Mutex<Option<Error>>,
    /// Count of `SendPacket` frames that passed `rate_limiter` and were flushed onto `write_conn`.
    tx_packets: AtomicU64,
    /// Sum of `SendPacket` payload bytes that passed `rate_limiter` and were flushed onto `write_conn`.
    tx_bytes: AtomicU64,
}

/// Establish and upgrade a http connection to the derp region.
#[tracing::instrument(skip_all, err(level = tracing::Level::DEBUG))]
pub async fn connect<'c>(
    region: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<Option<DefaultIo>, Error> {
    // A TLS-setup failure is a transient (`dial::Error::Io`); propagate it as `Err` so the caller's
    // reconnect loop retries, rather than `.unwrap()`-panicking and killing the region task. A
    // reachable-but-unconnectable region is still `Ok(None)`.
    let Some((conn, server, addr)) = crate::dial::dial_region_tls(region).await? else {
        return Ok(None);
    };

    let raw_host = if server.hostname.trim().is_empty() {
        addr.ip().to_string()
    } else {
        let trimmed = server.hostname.trim();
        if !crate::dial::is_valid_derp_hostname(trimmed) {
            return Err(crate::dial::Error::InvalidParam.into());
        }
        trimmed.to_owned()
    };
    let host = if raw_host.contains(':') && !raw_host.starts_with('[') {
        format!("[{raw_host}]")
    } else {
        raw_host
    };
    let port = if server.https_port == 0 {
        addr.port()
    } else {
        server.https_port
    };
    let url = if port == 443 {
        Url::parse(&format!("https://{host}/derp"))?
    } else {
        Url::parse(&format!("https://{host}:{port}/derp"))?
    };

    const DERP_HANDSHAKE_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(10);
    let client = ts_http_util::http1::connect(conn).await?;

    let upgraded = tokio::time::timeout(DERP_HANDSHAKE_TIMEOUT, async {
        let resp = client
            .send(ts_http_util::make_upgrade_req(&url, "DERP", None)?)
            .await?;

        ts_http_util::do_upgrade(resp)
            .await
            .map_err(tokio::io::Error::other)
            .map_err(Error::from)
    })
    .await
    .map_err(|_| {
        Error::IoFailure(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DERP HTTP upgrade timed out",
        ))
    })??;

    Ok(Some(DerpStream::from_upgraded(upgraded)))
}

impl<Io> Client<Io>
where
    Io: AsyncRead + AsyncWrite,
{
    /// Perform a derp handshake over the given transport and return a [`Client`].
    #[tracing::instrument(skip_all)]
    pub async fn handshake(conn: Io, node_keypair: &NodeKeyPair) -> Result<Self, Error> {
        const DERP_HANDSHAKE_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(10);
        tokio::time::timeout(
            DERP_HANDSHAKE_TIMEOUT,
            Self::handshake_inner(conn, node_keypair),
        )
        .await
        .map_err(|_| {
            Error::IoFailure(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DERP protocol handshake timed out",
            ))
        })?
    }

    fn new_framed_write(write_conn: WriteHalf<Io>) -> FramedWrite<WriteHalf<Io>, frame::Codec> {
        let mut fw = FramedWrite::new(write_conn, frame::Codec);
        // Raise `FramedWrite`'s default 8 KiB auto-flush boundary above `MAX_WRITE_COALESCE_BYTES`
        // (+ 1 max DERP frame) so `SinkExt::feed` never splits a <= 16 KiB coalesced batch early.
        fw.set_backpressure_boundary(
            MAX_WRITE_COALESCE_BYTES.saturating_add(frame::MAX_PACKET_SIZE + 64),
        );
        fw
    }

    fn from_framed_parts(
        fr: FramedRead<ReadHalf<Io>, frame::Codec>,
        fw: FramedWrite<WriteHalf<Io>, frame::Codec>,
        rate_limiter: Option<RateLimiter>,
    ) -> Self {
        let (pong_tx, pong_rx) = tokio::sync::mpsc::channel(16);
        Self {
            read_conn: Mutex::new(fr),
            write_conn: Mutex::new(fw),
            rate_limiter: std::sync::Mutex::new(rate_limiter),
            rx_seq: Arc::new(AtomicU64::new(0)),
            rx_notify: Arc::new(tokio::sync::Notify::new()),
            pong_tx,
            pong_rx: std::sync::Mutex::new(Some(pong_rx)),
            last_health_warn: std::sync::Mutex::new(None),
            restarting: std::sync::Mutex::new(None),
            pending_recv_err: std::sync::Mutex::new(None),
            tx_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
        }
    }

    async fn handshake_inner(conn: Io, node_keypair: &NodeKeyPair) -> Result<Self, Error> {
        let (read_conn, write_conn) = tokio::io::split(conn);

        let mut fw = Self::new_framed_write(write_conn);
        let mut fr = FramedRead::new(read_conn, frame::Codec);

        let frame = fr.next().await.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream ended before server key",
            )
        })??;
        let (sk, _rest) = frame
            .get()
            .as_type::<ServerKey>()
            .ok_or_else(|| std::io::Error::other("initial message was not serverkey"))?;

        sk.validate()?;
        if sk.key.to_bytes() == node_keypair.public.to_bytes()
            || ts_keys::is_same_x25519_shared_secret_as_self(
                &node_keypair.private.to_bytes(),
                &sk.key.to_bytes(),
            )
        {
            return Err(frame::Error::DecryptionFailed(
                "server key matches client key or torsion variant".into(),
            )
            .into());
        }

        tracing::trace!(
            server_public_key = %sk.key,
            "derp server public key"
        );

        let (client_info, encrypted) = make_clientinfo(node_keypair, &sk.key)?;
        tracing::trace!(?client_info);

        fw.send((
            RawFrame::from_body(&client_info, encrypted.len())?,
            encrypted.as_ref(),
        ))
        .await?;

        tracing::trace!("sent client info");

        let frame = fr.next().await.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream ended before server info",
            )
        })??;
        let (si, payload) = frame
            .get()
            .as_type::<ServerInfo>()
            .ok_or_else(|| std::io::Error::other("frame was not serverinfo"))?;

        tracing::trace!(server_info = ?si, "got server info");

        let info = decrypt_server_info(node_keypair, sk, si, &client_info.nonce, payload)?;
        tracing::trace!(server_info = ?info);

        // Honor the server's advertised send rate-limit (Go `setSendRateLimiter`): a zero/absent
        // `TokenBucketBytesPerSecond` means no limiter, otherwise a token bucket the data-packet
        // send path gates on. Previously this decoded payload was dropped on the floor, so the
        // client sent at full rate regardless of the server's directive.
        let rate_limiter = RateLimiter::from_server_info(
            info.token_bucket_bytes_per_second(),
            info.token_bucket_bytes_burst(),
        );

        Ok(Self::from_framed_parts(fr, fw, rate_limiter))
    }

    /// Take the bounded channel yielding queued `Pong` payloads produced when [`Self::recv_one`]
    /// receives a server `Ping` frame (so callers inside `tokio::select!` never lose pongs to
    /// cancellation).
    pub fn take_pong_rx(&self) -> Option<tokio::sync::mpsc::Receiver<[u8; 8]>> {
        self.pong_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Monotonic counter incremented on every decoded DERP frame (including KeepAlive/Ping/Pong).
    pub fn rx_seq(&self) -> u64 {
        self.rx_seq.load(Ordering::Acquire)
    }

    /// Resolves when `rx_seq` next advances on an inbound frame.
    pub fn rx_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.rx_notify.notified()
    }

    /// Atomically drain the `(packets, payload_bytes)` counts of `SendPacket` frames actually
    /// admitted by `rate_limiter` and flushed to the underlying DERP stream since the last drain.
    pub fn take_sent_counts(&self) -> (u64, u64) {
        (
            self.tx_packets.swap(0, Ordering::Relaxed),
            self.tx_bytes.swap(0, Ordering::Relaxed),
        )
    }

    /// Send an active DERP Ping frame (bypasses data rate limiter).
    pub async fn send_ping(&self, payload: [u8; 8]) -> Result<(), Error> {
        self.send_frame(&Ping { payload }).await
    }

    /// Send a data packet to a nodekey on the derp server.
    ///
    /// Gated by the server-advertised send rate-limit (if any): when over the limit the packet is
    /// **dropped silently** (`Ok(())`, no frame written) — matching Go `derp.Client.send`'s
    /// `if !c.rate.AllowN(...) { return nil }`. A drop is not an error: the data plane retransmits,
    /// and surfacing it as `Err` would tear down the region task. Only data packets are rate-limited;
    /// control frames ([`send_frame`](Self::send_frame), e.g. Pong) bypass the limiter, exactly as Go
    /// rate-limits only `Send` and not `SendPing`/`SendPong`.
    pub async fn send_one(&self, node_key: NodePublicKey, msg: &[u8]) -> Result<(), Error> {
        // The wire size Go feeds to `AllowN`: frame header + dest key + payload. Computed even when
        // no limiter is set (cheap) so the check is a single branch below.
        let wire_len = crate::rate_limit::send_packet_wire_len(msg.len());
        {
            // Recover from a poisoned lock rather than propagate: the guarded value is a lone token
            // bucket with no cross-field invariant, and `allow_n` can't panic, so a poisoned guard
            // can only come from an unrelated panic elsewhere — `into_inner` keeps the limiter live.
            let mut limiter = self
                .rate_limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(limiter) = limiter.as_mut()
                && !limiter.allow_n(Instant::now(), wire_len)
            {
                // Over the server's advertised rate: drop the packet (fail-open, like Go).
                tracing::trace!(%node_key, wire_len, "derp send over rate limit, dropping packet");
                return Ok(());
            }
        }
        self.send_frame_with_extra(&frame::SendPacket { dest: node_key }, msg)
            .await?;
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(msg.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Send a batch of data packets grouped by destination `NodePublicKey`, coalescing up to
    /// [`MAX_WRITE_COALESCE_FRAMES`] frames (`<=` [`MAX_WRITE_COALESCE_BYTES`]) per TLS/socket
    /// `flush()` while honoring any server-advertised token-bucket send rate limit.
    pub async fn send_batch<I, P>(&self, batches: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = (NodePublicKey, P)>,
        P: IntoIterator,
        P::Item: AsRef<[u8]>,
    {
        let mut wr_guard = None;
        let mut queued_frames = 0usize;
        let mut queued_bytes = 0usize;
        let mut queued_payload_bytes = 0u64;
        let mut cached_now: Option<Instant> = None;

        for (node_key, pkts) in batches {
            let send_hdr = frame::SendPacket { dest: node_key };
            for pkt in pkts {
                let msg = pkt.as_ref();
                let wire_len = crate::rate_limit::send_packet_wire_len(msg.len());
                let allowed = {
                    let mut limiter = self
                        .rate_limiter
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match limiter.as_mut() {
                        Some(lim) => {
                            let now = *cached_now.get_or_insert_with(Instant::now);
                            lim.allow_n(now, wire_len)
                        }
                        None => true,
                    }
                };
                if !allowed {
                    tracing::trace!(%node_key, wire_len, "derp send over rate limit, dropping packet");
                    continue;
                }

                let wr = match wr_guard.as_mut() {
                    Some(g) => g,
                    None => wr_guard.insert(self.write_conn.lock().await),
                };
                let raw = match RawFrame::from_body(&send_hdr, msg.len()) {
                    Ok(raw) => raw,
                    Err(err) => {
                        if queued_frames > 0 {
                            futures::SinkExt::<(RawFrame<'_>, &[u8])>::flush(&mut **wr).await?;
                            self.tx_packets
                                .fetch_add(queued_frames as u64, Ordering::Relaxed);
                            self.tx_bytes
                                .fetch_add(queued_payload_bytes, Ordering::Relaxed);
                        }
                        return Err(err.into());
                    }
                };
                futures::SinkExt::<(RawFrame<'_>, &[u8])>::feed(&mut **wr, (raw, msg)).await?;
                queued_frames += 1;
                queued_bytes = queued_bytes.saturating_add(wire_len);
                queued_payload_bytes = queued_payload_bytes.saturating_add(msg.len() as u64);
                if queued_frames >= MAX_WRITE_COALESCE_FRAMES
                    || queued_bytes >= MAX_WRITE_COALESCE_BYTES
                {
                    futures::SinkExt::<(RawFrame<'_>, &[u8])>::flush(&mut **wr).await?;
                    self.tx_packets
                        .fetch_add(queued_frames as u64, Ordering::Relaxed);
                    self.tx_bytes
                        .fetch_add(queued_payload_bytes, Ordering::Relaxed);
                    queued_frames = 0;
                    queued_bytes = 0;
                    queued_payload_bytes = 0;
                    cached_now = None;
                }
            }
        }

        if queued_frames > 0
            && let Some(wr) = wr_guard.as_mut()
        {
            futures::SinkExt::<(RawFrame<'_>, &[u8])>::flush(&mut **wr).await?;
            self.tx_packets
                .fetch_add(queued_frames as u64, Ordering::Relaxed);
            self.tx_bytes
                .fetch_add(queued_payload_bytes, Ordering::Relaxed);
        }

        Ok(())
    }

    /// Send a frame to the derp server.
    pub async fn send_frame(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
    ) -> Result<(), Error> {
        self.send_frame_with_extra(frame, &[]).await
    }

    /// Send a frame to the derp server with the specified additional payload.
    pub async fn send_frame_with_extra(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
        additional_payload: &[u8],
    ) -> Result<(), Error> {
        let raw = RawFrame::from_body(frame, additional_payload.len())?;

        {
            let mut wr = self.write_conn.lock().await;
            wr.send((raw, additional_payload)).await?;
        }

        Ok(())
    }

    fn handle_decoded_frame(&self, frame: RawFrame<'_>) -> Option<(NodePublicKey, PacketMut)> {
        self.rx_seq.fetch_add(1, Ordering::Release);
        self.rx_notify.notify_waiters();

        match frame.header.typ {
            #[allow(deprecated)]
            FrameType::KeepAlive => {
                // `rx_seq` was incremented above so liveness watchers already see progress.
                tracing::trace!("received KeepAlive frame");
                None
            }
            FrameType::Ping => {
                let Some((&ping, _)) = frame.as_type::<Ping>() else {
                    tracing::warn!("ping frame was not ping");
                    return None;
                };

                tracing::trace!(payload = ?ping.payload, "ping");
                // Queue non-blockingly so cancelling `recv_one` / `recv_batch` in `tokio::select!`
                // can never drop a server `Pong` mid-write.
                if let Err(err) = self.pong_tx.try_send(ping.payload) {
                    tracing::debug!(
                        ?err,
                        "pong reply queue full; dropping duplicate ping reply"
                    );
                }
                None
            }
            FrameType::Pong => {
                tracing::trace!("received Pong");
                None
            }
            FrameType::PeerGone => {
                // Wire body: a 32-byte peer key, optionally followed by a 1-byte reason code.
                const KEY_LEN: usize = 32;
                let body = frame.raw_body;
                let Some(key_bytes) = body.first_chunk::<KEY_LEN>() else {
                    tracing::warn!(len = body.len(), "dropping short derp peer-gone frame");
                    return None;
                };
                let key = NodePublicKey::from(*key_bytes);
                let reason = body
                    .get(KEY_LEN)
                    .map(|&b| PeerGoneReason::from(b))
                    .unwrap_or(PeerGoneReason::Disconnected);

                tracing::debug!(
                    peer = %key,
                    %reason,
                    "peer gone from derp server"
                );
                None
            }
            FrameType::Health => {
                let problem: String = frame
                    .as_type::<Health>()
                    .map(|(_health, payload)| {
                        String::from_utf8_lossy(payload)
                            .chars()
                            .map(|c| {
                                if matches!(c, '\r' | '\n' | '\t') {
                                    ' '
                                } else {
                                    c
                                }
                            })
                            .filter(|&c| {
                                !c.is_control()
                                    && !matches!(
                                        c,
                                        '\u{200b}'..='\u{200f}'
                                            | '\u{202a}'..='\u{202e}'
                                            | '\u{2066}'..='\u{2069}'
                                            | '\u{061c}'
                                            | '\u{feff}'
                                    )
                            })
                            .take(512)
                            .collect()
                    })
                    .unwrap_or_default();
                if problem.is_empty() {
                    tracing::debug!("derp server reports connection healthy again");
                } else {
                    let now = Instant::now();
                    let should_warn = {
                        let mut last = self
                            .last_health_warn
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let ok = last.is_none_or(|prev| {
                            now.saturating_duration_since(prev)
                                >= core::time::Duration::from_secs(10)
                        });
                        if ok {
                            *last = Some(now);
                        }
                        ok
                    };
                    if should_warn {
                        tracing::warn!(%problem, "derp server reports connection health problem");
                    } else {
                        tracing::debug!(%problem, "derp server reports repeated connection health problem");
                    }
                }
                None
            }
            FrameType::Restarting => {
                match frame.as_type::<Restarting>() {
                    Some((restarting, _rest)) => {
                        let msg = ReceivedMessage::restarting_from_ms(
                            restarting.reconnect.get(),
                            restarting.total.get(),
                        );
                        let ReceivedMessage::Restarting {
                            reconnect_in,
                            try_for,
                        } = msg;
                        tracing::info!(
                            reconnect_in_ms = reconnect_in.as_millis() as u64,
                            try_for_ms = try_for.as_millis() as u64,
                            "derp server is restarting"
                        );
                        *self
                            .restarting
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(msg);
                    }
                    None => tracing::warn!("dropping short derp server-restarting frame"),
                }
                None
            }
            FrameType::RecvPacket => {
                let Some((recv, payload)) = frame.as_type::<frame::RecvPacket>() else {
                    tracing::warn!("dropping short derp recv-packet frame");
                    return None;
                };

                Some((
                    recv.src,
                    ts_packet::pool::acquire_with_headroom_from_slice(0, payload, 0),
                ))
            }
            t => {
                tracing::debug!(frame_type = ?t, "ignoring unhandled derp frame type");
                None
            }
        }
    }

    /// Take the latest [`ReceivedMessage::Restarting`] hint received from the DERP server, if any.
    pub fn take_restarting(&self) -> Option<ReceivedMessage> {
        self.restarting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Waits for a single data packet from a peer to arrive via this DERP server and returns it.
    /// DERP control messages (KeepAlive, Ping, etc) are handled inline and are not returned.
    pub async fn recv_one(&self) -> Result<(NodePublicKey, PacketMut), Error> {
        if let Some(err) = self
            .pending_recv_err
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            return Err(err);
        }
        loop {
            let frame = {
                let mut r = self.read_conn.lock().await;
                r.next().await.ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "derp stream ended")
                })??
            };
            if let Some(pkt) = self.handle_decoded_frame(frame.get()) {
                return Ok(pkt);
            }
        }
    }

    async fn recv_raw_batches(&self) -> Vec<Result<(NodePublicKey, Vec<PacketMut>), Error>> {
        if let Some(err) = self
            .pending_recv_err
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            return vec![Err(err)];
        }
        let mut r = self.read_conn.lock().await;
        let mut batches: Vec<Result<(NodePublicKey, Vec<PacketMut>), Error>> = Vec::new();
        let mut frames_drained = 0usize;

        core::future::poll_fn(|cx| loop {
            if !batches.is_empty() && frames_drained >= MAX_READ_BATCH_FRAMES {
                return core::task::Poll::Ready(core::mem::take(&mut batches));
            }
            match core::pin::Pin::new(&mut *r).poll_next(cx) {
                core::task::Poll::Pending => {
                    if batches.is_empty() {
                        return core::task::Poll::Pending;
                    }
                    return core::task::Poll::Ready(core::mem::take(&mut batches));
                }
                core::task::Poll::Ready(None) => {
                    if batches.is_empty() {
                        batches.push(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "derp stream ended",
                        )
                        .into()));
                    }
                    return core::task::Poll::Ready(core::mem::take(&mut batches));
                }
                core::task::Poll::Ready(Some(Err(e))) => {
                    batches.push(Err(e.into()));
                    return core::task::Poll::Ready(core::mem::take(&mut batches));
                }
                core::task::Poll::Ready(Some(Ok(owned))) => {
                    frames_drained += 1;
                    if let Some((src, pkt)) = self.handle_decoded_frame(owned.get()) {
                        if let Some(Ok((last_src, pkts))) = batches.last_mut()
                            && *last_src == src
                        {
                            pkts.push(pkt);
                        } else {
                            let mut v = ts_packet::pool::acquire_packet_vec(8);
                            v.push(pkt);
                            batches.push(Ok((src, v)));
                        }
                    }
                }
            }
        })
        .await
    }

    /// Wait for at least one data packet and non-blockingly drain up to [`MAX_READ_BATCH_FRAMES`]
    /// already-buffered frames under one `read_conn` lock acquisition, coalescing consecutive
    /// packets from the same source `NodePublicKey` into pooled [`PacketMut`] batches.
    ///
    /// If a mid-batch frame decode or EOF error follows one or more valid data packets, the valid
    /// packets are returned first and the terminal `Err` is surfaced on the next receive call.
    pub async fn recv_batch(&self) -> Result<Vec<(NodePublicKey, Vec<PacketMut>)>, Error> {
        let raw = self.recv_raw_batches().await;
        let mut out = Vec::with_capacity(raw.len());
        for item in raw {
            match item {
                Ok(batch) => out.push(batch),
                Err(err) => {
                    if out.is_empty() {
                        return Err(err);
                    }
                    *self
                        .pending_recv_err
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(err);
                    break;
                }
            }
        }
        Ok(out)
    }
}

impl Client<DefaultIo> {
    /// Connect to and handshake with the derp server with the given URL over HTTP.
    pub async fn connect<'c>(
        region: impl IntoIterator<Item = &'c ServerConnInfo>,
        node_keypair: &NodeKeyPair,
    ) -> Result<Self, Error> {
        // `connect` returns `Ok(None)` when no server in the region was reachable. This method must
        // yield a `Client`, so a `None` is a (retryable) connection failure, not a success — surface
        // it as an `Err` for the caller's reconnect loop rather than `.unwrap()`-panicking.
        let conn = connect(region).await?.ok_or_else(|| {
            Error::IoFailure(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "no derp server in region was reachable",
            ))
        })?;

        Client::handshake(conn, node_keypair).await
    }
}

impl<Io> fmt::Debug for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<Io> fmt::Display for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Client").finish()
    }
}

fn make_clientinfo(
    node_keypair: &NodeKeyPair,
    server_key: &ts_keys::DerpServerPublicKey,
) -> Result<(ClientInfo, Vec<u8>), Error> {
    let cbox = crypto_box::SalsaBox::new(&server_key.into(), &(&node_keypair.private).into());
    let nonce = crypto_box::SalsaBox::generate_nonce(&mut OsRng);

    let json = serde_json::to_vec(&frame::ClientInfoPayload {
        can_ack_pings: false,
        is_prober: false,
        // A leaf client sends no mesh key; `None` omits the field entirely (Go omits a zero
        // `DERPMesh`). The old `"none"` sentinel was never a valid Go `DERPMesh` and only happened
        // to be ignored because the snake_case key never matched anything server-side.
        mesh_key: None,
        version: 2,
    })?;
    let encrypted = cbox
        .encrypt(&nonce, &json[..])
        .map_err(|_| frame::Error::EncryptionFailed)?;

    Ok((
        ClientInfo {
            key: node_keypair.public,
            nonce: nonce.into(),
        },
        encrypted,
    ))
}

fn decrypt_server_info(
    node_keypair: &NodeKeyPair,
    sk: &ServerKey,
    server_info: &ServerInfo,
    client_nonce: &crate::Nonce,
    payload: &[u8],
) -> Result<frame::ServerInfoPayload, Error> {
    if server_info.nonce == *client_nonce {
        return Err(frame::Error::DecryptionFailed("reflected client nonce".into()).into());
    }
    let mut payload = PacketMut::from(payload);

    let mut cbox = crypto_box::SalsaBox::new(&sk.key.into(), &(&node_keypair.private).into());
    cbox.decrypt_in_place(&server_info.nonce.into(), &[], &mut payload)
        .map_err(|e| frame::Error::DecryptionFailed(format!("err: {e}")))?;

    let sip = serde_json::from_slice::<frame::ServerInfoPayload>(payload.as_ref())?;
    if sip.version() != frame::PROTOCOL_VERSION {
        return Err(Error::UnsupportedProtocolVersion(
            sip.version(),
            frame::PROTOCOL_VERSION,
        ));
    }

    Ok(sip)
}

impl<Io> UnderlayTransport for Client<Io>
where
    Io: AsyncRead + AsyncWrite + Send,
{
    type PeerKey = NodePublicKey;
    type Error = Error;

    async fn send(
        &self,
        packet_batch: impl BatchSendIter<Self::PeerKey>,
    ) -> Result<(), Self::Error> {
        self.send_batch(packet_batch.batch_iter()).await
    }

    async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
        self.recv_raw_batches().await
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio_util::codec::{FramedRead, FramedWrite};

    use super::*;
    use crate::{
        Error, IpUsage, ServerConnInfo, TlsValidationConfig,
        frame::{self, Header, RawFrame},
    };

    /// Build a `Client` over an in-memory duplex whose server side has already been fed `frames`
    /// (each `(FrameType, body)`), then closed. Lets `recv_one` be driven against synthetic
    /// server→client frames without a real DERP server.
    async fn client_fed(frames: &[(FrameType, &[u8])]) -> Client<tokio::io::DuplexStream> {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        // Encode each frame onto the server side using the wire Codec, then EOF. The body lives in
        // `raw_body`; pass it as the extra-payload tuple element (the `(RawFrame, &[u8])` encoder)
        // with an empty `RawFrame` body so the header length matches `raw_body.len()`.
        let mut enc = FramedWrite::new(&mut server_io, frame::Codec);
        for (typ, body) in frames {
            let header = Header::new(*typ, body.len() as u32).expect("valid header");
            let raw = RawFrame {
                header,
                raw_body: &[],
            };
            // `SinkExt::feed` with an explicit tuple item disambiguates the two `Encoder` impls.
            futures::SinkExt::<(RawFrame, &[u8])>::feed(&mut enc, (raw, *body))
                .await
                .expect("encode frame");
        }
        futures::SinkExt::<(RawFrame, &[u8])>::flush(&mut enc)
            .await
            .expect("flush");
        server_io.shutdown().await.expect("close server side");

        let (read_conn, write_conn) = tokio::io::split(client_io);
        Client::from_framed_parts(
            FramedRead::new(read_conn, frame::Codec),
            Client::new_framed_write(write_conn),
            None,
        )
    }

    /// Wiring guard for the server-advertised send rate-limit: `send_one` must DROP (silently, as
    /// `Ok`) a data packet that would exceed the limiter, writing nothing to the wire — and a
    /// `send_one` that fits must reach the server. This locks the rate-limit gate in `send_one`
    /// against silent removal; without it, deleting the `allow_n` check leaves every other test green.
    ///
    /// We build a `Client` whose write half is a duplex we read back: a tiny burst admits the first
    /// packet, the second (same instant, over the drained bucket) is dropped, so exactly one
    /// `FrameSendPacket` lands on the wire.
    #[tokio::test]
    async fn send_one_honors_server_rate_limit() {
        use crate::rate_limit::{RateLimiter, send_packet_wire_len};

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (read_conn, write_conn) = tokio::io::split(client_io);

        // A 4-byte payload's wire size, and a burst that admits exactly ONE such packet (rate 0 so
        // no refill within the test — `from_server_info` rejects rate 0, so build directly).
        let payload = [1u8, 2, 3, 4];
        let one_packet = send_packet_wire_len(payload.len());
        let client = Client::from_framed_parts(
            FramedRead::new(read_conn, frame::Codec),
            Client::new_framed_write(write_conn),
            Some(RateLimiter::new(1, one_packet)),
        );

        let dest = NodePublicKey::from([0x42u8; 32]);
        // First send fits the full burst → delivered. Second (same instant, bucket drained) → dropped.
        client
            .send_one(dest, &payload)
            .await
            .expect("first send ok");
        client
            .send_one(dest, &payload)
            .await
            .expect("second send (dropped) is still Ok");

        // Drop the client so its write half closes, giving the reader an EOF after the delivered
        // frame(s) — otherwise `next()` would block waiting for more.
        drop(client);

        // Read back what actually reached the server: exactly one SendPacket frame.
        let mut server_rd = FramedRead::new(server_io, frame::Codec);
        let mut delivered = 0usize;
        while let Some(frame) = server_rd.next().await {
            let frame = frame.expect("decode client→server frame");
            if frame.get().as_type::<frame::SendPacket>().is_some() {
                delivered += 1;
            }
        }
        assert_eq!(
            delivered, 1,
            "only the in-budget packet reaches the wire; the over-limit one is dropped"
        );
    }

    /// Regression: a `Health` frame (0x14) must be consumed in-band, NOT treated as a fatal
    /// "unexpected frame type". Before the fix, `recv_one` returned `Err(UnexpectedRecvFrameType)`
    /// on any non-data control frame, tearing down + reconnecting the DERP connection on benign
    /// frames the server legitimately sends (flapping the home-DERP relay). Here we feed a Health
    /// frame then EOF: the loop must skip the Health frame and surface the EOF (`UnexpectedEof`),
    /// proving the Health frame itself was not the error.
    #[tokio::test]
    async fn health_frame_is_skipped_not_fatal() {
        let client = client_fed(&[(FrameType::Health, b"duplicate connection")]).await;
        let got = client.recv_one().await;
        match got {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped Health frame, got {other:?}"),
        }
    }

    /// Regression: a `Restarting` frame (0x15) — two big-endian u32 ms durations — is recorded as
    /// a clamped [`ReceivedMessage::Restarting`] hint and does not fatally fail framing.
    #[tokio::test]
    async fn restarting_frame_is_skipped_not_fatal() {
        // Restarting: reconnect_in = 1234ms, try_for = 5678ms (big-endian u32s).
        let mut body = Vec::new();
        body.extend_from_slice(&1234u32.to_be_bytes());
        body.extend_from_slice(&5678u32.to_be_bytes());
        let client = client_fed(&[(FrameType::Restarting, &body)]).await;
        let got = client.recv_one().await;
        match got {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped Restarting frame, got {other:?}"),
        }
        assert_eq!(
            client.take_restarting(),
            Some(ReceivedMessage::Restarting {
                reconnect_in: core::time::Duration::from_millis(1234),
                try_for: core::time::Duration::from_millis(5678),
            })
        );
        assert_eq!(client.take_restarting(), None);
    }

    #[tokio::test]
    async fn restarting_frame_clamps_zero_normal_and_u32_max_bounds() {
        // Zero values never spin-loop: staggered delay clamps up to RESTARTING_DELAY_MIN (100ms).
        let mut zero_body = Vec::new();
        zero_body.extend_from_slice(&0u32.to_be_bytes());
        zero_body.extend_from_slice(&0u32.to_be_bytes());
        let client_zero = client_fed(&[(FrameType::Restarting, &zero_body)]).await;
        drop(client_zero.recv_one().await);
        assert_eq!(
            client_zero.take_restarting(),
            Some(ReceivedMessage::Restarting {
                reconnect_in: core::time::Duration::ZERO,
                try_for: core::time::Duration::ZERO,
            })
        );
        assert_eq!(
            ReceivedMessage::staggered_reconnect_delay(
                core::time::Duration::ZERO,
                core::time::Duration::ZERO,
                0.0,
            ),
            RESTARTING_DELAY_MIN
        );

        // u32::MAX values never hang forever: fields and total delay clamp at 60s.
        let mut max_body = Vec::new();
        max_body.extend_from_slice(&u32::MAX.to_be_bytes());
        max_body.extend_from_slice(&u32::MAX.to_be_bytes());
        let client_max = client_fed(&[(FrameType::Restarting, &max_body)]).await;
        drop(client_max.recv_one().await);
        assert_eq!(
            client_max.take_restarting(),
            Some(ReceivedMessage::Restarting {
                reconnect_in: RESTARTING_DELAY_MAX,
                try_for: RESTARTING_DELAY_MAX,
            })
        );
        assert_eq!(
            ReceivedMessage::staggered_reconnect_delay(
                RESTARTING_DELAY_MAX,
                RESTARTING_DELAY_MAX,
                1.0,
            ),
            RESTARTING_DELAY_MAX
        );

        // Normal values interpolate cleanly within [reconnect_in, reconnect_in + try_for].
        let base = core::time::Duration::from_secs(5);
        let span = core::time::Duration::from_secs(10);
        assert_eq!(
            ReceivedMessage::staggered_reconnect_delay(base, span, 0.0),
            core::time::Duration::from_secs(5)
        );
        assert_eq!(
            ReceivedMessage::staggered_reconnect_delay(base, span, 0.5),
            core::time::Duration::from_secs(10)
        );
        assert_eq!(
            ReceivedMessage::staggered_reconnect_delay(base, span, 1.0),
            core::time::Duration::from_secs(15)
        );
        // Non-finite jitter fraction falls back safely to 0.0.
        assert_eq!(
            ReceivedMessage::staggered_reconnect_delay(base, span, f64::NAN),
            core::time::Duration::from_secs(5)
        );
    }

    /// Regression for the forward-compatible catch-all: a known-but-unhandled server frame type
    /// (`ForwardPacket`, 0x0a, which has no dedicated match arm in `recv_one`) must hit `t =>` and
    /// be ignored, not tear down the connection, while advancing `rx_seq`.
    #[tokio::test]
    async fn unhandled_known_frame_type_is_skipped_not_fatal() {
        let client = client_fed(&[(FrameType::ForwardPacket, &[0u8; 8])]).await;
        match client.recv_one().await {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped ForwardPacket frame, got {other:?}"),
        }
        assert_eq!(client.rx_seq(), 1);
    }

    /// `KeepAlive` frames advance `rx_seq` (notifying keepalive watchdogs) and continue `recv_one`.
    #[tokio::test]
    async fn keepalive_increments_rx_seq_and_is_skipped() {
        let src: NodePublicKey = [6u8; 32].into();
        let mut good = Vec::new();
        good.extend_from_slice(&src.to_bytes());
        good.extend_from_slice(b"after-keepalive");
        #[allow(deprecated)]
        let client =
            client_fed(&[(FrameType::KeepAlive, &[]), (FrameType::RecvPacket, &good)]).await;
        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("KeepAlive must advance rx_seq without blocking subsequent RecvPacket");
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), b"after-keepalive");
        assert_eq!(client.rx_seq(), 2);
    }

    /// End-to-end verification that raw unknown wire frame type bytes (here `0x7f`) are skipped by
    /// `frame::Codec::decode` before reaching `recv_one`, allowing subsequent `RecvPacket` frames
    /// to be delivered cleanly over the same `Client`.
    #[tokio::test]
    async fn unknown_wire_frame_is_skipped_end_to_end_by_recv_one() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let src: NodePublicKey = [7u8; 32].into();
        let payload = b"after-unknown-wire-frame";

        // Write a raw unknown frame (typ=0x7f, 12-byte body), then a valid RecvPacket (typ=0x05).
        let unknown_body = [0xAAu8; 12];
        server_io
            .write_all(&[0x7f])
            .await
            .expect("write unknown typ");
        server_io
            .write_all(&(unknown_body.len() as u32).to_be_bytes())
            .await
            .expect("write unknown len");
        server_io
            .write_all(&unknown_body)
            .await
            .expect("write unknown body");

        let recv_len = (32 + payload.len()) as u32;
        server_io
            .write_all(&[FrameType::RecvPacket as u8])
            .await
            .expect("write RecvPacket typ");
        server_io
            .write_all(&recv_len.to_be_bytes())
            .await
            .expect("write RecvPacket len");
        server_io
            .write_all(&src.to_bytes())
            .await
            .expect("write RecvPacket src");
        server_io
            .write_all(payload)
            .await
            .expect("write RecvPacket payload");
        server_io.shutdown().await.expect("shutdown server duplex");

        let (read_conn, write_conn) = tokio::io::split(client_io);
        let client = Client::from_framed_parts(
            FramedRead::new(read_conn, frame::Codec),
            Client::new_framed_write(write_conn),
            None,
        );

        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("unknown wire frame 0x7f must be skipped before RecvPacket");
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), payload);
        // `frame::Codec::decode` skips unknown wire types before yielding to `recv_one`, so only
        // the decoded `RecvPacket` increments `rx_seq`.
        assert_eq!(client.rx_seq(), 1);
    }

    /// The production scenario: a `Health` control frame interleaved *before* a real `RecvPacket`
    /// data frame. `recv_one` must skip the Health frame and then DELIVER the following data packet
    /// (src + payload) — proving the loop continues to useful data, not merely that the control
    /// frame wasn't fatal. A refactor that turned the Health arm into an early `return` would pass
    /// the skip-then-EOF tests but fail this one.
    #[tokio::test]
    async fn health_frame_is_skipped_then_following_data_packet_is_delivered() {
        let src: NodePublicKey = [7u8; 32].into();
        // RecvPacket wire body = src (32 bytes) followed by the data payload.
        let mut recv_body = Vec::new();
        recv_body.extend_from_slice(&src.to_bytes());
        recv_body.extend_from_slice(b"hello-derp");
        let client = client_fed(&[
            (FrameType::Health, b"duplicate connection"),
            (FrameType::RecvPacket, &recv_body),
        ])
        .await;
        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("data packet delivered after a skipped Health frame");
        assert_eq!(
            got_src, src,
            "delivered packet carries the original src key"
        );
        assert_eq!(
            pkt.as_ref(),
            b"hello-derp",
            "delivered packet carries the payload"
        );
    }

    /// Regression (tsr-8w0): a `RecvPacket` frame whose body is shorter than the 32-byte source key
    /// must be DROPPED, not panic the recv loop. The body is server-originated and only length-
    /// capped (no minimum), so a malicious/buggy/MITM DERP server can send a 0–31-byte RecvPacket;
    /// the old `as_type().unwrap()` panicked and unwound the DERP region task (severing the relay for
    /// DERP-only peers). The loop must skip it and keep reading — here a valid packet follows and is
    /// delivered, proving skip-then-continue (Go's `if n < keyLen { logf; continue }`).
    #[tokio::test]
    async fn short_recv_packet_is_dropped_then_following_packet_delivered() {
        let src: NodePublicKey = [9u8; 32].into();
        let mut good = Vec::new();
        good.extend_from_slice(&src.to_bytes());
        good.extend_from_slice(b"after-short");
        let client = client_fed(&[
            // 5-byte body: far shorter than the 32-byte src key → as_type None.
            (FrameType::RecvPacket, &[1u8, 2, 3, 4, 5]),
            (FrameType::RecvPacket, &good),
        ])
        .await;
        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("a valid packet after a short one must still be delivered");
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), b"after-short");
    }

    /// Regression (tsr-8w0): a `PeerGone` frame shorter than the 32-byte key must be dropped, not
    /// panic. Feed a too-short PeerGone then EOF: the loop must skip it and surface the EOF
    /// (`UnexpectedEof`), proving the short PeerGone was not fatal.
    #[tokio::test]
    async fn short_peer_gone_is_dropped_not_fatal() {
        // 10-byte body: shorter than the 32-byte key → dropped.
        let client = client_fed(&[(FrameType::PeerGone, &[0u8; 10])]).await;
        match client.recv_one().await {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped short PeerGone frame, got {other:?}"),
        }
    }

    /// A 32-byte (reason-less) PeerGone is the older, valid wire form: Go's `derp_client` accepts it
    /// (`if n < KeyLen { continue }` with KeyLen=32, reason defaulted). It must NOT be dropped — a
    /// prior revision required the full 33-byte struct and silently dropped this. Feed a 32-byte
    /// PeerGone then a valid packet: the packet must be delivered, proving the PeerGone was consumed
    /// (not dropped, not fatal) and the loop continued.
    #[tokio::test]
    async fn reasonless_32_byte_peer_gone_is_accepted_then_continues() {
        let src: NodePublicKey = [9u8; 32].into();
        let mut good = Vec::new();
        good.extend_from_slice(&src.to_bytes());
        good.extend_from_slice(b"after-gone");
        let client = client_fed(&[
            (FrameType::PeerGone, &[0xABu8; 32]), // 32-byte key, no reason byte
            (FrameType::RecvPacket, &good),
        ])
        .await;
        let (got_src, pkt) = client.recv_one().await.expect(
            "a 32-byte reason-less PeerGone must be accepted, then the next packet delivered",
        );
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), b"after-gone");
    }

    /// A PeerGone carrying an UNKNOWN reason byte (e.g. a future code, or Go's mesh `0xf0`) must NOT
    /// tear down the recv loop: Go casts the byte unvalidated. A prior revision errored the whole
    /// loop on any byte other than 0x00/0x01. Feed a 33-byte PeerGone with reason 0xee then a valid
    /// packet: the packet must be delivered, proving the unknown reason was tolerated.
    #[tokio::test]
    async fn peer_gone_with_unknown_reason_is_not_fatal() {
        let src: NodePublicKey = [9u8; 32].into();
        let mut gone = vec![0xABu8; 32];
        gone.push(0xee); // unknown reason byte
        let mut good = Vec::new();
        good.extend_from_slice(&src.to_bytes());
        good.extend_from_slice(b"after-gone");
        let client =
            client_fed(&[(FrameType::PeerGone, &gone), (FrameType::RecvPacket, &good)]).await;
        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("an unknown PeerGone reason must be tolerated, then the next packet delivered");
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), b"after-gone");
    }

    /// A region whose only server has both IP families disabled: `dial_region_tls` returns
    /// `Ok(None)` (unreachable) synchronously, with no network I/O.
    fn unreachable_region() -> Vec<ServerConnInfo> {
        vec![ServerConnInfo {
            hostname: "derp.invalid".to_owned(),
            ipv4: IpUsage::Disable,
            ipv6: IpUsage::Disable,
            // Both IP families are disabled, so the dial returns `Ok(None)` before TLS is ever
            // attempted — the validation variant is irrelevant here (just pick a non-feature-gated
            // one).
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: "derp.invalid".to_owned(),
            },
            https_port: 443,
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
            allow_loopback_host: true,
        }]
    }

    /// Regression for `tsr-u6i`: the free `connect` must report an unreachable region as `Ok(None)`,
    /// never `.unwrap()`-panic. (The bug `.unwrap()`'d the `dial_region_tls` result, which panics on
    /// a TLS-setup `Err`; this also pins that the no-reachable-server path stays a clean `Ok(None)`.)
    #[tokio::test]
    async fn connect_unreachable_region_is_none_not_panic() {
        let region = unreachable_region();
        let got = super::connect(&region).await;
        assert!(
            matches!(got, Ok(None)),
            "an unreachable region must be Ok(None), got {got:?}"
        );
    }

    /// Regression for `tsr-u6i`: `Client::connect` must yield an `Err` for an unreachable region
    /// rather than `.unwrap()`-panicking on the `Ok(None)`. A panic here unwinds the spawned region
    /// task past its reconnect loop and is silently absorbed by the `JoinSet`, permanently killing
    /// the region; an `Err` lets the loop retry.
    #[tokio::test]
    async fn client_connect_unreachable_region_is_err_not_panic() {
        let region = unreachable_region();
        let keys = ts_keys::NodeKeyPair::new();
        let got = super::Client::connect(&region, &keys).await;
        assert!(
            got.is_err(),
            "Client::connect on an unreachable region must be Err, not a panic or Ok"
        );
    }

    #[tokio::test]
    async fn derp_stream_drains_buffered_prefix_before_inner_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, mut server_io) = tokio::io::duplex(512);
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let mut filled = 0usize;
            while !req_buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                let n = server_io.read(&mut req_buf[filled..]).await.unwrap();
                assert!(n > 0);
                filled += n;
            }
            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\nBODY",
                )
                .await
                .unwrap();
            let mut ping = [0u8; 2];
            server_io.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"OK");
        });

        let client: ts_http_util::Http1<ts_http_util::EmptyBody> =
            ts_http_util::http1::connect(client_io).await.unwrap();
        let url = Url::parse("http://localhost/derp").unwrap();
        let resp = client
            .send(ts_http_util::make_upgrade_req(&url, "DERP", None).unwrap())
            .await
            .unwrap();
        let upgraded = ts_http_util::do_upgrade(resp).await.unwrap();
        let mut stream = super::DerpStream {
            io: super::DerpIo::Boxed(upgraded),
            read_buf: bytes::Bytes::from_static(b"HDR:"),
        };

        // Read in small slices to verify partial prefix draining followed seamlessly by inner I/O.
        let mut out = [0u8; 8];
        let mut got = 0usize;
        while got < out.len() {
            let n = stream.read(&mut out[got..got + 2]).await.unwrap();
            assert!(n > 0);
            got += n;
        }
        assert_eq!(&out, b"HDR:BODY");
        stream.write_all(b"OK").await.unwrap();
        server_task.await.unwrap();
    }

    #[test]
    fn post_e7ead44_derp_rejects_self_and_torsion_server_key_and_reflected_nonce() {
        use crypto_box::aead::Aead;

        let client_kp = ts_keys::NodeKeyPair::new();
        let server_kp = ts_keys::DerpServerKeyPair::new();
        let client_nonce = [0x42u8; 24];
        let payload = serde_json::to_vec(&frame::ServerInfoPayload {
            version: frame::PROTOCOL_VERSION as i32,
            token_bucket_bytes_per_second: None,
            token_bucket_bytes_burst: None,
        })
        .unwrap();
        let cbox =
            crypto_box::SalsaBox::new(&client_kp.public.into(), &(&server_kp.private).into());
        let ct = cbox
            .encrypt(&client_nonce.into(), payload.as_slice())
            .unwrap();
        let nonce = crate::Nonce(client_nonce);
        let reflected = ServerInfo { nonce };
        let sk = ServerKey {
            magic: frame::Magic::MAGIC,
            key: server_kp.public,
        };
        assert!(
            decrypt_server_info(&client_kp, &sk, &reflected, &nonce, &ct).is_err(),
            "reflected client nonce in ServerInfo must be rejected"
        );
        assert!(ts_keys::is_same_x25519_shared_secret_as_self(
            &client_kp.private.to_bytes(),
            &client_kp.public.to_bytes(),
        ));
    }

    struct FlushCountingIo<Io> {
        inner: Io,
        flushes: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<Io: AsyncRead + Unpin> AsyncRead for FlushCountingIo<Io> {
        fn poll_read(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            core::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<Io: AsyncWrite + Unpin> AsyncWrite for FlushCountingIo<Io> {
        fn poll_write(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
            buf: &[u8],
        ) -> core::task::Poll<std::io::Result<usize>> {
            core::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            let res = core::pin::Pin::new(&mut self.inner).poll_flush(cx);
            if matches!(res, core::task::Poll::Ready(Ok(()))) {
                self.flushes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            res
        }

        fn poll_shutdown(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            core::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn send_batch_coalesces_writes_into_bounded_flushes_and_enforces_rate_limiter() {
        use crate::rate_limit::{RateLimiter, send_packet_wire_len};

        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (client_raw, server_io) = tokio::io::duplex(256 * 1024);
        let client_io = FlushCountingIo {
            inner: client_raw,
            flushes: Arc::clone(&flushes),
        };
        let (read_conn, write_conn) = tokio::io::split(client_io);
        let client = Client::from_framed_parts(
            FramedRead::new(read_conn, frame::Codec),
            Client::new_framed_write(write_conn),
            None,
        );

        let peer_a = NodePublicKey::from([0x11u8; 32]);
        let peer_b = NodePublicKey::from([0x22u8; 32]);

        // 1. 20 x 256 B frames (< MAX_WRITE_COALESCE_FRAMES=32 and < MAX_WRITE_COALESCE_BYTES=16 KiB)
        //    across 2 peers via UnderlayTransport::send -> exactly 1 flush!
        let batch_a: Vec<PacketMut> = (0..10u8)
            .map(|i| PacketMut::from(vec![i; 256].as_slice()))
            .collect();
        let batch_b: Vec<PacketMut> = (10..20u8)
            .map(|i| PacketMut::from(vec![i; 256].as_slice()))
            .collect();
        UnderlayTransport::send(&client, [(peer_a, batch_a), (peer_b, batch_b)])
            .await
            .expect("UnderlayTransport::send");
        assert_eq!(
            flushes.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "20 small frames must coalesce into a single flush"
        );

        // 2. 40 x 64 B frames (> MAX_WRITE_COALESCE_FRAMES=32) -> splits into 2 flushes (32 + 8).
        flushes.store(0, std::sync::atomic::Ordering::Relaxed);
        let forty: Vec<Vec<u8>> = (0..40u8).map(|i| vec![0x80 | i; 64]).collect();
        client
            .send_batch([(peer_a, forty)])
            .await
            .expect("send_batch 40");
        assert_eq!(
            flushes.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "40 frames must flush at 32 and at batch end (2 flushes total)"
        );

        // 3. Rate-limiter drops excess frames without flushing an empty write buffer.
        flushes.store(0, std::sync::atomic::Ordering::Relaxed);
        let one_wire = send_packet_wire_len(32);
        *client.rate_limiter.lock().unwrap() = Some(RateLimiter::new(1, one_wire));
        client
            .send_batch([(peer_b, vec![vec![0xCCu8; 32], vec![0xDDu8; 32]])])
            .await
            .expect("rate-limited batch");
        assert_eq!(flushes.load(std::sync::atomic::Ordering::Relaxed), 1);

        // Next batch is completely rate-limited -> 0 frames admitted -> 0 flushes!
        flushes.store(0, std::sync::atomic::Ordering::Relaxed);
        client
            .send_batch([(peer_b, vec![vec![0xEEu8; 32]])])
            .await
            .expect("fully dropped batch");
        assert_eq!(
            flushes.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "a batch where every packet is rate-limited must perform 0 flushes"
        );

        drop(client);
        let mut server_rd = FramedRead::new(server_io, frame::Codec);
        let mut decoded_count = 0usize;
        while let Some(frame) = server_rd.next().await {
            let f = frame.expect("decode server frame");
            assert!(f.get().as_type::<frame::SendPacket>().is_some());
            decoded_count += 1;
        }
        assert_eq!(decoded_count, 20 + 40 + 1);
    }

    #[tokio::test]
    async fn recv_batch_drains_ready_frames_handles_interleaved_ping_and_preserves_data_before_error()
    {
        let (client_io, mut server_io) = tokio::io::duplex(128 * 1024);
        let (read_conn, write_conn) = tokio::io::split(client_io);
        let client = Client::from_framed_parts(
            FramedRead::new(read_conn, frame::Codec),
            Client::new_framed_write(write_conn),
            None,
        );
        let mut pong_rx = client.take_pong_rx().expect("pong_rx");

        let peer_a = NodePublicKey::from([0xA1u8; 32]);
        let peer_b = NodePublicKey::from([0xB2u8; 32]);
        let make_recv_body = |src: NodePublicKey, msg: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(32 + msg.len());
            v.extend_from_slice(&src.to_bytes());
            v.extend_from_slice(msg);
            v
        };

        let ping_payload = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        {
            let mut enc = FramedWrite::new(&mut server_io, frame::Codec);
            for (typ, body) in [
                (FrameType::RecvPacket, make_recv_body(peer_a, b"pkt-1")),
                (FrameType::Ping, ping_payload.to_vec()),
                (FrameType::RecvPacket, make_recv_body(peer_a, b"pkt-2")),
                (FrameType::RecvPacket, make_recv_body(peer_b, b"pkt-3")),
            ] {
                let header = Header::new(typ, body.len() as u32).unwrap();
                let raw = RawFrame {
                    header,
                    raw_body: &[],
                };
                futures::SinkExt::<(RawFrame, &[u8])>::feed(&mut enc, (raw, body.as_slice()))
                    .await
                    .unwrap();
            }
            futures::SinkExt::<(RawFrame, &[u8])>::flush(&mut enc)
                .await
                .unwrap();
        }

        let got = client.recv_batch().await.expect("recv_batch");
        assert_eq!(got.len(), 2, "consecutive peer_a frames must coalesce");
        assert_eq!(got[0].0, peer_a);
        assert_eq!(got[0].1.len(), 2);
        assert_eq!(got[0].1[0].as_ref(), b"pkt-1");
        assert_eq!(got[0].1[1].as_ref(), b"pkt-2");
        assert_eq!(got[1].0, peer_b);
        assert_eq!(got[1].1.len(), 1);
        assert_eq!(got[1].1[0].as_ref(), b"pkt-3");
        assert_eq!(client.rx_seq(), 4);
        assert_eq!(pong_rx.try_recv().expect("queued pong"), ping_payload);

        // Now write 1 valid RecvPacket followed immediately by a malformed oversized RecvPacket
        // header (> MAX_PACKET_SIZE = 64 KiB, rejected on 5-byte header by Codec::decode).
        let body4 = make_recv_body(peer_a, b"pkt-4-before-err");
        server_io
            .write_all(&[FrameType::RecvPacket as u8])
            .await
            .unwrap();
        server_io
            .write_all(&(body4.len() as u32).to_be_bytes())
            .await
            .unwrap();
        server_io.write_all(&body4).await.unwrap();
        // Malformed oversized RecvPacket header (100_000 > 65_536).
        server_io
            .write_all(&[FrameType::RecvPacket as u8])
            .await
            .unwrap();
        server_io.write_all(&100_000u32.to_be_bytes()).await.unwrap();
        server_io.flush().await.unwrap();

        let items: Vec<Result<(NodePublicKey, Vec<PacketMut>), Error>> =
            UnderlayTransport::recv(&client)
                .await
                .batch_iter()
                .map(|r| r.map(|(k, pkts)| (k, pkts.into_iter().collect())))
                .collect();
        assert_eq!(
            items.len(),
            2,
            "valid data before malformed frame must be yielded ahead of terminal Err"
        );
        let (ok_src, ok_pkts) = items[0].as_ref().expect("first item Ok");
        assert_eq!(*ok_src, peer_a);
        assert_eq!(ok_pkts.len(), 1);
        assert_eq!(ok_pkts[0].as_ref(), b"pkt-4-before-err");
        assert!(items[1].is_err(), "second item must surface Codec decode Err");
    }

    #[tokio::test]
    async fn send_batch_coalesces_15kib_mtu_frames_into_one_flush_and_flushes_prefix_before_from_body_err()
    {
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (client_raw, server_io) = tokio::io::duplex(256 * 1024);
        let client_io = FlushCountingIo {
            inner: client_raw,
            flushes: Arc::clone(&flushes),
        };
        let (read_conn, write_conn) = tokio::io::split(client_io);
        let client = Client::from_framed_parts(
            FramedRead::new(read_conn, frame::Codec),
            Client::new_framed_write(write_conn),
            None,
        );

        let peer = NodePublicKey::from([0x33u8; 32]);
        // 12 x 1,200 B = 14,844 wire bytes (> 8 KiB FramedWrite default, < 16 KiB MAX_WRITE_COALESCE_BYTES)
        // must coalesce into 1 single flush!
        let twelve_mtu: Vec<Vec<u8>> = (0..12u8).map(|i| vec![i; 1200]).collect();
        client
            .send_batch([(peer, twelve_mtu)])
            .await
            .expect("12 MTU frames");
        assert_eq!(
            flushes.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "14.8 KiB batch (< MAX_WRITE_COALESCE_BYTES) must coalesce into 1 flush, not split at 8 KiB"
        );

        // Valid prefix packet followed by an oversized (> 64 KiB) packet failing `RawFrame::from_body`
        // must flush the already-queued prefix before returning `Err`.
        flushes.store(0, std::sync::atomic::Ordering::Relaxed);
        let res = client
            .send_batch([(
                peer,
                vec![
                    vec![0x77u8; 128],
                    vec![0x88u8; frame::MAX_PACKET_SIZE + 128],
                ],
            )])
            .await;
        assert!(res.is_err(), "oversized packet must return Err");
        assert_eq!(
            flushes.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "valid prefix queued before mid-batch RawFrame::from_body error must be flushed"
        );

        drop(client);
        let mut server_rd = FramedRead::new(server_io, frame::Codec);
        let mut count = 0usize;
        while let Some(frame) = server_rd.next().await {
            drop(frame.expect("decode delivered frame"));
            count += 1;
        }
        assert_eq!(count, 12 + 1);
    }

    #[tokio::test]
    async fn public_recv_batch_delivers_valid_packets_before_surfacing_trailing_decode_error() {
        let (client_io, mut server_io) = tokio::io::duplex(128 * 1024);
        let (read_conn, write_conn) = tokio::io::split(client_io);
        let client = Client::from_framed_parts(
            FramedRead::new(read_conn, frame::Codec),
            Client::new_framed_write(write_conn),
            None,
        );

        let peer = NodePublicKey::from([0xC3u8; 32]);
        let mut body = Vec::with_capacity(32 + 16);
        body.extend_from_slice(&peer.to_bytes());
        body.extend_from_slice(b"deliver-me-first");
        server_io
            .write_all(&[FrameType::RecvPacket as u8])
            .await
            .unwrap();
        server_io
            .write_all(&(body.len() as u32).to_be_bytes())
            .await
            .unwrap();
        server_io.write_all(&body).await.unwrap();
        // Trailing malformed oversized RecvPacket header.
        server_io
            .write_all(&[FrameType::RecvPacket as u8])
            .await
            .unwrap();
        server_io.write_all(&100_000u32.to_be_bytes()).await.unwrap();
        server_io.flush().await.unwrap();

        let first = client
            .recv_batch()
            .await
            .expect("first recv_batch call must deliver valid packets before trailing decode Err");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0, peer);
        assert_eq!(first[0].1.len(), 1);
        assert_eq!(first[0].1[0].as_ref(), b"deliver-me-first");

        let second = client.recv_batch().await;
        assert!(
            second.is_err(),
            "second recv_batch call must surface the deferred decode Err"
        );
    }
}
