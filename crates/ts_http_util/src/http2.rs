//! HTTP/2 client implementation, and utilities to establish an HTTP/2 connection over TCP or
//! TLS.
use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
};

use http::{Request, Response};
use hyper::{
    body::{Body, Incoming},
    client::conn::http2::SendRequest,
};
use hyper_util::rt::{TokioExecutor, TokioTimer, tokio::WithHyperIo};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    task::JoinSet,
};

use crate::{Client, Error};

/// An HTTP/2 client that can connect to a server and send HTTP requests/receive HTTP responses.
#[derive(Clone)]
pub struct Http2<B> {
    inner: Arc<Inner<B>>,
}

impl<B> Debug for Http2<B> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2").finish_non_exhaustive()
    }
}

struct Inner<B> {
    client: Mutex<SendRequest<B>>,
    _runner: JoinSet<()>,
}

impl<B> Client<B> for Http2<B>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Send + Sync + 'static,
{
    async fn send(&self, req: Request<B>) -> Result<Response<Incoming>, Error> {
        // Clone `SendRequest` and drop the mutex guard strictly BEFORE awaiting H2 stream
        // readiness or response headers (`[H-01]`), preventing single-task re-entrant self-deadlock
        // inside `poll_connection` (`hostinfo_update` + inline `PingRequest` / `C2N` replies) and
        // preserving true HTTP/2 stream multiplexing.
        let mut client = self.inner.client.lock().await.clone();

        client
            .ready()
            .await
            .inspect_err(|e| {
                tracing::error!(error = %e, "waiting for http2 readiness");
            })
            .map_err(Error::from)?;

        client
            .send_request(req)
            .await
            .inspect_err(|e| {
                tracing::error!(error = %e, "sending request");
            })
            .map_err(Error::from)
    }
}

/// Establish a connection to an HTTP/2 server over an existing connection.
pub async fn connect<B>(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> Result<Http2<B>, Error>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    // Configure HTTP/2 protocol-level keep-alive PINGs. The control map poll is a long-lived
    // stream that can sit idle between netmap updates (control sends an application keep-alive only
    // ~once a minute), so without PINGs a half-open/silently-dead connection is never detected at
    // the transport layer and the poll hangs indefinitely. `keep_alive_while_idle(true)` makes
    // hyper PING even when no request body is in flight, and `keep_alive_timeout` tears the
    // connection down if a PING goes unanswered — turning a dead connection into a read error the
    // caller reconnects from. This is defense-in-depth alongside the read watchdog in the map-poll
    // reader: the PING (≈80s to tear-down) usually wins, and the read watchdog is the backstop for
    // the case where PINGs are answered but no application frame ever flows (a control server stuck
    // *above* the h2 layer). Interval/timeout mirror Go's ~60s keep-alive cadence.
    //
    // The settings apply to every `connect` caller, not just the long poll, but they are inert for
    // the short request/response callers (key fetch, register, set-dns, tka-sync, logout, ACME):
    // each issues one RPC and drops the connection within milliseconds — far inside the 60s
    // interval — so no idle PING is ever emitted on them. PING is a connection-level frame an
    // RFC-9113 §6.7 server MUST answer and never carries a stream id, so it cannot RST a request.
    let (client, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(core::time::Duration::from_secs(60))
        .keep_alive_timeout(core::time::Duration::from_secs(20))
        .keep_alive_while_idle(true)
        .handshake(WithHyperIo::new(io))
        .await
        .inspect_err(|e| {
            tracing::error!(error = %e, "http2 handshake");
        })
        .map_err(Error::from)?;

    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        if let Err(e) = conn.await {
            tracing::error!(?e, "error in http/2 connection; closing connection");
        }
    });

    Ok(Http2 {
        inner: Arc::new(Inner {
            client: Mutex::new(client),
            _runner: tasks,
        }),
    })
}

/// Establish an HTTP/2 connection to the server at the given `url` over plaintext TCP.
pub async fn connect_tcp<B>(url: &url::Url) -> Result<Http2<B>, Error>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    let conn = crate::dial_tcp(url).await?;
    connect(conn).await
}

/// Establish an HTTP/2 connection to the server at the given `url` over encrypted TLS.
pub async fn connect_tls<B>(url: &url::Url) -> Result<Http2<B>, Error>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    let conn = crate::dial_tls(url, [b"h2".to_vec()]).await?;
    connect(conn).await
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::Empty;
    use tracing_test::traced_test;

    use super::*;
    use crate::ClientExt;

    fn run_net_tests() -> bool {
        std::env::var("TS_RS_TEST_NET")
            .is_ok_and(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
    }

    #[tokio::test]
    #[traced_test]
    async fn http2_over_tls_over_tcp() {
        if !run_net_tests() {
            return;
        }

        let url: url::Url = "https://controlplane.tailscale.com/key".parse().unwrap();
        let client = connect_tls::<Empty<Bytes>>(&url).await.unwrap();

        let resp = client.get(&url, []).await.unwrap();
        tracing::info!("{:?}", resp);
    }

    #[tokio::test]
    async fn h01_single_task_concurrent_sends_multiplex_without_self_deadlock() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (client_io, mut server_io) = tokio::io::duplex(65_536);
        let srv = tokio::spawn(async move {
            // Read client H2 preface (24 bytes) + initial SETTINGS frame, send server SETTINGS,
            // then wait until BOTH stream 1 and stream 3 HEADERS arrive before answering either!
            let mut preface = [0u8; 24];
            server_io.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            // Empty server SETTINGS frame (9 bytes: len=0, type=0x4, flags=0, stream=0).
            server_io
                .write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0])
                .await
                .unwrap();

            let mut seen_streams = std::collections::BTreeSet::new();
            let mut hdr = [0u8; 9];
            while seen_streams.len() < 2 {
                server_io.read_exact(&mut hdr).await.unwrap();
                let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                let ftype = hdr[3];
                let flags = hdr[4];
                let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
                let mut payload = vec![0u8; len];
                server_io.read_exact(&mut payload).await.unwrap();
                if ftype == 0x04 && (flags & 0x01) == 0 {
                    // ACK client SETTINGS
                    server_io
                        .write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0])
                        .await
                        .unwrap();
                } else if ftype == 0x01 && sid > 0 {
                    seen_streams.insert(sid);
                }
            }
            // Now respond `200 OK` (`0x88` indexed `:status: 200`, END_STREAM | END_HEADERS = 0x05)
            // to BOTH streams! If `Http2::send` held `Mutex` across `.await`, stream 3 would never
            // have been sent and this test would time out!
            for sid in seen_streams {
                let mut frame = Vec::with_capacity(10);
                frame.extend_from_slice(&[0, 0, 1, 0x01, 0x05]);
                frame.extend_from_slice(&sid.to_be_bytes());
                frame.push(0x88);
                server_io.write_all(&frame).await.unwrap();
            }
            server_io.flush().await.unwrap();
            // Keep `server_io` alive briefly so client reads both responses cleanly.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });

        let h2 = connect::<Empty<Bytes>>(client_io).await.unwrap();
        let u1: url::Url = "http://example.internal/one".parse().unwrap();
        let u2: url::Url = "http://example.internal/two".parse().unwrap();

        let (r1, r2) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(h2.get(&u1, []), h2.get(&u2, []))
        })
        .await
        .expect("[H-01] concurrent single-task Http2::send must not self-deadlock");

        assert_eq!(r1.unwrap().status(), http::StatusCode::OK);
        assert_eq!(r2.unwrap().status(), http::StatusCode::OK);
        srv.await.unwrap();
    }
}
