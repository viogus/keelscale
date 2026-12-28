//! Minimal HTTP/1.1 router + `Upgrade: DERP` hijacking on TLS streams (supports HTTP/1.1 keep-alive).

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf as _, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio_rustls::server::TlsStream;

use super::DerperError;

const MAX_HTTP_HEADER_BYTES: usize = 8192;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_KEEPALIVE_REQUESTS: usize = 16;

/// Wrapper preserving any unread post-header bytes returned alongside an HTTP/1.1 `101` upgrade.
#[derive(Debug)]
pub(crate) struct PrefixedIo<S> {
    inner: S,
    prefix: Bytes,
}

impl<S> PrefixedIo<S> {
    pub(crate) fn new(inner: S, prefix: Bytes) -> Self {
        Self { inner, prefix }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

pub(crate) enum HttpAction {
    UpgradedDerp(Box<PrefixedIo<TlsStream<tokio::net::TcpStream>>>),
    Served,
}

fn header_has_token(headers: &[httparse::Header<'_>], name: &str, token: &str) -> bool {
    headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case(name)
            && std::str::from_utf8(h.value).is_ok_and(|val| {
                val.split(',')
                    .map(str::trim)
                    .any(|part| part.eq_ignore_ascii_case(token))
            })
    })
}

fn has_body_framing(headers: &[httparse::Header<'_>]) -> bool {
    headers.iter().any(|h| {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return true;
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            let trimmed = std::str::from_utf8(h.value).map(str::trim).unwrap_or("");
            return trimmed != "0";
        }
        false
    })
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    head: &[u8],
    body: &[u8],
) -> Result<(), DerperError> {
    writer
        .write_all(head)
        .await
        .map_err(|source| DerperError::Io {
            context: "write HTTP response head",
            source,
        })?;
    if !body.is_empty() {
        writer
            .write_all(body)
            .await
            .map_err(|source| DerperError::Io {
                context: "write HTTP response body",
                source,
            })?;
    }
    writer.flush().await.map_err(|source| DerperError::Io {
        context: "flush HTTP response",
        source,
    })?;
    Ok(())
}

pub(crate) async fn handle_http_connection(
    mut stream: TlsStream<tokio::net::TcpStream>,
) -> Result<HttpAction, DerperError> {
    const KEEPALIVE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let mut requests_served = 0usize;

    loop {
        let body_offset = loop {
            let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
            let mut req = httparse::Request::new(&mut headers);
            match req.parse(&buf) {
                Ok(httparse::Status::Complete(offset)) => break offset,
                Ok(httparse::Status::Partial) => {
                    if buf.len() >= MAX_HTTP_HEADER_BYTES {
                        drop(
                            write_response(
                                &mut stream,
                                b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                b"",
                            )
                            .await,
                        );
                        drop(stream.shutdown().await);
                        return Ok(HttpAction::Served);
                    }
                    let max_read = (MAX_HTTP_HEADER_BYTES - buf.len()).min(tmp.len());
                    let read_res = if requests_served > 0 && buf.is_empty() {
                        match tokio::time::timeout(
                            KEEPALIVE_IDLE_TIMEOUT,
                            stream.read(&mut tmp[..max_read]),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(_) => {
                                drop(stream.shutdown().await);
                                return Ok(HttpAction::Served);
                            }
                        }
                    } else {
                        stream.read(&mut tmp[..max_read]).await
                    };
                    let n = match read_res {
                        Ok(0) if buf.is_empty() => return Ok(HttpAction::Served),
                        Ok(0) => {
                            return Err(DerperError::Http(
                                "EOF before complete HTTP headers".into(),
                            ));
                        }
                        Ok(n) => n,
                        Err(source)
                            if buf.is_empty()
                                && matches!(
                                    source.kind(),
                                    std::io::ErrorKind::UnexpectedEof
                                        | std::io::ErrorKind::ConnectionReset
                                        | std::io::ErrorKind::BrokenPipe
                                ) =>
                        {
                            return Ok(HttpAction::Served);
                        }
                        Err(source) => {
                            return Err(DerperError::Io {
                                context: "read HTTP request",
                                source,
                            });
                        }
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(httparse::Error::TooManyHeaders) => {
                    drop(
                        write_response(
                            &mut stream,
                            b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            b"",
                        )
                        .await,
                    );
                    drop(stream.shutdown().await);
                    return Ok(HttpAction::Served);
                }
                Err(err) => {
                    drop(
                        write_response(
                            &mut stream,
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            b"",
                        )
                        .await,
                    );
                    drop(stream.shutdown().await);
                    return Err(DerperError::Http(format!("malformed HTTP request: {err}")));
                }
            }
        };

        let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        let parsed = req
            .parse(&buf)
            .map_err(|e| DerperError::Http(format!("re-parse HTTP request: {e}")))?;
        if !matches!(parsed, httparse::Status::Complete(_)) {
            return Err(DerperError::Http(
                "incomplete HTTP request after framing".into(),
            ));
        }

        let method = req.method.unwrap_or("");
        let version = req.version.unwrap_or(0);
        let raw_target = req.path.unwrap_or("");
        let uri = raw_target
            .parse::<http::Uri>()
            .map_err(|e| DerperError::Http(format!("invalid request URI: {e}")))?;
        let path = uri.path();

        if version == 1
            && matches!((method, path), ("GET" | "POST", "/derp"))
            && header_has_token(req.headers, "upgrade", "derp")
            && header_has_token(req.headers, "connection", "upgrade")
        {
            if has_body_framing(req.headers) {
                drop(
                    write_response(
                        &mut stream,
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        b"",
                    )
                    .await,
                );
                drop(stream.shutdown().await);
                return Ok(HttpAction::Served);
            }
            write_response(
                &mut stream,
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
                b"",
            )
            .await?;
            let leftover = Bytes::copy_from_slice(&buf[body_offset..]);
            return Ok(HttpAction::UpgradedDerp(Box::new(PrefixedIo::new(
                stream, leftover,
            ))));
        }

        requests_served += 1;
        let close = version != 1
            || header_has_token(req.headers, "connection", "close")
            || has_body_framing(req.headers)
            || requests_served >= MAX_KEEPALIVE_REQUESTS;
        let conn_hdr = if close { "Connection: close\r\n" } else { "" };

        match (method, path) {
            ("GET" | "POST", "/derp") => {
                let head = format!(
                    "HTTP/1.1 426 Upgrade Required\r\nUpgrade: DERP\r\nContent-Length: 0\r\n{conn_hdr}\r\n"
                );
                write_response(&mut stream, head.as_bytes(), b"").await?;
            }
            ("GET" | "HEAD", "/derp/latency-check" | "/derp/probe") => {
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{conn_hdr}\r\n");
                write_response(&mut stream, head.as_bytes(), b"").await?;
            }
            ("GET" | "HEAD", "/generate_204") => {
                let head = format!("HTTP/1.1 204 No Content\r\n{conn_hdr}\r\n");
                write_response(&mut stream, head.as_bytes(), b"").await?;
            }
            ("GET" | "HEAD", "/robots.txt") => {
                const ROBOTS: &[u8] = b"User-agent: *\nDisallow: /\n";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n{conn_hdr}\r\n",
                    ROBOTS.len()
                );
                let body = if method == "HEAD" { &b""[..] } else { ROBOTS };
                write_response(&mut stream, head.as_bytes(), body).await?;
            }
            ("GET" | "HEAD", "/") => {
                const HOME: &[u8] = b"<!DOCTYPE html><html><body><h1>DERP</h1><p>This is a Tailscale DERP server.</p></body></html>\n";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n{conn_hdr}\r\n",
                    HOME.len()
                );
                let body = if method == "HEAD" { &b""[..] } else { HOME };
                write_response(&mut stream, head.as_bytes(), body).await?;
            }
            _ => {
                const NOT_FOUND: &[u8] = b"not found";
                let head = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n{conn_hdr}\r\n",
                    NOT_FOUND.len()
                );
                let body = if method == "HEAD" {
                    &b""[..]
                } else {
                    NOT_FOUND
                };
                write_response(&mut stream, head.as_bytes(), body).await?;
            }
        }

        buf.drain(..body_offset);
        if close {
            drop(stream.shutdown().await);
            return Ok(HttpAction::Served);
        }
    }
}
