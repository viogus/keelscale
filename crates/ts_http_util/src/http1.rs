//! HTTP/1.1 client implementation, utilities to establish an HTTP/1.1 connection over TCP or
//! TLS, and utilities to parse HTTP/1.1 requests.

use std::{
    fmt::{Debug, Formatter},
    str::FromStr,
    sync::Arc,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, request::Parts};
use hyper::{
    body::{Body, Incoming},
    client::conn::http1::{self, SendRequest},
};
use hyper_util::rt::tokio::WithHyperIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    task::JoinSet,
};

use crate::{Client, Error};

/// "Chunked" value of the [`Transfer-Encoding HTTP header`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Transfer-Encoding).
const ENCODING_CHUNKED: HeaderValue = HeaderValue::from_static("chunked");

/// The maximum number of HTTP headers that will be parsed for a single request.
const MAX_PARSED_HEADERS: usize = 16;

/// An HTTP/1.1 client that can connect to a server and send HTTP requests/receive HTTP responses.
/// Supports the [HTTP/1.1 protocol upgrade mechanism].
///
/// [HTTP/1.1 protocol upgrade mechanism]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Protocol_upgrade_mechanism
#[derive(Clone)]
pub struct Http1<B> {
    inner: Arc<Inner<B>>,
}

impl<B> Debug for Http1<B> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http1").finish_non_exhaustive()
    }
}

struct Inner<B> {
    client: Mutex<SendRequest<B>>,
    _runner: JoinSet<()>,
}

impl<B> Client<B> for Http1<B>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Send + Sync + 'static,
{
    async fn send(&self, req: Request<B>) -> Result<Response<Incoming>, Error> {
        let mut client = self.inner.client.lock().await;

        client
            .send_request(req)
            .await
            .inspect_err(|e| {
                tracing::error!(error = %e, "sending request");
            })
            .map_err(From::from)
    }
}

/// Establish a connection to an HTTP/1.1 server over an existing connection.
pub async fn connect<B>(
    lower: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> Result<Http1<B>, Error>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    let (client, conn) = http1::handshake(WithHyperIo::new(lower))
        .await
        .inspect_err(|e| {
            tracing::error!(error = %e, "sending request");
        })
        .map_err(Error::from)?;

    let mut joinset = JoinSet::new();

    joinset.spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            tracing::error!(?e, "error in http/1.1 connection; closing connection");
        }
    });

    Ok(Http1 {
        inner: Arc::new(Inner {
            client: Mutex::new(client),
            _runner: joinset,
        }),
    })
}

/// Establish an HTTP/1.1 connection to the server at the given `url` over plaintext TCP.
pub async fn connect_tcp<B>(url: &url::Url) -> Result<Http1<B>, Error>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    let conn = crate::dial_tcp(url).await?;
    connect(conn).await
}

/// Attempt to recover the concrete underlying stream `T` and any pre-buffered post-upgrade bytes
/// from a connection upgraded via [`connect`] + [`crate::do_upgrade`].
///
/// When `T` matches the `lower` stream originally passed to [`connect`], unwraps `hyper`'s trait
/// object without boxing overhead on every subsequent read/write. Returns `Err(upgraded)` untouched
/// if the inner stream has a different concrete type.
pub fn try_downcast_upgraded<T>(upgraded: crate::Upgraded) -> Result<(T, Bytes), crate::Upgraded>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match upgraded.into_inner().downcast::<WithHyperIo<T>>() {
        Ok(parts) => Ok((parts.io.into_inner(), parts.read_buf)),
        Err(up) => Err(hyper_util::rt::TokioIo::new(up)),
    }
}

/// Establish an HTTP/1.1 connection to the server at the given `url` over encrypted TLS.
pub async fn connect_tls<B>(url: &url::Url) -> Result<Http1<B>, Error>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    let conn = crate::dial_tls(url, [b"http/1.1".to_vec()]).await?;
    connect(conn).await
}

/// Parses the given slice into a [`Parts`] containing the HTTP method, version, path, and headers.
/// Returns the [`Parts`] and the offset to the start of the request body in `buf`, or an error.
///
/// Only supports up to [`MAX_PARSED_HEADERS`] individual HTTP headers in a single request; headers
/// beyond this number will be discarded.
fn parse_request_parts(buf: &[u8]) -> Result<(Parts, usize), Error> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_PARSED_HEADERS];
    let mut req = httparse::Request::new(&mut headers);

    let res = req.parse(buf).map_err(|err| {
        tracing::trace!(error = %err, "error parsing http request");
        Error::InvalidInput
    })?;
    let httparse::Status::Complete(body_offset) = res else {
        tracing::trace!(request = ?req, "incomplete http request");
        return Err(Error::InvalidInput);
    };

    let httparse::Request {
        method: Some(method),
        path: Some(uri),
        version: Some(1),
        headers,
        ..
    } = req
    else {
        tracing::trace!("invalid http request");
        return Err(Error::InvalidInput);
    };

    // We verified req.{method/path} are both Some(_) above - it's okay to unwrap here.
    let mut builder = Request::builder()
        .version(http::Version::HTTP_11)
        .method(method)
        .uri(uri);
    for hdr in headers {
        let name = HeaderName::from_str(hdr.name).map_err(|err| {
            tracing::trace!(error = %err, "error parsing http header name");
            Error::InvalidInput
        })?;
        let value = HeaderValue::from_bytes(hdr.value).map_err(|err| {
            tracing::trace!(error = %err, "error parsing http header value");
            Error::InvalidInput
        })?;
        builder = builder.header(name, value);
    }

    let (parts, _) = builder
        .body(())
        .map_err(|err| {
            tracing::trace!(error = %err, "error building, invalid http request");
            Error::InvalidInput
        })?
        .into_parts();
    Ok((parts, body_offset))
}

/// Parses the given `body` of an HTTP/1.1 request, transparently handling chunked transfer
/// encoding.
///
/// `body` must contain the full request body before parsing, and only the request body - not the
/// full HTTP request. Transfer encodings other than "chunked", such as "compress", "deflate", or
/// "gzip", are not currently handled and will result in an error.
fn parse_body(headers: &HeaderMap, body: &[u8]) -> Result<Bytes, Error> {
    match headers.get("transfer-encoding") {
        None => Ok(Bytes::copy_from_slice(body)),
        Some(encoding) if encoding == ENCODING_CHUNKED => {
            let mut idx = 0usize;
            let mut bytes = bytes::BytesMut::new();
            let mut saw_terminator = false;
            while idx < body.len() {
                match httparse::parse_chunk_size(&body[idx..]) {
                    Ok(httparse::Status::Complete((start_offset, chunk_size))) => {
                        let start_idx = idx.checked_add(start_offset).ok_or(Error::InvalidInput)?;
                        if chunk_size == 0 {
                            // RFC 7230 §4.1: `last-chunk *(trailer-field CRLF) CRLF`.
                            let tail = body.get(start_idx..).ok_or(Error::InvalidInput)?;
                            if !(tail.starts_with(b"\r\n")
                                || tail.windows(4).any(|w| w == b"\r\n\r\n"))
                            {
                                return Err(Error::InvalidInput);
                            }
                            saw_terminator = true;
                            break;
                        }
                        let chunk_len =
                            usize::try_from(chunk_size).map_err(|_| Error::InvalidInput)?;
                        let end_idx = start_idx
                            .checked_add(chunk_len)
                            .ok_or(Error::InvalidInput)?;
                        let crlf_end = end_idx.checked_add(2).ok_or(Error::InvalidInput)?;
                        let Some(chunk) = body.get(start_idx..end_idx) else {
                            return Err(Error::InvalidInput);
                        };
                        if body.get(end_idx..crlf_end) != Some(b"\r\n") {
                            return Err(Error::InvalidInput);
                        }
                        tracing::trace!(start_idx, end_idx, ?chunk, "parsed chunk");
                        bytes.extend_from_slice(chunk);
                        idx = crlf_end;
                    }
                    Ok(httparse::Status::Partial) | Err(_) => {
                        return Err(Error::InvalidInput);
                    }
                }
            }
            if !saw_terminator {
                return Err(Error::InvalidInput);
            }
            Ok(bytes.freeze())
        }
        Some(encoding) => {
            tracing::trace!(?encoding, "unsupported transfer encoding");
            Err(Error::InvalidInput)
        }
    }
}

/// Parses the given byte slice into an HTTP/1.1 request with a [`String`] body, or returns an
/// error.
///
/// This function only supports HTTP requests, and does not support HTTP/0.9, HTTP/1.0, HTTP/2, or
/// HTTP/3 requests. `buf` must contain the full request, including body, before parsing.
pub fn parse_request(buf: &[u8]) -> Result<Request<String>, Error> {
    let (parts, offset) = parse_request_parts(buf)?;
    let bytes = parse_body(&parts.headers, &buf[offset..])?;
    let body = String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidInput)?;
    Ok(Request::from_parts(parts, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunked_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("transfer-encoding", ENCODING_CHUNKED);
        h
    }

    /// A well-formed chunked body reassembles, and the zero-size terminator stops the read.
    #[test]
    fn parse_body_chunked_roundtrip() {
        // Multi-chunk body + zero-size terminator must reassemble every chunk in order.
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let out = parse_body(&chunked_headers(), body).expect("valid multi-chunk body");
        assert_eq!(out.as_ref(), b"hello world");
    }

    /// Regression: a chunk header declaring MORE bytes than the body contains (or `u64::MAX`)
    /// must error, never panic or wrap.
    #[test]
    fn parse_body_chunked_oversized_chunk_errors_not_panics() {
        for bad in [&b"ff\r\nX"[..], &b"ffffffffffffffff\r\nX"[..]] {
            let got = parse_body(&chunked_headers(), bad);
            assert!(
                got.is_err(),
                "an over-declared chunk size must be an error, not an out-of-bounds/overflow panic"
            );
        }
    }

    /// A truncated chunked body (missing CRLF/data or missing `0\r\n\r\n` terminator) must return
    /// `Err(Error::InvalidInput)` without panicking or silently truncating.
    #[test]
    fn parse_body_chunked_truncated_is_safe() {
        for truncated in [
            &b"5"[..],
            &b"5\r\nhello\r\n"[..],
            &b"5\r\nhelloXX0\r\n\r\n"[..],
        ] {
            let got = parse_body(&chunked_headers(), truncated);
            assert!(
                got.is_err(),
                "truncated or malformed chunked body must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn try_downcast_upgraded_recovers_concrete_stream_and_read_buf() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, mut server_io) = tokio::io::duplex(1024);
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
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\nEARLY",
                )
                .await
                .unwrap();
            let mut back = [0u8; 4];
            server_io.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"PING");
        });

        let client: Http1<crate::EmptyBody> = connect(client_io).await.unwrap();
        let url = url::Url::parse("http://localhost/derp").unwrap();
        let resp = crate::Client::send(
            &client,
            crate::make_upgrade_req(&url, "DERP", None).unwrap(),
        )
        .await
        .unwrap();
        let upgraded = crate::do_upgrade(resp).await.unwrap();
        let (mut recovered, read_buf) =
            try_downcast_upgraded::<tokio::io::DuplexStream>(upgraded).expect("exact inner type");
        let mut tail = Vec::from(read_buf.as_ref());
        while tail.len() < 5 {
            let n = recovered.read_buf(&mut tail).await.unwrap();
            if n == 0 {
                break;
            }
        }
        assert_eq!(tail.as_slice(), b"EARLY");
        recovered.write_all(b"PING").await.unwrap();
        server_task.await.unwrap();
    }
}
