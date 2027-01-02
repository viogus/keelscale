use bytes::{Buf, BufMut, BytesMut};
use ts_packet::hexdump::{AsHexExt, Case};
use zerocopy::{FromBytes, IntoBytes};

use crate::frame::{FrameType, Header, OwnedFrame, RawFrame, RawHeader};

enum HeaderResolution {
    Known(Header),
    Unknown(u8),
}

fn decode_with_policy(
    src: &mut BytesMut,
    max_body_len: usize,
    allow_unknown: bool,
    required_type: Option<FrameType>,
    compact_oversized_small_frames: bool,
    consecutive_unknown: &mut usize,
    unknown_frame_debt: &mut usize,
    unknown_byte_debt: &mut usize,
    max_unknown_byte_debt: usize,
    pending_skipped: Option<(&mut usize, &mut usize)>,
) -> Result<Option<OwnedFrame>, std::io::Error> {
    // Loop so an UNKNOWN frame type is skipped (Go `derp_client.go` `recvTimeout` `default:
    // continue`) and the next frame is then attempted in the same call, rather than tearing down
    // the connection. DERP is forward-extensible — a newer peer may emit frame types this enum
    // does not list — so established sessions tolerate (skip) them within `max_body_len`.
    const MAX_CONSECUTIVE_UNKNOWN_FRAMES: usize = 16;
    const MAX_UNKNOWN_FRAME_DEBT: usize = 64;
    let (mut dummy_f, mut dummy_b) = (0usize, 0usize);
    let (pend_frames, pend_bytes) = match pending_skipped {
        Some(p) => p,
        None => (&mut dummy_f, &mut dummy_b),
    };
    loop {
        if src.len() < Header::LEN_BYTES {
            return Ok(None);
        }

        // Parse the raw TLV header first. Its `len` is always readable regardless of whether the
        // type byte is a known `FrameType`, which is what lets us bound and validate it immediately
        // on the 5-byte header BEFORE waiting to buffer body bytes.
        let (raw_header, post_header_len) = {
            let (raw_header, rest) = RawHeader::ref_from_prefix(src).map_err(|e| {
                tracing::error!(err = %e);
                std::io::Error::other("invalid raw header")
            })?;
            (*raw_header, rest.len())
        };

        let header_len = src.len() - post_header_len;
        let body_len = raw_header.len();

        if body_len > max_body_len {
            return Err(std::io::Error::other(
                crate::frame::Error::InvalidPacketLength(body_len),
            ));
        }

        let resolution = match raw_header.typ() {
            Ok(typ) => {
                if let Some(expected) = required_type
                    && typ != expected
                {
                    return Err(std::io::Error::other(format!(
                        "expected {expected:?} frame, got {typ:?}"
                    )));
                }
                HeaderResolution::Known(
                    Header::new(typ, body_len as u32).map_err(std::io::Error::other)?,
                )
            }
            Err(crate::frame::Error::InvalidFrameType(t)) if allow_unknown => {
                HeaderResolution::Unknown(t)
            }
            Err(e) => return Err(std::io::Error::other(e)),
        };

        let full_packet_len = header_len + body_len;

        if full_packet_len > src.len() {
            tracing::trace!("incomplete packet, bail out");
            return Ok(None);
        }

        let header = match resolution {
            HeaderResolution::Known(header) => header,
            HeaderResolution::Unknown(t) => {
                *consecutive_unknown = consecutive_unknown.saturating_add(1);
                if *consecutive_unknown > MAX_CONSECUTIVE_UNKNOWN_FRAMES {
                    return Err(std::io::Error::other(
                        "too many consecutive unknown DERP frames",
                    ));
                }
                *unknown_frame_debt = unknown_frame_debt.saturating_add(1);
                *unknown_byte_debt = unknown_byte_debt.saturating_add(full_packet_len);
                if *unknown_frame_debt > MAX_UNKNOWN_FRAME_DEBT
                    || *unknown_byte_debt > max_unknown_byte_debt
                {
                    return Err(std::io::Error::other(
                        "DERP unknown-frame session budget exceeded",
                    ));
                }
                *pend_frames = pend_frames.saturating_add(1);
                *pend_bytes = pend_bytes.saturating_add(full_packet_len);
                tracing::trace!(frame_type = t, body_len, "skipping unknown DERP frame type");
                src.advance(full_packet_len);
                continue;
            }
        };

        tracing::trace!(header_len, post_header_len, full_packet_len, ?header);

        src.advance(header_len);
        let raw_body = if compact_oversized_small_frames
            && ((src.capacity() > 16 * 1024 && body_len < 2048) || body_len < 1024)
        {
            let compact = bytes::Bytes::copy_from_slice(&src[..body_len]);
            src.advance(body_len);
            compact
        } else {
            src.split_to(body_len).freeze()
        };
        *consecutive_unknown = 0;
        if matches!(header.typ, FrameType::RecvPacket | FrameType::SendPacket) {
            *unknown_frame_debt = unknown_frame_debt.saturating_sub(1);
            *unknown_byte_debt = unknown_byte_debt.saturating_sub(1024);
        }

        return Ok(Some(OwnedFrame { header, raw_body }));
    }
}

/// Implements [`tokio_util::codec::Encoder`] and [`tokio_util::codec::Decoder`] for
/// the derp protocol (client side, allowing 1 MiB unknown forward-compat frames to be skipped).
#[derive(Debug, Default, Clone, Copy)]
pub struct Codec {
    consecutive_unknown: usize,
    unknown_frame_debt: usize,
    unknown_byte_debt: usize,
}

/// Unit-style constructor constant preserving existing `let mut codec = Codec;` call sites.
#[allow(non_upper_case_globals)]
pub const Codec: Codec = Codec {
    consecutive_unknown: 0,
    unknown_frame_debt: 0,
    unknown_byte_debt: 0,
};

/// Server-side DERP frame codec with strict pre-auth and established-session bounds.
///
/// Pre-auth accepts only [`FrameType::ClientInfo`] up to `max_client_info_body` bytes and
/// rejects invalid frame types or oversized lengths immediately on the 5-byte header. Once
/// authenticated, [`ServerCodec::enter_established`] caps all frames (including unknown ones) to
/// [`crate::frame::MAX_PACKET_SIZE`] (64 KiB) rather than buffering up to 1 MiB.
pub struct ServerCodec {
    max_body_len: usize,
    pre_auth: bool,
    consecutive_unknown: usize,
    unknown_frame_debt: usize,
    unknown_byte_debt: usize,
    pending_skipped_frames: usize,
    pending_skipped_bytes: usize,
}

impl ServerCodec {
    /// Construct a pre-auth server decoder allowing only `ClientInfo` up to `max_client_info_body`.
    pub const fn pre_auth(max_client_info_body: usize) -> Self {
        let bounded = if max_client_info_body > crate::frame::MAX_PACKET_SIZE {
            crate::frame::MAX_PACKET_SIZE
        } else {
            max_client_info_body
        };
        Self {
            max_body_len: bounded,
            pre_auth: true,
            consecutive_unknown: 0,
            unknown_frame_debt: 0,
            unknown_byte_debt: 0,
            pending_skipped_frames: 0,
            pending_skipped_bytes: 0,
        }
    }

    /// Transition the decoder to post-auth established session mode (`MAX_PACKET_SIZE` cap).
    pub fn enter_established(&mut self) {
        self.pre_auth = false;
        self.max_body_len = crate::frame::MAX_PACKET_SIZE;
        self.consecutive_unknown = 0;
        self.unknown_frame_debt = 0;
        self.unknown_byte_debt = 0;
        self.pending_skipped_frames = 0;
        self.pending_skipped_bytes = 0;
    }

    /// Take skipped unknown-frame counts and wire bytes accumulated since the previous call.
    pub fn take_skipped_unknown(&mut self) -> (usize, usize) {
        (
            std::mem::take(&mut self.pending_skipped_frames),
            std::mem::take(&mut self.pending_skipped_bytes),
        )
    }
}

impl<'a, 'b> tokio_util::codec::Encoder<(RawFrame<'a>, &'b [u8])> for Codec {
    type Error = std::io::Error;

    #[tracing::instrument(skip_all, fields(frame_hdr = ?frame.header, frame_body_len = frame.raw_body.len(), extra_payload_len = extra_payload.len()), err, level = "trace")]
    fn encode(
        &mut self,
        (frame, extra_payload): (RawFrame<'a>, &'b [u8]),
        dst: &mut BytesMut,
    ) -> Result<(), Self::Error> {
        let header: RawHeader = frame.header.into();

        debug_assert_eq!(header.len(), { frame.raw_body.len() + extra_payload.len() });

        tracing::trace!(raw_header = ?header);

        dst.put_slice(header.as_bytes());
        dst.put_slice(frame.raw_body);
        dst.put_slice(extra_payload);

        tracing::trace!(
            len = dst.len(),
            "dst:\n{}",
            dst.iter().hexdump_string(Case::Lower)
        );

        Ok(())
    }
}

impl<'a> tokio_util::codec::Encoder<RawFrame<'a>> for Codec {
    type Error = std::io::Error;

    #[tracing::instrument(skip_all, fields(frame_hdr = ?frame.header, frame_body_len = frame.raw_body.len()), err, level = "trace")]
    fn encode(&mut self, frame: RawFrame<'a>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        <Self as tokio_util::codec::Encoder<(RawFrame<'a>, &'static [u8])>>::encode(
            self,
            (frame, &[]),
            dst,
        )
    }
}

impl tokio_util::codec::Decoder for Codec {
    type Item = OwnedFrame;
    type Error = std::io::Error;

    #[tracing::instrument(skip_all, fields(src_len = src.len(), src_cap = src.capacity()), err, level = "trace")]
    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        // The client read ceiling is Go `recvTimeout`'s `1<<20` (`MAX_RECV_FRAME_SIZE`) for
        // skipping unknown forward-extension frames; known frames are still held to `MAX_PACKET_SIZE`
        // immediately on the 5-byte header by `Header::new` inside `decode_with_policy`.
        decode_with_policy(
            src,
            crate::frame::MAX_RECV_FRAME_SIZE,
            true,
            None,
            false,
            &mut self.consecutive_unknown,
            &mut self.unknown_frame_debt,
            &mut self.unknown_byte_debt,
            2 * 1024 * 1024,
            None,
        )
    }
}

impl<'a, 'b> tokio_util::codec::Encoder<(RawFrame<'a>, &'b [u8])> for ServerCodec {
    type Error = std::io::Error;

    fn encode(
        &mut self,
        item: (RawFrame<'a>, &'b [u8]),
        dst: &mut BytesMut,
    ) -> Result<(), Self::Error> {
        Codec::default().encode(item, dst)
    }
}

impl<'a> tokio_util::codec::Encoder<RawFrame<'a>> for ServerCodec {
    type Error = std::io::Error;

    fn encode(&mut self, frame: RawFrame<'a>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        Codec::default().encode(frame, dst)
    }
}

impl tokio_util::codec::Decoder for ServerCodec {
    type Item = OwnedFrame;
    type Error = std::io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if self.pre_auth {
            decode_with_policy(
                src,
                self.max_body_len,
                false,
                Some(FrameType::ClientInfo),
                true,
                &mut self.consecutive_unknown,
                &mut self.unknown_frame_debt,
                &mut self.unknown_byte_debt,
                256 * 1024,
                Some((
                    &mut self.pending_skipped_frames,
                    &mut self.pending_skipped_bytes,
                )),
            )
        } else {
            decode_with_policy(
                src,
                self.max_body_len,
                true,
                None,
                true,
                &mut self.consecutive_unknown,
                &mut self.unknown_frame_debt,
                &mut self.unknown_byte_debt,
                256 * 1024,
                Some((
                    &mut self.pending_skipped_frames,
                    &mut self.pending_skipped_bytes,
                )),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::{BufMut, BytesMut};
    use tokio_util::codec::Decoder;

    use super::Codec;
    use crate::frame::FrameType;

    /// Append a raw DERP TLV frame (type:1, len:4 BE, body) to `buf`.
    fn put_frame(buf: &mut BytesMut, typ: u8, body: &[u8]) {
        buf.put_u8(typ);
        buf.put_u32(body.len() as u32);
        buf.put_slice(body);
    }

    /// An unknown frame type is SKIPPED (Go `default: continue`), not fatal, and a following known
    /// frame in the same buffer is still decoded — the forward-compat contract.
    #[test]
    fn decode_skips_unknown_frame_type_and_decodes_the_next() {
        let mut buf = BytesMut::new();
        // A frame type this enum does not list (0x7f), with a non-empty body, followed by a real Ping.
        put_frame(&mut buf, 0x7f, &[0xaa; 12]);
        put_frame(&mut buf, FrameType::Ping as u8, &[0x01; 8]);

        let mut codec = Codec;
        let frame = codec
            .decode(&mut buf)
            .expect("decode must not error on an unknown frame type")
            .expect("the known Ping after the skipped unknown frame must decode");
        let f = frame.get();
        assert_eq!(
            f.header.typ,
            FrameType::Ping,
            "skipped unknown, returned the Ping"
        );
        assert_eq!(f.raw_body, &[0x01; 8], "the Ping body is intact");
        // The unknown frame and the Ping were both consumed.
        assert!(buf.is_empty(), "both frames consumed from the buffer");
    }

    /// A trailing unknown frame (nothing after it) is skipped and yields `None` (need more data),
    /// not an error — a clean idle state, exactly as Go treats an unknown trailing frame.
    #[test]
    fn decode_trailing_unknown_frame_is_skipped_to_none() {
        let mut buf = BytesMut::new();
        put_frame(&mut buf, 0x7e, &[0xbb; 4]);

        let mut codec = Codec;
        let out = codec
            .decode(&mut buf)
            .expect("a lone unknown frame must be skipped, not error");
        assert!(
            out.is_none(),
            "no known frame follows, so decode yields None"
        );
        assert!(buf.is_empty(), "the unknown frame was consumed");
    }

    /// A bad length (beyond `MAX_PACKET_SIZE`) is still a hard error even for an unknown type — a
    /// bogus length beyond the receive ceiling (Go `recvTimeout`'s `1<<20`) must never drive an
    /// oversized skip — it is a hard error even for an unknown type.
    #[test]
    fn decode_rejects_oversized_length_even_for_unknown_type() {
        let mut buf = BytesMut::new();
        buf.put_u8(0x7f); // unknown type
        buf.put_u32((crate::frame::MAX_RECV_FRAME_SIZE + 1) as u32); // length over the read ceiling
        // (no body bytes needed — the length check fires before completeness)

        let mut codec = Codec;
        let err = codec
            .decode(&mut buf)
            .expect_err("over-ceiling length must be a hard error");
        // Assert it is specifically the length rejection, not some incidental parse failure.
        let inner = err
            .into_inner()
            .and_then(|e| e.downcast::<crate::frame::Error>().ok());
        assert!(
            matches!(
                inner.as_deref(),
                Some(crate::frame::Error::InvalidPacketLength(_))
            ),
            "must reject via the length bound, got {inner:?}"
        );
    }

    /// An unknown frame between `MAX_PACKET_SIZE` and the `MAX_RECV_FRAME_SIZE` read ceiling is
    /// SKIPPED (Go reads up to `1<<20` and skips unknown types), not errored — the parity fix. Here
    /// the (large) body is fully present, so the skip lands and the following Ping decodes.
    #[test]
    fn decode_skips_large_unknown_frame_within_recv_ceiling() {
        let big = crate::frame::MAX_PACKET_SIZE + 1024; // > MAX_PACKET_SIZE, < MAX_RECV_FRAME_SIZE
        let mut buf = BytesMut::new();
        put_frame(&mut buf, 0x7f, &vec![0u8; big]);
        put_frame(&mut buf, FrameType::Ping as u8, &[0x02; 8]);

        let mut codec = Codec;
        let frame = codec
            .decode(&mut buf)
            .expect("a large unknown frame within the read ceiling must skip, not error")
            .expect("the Ping after the skipped large unknown frame must decode");
        assert_eq!(frame.get().header.typ, FrameType::Ping);
        assert!(buf.is_empty(), "both frames consumed");
    }

    /// A KNOWN frame whose body exceeds `MAX_PACKET_SIZE` (but is within the read ceiling) is still
    /// rejected — the wider read ceiling only ever permits SKIPPING a large unknown frame, never
    /// ACCEPTING an over-`MAX_PACKET_SIZE` known one (`Header::new` re-applies the tighter bound).
    #[test]
    fn decode_rejects_known_frame_over_max_packet_size() {
        let over = crate::frame::MAX_PACKET_SIZE + 1;
        let mut buf = BytesMut::new();
        buf.put_u8(FrameType::SendPacket as u8);
        buf.put_u32(over as u32);
        // Provide the full body so the completeness check passes and the bound is what fires.
        buf.put_slice(&vec![0u8; over]);

        let mut codec = Codec;
        assert!(
            codec.decode(&mut buf).is_err(),
            "a known frame over MAX_PACKET_SIZE must be rejected, not accepted via the read ceiling"
        );
    }

    /// An incomplete unknown-frame body (header declares N, fewer than N bytes present) yields
    /// `Ok(None)` (need more data) and does NOT consume/skip — a partial unknown frame must wait,
    /// not be discarded with a wrong length.
    #[test]
    fn decode_incomplete_unknown_frame_body_yields_none_without_consuming() {
        let mut buf = BytesMut::new();
        buf.put_u8(0x7f); // unknown type
        buf.put_u32(16); // claims a 16-byte body
        buf.put_slice(&[0xaa; 4]); // only 4 present

        let mut codec = Codec;
        assert!(
            codec
                .decode(&mut buf)
                .expect("a partial unknown frame must not error")
                .is_none(),
            "an incomplete unknown frame yields None (need more data)"
        );
        assert_eq!(
            buf.len(),
            9,
            "the partial unknown frame is retained, not skipped"
        );
    }

    #[test]
    fn codec_rejects_known_oversized_frame_on_5byte_header() {
        let mut buf = BytesMut::new();
        buf.put_u8(FrameType::RecvPacket as u8);
        buf.put_u32(100_000);
        // Only the 5-byte header is buffered: must reject immediately rather than returning None.
        let mut codec = Codec;
        assert!(codec.decode(&mut buf).is_err());

        // Unknown frame up to MAX_RECV_FRAME_SIZE still buffers & skips on the client Codec.
        let mut unknown = BytesMut::new();
        put_frame(&mut unknown, 0x7f, &vec![0u8; 100_000]);
        put_frame(&mut unknown, FrameType::Ping as u8, &[0x03; 8]);
        let next = codec.decode(&mut unknown).unwrap().unwrap();
        assert_eq!(next.get().header.typ, FrameType::Ping);
    }

    #[test]
    fn server_codec_enforces_pre_auth_and_established_bounds_on_5byte_header() {
        use super::ServerCodec;

        // Pre-auth rejects non-ClientInfo (known or unknown) immediately on 5 bytes.
        let mut buf = BytesMut::new();
        buf.put_u8(FrameType::SendPacket as u8);
        buf.put_u32(64);
        let mut sc = ServerCodec::pre_auth(4152);
        assert!(sc.decode(&mut buf).is_err());

        let mut unknown_pre = BytesMut::new();
        unknown_pre.put_u8(0x7f);
        unknown_pre.put_u32(64);
        assert!(sc.decode(&mut unknown_pre).is_err());

        // Pre-auth rejects ClientInfo declaring > 4152 bytes immediately on 5 bytes.
        let mut oversized_ci = BytesMut::new();
        oversized_ci.put_u8(FrameType::ClientInfo as u8);
        oversized_ci.put_u32(5000);
        assert!(sc.decode(&mut oversized_ci).is_err());

        // Established mode rejects unknown frames > MAX_PACKET_SIZE immediately on 5 bytes,
        // while still skipping small unknown frames <= MAX_PACKET_SIZE.
        sc.enter_established();
        let mut big_unknown = BytesMut::new();
        big_unknown.put_u8(0x7f);
        big_unknown.put_u32(100_000);
        assert!(sc.decode(&mut big_unknown).is_err());

        let mut small_unknown = BytesMut::new();
        put_frame(&mut small_unknown, 0x7f, &[0x11; 8]);
        put_frame(&mut small_unknown, FrameType::Ping as u8, &[0x22; 8]);
        let next = sc.decode(&mut small_unknown).unwrap().unwrap();
        assert_eq!(next.get().header.typ, FrameType::Ping);
    }

    #[test]
    fn post_7f7a06a_codec_rejects_excessive_consecutive_unknown_frames() {
        use tokio_util::codec::Decoder as _;

        let mut buf = BytesMut::new();
        for _ in 0..17 {
            put_frame(&mut buf, 0x7f, &[0x11; 4]);
        }
        put_frame(&mut buf, FrameType::Ping as u8, &[0x22; 8]);
        let mut sc = super::ServerCodec::pre_auth(4152);
        sc.enter_established();
        assert!(sc.decode(&mut buf).is_err());
    }

    #[test]
    fn post_35f8b10_codec_tracks_consecutive_unknown_across_decode_calls() {
        use tokio_util::codec::Decoder as _;

        // Client Codec rejects on the 17th unknown frame even when each frame arrives separately.
        let mut c = Codec;
        for i in 0..17 {
            let mut one = BytesMut::new();
            put_frame(&mut one, 0x7f, &[0x11; 4]);
            let res = c.decode(&mut one);
            if i < 16 {
                assert!(res.expect("<= 16 unknown allowed").is_none());
            } else {
                assert!(res.is_err(), "17th consecutive unknown must fail");
            }
        }

        // An intervening known frame resets the counter for ServerCodec.
        let mut sc = super::ServerCodec::pre_auth(4152);
        sc.enter_established();
        for _ in 0..16 {
            let mut one = BytesMut::new();
            put_frame(&mut one, 0x7f, &[0x11; 4]);
            assert!(sc.decode(&mut one).unwrap().is_none());
        }
        let mut known = BytesMut::new();
        put_frame(&mut known, FrameType::Ping as u8, &[0x22; 8]);
        assert!(sc.decode(&mut known).unwrap().is_some());
        for _ in 0..16 {
            let mut one = BytesMut::new();
            put_frame(&mut one, 0x7f, &[0x11; 4]);
            assert!(sc.decode(&mut one).unwrap().is_none());
        }
        let mut seventeenth = BytesMut::new();
        put_frame(&mut seventeenth, 0x7f, &[0x11; 4]);
        assert!(sc.decode(&mut seventeenth).is_err());
    }

    #[test]
    fn post_44e71b3_interleaved_unknown_frames_exceed_session_debt() {
        use tokio_util::codec::Decoder as _;

        let mut sc = super::ServerCodec::pre_auth(4152);
        sc.enter_established();
        let mut rejected = false;
        for _ in 0..8 {
            let mut batch = BytesMut::new();
            for _ in 0..16 {
                put_frame(&mut batch, 0x7f, &[0xaa; 4]);
            }
            put_frame(&mut batch, FrameType::Ping as u8, &[0x22; 8]);
            if sc.decode(&mut batch).is_err() {
                rejected = true;
                break;
            }
            let (frames, bytes) = sc.take_skipped_unknown();
            assert_eq!(frames, 16);
            assert_eq!(bytes, 16 * 9);
        }
        assert!(
            rejected,
            "interleaved unknown frames must exceed session debt"
        );
    }

    #[test]
    fn server_codec_compacts_small_frame_from_64kib_buffer() {
        use tokio_util::codec::Decoder as _;

        let mut sc = super::ServerCodec::pre_auth(4152);
        sc.enter_established();

        // 1. Oversized (> 16 KiB) FramedRead buffer carrying a small (< 2048 B) SendPacket:
        //    must copy into a compact allocation so queued packets cannot pin 64 KiB slabs.
        let mut big_buf = BytesMut::with_capacity(64 * 1024);
        let big_start = big_buf.as_ptr() as usize;
        let big_end = big_start + big_buf.capacity();
        put_frame(&mut big_buf, FrameType::SendPacket as u8, &[0x5a; 64]);

        let small_frame = sc
            .decode(&mut big_buf)
            .expect("decode ok")
            .expect("small SendPacket");
        let small_ptr = small_frame.raw_body.as_ptr() as usize;
        assert_eq!(small_frame.raw_body.as_ref(), &[0x5a; 64]);
        assert!(
            !(big_start..big_end).contains(&small_ptr),
            "64 B frame decoded from 64 KiB BytesMut must not pin the 64 KiB backing slab"
        );

        // 2. Normal 8 KiB FramedRead buffer carrying a 1400 B MTU SendPacket:
        //    must stay zero-copy inside the original slab.
        let mut normal_buf = BytesMut::with_capacity(8 * 1024);
        let norm_start = normal_buf.as_ptr() as usize;
        let norm_end = norm_start + normal_buf.capacity();
        put_frame(&mut normal_buf, FrameType::SendPacket as u8, &[0x3c; 1400]);

        let mtu_frame = sc
            .decode(&mut normal_buf)
            .expect("decode ok")
            .expect("mtu SendPacket");
        let mtu_ptr = mtu_frame.raw_body.as_ptr() as usize;
        assert!(
            (norm_start..norm_end).contains(&mtu_ptr),
            "1400 B MTU frame in 8 KiB buffer must remain zero-copy"
        );
    }

    #[test]
    fn server_codec_compacts_1b_send_packet_even_in_8kib_buffer() {
        use tokio_util::codec::Decoder as _;

        let mut sc = super::ServerCodec::pre_auth(4152);
        sc.enter_established();

        let mut buf_8k = BytesMut::with_capacity(8 * 1024);
        let slab_start = buf_8k.as_ptr() as usize;
        let slab_end = slab_start + buf_8k.capacity();
        // 32 B destination key + 1 B payload = 33 B SendPacket body inside an 8 KiB slab.
        put_frame(&mut buf_8k, FrameType::SendPacket as u8, &[0x7b; 33]);

        let tiny_frame = sc
            .decode(&mut buf_8k)
            .expect("decode ok")
            .expect("1 B SendPacket");
        let tiny_ptr = tiny_frame.raw_body.as_ptr() as usize;
        assert_eq!(tiny_frame.raw_body.as_ref(), &[0x7b; 33]);
        assert!(
            !(slab_start..slab_end).contains(&tiny_ptr),
            "33 B SendPacket in 8 KiB/16 KiB slab must copy so slow queues cannot pin 8-16 KiB slabs"
        );
    }
}
