use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::frame::{Body, Error, Header, RawHeader};

/// A raw DERP frame.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RawFrame<'a> {
    /// This frame's header.
    pub header: Header,

    /// This frame's raw body bytes.
    ///
    /// If the frame was parsed with [`RawFrame::parse`], this field contains both the frame
    /// body and additional subsequent data.
    pub raw_body: &'a [u8],
}

impl<'a> RawFrame<'a> {
    /// Parse a frame from the specified byte slice.
    ///
    /// # Returns
    ///
    /// A [`RawFrame`] and the rest of the bytes (that were not consumed) as a tuple, if
    /// there was no error.
    ///
    /// A successfully parsed frame always has a [`RawFrame::raw_body`] with a length
    /// exactly equal to its [`Header::len`].
    pub fn parse(b: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (raw_header, rest) = RawHeader::ref_from_prefix(b)?;
        let header: Header = raw_header.try_into()?;

        let (this_frame, rest) = rest
            .split_at_checked(header.len() as _)
            .ok_or(Error::IncompleteFrame)?;

        Ok((
            RawFrame {
                header,
                raw_body: this_frame,
            },
            rest,
        ))
    }

    /// Attempt to interpret the frame body as a `T`.
    ///
    /// Consults `T`'s [`Body`] implementation to check the expected frame type against the
    /// header.
    ///
    /// # Returns
    ///
    /// If the frame type matches, the body type `T` with a trailing byte slice carrying an
    /// additional payload. This additional payload contains the data payload in
    /// [`SendPacket`][crate::frame::SendPacket], for instance.
    pub fn as_type<T>(&self) -> Option<(&'a T, &'a [u8])>
    where
        T: Body + FromBytes + Immutable + KnownLayout,
    {
        if self.header.typ != T::FRAME_TYPE {
            return None;
        }

        T::ref_from_prefix(self.raw_body).ok()
    }

    /// Construct a new [`RawFrame`] from a [`Body`] and a specified additional
    /// `payload_len`.
    ///
    /// NB: this constructs a [`RawFrame`] that does _not_ contain the full payload
    /// in the `raw_body`. This is to accommodate outgoing messages which can't put the
    /// additional payload in the same buffer as the primary payload. See the
    /// [`Codec`][struct@crate::frame::Codec] source for a usage example.
    pub fn from_body<T>(t: &'a T, payload_len: usize) -> Result<Self, Error>
    where
        T: Body + IntoBytes + Immutable,
    {
        let bytes = t.as_bytes();
        let total_len = bytes
            .len()
            .checked_add(payload_len)
            .ok_or(Error::InvalidPacketLength(usize::MAX))?;
        let total_len =
            u32::try_from(total_len).map_err(|_| Error::InvalidPacketLength(total_len))?;

        Ok(Self {
            header: Header::new(T::FRAME_TYPE, total_len)?,
            raw_body: bytes,
        })
    }
}

/// An owned DERP frame backed by a reference-counted [`bytes::Bytes`] buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedFrame {
    /// This frame's header.
    pub header: Header,
    /// This frame's raw body bytes.
    pub raw_body: bytes::Bytes,
}

impl OwnedFrame {
    /// Borrow this frame as a [`RawFrame`].
    pub fn get(&self) -> RawFrame<'_> {
        RawFrame {
            header: self.header,
            raw_body: &self.raw_body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Ping;

    #[test]
    fn from_body_rejects_overflowing_or_oversized_payload_len() {
        let ping = Ping { payload: [0; 8] };
        assert!(matches!(
            RawFrame::from_body(&ping, usize::MAX),
            Err(Error::InvalidPacketLength(_))
        ));
        assert!(matches!(
            RawFrame::from_body(&ping, u32::MAX as usize),
            Err(Error::InvalidPacketLength(_))
        ));
    }
}
