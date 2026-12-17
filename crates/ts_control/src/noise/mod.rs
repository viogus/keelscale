//! TS2021 Noise_IK control transport protocol.

mod cipher;
mod codec;
mod error;
mod framed_io;
mod handshake;
mod messages;
#[forbid(unsafe_code)]
mod primitives;

pub use cipher::ChaCha20Poly1305BigEndian;
pub use codec::{BiCodec, Codec, MAX_MESSAGE_SIZE};
pub use error::Error;
pub use handshake::{
    AcceptedHandshake, Handshake, INITIATION_WIRE_LEN, RESPONSE_WIRE_LEN, WrappedIo,
};
pub use messages::{Header, Initiation, MessageType};
pub use primitives::{Blake2s, Sensitive, X25519};
