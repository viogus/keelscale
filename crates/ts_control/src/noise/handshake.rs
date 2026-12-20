use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::BytesMut;
use noise_protocol::{HandshakeState, HandshakeStateBuilder, patterns::noise_ik};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::codec::Framed;
use ts_keys::{MachinePrivateKey, MachinePublicKey};
use ts_packet::hexdump::{AsHexExt, Case};
use zerocopy::{IntoBytes, TryFromBytes};
use zeroize::Zeroizing;

use super::{
    Blake2s, ChaCha20Poly1305BigEndian, Error, Sensitive, X25519,
    codec::BiCodec,
    framed_io::FramedIo,
    messages::{Header, Initiation, MessageType, RESPONSE_PAYLOAD_LEN},
};

type Cipher = ChaCha20Poly1305BigEndian;
type Codec = BiCodec<Cipher, Cipher>;
type NoiseFramed<T> = Framed<T, Codec>;
/// Bidirectional encrypted TS2021 control transport wrapping an upgraded TCP/TLS stream.
pub type WrappedIo<T> = FramedIo<NoiseFramed<T>, BytesMut>;

/// Wire byte length of a client [`Initiation`] frame (`2B cap_ver + 3B Header + 96B Noise msg1`).
pub const INITIATION_WIRE_LEN: usize = 2 + size_of::<Header>() + Initiation::PAYLOAD_LEN;

/// Wire byte length of a server handshake response frame (`3B Header + 48B Noise msg2`).
pub const RESPONSE_WIRE_LEN: usize = size_of::<Header>() + RESPONSE_PAYLOAD_LEN;

/// Completed server-side (`Noise_IK` responder) control handshake ready to wrap an upgraded I/O
/// stream into an encrypted TS2021 record transport.
pub struct AcceptedHandshake {
    /// Authenticated client `MachinePublicKey` extracted from `Noise_IK` message 1.
    pub client_machine_key: MachinePublicKey,
    /// Client capability version declared in the 2-byte initiation prefix (and bound into the
    /// cryptographic Noise prologue `"Tailscale Control Protocol v<ver>"`).
    pub capability_version: u16,
    codec: Codec,
}

impl AcceptedHandshake {
    /// Wrap an upgraded TCP/TLS byte stream (after the 51-byte handshake response has been written)
    /// into a bidirectional TS2021 encrypted `AsyncRead + AsyncWrite` stream ready for HTTP/2.
    pub fn into_transport<T>(self, conn: T) -> WrappedIo<T>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite,
    {
        FramedIo::new(Framed::new(conn, self.codec))
    }
}

/// Noise handshake state.
pub struct Handshake {
    state: HandshakeState<X25519, Cipher, Blake2s>,
}

impl Handshake {
    /// Server-side responder for a base64-encoded `X-Tailscale-Handshake` HTTP upgrade header.
    pub fn accept_base64(
        control_private_key: &MachinePrivateKey,
        init_b64: &str,
    ) -> Result<(AcceptedHandshake, [u8; RESPONSE_WIRE_LEN]), Error> {
        let trimmed = init_b64.trim();
        // 101 raw bytes encode to 136 base64 chars; bound decode allocation strictly before decoding.
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(Error::BadFormat);
        }
        let raw = STANDARD.decode(trimmed).map_err(|_| Error::BadFormat)?;
        Self::accept_raw(control_private_key, &raw)
    }

    /// Server-side responder for a raw 101-byte TS2021 [`Initiation`] message.
    ///
    /// Verifies the framing header (`typ == Initiation`, `len == 96`), binds the client's declared
    /// capability version into the `"Tailscale Control Protocol v<ver>"` prologue, authenticates
    /// and extracts the client's [`MachinePublicKey`] (rejecting all-zero / low-order keys), and
    /// produces the 51-byte [`MessageType::Response`] frame to send back on the upgraded stream.
    pub fn accept_raw(
        control_private_key: &MachinePrivateKey,
        init_bytes: &[u8],
    ) -> Result<(AcceptedHandshake, [u8; RESPONSE_WIRE_LEN]), Error> {
        if init_bytes.len() != INITIATION_WIRE_LEN {
            return Err(Error::BadFormat);
        }
        let capability_version = u16::from_be_bytes([init_bytes[0], init_bytes[1]]);
        if capability_version == 0 {
            return Err(Error::BadFormat);
        }
        let hdr = Header::try_ref_from_bytes(&init_bytes[2..5])?;
        if hdr.typ != MessageType::Initiation
            || usize::from(hdr.len.get()) != Initiation::PAYLOAD_LEN
        {
            return Err(Error::BadFormat);
        }

        let prologue = format!("Tailscale Control Protocol v{capability_version}");
        let key = Sensitive::from(Zeroizing::from(control_private_key.to_bytes()));

        let mut builder = HandshakeStateBuilder::<X25519>::new();
        builder.set_pattern(noise_ik());
        builder.set_is_initiator(false);
        builder.set_prologue(prologue.as_bytes());
        builder.set_s(key);

        let mut state: HandshakeState<X25519, Cipher, Blake2s> = builder.build_handshake_state();
        let client_payload = state.read_message_vec(&init_bytes[5..])?;
        if !client_payload.is_empty() {
            return Err(Error::HandshakeFailed);
        }
        let rs_bytes: [u8; 32] = state.get_rs().ok_or(Error::HandshakeFailed)?;
        if !ts_keys::is_contributory_x25519_public(&rs_bytes) {
            return Err(Error::HandshakeFailed);
        }
        let client_machine_key = MachinePublicKey::from(rs_bytes);

        let mut resp_wire = [0u8; RESPONSE_WIRE_LEN];
        let resp_hdr = Header {
            typ: MessageType::Response,
            len: (RESPONSE_PAYLOAD_LEN as u16).into(),
        };
        resp_wire[..3].copy_from_slice(resp_hdr.as_bytes());
        state.write_message(&[], &mut resp_wire[3..])?;
        if !state.completed() {
            return Err(Error::HandshakeFailed);
        }

        // Noise `Split()` yields `(c1: initiator -> responder, c2: responder -> initiator)`.
        // `noise_protocol::HandshakeState::get_ciphers` returns `(c1, c2)` in raw `Split()` order
        // regardless of role, so for the responder `c1` is `rx` and `c2` is `tx`.
        let (c1_init_to_resp, c2_resp_to_init) = state.get_ciphers();
        let accepted = AcceptedHandshake {
            client_machine_key,
            capability_version,
            codec: BiCodec {
                tx: c2_resp_to_init.into(),
                rx: c1_init_to_resp.into(),
            },
        };
        Ok((accepted, resp_wire))
    }

    /// Create a new handshake with the given `prologue` and using the specified keys.
    ///
    /// `capability_version` is used to indicate our capabilities to the control server.
    ///
    /// The second returned value is a base64-encoded payload that should be transmitted
    /// to the control server in order to start the handshake.
    pub fn initialize(
        prologue: &str,
        node_machine_private_key: &MachinePrivateKey,
        control_public_key: &MachinePublicKey,
        capability_version: ts_capability::CapabilityVersion,
    ) -> Result<(Self, String), Error> {
        let key = Sensitive::from(Zeroizing::from(node_machine_private_key.to_bytes()));

        let mut builder = HandshakeStateBuilder::new();
        builder.set_pattern(noise_ik());
        builder.set_is_initiator(true);
        builder.set_rs(control_public_key.to_bytes());
        builder.set_prologue(prologue.as_bytes());
        builder.set_s(key);

        let mut state = builder.build_handshake_state();

        let overhead = state.get_next_message_overhead();
        let mut ciphertext = [0u8; Initiation::PAYLOAD_LEN];
        state.write_message(&[], &mut ciphertext)?;
        let init_msg = Initiation::new(capability_version.into(), overhead as u16, ciphertext);

        Ok((Self { state }, STANDARD.encode(init_msg.as_bytes())))
    }

    /// Complete the handshake by reading the control server's response.
    pub async fn complete<T: AsyncRead + Unpin>(
        &mut self,
        mut conn: T,
    ) -> Result<WrappedIo<T>, Error> {
        let mut hdr_bytes = [0u8; 3];
        conn.read_exact(&mut hdr_bytes[..]).await?;

        let hdr = Header::try_ref_from_bytes(&hdr_bytes)?;

        // Validate the header BEFORE allocating on its length. `hdr.len` is an attacker-controlled
        // `u16` straight off the wire; a malicious/buggy control server could otherwise force a
        // 64 KiB zeroed allocation per handshake attempt. Go reads the response into a fixed
        // 51-byte `responseMessage` and rejects a wrong type/length before trusting it; match that —
        // the Noise IK response (message 2) body is exactly `RESPONSE_PAYLOAD_LEN` (48) bytes, so
        // anything else is malformed. The record layer already caps its reads (codec.rs); this
        // brings the handshake read to the same fail-closed discipline.
        if hdr.typ != MessageType::Response {
            return Err(Error::BadFormat);
        }
        if hdr.len.get() as usize != RESPONSE_PAYLOAD_LEN {
            return Err(Error::BadFormat);
        }

        let mut packet = BytesMut::zeroed(hdr.len.get() as _);
        conn.read_exact(&mut packet).await?;

        tracing::trace!(
            ?hdr,
            "response body from control:\n{}",
            packet
                .iter()
                .hexdump(Case::Lower)
                .flatten()
                .collect::<String>()
        );

        let data = self.state.read_message_vec(&packet)?;
        if !data.is_empty() || !self.state.completed() {
            return Err(Error::HandshakeFailed);
        }

        let (tx, rx) = self.state.get_ciphers();

        Ok(FramedIo::new(Framed::new(
            conn,
            BiCodec {
                tx: tx.into(),
                rx: rx.into(),
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::MachinePrivateKey;

    use super::*;

    fn test_handshake() -> Handshake {
        let node_sk = MachinePrivateKey::random();
        let control_sk = MachinePrivateKey::random();
        let (hs, _init) = Handshake::initialize(
            "Tailscale Control Protocol v1",
            &node_sk,
            &control_sk.public_key(),
            ts_capability::CapabilityVersion::CURRENT,
        )
        .expect("valid random keypair");
        hs
    }

    #[test]
    fn low_order_control_public_key_fails_closed_without_panic() {
        let node_sk = MachinePrivateKey::random();
        for hex in [
            "mkey:0000000000000000000000000000000000000000000000000000000000000000",
            "mkey:0100000000000000000000000000000000000000000000000000000000000000",
        ] {
            let bad_pk: MachinePublicKey = hex.parse().unwrap();
            let res = Handshake::initialize(
                "Tailscale Control Protocol v1",
                &node_sk,
                &bad_pk,
                ts_capability::CapabilityVersion::CURRENT,
            );
            assert!(
                matches!(res, Err(Error::HandshakeFailed)),
                "expected Err(HandshakeFailed) for {hex}, got {}",
                if res.is_ok() { "Ok" } else { "other Err" }
            );
        }
    }

    /// A handshake response whose `Header::len` is oversized (here 0xFFFF) must be rejected as
    /// `BadFormat` WITHOUT allocating on the attacker-controlled length. The header is validated
    /// (type == Response, len == RESPONSE_PAYLOAD_LEN) before the `BytesMut::zeroed` read, so a
    /// malicious/buggy control server can't make the client allocate ~64 KiB per handshake attempt.
    #[tokio::test]
    async fn oversized_response_len_is_rejected_before_alloc() {
        let mut hs = test_handshake();
        // 3-byte header: type=Response(0x2), len=0xFFFF (big-endian). No body follows — if the code
        // tried to read `len` bytes it would block/EOF; rejecting on the header means it never does.
        let header = [MessageType::Response as u8, 0xFF, 0xFF];
        match hs.complete(&header[..]).await {
            Err(Error::BadFormat) => {}
            Err(e) => panic!("expected BadFormat, got {e:?}"),
            Ok(_) => panic!("an oversized response length must be rejected"),
        }
    }

    /// A response with the correct length but the WRONG type (here Record) is rejected as
    /// `BadFormat`, before any body read.
    #[tokio::test]
    async fn wrong_response_type_is_rejected() {
        let mut hs = test_handshake();
        let header = [
            MessageType::Record as u8,
            0x00,
            RESPONSE_PAYLOAD_LEN as u8, // a plausible length, but the type is wrong
        ];
        match hs.complete(&header[..]).await {
            Err(Error::BadFormat) => {}
            Err(e) => panic!("expected BadFormat, got {e:?}"),
            Ok(_) => panic!("a non-Response handshake reply must be rejected"),
        }
    }

    #[tokio::test]
    async fn initiator_and_responder_handshake_and_exchange_encrypted_records() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let node_sk = MachinePrivateKey::random();
        let control_sk = MachinePrivateKey::random();
        let cap = ts_capability::CapabilityVersion::CURRENT;
        let prologue = format!("Tailscale Control Protocol v{cap}");

        let (mut client_hs, init_b64) =
            Handshake::initialize(&prologue, &node_sk, &control_sk.public_key(), cap).unwrap();
        let (accepted, resp_wire) = Handshake::accept_base64(&control_sk, &init_b64).unwrap();
        assert_eq!(accepted.client_machine_key, node_sk.public_key());
        assert_eq!(accepted.capability_version, u16::from(cap));

        // Reject wrong server key or tampered initiation.
        let wrong_sk = MachinePrivateKey::random();
        assert!(matches!(
            Handshake::accept_base64(&wrong_sk, &init_b64),
            Err(Error::HandshakeFailed)
        ));

        let (client_raw, mut server_raw) = tokio::io::duplex(16 * 1024);
        server_raw.write_all(&resp_wire).await.unwrap();
        server_raw.flush().await.unwrap();

        let mut client_io = client_hs.complete(client_raw).await.unwrap();
        let mut server_io = accepted.into_transport(server_raw);

        client_io
            .write_all(b"POST /machine/register")
            .await
            .unwrap();
        client_io.flush().await.unwrap();
        let mut req_buf = [0u8; 22];
        server_io.read_exact(&mut req_buf).await.unwrap();
        assert_eq!(&req_buf, b"POST /machine/register");

        server_io.write_all(b"HTTP/2 200 OK").await.unwrap();
        server_io.flush().await.unwrap();
        let mut resp_buf = [0u8; 13];
        client_io.read_exact(&mut resp_buf).await.unwrap();
        assert_eq!(&resp_buf, b"HTTP/2 200 OK");
    }
}
