//! DERP v2 `ServerKey` / `ClientInfo` / `ServerInfo` handshake and IPv6 `/64` rate bucketing.

use crypto_box::{
    SalsaBox,
    aead::{Aead, AeadCore, OsRng},
};
use ts_derp::frame::{
    ClientInfo, ClientInfoPayload, Magic, PROTOCOL_VERSION, ServerInfo, ServerInfoPayload,
    ServerKey,
};

use super::*;

pub(super) async fn perform_derp_handshake<R, W>(
    fr: &mut FramedRead<R, ServerCodec>,
    fw: &mut FramedWrite<W, Codec>,
    state: &DerpServerState,
    peer_ip: IpAddr,
) -> Result<(NodePublicKey, bool), (crate::derper::metrics::DerpHandshakeResult, DerperError)>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use crate::derper::{
        metrics::DerpHandshakeResult,
        verify::{PrecheckOutcome, VerifyOutcome},
    };
    let err_proto = |msg: String| (DerpHandshakeResult::Error, DerperError::Protocol(msg));

    let server_key = ServerKey {
        magic: Magic::MAGIC,
        key: state.keypair.public,
    };
    let sk_raw = RawFrame::from_body(&server_key, 0)
        .map_err(|e| err_proto(format!("build ServerKey frame: {e}")))?;
    fw.send((sk_raw, &[][..])).await.map_err(|source| {
        (
            DerpHandshakeResult::Error,
            DerperError::Io {
                context: "send ServerKey",
                source,
            },
        )
    })?;

    let first_frame = fr
        .next()
        .await
        .ok_or_else(|| err_proto("EOF before ClientInfo".into()))?
        .map_err(|source| {
            (
                DerpHandshakeResult::Error,
                DerperError::Io {
                    context: "read ClientInfo",
                    source,
                },
            )
        })?;
    let raw_ci = first_frame.get();
    let (ci, ciphertext) = raw_ci
        .as_type::<ClientInfo>()
        .ok_or_else(|| err_proto("expected ClientInfo frame".into()))?;
    if ci.key.to_bytes() == [0u8; 32] {
        return Err(err_proto("rejecting all-zero client node key".into()));
    }
    if ciphertext.len() > MAX_CLIENT_INFO_CIPHERTEXT {
        return Err(err_proto(format!(
            "ClientInfo ciphertext exceeds {MAX_CLIENT_INFO_CIPHERTEXT} bytes"
        )));
    }
    if !state.verifier.check_static(&ci.key) {
        return Err((
            DerpHandshakeResult::Unauthorized,
            DerperError::Policy(format!(
                "peer {} rejected by --authorized-keys-file",
                ci.key
            )),
        ));
    }
    let source_bucket = handshake_rate_bucket(peer_ip);
    let precheck_charged = match state
        .verifier
        .precheck_before_crypto_outcome(&ci.key, source_bucket)
    {
        PrecheckOutcome::Admitted { charged_miss } => charged_miss,
        PrecheckOutcome::Denied => {
            return Err((
                DerpHandshakeResult::Unauthorized,
                DerperError::Policy(format!(
                    "peer {} rejected prior to handshake crypto",
                    ci.key
                )),
            ));
        }
        PrecheckOutcome::RateLimited => {
            return Err((
                DerpHandshakeResult::RateLimited,
                DerperError::Policy(format!(
                    "peer {} throttled prior to handshake crypto",
                    ci.key
                )),
            ));
        }
    };
    if !ts_keys::is_contributory_x25519_public(&ci.key.to_bytes())
        || ci.key.to_bytes() == state.keypair.public.to_bytes()
        || ts_keys::is_same_x25519_shared_secret_as_self(
            &state.keypair.private.to_bytes(),
            &ci.key.to_bytes(),
        )
    {
        return Err(err_proto(
            "rejecting non-canonical, low-order, or self-equivalent Curve25519 client node key"
                .into(),
        ));
    }

    let cbox = SalsaBox::new(&(&ci.key).into(), &(&state.keypair.private).into());
    let plaintext = cbox
        .decrypt(&ci.nonce.into(), ciphertext)
        .map_err(|e| err_proto(format!("decrypt ClientInfo: {e}")))?;
    let info: ClientInfoPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| err_proto(format!("decode ClientInfo JSON: {e}")))?;

    if info.version != PROTOCOL_VERSION as i32 {
        return Err(err_proto(format!(
            "unsupported client DERP protocol version {}",
            info.version
        )));
    }
    if info.mesh_key.as_deref().is_some_and(|k| !k.is_empty()) {
        return Err(err_proto(
            "mesh connections are disabled on this DERP server".into(),
        ));
    }

    let post_bucket = (!precheck_charged).then_some(source_bucket);
    match state
        .verifier
        .verify_peer_with_ip(ci.key, post_bucket, false, false)
        .await
    {
        VerifyOutcome::Admitted => {}
        VerifyOutcome::Denied => {
            return Err((
                DerpHandshakeResult::Unauthorized,
                DerperError::Policy(format!("peer {} rejected by --verify-socket", ci.key)),
            ));
        }
        VerifyOutcome::RateLimited => {
            return Err((
                DerpHandshakeResult::RateLimited,
                DerperError::Policy(format!(
                    "peer {} verify-socket lookup rate-limited",
                    ci.key
                )),
            ));
        }
        VerifyOutcome::TransientError => {
            return Err((
                DerpHandshakeResult::Error,
                DerperError::Policy(format!("peer {} verify-socket transient error", ci.key)),
            ));
        }
    }

    let server_info_payload = serde_json::to_vec(&ServerInfoPayload {
        version: PROTOCOL_VERSION as i32,
        token_bucket_bytes_per_second: None,
        token_bucket_bytes_burst: None,
    })
    .map_err(|e| err_proto(format!("encode ServerInfo JSON: {e}")))?;
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let encrypted_si = cbox
        .encrypt(&nonce, &server_info_payload[..])
        .map_err(|e| err_proto(format!("encrypt ServerInfo: {e}")))?;
    let si_header = ServerInfo {
        nonce: nonce.into(),
    };
    let si_raw = RawFrame::from_body(&si_header, encrypted_si.len())
        .map_err(|e| err_proto(format!("build ServerInfo frame: {e}")))?;
    fw.send((si_raw, &encrypted_si[..])).await.map_err(|source| {
        (
            DerpHandshakeResult::Error,
            DerperError::Io {
                context: "send ServerInfo",
                source,
            },
        )
    })?;

    Ok((ci.key, info.can_ack_pings))
}

/// Canonicalize `ip` and group non-loopback IPv6 addresses by `/64` subnet so an attacker holding
/// a single `/64` allocation cannot rotate host bits to bypass [`MAX_HANDSHAKES_PER_IP`].
pub(crate) fn handshake_rate_bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) if v6.is_loopback() => IpAddr::V6(v6),
        IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(
            u128::from(v6) & !0xffff_ffff_ffff_ffff,
        )),
    }
}
