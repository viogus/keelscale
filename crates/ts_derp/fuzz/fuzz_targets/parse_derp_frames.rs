//! DERP wire frame decoder (`RawFrame`, streaming `frame::Codec` with arbitrary chunking,
//! typed frame bodies, `ServerInfoPayload` clamping, and `ServerConnInfo::default_from_url`).
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use tokio_util::codec::Decoder;
use ts_derp::{
    ServerConnInfo,
    frame::{
        ClientInfo, ClosePeer, Codec, ForwardPacket, Health, MAX_PACKET_SIZE, NotePreferred,
        PeerGone, PeerGoneReason, PeerPresent, Ping, Pong, RawFrame, RecvPacket, Restarting,
        SendPacket, ServerInfo, ServerInfoPayload, ServerKey, WatchConns,
    },
};
#[allow(deprecated)]
use ts_derp::frame::KeepAlive;

fn inspect_frame_bodies(frame: &RawFrame<'_>) {
    let _ = frame.as_type::<ServerKey>();
    if let Some((_si, json_bytes)) = frame.as_type::<ServerInfo>()
        && let Ok(payload) = serde_json::from_slice::<ServerInfoPayload>(json_bytes)
    {
        let _ = payload.version();
        let _ = payload.token_bucket_bytes_per_second();
        let _ = payload.token_bucket_bytes_burst();
    }
    let _ = frame.as_type::<ClientInfo>();
    let _ = frame.as_type::<SendPacket>();
    let _ = frame.as_type::<ForwardPacket>();
    let _ = frame.as_type::<RecvPacket>();
    #[allow(deprecated)]
    let _ = frame.as_type::<KeepAlive>();
    let _ = frame.as_type::<NotePreferred>();
    if let Some((pg, _)) = frame.as_type::<PeerGone>() {
        let reason = PeerGoneReason::from(pg.raw_reason);
        assert_eq!(reason.as_byte(), pg.raw_reason);
    }
    let _ = frame.as_type::<PeerPresent>();
    let _ = frame.as_type::<WatchConns>();
    let _ = frame.as_type::<ClosePeer>();
    let _ = frame.as_type::<Ping>();
    let _ = frame.as_type::<Pong>();
    let _ = frame.as_type::<Health>();
    let _ = frame.as_type::<Restarting>();
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    for _ in 0..32 {
        let Ok((frame, next)) = RawFrame::parse(rest) else {
            break;
        };
        inspect_frame_bodies(&frame);
        rest = next;
    }

    // Exercise streaming decode + unknown frame skipping across an arbitrary split point.
    if data.len() <= 256 * 1024 {
        let split = data
            .first()
            .map(|b| usize::from(*b) % (data.len() + 1))
            .unwrap_or(0);
        let (head, tail) = data.split_at(split);
        let mut buf = BytesMut::from(head);
        let mut codec = Codec;
        for chunk in [None, Some(tail)] {
            if let Some(bytes) = chunk {
                buf.extend_from_slice(bytes);
            }
            for _ in 0..64 {
                match codec.decode(&mut buf) {
                    Ok(Some(owned)) => {
                        assert!(owned.get().raw_body.len() <= MAX_PACKET_SIZE);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }

    if let Ok(s) = core::str::from_utf8(data)
        && let Ok(url) = url::Url::parse(s)
    {
        let _ = ServerConnInfo::default_from_url(&url);
    }
});
