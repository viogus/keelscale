//! Disco encrypted-header, box-decryption, and plaintext message parser fuzz target.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ts_disco_protocol::{
    BindUdpRelayEndpoint, BindUdpRelayEndpointAnswer, BindUdpRelayEndpointChallenge, CallMeMaybe,
    Header, MessageType, Packet, Ping, Pong, is_disco_message,
};
use ts_keys::DiscoPrivateKey;

static RECV_KEY: LazyLock<DiscoPrivateKey> = LazyLock::new(|| DiscoPrivateKey::from([0x11u8; 32]));

macro_rules! exercise_plaintext {
    ($pkt:expr) => {{
        let pkt = $pkt;
        let _ = pkt.validate();
        let _ = pkt.ty();
        let _ = pkt.ty_raw();
        let _ = pkt.version();

        let strict_ping = pkt.as_msg::<Ping>().is_some();
        let lax_ping = pkt.ping_lax().is_some();
        if strict_ping {
            assert!(lax_ping, "strict Ping must also parse via ping_lax");
        }

        if pkt.as_msg::<Pong>().is_some() {
            assert!(
                pkt.as_msg_lax::<Pong>().is_some(),
                "exact Pong must also satisfy as_msg_lax::<Pong>"
            );
        }

        if let Some(eps) = pkt.call_me_maybe_endpoints() {
            let _ = eps.count();
        }
        let _ = pkt.as_msg::<CallMeMaybe>();
        let _ = pkt.call_me_maybe_via();
        let _ = pkt.allocate_udp_relay_endpoints_request();
        let _ = pkt.allocate_udp_relay_endpoints_response();
        let _ = pkt.as_msg::<BindUdpRelayEndpoint>();
        let _ = pkt.as_msg_lax::<BindUdpRelayEndpoint>();
        let _ = pkt.as_msg::<BindUdpRelayEndpointChallenge>();
        let _ = pkt.as_msg_lax::<BindUdpRelayEndpointChallenge>();
        let _ = pkt.as_msg::<BindUdpRelayEndpointAnswer>();
        let _ = pkt.as_msg_lax::<BindUdpRelayEndpointAnswer>();
    }};
}

fuzz_target!(|data: &[u8]| {
    let _ = is_disco_message(data);
    let _ = Header::from_bytes(data);

    if data.len() <= 2048 {
        let mut wire = data.to_vec();
        if let Ok(enc) = Packet::from_encrypted_bytes_mut(&mut wire) {
            let _ = enc.payload_bytes();
            let _ = enc.decrypt_in_place(&RECV_KEY);
        }
    }

    if let Ok(pkt) = Packet::from_bytes_unvalidated(data) {
        exercise_plaintext!(pkt);
    }

    // Construct a structurally valid Disco plaintext frame from fuzzed `[ty, version, body..]`
    // so libFuzzer explores message-level parsers immediately instead of failing outer framing.
    if data.len() >= 2 && data.len() <= 2048
        && let Ok(ty) = MessageType::try_from(data[0])
    {
        let body = &data[2..];
        let mut buf = Packet::vec_for_message(body.len());
        if let Ok(pkt) = Packet::init_raw_message_versioned(&mut buf, ty, data[1], |dst| {
            dst.copy_from_slice(body);
        }) {
            exercise_plaintext!(pkt);
        }
    }
});
