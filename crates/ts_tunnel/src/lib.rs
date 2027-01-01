#![doc = include_str!("../README.md")]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![allow(uncommon_codepoints)] // zerocopy 0.8.x KnownLayout macro emits 'ẕ'

mod config;
mod endpoint;
mod handshake;
mod macs;
mod messages;
mod parallel_aead;
mod replay;
#[forbid(unsafe_code)]
pub mod scheduler;
mod session;
mod time;
mod transport_aead;

pub use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};

pub use crate::{
    config::{PeerConfig, PeerId, Psk},
    endpoint::{
        Endpoint, Event, EventResult, FastRecvResult, InboundFrameKind,
        MAX_PRIORITY_MESSAGE_CONTENT_SIZE, PreparedBatchJob, PreparedRecvBucket,
        PreparedRecvSingle, PreparedSendSingle, RecvResult, SendResult, prefilter_inbound_packet,
    },
    macs::MACReceiver,
    session::{ReceiveSession, TransmitSession},
};

#[doc(hidden)]
#[cfg(feature = "ring-aead")]
pub use crate::transport_aead::{
    xchacha20poly1305_open_in_place_detached, xchacha20poly1305_seal_in_place_detached,
};
