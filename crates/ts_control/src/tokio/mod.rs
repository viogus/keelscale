pub use client::{
    AsyncControlClient, KeyRotationSinks, PersistAckGuard, PersistSync, PersistSyncedReceiver,
    control_url_is_loopback,
};
use connect::connect;
pub use connect::{
    CONTROL_PROTOCOL_VERSION, fetch_control_key, read_challenge_packet, upgrade_ts2021,
};
pub use logout::{LogoutError, LogoutInternalErrorKind, logout};
pub use map_stream::{CapGrantsUpdate, FilterUpdate, NetmapFrameDecoder, PeerUpdate, StateUpdate};
pub use netmap_cache::{
    NETMAP_CACHE_FILE, NODE_ATTR_CACHE_NETWORK_MAPS, NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS,
    NetmapCache, netmap_caching_enabled,
};
pub use register::AuthProbe;
use register::{register, register_probe, register_with_expiry};

mod client;
pub(crate) mod connect;
#[cfg(test)]
mod fake_control;
mod logout;
mod map_stream;
mod map_watchdog;
mod netmap_cache;
mod ping;
mod prefixed_reader;
mod register;

/// The `Ts-Lb` load-balancer header (the node public key), as every `/machine/*` RPC sets.
pub(super) fn lb_header(
    node_public_key: &ts_keys::NodePublicKey,
) -> (ts_http_util::HeaderName, ts_http_util::HeaderValue) {
    (
        ts_http_util::HeaderName::from_static("ts-lb"),
        ts_http_util::HeaderValue::from_str(&node_public_key.to_string())
            .expect("NodePublicKey formats to valid ASCII header value"),
    )
}
