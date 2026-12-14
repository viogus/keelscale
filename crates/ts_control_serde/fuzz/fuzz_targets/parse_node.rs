//! Control-plane `Node`, `PeerChange`, `DnsConfig`, `DohEndpoint`, `ControlDialPlan`, and
//! `C2NVIPServicesResponse` JSON parser fuzz target.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ts_control_serde::{C2NVIPServicesResponse, ControlDialPlan, DnsConfig, Node, PeerChange};

fuzz_target!(|data: &[u8]| {
    if let Ok(node) = serde_json::from_slice::<Node<'_>>(data) {
        let _ = serde_json::to_vec(&node);
    }
    let _ = serde_json::from_slice::<PeerChange<'_>>(data);
    if let Ok(dns) = serde_json::from_slice::<DnsConfig<'_>>(data) {
        let converted = ts_control::DnsConfig::from_serde(&dns);
        let _ = converted.resolvers_with_exit_node();
        let _ = converted.exit_node_filters("sub.example.com");
    }
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = ts_control::DohEndpoint::parse(s, &[]);
    }
    let _ = serde_json::from_slice::<ControlDialPlan<'_>>(data);
    if let Ok(vip) = serde_json::from_slice::<C2NVIPServicesResponse>(data) {
        let _ = serde_json::to_vec(&vip);
    }
});
