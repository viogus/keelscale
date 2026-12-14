//! Pure-Rust RTNETLINK (`parse_nlmsgs`, `parse_nlas`, rule/route/addr decoders, `NLMSG_ERROR`,
//! and `TamperFilter::ingest_packet`) wire parser fuzz target.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ts_host_net::fuzz::fuzz_netlink_wire(data);
});
