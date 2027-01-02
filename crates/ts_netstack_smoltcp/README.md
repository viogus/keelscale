# ts_netstack_smoltcp

Userspace netstack built as an opinionated, high-throughput wrapper around [`smoltcp`] (`#![deny(unsafe_code)]`).

- Pools transient TCP, UDP, and `WakingPipe` payload buffers across an 8-way sharded 3-tier (`320 B` / `2,048 B` / `65,536 B`) `KIND_ARC` `BytesMut` slab pool (`netcore::buf_pool`, `#[forbid(unsafe_code)]`, with `maybe_trim_idle` releasing idle slabs outside shard locks to reclaim `~4.6 MiB` on inactive routers) and eliminates per-command channel allocations via a Miri-verified lock-free `ReplyPool`.
- Supports bounded `InjectIngress` cold-port packet replay and `targeted_replay` (`aborted_tcp_reap`-safe selective ingress replay) for multi-core sharded `ts_forwarder` subnet-router and exit-node forwarding.

# Example

Compare the examples from [`netcore`] and [`netsock`]:

```rust
# #[cfg(not(feature = "std"))]
# fn main() {}
# #[cfg(feature = "std")]
extern crate ts_netstack_smoltcp as netstack;

# #[cfg(feature = "std")]
use core::time::Duration;
# #[cfg(feature = "std")]
use netstack::{netcore::smoltcp, HasChannel, CreateSocket};

# #[cfg(feature = "std")]
fn main() {
    let (mut stack, mut pipe) = netstack::piped(Default::default());
    let command_channel = stack.command_channel();

    // Run the netstack in the background to process the socket commands:
    stack.spawn_threaded(Duration::from_millis(10));

    // Bind a socket and send a packet:
    let sock = command_channel.udp_bind_blocking(([127, 0, 0, 1], 1000).into()).unwrap();
    sock.send_to_blocking(([1, 2, 3, 4], 80).into(), b"hello");

    // Receive the packet from the pipe device:
    let packet = pipe.rx.recv().unwrap();
    println!("packet: {packet:?}");

    // Sanity-check that the packet we got back is shaped correctly:
    assert_eq!(packet.len(), smoltcp::wire::IPV4_HEADER_LEN + smoltcp::wire::UDP_HEADER_LEN + b"hello".len());
    assert_eq!(packet[0] >> 4, 4); // ipv4 packet
    assert!(packet.ends_with(b"hello"));
}
```
