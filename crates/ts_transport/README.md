# ts_transport

Overlay and underlay transport abstractions and Linux/FreeBSD/Darwin TUN backends for Keelscale (Cargo package `keelscale_transport`).

- Defines the [`OverlayTransport`] and [`UnderlayTransport`] traits bridging `ts_dataplane` to `smoltcp` netstack pipes, kernel TUN devices, `ts_magicsock`, and `ts_derp`.
- Implements Linux `/dev/net/tun` `IFF_VNET_HDR` TCP/UDP GSO/GRO offload and FreeBSD `/dev/tun` cloning (`TUNSIFHEAD`, `SIOCSIFNAME`, `SIOCGIFGROUP`-guarded orphan reclaim) in `tun/sys.rs` (guarded by compile-time `size_of`, `align_of`, `offset_of!`, and `_IOC` assertions), alongside Darwin `utun` support for developer testing.
