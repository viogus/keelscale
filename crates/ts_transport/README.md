# ts_transport

Overlay and underlay transport abstractions and Linux/FreeBSD/Darwin TUN backends for Keelscale (Cargo package `keelscale_transport`).

- Defines the [`OverlayTransport`] and [`UnderlayTransport`] traits bridging `ts_dataplane` to `smoltcp` netstack pipes, kernel TUN devices, `ts_magicsock`, and `ts_derp`.
- Implements Linux `/dev/net/tun` `IFF_MULTI_QUEUE` (`1..=8` parallel queues verified by `if_nametoindex` before and after each sibling `TUNSETIFF`, falling back cleanly to single-queue when unsupported) and `IFF_VNET_HDR` TCP/UDP GSO/GRO offload in `tun/sys.rs` and `tun/async_tokio.rs`, alongside FreeBSD `/dev/tun` cloning (`TUNSIFHEAD`, `SIOCSIFNAME`, `SIOCGIFGROUP`-guarded orphan reclaim, `SIOCIFDESTROY`) and Darwin `utun` developer testing (all FFI layouts guarded by compile-time `size_of`, `align_of`, `offset_of!`, and `_IOC` assertions).
- Provides per-process CSPRNG-seeded inner IP/L4 flow hashing (`select_tun_tx_queue`, parsing IPv4 options and chained IPv6 extension headers while co-locating IPv4/IPv6 fragments), per-queue `GroTable`/`LinuxTxOffload` contexts with `WarmHead` high-water deferred zeroization, and cancellation-safe `SendIterZeroizeGuard` plaintext wiping.
