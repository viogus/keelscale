# ts_host_net

Pure-Rust host networking, policy routing, and split-DNS reconciliation for Linux, FreeBSD, and macOS (Cargo package `keelscale_host_net`).

## Architecture

- **Linux Policy Routing (`src/linux/reconcile.rs`, `src/linux/reconcile/killswitch_teardown.rs`, `src/netlink/`)**: Programs `AF_NETLINK` (`NETLINK_ROUTE`) routes directly in routing `table 5280` (RPDB priorities `5240..=5267`) without shelling out to `ip(8)`.
  - **Loop Prevention**: Underlay sockets carry `SO_MARK = 0x90000` (`fwmark 0x90000/0xff0000`), bypassed ahead of table `5280`.
  - **Exit-Node Kill-Switch & TunnelVision Defense**: When an exit node is active, RPDB rule `5260` is omitted so rogue DHCP Option 121 routes in `main` cannot bypass the tunnel; `--exit-node-allow-lan-access=true` installs `RTN_THROW` routes in table `5280`, and IPv6 installs fail-closed blackhole/unreachable rules.
  - **Sub-Second Self-Healing**: `HostTamperSocket` listens to netlink link/addr/route events and reconciles external flushes (WAN reconnects, `netifd`/`NetworkManager` reloads) without restarting the daemon.
- **Host Split-DNS (`src/linux/dns.rs`)**: Manages `systemd-resolved` (`resolvectl`) and OpenWrt `dnsmasq` (`--conf-dir` atomic drop-ins), switching seamlessly to global DNS capture (`100.100.100.100`) when an exit node is active.
- **FreeBSD / OPNsense (`src/freebsd.rs`)**: Manages `/dev/tun` routes via `/sbin/ifconfig` and `/sbin/route`, integrates with `openresolv`, tags underlay sockets with `SO_USER_COOKIE = 0x90000`, and supports multi-FIB underlay pinning (`SO_SETFIB`).

## Verification

```sh
cargo test --locked -p keelscale_host_net --lib
```
