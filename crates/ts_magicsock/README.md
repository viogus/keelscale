# ts_magicsock

A direct (disco) UDP underlay transport for the Tailscale runtime — the pure-Rust
equivalent of Go's `magicsock`.

It is the second implementation of `ts_transport::UnderlayTransport` alongside DERP. Where
DERP relays WireGuard datagrams over a TCP connection to a relay server, `ts_magicsock`
carries them directly over UDP to a peer's reachable endpoint. It uses the Tailscale
[disco protocol](../ts_disco_protocol) to discover, confirm, and select which endpoint is
reachable (NAT "hole punching" / path selection).

A single bound UDP port carries both disco control traffic and WireGuard data; the two are
demultiplexed by the disco magic prefix. On Linux, `MagicSock::bind_with_queues` can bind
`1..=8` `SO_REUSEPORT` UDP sockets sharing that single `(IP, port)` (without `SO_REUSEADDR`),
serialized by a network-namespace and effective-UID-scoped abstract `AF_UNIX` lock
(`\0keelscale-udp-port:{euid}:{port}`) with lazy 0-byte `MSG_PEEK | MSG_DONTWAIT` `UDP_GRO`
allocation, an adaptive `1.0 MiB`-capped `GroSlotBudget` (`<= 16` aggregate `64 KiB` slots),
and `14 MiB`-capped aggregate kernel socket buffers.

It also implements both the **Geneve UDP Peer Relay client and server** (`UdpRelayServer`):
when a peer offers a UDP relay endpoint in a `CallMeMaybeVia`, `ts_magicsock` runs the 3-way
`0x04 -> 0x05 -> 0x06` Geneve bind handshake and carries WireGuard/Disco data through the
relay with scatter-gather `UDP_SEGMENT` (GSO) send coalescing, bounded `UDP_GRO` receive
splitting (`MAX_GRO_SEGMENTS_PER_SLOT = 128`), per-batch source-validation caching, and
multi-queue TX socket affinity (`send_relay_datagram_on_queue`). Quality/cost path scoring
(`PathPolicy`) selects dynamically across confirmed direct paths, parallel 2-hop `PeerRelay`
slots, and DERP fallback.

## Anti-leak posture

The one bound UDP port (or its same-port `SO_REUSEPORT` socket group) is the **only** permitted
egress path for this transport — the peer-relay leg included; it uses the same marked underlay
socket group with a Geneve header in front. When neither a direct path nor a confirmed relay path
exists for a peer — or a previously-confirmed path's trust expires — `MagicSock` refuses to send
(`Error::NoPath`) rather than dialing the host network as a silent fallback. The route layer keeps
such peers on DERP. This is what keeps the real origin IP from leaking when direct connectivity is
unavailable.

A relay server learns our public address, but so does any peer we disco-ping: relay addresses are
peer-supplied and pass through the same `is_pingable_candidate` sanitizer a `CallMeMaybe` endpoint
does, and the announcing peer must be a current netmap member. The relay endpoint must also have
been allocated for exactly this pair of disco keys, so a peer cannot point us at an endpoint that
is not ours.

## Status

Both the transport and runtime integration are implemented:

- **`ts_magicsock`**: disco ping/pong send/recv over `1..=8` same-port UDP sockets (`recvmmsg`/`sendmmsg`, `UDP_GRO`/`UDP_SEGMENT`, sticky `PKTINFO`, `euid`-scoped `PortLockGuard`, `rebind_gap`-fenced atomic group rebind), built-in Geneve `UdpRelayServer`, rolling 8-probe EWMA RTT/loss/cost path scoring, and `DirectTransport` implementing `UnderlayTransport` keyed on the peer's disco key.
- **`ts_runtime` (`direct.rs` / `control_runner.rs`)**: STUN reflexive-address discovery over the bound socket group, `CallMeMaybe` / `CallMeMaybeVia` and `0x08`/`0x09` relay allocation over DERP, `0..M` parallel `run_direct_rx_queue` pumps, DERP <-> PeerRelay <-> direct hot upgrade/downgrade, and advertising local endpoints in control `MapRequest`s.
