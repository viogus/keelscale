//! The application netstack actor: the userspace TCP/IP stack carrying this node's own tailnet
//! traffic.
//!
//! [`NetstackActor`] pumps packets between the dataplane overlay queues and an in-process netstack,
//! and on each control update assigns the node's overlay addresses ([`overlay_addresses`]): its IPv4
//! tailnet address, the MagicDNS service IP, and any hosted VIP-service addresses.
//!
//! IPv6-off by default: the node's IPv6 overlay address (and any v6 VIP) is assigned only when
//! [`Env::enable_ipv6`] is set, keeping the default posture byte-for-byte the IPv4-only path.

use core::net::IpAddr;
use std::sync::Arc;

use netstack::{
    HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::task::JoinSet;
use ts_packet::PacketMut;

use crate::{
    Error,
    actor::{Actor, ActorRef, Context, Message},
    dataplane::{OverlayFromDataplane, OverlayToDataplane},
    env::Env,
};

pub struct NetstackActor {
    _joinset: JoinSet<()>,
    channel: Channel,

    /// Whether IPv6 is enabled on the tailnet overlay (captured from [`Env::enable_ipv6`] at
    /// spawn). Gates whether the node's IPv6 overlay address is assigned to the netstack. When
    /// `false` (the default IPv4-only posture) the netstack is handed no IPv6 overlay address, so
    /// behavior is byte-for-byte the historical IPv4-only path.
    enable_ipv6: bool,
}

/// The most packets the dataplane may have queued for one netstack before further ingress is
/// dropped — the depth of the netstack's receive ring.
///
/// A peer can deliver packets faster than the single netstack task drains them. Before this bound
/// the backlog grew without limit, so an authenticated peer flooding small packets could exhaust the
/// host's memory. Now the queue sheds load the way a NIC with a full rx ring does: TCP retransmits
/// what was dropped and UDP is lossy by contract.
pub(crate) const INGRESS_QUEUE_PACKETS: usize = 4096;

/// Most packets a netstack egress pump hands the dataplane at once.
pub(crate) const EGRESS_BATCH: usize = 64;

/// Convert a netstack-emitted [`bytes::Bytes`] into a [`PacketMut`]: uniquely-owned
/// `BytesMut`-frozen buffers convert zero-copy via `try_into_mut()`, while `buf_pool`-backed
/// `KIND_ARC` buffers copy into a pooled [`PacketMut`] with headroom so the netstack slab returns
/// immediately to `buf_pool`.
pub(crate) fn into_packet(buf: bytes::Bytes) -> PacketMut {
    match buf.try_into_mut() {
        Ok(owned) => owned.into(),
        Err(shared) => ts_packet::pool::acquire_with_headroom_from_slice(32, &shared, 32),
    }
}

/// Build a netstack whose ingress queue holds at most [`INGRESS_QUEUE_PACKETS`] packets and that
/// many MTU-sized packets' worth of bytes.
///
/// The byte cap is separate from the count because a packet from a peer is not limited to this
/// stack's MTU — over DERP it can be up to 64 KiB — so the count alone would not cap memory. With
/// the default 1280-byte overlay MTU the cap is 5 MiB per netstack.
pub(crate) fn piped_ingress_bounded(
    config: netstack::netcore::Config,
) -> (
    netstack::Netstack<netstack::WakingPipeDev>,
    netstack::WakingPipe,
) {
    piped_ingress_bounded_with_cap(config, INGRESS_QUEUE_PACKETS)
}

/// Build a netstack whose ingress queue holds at most `max_packets` packets and
/// `max_packets * config.mtu` bytes (used by sharded forwarders to partition
/// [`INGRESS_QUEUE_PACKETS`] across `N` shards without multiplying total queue memory).
pub(crate) fn piped_ingress_bounded_with_cap(
    config: netstack::netcore::Config,
    max_packets: usize,
) -> (
    netstack::Netstack<netstack::WakingPipeDev>,
    netstack::WakingPipe,
) {
    let max_packets = max_packets.max(1);
    let max_bytes = max_packets.saturating_mul(config.mtu);
    let (mut stack, pipe) = netstack::piped_ingress_bounded(config, max_packets, max_bytes);
    if ts_netstack_smoltcp::netcore::experiment::rx_batch_enabled() {
        // A continuously refilled pipe must not monopolise the driver. Egress is deliberately
        // unbounded here: a single TCP socket emits only one segment per smoltcp egress pass.
        stack.set_ingress_budget(Some(128));
    }
    (stack, pipe)
}

/// Move packets the dataplane routed to a netstack into that netstack's ingress queue, dropping
/// any packet the queue has no room for. Returns how many it dropped, once the dataplane side
/// closes.
///
/// It never waits on the netstack. Waiting would only move the backlog upstream into the
/// dataplane's unbounded per-transport queue, which is the growth this exists to stop.
///
/// Drops are logged at `debug!` only, once when a run of drops starts and once when it ends: the
/// rate is peer-driven, so it must not be able to drive an operator's default-level log.
#[cfg(test)]
pub(crate) async fn pump_ingress(
    from_dataplane: OverlayFromDataplane,
    to_netstack: netstack::WakingPipeSender,
    netstack_name: &'static str,
) -> u64 {
    pump_ingress_with(from_dataplane, |b| to_netstack.try_send(b), netstack_name).await
}

/// [`pump_ingress`] with a custom admission step: `admit` takes each packet and returns whether
/// it was accepted (`false` counts as a drop). It must not wait.
#[cfg(test)]
pub(crate) async fn pump_ingress_with(
    from_dataplane: OverlayFromDataplane,
    admit: impl FnMut(&[u8]) -> bool,
    netstack_name: &'static str,
) -> u64 {
    pump_ingress_with_budget(from_dataplane, admit, netstack_name, false).await
}

/// Admission pump with bounded packet work between yields, independent of channel readiness.
#[cfg(test)]
pub(crate) async fn pump_ingress_with_budget(
    from_dataplane: OverlayFromDataplane,
    admit: impl FnMut(&[u8]) -> bool,
    netstack_name: &'static str,
    cooperative: bool,
) -> u64 {
    pump_ingress_with_batch_wake(from_dataplane, admit, || {}, netstack_name, cooperative).await
}

/// RX batching keeps this admission-side bound even without full work budgeting: flush deferred
/// wakes before yielding, including when one channel message carries more than 128 packets.
pub(crate) async fn pump_ingress_with_batch_wake(
    mut from_dataplane: OverlayFromDataplane,
    mut admit: impl FnMut(&[u8]) -> bool,
    mut finish_batch: impl FnMut(),
    netstack_name: &'static str,
    cooperative: bool,
) -> u64 {
    let mut dropped: u64 = 0;
    let mut dropping = false;
    let mut processed = 0;

    while let Some(mut bufs) = from_dataplane.recv().await {
        while !bufs.is_empty() {
            if processed == 128 {
                finish_batch();
                if cooperative {
                    tokio::task::yield_now().await;
                }
                processed = 0;
            }
            let take = (128 - processed).min(bufs.len());
            for buf in bufs.drain(..take) {
                processed += 1;
                let buf: PacketMut = buf;
                if admit(buf.as_ref()) {
                    if dropping {
                        dropping = false;
                        tracing::debug!(
                            netstack = netstack_name,
                            dropped_total = dropped,
                            "netstack ingress queue has room again"
                        );
                    }
                } else {
                    dropped += 1;
                    if !dropping {
                        dropping = true;
                        tracing::debug!(
                            netstack = netstack_name,
                            max_packets = INGRESS_QUEUE_PACKETS,
                            "netstack ingress queue full; dropping inbound packets"
                        );
                    }
                }
                // `admit` copies the packet bytes into the netstack pipe; zeroize decrypted
                // overlay plaintext before returning the buffer to `ts_packet::pool`.
                ts_packet::pool::zeroize_and_recycle_packet(buf);
            }
        }
        ts_packet::pool::recycle_packet_vec(bufs.into_vec());
        finish_batch();
    }

    dropped
}

/// Assemble the overlay address list to hand the netstack for a given self-node.
///
/// Always includes the node's IPv4 tailnet address and the MagicDNS service IP
/// (`100.100.100.100`, which lets the in-netstack DNS responder bind `:53`). The IPv6 tailnet
/// address is included **only** when `enable_ipv6` is `true`; when `false` (the default) it is
/// dropped, keeping the assigned set byte-for-byte the historical IPv4-only path.
pub(crate) fn overlay_addresses(self_node: &ts_control::Node, enable_ipv6: bool) -> Vec<IpAddr> {
    let tailnet_address = &self_node.tailnet_address;
    let mut addrs = Vec::new();
    if ts_control::is_valid_self_v4_prefix(tailnet_address.ipv4) {
        addrs.push(tailnet_address.ipv4.addr().into());
    }

    if enable_ipv6 && ts_control::is_valid_self_v6_prefix(tailnet_address.ipv6) {
        addrs.push(tailnet_address.ipv6.addr().into());
    }

    // MagicDNS service IP (100.100.100.100) — lets the in-netstack DNS responder bind :53.
    addrs.push(core::net::Ipv4Addr::new(100, 100, 100, 100).into());

    // Tailscale VIP-service addresses control assigned this host (`service-host` cap). The netstack
    // must accept packets for these so a `Device::listen_service`-bound listener can answer; they
    // are control-assigned and also injected into the node's AllowedIPs. When IPv6 is disabled on
    // the overlay, drop any v6 VIP — the fork is IPv4-only by default and the netstack holds no v6
    // address to bind. Deduplicated against the addresses already added.
    for vip in self_node.service_addresses() {
        if (vip.is_ipv6() && !enable_ipv6)
            || !ts_control::is_tailscale_ip(vip)
            || ts_control::is_reserved_infra_ip(vip)
        {
            continue;
        }
        if !addrs.contains(&vip) {
            addrs.push(vip);
        }
    }

    addrs
}

impl Actor for NetstackActor {
    type Args = (
        Env,
        netstack::netcore::Config,
        OverlayToDataplane,
        OverlayFromDataplane,
    );
    type Error = Error;

    async fn on_start(
        (env, config, netstack_up, netstack_down): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        // Capture the gate up-front: the netstack is handed an IPv6 overlay address only when
        // IPv6 is enabled on the tailnet overlay (default `false`, IPv4-only).
        let enable_ipv6 = env.enable_ipv6;

        let (
            mut netstack,
            netstack::WakingPipe {
                rx: mut netstack_down_rx,
                tx: netstack_down_tx,
            },
        ) = piped_ingress_bounded(config);
        let channel = netstack.command_channel();

        let mut joinset = JoinSet::new();

        joinset.spawn(async move {
            netstack.run_tokio().await;
        });

        joinset.spawn(async move {
            while let Some(first) = netstack_down_rx.recv_async().await {
                // Hand the dataplane whatever is already queued as one batch, so encryption and the
                // underlay send can work per batch rather than per packet.
                let mut batch = ts_packet::pool::acquire_packet_vec(EGRESS_BATCH);
                batch.push(crate::netstack_actor::into_packet(first));
                while batch.len() < EGRESS_BATCH
                    && let Some(more) = netstack_down_rx.try_recv()
                {
                    batch.push(crate::netstack_actor::into_packet(more));
                }
                if netstack_up.send(batch).is_err() {
                    break;
                }
            }

            tracing::warn!("netstack downlink shut down!");
        });

        joinset.spawn(async move {
            let batching = ts_netstack_smoltcp::netcore::experiment::rx_batch_enabled();
            pump_ingress_with_batch_wake(
                netstack_down,
                |b| {
                    if batching {
                        netstack_down_tx.try_send_deferred(b)
                    } else {
                        netstack_down_tx.try_send(b)
                    }
                },
                || {
                    if batching {
                        netstack_down_tx.notify_receive();
                    }
                },
                "application",
                batching,
            )
            .await;

            tracing::warn!("netstack uplink shut down!");
        });

        Ok(Self {
            _joinset: joinset,
            channel,
            enable_ipv6,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct GetChannel;

impl NetstackActor {
    pub fn get_channel(&self) -> (Channel,) {
        (self.channel.clone(),)
    }
}

impl Message<GetChannel> for NetstackActor {
    type Reply = (Channel,);

    async fn handle(
        &mut self,
        _: GetChannel,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.get_channel()
    }
}

impl Message<Arc<ts_control::StateUpdate>> for NetstackActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(self_node) = &msg.node else {
            return;
        };
        if !ts_control::is_valid_self_v4_prefix(self_node.tailnet_address.ipv4) {
            if msg.from_cache
                && self_node.expired
                && self_node.tailnet_address.ipv4.addr().is_unspecified()
            {
                return;
            }
            tracing::error!(
                prefix = %self_node.tailnet_address.ipv4,
                "control assigned invalid self IPv4 prefix on netstack StateUpdate; retaining prior IPs"
            );
            return;
        }

        tracing::debug!(new_tailnet_ips = ?self_node.tailnet_address, self.enable_ipv6);

        let ips = overlay_addresses(self_node, self.enable_ipv6);

        if let Err(e) = self.channel.set_ips(ips).await {
            tracing::error!(error = %e, "setting netstack ips");
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use ipnet::{Ipv4Net, Ipv6Net};
    use ts_control::{Node, NodeCapMap, StableNodeId, TailnetAddress};

    use super::overlay_addresses;

    fn tailnet_address() -> TailnetAddress {
        TailnetAddress {
            ipv4: Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 1), 32).unwrap(),
            ipv6: Ipv6Net::new(
                core::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1),
                128,
            )
            .unwrap(),
        }
    }

    /// Build a minimal self-node hosting the given VIP service addresses under a single service.
    /// `overlay_addresses` reads the flattened `Node::service_addresses()` set, so the exact service
    /// name is irrelevant here; the cap map is left empty.
    fn self_node(service_addresses: Vec<IpAddr>) -> Node {
        let addr = tailnet_address();
        let mut service_vips: std::collections::BTreeMap<String, Vec<IpAddr>> =
            std::collections::BTreeMap::new();
        if !service_addresses.is_empty() {
            service_vips.insert("svc:test".to_string(), service_addresses);
        }
        Node {
            id: 1,
            stable_id: StableNodeId("n1".to_string()),
            hostname: "host".to_string(),
            user_id: 0,
            tailnet: Some("tail1.ts.net".to_string()),
            tags: vec![],
            addresses: vec![addr.ipv4.into(), addr.ipv6.into()],
            tailnet_address: addr,
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: NodeCapMap::new(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips,
            unsigned_peer_api_only: false,
            unsigned_wire_caps: vec![],
        }
    }

    /// Gate OFF (the default IPv4-only posture): the assembled address list must contain NO IPv6
    /// overlay address — byte-for-byte the historical IPv4-only path (v4 + MagicDNS service IP).
    #[test]
    fn gate_off_drops_ipv6_overlay_address() {
        let node = self_node(vec![]);
        let addr = &node.tailnet_address;
        let ips = overlay_addresses(&node, false);

        assert!(
            !ips.iter().any(|ip| ip.is_ipv6()),
            "gate-off address list must contain no IPv6 address: {ips:?}"
        );
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(addr.ipv4.addr()),
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            ],
            "gate-off list must be exactly [ipv4, 100.100.100.100]"
        );
    }

    /// Gate ON: the node's IPv6 overlay address is included.
    #[test]
    fn gate_on_includes_ipv6_overlay_address() {
        let node = self_node(vec![]);
        let addr = &node.tailnet_address;
        let ips = overlay_addresses(&node, true);

        assert!(
            ips.contains(&IpAddr::V6(addr.ipv6.addr())),
            "gate-on address list must contain the IPv6 overlay address: {ips:?}"
        );
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(addr.ipv4.addr()),
                IpAddr::V6(addr.ipv6.addr()),
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            ],
            "gate-on list must be exactly [ipv4, ipv6, 100.100.100.100]"
        );
    }

    /// A hosted IPv4 VIP-service address is appended so the netstack accepts packets for it.
    #[test]
    fn vip_service_v4_address_is_accepted() {
        let vip = IpAddr::V4(Ipv4Addr::new(100, 65, 32, 1));
        let node = self_node(vec![vip]);
        let ips = overlay_addresses(&node, false);
        assert!(
            ips.contains(&vip),
            "the VIP-service address must be in the accepted set: {ips:?}"
        );
    }

    /// With IPv6 disabled on the overlay (default), an IPv6 VIP is dropped — the netstack holds no
    /// v6 address to bind and the fork is IPv4-only by default.
    #[test]
    fn vip_service_v6_address_dropped_when_ipv6_disabled() {
        let vip6: IpAddr = "fd7a:115c:a1e0::1234".parse().unwrap();
        let vip4 = IpAddr::V4(Ipv4Addr::new(100, 65, 32, 1));
        let node = self_node(vec![vip4, vip6]);
        let ips = overlay_addresses(&node, false);
        assert!(ips.contains(&vip4));
        assert!(
            !ips.contains(&vip6),
            "IPv6 VIP must be dropped when IPv6 is disabled: {ips:?}"
        );
    }

    /// With IPv6 enabled, an IPv6 VIP is accepted.
    #[test]
    fn vip_service_v6_address_accepted_when_ipv6_enabled() {
        let vip6: IpAddr = "fd7a:115c:a1e0::1234".parse().unwrap();
        let node = self_node(vec![vip6]);
        let ips = overlay_addresses(&node, true);
        assert!(ips.contains(&vip6));
    }

    /// Non-Tailscale, unspecified or reserved-infra addresses and VIPs are excluded even with
    /// `enable_ipv6 = true` (e.g. an IPv4-only tailnet carrying a synthesized `::/128` placeholder).
    #[test]
    fn overlay_addresses_rejects_unvalidated_self_and_reserved_vips() {
        let bad_vips = [
            "169.254.169.254".parse().unwrap(),
            "100.100.2.136".parse().unwrap(),
        ];
        for bad4 in [
            "169.254.169.254/32",
            "127.0.0.1/32",
            "0.0.0.0/32",
            "100.64.0.1/10",
        ] {
            let mut node = self_node(bad_vips.to_vec());
            node.tailnet_address.ipv4 = bad4.parse().unwrap();
            node.tailnet_address.ipv6 = "::/128".parse().unwrap();
            let ips = overlay_addresses(&node, true);
            assert_eq!(
                ips,
                vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))],
                "{bad4}, ::/128 and reserved/non-Tailscale VIPs must all be dropped: {ips:?}"
            );
        }
    }

    /// A dataplane feeding a netstack that is not draining: the pump keeps the ring's worth and
    /// drops the rest, and it finishes rather than waiting for room. Before the bound every one of
    /// these packets stayed queued.
    #[tokio::test]
    async fn pump_ingress_drops_past_the_ring_and_never_waits() {
        // Never run, so nothing takes packets off its ingress queue.
        let (_stack, pipe) = super::piped_ingress_bounded(netstack::netcore::Config::default());

        let extra = 100;
        let (to_pump, from_dataplane) =
            tokio::sync::mpsc::channel(super::INGRESS_QUEUE_PACKETS + extra);
        for _ in 0..super::INGRESS_QUEUE_PACKETS + extra {
            to_pump
                .try_send(vec![ts_packet::PacketMut::from(vec![0u8; 40])].into())
                .unwrap();
        }
        drop(to_pump);

        let dropped = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::pump_ingress(from_dataplane, pipe.tx, "test"),
        )
        .await
        .expect("the pump must drop on a full queue, not wait for the netstack");

        assert_eq!(dropped, extra as u64);
    }

    /// Packets bigger than the MTU (a DERP-relayed peer can send up to 64 KiB) hit the byte cap long
    /// before the packet count, so a flood of them still queues at most `INGRESS_QUEUE_PACKETS` MTUs.
    #[tokio::test]
    async fn pump_ingress_caps_bytes_for_oversized_packets() {
        let config = netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        };
        let (_stack, pipe) = super::piped_ingress_bounded(config);

        let packet_len = 64 * 1024;
        let fits = super::INGRESS_QUEUE_PACKETS * 1280 / packet_len;
        let sent = fits + 50;

        let (to_pump, from_dataplane) =
            tokio::sync::mpsc::channel(ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP);
        for _ in 0..sent {
            to_pump
                .try_send(vec![ts_packet::PacketMut::from(vec![0u8; packet_len])].into())
                .unwrap();
        }
        drop(to_pump);

        let dropped = super::pump_ingress(from_dataplane, pipe.tx, "test").await;

        assert_eq!(dropped, (sent - fits) as u64);
    }

    /// Dropping at the ingress queue is safe for TCP: with a ring so shallow that a burst overflows
    /// it, a transfer still arrives whole, because the sender retransmits what was dropped.
    ///
    /// The sender here is smoltcp running Reno, as gVisor does in Go. Slow start grows the window
    /// until a burst overflows the 8 slots, and Reno recovers each loss by fast retransmit and a
    /// halved window, so 500 kB arrives in tens of milliseconds. Without congestion control the
    /// sender pushed the whole receive window into the ring on every round, recovered only by
    /// retransmission timeout with exponential backoff, and could not move even 100 kB inside the
    /// 60 s limit below.
    #[tokio::test]
    async fn tcp_transfer_completes_through_a_dropping_ingress_queue() {
        use core::net::{SocketAddr, SocketAddrV4};

        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 40000);
        const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 2), 8080);
        const LEN: usize = 500_000;

        let config = netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        };

        let mut joinset = tokio::task::JoinSet::new();

        // The receiving stack sits behind the bounded ingress queue and the production pump.
        let (mut server_stack, server_pipe) =
            netstack::piped_ingress_bounded(config.clone(), 8, 8 * 1280);
        let server_channel = server_stack.command_channel();
        joinset.spawn(async move { server_stack.run_tokio().await });
        server_channel
            .set_ips([IpAddr::V4(*SERVER.ip())])
            .await
            .unwrap();

        let (mut client_stack, client_pipe) = netstack::piped(config);
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel
            .set_ips([IpAddr::V4(*CLIENT.ip())])
            .await
            .unwrap();

        // Client -> server: through the dataplane-shaped channel into `pump_ingress`.
        let (to_pump, from_dataplane) =
            tokio::sync::mpsc::channel(ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP);
        let mut client_rx = client_pipe.rx;
        let client_to_server = tokio::spawn(async move {
            while let Some(pkt) = client_rx.recv_async().await {
                if to_pump
                    .send(vec![ts_packet::PacketMut::from(pkt.to_vec())].into())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let pump = tokio::spawn(super::pump_ingress(from_dataplane, server_pipe.tx, "test"));

        // Server -> client: unbounded, so every drop in this test is on the bounded side.
        let mut server_rx = server_pipe.rx;
        let client_tx = client_pipe.tx;
        joinset.spawn(async move {
            while let Some(pkt) = server_rx.recv_async().await {
                client_tx.send_async(&pkt).await;
            }
        });

        let listener = server_channel
            .tcp_listen(SocketAddr::V4(SERVER))
            .await
            .unwrap();
        let reader = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let mut got = Vec::with_capacity(LEN);
            stream.read_to_end(&mut got).await.unwrap();
            got
        });

        let sent: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let transfer = async {
            let mut stream = client_channel
                .tcp_connect(SocketAddr::V4(CLIENT), SocketAddr::V4(SERVER))
                .await
                .unwrap();
            stream.write_all(&sent).await.unwrap();
            stream.shutdown().await.unwrap();
            reader.await.unwrap()
        };
        let got = tokio::time::timeout(std::time::Duration::from_secs(60), transfer)
            .await
            .expect("the transfer completes despite ingress drops");

        assert!(got == sent, "the server receives exactly what was sent");

        client_to_server.abort();
        let dropped = pump.await.unwrap();
        assert!(
            dropped > 0,
            "the ingress queue overflowed, so the transfer exercised retransmission"
        );
    }

    #[tokio::test]
    async fn pump_ingress_cooperative_splits_large_batch_and_zeroizes_tail_on_abort() {
        let mut pooled = Vec::new();
        ts_packet::pool::acquire_batch_with_space(&mut pooled, 200, 32, 46, 32);
        let mut tail_ptrs = Vec::with_capacity(72);
        for (i, pkt) in pooled.iter_mut().enumerate() {
            pkt.as_mut().fill((i as u8) ^ 0x5C);
            if i >= 128 {
                tail_ptrs.push(pkt.as_ref().as_ptr() as usize);
            }
        }
        let (to_pump, from_dataplane) = tokio::sync::mpsc::channel(4);
        to_pump.try_send(pooled.into()).unwrap();

        let reached_128 = std::sync::Arc::new(tokio::sync::Notify::new());
        let reached_fut = reached_128.notified();
        tokio::pin!(reached_fut);
        reached_fut.as_mut().enable();
        let reached_cl = std::sync::Arc::clone(&reached_128);
        let admitted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let admitted_cl = std::sync::Arc::clone(&admitted);

        let obs = ts_packet::pool::ZeroizeObserver::new();
        let handle = tokio::spawn(async move {
            super::pump_ingress_with_batch_wake(
                from_dataplane,
                |_| {
                    admitted_cl.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    true
                },
                move || {
                    reached_cl.notify_one();
                },
                "test-cancel",
                true,
            )
            .await
        });

        // Wait until the first 128 packets are admitted and `finish_batch()` fires right before
        // `tokio::task::yield_now().await`, then abort with 72 unconsumed packets still in `bufs`!
        reached_fut.await;
        assert_eq!(admitted.load(std::sync::atomic::Ordering::Relaxed), 128);
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());

        #[cfg(debug_assertions)]
        for &ptr in &tail_ptrs {
            assert!(
                obs.was_zeroized(ptr, 46),
                "aborting pump_ingress across cooperative yield_now must zeroize remaining PlaintextBatch tail"
            );
        }
        #[cfg(not(debug_assertions))]
        let _ = (&obs, &tail_ptrs);
    }
}
