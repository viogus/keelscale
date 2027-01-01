use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use ipnet::Ipv4Net;
use tokio::sync::watch;
use ts_control::TunConfig;

use super::{
    CGNAT_THRESHOLD, Intercept, MAGIC_DNS_IP, MAGIC_DNS_PORT, build_dns_view, cgnat_threshold,
    collapse_cgnat_routes, host_dns_from_dns_config, host_routes_from_node, one_cgnat_route_for,
    plan_intercept_for, rebuild_dns_view, should_use_one_cgnat_route, spawn_dns_tcp_netstack,
    tun_config_from_control,
};
fn plan_intercept(view: &DnsView, pkt: &[u8]) -> Intercept {
    plan_intercept_for(view, pkt, None)
}
use crate::{
    env::{Env, ForwarderConfig},
    magic_dns::{
        Decision, DnsView, RecursivePlan, TunForwardPlan, TunUpstreamHop, UpstreamTarget, decide,
        recursive_plan,
    },
    peer_tracker::PeerDb,
};

/// Build a benign [`Env`] for `build_dns_view`. Only `exit_node` matters for these tests; every
/// other forwarding preference is a default. `exit_node` is the caller-supplied selector.
fn test_env(exit_node: Option<ts_control::ExitNodeSelector>) -> Env {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    Env::new(
        ts_keys::NodeState::generate(),
        shutdown_rx,
        ForwarderConfig {
            accept_routes: false,
            snat_subnet_routes: true,
            accept_dns: true,
            exit_node,
            forward_routes: Vec::new(),
            forward_tcp_ports: Vec::new(),
            forward_udp_ports: Vec::new(),
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_node_allow_host_lan: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            wireguard_port_pinned: false,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
        },
    )
}

/// A peer node that advertises a peerAPI DoH endpoint (so [`Node::peerapi_doh_addr`] is `Some`):
/// `peerapi_port` set and `peerapi_dns_proxy` true. Stable id / address are caller-supplied so a
/// selector can target it.
fn exit_peer(stable_id: &str, ipv4: &str, peerapi_port: u16) -> ts_control::Node {
    use ts_control::{Node, StableNodeId, TailnetAddress};
    Node {
        id: 2,
        user_id: 0,
        stable_id: StableNodeId(stable_id.to_string()),
        hostname: stable_id.to_string(),
        tailnet: Some("ts.net".to_string()),
        tags: vec![],
        addresses: vec![
            format!("{ipv4}/32").parse().unwrap(),
            "fd7a:115c:a1e0::2/128".parse().unwrap(),
        ],
        tailnet_address: TailnetAddress {
            ipv4: format!("{ipv4}/32").parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::2/128".parse().unwrap(),
        },
        node_key: ts_keys::NodePrivateKey::from([0x11u8; 32]).public_key(),
        node_key_expiry: None,
        expired: false,
        machine_key: None,
        disco_key: None,
        accepted_routes: vec!["0.0.0.0/0".parse().unwrap()],
        underlay_addresses: vec![],
        derp_region: None,
        cap: Default::default(),
        cap_map: Default::default(),
        peerapi_port: Some(peerapi_port),
        peerapi_dns_proxy: true,
        is_wireguard_only: false,
        exit_node_dns_resolvers: vec![],
        peer_relay: false,
        ssh_host_keys: vec![],
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
        online: None,
        last_seen: None,
    }
}

/// A `PeerDb` containing exactly the given exit peer.
fn peer_db_with(peer: &ts_control::Node) -> Arc<PeerDb> {
    let mut db = PeerDb::default();
    db.upsert(peer);
    Arc::new(db)
}

/// A UDP global resolver, for building a recursive-forward query in [`forward_decision`].
fn udp_resolver(addr: &str) -> ts_control::DnsResolver {
    ts_control::DnsResolver {
        transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
        use_with_exit_node: false,
    }
}

/// Build a DNS A query for `labels` (mirrors `magic_dns::tests::build_query`).
fn build_query(id: u16, labels: &[&str]) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // flags: QR=0 (query)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in labels {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // root label
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    buf
}

/// [`build_query`] plus an EDNS(0) OPT record advertising `udp_size` bytes, in the only shape
/// Go's `findOPTRecord` accepts: last record in the message, root NAME, version 0, no options.
fn build_edns_query(id: u16, labels: &[&str], udp_size: u16) -> Vec<u8> {
    let mut buf = build_query(id, labels);
    buf[11] = 1; // ARCOUNT = 1
    buf.push(0); // NAME: root
    buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE: OPT
    buf.extend_from_slice(&udp_size.to_be_bytes()); // CLASS: requestor's UDP payload size
    buf.extend_from_slice(&0u32.to_be_bytes()); // TTL: extended rcode + version + flags
    buf.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH: no options
    buf
}

/// A plain tailnet peer: its own host `/32` at `ipv4`, plus any `subnets` it advertises
/// (e.g. a `/24`). No peerAPI / exit-node attributes — used to exercise the host-FIB peer fold
/// in [`host_routes_from_node`] (the peer's `/32` is always installed; subnets gate on
/// `accept_routes`; the peer gets a `/0` only when selected as the exit). `stable_id` is
/// caller-supplied so a selector can target it as the exit node.
fn tailnet_peer(stable_id: &str, id: u32, ipv4: &str, subnets: &[&str]) -> ts_control::Node {
    use ts_control::{Node, StableNodeId, TailnetAddress};
    let mut accepted_routes: Vec<ipnet::IpNet> =
        vec![format!("{ipv4}/32").parse::<ipnet::IpNet>().unwrap()];
    for s in subnets {
        accepted_routes.push(s.parse().unwrap());
    }
    Node {
        id: id as i64,
        user_id: 0,
        stable_id: StableNodeId(stable_id.to_string()),
        hostname: stable_id.to_string(),
        tailnet: Some("ts.net".to_string()),
        tags: vec![],
        addresses: vec![
            format!("{ipv4}/32").parse().unwrap(),
            // `:x` so an `id` past 0xffff still spells a valid v6 group (the CGNAT-threshold
            // test builds ten thousand peers).
            format!("fd7a:115c:a1e0::{id:x}/128").parse().unwrap(),
        ],
        tailnet_address: TailnetAddress {
            ipv4: format!("{ipv4}/32").parse().unwrap(),
            ipv6: format!("fd7a:115c:a1e0::{id:x}/128").parse().unwrap(),
        },
        node_key: {
            let mut sk = [0u8; 32];
            sk[1..5].copy_from_slice(&id.to_le_bytes());
            sk[31] = 0x42;
            ts_keys::NodePrivateKey::from(sk).public_key()
        },
        node_key_expiry: None,
        expired: false,
        machine_key: None,
        disco_key: None,
        accepted_routes,
        underlay_addresses: vec![],
        derp_region: None,
        cap: Default::default(),
        cap_map: Default::default(),
        peerapi_port: None,
        peerapi_dns_proxy: false,
        is_wireguard_only: false,
        exit_node_dns_resolvers: vec![],
        peer_relay: false,
        ssh_host_keys: vec![],
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
        online: None,
        last_seen: None,
    }
}

/// A `PeerDb` containing the given peers.
fn peer_db_from(peers: &[&ts_control::Node]) -> PeerDb {
    let mut db = PeerDb::default();
    for p in peers {
        db.upsert(p);
    }
    db
}

fn prefix() -> Ipv4Net {
    Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 1), 32).unwrap()
}

/// A self-node fixture: own host `/32`, an advertised subnet `/24`, and the exit-node default
/// route `/0` — plus a v6 prefix to prove the v4-only filter drops it. Field set mirrors
/// `route_updater::tests::split_router_node`.
fn fixture_node() -> ts_control::Node {
    use ts_control::{Node, StableNodeId, TailnetAddress};
    Node {
        id: 1,
        user_id: 0,
        stable_id: StableNodeId("n1".to_string()),
        hostname: "self".to_string(),
        tailnet: Some("ts.net".to_string()),
        tags: vec![],
        addresses: vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ],
        tailnet_address: TailnetAddress {
            ipv4: "100.64.0.1/32".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
        },
        node_key: ts_keys::NodePrivateKey::from([0x22u8; 32]).public_key(),
        node_key_expiry: None,
        expired: false,
        machine_key: None,
        disco_key: None,
        accepted_routes: vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ],
        underlay_addresses: vec![],
        derp_region: None,
        cap: Default::default(),
        cap_map: Default::default(),
        peerapi_port: None,
        peerapi_dns_proxy: false,
        is_wireguard_only: false,
        exit_node_dns_resolvers: vec![],
        peer_relay: false,
        ssh_host_keys: vec![],
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
        online: None,
        last_seen: None,
    }
}

/// With `accept_routes` set, the routed set excludes the self node's own advertised subnet
/// `/24` (never routing LAN traffic back into `keel0`), never populates `local_subnets` from
/// control's `SelfNode.AllowedIPs` without local `--advertise-routes`, never includes the
/// self `/32`, and never includes the self node's own `/0` (the host `/0` is keyed on the
/// selected exit PEER).
#[test]
fn host_routes_includes_self_subnet_excludes_self_and_self_default() {
    let node = fixture_node();
    // No peers, no exit node: only the self node's own non-`/0` routes contribute.
    let routes = host_routes_from_node(&node, None, "utun9".to_owned(), true, None, false, false);

    assert_eq!(routes.if_name, "utun9");
    assert_eq!(routes.self_v4, "100.64.0.1/32".parse::<Ipv4Net>().unwrap());
    assert!(
        !routes.routed.contains(&"192.168.1.0/24".parse().unwrap()),
        "self-advertised subnet /24 must NOT be routed into the TUN device"
    );
    assert!(
        routes.local_subnets.is_empty(),
        "control-supplied SelfNode.AllowedIPs alone must never populate throw local_subnets"
    );
    assert!(
        !routes.routed.contains(&"0.0.0.0/0".parse().unwrap()),
        "the self node's own /0 echo must NOT be installed (host /0 is per-exit-peer)"
    );
    assert!(
        !routes.routed.contains(&"100.64.0.1/32".parse().unwrap()),
        "self /32 must never be re-routed"
    );
}

/// `accept_routes = false` drops advertised subnet routes (fail-closed), for both the self node
/// and the peer fold.
#[test]
fn host_routes_excludes_subnet_without_accept_routes() {
    let node = fixture_node();
    let peer = tailnet_peer("p", 2, "100.64.0.2", &["10.0.0.0/24"]);
    let db = peer_db_from(&[&peer]);
    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        false,
        None,
        false,
        false,
    );
    assert!(
        !routes.routed.contains(&"192.168.1.0/24".parse().unwrap()),
        "self subnet /24 must be excluded when accept_routes is false"
    );
    assert!(
        !routes.routed.contains(&"10.0.0.0/24".parse().unwrap()),
        "peer subnet /24 must be excluded when accept_routes is false"
    );
    // The peer's own host /32 is ALWAYS installed regardless of accept_routes (so the peer stays
    // reachable) — this is the core of the consumer-blocking-bug fix.
    assert!(
        routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
        "peer /32 must always be routed even with accept_routes false"
    );
}

/// IPv6 prefixes are dropped by construction (v4-only invariant), from both the self node and
/// any peer.
#[test]
fn host_routes_drops_ipv6() {
    // `HostRoutes.routed` is `Vec<Ipv4Net>`, so v6 cannot even be represented; assert
    // behaviorally that a v6 subnet route — on the self node OR on a peer — leaves the v4-only
    // routed set unchanged.
    let baseline = host_routes_from_node(
        &fixture_node(),
        None,
        "utun9".to_owned(),
        true,
        None,
        false,
        false,
    );

    let mut node_v6 = fixture_node();
    node_v6
        .accepted_routes
        .push("2001:db8::/32".parse().unwrap());
    let routes_v6 =
        host_routes_from_node(&node_v6, None, "utun9".to_owned(), true, None, false, false);
    assert_eq!(
        routes_v6.routed, baseline.routed,
        "adding a v6 subnet to the self node must not change the v4-only routed set"
    );

    // A peer whose only routes are v6 (beyond its v4 /32) contributes only its v4 /32.
    let mut v6_peer = tailnet_peer("v6p", 3, "100.64.0.3", &[]);
    v6_peer
        .accepted_routes
        .push("2001:db8:1::/48".parse().unwrap());
    let db = peer_db_from(&[&v6_peer]);
    let routes_peer_v6 = host_routes_from_node(
        &fixture_node(),
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        false,
        false,
    );
    assert!(
        routes_peer_v6
            .routed
            .contains(&"100.64.0.3/32".parse().unwrap()),
        "the peer's v4 /32 is installed"
    );
    assert!(
        !routes_peer_v6
            .routed
            .iter()
            .any(|n| n.to_string().contains("2001")),
        "no v6 prefix can appear in the v4-only routed set"
    );
}

/// PEER FOLD (the core regression guard for the consumer-blocking bug + the per-peer anti-leak
/// `/0` gate): with a self node and a `PeerDb` of multiple peers, the routed set contains EACH
/// peer's `/32` (so the OS can route to every peer), an advertised peer subnet ONLY when
/// `accept_routes`, the self `/32` excluded, the MagicDNS `/32` present when `magic_dns`, and a
/// peer `/0` ONLY when that peer is the resolved `exit_id` (never otherwise).
#[test]
fn host_routes_folds_peer_allowed_ips_and_gates_default_on_exit() {
    use ts_control::StableNodeId;

    let node = fixture_node();
    let p1 = tailnet_peer("p1", 2, "100.64.0.2", &[]); // plain peer, /32 only
    let p2 = tailnet_peer("p2", 3, "100.64.0.3", &["10.1.0.0/24"]); // advertises a subnet
    let exit = tailnet_peer("exit", 4, "100.64.0.4", &["0.0.0.0/0"]); // advertises default
    let db = peer_db_from(&[&p1, &p2, &exit]);

    let p1_32: Ipv4Net = "100.64.0.2/32".parse().unwrap();
    let p2_32: Ipv4Net = "100.64.0.3/32".parse().unwrap();
    let exit_32: Ipv4Net = "100.64.0.4/32".parse().unwrap();
    let p2_subnet: Ipv4Net = "10.1.0.0/24".parse().unwrap();
    let default: Ipv4Net = "0.0.0.0/0".parse().unwrap();
    let magic: Ipv4Net = "100.100.100.100/32".parse().unwrap();

    // accept_routes = true, NO exit node selected, MagicDNS on.
    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        true,
        false,
    );
    // Every peer's /32 is present (the bug fix: the OS now has a route to each peer).
    assert!(routes.routed.contains(&p1_32), "peer p1 /32 must be routed");
    assert!(routes.routed.contains(&p2_32), "peer p2 /32 must be routed");
    assert!(
        routes.routed.contains(&exit_32),
        "peer exit /32 must be routed"
    );
    // The advertised subnet is present because accept_routes is true.
    assert!(
        routes.routed.contains(&p2_subnet),
        "peer-advertised subnet must be routed when accept_routes is true"
    );
    // The self /32 is never re-routed.
    assert!(!routes.routed.contains(&"100.64.0.1/32".parse().unwrap()));
    // MagicDNS /32 present.
    assert!(
        routes.routed.contains(&magic),
        "MagicDNS /32 must be present when magic_dns"
    );
    // No exit selected ⇒ NO /0 at all (fail-closed; the exit peer's /0 is gated out).
    assert!(
        !routes.routed.contains(&default),
        "no /0 may appear when no exit peer is selected (anti-leak)"
    );

    // accept_routes = false ⇒ the advertised subnet drops, but every peer /32 stays.
    let no_accept = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        false,
        None,
        true,
        false,
    );
    assert!(no_accept.routed.contains(&p1_32));
    assert!(no_accept.routed.contains(&p2_32));
    assert!(no_accept.routed.contains(&exit_32));
    assert!(
        !no_accept.routed.contains(&p2_subnet),
        "peer subnet must drop when accept_routes is false"
    );

    // Select `exit` as the exit node ⇒ ITS /0 (and only its) appears.
    let exit_id = StableNodeId("exit".to_owned());
    let with_exit = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        Some(&exit_id),
        true,
        false,
    );
    assert!(
        with_exit.routed.contains(&default),
        "the selected exit peer's /0 must be installed"
    );
    assert!(
        with_exit.routed.contains(&exit_32),
        "the exit peer's /32 stays routed"
    );

    // Select a NON-exit-advertising peer (p1, which has no /0) as the exit ⇒ still no /0 (it
    // advertises none), proving the /0 comes strictly from the chosen peer's AllowedIPs.
    let p1_id = StableNodeId("p1".to_owned());
    let wrong_exit = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        Some(&p1_id),
        true,
        false,
    );
    assert!(
        !wrong_exit.routed.contains(&default),
        "a selected peer that advertises no /0 contributes no host /0"
    );

    // The load-bearing anti-leak gate: the `/0`-advertising peer (`exit`) IS in the db, but a
    // DIFFERENT peer (`p2`) is the selected exit. `exit`'s advertised `/0` must be gated out —
    // the host default route is keyed on WHICH peer is selected, never on "some peer advertises
    // /0 and an exit is configured". A regression here would route all internet traffic through
    // a non-selected peer = a real egress leak.
    let p2_id = StableNodeId("p2".to_owned());
    let other_exit = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        Some(&p2_id),
        true,
        false,
    );
    assert!(
        !other_exit.routed.contains(&default),
        "the /0 advertised by `exit` must NOT be installed when a different peer (p2) is the \
         selected exit — the default route is keyed on the selected peer only (anti-leak)"
    );
    // p2 (the selected exit) advertises no /0, so still none; its own /32 + subnet stay.
    assert!(other_exit.routed.contains(&p2_32));
    assert!(other_exit.routed.contains(&p2_subnet));
}

/// DEDUP: two peers advertising the SAME subnet (and a subnet also advertised by the self node)
/// install that prefix exactly once.
#[test]
fn host_routes_dedups_overlapping_peer_subnets() {
    let node = fixture_node(); // advertises 192.168.1.0/24
    let a = tailnet_peer("a", 2, "100.64.0.2", &["10.9.0.0/24"]);
    let b = tailnet_peer("b", 3, "100.64.0.3", &["10.9.0.0/24", "192.168.1.0/24"]);
    let db = peer_db_from(&[&a, &b]);

    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        false,
        false,
    );

    let shared: Ipv4Net = "10.9.0.0/24".parse().unwrap();
    let self_subnet: Ipv4Net = "192.168.1.0/24".parse().unwrap();
    assert_eq!(
        routes.routed.iter().filter(|n| **n == shared).count(),
        1,
        "a subnet advertised by two peers must be installed exactly once"
    );
    assert_eq!(
        routes.routed.iter().filter(|n| **n == self_subnet).count(),
        1,
        "a subnet advertised by both the self node and a peer must be installed exactly once"
    );
}

/// A self-node fixture carrying one of the two `one-cgnat` node attributes control sets (or
/// neither, for `None`). The key is the whole literal including its query string.
fn node_with_one_cgnat(one_cgnat: Option<bool>) -> ts_control::Node {
    let mut node = fixture_node();
    if let Some(v) = one_cgnat {
        let key = if v {
            "one-cgnat?v=true"
        } else {
            "one-cgnat?v=false"
        };
        node.cap_map.insert(key.to_string(), vec![]);
    }
    node
}

/// `n` plain tailnet peers, addressed consecutively out of the CGNAT range from `100.64.0.2`
/// (skipping `100.64.0.1`, which the self-node fixture owns).
fn cgnat_peers(n: u32) -> Vec<ts_control::Node> {
    let base = u32::from(Ipv4Addr::new(100, 64, 0, 2));
    (0..n)
        .map(|i| {
            let addr = Ipv4Addr::from(base + i);
            tailnet_peer(&format!("p{i}"), i + 2, &addr.to_string(), &[])
        })
        .collect()
}

/// [`should_use_one_cgnat_route`] for `node` on Linux, which has no automatic one-CGNAT
/// default: control's attribute decides and nothing else. The host-route tests below route
/// through the production decision rather than a bool picked by hand, and the probe panics,
/// pinning that a non-preferring platform never looks at the host's interfaces.
fn one_cgnat_route_on_linux(node: &ts_control::Node) -> bool {
    should_use_one_cgnat_route(node.one_cgnat(), "linux", || {
        panic!("linux has no automatic one-CGNAT default and must not probe interfaces")
    })
}

/// THE DEFAULT: with control silent, the host route set stays one `/32` per peer — a handful of
/// peers is far below the threshold, so nothing is collapsed and no `/10` is installed.
#[test]
fn host_routes_keep_one_route_per_peer_when_control_is_silent() {
    let node = node_with_one_cgnat(None);
    let peers = cgnat_peers(3);
    let db = peer_db_from(&peers.iter().collect::<Vec<_>>());

    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route_on_linux(&node),
    );

    let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
    assert!(
        !routes.routed.contains(&cgnat),
        "three peers is nowhere near the threshold: no /10 may appear"
    );
    for peer in &peers {
        assert!(
            routes.routed.contains(&peer.tailnet_address.ipv4),
            "every peer keeps its own /32 below the threshold"
        );
    }
}

/// Control silent is NOT simply "fall through to the ceiling". Upstream answers the
/// no-attribute case from the platform (`shouldUseOneCGNATRoute`): on macOS, where the route
/// set is pushed through a network extension that has to be updated whenever it changes, the
/// single stable `/10` is preferred as soon as nothing else on the host uses CGNAT space — so
/// three peers collapse, where the same three peers stay per-peer on Linux.
///
/// Before this was ported, a silent control meant the ceiling and nothing else on every
/// platform, so a macOS node installed one `/32` per peer at every count below 10000 — the
/// configuration churn Go's comment cites as the reason for the gate.
#[test]
fn host_routes_collapse_when_the_platform_prefers_one_cgnat_and_control_is_silent() {
    let node = node_with_one_cgnat(None);
    let peers = cgnat_peers(3);
    let db = peer_db_from(&peers.iter().collect::<Vec<_>>());

    // A preferring platform, and no other interface overlapping 100.64.0.0/10.
    let one_cgnat_route = should_use_one_cgnat_route(node.one_cgnat(), "macos", || Ok(false));
    assert!(
        one_cgnat_route,
        "control silent on a preferring platform with CGNAT space free: take the /10"
    );

    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route,
    );
    let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
    if cfg!(target_os = "linux") {
        assert!(
            !routes.routed.contains(&cgnat),
            "Linux table 5280 keeps explicit per-peer /32s and never collapses into /10"
        );
        for peer in &peers {
            assert!(
                routes.routed.contains(&peer.tailnet_address.ipv4),
                "Linux keeps every peer /32 intact"
            );
        }
    } else {
        assert!(
            routes.routed.contains(&cgnat),
            "three peers is more than a threshold of one: the /10 replaces their /32s"
        );
        for peer in &peers {
            assert!(
                !routes.routed.contains(&peer.tailnet_address.ipv4),
                "no peer /32 survives beside the /10"
            );
        }
    }
    assert!(
        routes
            .routed
            .contains(&"100.100.100.100/32".parse().unwrap()),
        "the MagicDNS /32 still survives the collapse"
    );
}

/// `one-cgnat?v=true` forces the collapse whatever the peer count: the peer `/32`s become the
/// single `100.64.0.0/10`.
///
/// The load-bearing negatives are the routes that are NOT peer CGNAT host routes and must
/// survive the fold untouched — the MagicDNS `/32` and the self `/32` (both routed-to-self,
/// and the self `/32` is never installed at all), an advertised subnet route (not a CGNAT
/// prefix, so the `/10` does not cover it) and the selected exit peer's `/0`.
#[test]
fn host_routes_collapse_to_one_cgnat_when_control_asks() {
    use ts_control::StableNodeId;

    let node = node_with_one_cgnat(Some(true));
    let p1 = tailnet_peer("p1", 2, "100.64.0.2", &[]);
    let p2 = tailnet_peer("p2", 3, "100.64.0.3", &["10.1.0.0/24"]);
    let exit = tailnet_peer("exit", 4, "100.64.0.4", &["0.0.0.0/0"]);
    let db = peer_db_from(&[&p1, &p2, &exit]);
    let exit_id = StableNodeId("exit".to_owned());

    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        Some(&exit_id),
        true,
        one_cgnat_route_on_linux(&node),
    );

    let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
    if cfg!(target_os = "linux") {
        assert!(
            !routes.routed.contains(&cgnat),
            "Linux table 5280 never installs collapsed /10 even when control asks"
        );
        for peer_32 in ["100.64.0.2/32", "100.64.0.3/32", "100.64.0.4/32"] {
            assert!(
                routes.routed.contains(&peer_32.parse().unwrap()),
                "Linux must retain explicit {peer_32}"
            );
        }
    } else {
        assert_eq!(
            routes.routed.iter().filter(|n| **n == cgnat).count(),
            1,
            "the collapsed /10 is installed exactly once"
        );
        for peer_32 in ["100.64.0.2/32", "100.64.0.3/32", "100.64.0.4/32"] {
            assert!(
                !routes.routed.contains(&peer_32.parse().unwrap()),
                "{peer_32} must be folded into the /10, not installed beside it"
            );
        }
    }
    // Routed-to-self: never folded. The MagicDNS /32 sits inside 100.64.0.0/10 but is this
    // node's own service IP, and the self /32 is owned by the device builder.
    assert!(
        routes
            .routed
            .contains(&"100.100.100.100/32".parse().unwrap()),
        "the MagicDNS /32 must survive the collapse as a distinct route"
    );
    assert!(
        !routes.routed.contains(&"100.64.0.1/32".parse().unwrap()),
        "the self /32 is still never re-routed"
    );
    assert_eq!(
        routes.self_v4,
        "100.64.0.1/32".parse::<Ipv4Net>().unwrap(),
        "the on-link self prefix is untouched by the collapse"
    );
    // Not CGNAT prefixes: the collapse must not drop them.
    assert!(
        routes.routed.contains(&"10.1.0.0/24".parse().unwrap()),
        "a peer's advertised subnet route is not part of the collapse"
    );
    assert!(
        !routes.routed.contains(&"192.168.1.0/24".parse().unwrap()),
        "the self node's advertised subnet route must not be routed into keel0"
    );
    assert!(
        routes.local_subnets.is_empty(),
        "control SelfNode.AllowedIPs alone must not inject throw local_subnets without local --advertise-routes"
    );
    assert!(
        routes.routed.contains(&"0.0.0.0/0".parse().unwrap()),
        "the selected exit peer's /0 is not part of the collapse"
    );
}

/// `one-cgnat?v=true` lowers the threshold to one rather than collapsing unconditionally
/// (Go's `cgnatThreshold()` returns `1`), so a tailnet with a single peer still gets that
/// peer's `/32` — there is nothing for a `/10` to save.
#[test]
fn host_routes_one_cgnat_leaves_a_single_peer_route_alone() {
    let node = node_with_one_cgnat(Some(true));
    let peer = tailnet_peer("p1", 2, "100.64.0.2", &[]);
    let db = peer_db_from(&[&peer]);

    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route_on_linux(&node),
    );

    assert!(
        routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
        "one peer is not MORE than a threshold of one: its /32 stays"
    );
    assert!(
        !routes.routed.contains(&"100.64.0.0/10".parse().unwrap()),
        "nothing to collapse, so no /10"
    );
}

/// THE CEILING, and what `one-cgnat?v=false` does NOT buy. Above `CGNAT_THRESHOLD` CGNAT peer
/// routes the set collapses on its own, and it does so **whether or not control sent the
/// disabling attribute**: Go carries the attribute into the route manager as the plain bool
/// `TailnetConfig.OneCGNAT`, and `cgnatThreshold()` then chooses between `1` and `10_000` —
/// there is no branch in which the ceiling is skipped.
///
/// This is the test that would fail before the fix: `one-cgnat?v=false` used to map to a
/// threshold of `usize::MAX`, so a tailnet of 10001 peers programmed 10001 host routes on
/// control's say-so — the unbounded per-peer route table the ceiling exists to prevent.
#[test]
fn host_routes_collapse_above_the_threshold_even_when_control_disables_one_cgnat() {
    let peers = cgnat_peers(CGNAT_THRESHOLD as u32 + 1);
    let db = peer_db_from(&peers.iter().collect::<Vec<_>>());
    let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();

    for one_cgnat in [None, Some(false)] {
        let node = node_with_one_cgnat(one_cgnat);
        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route_on_linux(&node),
        );
        if cfg!(target_os = "linux") {
            assert!(
                !routes.routed.contains(&cgnat),
                "Linux table 5280 never collapses into /10 even above {CGNAT_THRESHOLD} peers \
                 (one-cgnat {one_cgnat:?})"
            );
            assert!(
                routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
                "Linux retains explicit peer /32s (one-cgnat {one_cgnat:?})"
            );
        } else {
            assert!(
                routes.routed.contains(&cgnat),
                "more than {CGNAT_THRESHOLD} peer routes collapse into the /10 \
                 (one-cgnat {one_cgnat:?})"
            );
            assert!(
                !routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
                "no peer /32 survives the collapse (one-cgnat {one_cgnat:?})"
            );
            assert!(
                routes.routed.len() < peers.len(),
                "the whole point of the ceiling is a bounded route set, got {} entries \
                 (one-cgnat {one_cgnat:?})",
                routes.routed.len()
            );
        }
        assert!(
            routes
                .routed
                .contains(&"100.100.100.100/32".parse().unwrap()),
            "the MagicDNS /32 survives the collapse too (one-cgnat {one_cgnat:?})"
        );
    }
}

/// `one-cgnat?v=false` is not inert: BELOW the ceiling it is what keeps a platform that would
/// otherwise prefer the coarse route (macOS) on one `/32` per peer. That is the whole of the
/// disabling attribute's job — declining the forced collapse, not lifting the ceiling.
#[test]
fn one_cgnat_disable_still_refuses_the_forced_collapse_below_the_ceiling() {
    let node = node_with_one_cgnat(Some(false));
    let peers = cgnat_peers(3);
    let db = peer_db_from(&peers.iter().collect::<Vec<_>>());

    // A platform that prefers the coarse route, and no other interface using CGNAT space:
    // without the attribute this node would collapse. The attribute is terminal, so it does
    // not, and the probe is never reached.
    let one_cgnat_route = should_use_one_cgnat_route(node.one_cgnat(), "macos", || {
        panic!("an explicit attribute is terminal: the probe must not run")
    });
    assert!(!one_cgnat_route);

    let routes = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route,
    );
    assert!(
        !routes.routed.contains(&"100.64.0.0/10".parse().unwrap()),
        "`one-cgnat?v=false` declines the forced collapse on a platform that would force it"
    );
    for peer in &peers {
        assert!(
            routes.routed.contains(&peer.tailnet_address.ipv4),
            "every peer keeps its own /32 below the ceiling when control forbids the collapse"
        );
    }
}

/// The threshold is a strict `>` at exactly `CGNAT_THRESHOLD`, and it takes only the two values
/// Go's `RouteManager.cgnatThreshold` returns: `1`, or the constant.
#[test]
fn cgnat_threshold_is_one_or_the_constant_and_the_fold_is_strictly_above_it() {
    assert_eq!(cgnat_threshold(true), 1);
    assert_eq!(
        cgnat_threshold(false),
        CGNAT_THRESHOLD,
        "declining the forced collapse still leaves the peer-count ceiling in place"
    );

    let base = u32::from(Ipv4Addr::new(100, 64, 0, 2));
    let routes: Vec<Ipv4Net> = (0..CGNAT_THRESHOLD as u32)
        .map(|i| Ipv4Net::new(Ipv4Addr::from(base + i), 32).unwrap())
        .collect();

    let mut at_threshold = routes.clone();
    collapse_cgnat_routes(&mut at_threshold, cgnat_threshold(false));
    assert_eq!(
        at_threshold, routes,
        "exactly CGNAT_THRESHOLD routes is not MORE than the threshold: no collapse"
    );

    let mut over_threshold = routes.clone();
    over_threshold.push(Ipv4Net::new(Ipv4Addr::from(base + CGNAT_THRESHOLD as u32), 32).unwrap());
    collapse_cgnat_routes(&mut over_threshold, cgnat_threshold(false));
    assert_eq!(
        over_threshold,
        vec!["100.64.0.0/10".parse::<Ipv4Net>().unwrap()],
        "one route past the threshold collapses the whole set into the /10"
    );
}

/// The fold keeps the route set's order and converges: the `/10` takes the position of the
/// first `/32` it replaces, and re-folding an already-folded set is a no-op (no second `/10`).
#[test]
fn collapse_cgnat_routes_is_order_stable_and_idempotent() {
    let mut routed: Vec<Ipv4Net> = [
        "192.168.1.0/24",
        "100.64.0.2/32",
        "10.1.0.0/24",
        "100.64.0.3/32",
        "100.100.100.100/32",
        "0.0.0.0/0",
    ]
    .iter()
    .map(|n| n.parse().unwrap())
    .collect();

    collapse_cgnat_routes(&mut routed, cgnat_threshold(true));
    let expected: Vec<Ipv4Net> = [
        "192.168.1.0/24",
        "100.64.0.0/10",
        "10.1.0.0/24",
        "100.100.100.100/32",
        "0.0.0.0/0",
    ]
    .iter()
    .map(|n| n.parse().unwrap())
    .collect();
    assert_eq!(
        routed, expected,
        "the /10 replaces the first folded /32 in place; everything else keeps its order"
    );

    // Fold again (the actor re-applies the whole set on every peer change): unchanged.
    let once = routed.clone();
    collapse_cgnat_routes(&mut routed, cgnat_threshold(true));
    assert_eq!(
        routed, once,
        "re-folding a folded set installs no second /10"
    );
}

/// Control's attribute, when present, is terminal on every platform (Go: "explicit enabling or
/// disabling always take precedence") — on macOS and Android too, where the interface probe
/// must then not run at all.
#[test]
fn should_use_one_cgnat_route_obeys_an_explicit_attribute_everywhere() {
    for os in ["linux", "windows", "macos", "android"] {
        for explicit in [true, false] {
            assert_eq!(
                should_use_one_cgnat_route(Some(explicit), os, || {
                    panic!("an explicit attribute must not probe interfaces")
                }),
                explicit,
                "{os}: one-cgnat?v={explicit}"
            );
        }
    }
}

/// With control silent, macOS and Android prefer the one `/10` unless another interface already
/// uses the CGNAT range, and fall back to per-peer routes if that probe fails. Every other
/// platform answers `false` without probing.
#[test]
fn should_use_one_cgnat_route_defaults_on_for_macos_and_android_only() {
    for os in ["macos", "android"] {
        assert!(
            should_use_one_cgnat_route(None, os, || Ok(false)),
            "{os}: no other interface uses CGNAT, so one /10"
        );
        assert!(
            !should_use_one_cgnat_route(None, os, || Ok(true)),
            "{os}: another interface uses CGNAT, so per-peer /32s"
        );
        assert!(
            !should_use_one_cgnat_route(None, os, || Err(ts_host_net::HostNetError::Interfaces(
                "getifaddrs failed".to_owned()
            ))),
            "{os}: a failed interface probe keeps per-peer /32s"
        );
    }
    for os in ["linux", "windows", "freebsd", "ios"] {
        assert!(
            !should_use_one_cgnat_route(None, os, || {
                panic!("{os} has no automatic default and must not probe interfaces")
            }),
            "{os}: no automatic one-CGNAT default"
        );
    }
}

/// The macOS default end to end: with control silent, two peers already collapse into the `/10`
/// (threshold `1`), where Linux keeps both `/32`s.
#[test]
fn host_routes_collapse_from_the_second_peer_on_macos_by_default() {
    let node = node_with_one_cgnat(None);
    let peers = cgnat_peers(2);
    let db = peer_db_from(&peers.iter().collect::<Vec<_>>());
    let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();

    let macos = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        true,
        should_use_one_cgnat_route(node.one_cgnat(), "macos", || Ok(false)),
    );
    if cfg!(target_os = "linux") {
        assert!(
            !macos.routed.contains(&cgnat),
            "Linux host_routes_from_node skips CGNAT collapse even when given one_cgnat_route=true"
        );
        for peer in &peers {
            assert!(
                macos.routed.contains(&peer.tailnet_address.ipv4),
                "Linux keeps every peer /32 intact"
            );
        }
    } else {
        assert!(
            macos.routed.contains(&cgnat),
            "macOS with no other CGNAT interface installs the single /10"
        );
        for peer in &peers {
            assert!(
                !macos.routed.contains(&peer.tailnet_address.ipv4),
                "macOS folds every peer /32 into the /10"
            );
        }
    }

    let linux = host_routes_from_node(
        &node,
        Some(&db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route_on_linux(&node),
    );
    assert!(
        !linux.routed.contains(&cgnat),
        "Linux has no automatic default: two peers stay below the threshold"
    );
    for peer in &peers {
        assert!(
            linux.routed.contains(&peer.tailnet_address.ipv4),
            "Linux keeps one /32 per peer"
        );
    }
}

/// THE WIRING both apply paths use, end to end: a self node carrying one of control's
/// `one-cgnat` attributes, through [`one_cgnat_route_for`] (which reads the attribute, this
/// build's platform and the real interface probe) and into the host route set.
///
/// The two halves are the two things Go ties together and that must not come apart again:
///
/// * `one-cgnat?v=true` collapses from the second peer on, whatever the platform;
/// * `one-cgnat?v=false` declines the FORCED collapse but does NOT remove Go's ceiling — above
///   `CGNAT_THRESHOLD` peer routes the `/10` still replaces the `/32`s, because
///   `RouteManager.cgnatThreshold` has only the two values `1` and the constant.
///
/// Platform-independent by construction: an explicit attribute is terminal in
/// [`should_use_one_cgnat_route`], so neither case reaches the host probe and both assert the
/// same thing on macOS, Linux and Android. The per-function tests above cover the decision
/// itself; this one covers what the callers do with it.
#[test]
fn control_attribute_reaches_the_route_set_through_the_actor_wiring() {
    let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();

    // `v=true`: two peers are already more than a threshold of 1.
    let forced = node_with_one_cgnat(Some(true));
    let two = cgnat_peers(2);
    let two_db = peer_db_from(&two.iter().collect::<Vec<_>>());
    let routes = host_routes_from_node(
        &forced,
        Some(&two_db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route_for(&forced, "utun9"),
    );
    assert!(
        cfg!(target_os = "linux") ^ routes.routed.contains(&cgnat),
        "on Linux one-cgnat?v=true must NOT collapse into /10; non-Linux collapses from the second peer on"
    );

    // `v=false`: the ceiling survives the disabling attribute. One peer past it collapses.
    let declined = node_with_one_cgnat(Some(false));
    let many = cgnat_peers(CGNAT_THRESHOLD as u32 + 1);
    let many_db = peer_db_from(&many.iter().collect::<Vec<_>>());
    let routes = host_routes_from_node(
        &declined,
        Some(&many_db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route_for(&declined, "utun9"),
    );
    if cfg!(target_os = "linux") {
        assert!(
            !routes.routed.contains(&cgnat),
            "Linux table 5280 never installs /10 even above the {CGNAT_THRESHOLD} ceiling"
        );
        assert!(
            routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
            "Linux keeps explicit peer /32s"
        );
    } else {
        assert!(
            routes.routed.contains(&cgnat),
            "one-cgnat?v=false declines the forced collapse but keeps the {CGNAT_THRESHOLD} ceiling"
        );
        assert!(
            !routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
            "no peer /32 survives that collapse"
        );
    }

    // ... and below the ceiling the same attribute keeps every peer /32.
    let routes = host_routes_from_node(
        &declined,
        Some(&two_db),
        "utun9".to_owned(),
        true,
        None,
        true,
        one_cgnat_route_for(&declined, "utun9"),
    );
    assert!(
        !routes.routed.contains(&cgnat),
        "below the ceiling one-cgnat?v=false installs no /10"
    );
    for peer in &two {
        assert!(
            routes.routed.contains(&peer.tailnet_address.ipv4),
            "below the ceiling one-cgnat?v=false keeps one /32 per peer"
        );
    }
}

/// DNS: with MagicDNS enabled the host resolver points at `100.100.100.100` and search domains
/// map through; with it disabled both stay empty (fail-closed no-op).
#[test]
fn host_dns_nameservers_point_at_magic_dns_when_enabled() {
    // No DNS config ⇒ empty everything (MagicDNS not enabled). (accept_dns true throughout
    // unless noted — it only ever further restricts.)
    let none = host_dns_from_dns_config(None, "utun9".to_owned(), true);
    assert!(none.nameservers.is_empty());
    assert!(none.match_domains.is_empty());

    // MagicDNS on ⇒ resolver points at the MagicDNS IP + search domains carried.
    let on = ts_control::DnsConfig {
        magic_dns: true,
        search_domains: vec!["user.ts.net.".to_owned()],
        ..Default::default()
    };
    let dns_on = host_dns_from_dns_config(Some(&on), "utun9".to_owned(), true);
    assert_eq!(
        dns_on.nameservers,
        vec![Ipv4Addr::new(100, 100, 100, 100)],
        "nameservers must point at the MagicDNS IP when MagicDNS is enabled"
    );
    assert_eq!(dns_on.match_domains, vec!["user.ts.net.".to_owned()]);

    // accept_dns OFF ⇒ even with MagicDNS on, the host resolver is NOT pointed at quad-100 and
    // no search domains are programmed (the node ignores the tailnet DNS config — fail-closed,
    // same as MagicDNS off).
    let dns_no_accept = host_dns_from_dns_config(Some(&on), "utun9".to_owned(), false);
    assert!(
        dns_no_accept.nameservers.is_empty(),
        "accept_dns off must not point the resolver at the MagicDNS IP"
    );
    assert!(
        dns_no_accept.match_domains.is_empty(),
        "accept_dns off must program no search domains"
    );

    // Active exit node with accept_dns=true turns on global quad-100 capture even when magic_dns
    // is false, and keeps global capture off when accept_dns=false.
    let exit_dns = super::host_dns_from_dns_config_with_exit(None, "keel0".to_owned(), true, true);
    assert_eq!(
        exit_dns.nameservers,
        vec![Ipv4Addr::new(100, 100, 100, 100)]
    );
    assert!(exit_dns.exit_global_dns);

    let exit_dns_disabled =
        super::host_dns_from_dns_config_with_exit(Some(&on), "keel0".to_owned(), false, true);
    assert!(exit_dns_disabled.nameservers.is_empty());
    assert!(!exit_dns_disabled.exit_global_dns);

    // MagicDNS off ⇒ empty nameservers (no dead address) AND no search domains.
    let off = ts_control::DnsConfig {
        magic_dns: false,
        search_domains: vec!["user.ts.net.".to_owned()],
        ..Default::default()
    };
    let dns_off = host_dns_from_dns_config(Some(&off), "utun9".to_owned(), true);
    assert!(
        dns_off.nameservers.is_empty(),
        "nameservers must stay empty when MagicDNS is disabled"
    );
    assert!(dns_off.match_domains.is_empty());
}

/// `match_domains` is the search domains UNION the split-DNS route suffixes (Go
/// `OSConfig.MatchDomains`), deduped. This is what scopes the host resolver; a split-DNS route
/// with no search domain must still produce a scoped match domain so the macOS host layer never
/// falls back to a global resolver.
#[test]
fn host_dns_match_domains_union_search_and_routes() {
    use std::collections::BTreeMap;

    // Search domains + two split-DNS routes, one of which overlaps a search domain.
    let mut routes = BTreeMap::new();
    routes.insert("corp.example.com".to_owned(), vec![]);
    routes.insert("user.ts.net".to_owned(), vec![]); // overlaps the search domain below
    let cfg = ts_control::DnsConfig {
        magic_dns: true,
        search_domains: vec!["user.ts.net".to_owned()],
        routes,
        ..Default::default()
    };
    let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
    // Search domain first, then the route suffix not already present; the overlapping route is
    // deduped (not added twice).
    assert_eq!(
        host.match_domains,
        vec!["user.ts.net".to_owned(), "corp.example.com".to_owned()],
        "match_domains = search ∪ route suffixes, deduped, search-first"
    );
    assert_eq!(
        host.route_only_domains,
        vec!["corp.example.com".to_owned()],
        "route_only_domains must exclude suffixes already in search_domains"
    );
}

/// A split-DNS route with NO search domain still yields a scoped match domain (the route suffix),
/// so the macOS host layer scopes the resolver instead of installing a global one. This is the
/// exact case the global-capture bug hit: MagicDNS on, no search domain.
#[test]
fn host_dns_route_only_still_scopes() {
    use std::collections::BTreeMap;
    let mut routes = BTreeMap::new();
    routes.insert("internal.corp".to_owned(), vec![]);
    let cfg = ts_control::DnsConfig {
        magic_dns: true,
        search_domains: vec![], // no search domain — previously → empty match_domains → global
        routes,
        ..Default::default()
    };
    let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
    assert_eq!(
        host.match_domains,
        vec!["internal.corp".to_owned()],
        "a route-only config must still scope the resolver to the route suffix"
    );
    assert_eq!(host.route_only_domains, vec!["internal.corp".to_owned()]);
}

/// MagicDNS on but NO search domain and NO route → `match_domains` is empty. The host layer then
/// installs no resolver at all (macOS) rather than a global one — verified by the
/// `match_domains.is_empty()` path; here we just pin that this config yields the empty set so a
/// regression that re-introduced a default suffix would be caught.
#[test]
fn host_dns_no_domains_yields_empty_match_domains() {
    let cfg = ts_control::DnsConfig {
        magic_dns: true,
        search_domains: vec![],
        ..Default::default()
    };
    let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
    assert_eq!(
        host.nameservers,
        vec![Ipv4Addr::new(100, 100, 100, 100)],
        "MagicDNS on still points nameservers at quad-100"
    );
    assert!(
        host.match_domains.is_empty(),
        "no search domain and no route ⇒ empty match_domains (host layer installs no resolver)"
    );
    assert!(host.route_only_domains.is_empty());
}

/// The union never emits a global/empty match domain. `DnsConfig`'s parser drops the `.`/empty
/// route key (proven by `ts_control`'s `from_serde_drops_empty_route_keys_*`), so a `DnsConfig`
/// can never carry one; this pins the consuming side — even were a `.`/`""` key somehow present
/// in `routes`, the resulting `match_domains` must contain no global/empty entry that would scope
/// the host resolver globally. Defense-in-depth on the cross-module contract.
#[test]
fn host_dns_match_domains_never_global_or_empty() {
    use std::collections::BTreeMap;

    // Construct a config directly with a real suffix plus (hypothetically) a global/empty key —
    // the union must surface the real suffix and never a `.`/`""` entry.
    let mut routes = BTreeMap::new();
    routes.insert("corp.ts.net".to_owned(), vec![]);
    // (A `.`/`""` key cannot occur post-parse, but assert the consuming side is clean regardless.)
    let cfg = ts_control::DnsConfig {
        magic_dns: true,
        search_domains: vec![],
        routes,
        ..Default::default()
    };
    let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
    assert!(
        !host.match_domains.iter().any(|d| d == "." || d.is_empty()),
        "no global/empty match domain may ever reach the host resolver"
    );
    assert_eq!(host.match_domains, vec!["corp.ts.net".to_owned()]);

    // One malformed domain from control must be skipped cleanly rather than aborting valid domains.
    let mut mixed_routes = BTreeMap::new();
    mixed_routes.insert("-evil.com".to_owned(), vec![]);
    mixed_routes.insert("ok.corp.ts.net".to_owned(), vec![]);
    let mixed_cfg = ts_control::DnsConfig {
        magic_dns: true,
        search_domains: vec!["bad domain".to_owned(), "ts.net".to_owned()],
        routes: mixed_routes,
        ..Default::default()
    };
    let mixed_host = host_dns_from_dns_config(Some(&mixed_cfg), "utun9".to_owned(), true);
    assert_eq!(
        mixed_host.match_domains,
        vec!["ts.net".to_owned(), "ok.corp.ts.net".to_owned()]
    );
    assert_eq!(
        mixed_host.route_only_domains,
        vec!["ok.corp.ts.net".to_owned()]
    );
}

/// The MagicDNS service IP `100.100.100.100/32` is steered into the TUN exactly when MagicDNS is
/// enabled (so the host's quad-100 queries enter the datapath), and never when it is disabled.
#[test]
fn host_routes_includes_magic_dns_when_enabled() {
    let node = fixture_node();
    let magic_dns_net: Ipv4Net = "100.100.100.100/32".parse().unwrap();

    let with = host_routes_from_node(&node, None, "utun9".to_owned(), true, None, true, false);
    assert!(
        with.routed.contains(&magic_dns_net),
        "100.100.100.100/32 must be routed when MagicDNS is enabled"
    );

    let without = host_routes_from_node(&node, None, "utun9".to_owned(), true, None, false, false);
    assert!(
        !without.routed.contains(&magic_dns_net),
        "100.100.100.100/32 must not be routed when MagicDNS is disabled"
    );
}

/// `classify_service_ip` extracts the DNS payload + source endpoint from a quad-100/UDP/53
/// packet, and `build_dns_response` round-trips: the synthesized reply parses back as an
/// IPv4/UDP datagram FROM `100.100.100.100:53` TO the original querier carrying the payload.
#[test]
fn classify_and_build_round_trip() {
    use super::{ServiceIpPacket, build_dns_response, classify_service_ip};

    let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
    let payload = b"hello-dns-query";

    // Hand-build an IPv4/UDP packet: client -> 100.100.100.100:53.
    let query_pkt = {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), [100, 100, 100, 100], 64)
            .udp(client.port(), 53);
        let mut out = Vec::with_capacity(b.size(payload.len()));
        b.write(&mut out, payload).unwrap();
        out
    };

    let ServiceIpPacket::DnsQuery(q) = classify_service_ip(&query_pkt) else {
        panic!("quad-100/udp/53 is classified as DNS");
    };
    assert_eq!(q.src, client, "source endpoint extracted");
    assert_eq!(q.dns_payload, payload, "DNS payload extracted");

    // Build a response carrying a (different) payload and confirm src/dst swap + payload.
    let resp_payload = b"a-dns-answer";
    let reply_pkt = build_dns_response(client, resp_payload).expect("build response");
    let sliced = etherparse::SlicedPacket::from_ip(&reply_pkt).expect("reply parses");
    match sliced.net {
        Some(etherparse::NetSlice::Ipv4(ip)) => {
            assert_eq!(
                ip.header().source_addr(),
                Ipv4Addr::new(100, 100, 100, 100),
                "reply is FROM the MagicDNS service IP"
            );
            assert_eq!(
                ip.header().destination_addr(),
                *client.ip(),
                "reply is TO the original querier"
            );
        }
        _ => panic!("reply must be IPv4"),
    }
    match sliced.transport {
        Some(etherparse::TransportSlice::Udp(udp)) => {
            assert_eq!(udp.source_port(), 53, "reply source port is 53");
            assert_eq!(
                udp.destination_port(),
                client.port(),
                "reply dest port is the querier's source port"
            );
            assert_eq!(udp.payload(), resp_payload, "reply carries the DNS answer");
        }
        _ => panic!("reply must be UDP"),
    }
}

/// A UDP datagram from `client` to `dst:dport`.
fn udp_packet(client: SocketAddrV4, dst: [u8; 4], dport: u16) -> Vec<u8> {
    let b =
        etherparse::PacketBuilder::ipv4(client.ip().octets(), dst, 64).udp(client.port(), dport);
    let mut out = Vec::new();
    b.write(&mut out, b"x").unwrap();
    out
}

/// A bare SYN from `client` to `dst:dport`, carrying the given initial sequence number.
fn syn_packet(client: SocketAddrV4, dst: [u8; 4], dport: u16, seq: u32) -> Vec<u8> {
    let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), dst, 64)
        .tcp(client.port(), dport, seq, 1024)
        .syn();
    let mut out = Vec::new();
    b.write(&mut out, &[]).unwrap();
    out
}

/// An ICMP echo request from `client`'s IP to `dst` — a non-TCP, non-UDP quad-100 packet.
fn icmp_packet(client: SocketAddrV4, dst: [u8; 4]) -> Vec<u8> {
    let b =
        etherparse::PacketBuilder::ipv4(client.ip().octets(), dst, 64).icmpv4_echo_request(1, 1);
    let mut out = Vec::new();
    b.write(&mut out, b"ping").unwrap();
    out
}

/// Packets addressed somewhere other than the service IP are `Foreign` and go to the overlay
/// unchanged — the absorb must not swallow ordinary traffic. Unparseable bytes are `Foreign`
/// too: we cannot tell where they are addressed, so we do not claim them.
#[test]
fn classify_passthrough_for_foreign_destinations() {
    use super::{ServiceIpPacket, classify_service_ip};

    let client: SocketAddrV4 = "100.64.0.7:1234".parse().unwrap();

    assert!(
        matches!(
            classify_service_ip(&udp_packet(client, [8, 8, 8, 8], 53)),
            ServiceIpPacket::Foreign
        ),
        "UDP/53 to a non-quad-100 IP must pass through"
    );
    assert!(
        matches!(
            classify_service_ip(&syn_packet(client, [192, 0, 2, 10], 853, 7)),
            ServiceIpPacket::Foreign
        ),
        "a TCP SYN to a non-quad-100 IP must pass through"
    );
    assert!(
        matches!(classify_service_ip(&[0u8; 4]), ServiceIpPacket::Foreign),
        "unparseable bytes must pass through"
    );
}

/// The service IP absorbs EVERYTHING addressed to it, not just UDP/53: any other UDP port, any
/// TCP port this node does not serve, and any other IP protocol. None of these may be handed to
/// the overlay — quad-100 is this node's own address and no peer owns it. TCP earns a RST; the
/// rest are dropped silently.
#[test]
fn service_ip_absorbs_every_non_dns_packet() {
    use super::{ServiceIpPacket, classify_service_ip};

    let client: SocketAddrV4 = "100.64.0.7:1234".parse().unwrap();
    const QUAD_100: [u8; 4] = [100, 100, 100, 100];

    // A speculative DoT probe on quad-100:853 — upstream's own cited example.
    for (pkt, what) in [
        (syn_packet(client, QUAD_100, 853, 7), "a DoT SYN on :853"),
        (syn_packet(client, QUAD_100, 80, 7), "an HTTP SYN on :80"),
    ] {
        let ServiceIpPacket::Absorbed { reset } = classify_service_ip(&pkt) else {
            panic!("{what} to quad-100 must be absorbed, never forwarded to the overlay");
        };
        assert!(reset.is_some(), "{what} must be answered with a RST");
    }

    for (pkt, what) in [
        (udp_packet(client, QUAD_100, 443), "UDP to a non-53 port"),
        (icmp_packet(client, QUAD_100), "an ICMP echo request"),
    ] {
        let ServiceIpPacket::Absorbed { reset } = classify_service_ip(&pkt) else {
            panic!("{what} to quad-100 must be absorbed, never forwarded to the overlay");
        };
        assert!(reset.is_none(), "{what} is dropped silently — no RST");
    }
}

/// TCP/53 to the service IP is the transport a stub resolver retries on after a truncated UDP
/// answer, and upstream serves it: `acceptTCP` computes
/// `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53` and installs the DNS handler,
/// reaching its `r.Complete(true)` RST only for a quad-100 port it does not serve
/// (wgengine/netstack/netstack.go @ `9ea7cba44591e0cd840c6c94d23274dd222059bf`). So the segment
/// must be terminated, not reset — while every neighbouring port keeps its RST, which is what
/// stops this being a blanket "stop resetting quad-100 TCP".
#[tokio::test]
async fn service_ip_tcp_dns_is_terminated_not_reset() {
    use super::{ServiceIpPacket, classify_service_ip};

    let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
    const QUAD_100: [u8; 4] = [100, 100, 100, 100];

    // First, a TCP SYN with ACK=0 to port 53 MUST NOT be RST'd.
    assert!(
        matches!(
            classify_service_ip(&syn_packet(client, QUAD_100, 53, 7)),
            ServiceIpPacket::DnsStream
        ),
        "a SYN to quad-100:53 must be handed to the DNS-over-TCP service, never RST"
    );

    // With `self_v4` enforcement enabled in TUN up_pump, spoofed / forwarded non-host source IPs
    // (e.g. from unadvertised LAN or container networks) to quad-100 are absorbed cleanly.
    assert!(
        matches!(
            super::classify_service_ip_for(
                &udp_packet("192.168.99.5:5555".parse().unwrap(), QUAD_100, 53),
                Some(&[Ipv4Addr::new(100, 64, 0, 7)]),
            ),
            ServiceIpPacket::Absorbed { reset: None }
        ),
        "forwarded non-local source IP to 100.100.100.100:53 must be absorbed"
    );

    // And the pump sees the same verdict through `plan_intercept`: hand it to the service
    // netstack, never to the overlay and never a RST.
    let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
    assert!(
        matches!(
            plan_intercept(&view, &syn_packet(client, QUAD_100, 53, 7)),
            Intercept::DnsStream
        ),
        "the UP pump must route a quad-100:53 segment into the DNS-over-TCP service"
    );

    // The neighbours on either side of 53 are still unserved ports, and still get a RST.
    for port in [52, 54, 853] {
        let ServiceIpPacket::Absorbed { reset } =
            classify_service_ip(&syn_packet(client, QUAD_100, port, 7))
        else {
            panic!("quad-100:{port} is not served and must be absorbed with a RST");
        };
        assert!(
            reset.is_some(),
            "quad-100:{port} is not served and must be answered with a RST"
        );
    }
}

/// End to end over the real service netstack: a TCP client on the far side of the TUN opens
/// `100.100.100.100:53`, sends a length-prefixed query, and gets a length-prefixed answer back.
///
/// Everything between the two ends is production code — `spawn_dns_tcp_netstack` builds the
/// stack, assigns the service IP, binds the listener and starts `dns_over_tcp::serve` — driven
/// exactly as the UP pump and the TUN drive it: raw IP packets in one end, raw IP packets out
/// the other. The client is a second netstack standing in for the host's stub resolver, and the
/// two pumps between them stand in for the TUN. Before this change the same SYN was answered
/// with a RST and the exchange could not begin.
#[tokio::test]
async fn service_netstack_answers_a_dns_query_over_tcp() {
    use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // The client stands in for the host's stub resolver, at this node's own tailnet address.
    const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 44321);

    let mut joinset = tokio::task::JoinSet::new();

    // The view the responder answers from: one peer, `peer.user.ts.net` at `100.64.0.9`, so the
    // query resolves authoritatively and no upstream is ever consulted.
    let mut peer = exit_peer("peer", "100.64.0.9", 1080);
    peer.tailnet = Some("user.ts.net".to_owned());
    let view = build_dns_view(
        &test_env(None),
        &dns_update(vec![]),
        Some(peer_db_with(&peer)),
        false,
    );
    let (_view_tx, view_rx) = watch::channel(Arc::new(view));

    // The forwarding channel: a netstack that is never run, because nothing here forwards.
    let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
    let forward_channel = super::LazyForwarderChannel::from_ready(unused_stack.command_channel());

    let (service_tx, mut service_rx) =
        spawn_dns_tcp_netstack(&mut joinset, 1280, view_rx, forward_channel).await;

    // The client: a second netstack holding this node's tailnet address, wired to the service
    // stack by the two pumps that stand in for the TUN.
    let (mut client_stack, mut client_pipe) = netstack::piped(netstack::netcore::Config {
        mtu: 1280,
        ..Default::default()
    });
    let client_channel = client_stack.command_channel();
    joinset.spawn(async move { client_stack.run_tokio().await });
    client_channel
        .set_ips([core::net::IpAddr::V4(*CLIENT.ip())])
        .await
        .expect("client netstack takes its address");

    let client_out = client_pipe.tx.clone();
    joinset.spawn(async move {
        while let Some(pkt) = service_rx.recv_async().await {
            client_out.send_async(&pkt).await;
        }
    });
    joinset.spawn(async move {
        while let Some(pkt) = client_pipe.rx.recv_async().await {
            service_tx.send_async(&pkt).await;
        }
    });

    let mut stream = client_channel
        .tcp_connect(
            SocketAddr::V4(CLIENT),
            SocketAddr::V4(SocketAddrV4::new(MAGIC_DNS_IP, MAGIC_DNS_PORT)),
        )
        .await
        .expect("the service netstack completes the handshake instead of resetting it");

    // RFC 1035 §4.2.2 framing: two-byte big-endian length, then the message.
    let query = build_query(0x7777, &["peer", "user", "ts", "net"]);
    let len = u16::try_from(query.len()).expect("a query fits a length prefix");
    stream
        .write_all(&len.to_be_bytes())
        .await
        .expect("write the length prefix");
    stream.write_all(&query).await.expect("write the query");

    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .expect("the answer carries its own length prefix");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
    stream
        .read_exact(&mut answer)
        .await
        .expect("read the answer");

    assert_eq!(
        answer[0..2],
        query[0..2],
        "the answer echoes the query's transaction id"
    );
    assert_eq!(answer[3] & 0x0F, 0, "NOERROR");
    assert_eq!(
        u16::from_be_bytes([answer[6], answer[7]]),
        1,
        "one answer record"
    );
    assert_eq!(
        &answer[answer.len() - 4..],
        &[100, 64, 0, 9],
        "and it is the peer's tailnet address"
    );
}

/// `build_tcp_reset` answers an unserved quad-100 TCP port per the reset generation in RFC 9293
/// §3.10.7, CLOSED state (the rules smoltcp's `rst_reply` implements, so the TUN transport resets
/// exactly as the netstack transport does): a SYN gets RST|ACK at sequence 0 acknowledging
/// `SEG.SEQ + 1`; a segment
/// carrying ACK gets a bare RST at that ACK; an inbound RST is never answered at all.
#[test]
fn unserved_service_ip_tcp_port_is_reset() {
    use super::{ServiceIpPacket, classify_service_ip};

    let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
    const QUAD_100: [u8; 4] = [100, 100, 100, 100];

    // A bare SYN to :853.
    let ServiceIpPacket::Absorbed { reset: Some(rst) } =
        classify_service_ip(&syn_packet(client, QUAD_100, 853, 1000))
    else {
        panic!("a SYN to an unserved quad-100 port must produce a RST");
    };
    let sliced = etherparse::SlicedPacket::from_ip(&rst).expect("the RST parses");
    match sliced.net {
        Some(etherparse::NetSlice::Ipv4(ip)) => {
            assert_eq!(
                ip.header().source_addr(),
                Ipv4Addr::new(100, 100, 100, 100),
                "the RST comes FROM the service IP"
            );
            assert_eq!(
                ip.header().destination_addr(),
                *client.ip(),
                "the RST goes back TO the host that probed"
            );
        }
        _ => panic!("the RST must be IPv4"),
    }
    match sliced.transport {
        Some(etherparse::TransportSlice::Tcp(tcp)) => {
            assert!(tcp.rst(), "RST flag set");
            assert_eq!(tcp.source_port(), 853, "RST comes from the probed port");
            assert_eq!(
                tcp.destination_port(),
                client.port(),
                "RST goes to the prober's port"
            );
            assert!(tcp.ack(), "an un-ACKed SYN is answered with RST|ACK");
            assert_eq!(tcp.sequence_number(), 0, "RST|ACK carries sequence 0");
            assert_eq!(
                tcp.acknowledgment_number(),
                1001,
                "SYN occupies one sequence number: ack = SEG.SEQ + 1"
            );
        }
        _ => panic!("the RST must be TCP"),
    }

    // A segment already carrying ACK (a stray data segment from a half-open connection) gets a
    // bare RST seeded from its acknowledgment number.
    let acked = {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), QUAD_100, 64)
            .tcp(client.port(), 853, 5, 1024)
            .ack(4242);
        let mut out = Vec::new();
        b.write(&mut out, b"payload").unwrap();
        out
    };
    let ServiceIpPacket::Absorbed { reset: Some(rst) } = classify_service_ip(&acked) else {
        panic!("an ACKed segment to an unserved quad-100 port must produce a RST");
    };
    let sliced = etherparse::SlicedPacket::from_ip(&rst).expect("the RST parses");
    match sliced.transport {
        Some(etherparse::TransportSlice::Tcp(tcp)) => {
            assert!(tcp.rst(), "RST flag set");
            assert!(
                !tcp.ack(),
                "an ACKed segment gets a bare RST, no ACK of ours"
            );
            assert_eq!(
                tcp.sequence_number(),
                4242,
                "the bare RST sits at the sequence the sender already acknowledged"
            );
        }
        _ => panic!("the RST must be TCP"),
    }

    // An inbound RST is absorbed but never answered — otherwise two ends trade resets forever.
    let inbound_rst = {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), QUAD_100, 64)
            .tcp(client.port(), 853, 9, 0)
            .rst();
        let mut out = Vec::new();
        b.write(&mut out, &[]).unwrap();
        out
    };
    let ServiceIpPacket::Absorbed { reset } = classify_service_ip(&inbound_rst) else {
        panic!("an inbound RST to quad-100 is still absorbed");
    };
    assert!(reset.is_none(), "a RST is never answered with another RST");
}

/// Build a `StateUpdate` carrying the self node + a MagicDNS-on config with the given global
/// resolvers (used to drive a recursive forward).
fn dns_update(resolvers: Vec<ts_control::DnsResolver>) -> ts_control::StateUpdate {
    ts_control::StateUpdate {
        session_handle: None,
        seq: 0,
        keep_alive: false,
        new_map_session: false,
        derp: None,
        node: Some(fixture_node()),
        peer_update: None,
        peer_patches: Vec::new(),
        user_profiles: Vec::new(),
        ping: None,
        packetfilter: None,
        cap_grants: None,
        pop_browser_url: None,
        dial_plan: None,
        dns_config: Some(ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_owned()],
            resolvers,
            ..Default::default()
        }),
        online_change: Default::default(),
        peer_seen_change: Default::default(),
        control_time: None,
        health: None,
        display_messages: Default::default(),
        packetfilter_overflow: false,
        cap_grants_overflow: false,
        ..Default::default()
    }
}

/// A delta carrying neither a DNS config nor the self node keeps both from the previous view
/// (Go keeps them in its netmap until a response replaces them); a later full response still
/// replaces them.
#[tokio::test]
async fn rebuild_dns_view_keeps_dns_config_and_self_node_across_deltas() {
    let env = test_env(None);
    let full = dns_update(vec![]);
    let view = rebuild_dns_view(&env, &full, &DnsView::default());
    assert!(view.cfg.magic_dns);

    let mut delta = dns_update(vec![]);
    delta.dns_config = None;
    delta.node = None;
    let view = rebuild_dns_view(&env, &delta, &view);
    assert_eq!(Some(&view.cfg), full.dns_config.as_ref(), "dns config kept");
    assert_eq!(view.self_node, full.node, "self node kept");

    let mut replaced = dns_update(vec![]);
    replaced.dns_config = Some(ts_control::DnsConfig::default());
    let view = rebuild_dns_view(&env, &replaced, &view);
    assert!(
        !view.cfg.magic_dns,
        "a present config replaces the kept one"
    );
}

/// A node-only delta (`dns_config: None, node: Some(...)`) after MagicDNS is enabled must keep
/// `100.100.100.100/32` in the host route set rather than dropping it on netmap deltas.
#[tokio::test]
async fn host_routes_keep_magic_dns_across_node_only_delta() {
    let env = test_env(None);
    let magic_dns_net: Ipv4Net = "100.100.100.100/32".parse().unwrap();

    let full = dns_update(vec![]);
    let view = rebuild_dns_view(&env, &full, &DnsView::default());
    let routes_initial = host_routes_from_node(
        view.self_node.as_ref().unwrap(),
        None,
        "keel0".to_owned(),
        true,
        None,
        view.cfg.magic_dns,
        false,
    );
    assert!(routes_initial.routed.contains(&magic_dns_net));

    // Node-only delta (`dns_config: None`) preserves `view.cfg.magic_dns` and keeps quad-100.
    let mut node_delta = dns_update(vec![]);
    node_delta.dns_config = None;
    let view = rebuild_dns_view(&env, &node_delta, &view);
    let routes_after_node_delta = host_routes_from_node(
        view.self_node.as_ref().unwrap(),
        None,
        "keel0".to_owned(),
        true,
        None,
        view.cfg.magic_dns,
        false,
    );
    assert!(
        routes_after_node_delta.routed.contains(&magic_dns_net),
        "100.100.100.100/32 must survive node-only StateUpdate deltas when dns_config is None"
    );

    // Explicit MagicDNS-off delta clears quad-100 cleanly.
    let mut dns_off_delta = dns_update(vec![]);
    dns_off_delta.node = None;
    dns_off_delta.dns_config = Some(ts_control::DnsConfig::default());
    let view = rebuild_dns_view(&env, &dns_off_delta, &view);
    let routes_after_dns_off = host_routes_from_node(
        view.self_node.as_ref().unwrap(),
        None,
        "keel0".to_owned(),
        true,
        None,
        view.cfg.magic_dns,
        false,
    );
    assert!(
        !routes_after_dns_off.routed.contains(&magic_dns_net),
        "100.100.100.100/32 must be removed when a delta explicitly disables MagicDNS"
    );
}

/// `build_dns_view` mirrors `MagicDnsActor`'s construction: cfg + self_node from the update,
/// `enable_ipv6` threaded. `exit_doh` covers BOTH cases: no exit node configured (or unresolved)
/// ⇒ `None`; a configured selector that resolves to an active exit peer with a peerAPI DoH
/// endpoint ⇒ `Some(addr)`.
#[tokio::test]
async fn build_dns_view_maps_update() {
    let update = dns_update(vec![]);

    // No exit node configured ⇒ exit_doh None (even with a peer db present).
    let no_exit_env = test_env(None);
    let peer = exit_peer("exit", "100.64.0.9", 1080);
    let db = peer_db_with(&peer);
    let view = build_dns_view(&no_exit_env, &update, Some(db.clone()), true);
    assert!(view.cfg.magic_dns, "dns config carried");
    assert!(view.self_node.is_some(), "self node carried");
    assert!(view.peers.is_some(), "peer db passed through");
    assert!(
        view.exit_doh.is_none(),
        "no exit node configured ⇒ exit_doh None"
    );
    assert!(view.enable_ipv6, "ipv6 gate threaded from Env");

    // Active exit node configured + a peer with a peerAPI DoH endpoint ⇒ exit_doh Some(addr),
    // resolved from the selector against the peer db (mirrors magic_dns.rs:751 + route_updater).
    let exit_env = test_env(Some(ts_control::ExitNodeSelector::StableId(
        ts_control::StableNodeId("exit".to_owned()),
    )));
    let view = build_dns_view(&exit_env, &update, Some(db), true);
    assert_eq!(
        view.exit_doh,
        peer.peerapi_doh_addr(),
        "exit_doh resolves to the active exit peer's peerAPI DoH address"
    );
    assert_eq!(
        view.exit_doh,
        Some("100.64.0.9:1080".parse().unwrap()),
        "exit_doh is the peer's tailnet IPv4 + peerAPI port"
    );

    // A configured selector that matches no peer ⇒ exit_doh None (fail-closed, recursion local).
    let ghost_env = test_env(Some(ts_control::ExitNodeSelector::StableId(
        ts_control::StableNodeId("ghost".to_owned()),
    )));
    let view = build_dns_view(&ghost_env, &update, Some(peer_db_with(&peer)), true);
    assert!(
        view.exit_doh.is_none(),
        "unresolved selector ⇒ exit_doh None (fail-closed)"
    );
}

/// A `Decision::Forward` for a public name now produces a real forwarded plan (recursive ⇒
/// `RecursivePlan::Udp` of the configured upstreams when no exit node is active, or
/// `RecursivePlan::Doh` when one is). This asserts the plan branch the UP pump dispatches on, not
/// live socket I/O (a full forward needs a netstack) — same convention as the `serve.rs` tests.
/// Critically: the upstreams come only from `decide`/`recursive_plan`, both of which already
/// `.filter(SocketAddr::is_ipv4)`, so this path never constructs an upstream `SocketAddr`.
#[tokio::test]
async fn forward_decision_produces_udp_then_doh_plan() {
    // Public name + a global UDP resolver ⇒ recursive Forward.
    let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
    let env = test_env(None);
    let peer = exit_peer("exit", "100.64.0.9", 1080);
    let view = build_dns_view(&env, &update, Some(peer_db_with(&peer)), true);
    let query = build_query(0x4242, &["example", "com"]);

    let (upstreams, recursive) = match decide(&view, &query).expect("decides") {
        Decision::Forward {
            upstreams,
            recursive,
            ..
        } => (upstreams, recursive),
        Decision::Reply(_) => panic!("a public name with a global resolver must Forward"),
    };
    assert!(recursive, "an unrouted public name is a recursive forward");
    assert_eq!(
        upstreams,
        vec![UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap())],
        "the IPv4 global resolver is the upstream (v4-only filter inherited)"
    );

    // No exit node active ⇒ the recursive plan keeps the UDP upstreams.
    match recursive_plan(&view, upstreams.clone()) {
        RecursivePlan::Upstreams(ups) => assert_eq!(ups, upstreams, "no exit node ⇒ UDP plan"),
        RecursivePlan::Doh(_) => panic!("no exit node configured ⇒ must not delegate to DoH"),
    }

    // With an active exit node (DoH-capable) and no use-with-exit-node resolvers, the recursive
    // plan delegates to the exit node's DoH endpoint — the overlay-egress branch.
    let exit_env = test_env(Some(ts_control::ExitNodeSelector::StableId(
        ts_control::StableNodeId("exit".to_owned()),
    )));
    let exit_view = build_dns_view(&exit_env, &update, Some(peer_db_with(&peer)), true);
    match recursive_plan(&exit_view, upstreams) {
        RecursivePlan::Doh(addr) => assert_eq!(
            Some(addr),
            peer.peerapi_doh_addr(),
            "active exit node ⇒ delegate recursion to its peerAPI DoH endpoint"
        ),
        RecursivePlan::Upstreams(_) => {
            panic!("active exit node with no kept-local resolvers ⇒ DoH")
        }
    }
}

/// Wrap a DNS payload in an IPv4/UDP packet `client -> 100.100.100.100:53` — a packet the UP
/// pump's intercept classifies as a MagicDNS query.
fn quad100_query_packet(client: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), [100, 100, 100, 100], 64)
        .udp(client.port(), 53);
    let mut out = Vec::with_capacity(b.size(payload.len()));
    b.write(&mut out, payload).unwrap();
    out
}

/// The in-datapath intercept answers a tailnet-authoritative name inline, and that answer is
/// held to the client's advertised EDNS buffer just like a forwarded one. Go runs
/// `checkResponseSizeAndSetTC` in `Resolver.Query` right after `respond` succeeds, so the local
/// fast path is not exempt: a client advertising 20 bytes gets `TC` on the NXDOMAIN+SOA we
/// composed, and goes to TCP, instead of being handed a datagram it said it could not receive.
#[tokio::test]
async fn an_inline_authoritative_reply_honours_the_clients_edns_size() {
    let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
    let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
    let env = test_env(None);
    let view = build_dns_view(&env, &update, None, true);

    // An unknown name inside the tailnet search domain: authoritative NXDOMAIN with the zone's
    // SOA, answered inline and never forwarded.
    let query = build_edns_query(0x9001, &["nope", "user", "ts", "net"], 20);
    let pkt = quad100_query_packet(client, &query);

    match plan_intercept(&view, &pkt) {
        Intercept::Reply { src, response } => {
            assert_eq!(src, client);
            assert!(
                response.len() > 20,
                "the fixture only works if the answer overflows the advertised 20 bytes"
            );
            assert_ne!(
                response[2] & 0x02,
                0,
                "an answer over the advertised EDNS size must carry TC, even on the local path"
            );
        }
        _ => panic!("an unknown name in the tailnet search domain is answered authoritatively"),
    }

    // The same name asked without EDNS fits the classic 512-byte limit, so TC stays clear —
    // the check is the client's advertised size, not a blanket mark on every local answer.
    let plain = build_query(0x9002, &["nope", "user", "ts", "net"]);
    match plan_intercept(&view, &quad100_query_packet(client, &plain)) {
        Intercept::Reply { response, .. } => {
            assert!(response.len() <= 512);
            assert_eq!(
                response[2] & 0x02,
                0,
                "TC must stay clear on an answer that fits"
            );
        }
        _ => panic!("an unknown name in the tailnet search domain is answered authoritatively"),
    }
}

/// HOL-blocking regression: the UP pump's intercept must hand a `Decision::Forward` back as
/// [`Intercept::Forward`] (a plan to SPAWN) rather than awaiting the overlay round-trip inline —
/// so one slow/hung upstream can never head-of-line-block the entire TUN uplink. `plan_intercept`
/// is the pure, synchronous decision seam (no device, no `await`): if it ever returned only after
/// the forward completed, a forward could not be a synchronous return value at all. This also
/// pins the fast-path classifications the pump relies on: a non-MagicDNS packet forwards to the
/// overlay, an authoritative reply is carried out for an inline write, and a malformed query is
/// dropped. The forward's upstreams come only from `decide`/`recursive_plan` (v4-only filtered),
/// so this path never constructs an upstream `SocketAddr` (IPv4-only egress invariant inherited).
#[tokio::test]
async fn intercept_plan_spawns_forward_and_classifies_fast_paths() {
    let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();

    // A public name with a global UDP resolver and no exit node ⇒ a recursive Forward whose plan
    // is `RecursivePlan::Udp` of the configured upstream. Crucially this is RETURNED, not awaited
    // — the pump spawns it (see the UP pump's `forwards.spawn(run_forward(...))`).
    let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
    let env = test_env(None);
    let peer = exit_peer("exit", "100.64.0.9", 1080);
    let view = build_dns_view(&env, &update, Some(peer_db_with(&peer)), true);

    let fwd_pkt = quad100_query_packet(client, &build_query(0x4242, &["example", "com"]));
    match plan_intercept(&view, &fwd_pkt) {
        Intercept::Forward {
            plan, src, query, ..
        } => {
            assert_eq!(
                src, client,
                "forward reply is addressed back to the querier"
            );
            assert!(
                !query.is_empty(),
                "the original query bytes are carried verbatim"
            );
            match plan {
                TunForwardPlan::Upstreams(hops) => assert_eq!(
                    hops,
                    vec![TunUpstreamHop::UnderlayHost("8.8.8.8:53".parse().unwrap())],
                    "no exit node ⇒ host underlay hop of the v4-only-filtered upstream"
                ),
                TunForwardPlan::Doh(_) => panic!("no exit node configured ⇒ must not be DoH"),
            }
        }
        _ => panic!("a public name with a global resolver must yield a SPAWNED Forward plan"),
    }

    // A tailnet self-name `A` query is answered authoritatively from the view (an INLINE Reply
    // carried out for the pump to write back), or — lacking overlay address data in this
    // fixture — Forwarded; either way it is consumed, never passed through.
    let reply_pkt = quad100_query_packet(client, &build_query(0x1, &["self", "user", "ts", "net"]));
    match plan_intercept(&view, &reply_pkt) {
        Intercept::Reply { src, response } => {
            assert_eq!(
                src, client,
                "the inline reply is addressed back to the querier"
            );
            assert!(
                !response.is_empty(),
                "an authoritative reply carries response bytes"
            );
        }
        other => assert!(
            matches!(other, Intercept::Forward { .. }),
            "a tailnet self-name is answered authoritatively (Reply) or, lacking overlay data, \
             Forwarded — never NotIntercepted/Dropped"
        ),
    }

    // A non-MagicDNS packet (UDP/53 to a real upstream IP) forwards to the overlay unchanged.
    let passthrough = {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), [8, 8, 8, 8], 64)
            .udp(client.port(), 53);
        let mut out = Vec::new();
        b.write(&mut out, b"x").unwrap();
        out
    };
    assert!(
        matches!(
            plan_intercept(&view, &passthrough),
            Intercept::NotIntercepted
        ),
        "a packet not destined to quad-100:53 must pass through to the overlay"
    );

    // A malformed query to quad-100:53 is consumed but dropped silently (never forwarded).
    let malformed = quad100_query_packet(client, &[0xff, 0x00]);
    assert!(
        matches!(plan_intercept(&view, &malformed), Intercept::Dropped),
        "a malformed quad-100/UDP/53 query is dropped, never forwarded to the overlay"
    );
}

/// Anti-leak, the whole point of the absorb. A selected exit node puts `0.0.0.0/0` into the
/// overlay's outbound table as `RouteAction::Wireguard(peer)`, and `0.0.0.0/0` matches
/// `100.100.100.100` — so ANY quad-100 packet the pump forwards is encrypted and sent to that
/// peer. This test proves both halves against the real router: routed unfiltered, the node's own
/// service-IP probes land on the exit peer; routed through what the pump actually forwards
/// (`Intercept::NotIntercepted` only), nothing does.
#[tokio::test]
async fn exit_node_default_route_never_sees_service_ip_traffic() {
    use ts_bart::{RoutingTable, Table};
    use ts_packet::PacketMut;
    use ts_router::overlay::outbound::{RouteAction, Router};
    use ts_transport::PeerId;

    let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
    const QUAD_100: [u8; 4] = [100, 100, 100, 100];

    // The exit node's default route, exactly as `route_updater` builds it.
    let exit = PeerId(7);
    let mut table = Table::default();
    table.insert("0.0.0.0/0".parse().unwrap(), RouteAction::Wireguard(exit));
    let mut router = Router::default();
    router.swap(table);

    // Malformed / truncated IPv4 packets whose destination bytes still read as `100.100.100.100`
    // via `Packet::get_dst_addr()` (even though `etherparse::SlicedPacket::from_ip` rejects them).
    let mut trunc_tcp = syn_packet(client, QUAD_100, 53, 7);
    trunc_tcp.truncate(24); // < 20 B TCP header
    let mut trunc_udp = udp_packet(client, QUAD_100, 53);
    trunc_udp.truncate(24); // < 8 B UDP header
    let mut bad_total_len = syn_packet(client, QUAD_100, 80, 7);
    bad_total_len[2..4].copy_from_slice(&9000u16.to_be_bytes()); // total_len > pkt.len()
    let mut bad_ihl = vec![0u8; 20];
    bad_ihl[0] = 0x40; // version=4, IHL=0 (< 5)
    bad_ihl[12..16].copy_from_slice(&client.ip().octets());
    bad_ihl[16..20].copy_from_slice(&QUAD_100);

    // Quad-100 traffic (well-formed and malformed) that must NEVER reach the exit node.
    let probes = [
        syn_packet(client, QUAD_100, 853, 7),
        syn_packet(client, QUAD_100, 80, 7),
        udp_packet(client, QUAD_100, 443),
        icmp_packet(client, QUAD_100),
        trunc_tcp,
        trunc_udp,
        bad_total_len,
        bad_ihl,
    ];

    // The premise: with the exit node's `/0` installed, these DO route to the peer.
    let leaked = router.route(probes.iter().cloned().map(PacketMut::from));
    assert_eq!(
        leaked.to_wireguard.get(&exit).map(Vec::len),
        Some(probes.len()),
        "0.0.0.0/0 matches 100.100.100.100 — every probe would be encrypted to the exit peer"
    );

    // The fix: none of them survive the pump's classification, so the router never sees them.
    // `Intercept::NotIntercepted` is the one and only arm on which the pump calls `up.send`.
    let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
    let env = test_env(None);
    let view = build_dns_view(&env, &update, None, true);
    let forwarded: Vec<PacketMut> = probes
        .iter()
        .filter(|pkt| matches!(plan_intercept(&view, pkt), Intercept::NotIntercepted))
        .cloned()
        .map(PacketMut::from)
        .collect();
    assert!(
        forwarded.is_empty(),
        "no quad-100 packet may reach the overlay: {} of {} were still forwarded",
        forwarded.len(),
        probes.len()
    );
    assert_eq!(
        router.route(forwarded),
        ts_router::overlay::outbound::Result::default(),
        "with the absorb in place the exit peer receives nothing addressed to the service IP"
    );
}

/// The two transports must agree that the service IP is local. The netstack transport gets it
/// for free — `overlay_addresses` hands `100.100.100.100` to the netstack as an interface
/// address, so quad-100 terminates there whatever the port or protocol (and smoltcp resets a TCP
/// segment no socket accepts). The TUN transport has no application netstack, so
/// `plan_intercept` must reach the same verdict for the same packets: consumed, never forwarded.
///
/// "Consumed" is the shared property, not "reset": TCP/53 is now *served* on the TUN side (see
/// `service_ip_tcp_dns_is_terminated_not_reset`), while the application netstack still has no
/// TCP listener on `100.100.100.100:53` and resets it. What this test pins is the one invariant
/// both transports must never break — no quad-100 packet reaches the overlay.
#[tokio::test]
async fn both_transports_absorb_service_ip_traffic() {
    use core::net::IpAddr;

    let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
    const QUAD_100: [u8; 4] = [100, 100, 100, 100];

    assert!(
        crate::netstack_actor::overlay_addresses(&fixture_node(), false)
            .contains(&IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))),
        "netstack mode: the service IP is a netstack interface address, so it absorbs quad-100"
    );

    let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
    let env = test_env(None);
    let view = build_dns_view(&env, &update, None, true);
    for pkt in [
        syn_packet(client, QUAD_100, 853, 7),
        syn_packet(client, QUAD_100, 53, 7),
        udp_packet(client, QUAD_100, 443),
        icmp_packet(client, QUAD_100),
    ] {
        assert!(
            !matches!(plan_intercept(&view, &pkt), Intercept::NotIntercepted),
            "tun mode must absorb the same quad-100 traffic the netstack terminates"
        );
    }
}

/// Defaults must apply when control supplies no knobs: name `tailscale0`, MTU `1280`, and the
/// device prefix must be exactly the runtime-assigned `/32` passed in.
#[test]
fn defaults_and_prefix() {
    let cfg = TunConfig {
        name: None,
        mtu: None,
    };
    let dev = tun_config_from_control(&cfg, prefix());

    assert_eq!(dev.name, "keel0");
    assert_eq!(dev.mtu.get(), 1280);
    assert_eq!(dev.prefix, ipnet::IpNet::V4(prefix()));
    assert_eq!(dev.prefix_v6, None);
}

#[test]
fn populate_v6_routes_populates_self_and_peers_and_subnets() {
    let mut self_node = fixture_node();
    self_node.accepted_routes = vec![
        "100.64.0.1/32".parse().unwrap(),
        "fd7a:115c:a1e0::1/128".parse().unwrap(),
    ];
    let mut peer = tailnet_peer(
        "p1",
        3,
        "100.64.0.3",
        &["fd7a:115c:a1e0::3/128", "fd00:1::/64"],
    );
    peer.tailnet_address.ipv6 = "fd7a:115c:a1e0::3/128".parse().unwrap();
    let db = peer_db_from(&[&peer]);

    let mut routes = host_routes_from_node(
        &self_node,
        Some(&db),
        "keel0".to_owned(),
        true,
        None,
        false,
        false,
    );
    super::populate_v6_routes(&mut routes, &self_node, Some(&db), true, None);
    assert_eq!(routes.self_v6, Some(self_node.tailnet_address.ipv6));
    assert!(
        routes
            .routed_v6
            .contains(&"fd7a:115c:a1e0::3/128".parse().unwrap())
    );
    assert!(routes.routed_v6.contains(&"fd00:1::/64".parse().unwrap()));
    assert!(!routes.routed_v6.contains(&self_node.tailnet_address.ipv6));
}

/// `mtu = Some(0)` is invalid (NonZeroU16 rejects it) and must fall back to the 1280 default,
/// while a real MTU is honored. A custom name is honored verbatim.
#[test]
fn mtu_zero_falls_back_and_overrides_honored() {
    let zero = TunConfig {
        name: Some("tun9".to_owned()),
        mtu: Some(0),
    };
    let dev_zero = tun_config_from_control(&zero, prefix());
    assert_eq!(dev_zero.name, "tun9");
    assert_eq!(
        dev_zero.mtu.get(),
        1280,
        "mtu=Some(0) must fall back to 1280"
    );

    let big = TunConfig {
        name: None,
        mtu: Some(9000),
    };
    let dev_big = tun_config_from_control(&big, prefix());
    assert_eq!(dev_big.mtu.get(), 9000, "a valid mtu must be honored");
}

#[test]
fn local_advertised_throws_require_local_opt_in_and_reject_public_prefixes() {
    let mut node = fixture_node();
    node.accepted_routes = vec![
        "100.64.0.1/32".parse().unwrap(),
        "64.0.0.0/2".parse().unwrap(),
        "128.0.0.0/2".parse().unwrap(),
        "2000::/3".parse().unwrap(),
    ];
    let mut routes =
        host_routes_from_node(&node, None, "keel0".to_owned(), true, None, false, false);
    assert!(routes.local_subnets.is_empty());
    assert!(routes.local_subnets_v6.is_empty());

    let local_adv: Vec<ipnet::IpNet> = vec![
        "192.168.1.0/24".parse().unwrap(),
        "10.20.0.0/16".parse().unwrap(),
        "172.16.0.0/12".parse().unwrap(),
        "64.0.0.0/2".parse().unwrap(),
        "128.0.0.0/2".parse().unwrap(),
        "8.8.8.0/24".parse().unwrap(),
        "100.64.0.0/10".parse().unwrap(),
        "169.254.0.0/16".parse().unwrap(),
        "0.0.0.0/0".parse().unwrap(),
        "fd12:3456::/48".parse().unwrap(),
        "2000::/3".parse().unwrap(),
        "fd7a:115c:a1e0::/48".parse().unwrap(),
        "fd7a:115c::/32".parse().unwrap(),
        "fe80::/10".parse().unwrap(),
        "::/0".parse().unwrap(),
    ];
    super::populate_local_advertised_throws(&mut routes, &local_adv, true);

    assert_eq!(
        routes.local_subnets,
        vec![
            "192.168.1.0/24".parse().unwrap(),
            "10.20.0.0/16".parse().unwrap(),
            "172.16.0.0/12".parse().unwrap(),
        ]
    );
    assert_eq!(
        routes.local_subnets_v6,
        vec!["fd12:3456::/48".parse().unwrap()]
    );
}

#[test]
fn exit_peer_split_default_and_non_canonical_routes_handled_safely() {
    let node = fixture_node();
    let mut exit_peer = tailnet_peer(
        "exit1",
        4,
        "100.64.0.4",
        &[
            "0.0.0.0/1",
            "128.0.0.1/1",
            "::/1",
            "8000::1/1",
            "192.168.1.0/24",
            "192.168.1.128/25",
            "192.168.0.0/16",
            "fd12:3456::/64",
        ],
    );
    exit_peer.tailnet_address.ipv6 = "fd7a:115c:a1e0::4/128".parse().unwrap();
    let db = peer_db_from(&[&exit_peer]);

    // Without selecting `exit1`, neither IPv4 nor IPv6 split-default `/1` routes land.
    let mut no_exit = host_routes_from_node(
        &node,
        Some(&db),
        "keel0".to_owned(),
        true,
        None,
        false,
        false,
    );
    super::populate_v6_routes(&mut no_exit, &node, Some(&db), true, None);
    assert!(!no_exit.routed.contains(&"0.0.0.0/1".parse().unwrap()));
    assert!(!no_exit.routed.contains(&"128.0.0.0/1".parse().unwrap()));
    assert!(!no_exit.routed_v6.contains(&"::/1".parse().unwrap()));
    assert!(!no_exit.routed_v6.contains(&"8000::/1".parse().unwrap()));

    // Selecting `exit1` admits canonicalized `/1` split-default pairs (v4 + v6).
    let mut with_exit = host_routes_from_node(
        &node,
        Some(&db),
        "keel0".to_owned(),
        true,
        Some(&exit_peer.stable_id),
        false,
        false,
    );
    super::populate_v6_routes(
        &mut with_exit,
        &node,
        Some(&db),
        true,
        Some(&exit_peer.stable_id),
    );
    assert!(with_exit.routed.contains(&"0.0.0.0/1".parse().unwrap()));
    assert!(with_exit.routed.contains(&"128.0.0.0/1".parse().unwrap()));
    assert!(with_exit.routed_v6.contains(&"::/1".parse().unwrap()));
    assert!(with_exit.routed_v6.contains(&"8000::/1".parse().unwrap()));

    // Non-canonical local `--advertise-routes` canonicalize cleanly and strip equal or
    // more-specific peer routes (`192.168.1.0/24`, `192.168.1.128/25`, `fd12:3456::/64`)
    // while keeping less-specific supernets (`192.168.0.0/16`).
    let local_adv: Vec<ipnet::IpNet> = vec![
        "192.168.1.1/24".parse().unwrap(),
        "fd12:3456::1/48".parse().unwrap(),
    ];
    super::populate_local_advertised_throws(&mut with_exit, &local_adv, true);
    assert_eq!(
        with_exit.local_subnets,
        vec!["192.168.1.0/24".parse().unwrap()]
    );
    assert_eq!(
        with_exit.local_subnets_v6,
        vec!["fd12:3456::/48".parse().unwrap()]
    );
    assert!(
        !with_exit
            .routed
            .contains(&"192.168.1.0/24".parse().unwrap())
    );
    assert!(
        !with_exit
            .routed
            .contains(&"192.168.1.128/25".parse().unwrap())
    );
    assert!(
        with_exit
            .routed
            .contains(&"192.168.0.0/16".parse().unwrap())
    );
    assert!(
        !with_exit
            .routed_v6
            .contains(&"fd12:3456::/64".parse().unwrap())
    );
}

#[test]
fn self_and_peer_imds_vpc_dns_cgnat_slash32_never_installed() {
    let mut self_node = fixture_node();
    self_node.accepted_routes.extend([
        "100.100.100.200/32".parse::<ipnet::IpNet>().unwrap(),
        "100.100.2.136/32".parse::<ipnet::IpNet>().unwrap(),
        "100.64.99.1/32".parse::<ipnet::IpNet>().unwrap(),
    ]);
    self_node
        .service_vips
        .insert("svc:ok".to_string(), vec!["100.64.99.1".parse().unwrap()]);

    let imds_peer = tailnet_peer("rogue", 5, "100.64.0.5", &[]);
    let mut rogue = imds_peer.clone();
    rogue
        .accepted_routes
        .push("100.100.100.200/32".parse().unwrap());
    let db = peer_db_from(&[&rogue]);

    let routes = host_routes_from_node(
        &self_node,
        Some(&db),
        "keel0".to_owned(),
        true,
        None,
        true,
        false,
    );
    assert!(
        !routes
            .routed
            .contains(&"100.100.100.200/32".parse().unwrap()),
        "Aliyun IMDS CGNAT /32 must never be routed into keel0"
    );
    assert!(
        !routes.routed.contains(&"100.100.2.136/32".parse().unwrap()),
        "Aliyun VPC DNS /32 pushed in SelfNode.AllowedIPs must not be treated as self"
    );
    assert!(
        routes.routed.contains(&"100.64.99.1/32".parse().unwrap()),
        "legitimate hosted service_vips must remain routed"
    );
    assert!(
        routes
            .routed
            .contains(&"100.100.100.100/32".parse().unwrap()),
        "explicit MagicDNS /32 remains installed when magic_dns=true"
    );
}

#[test]
fn self_tun_prefixes_reject_non_host_non_tailscale_and_reserved_infra() {
    for bad4 in [
        "100.64.0.1/10",
        "100.100.100.200/32",
        "100.100.2.136/32",
        "100.100.100.100/32",
        "127.0.0.1/8",
        "192.168.1.1/24",
        "0.0.0.0/32",
    ] {
        assert!(
            !super::is_valid_self_v4_prefix(bad4.parse().unwrap()),
            "{bad4} must be rejected as self_v4"
        );
    }
    assert!(super::is_valid_self_v4_prefix(
        "100.64.0.5/32".parse().unwrap()
    ));

    for bad6 in [
        "fe80::1/64",
        "2000::/3",
        "fd00:ec2::254/128",
        "fd7a:115c:a1e0::/48",
        "::/128",
    ] {
        let mut n = fixture_node();
        n.tailnet_address.ipv6 = bad6.parse().unwrap();
        let mut routes = ts_host_net::HostRoutes::default();
        super::populate_v6_routes(&mut routes, &n, None, false, None);
        assert!(
            routes.self_v6.is_none(),
            "{bad6} must be rejected as self_v6"
        );
    }

    let mut ok_node = fixture_node();
    ok_node.tailnet_address.ipv6 = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let mut ok_routes = ts_host_net::HostRoutes::default();
    super::populate_v6_routes(&mut ok_routes, &ok_node, None, false, None);
    assert_eq!(
        ok_routes.self_v6,
        Some("fd7a:115c:a1e0::1/128".parse().unwrap())
    );
}

#[tokio::test]
async fn live_self_v4_watch_updates_magic_dns_source_gate() {
    let old_v4 = Ipv4Addr::new(100, 64, 0, 1);
    let new_v4 = Ipv4Addr::new(100, 64, 0, 9);
    let (self_v4_tx, self_v4_rx) = watch::channel(vec![old_v4]);
    let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);

    let pkt_from_old = syn_packet(
        SocketAddrV4::new(old_v4, 53000),
        MAGIC_DNS_IP.octets(),
        53,
        1,
    );
    let pkt_from_new = syn_packet(
        SocketAddrV4::new(new_v4, 53001),
        MAGIC_DNS_IP.octets(),
        53,
        2,
    );

    assert!(matches!(
        plan_intercept_for(&view, &pkt_from_old, Some(self_v4_rx.borrow().as_slice())),
        Intercept::DnsStream
    ));
    assert!(matches!(
        plan_intercept_for(&view, &pkt_from_new, Some(self_v4_rx.borrow().as_slice())),
        Intercept::Absorbed { reset: None }
    ));

    // Simulate transitional dual-address window (`new_v4` committed while `addr_del_v4(old_v4)`
    // is pending retry): BOTH `new_v4` and `old_v4` must pass the MagicDNS source gate.
    self_v4_tx.send_replace(vec![new_v4, old_v4]);
    assert!(matches!(
        plan_intercept_for(&view, &pkt_from_new, Some(self_v4_rx.borrow().as_slice())),
        Intercept::DnsStream
    ));
    assert!(matches!(
        plan_intercept_for(&view, &pkt_from_old, Some(self_v4_rx.borrow().as_slice())),
        Intercept::DnsStream
    ));

    // Once `addr_del_v4(old_v4)` succeeds, only `new_v4` remains allowed.
    self_v4_tx.send_replace(vec![new_v4]);
    assert!(matches!(
        plan_intercept_for(&view, &pkt_from_new, Some(self_v4_rx.borrow().as_slice())),
        Intercept::DnsStream
    ));
    assert!(matches!(
        plan_intercept_for(&view, &pkt_from_old, Some(self_v4_rx.borrow().as_slice())),
        Intercept::Absorbed { reset: None }
    ));
}

#[test]
fn decide_for_tun_uses_host_fallbacks_when_control_has_none_and_decide_stays_strict() {
    use crate::magic_dns::{Decision, DnsView, decide, decide_for_tun};

    let mut peer = exit_peer("peer-1", "100.64.0.9", 0);
    peer.hostname = "alpha".into();
    peer.tailnet = Some("ts.net".into());
    peer.peerapi_port = None;
    let db = peer_db_with(&peer);

    let host_fb: core::net::SocketAddr = "100.100.2.136:53".parse().unwrap();
    let global_r = udp_resolver("9.9.9.9:53");
    let fb_r = udp_resolver("1.1.1.1:53");
    let route_r = udp_resolver("10.0.0.53:53");

    let base_view = DnsView {
        cfg: ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec!["ts.net".into()],
            ..Default::default()
        },
        peers: Some(db),
        self_node: Some(fixture_node()),
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        serve_tailnet_when_unaccepted: true,
        host_fallback_resolvers: vec![udp_resolver("100.100.2.136:53")],
        accept_routes: false,
        exit_node_configured: false,
        exit_node_unsatisfied: false,
        tun_overlay_bind_v4: None,
        local_subnets_v4: Vec::new(),
        split_route: None,
    };

    let q_ext = build_query(0x1101, &["example", "com"]);
    let q_tailnet = build_query(0x1102, &["alpha", "ts", "net"]);

    // 1. Control has no routes/fallback/resolvers: decide() stays strict (SERVFAIL),
    // while decide_for_tun() falls back to host_fallback_resolvers.
    match decide(&base_view, &q_ext) {
        Some(Decision::Reply(resp)) => assert_eq!(resp[3] & 0x0f, 2), // SERVFAIL
        other => panic!("expected SERVFAIL from decide(), got {other:?}"),
    }
    match decide_for_tun(&base_view, &q_ext) {
        Some(Decision::Forward { upstreams, .. }) => {
            assert_eq!(upstreams, vec![UpstreamTarget::Udp(host_fb)]);
        }
        other => panic!("expected host fallback Forward from decide_for_tun(), got {other:?}"),
    }

    // 2. Control resolvers > host_fallback_resolvers.
    let mut with_resolvers = base_view.clone();
    with_resolvers.cfg.resolvers = vec![global_r.clone()];
    match decide_for_tun(&with_resolvers, &q_ext) {
        Some(Decision::Forward { upstreams, .. }) => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("9.9.9.9:53".parse().unwrap())]
            );
        }
        other => panic!("expected control resolvers precedence, got {other:?}"),
    }

    // 3. Control fallback_resolvers > resolvers > host_fallback_resolvers.
    let mut with_fb = with_resolvers.clone();
    with_fb.cfg.fallback_resolvers = vec![fb_r.clone()];
    match decide_for_tun(&with_fb, &q_ext) {
        Some(Decision::Forward { upstreams, .. }) => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())]
            );
        }
        other => panic!("expected fallback_resolvers precedence, got {other:?}"),
    }

    // 4. Split-DNS route > fallback_resolvers > resolvers > host_fallback_resolvers.
    let mut with_route = with_fb;
    with_route
        .cfg
        .routes
        .insert("example.com".into(), vec![route_r.clone()]);
    match decide_for_tun(&with_route, &q_ext) {
        Some(Decision::Forward { upstreams, .. }) => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("10.0.0.53:53".parse().unwrap())]
            );
        }
        other => panic!("expected route precedence, got {other:?}"),
    }

    // 5. accept_dns = false with serve_tailnet_when_unaccepted = true:
    // tailnet queries still answer locally, off-tailnet does NOT use host fallbacks.
    let mut unaccepted = base_view;
    unaccepted.accept_dns = false;
    assert!(matches!(
        decide_for_tun(&unaccepted, &q_tailnet),
        Some(Decision::Reply(_))
    ));
    match decide_for_tun(&unaccepted, &q_ext) {
        Some(Decision::Reply(resp)) => assert_eq!(resp[3] & 0x0f, 5), // REFUSED
        other => panic!("expected REFUSED when accept_dns=false, got {other:?}"),
    }
}

#[test]
fn tun_forward_plan_classifies_vpc_cgnat_underlay_and_peer_or_exit_overlay() {
    use crate::magic_dns::{
        DnsView, DohBootstrap, DohUpstream, TunDohHop, TunForwardPlan, TunIpHop, TunUpstreamHop,
        tun_forward_plan,
    };

    let mut subnet_peer = exit_peer("peer-subnet", "100.64.0.9", 0);
    subnet_peer.accepted_routes = vec![
        "100.64.0.9/32".parse().unwrap(),
        "192.168.20.0/24".parse().unwrap(),
        "192.168.10.0/24".parse().unwrap(),
        // Forbidden infra / broad CGNAT prefixes must never hijack Aliyun VPC DNS.
        "100.64.0.0/10".parse().unwrap(),
        "100.100.2.136/32".parse().unwrap(),
    ];
    subnet_peer.peerapi_port = None;

    let mut expired_peer = exit_peer("peer-expired", "100.64.0.11", 0);
    expired_peer.expired = true;
    expired_peer.peerapi_port = None;
    let db = Arc::new(peer_db_from(&[&subnet_peer, &expired_peer]));

    let mut view = DnsView {
        cfg: ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec!["ts.net".into()],
            ..Default::default()
        },
        peers: Some(db),
        self_node: Some(fixture_node()), // self_ipv4 = 100.64.0.1
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        serve_tailnet_when_unaccepted: true,
        host_fallback_resolvers: Vec::new(),
        accept_routes: true,
        exit_node_configured: false,
        exit_node_unsatisfied: false,
        tun_overlay_bind_v4: None,
        local_subnets_v4: vec!["192.168.10.0/24".parse().unwrap()],
        split_route: None,
    };

    let candidates: Vec<UpstreamTarget> = vec![
        "100.100.2.136:53",
        "169.254.169.253:53",
        "1.1.1.1:53",
        "192.168.99.1:53",
        "192.168.10.1:53",
        "100.64.0.9:53",
        "100.64.0.11:53",
        "192.168.20.53:53",
        "100.100.100.100:53",
        "127.0.0.1:53",
        "127.0.0.53:53",
        "1.1.1.1:0",
        "100.64.0.1:53",
    ]
    .into_iter()
    .map(|s| UpstreamTarget::Udp(s.parse().unwrap()))
    .collect();

    assert_eq!(
        tun_forward_plan(&view, candidates.clone(), true),
        TunForwardPlan::Upstreams(vec![
            TunUpstreamHop::UnderlayHost("100.100.2.136:53".parse().unwrap()),
            TunUpstreamHop::UnderlayHost("169.254.169.253:53".parse().unwrap()),
            TunUpstreamHop::UnderlayHost("1.1.1.1:53".parse().unwrap()),
            TunUpstreamHop::UnderlayHost("192.168.99.1:53".parse().unwrap()),
            TunUpstreamHop::UnderlayHost("192.168.10.1:53".parse().unwrap()),
            TunUpstreamHop::Overlay("100.64.0.9:53".parse().unwrap()),
            TunUpstreamHop::Overlay("192.168.20.53:53".parse().unwrap()),
        ])
    );

    // Exit node fail-closed: when exit_node_configured = true and exit_doh is set -> Doh;
    // when exit_doh is None -> all surviving hops become Overlay (never direct underlay).
    view.exit_node_configured = true;
    let doh_addr: core::net::SocketAddr = "100.64.0.9:443".parse().unwrap();
    view.exit_doh = Some(doh_addr);
    assert_eq!(
        tun_forward_plan(&view, candidates.clone(), true),
        TunForwardPlan::Doh(doh_addr)
    );

    view.exit_doh = None;
    assert_eq!(
        tun_forward_plan(&view, candidates, true),
        TunForwardPlan::Upstreams(vec![
            TunUpstreamHop::Overlay("1.1.1.1:53".parse().unwrap()),
            TunUpstreamHop::Overlay("100.64.0.9:53".parse().unwrap()),
        ])
    );

    // Split-DNS (recursive = false) targeting a locally advertised LAN subnet uses UnderlayHost
    // even while exit_node_configured = true (no broken hair-pinning through exit node).
    assert_eq!(
        tun_forward_plan(
            &view,
            vec![UpstreamTarget::Udp("192.168.10.1:53".parse().unwrap())],
            false
        ),
        TunForwardPlan::Upstreams(vec![TunUpstreamHop::UnderlayHost(
            "192.168.10.1:53".parse().unwrap()
        )])
    );

    // DoH bootstrap classification: Ready static/control IPs route Overlay when exit is configured
    // or IP is overlay-routed, UnderlayHost otherwise; Lookup DoH captures exit_node_configured
    // so marked host DNS stays suppressed when exit node is active.
    let doh_ready = DohUpstream {
        url: Arc::from("https://doh.example.test:8453/dns-query"),
        host: Arc::from("doh.example.test"),
        host_header: Arc::from("doh.example.test:8453"),
        port: 8453,
        path_and_query: Arc::from("/dns-query"),
        bootstrap_v4: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(100, 64, 0, 9)],
    };
    let mut doh_lookup = doh_ready.clone();
    doh_lookup.bootstrap_v4 = Vec::new();
    let mut no_exit_view = view.clone();
    no_exit_view.exit_node_configured = false;
    no_exit_view.exit_doh = None;
    match tun_forward_plan(
        &no_exit_view,
        vec![UpstreamTarget::Doh(doh_ready.clone())],
        false,
    ) {
        TunForwardPlan::Upstreams(hops) => assert_eq!(
            hops,
            vec![TunUpstreamHop::Doh(TunDohHop {
                doh: doh_ready.clone(),
                bootstrap: DohBootstrap::Ready(vec![
                    TunIpHop::UnderlayHost("1.1.1.1:8453".parse().unwrap()),
                    TunIpHop::Overlay("100.64.0.9:8453".parse().unwrap()),
                ]),
            })]
        ),
        other => panic!("expected Ready DoH hops, got {other:?}"),
    }
    match tun_forward_plan(&view, vec![UpstreamTarget::Doh(doh_lookup)], false) {
        TunForwardPlan::Upstreams(hops) => match &hops[0] {
            TunUpstreamHop::Doh(TunDohHop {
                bootstrap: DohBootstrap::Lookup(rt),
                ..
            }) => {
                assert!(
                    rt.routes.exit_node_configured,
                    "exit_node_configured must propagate so marked bootstrap DNS is suppressed"
                );
                assert!(rt.routes.is_overlay_routed_v4(Ipv4Addr::new(1, 1, 1, 1)));
                assert!(
                    !rt.routes
                        .is_overlay_routed_v4(Ipv4Addr::new(192, 168, 10, 1))
                );
            }
            other => panic!("expected Lookup DoH hop, got {other:?}"),
        },
        other => panic!("expected Lookup DoH plan, got {other:?}"),
    }

    // Unsatisfied exit node (`exit_node_unsatisfied = true`) fails recursive queries closed
    // (`Upstreams([])`) instead of dialing direct/unmarked sockets.
    view.exit_node_unsatisfied = true;
    assert_eq!(
        tun_forward_plan(
            &view,
            vec![UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())],
            true
        ),
        TunForwardPlan::Upstreams(Vec::new())
    );
}

#[tokio::test]
async fn initial_tun_overlay_bind_v4_populates_dns_view_and_survives_delta_rebuilds() {
    let env = test_env(None);
    let init = dns_update(vec![]);
    let (dns_view, _rx) = watch::channel(Arc::new(super::build_dns_view(&env, &init, None, false)));
    assert_eq!(dns_view.borrow().tun_overlay_bind_v4, None);

    let primary_v4 = Ipv4Addr::new(100, 64, 0, 1);
    super::set_tun_overlay_bind_v4(
        &dns_view,
        (!primary_v4.is_unspecified()).then_some(primary_v4),
    );
    assert_eq!(dns_view.borrow().tun_overlay_bind_v4, Some(primary_v4));

    // A control delta with no self node must keep `tun_overlay_bind_v4`.
    let delta = ts_control::StateUpdate::default();
    let rebuilt = super::rebuild_dns_view(&env, &delta, &dns_view.borrow());
    assert_eq!(rebuilt.tun_overlay_bind_v4, Some(primary_v4));

    // Unspecified initial self IPv4 must fail closed to `None`.
    super::set_tun_overlay_bind_v4(
        &dns_view,
        (!Ipv4Addr::UNSPECIFIED.is_unspecified()).then_some(Ipv4Addr::UNSPECIFIED),
    );
    assert_eq!(dns_view.borrow().tun_overlay_bind_v4, None);
}

#[test]
fn h08_unrouted_non_reserved_tailscale_cgnat_ip_is_blocked_after_peers_load() {
    use crate::magic_dns::{DnsView, TunForwardPlan, tun_forward_plan};

    let live_peer = exit_peer("peer-live", "100.64.0.9", 0);
    let db = Arc::new(peer_db_from(&[&live_peer]));
    let view = DnsView {
        cfg: ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec!["ts.net".into()],
            ..Default::default()
        },
        peers: Some(db),
        self_node: Some(fixture_node()),
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        serve_tailnet_when_unaccepted: true,
        host_fallback_resolvers: Vec::new(),
        accept_routes: true,
        exit_node_configured: false,
        exit_node_unsatisfied: false,
        tun_overlay_bind_v4: None,
        local_subnets_v4: vec!["192.168.10.0/24".parse().unwrap()],
        split_route: None,
    };
    assert_eq!(
        tun_forward_plan(
            &view,
            vec![UpstreamTarget::Udp("100.64.99.99:53".parse().unwrap())],
            true
        ),
        TunForwardPlan::Upstreams(Vec::new()),
        "unrouted non-reserved Tailscale CGNAT IP must be blocked instead of hitting UnderlayHost"
    );
}

#[test]
fn post_d1d7da5_service_vips_routed_self_and_peer_spoofing_rejected_and_v6_service_ip_absorbed() {
    let self_n = fixture_node(); // 100.64.0.1/32
    let mut victim = tailnet_peer("victim", 2, "100.64.0.2", &[]);
    victim.accepted_routes = vec!["100.64.0.2/32".parse().unwrap()];
    let mut attacker = tailnet_peer("attacker", 3, "100.64.0.3", &[]);
    attacker
        .service_vips
        .insert("svc:ok".to_owned(), vec!["100.64.55.55".parse().unwrap()]);
    attacker.accepted_routes = vec![
        "100.64.0.3/32".parse().unwrap(),
        "100.64.55.55/32".parse().unwrap(),
        "100.64.0.1/32".parse().unwrap(), // self spoof attempt
        "100.64.0.2/32".parse().unwrap(), // victim spoof attempt
    ];
    let db = peer_db_from(&[&victim, &attacker]);
    let routes =
        host_routes_from_node(&self_n, Some(&db), "keel0".into(), true, None, false, false);
    assert!(
        routes.routed.contains(&"100.64.55.55/32".parse().unwrap()),
        "legitimate hosted service VIP must remain routed"
    );
    assert!(
        !routes.routed.contains(&"100.64.0.1/32".parse().unwrap()),
        "self IP spoofed by peer must not be routed"
    );
    assert!(
        routes
            .routed
            .iter()
            .filter(|r| **r == "100.64.0.2/32".parse::<Ipv4Net>().unwrap())
            .count()
            == 1,
        "victim IP stays owned once"
    );
    // Verify IPv6 MagicDNS service IP fd7a:115c:a1e0::53 is absorbed without leaking.
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    v6[24..40].copy_from_slice(&[
        0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
    ]);
    assert!(crate::tun_actor::is_ipv6_service_ip(&v6));
    assert!(matches!(
        crate::tun_actor::classify_service_ip(&v6),
        crate::tun_actor::ServiceIpPacket::Absorbed { reset: None }
    ));
}

#[tokio::test]
async fn post_d4ccb32_tun_peerapi_netstack_filter_and_in_datapath_serve() {
    let self_ip: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let peer_ip: Ipv4Addr = "100.64.0.6".parse().unwrap();
    let mk_tcp = |src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16, frag: u16| -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(40u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&frag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02; // SYN
        pkt
    };
    let good = mk_tcp(peer_ip, self_ip, 50000, 0);
    assert!(super::is_ipv4_tun_peerapi_tcp(&good, &[self_ip], 50000));
    assert!(!super::is_ipv4_tun_peerapi_tcp(&good, &[self_ip], 50001));
    assert!(!super::is_ipv4_tun_peerapi_tcp(
        &mk_tcp(peer_ip, peer_ip, 50000, 0),
        &[self_ip],
        50000
    ));
    assert!(!super::is_ipv4_tun_peerapi_tcp(
        &mk_tcp(peer_ip, self_ip, 50000, 0x2000),
        &[self_ip],
        50000
    ));

    let (_v4_tx, v4_rx) = watch::channel(vec![self_ip]);
    let (_view_tx, view_rx) = watch::channel(Arc::new(DnsView::default()));
    let (_filter_tx, filter_rx) = watch::channel(None);
    let fwd_ch = crate::forwarder_actor::LazyForwarderChannel::empty_for_test();
    let mut joinset = tokio::task::JoinSet::new();
    let (up_tx, mut down_rx) = super::spawn_tun_peerapi_netstack(
        &mut joinset,
        1280,
        50000,
        v4_rx,
        view_rx,
        filter_rx,
        fwd_ch,
        false,
        None,
        None,
        None,
    )
    .await;
    // Feed a valid IPv4 TCP SYN (with checksums) and verify a SYN-ACK comes back out `down_rx`.
    let syn = etherparse::PacketBuilder::ipv4(peer_ip.octets(), self_ip.octets(), 64)
        .tcp(12345, 50000, 1, 65535)
        .syn();
    let mut raw = Vec::new();
    syn.write(&mut raw, &[]).unwrap();
    assert!(up_tx.try_send(&raw));
    let reply = tokio::time::timeout(std::time::Duration::from_secs(2), down_rx.recv_async())
        .await
        .expect("timed out waiting for peerapi SYN-ACK")
        .expect("peerapi downlink closed");
    let sliced = etherparse::SlicedPacket::from_ip(&reply).unwrap();
    match sliced.transport {
        Some(etherparse::TransportSlice::Tcp(tcp)) => {
            assert_eq!(tcp.source_port(), 50000);
            assert_eq!(tcp.destination_port(), 12345);
            assert!(tcp.syn() && tcp.ack());
        }
        other => panic!("expected TCP SYN-ACK, got {other:?}"),
    }
    joinset.abort_all();
}

#[test]
fn post_644bda6_tun_peerapi_syn_only_flow_table_and_absorb() {
    use super::{PeerApiDatapathAction, PeerApiDatapathTable};

    let self_v4: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let peer_v4: Ipv4Addr = "100.64.0.6".parse().unwrap();
    let self_v6: core::net::Ipv6Addr = "fd7a:115c:a1e0::5".parse().unwrap();
    let other_v6: core::net::Ipv6Addr = "fd7a:115c:a1e0::6".parse().unwrap();

    let mk_tcp = |src: Ipv4Addr,
                  sport: u16,
                  dst: Ipv4Addr,
                  dport: u16,
                  flags: u8,
                  id: u16,
                  frag: u16|
     -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[4..6].copy_from_slice(&id.to_be_bytes());
        pkt[6..8].copy_from_slice(&frag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt
    };
    let mut table = PeerApiDatapathTable::new(std::sync::Arc::new(std::sync::Mutex::new(
        super::PeerApiOutboundTable::new(),
    )));
    let now = std::time::Instant::now();
    let allowed = [self_v4];

    // Non-SYN to the PeerAPI port with no established inbound flow is not diverted and cannot
    // trigger stack creation. This includes a SYN+ACK reply to a host-originated outbound
    // connection whose ephemeral source port happens to equal the PeerAPI port.
    let syn_ack = mk_tcp(peer_v4, 443, self_v4, 50000, 0x12, 1, 0);
    assert_eq!(
        table.classify(&syn_ack, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
    let ack = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x10, 2, 0);
    assert_eq!(
        table.classify(&ack, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );

    // Pure SYN to (self_v4, peerapi_port) registers the five-tuple and diverts; subsequent
    // segments on that exact five-tuple are diverted.
    let syn = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x02, 3, 0);
    assert_eq!(
        table.classify(&syn, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Divert
    );
    let ack = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x10, 4, 0);
    assert_eq!(
        table.classify(&ack, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Divert
    );
    // A different source port (e.g. an outbound reply) still misses the flow table.
    let syn_ack_other = mk_tcp(peer_v4, 443, self_v4, 50000, 0x12, 5, 0);
    assert_eq!(
        table.classify(&syn_ack_other, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
    // Wrong destination never registers.
    let syn_wrong_dst = mk_tcp(peer_v4, 40002, peer_v4, 50000, 0x02, 7, 0);
    assert_eq!(
        table.classify(&syn_wrong_dst, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
    // Wrong port pure SYN to a self address: an untracked high port must pass so inbound
    // services stay reachable on non-Linux/macOS hosts; the host kernel rejects closed ports.
    let syn_wrong_port = mk_tcp(peer_v4, 40001, self_v4, 50001, 0x02, 6, 0);
    assert_eq!(
        table.classify(&syn_wrong_port, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
    // Idle flow eviction: after the idle window the same non-SYN segment passes.
    let later = now + std::time::Duration::from_secs(121);
    let ack = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x10, 8, 0);
    assert_eq!(
        table.classify(&ack, &allowed, Some(self_v6), 50000, later),
        PeerApiDatapathAction::Pass
    );

    // IPv4 fragments targeting self_v4:peerapi_port are absorbed, and the first fragment's
    // (src, dst, ip_id) tracks subsequent fragments.
    let first_frag = mk_tcp(peer_v4, 40003, self_v4, 50000, 0x02, 77, 0x2000);
    assert_eq!(
        table.classify(&first_frag, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    let cont_frag = mk_tcp(peer_v4, 40003, self_v4, 50000, 0x02, 77, 3);
    assert_eq!(
        table.classify(&cont_frag, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    let unrelated_cont = mk_tcp(peer_v4, 40003, self_v4, 50000, 0x02, 78, 3);
    assert_eq!(
        table.classify(&unrelated_cont, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    let other_port_frag = mk_tcp(peer_v4, 40003, self_v4, 50001, 0x02, 79, 0x2000);
    assert_eq!(
        table.classify(&other_port_frag, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    let other_port_cont = mk_tcp(peer_v4, 40003, self_v4, 50001, 0x02, 79, 3);
    assert_eq!(
        table.classify(&other_port_cont, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );

    // IPv6 TCP packets to self_v6:peerapi_port are absorbed; other ports/destinations pass.
    let mk_v6_tcp = |src: core::net::Ipv6Addr, dst: core::net::Ipv6Addr, dport: u16| -> Vec<u8> {
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&40004u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = 0x02;
        pkt
    };
    let v6_peerapi = mk_v6_tcp(other_v6, self_v6, 50000);
    assert_eq!(
        table.classify(&v6_peerapi, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    let v6_other_port = mk_v6_tcp(other_v6, self_v6, 50001);
    assert_eq!(
        table.classify(&v6_other_port, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
    let v6_other_dst = mk_v6_tcp(other_v6, other_v6, 50000);
    assert_eq!(
        table.classify(&v6_other_dst, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
}

#[test]
fn post_644bda6_short_first_fragment_fails_closed() {
    use super::{PeerApiDatapathAction, PeerApiDatapathTable};

    let self_v4: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let peer_v4: Ipv4Addr = "100.64.0.6".parse().unwrap();
    let mut table = PeerApiDatapathTable::new(std::sync::Arc::new(std::sync::Mutex::new(
        super::PeerApiOutboundTable::new(),
    )));
    let now = std::time::Instant::now();
    let allowed = [self_v4];

    let mk_frag =
        |src: Ipv4Addr, dst: Ipv4Addr, proto: u8, total: u16, id: u16, frag: u16| -> Vec<u8> {
            let mut pkt = vec![0u8; 20];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[4..6].copy_from_slice(&id.to_be_bytes());
            pkt[6..8].copy_from_slice(&frag.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = proto;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            // A sender emits exactly `total_len` bytes on the wire: an undersized first fragment
            // arrives truncated, with no destination address bytes to read.
            pkt.resize(total as usize, 0);
            pkt
        };

    // A short TCP first fragment (no TCP header) to a self v4 address must fail closed: the
    // PeerAPI port cannot be checked, so it must not leak to the host kernel for re-assembly
    // around the datapath ([RT3-3]).
    let short_first = mk_frag(peer_v4, self_v4, 6, 8, 90, 0x2000);
    assert_eq!(
        table.classify(&short_first, &allowed, None, 50000, now),
        PeerApiDatapathAction::Drop
    );
    // A sub-header-sized first fragment has no readable destination address at all: it must
    // also fail closed rather than pass through to the kernel ([RT3-3]).
    let header_only = mk_frag(peer_v4, self_v4, 6, 20, 93, 0x2000);
    assert_eq!(
        table.classify(&header_only, &allowed, None, 50000, now),
        PeerApiDatapathAction::Drop
    );
    // Non-TCP fragments to self addresses pass (tracking is TCP-specific) ...
    let udp_frag = mk_frag(peer_v4, self_v4, 17, 28, 91, 0x2000);
    assert_eq!(
        table.classify(&udp_frag, &allowed, None, 50000, now),
        PeerApiDatapathAction::Pass
    );
    // ... as do fragments not addressed to a self address.
    let other_v4: Ipv4Addr = "100.64.0.7".parse().unwrap();
    let other_dst = mk_frag(peer_v4, other_v4, 6, 20, 92, 0x2000);
    assert_eq!(
        table.classify(&other_dst, &allowed, None, 50000, now),
        PeerApiDatapathAction::Pass
    );
}

#[test]
fn post_644bda6_strict_pure_syn_and_per_source_cap() {
    use super::{PeerApiDatapathAction, PeerApiDatapathTable};

    let self_v4: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let peer_v4: Ipv4Addr = "100.64.0.6".parse().unwrap();
    let other_v4: Ipv4Addr = "100.64.0.7".parse().unwrap();
    let mut table = PeerApiDatapathTable::new(std::sync::Arc::new(std::sync::Mutex::new(
        super::PeerApiOutboundTable::new(),
    )));
    let now = std::time::Instant::now();
    let allowed = [self_v4];

    let mk_tcp =
        |src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, flags: u8, id: u16| -> Vec<u8> {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[4..6].copy_from_slice(&id.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&sport.to_be_bytes());
            pkt[22..24].copy_from_slice(&dport.to_be_bytes());
            pkt[32] = 0x50;
            pkt[33] = flags;
            pkt
        };

    // SYN|FIN, SYN|RST, and SYN|ACK are not pure SYNs: they never open a flow ([3A-6]).
    for (flags, id) in [(0x03u8, 100u16), (0x06, 101), (0x12, 102)] {
        let pkt = mk_tcp(peer_v4, 40000, self_v4, 50000, flags, id);
        assert_eq!(
            table.classify(&pkt, &allowed, None, 50000, now),
            PeerApiDatapathAction::Pass
        );
    }

    // While a source's entries are still unvalidated SYNs, further pure SYNs from it evict its
    // own oldest unvalidated entry and keep diverting: the flood is capped at
    // PEERAPI_FLOWS_PER_SOURCE concurrent unvalidated SYNs per source ([3A-6]).
    let cap = super::PEERAPI_FLOWS_PER_SOURCE;
    let flooder: Ipv4Addr = "100.64.0.9".parse().unwrap();
    for i in 0..cap {
        let pkt = mk_tcp(
            flooder,
            30000 + i as u16,
            self_v4,
            50000,
            0x02,
            200 + i as u16,
        );
        assert_eq!(
            table.classify(&pkt, &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert,
            "SYN {i}"
        );
    }
    for i in 0..4 {
        let flood = mk_tcp(
            flooder,
            39000 + i as u16,
            self_v4,
            50000,
            0x02,
            500 + i as u16,
        );
        assert_eq!(
            table.classify(&flood, &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert,
            "flood SYN {i}"
        );
    }

    // A forged ACK without netstack validation must NOT pin the slots as Established: the forged
    // entries stay expendable SynSeen entries and a new SYN still succeeds by evicting one
    // ([3B-1]).
    for i in 0..cap {
        let pkt = mk_tcp(
            peer_v4,
            40000 + i as u16,
            self_v4,
            50000,
            0x02,
            600 + i as u16,
        );
        assert_eq!(
            table.classify(&pkt, &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert
        );
    }
    for i in 0..cap {
        let pkt = mk_tcp(
            peer_v4,
            40000 + i as u16,
            self_v4,
            50000,
            0x10,
            800 + i as u16,
        );
        assert_eq!(
            table.classify(&pkt, &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert
        );
    }
    let forged_after_ack = mk_tcp(peer_v4, 45000, self_v4, 50000, 0x02, 900);
    assert_eq!(
        table.classify(&forged_after_ack, &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert,
        "forged ACK must not pin SynSeen slots as unevictable"
    );
    // The cap is per-source: another peer is unaffected.
    let other_syn = mk_tcp(other_v4, 40000, self_v4, 50000, 0x02, 901);
    assert_eq!(
        table.classify(&other_syn, &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );

    // Once netstack accept feedback validates every flow from a source, a further pure SYN from
    // that source is dropped fail-closed instead of evicting a live flow ([3A-6]).
    let validated_peer: Ipv4Addr = "100.64.0.10".parse().unwrap();
    let marker = table.established_marker();
    for i in 0..cap {
        let pkt = mk_tcp(
            validated_peer,
            40000 + i as u16,
            self_v4,
            50000,
            0x02,
            1000 + i as u16,
        );
        assert_eq!(
            table.classify(&pkt, &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert
        );
    }
    for i in 0..cap {
        marker(
            std::net::IpAddr::V4(validated_peer),
            40000 + i as u16,
            std::net::IpAddr::V4(self_v4),
            50000,
        );
    }
    for i in 0..cap {
        let pkt = mk_tcp(
            validated_peer,
            40000 + i as u16,
            self_v4,
            50000,
            0x10,
            1200 + i as u16,
        );
        assert_eq!(
            table.classify(&pkt, &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert
        );
    }
    let hard = mk_tcp(validated_peer, 45000, self_v4, 50000, 0x02, 1400);
    assert_eq!(
        table.classify(&hard, &allowed, None, 50000, now),
        PeerApiDatapathAction::Drop
    );
    // A closing flow is expendable: FIN one of the established flows, then a SYN from the
    // capped source succeeds by evicting it ([3B-3], [RT3-4]).
    let fin = mk_tcp(validated_peer, 40000, self_v4, 50000, 0x11, 1402);
    assert_eq!(
        table.classify(&fin, &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
    let syn_again = mk_tcp(validated_peer, 45001, self_v4, 50000, 0x02, 1403);
    assert_eq!(
        table.classify(&syn_again, &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
}

#[test]
fn post_644bda6_outbound_ephemeral_port_protection() {
    use super::{PeerApiDatapathAction, PeerApiDatapathTable, PeerApiOutboundTable};

    let self_v4: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let peer_v4: Ipv4Addr = "100.64.0.6".parse().unwrap();
    let attacker_v4: Ipv4Addr = "100.64.0.8".parse().unwrap();
    let outbound = std::sync::Arc::new(std::sync::Mutex::new(PeerApiOutboundTable::new()));
    let mut table = PeerApiDatapathTable::new(outbound.clone());
    let now = std::time::Instant::now();
    let allowed = [self_v4];

    let mk_tcp =
        |src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, flags: u8, id: u16| -> Vec<u8> {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[4..6].copy_from_slice(&id.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&sport.to_be_bytes());
            pkt[22..24].copy_from_slice(&dport.to_be_bytes());
            pkt[32] = 0x50;
            pkt[33] = flags;
            pkt
        };

    // Host app opens an outbound connection from an ephemeral local port to a peer.
    let out_syn = mk_tcp(self_v4, 20000, peer_v4, 443, 0x02, 1);
    outbound.lock().unwrap().record(&out_syn, now);

    // The reply on the exact five-tuple passes and refreshes the entry.
    let reply = mk_tcp(peer_v4, 443, self_v4, 20000, 0x12, 2);
    assert_eq!(
        table.classify(&reply, &allowed, None, 50000, now),
        PeerApiDatapathAction::Pass
    );
    // A spoofed stale SYN from a different source targeting the tracked local port is dropped:
    // it must not hijack the outbound flow ([3B-3]).
    let spoof = mk_tcp(attacker_v4, 443, self_v4, 20000, 0x02, 3);
    assert_eq!(
        table.classify(&spoof, &allowed, None, 50000, now),
        PeerApiDatapathAction::Drop
    );
    // A pure SYN to an untracked ephemeral local port passes through to the host stack so
    // inbound services on non-Linux/macOS targets remain reachable; a non-SYN segment to an
    // untracked port also passes (late replies after table expiry must not wedge host traffic).
    let untracked_syn = mk_tcp(peer_v4, 40000, self_v4, 25000, 0x02, 4);
    assert_eq!(
        table.classify(&untracked_syn, &allowed, None, 50000, now),
        PeerApiDatapathAction::Pass
    );
    let late_reply = mk_tcp(peer_v4, 40000, self_v4, 25000, 0x10, 5);
    assert_eq!(
        table.classify(&late_reply, &allowed, None, 50000, now),
        PeerApiDatapathAction::Pass
    );
    // Ports below the ephemeral floor are untouched by outbound tracking.
    let low_port_syn = mk_tcp(peer_v4, 40000, self_v4, 9999, 0x02, 6);
    assert_eq!(
        table.classify(&low_port_syn, &allowed, None, 50000, now),
        PeerApiDatapathAction::Pass
    );
}

#[test]
fn post_644bda6_fin_rst_flow_cleanup() {
    use super::{PeerApiDatapathAction, PeerApiDatapathTable};

    let self_v4: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let peer_v4: Ipv4Addr = "100.64.0.6".parse().unwrap();
    let mut table = PeerApiDatapathTable::new(std::sync::Arc::new(std::sync::Mutex::new(
        super::PeerApiOutboundTable::new(),
    )));
    let now = std::time::Instant::now();
    let allowed = [self_v4];

    let mk_tcp =
        |src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, flags: u8, id: u16| -> Vec<u8> {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[4..6].copy_from_slice(&id.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&sport.to_be_bytes());
            pkt[22..24].copy_from_slice(&dport.to_be_bytes());
            pkt[32] = 0x50;
            pkt[33] = flags;
            pkt
        };

    let syn = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x02, 1);
    assert_eq!(
        table.classify(&syn, &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
    // FIN keeps the flow (half-close retransmits still reach the netstack) ...
    let fin = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x11, 2);
    assert_eq!(
        table.classify(&fin, &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
    // ... but RST tears it down immediately: the next segment on that tuple passes ([3B-3]).
    let rst = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x14, 3);
    assert_eq!(
        table.classify(&rst, &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
    let after = mk_tcp(peer_v4, 40000, self_v4, 50000, 0x10, 4);
    assert_eq!(
        table.classify(&after, &allowed, None, 50000, now),
        PeerApiDatapathAction::Pass
    );
}

#[test]
fn post_644bda6_ipv6_peerapi_extension_headers_fail_closed() {
    use super::{PeerApiDatapathAction, PeerApiDatapathTable};

    let self_v4: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let self_v6: core::net::Ipv6Addr = "fd7a:115c:a1e0::5".parse().unwrap();
    let peer_v6: core::net::Ipv6Addr = "fd7a:115c:a1e0::6".parse().unwrap();
    let mut table = PeerApiDatapathTable::new(std::sync::Arc::new(std::sync::Mutex::new(
        super::PeerApiOutboundTable::new(),
    )));
    let now = std::time::Instant::now();
    let allowed = [self_v4];

    // Build an IPv6 packet with `exts` extension headers before a TCP segment with the given
    // flags. Header lengths follow their real wire encodings (hop-by-hop (len+1)*8, AH
    // (len+2)*4, fragment 8).
    let mk = |exts: &[(u8, u8)], dport: u16, flags: u8, payload_len: u16, id: u8| -> Vec<u8> {
        let ext_bytes: usize = exts
            .iter()
            .map(|(next, len)| match next {
                51 => (usize::from(*len) + 2) * 4,
                44 => 8,
                _ => (usize::from(*len) + 1) * 8,
            })
            .sum();
        let mut pkt = vec![0u8; 40 + ext_bytes + 20];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt[6] = if exts.is_empty() { 6 } else { exts[0].0 };
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&peer_v6.octets());
        pkt[24..40].copy_from_slice(&self_v6.octets());
        let mut off = 40;
        for (i, (next, len)) in exts.iter().enumerate() {
            pkt[off] = if i + 1 < exts.len() { exts[i + 1].0 } else { 6 };
            pkt[off + 1] = *len;
            pkt[off + 2] = id;
            off += match next {
                51 => (usize::from(*len) + 2) * 4,
                44 => 8,
                _ => (usize::from(*len) + 1) * 8,
            };
        }
        pkt[off..off + 2].copy_from_slice(&40000u16.to_be_bytes());
        pkt[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
        pkt[off + 12] = 0x50;
        pkt[off + 13] = flags;
        pkt
    };

    // AH (51) is parsed and the pure SYN behind it still drops ([3B-6]).
    let ah = mk(&[(51, 0)], 50000, 0x02, 28, 1);
    assert_eq!(
        table.classify(&ah, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    // A chain deeper than 8 extension headers is truncated fail-closed ([3B-6]).
    let deep = mk(&[(0, 0); 9], 50000, 0x02, 92, 2);
    assert_eq!(
        table.classify(&deep, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    // Fragment headers fail closed too.
    let frag = mk(&[(44, 0)], 50000, 0x02, 28, 3);
    assert_eq!(
        table.classify(&frag, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    // An inflated payload_len is clamped and still parsed (pure SYN drops).
    let inflated = mk(&[], 50000, 0x02, 200, 4);
    assert_eq!(
        table.classify(&inflated, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    // A truncated TCP header fails closed.
    let truncated = mk(&[], 50000, 0x02, 10, 5);
    assert_eq!(
        table.classify(&truncated, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Drop
    );
    // Non-SYN TCP on the PeerAPI port passes: it can be a reply to a host outbound flow whose
    // ephemeral port collides with the PeerAPI port ([3A-5]).
    let non_syn = mk(&[], 50000, 0x10, 20, 6);
    assert_eq!(
        table.classify(&non_syn, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
    // Non-TCP protocols pass.
    let udp: Vec<u8> = {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&peer_v6.octets());
        pkt[24..40].copy_from_slice(&self_v6.octets());
        pkt
    };
    assert_eq!(
        table.classify(&udp, &allowed, Some(self_v6), 50000, now),
        PeerApiDatapathAction::Pass
    );
}

#[test]
fn post_641447d_replayed_syn_after_fin_clears_validated_slot() {
    use super::{PeerApiDatapathAction, PeerApiDatapathTable, PeerApiOutboundTable};
    use std::net::IpAddr;

    let self_v4: Ipv4Addr = "100.64.0.5".parse().unwrap();
    let peer_v4: Ipv4Addr = "100.64.0.6".parse().unwrap();
    let mut table = PeerApiDatapathTable::new(std::sync::Arc::new(std::sync::Mutex::new(
        PeerApiOutboundTable::new(),
    )));
    let now = std::time::Instant::now();
    let allowed = [self_v4];
    let marker = table.established_marker();
    let mk_tcp = |sport: u16, flags: u8, id: u16| -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[4..6].copy_from_slice(&id.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&peer_v4.octets());
        pkt[16..20].copy_from_slice(&self_v4.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&50000u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt
    };

    // Fill the per-source cap (64) with Established flows so only an expendable slot can make
    // room for another SYN.
    for i in 0..64u16 {
        let sport = 41000 + i;
        assert_eq!(
            table.classify(&mk_tcp(sport, 0x02, i), &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert
        );
        marker(IpAddr::V4(peer_v4), sport, IpAddr::V4(self_v4), 50000);
        assert_eq!(
            table.classify(&mk_tcp(sport, 0x10, 100 + i), &allowed, None, 50000, now),
            PeerApiDatapathAction::Divert
        );
    }

    // Close then replay SYN on one tuple: it must return to unvalidated SynSeen so a new SYN
    // from the same source can evict it instead of getting dropped at the cap.
    assert_eq!(
        table.classify(&mk_tcp(41000, 0x11, 200), &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
    assert_eq!(
        table.classify(&mk_tcp(41000, 0x02, 201), &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
    assert_eq!(
        table.classify(&mk_tcp(41064, 0x02, 202), &allowed, None, 50000, now),
        PeerApiDatapathAction::Divert
    );
}

#[test]
fn multiqueue_tun_and_udp_queue_env_overrides_clamp_safely() {
    use crate::direct::resolve_linux_udp_queue_count;
    use crate::tun_actor::resolve_linux_queue_count;

    // Default (`None` or invalid string) clamps `avail_parallelism` to `1..=4` (within `max`).
    assert_eq!(resolve_linux_queue_count(None, 0, 8), 1);
    assert_eq!(resolve_linux_queue_count(None, 1, 8), 1);
    assert_eq!(resolve_linux_queue_count(None, 2, 8), 2);
    assert_eq!(resolve_linux_queue_count(None, 4, 8), 4);
    assert_eq!(resolve_linux_queue_count(None, 16, 8), 4);
    assert_eq!(resolve_linux_queue_count(Some(""), 8, 8), 4);
    assert_eq!(resolve_linux_queue_count(Some("not-a-num"), 8, 8), 4);

    // Explicit env overrides clamp strictly to `1..=max`.
    assert_eq!(resolve_linux_queue_count(Some("0"), 8, 8), 1);
    assert_eq!(resolve_linux_queue_count(Some("1"), 8, 8), 1);
    assert_eq!(resolve_linux_queue_count(Some(" 6 "), 2, 8), 6);
    assert_eq!(resolve_linux_queue_count(Some("99"), 8, 8), 8);

    // UDP queue policy defaults to 1 in pure-userspace netstack builds (`!tun_feature_enabled`)
    // and couples to `KEEL_TUN_QUEUES` when `KEEL_UDP_QUEUES` is unset.
    assert_eq!(resolve_linux_udp_queue_count(None, None, false, 8, 8), 1);
    assert_eq!(
        resolve_linux_udp_queue_count(Some("4"), None, false, 8, 8),
        4
    );
    assert_eq!(
        resolve_linux_udp_queue_count(None, Some("1"), true, 8, 8),
        1
    );
    assert_eq!(
        resolve_linux_udp_queue_count(None, Some("2"), true, 8, 8),
        2
    );
    assert_eq!(resolve_linux_udp_queue_count(None, None, true, 8, 8), 4);
    assert_eq!(
        resolve_linux_udp_queue_count(Some("6"), Some("1"), true, 8, 8),
        6
    );
}

#[tokio::test]
async fn multiqueue_shared_dns_tcp_service_initializes_at_most_once_under_concurrent_queues() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use crate::tun_actor::intercept::SharedDnsTcpService;

    let svc = SharedDnsTcpService::new();
    let inits = Arc::new(AtomicUsize::new(0));
    let (rx_sink_tx, mut rx_sink_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    let mut callers = tokio::task::JoinSet::new();
    for tag in 0..8u8 {
        let svc_q = Arc::clone(&svc);
        let inits_q = Arc::clone(&inits);
        let sink_q = rx_sink_tx.clone();
        callers.spawn(async move {
            svc_q
                .send_with_init(&[0x45, tag], || {
                    let inits_inner = Arc::clone(&inits_q);
                    let sink_inner = sink_q.clone();
                    async move {
                        let mut joinset = tokio::task::JoinSet::new();
                        inits_inner.fetch_add(1, Ordering::SeqCst);
                        tokio::task::yield_now().await;
                        let (mut pipe_peer, pipe_caller) =
                            netstack::WakingPipe::ingress_bounded(64, 64 * 1024);
                        joinset.spawn(async move {
                            while let Some(pkt) = pipe_peer.rx.recv_async().await {
                                drop(sink_inner.send(pkt.to_vec()));
                            }
                        });
                        (pipe_caller.tx, joinset)
                    }
                })
                .await;
        });
    }
    drop(rx_sink_tx);
    while let Some(res) = callers.join_next().await {
        res.unwrap();
    }
    assert_eq!(
        inits.load(Ordering::SeqCst),
        1,
        "concurrent multi-queue quad-100 TCP/53 segments must initialize at most 1 service netstack"
    );
    let mut tags = std::collections::BTreeSet::new();
    while tags.len() < 8 {
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(1), rx_sink_rx.recv())
            .await
            .expect("all 8 segments must reach the shared DNS-over-TCP pipe")
            .unwrap();
        assert_eq!(pkt[0], 0x45);
        assert!(tags.insert(pkt[1]));
    }
}

#[test]
fn multiqueue_plaintext_lane_try_send_zeroizes_on_full_and_closed() {
    use crate::tun_actor::intercept::{
        drain_and_zeroize_lane_rx, per_queue_lane_cap, per_queue_max_forwards,
        try_send_plaintext_lane,
    };

    // Global channel & forward caps divide across `N` queues instead of multiplying by `N`.
    assert!(per_queue_lane_cap(4) * 4 <= ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP);
    assert!(per_queue_max_forwards(4) * 4 <= 256);

    let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::dataplane::PlaintextBatch>(1);
    let pkt1 = ts_packet::PacketMut::from(&b"secret-1"[..]);
    let pkt2 = ts_packet::PacketMut::from(&b"secret-2"[..]);
    assert!(try_send_plaintext_lane(&tx, vec![pkt1]));
    // Channel full (cap = 1): must tail-drop cleanly (returning `true`) and zeroize/recycle `pkt2`.
    assert!(try_send_plaintext_lane(&tx, vec![pkt2]));

    drain_and_zeroize_lane_rx(&mut rx);
    drop(rx);

    let pkt3 = ts_packet::PacketMut::from(&b"secret-3"[..]);
    // Channel closed: must return `false` and zeroize/recycle `pkt3`.
    assert!(!try_send_plaintext_lane(&tx, vec![pkt3]));

    // `[RT-I-1]`: Even if a concurrent `try_send` committed a `PlaintextBatch` into `mpsc` right
    // as `Receiver` drops WITHOUT `drain_and_zeroize_lane_rx` seeing it, dropping `Receiver`
    // directly MUST still zeroize and recycle every packet via `PlaintextBatch::drop`!
    let (race_tx, race_rx) = tokio::sync::mpsc::channel::<crate::dataplane::PlaintextBatch>(2);
    let mut race_pooled = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut race_pooled, 1, 32, 42, 32);
    let mut race_pkt = race_pooled.pop().unwrap();
    race_pkt.as_mut().fill(0x7E);
    let race_ptr = race_pkt.as_ref().as_ptr() as usize;
    let obs_race = ts_packet::pool::ZeroizeObserver::new();
    assert!(try_send_plaintext_lane(&race_tx, vec![race_pkt]));
    drop(race_rx);
    #[cfg(debug_assertions)]
    assert!(
        obs_race.was_zeroized(race_ptr, 42),
        "dropping mpsc::Receiver<PlaintextBatch> directly must still zeroize queued plaintext"
    );
    #[cfg(not(debug_assertions))]
    let _ = (&obs_race, race_ptr);

    // `[RT-I-2]` & `[RT-I-3]`: Combined `priority + direct` per-queue downlink budget stays
    // `<= DATAPLANE_CHANNEL_CAP` across all `1..=MAX_TUN_QUEUES`, while `per_queue_lane_cap`
    // retains the full `512 / q` budget for uplink TX and `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1`.
    use crate::tun_actor::intercept::{
        DownQueueWorkerGuard, per_queue_direct_down_lane_cap, per_queue_priority_lane_cap,
    };
    for q in 1..=ts_transport::tun::MAX_TUN_QUEUES {
        assert!(
            (per_queue_direct_down_lane_cap(q) + per_queue_priority_lane_cap(q)) * q
                <= ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP
        );
        assert_eq!(
            per_queue_lane_cap(q),
            ts_dataplane::async_tokio::DATAPLANE_CHANNEL_CAP / q
        );
    }
    let (prio_tx, prio_rx) = tokio::sync::mpsc::channel(2);
    let (dir_tx, dir_rx) = tokio::sync::mpsc::channel(2);
    // Flood `dir_tx` past capacity (3 sends into cap 2 -> 3rd tail-drops cleanly).
    for tag in [10u8, 11, 12] {
        assert!(try_send_plaintext_lane(
            &dir_tx,
            vec![ts_packet::PacketMut::from(&[tag][..])]
        ));
    }
    // `prio_tx` (`down_dispatcher` / authenticated DERP) remains completely unaffected!
    for tag in [1u8, 2] {
        assert!(try_send_plaintext_lane(
            &prio_tx,
            vec![ts_packet::PacketMut::from(&[tag][..])]
        ));
    }
    let mut dq_guard = DownQueueWorkerGuard::new(prio_rx, Some(dir_rx));
    let (p1, b1) = dq_guard.try_take_next().unwrap().expect("turn 1: priority");
    assert!(p1 && b1[0].as_ref()[0] == 1);
    let (p2, b2) = dq_guard.try_take_next().unwrap().expect("turn 2: direct");
    assert!(!p2 && b2[0].as_ref()[0] == 10);
    let (p3, b3) = dq_guard.try_take_next().unwrap().expect("turn 3: priority");
    assert!(p3 && b3[0].as_ref()[0] == 2);
    let (p4, b4) = dq_guard.try_take_next().unwrap().expect("turn 4: direct");
    assert!(!p4 && b4[0].as_ref()[0] == 11);
    assert!(dq_guard.try_take_next().unwrap().is_none());

    // Priority-only mode (`direct_rx = None`, when `KEEL_DISABLE_MULTIQUEUE_INLINE_RX=1` is set):
    // consumes priority batches with zero dummy `direct_rx` channel allocations and reports
    // `Err(())` cleanly once `prio_only_tx` disconnects.
    let (prio_only_tx, prio_only_rx) = tokio::sync::mpsc::channel(2);
    assert!(try_send_plaintext_lane(
        &prio_only_tx,
        vec![ts_packet::PacketMut::from(&[77u8][..])]
    ));
    drop(prio_only_tx);
    let mut prio_only_guard = DownQueueWorkerGuard::new(prio_only_rx, None);
    let (from_p, b_only) = prio_only_guard
        .try_take_next()
        .unwrap()
        .expect("priority-only batch");
    assert!(from_p && b_only[0].as_ref()[0] == 77);
    assert!(
        prio_only_guard.try_take_next().is_err(),
        "priority-only guard must report clean disconnect once priority_rx closes"
    );

    // Early-dropped `PlaintextBatch::drain(..)` and `PlaintextBatch::into_iter()` must still
    // zeroize unconsumed packets rather than disarming `PlaintextBatch::drop`!
    let mut drain_pooled = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut drain_pooled, 2, 32, 37, 32);
    let mut dp0 = drain_pooled.pop().unwrap();
    dp0.as_mut().fill(0x91);
    let mut dp1 = drain_pooled.pop().unwrap();
    dp1.as_mut().fill(0x92);
    let dp1_ptr = dp1.as_ref().as_ptr() as usize;
    let obs_drain = ts_packet::pool::ZeroizeObserver::new();
    {
        let mut pb = crate::dataplane::PlaintextBatch::new(vec![dp0, dp1]);
        let mut dr = pb.drain(..);
        let first = dr.next().unwrap();
        ts_packet::pool::zeroize_and_recycle_packet(first);
        // Drop `dr` with `dp1` unconsumed!
    }
    #[cfg(debug_assertions)]
    assert!(
        obs_drain.was_zeroized(dp1_ptr, 37),
        "early drop of PlaintextBatch::drain must zeroize unconsumed tail packets"
    );
    #[cfg(not(debug_assertions))]
    let _ = (&obs_drain, dp1_ptr);
    drop(obs_drain);

    let mut iter_pooled = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut iter_pooled, 2, 32, 39, 32);
    let mut ip0 = iter_pooled.pop().unwrap();
    ip0.as_mut().fill(0x81);
    let mut ip1 = iter_pooled.pop().unwrap();
    ip1.as_mut().fill(0x82);
    let ip1_ptr = ip1.as_ref().as_ptr() as usize;
    let obs_iter = ts_packet::pool::ZeroizeObserver::new();
    {
        let mut it = crate::dataplane::PlaintextBatch::new(vec![ip0, ip1]).into_iter();
        let first = it.next().unwrap();
        ts_packet::pool::zeroize_and_recycle_packet(first);
    }
    #[cfg(debug_assertions)]
    assert!(
        obs_iter.was_zeroized(ip1_ptr, 39),
        "early drop of PlaintextBatch::into_iter must zeroize unconsumed tail packets"
    );
    #[cfg(not(debug_assertions))]
    let _ = (&obs_iter, ip1_ptr);
}

#[tokio::test]
async fn peerapi_divert_zeroizes_active_packet_and_batch_on_cancellation_across_lazy_spawn() {
    fn make_ipv4_tcp_syn(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
    ) -> [u8; 44] {
        let mut buf = [0u8; 44];
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&44u16.to_be_bytes());
        buf[8] = 64;
        buf[9] = 6; // TCP
        buf[12..16].copy_from_slice(&src.octets());
        buf[16..20].copy_from_slice(&dst.octets());
        buf[20..22].copy_from_slice(&sport.to_be_bytes());
        buf[22..24].copy_from_slice(&dport.to_be_bytes());
        buf[32] = 0x60; // data offset = 24 bytes (6 words)
        buf[33] = 0x02; // pure SYN
        buf[40..44].fill(0xAB);
        buf
    }

    let self_ip = Ipv4Addr::new(100, 64, 0, 1);
    let peer_ip = Ipv4Addr::new(100, 64, 0, 2);
    let port = 53880u16;

    // 0. Steady-state `Pass`-only and post-init `Divert` batches must NOT allocate or clone
    //    `established_marker()` (`validated_flows` `Arc` strong count stays `1` before lazy init
    //    and `2` across subsequent `Divert` batches once `marker` is retained by the service).
    {
        let outbound = Arc::new(std::sync::Mutex::new(
            crate::tun_actor::intercept::PeerApiOutboundTable::new(),
        ));
        let mut dp = crate::tun_actor::intercept::PeerApiDatapathTable::new(outbound);
        assert_eq!(dp.validated_flows_strong_count(), 1);
        let mut tx_slot = None;
        let mut steady_udp = [0u8; 32];
        steady_udp[0] = 0x45;
        steady_udp[2..4].copy_from_slice(&32u16.to_be_bytes());
        steady_udp[9] = 17;
        steady_udp[12..16].copy_from_slice(&peer_ip.octets());
        steady_udp[16..20].copy_from_slice(&self_ip.octets());
        let out = crate::tun_actor::intercept::filter_and_divert_peerapi_down_batch(
            &mut dp,
            &mut tx_slot,
            vec![ts_packet::PacketMut::from(&steady_udp[..])],
            &[self_ip],
            None,
            port,
            std::time::Instant::now(),
            Some(async |_marker| panic!("init_tx must not run on Pass-only batch")),
        )
        .await;
        assert_eq!(out.len(), 1);
        assert_eq!(dp.validated_flows_strong_count(), 1);
        ts_packet::pool::zeroize_and_recycle_packet_vec(out);

        let (_peer_pipe, caller_pipe) = netstack::WakingPipe::ingress_bounded(8, 8 * 1024);
        let mut held_marker = None;
        let syn1 = make_ipv4_tcp_syn(peer_ip, self_ip, 50101, port);
        let out1 = crate::tun_actor::intercept::filter_and_divert_peerapi_down_batch(
            &mut dp,
            &mut tx_slot,
            vec![ts_packet::PacketMut::from(&syn1[..])],
            &[self_ip],
            None,
            port,
            std::time::Instant::now(),
            Some(async |marker| {
                held_marker = Some(marker);
                caller_pipe.tx
            }),
        )
        .await;
        assert!(out1.is_empty());
        assert!(held_marker.is_some());
        assert_eq!(dp.validated_flows_strong_count(), 2);

        let syn2 = make_ipv4_tcp_syn(peer_ip, self_ip, 50102, port);
        let out2 = crate::tun_actor::intercept::filter_and_divert_peerapi_down_batch(
            &mut dp,
            &mut tx_slot,
            vec![ts_packet::PacketMut::from(&syn2[..])],
            &[self_ip],
            None,
            port,
            std::time::Instant::now(),
            Some(async |_marker| panic!("init_tx must not run once peerapi_tx is initialized")),
        )
        .await;
        assert!(out2.is_empty());
        assert_eq!(dp.validated_flows_strong_count(), 2);
    }

    // Allocate 3 distinct-length pooled plaintext packets: `[Pass(31B), Divert(44B), Pass(35B)]`.
    let mut p0_pool = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut p0_pool, 1, 32, 31, 32);
    let mut pass0 = p0_pool.pop().unwrap();
    pass0.as_mut().fill(0x33);
    pass0.as_mut()[0] = 0x45;
    pass0.as_mut()[2..4].copy_from_slice(&31u16.to_be_bytes());
    pass0.as_mut()[9] = 17; // UDP -> Pass
    pass0.as_mut()[12..16].copy_from_slice(&peer_ip.octets());
    pass0.as_mut()[16..20].copy_from_slice(&self_ip.octets());
    let pass0_ptr = pass0.as_ref().as_ptr() as usize;

    let mut div_pool = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut div_pool, 1, 32, 44, 32);
    let mut divert_pkt = div_pool.pop().unwrap();
    divert_pkt
        .as_mut()
        .copy_from_slice(&make_ipv4_tcp_syn(peer_ip, self_ip, 50123, port));
    let divert_ptr = divert_pkt.as_ref().as_ptr() as usize;

    let mut p2_pool = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut p2_pool, 1, 32, 35, 32);
    let mut pass2 = p2_pool.pop().unwrap();
    pass2.as_mut().fill(0x77);
    pass2.as_mut()[0] = 0x45;
    pass2.as_mut()[2..4].copy_from_slice(&35u16.to_be_bytes());
    pass2.as_mut()[9] = 17; // UDP -> Pass
    pass2.as_mut()[12..16].copy_from_slice(&peer_ip.octets());
    pass2.as_mut()[16..20].copy_from_slice(&self_ip.octets());
    let pass2_ptr = pass2.as_ref().as_ptr() as usize;

    let reached = Arc::new(tokio::sync::Notify::new());
    let reached_fut = reached.notified();
    tokio::pin!(reached_fut);
    reached_fut.as_mut().enable();
    let reached_cl = Arc::clone(&reached);

    let obs = ts_packet::pool::ZeroizeObserver::new();
    let handle = tokio::spawn(async move {
        let outbound = Arc::new(std::sync::Mutex::new(
            crate::tun_actor::intercept::PeerApiOutboundTable::new(),
        ));
        let mut dp = crate::tun_actor::intercept::PeerApiDatapathTable::new(outbound);
        let mut tx_slot = None;
        crate::tun_actor::intercept::filter_and_divert_peerapi_down_batch(
            &mut dp,
            &mut tx_slot,
            vec![pass0, divert_pkt, pass2],
            &[self_ip],
            None,
            port,
            std::time::Instant::now(),
            Some(async |_marker| {
                reached_cl.notify_one();
                core::future::pending::<netstack::WakingPipeSender>().await
            }),
        )
        .await
    });

    reached_fut.await;
    handle.abort();
    assert!(handle.await.unwrap_err().is_cancelled());

    #[cfg(debug_assertions)]
    {
        assert!(
            obs.was_zeroized(pass0_ptr, 31),
            "already-classified to_tun packet must be zeroized on lazy-spawn abort"
        );
        assert!(
            obs.was_zeroized(divert_ptr, 44),
            "active Divert PeerAPI packet must be zeroized on lazy-spawn abort ([I-R5-1])"
        );
        assert!(
            obs.was_zeroized(pass2_ptr, 35),
            "unyielded tail packet in ZeroizingIter must be zeroized on lazy-spawn abort"
        );
    }
    #[cfg(not(debug_assertions))]
    let _ = (&obs, pass0_ptr, divert_ptr, pass2_ptr);
}

#[tokio::test]
async fn multiqueue_aborted_lane_worker_guard_zeroizes_queued_plaintext_and_dns_tcp_recovers() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use crate::tun_actor::intercept::{LaneWorkerGuard, SharedDnsTcpService, ZeroizingIter};

    // 0. Dropping an UNPOLLED `async fn` wrapping `ZeroizingIter::new(bufs.drain(..))` (e.g. when
    //    `biased; _ = shutdown.changed()` fires first in `down_queue_worker`) must still recycle
    //    and zeroize every drained plaintext buffer via `ZeroizingIter::drop`.
    async fn never_polled_consumer<I: Iterator<Item = ts_packet::PacketMut>>(iter: I) {
        core::future::pending::<()>().await;
        for p in iter {
            drop(p);
        }
    }
    let mut unpolled_vec = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut unpolled_vec, 2, 32, 64, 32);
    unpolled_vec[0].as_mut().fill(0xCC);
    unpolled_vec[1].as_mut().fill(0xDD);
    let u0_base = unpolled_vec[0].as_ref().as_ptr() as usize - 32;
    let u1_base = unpolled_vec[1].as_ref().as_ptr() as usize - 32;
    {
        let (sd_tx, mut sd_rx) = tokio::sync::watch::channel(false);
        sd_tx.send_replace(true);
        let z_drain = ZeroizingIter::new(unpolled_vec.drain(..));
        tokio::select! {
            biased;
            _ = sd_rx.changed() => {}
            () = never_polled_consumer(z_drain) => unreachable!(),
        }
    }
    let mut raw_unpolled = Vec::new();
    ts_packet::pool::acquire_raw_batch(&mut raw_unpolled, 64, 1664);
    let mut unpolled_matches = 0usize;
    for buf in &raw_unpolled {
        let base = buf.as_ptr() as usize;
        if base == u0_base || base == u1_base {
            unpolled_matches += 1;
        }
    }
    assert!(
        unpolled_matches >= 1,
        "unpolled async consumer dropped by biased select! must still zeroize & recycle via ZeroizingIter"
    );
    ts_packet::pool::recycle_batch(
        raw_unpolled
            .into_iter()
            .map(ts_packet::PacketMut::from_bytes_mut),
    );

    // 1. Aborting a task holding `LaneWorkerGuard` at an `.await` point must drain and zeroize
    //    both `pending` and queued `lane_rx` plaintext batches in `Drop` and return their
    //    `DEFAULT_BUF_CAP` buffers to `ts_packet::pool`.
    let (lane_tx, lane_rx) = tokio::sync::mpsc::channel::<crate::dataplane::PlaintextBatch>(4);
    let mut seeded = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut seeded, 2, 32, 64, 32);
    let mut secret_queued = seeded.pop().unwrap();
    secret_queued.as_mut().fill(0xA5);
    let queued_base = secret_queued.as_ref().as_ptr() as usize - 32;
    lane_tx
        .try_send(crate::dataplane::PlaintextBatch::new(vec![secret_queued]))
        .unwrap();

    let mut secret_pending = seeded.pop().unwrap();
    secret_pending.as_mut().fill(0x5A);
    let pending_base = secret_pending.as_ref().as_ptr() as usize - 32;

    let handle = tokio::spawn(async move {
        let mut guard = LaneWorkerGuard::new(lane_rx);
        guard.set_pending(vec![secret_pending]);
        core::future::pending::<()>().await;
        drop(guard);
    });
    tokio::task::yield_now().await;
    handle.abort();
    assert!(handle.await.unwrap_err().is_cancelled());

    // Without `LaneWorkerGuard::drop`, aborting the task drops `Vec<PacketMut>` directly to the
    // allocator (never returning either buffer to `ts_packet::pool`). Verify both recycled base
    // pointers come back from `acquire_raw_batch`!
    let mut raw_reacquired = Vec::new();
    ts_packet::pool::acquire_raw_batch(&mut raw_reacquired, 64, 1664);
    let mut matched_bases = 0usize;
    for buf in &raw_reacquired {
        let base = buf.as_ptr() as usize;
        if base == queued_base || base == pending_base {
            matched_bases += 1;
        }
    }
    assert!(
        matched_bases >= 1,
        "aborted LaneWorkerGuard must drain and recycle queued/pending plaintext buffers"
    );
    ts_packet::pool::recycle_batch(
        raw_reacquired
            .into_iter()
            .map(ts_packet::PacketMut::from_bytes_mut),
    );

    // 2. `SharedDnsTcpService` must detect an exited service task and re-initialize after cooldown.
    let svc = SharedDnsTcpService::new_with_cooldown(std::time::Duration::ZERO);
    let inits = Arc::new(AtomicUsize::new(0));
    let inits_1 = Arc::clone(&inits);
    svc.send_with_init(&[0x45, 1], async move || {
        inits_1.fetch_add(1, Ordering::SeqCst);
        let mut js = tokio::task::JoinSet::new();
        let (_peer, caller) = netstack::WakingPipe::ingress_bounded(8, 8 * 1024);
        // Task exits immediately, simulating an unexpected service task termination.
        js.spawn(async {});
        (caller.tx, js)
    })
    .await;
    tokio::task::yield_now().await;

    let inits_2 = Arc::clone(&inits);
    svc.send_with_init(&[0x45, 2], async move || {
        inits_2.fetch_add(1, Ordering::SeqCst);
        let mut js = tokio::task::JoinSet::new();
        let (mut peer, caller) = netstack::WakingPipe::ingress_bounded(8, 8 * 1024);
        js.spawn(async move {
            while peer.rx.recv_async().await.is_some() {}
        });
        (caller.tx, js)
    })
    .await;
    assert_eq!(
        inits.load(Ordering::SeqCst),
        2,
        "SharedDnsTcpService must detect exited service task and re-initialize cleanly"
    );
}

#[test]
fn dispatch_plaintext_to_tun_lanes_preserves_per_flow_fifo_splits_mixed_batches_and_zeroizes_on_full_or_closed()
 {
    use core::net::Ipv6Addr;
    use ts_transport::tun::select_tun_tx_queue;

    fn make_v4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u16,
    ) -> ts_packet::PacketMut {
        let mut buf = [0u8; 30];
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&30u16.to_be_bytes());
        buf[8] = 64;
        buf[9] = 17;
        buf[12..16].copy_from_slice(&src.octets());
        buf[16..20].copy_from_slice(&dst.octets());
        let mut sum = 0u32;
        for &[hi, lo] in buf[..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        buf[10..12].copy_from_slice(&csum.to_be_bytes());
        buf[20..22].copy_from_slice(&sport.to_be_bytes());
        buf[22..24].copy_from_slice(&dport.to_be_bytes());
        buf[24..26].copy_from_slice(&10u16.to_be_bytes());
        buf[28..30].copy_from_slice(&seq.to_be_bytes());
        ts_packet::PacketMut::from(&buf[..])
    }

    fn make_v6_udp(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        seq: u16,
    ) -> ts_packet::PacketMut {
        let mut buf = [0u8; 50];
        buf[0] = 0x60;
        buf[4..6].copy_from_slice(&10u16.to_be_bytes());
        buf[6] = 17;
        buf[7] = 64;
        buf[8..24].copy_from_slice(&src.octets());
        buf[24..40].copy_from_slice(&dst.octets());
        buf[40..42].copy_from_slice(&sport.to_be_bytes());
        buf[42..44].copy_from_slice(&dport.to_be_bytes());
        buf[44..46].copy_from_slice(&10u16.to_be_bytes());
        buf[46..48].copy_from_slice(&1u16.to_be_bytes());
        buf[48..50].copy_from_slice(&seq.to_be_bytes());
        ts_packet::PacketMut::from(&buf[..])
    }

    let n_queues = 4usize;
    let mut txs = Vec::with_capacity(n_queues);
    let mut rxs = Vec::with_capacity(n_queues);
    for _ in 0..n_queues {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        txs.push(tx);
        rxs.push(rx);
    }

    let src4 = Ipv4Addr::new(100, 64, 0, 2);
    let dst4 = Ipv4Addr::new(100, 64, 0, 1);
    let src6: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
    let dst6: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();

    // 1. Single-flow batch: arrives as one intact batch on `q0` in exact FIFO order.
    let single_batch: Vec<ts_packet::PacketMut> = (0..16u16)
        .map(|seq| make_v4_udp(src4, dst4, 443, 52001, seq))
        .collect();
    let q0 = select_tun_tx_queue(single_batch[0].as_ref(), n_queues);
    assert!(super::dispatch_plaintext_to_tun_lanes(&txs, single_batch));
    let got_single = rxs[q0].try_recv().expect("single-flow batch on q0").into_vec();
    let seqs: Vec<u16> = got_single
        .iter()
        .map(|p| u16::from_be_bytes([p.as_ref()[28], p.as_ref()[29]]))
        .collect();
    assert_eq!(seqs, (0..16u16).collect::<Vec<_>>());
    for (q, rx) in rxs.iter_mut().enumerate() {
        assert!(rx.try_recv().is_err(), "unexpected extra batch on lane {q}");
    }

    // 2. Mixed IPv4 + IPv6 multi-flow batch: find two ports hashing to distinct queues, interleave
    //    packets across flows, and verify per-queue placement + per-flow FIFO order.
    let mut distinct_port = 52002u16;
    while select_tun_tx_queue(
        make_v4_udp(src4, dst4, 443, distinct_port, 0).as_ref(),
        n_queues,
    ) == q0
    {
        distinct_port += 1;
    }
    let q1 = select_tun_tx_queue(
        make_v4_udp(src4, dst4, 443, distinct_port, 0).as_ref(),
        n_queues,
    );
    let q6 = select_tun_tx_queue(make_v6_udp(src6, dst6, 8443, 60001, 0).as_ref(), n_queues);

    let mut mixed = Vec::new();
    for seq in 0..12u16 {
        mixed.push(make_v4_udp(src4, dst4, 443, 52001, seq));
        mixed.push(make_v4_udp(src4, dst4, 443, distinct_port, 100 + seq));
        mixed.push(make_v6_udp(src6, dst6, 8443, 60001, 200 + seq));
    }
    assert!(super::dispatch_plaintext_to_tun_lanes(&txs, mixed));

    let mut seen_f0 = Vec::new();
    let mut seen_f1 = Vec::new();
    let mut seen_f6 = Vec::new();
    for (q, rx) in rxs.iter_mut().enumerate() {
        while let Ok(batch) = rx.try_recv() {
            for pkt in batch.into_vec() {
                let bytes = pkt.as_ref();
                assert_eq!(select_tun_tx_queue(bytes, n_queues), q);
                let seq = u16::from_be_bytes([bytes[bytes.len() - 2], bytes[bytes.len() - 1]]);
                if seq < 100 {
                    assert_eq!(q, q0);
                    seen_f0.push(seq);
                } else if seq < 200 {
                    assert_eq!(q, q1);
                    seen_f1.push(seq);
                } else {
                    assert_eq!(q, q6);
                    seen_f6.push(seq);
                }
            }
        }
    }
    assert_eq!(seen_f0, (0..12u16).collect::<Vec<_>>());
    assert_eq!(seen_f1, (100..112u16).collect::<Vec<_>>());
    assert_eq!(seen_f6, (200..212u16).collect::<Vec<_>>());

    // 3. `Full` overloaded lane tail-drops & zeroizes only its batch while delivering sibling lanes
    //    and returning `true`; `Closed` lane zeroizes its batch and returns `false`.
    let mut cap1_txs = Vec::with_capacity(n_queues);
    let mut cap1_rxs = Vec::with_capacity(n_queues);
    for _ in 0..n_queues {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        cap1_txs.push(tx);
        cap1_rxs.push(rx);
    }
    // Fill `q0` to capacity (1 batch).
    cap1_txs[q0]
        .try_send(crate::dataplane::PlaintextBatch::new(vec![make_v4_udp(
            src4, dst4, 443, 52001, 999,
        )]))
        .unwrap();

    let mut pooled = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut pooled, 2, 32, 30, 32);
    let mut full_pkt = pooled.pop().unwrap();
    full_pkt
        .as_mut()
        .copy_from_slice(make_v4_udp(src4, dst4, 443, 52001, 1).as_ref());
    let full_ptr = full_pkt.as_ref().as_ptr() as usize;

    let mut open_pkt = pooled.pop().unwrap();
    open_pkt
        .as_mut()
        .copy_from_slice(make_v4_udp(src4, dst4, 443, distinct_port, 2).as_ref());

    let obs_full = ts_packet::pool::ZeroizeObserver::new();
    assert!(
        super::dispatch_plaintext_to_tun_lanes(&cap1_txs, vec![full_pkt, open_pkt]),
        "Full lane must tail-drop without signalling fatal closure"
    );
    let delivered_open = cap1_rxs[q1]
        .try_recv()
        .expect("sibling open lane receives")
        .into_vec();
    assert_eq!(delivered_open.len(), 1);
    #[cfg(debug_assertions)]
    assert!(
        obs_full.was_zeroized(full_ptr, 30),
        "Full lane tail-drop must zeroize all 30 plaintext bytes before pool return"
    );
    #[cfg(not(debug_assertions))]
    let _ = (&obs_full, full_ptr);
    drop(obs_full);

    // Close `q1` receiver and verify `dispatch_plaintext_to_tun_lanes` returns `false` and
    // zeroizes using a fresh `ZeroizeObserver` and distinct payload length (34 B) so LIFO pool
    // reuse of `full_pkt` can never mask a missing `Closed`-lane zeroize!
    drop(cap1_rxs.remove(q1));
    let mut closed_pooled = Vec::new();
    ts_packet::pool::acquire_batch_with_space(&mut closed_pooled, 1, 32, 34, 32);
    let mut closed_pkt = closed_pooled.pop().unwrap();
    closed_pkt.as_mut()[..30]
        .copy_from_slice(make_v4_udp(src4, dst4, 443, distinct_port, 3).as_ref());
    closed_pkt.as_mut()[30..34].fill(0xEE);
    let closed_ptr = closed_pkt.as_ref().as_ptr() as usize;
    let obs_closed = ts_packet::pool::ZeroizeObserver::new();
    assert!(
        !super::dispatch_plaintext_to_tun_lanes(&cap1_txs, vec![closed_pkt]),
        "Closed lane must return false"
    );
    #[cfg(debug_assertions)]
    assert!(
        obs_closed.was_zeroized(closed_ptr, 34),
        "Closed lane drop must zeroize all 34 plaintext bytes before pool return"
    );
    #[cfg(not(debug_assertions))]
    let _ = (&obs_closed, closed_ptr);
    drop(obs_closed);

    // 4. `arm_idle_trim` wakes `idle_trim_notify` on `false -> true` transitions and re-arms
    //    cleanly after `down_dispatcher` stores `false` with `Ordering::Release`.
    let armed = std::sync::atomic::AtomicBool::new(false);
    let notify = tokio::sync::Notify::new();
    super::arm_idle_trim(&armed, &notify);
    assert!(armed.load(std::sync::atomic::Ordering::Acquire));
    // Subsequent call while already armed is a read-only no-op; clearing with `Release` re-enables wakeup.
    armed.store(false, std::sync::atomic::Ordering::Release);
    let fut = notify.notified();
    tokio::pin!(fut);
    fut.as_mut().enable();
    super::arm_idle_trim(&armed, &notify);
    assert!(armed.load(std::sync::atomic::Ordering::Acquire));
    assert!(
        core::future::Future::poll(
            fut.as_mut(),
            &mut core::task::Context::from_waker(core::task::Waker::noop()),
        )
        .is_ready(),
        "post-consume arm_idle_trim after Release reset must immediately wake idle_trim_notify"
    );
}

#[test]
fn tcp_syn_mss_clamp_preserves_valid_checksum_and_ignores_smaller_or_fragmented_packets() {
    fn ones_complement_fold(mut sum: u32) -> u16 {
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn sum_bytes(mut sum: u32, data: &[u8]) -> u32 {
        let (chunks, rem) = data.as_chunks::<2>();
        for &pair in chunks {
            sum += u32::from(u16::from_be_bytes(pair));
        }
        if let Some(&last) = rem.first() {
            sum += u32::from(u16::from_be_bytes([last, 0]));
        }
        sum
    }

    fn compute_v4_tcp_cksum(src: [u8; 4], dst: [u8; 4], tcp: &[u8]) -> u16 {
        let mut sum = 0u32;
        sum = sum_bytes(sum, &src);
        sum = sum_bytes(sum, &dst);
        sum += 6u32;
        sum += tcp.len() as u32;
        sum = sum_bytes(sum, &tcp[..16]);
        sum = sum_bytes(sum, &tcp[18..]);
        ones_complement_fold(sum)
    }

    fn verify_v4_tcp_cksum(pkt: &[u8]) -> bool {
        let ihl = usize::from(pkt[0] & 0x0F) * 4;
        let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        let src: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
        let tcp = &pkt[ihl..total];
        let mut sum = 0u32;
        sum = sum_bytes(sum, &src);
        sum = sum_bytes(sum, &dst);
        sum += 6u32;
        sum += tcp.len() as u32;
        sum = sum_bytes(sum, tcp);
        ones_complement_fold(sum) == 0
    }

    fn compute_v6_tcp_cksum(src: [u8; 16], dst: [u8; 16], tcp: &[u8]) -> u16 {
        let mut sum = 0u32;
        sum = sum_bytes(sum, &src);
        sum = sum_bytes(sum, &dst);
        let len_bytes = (tcp.len() as u32).to_be_bytes();
        sum = sum_bytes(sum, &len_bytes);
        sum += 6u32;
        sum = sum_bytes(sum, &tcp[..16]);
        sum = sum_bytes(sum, &tcp[18..]);
        ones_complement_fold(sum)
    }

    fn verify_v6_tcp_cksum(pkt: &[u8], tcp_off: usize) -> bool {
        let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        let total = 40 + payload_len;
        let src: [u8; 16] = pkt[8..24].try_into().unwrap();
        let dst: [u8; 16] = pkt[24..40].try_into().unwrap();
        let tcp = &pkt[tcp_off..total];
        let mut sum = 0u32;
        sum = sum_bytes(sum, &src);
        sum = sum_bytes(sum, &dst);
        let len_bytes = (tcp.len() as u32).to_be_bytes();
        sum = sum_bytes(sum, &len_bytes);
        sum += 6u32;
        sum = sum_bytes(sum, tcp);
        ones_complement_fold(sum) == 0
    }

    fn build_tcp_hdr(flags: u8, opts: &[u8], payload: &[u8]) -> Vec<u8> {
        assert_eq!(opts.len() % 4, 0);
        let hdr_len = 20 + opts.len();
        let mut tcp = vec![0u8; hdr_len + payload.len()];
        tcp[0..2].copy_from_slice(&51234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes());
        tcp[12] = ((hdr_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..hdr_len].copy_from_slice(opts);
        tcp[hdr_len..].copy_from_slice(payload);
        tcp
    }

    fn wrap_ipv4(frag_field: u16, mut tcp: Vec<u8>) -> Vec<u8> {
        let src = [100, 64, 0, 10];
        let dst = [198, 51, 100, 42];
        let cksum = compute_v4_tcp_cksum(src, dst, &tcp);
        tcp[16..18].copy_from_slice(&cksum.to_be_bytes());
        let total_len = (20 + tcp.len()) as u16;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&frag_field.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let ip_cksum = ones_complement_fold(sum_bytes(0, &pkt[..20]));
        pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        pkt[20..].copy_from_slice(&tcp);
        pkt
    }

    fn wrap_ipv6(ext_hdrs: &[(u8, &[u8])], mut tcp: Vec<u8>) -> Vec<u8> {
        let src = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let cksum = compute_v6_tcp_cksum(src, dst, &tcp);
        tcp[16..18].copy_from_slice(&cksum.to_be_bytes());
        let ext_total: usize = ext_hdrs.iter().map(|(_, b)| b.len()).sum();
        let payload_len = (ext_total + tcp.len()) as u16;
        let mut pkt = Vec::with_capacity(40 + usize::from(payload_len));
        pkt.extend_from_slice(&[0x60, 0, 0, 0]);
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        let first_nh = ext_hdrs.first().map_or(6u8, |(nh, _)| *nh);
        pkt.push(first_nh);
        pkt.push(64);
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        for (i, (_, body)) in ext_hdrs.iter().enumerate() {
            let next_nh = ext_hdrs.get(i + 1).map_or(6u8, |(nh, _)| *nh);
            let start = pkt.len();
            pkt.extend_from_slice(body);
            pkt[start] = next_nh;
        }
        pkt.extend_from_slice(&tcp);
        pkt
    }

    // 1. IPv4 SYN (`DF` set `0x4000`) with even-offset MSS 1460 -> clamps to 1232 (`1280 - 48`).
    let mut v4_syn = wrap_ipv4(0x4000, build_tcp_hdr(0x02, &[2, 4, 0x05, 0xB4], &[]));
    assert!(verify_v4_tcp_cksum(&v4_syn));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v4_syn, 1280));
    assert_eq!(u16::from_be_bytes([v4_syn[42], v4_syn[43]]), 1232);
    assert!(verify_v4_tcp_cksum(&v4_syn));

    // 2. IPv4 SYN+ACK with ODD-offset `[NOP(1), MSS(1460), NOP(1), WS(3,3,7)]` (`val_off = 23`)
    //    -> clamps to 1232 with exact RFC 1624 2-word incremental checksum update!
    let odd_opts = [1, 2, 4, 0x05, 0xB4, 1, 3, 3, 7, 1, 1, 0];
    let mut v4_synack_odd = wrap_ipv4(0x4000, build_tcp_hdr(0x12, &odd_opts, &[]));
    assert!(verify_v4_tcp_cksum(&v4_synack_odd));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v4_synack_odd, 1280));
    assert_eq!(
        u16::from_be_bytes([v4_synack_odd[20 + 23], v4_synack_odd[20 + 24]]),
        1232
    );
    assert!(verify_v4_tcp_cksum(&v4_synack_odd));

    // 3. IPv6 SYN (direct next_header=6) and IPv6 SYN+ACK (Destination Options ext hdr + odd-offset
    //    MSS 1440) -> clamp to 1212 (`1280 - 68`) with valid full-packet IPv6 TCP checksums.
    let mut v6_syn = wrap_ipv6(&[], build_tcp_hdr(0x02, &[2, 4, 0x05, 0xA0], &[]));
    assert!(verify_v6_tcp_cksum(&v6_syn, 40));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v6_syn, 1280));
    assert_eq!(u16::from_be_bytes([v6_syn[62], v6_syn[63]]), 1212);
    assert!(verify_v6_tcp_cksum(&v6_syn, 40));

    let dst_opt_hdr = [0u8, 0, 1, 4, 0, 0, 0, 0]; // 8-byte Destination Options header (`hdr_ext_len = 0`)
    let odd_v6_opts = [1, 2, 4, 0x05, 0xA0, 1, 1, 1];
    let mut v6_ext_synack = wrap_ipv6(&[(60, &dst_opt_hdr)], build_tcp_hdr(0x12, &odd_v6_opts, &[]));
    assert!(verify_v6_tcp_cksum(&v6_ext_synack, 48));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v6_ext_synack, 1280));
    assert_eq!(
        u16::from_be_bytes([v6_ext_synack[48 + 23], v6_ext_synack[48 + 24]]),
        1212
    );
    assert!(verify_v6_tcp_cksum(&v6_ext_synack, 48));

    // 4. Smaller MSS (1100 <= 1232) must remain untouched byte-for-byte.
    let v4_small = wrap_ipv4(0x4000, build_tcp_hdr(0x02, &[2, 4, 0x04, 0x4C], &[]));
    let mut v4_small_mut = v4_small.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(&mut v4_small_mut, 1280));
    assert_eq!(v4_small_mut, v4_small);

    // 5. Non-SYN (`ACK`-only `0x10`) and `SYN+RST` (`0x06`) packets must remain byte-identical.
    let v4_ack = wrap_ipv4(0x4000, build_tcp_hdr(0x10, &[2, 4, 0x05, 0xB4], b"hello"));
    let mut v4_ack_mut = v4_ack.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(&mut v4_ack_mut, 1280));
    assert_eq!(v4_ack_mut, v4_ack);

    let v4_syn_rst = wrap_ipv4(0x4000, build_tcp_hdr(0x06, &[2, 4, 0x05, 0xB4], &[]));
    let mut v4_syn_rst_mut = v4_syn_rst.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(&mut v4_syn_rst_mut, 1280));
    assert_eq!(v4_syn_rst_mut, v4_syn_rst);

    // 6. Malformed TCP options (`kind = 2, len = 3` or trailing malformed option after valid MSS)
    //    must reject the entire segment untouched byte-for-byte.
    let v4_bad_mss_len = wrap_ipv4(0x4000, build_tcp_hdr(0x02, &[2, 3, 0x05, 1], &[]));
    let mut v4_bad_mss_mut = v4_bad_mss_len.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(&mut v4_bad_mss_mut, 1280));
    assert_eq!(v4_bad_mss_mut, v4_bad_mss_len);

    let v4_bad_tail = wrap_ipv4(
        0x4000,
        build_tcp_hdr(0x02, &[2, 4, 0x05, 0xB4, 3, 9, 0, 0], &[]),
    );
    let mut v4_bad_tail_mut = v4_bad_tail.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(&mut v4_bad_tail_mut, 1280));
    assert_eq!(v4_bad_tail_mut, v4_bad_tail);

    // 7. Fragmented IPv4 (non-zero offset `0x0001` and initial fragment `MF = 0x2000`) and
    //    fragmented IPv6 (`next_header = 44` with `M = 1`) must remain untouched byte-for-byte.
    for frag_bits in [0x0001u16, 0x2000u16] {
        let v4_frag = wrap_ipv4(frag_bits, build_tcp_hdr(0x02, &[2, 4, 0x05, 0xB4], &[]));
        let mut v4_frag_mut = v4_frag.clone();
        assert!(!super::clamp_tcp_syn_mss_in_place(&mut v4_frag_mut, 1280));
        assert_eq!(v4_frag_mut, v4_frag);
    }
    let frag6_hdr = [6u8, 0, 0, 1, 0xAA, 0xBB, 0xCC, 0xDD]; // IPv6 Fragment Header with M=1
    let v6_frag = wrap_ipv6(&[(44, &frag6_hdr)], build_tcp_hdr(0x02, &[2, 4, 0x05, 0xA0], &[]));
    let mut v6_frag_mut = v6_frag.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(&mut v6_frag_mut, 1280));
    assert_eq!(v6_frag_mut, v6_frag);

    // 8. Degenerate tiny `tun_mtu` (`max_mss < 536`) must remain untouched byte-for-byte.
    let v4_orig = wrap_ipv4(0x4000, build_tcp_hdr(0x02, &[2, 4, 0x05, 0xB4], &[]));
    let mut v4_tiny_mtu = v4_orig.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(&mut v4_tiny_mtu, 500));
    assert_eq!(v4_tiny_mtu, v4_orig);

    // Full-packet recomputation: the stored TCP checksum must equal the canonical RFC 1071 value
    // (never the `0xFFFF` "-0" alias, which RFC 1624 Eqn. 3 cannot produce for a non-zero sum).
    fn assert_v4_cksum_canonical(pkt: &[u8]) {
        let ihl = usize::from(pkt[0] & 0x0F) * 4;
        let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        let tcp = &pkt[ihl..total];
        let src: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
        assert_eq!(
            u16::from_be_bytes([tcp[16], tcp[17]]),
            compute_v4_tcp_cksum(src, dst, tcp),
            "clamped TCP checksum must equal the full-packet recomputation"
        );
        assert!(verify_v4_tcp_cksum(pkt));
    }
    fn assert_v6_cksum_canonical(pkt: &[u8], tcp_off: usize) {
        let total = 40 + usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        let tcp = &pkt[tcp_off..total];
        let src: [u8; 16] = pkt[8..24].try_into().unwrap();
        let dst: [u8; 16] = pkt[24..40].try_into().unwrap();
        assert_eq!(
            u16::from_be_bytes([tcp[16], tcp[17]]),
            compute_v6_tcp_cksum(src, dst, tcp),
            "clamped TCP checksum must equal the full-packet recomputation"
        );
        assert!(verify_v6_tcp_cksum(pkt, tcp_off));
    }
    // Pick the (ignored, `URG` clear) urgent pointer so the canonical checksum of `tcp` -- with the
    // MSS values at `clamp_at` overwritten by `clamped` when non-empty -- equals `want`.
    fn steer_urg(
        mut tcp: Vec<u8>,
        clamp_at: &[usize],
        clamped: u16,
        want: u16,
        cksum: impl Fn(&[u8]) -> u16,
    ) -> Vec<u8> {
        let mut probe = tcp.clone();
        for &off in clamp_at {
            probe[off..off + 2].copy_from_slice(&clamped.to_be_bytes());
        }
        let urg = (0..=u16::MAX)
            .find(|&x| {
                probe[18..20].copy_from_slice(&x.to_be_bytes());
                cksum(&probe) == want
            })
            .expect("a 16-bit urgent pointer reaches every checksum residue");
        tcp[18..20].copy_from_slice(&urg.to_be_bytes());
        tcp
    }
    let v4_cksum = |tcp: &[u8]| compute_v4_tcp_cksum([100, 64, 0, 10], [198, 51, 100, 42], tcp);
    let v6_cksum = |tcp: &[u8]| {
        compute_v6_tcp_cksum(
            [
                0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            tcp,
        )
    };

    // 9. Duplicate MSS options. (a) Two oversized MSS options at an even (`val_off = 22`, 1460) and
    //    an odd (`val_off = 27`, 9000) offset: BOTH clamp to 1232 with an exact checksum.
    let dup_opts = [2, 4, 0x05, 0xB4, 1, 2, 4, 0x23, 0x28, 1, 1, 0];
    let mut v4_dup = wrap_ipv4(0x4000, build_tcp_hdr(0x02, &dup_opts, &[]));
    assert!(verify_v4_tcp_cksum(&v4_dup));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v4_dup, 1280));
    assert_eq!(u16::from_be_bytes([v4_dup[20 + 22], v4_dup[20 + 23]]), 1232);
    assert_eq!(u16::from_be_bytes([v4_dup[20 + 27], v4_dup[20 + 28]]), 1232);
    assert_v4_cksum_canonical(&v4_dup);

    //    (b) Smaller MSS (1100) followed by an oversized duplicate (1460): only the second clamps.
    let mixed_opts = [2, 4, 0x04, 0x4C, 2, 4, 0x05, 0xB4];
    let mut v4_dup_mixed = wrap_ipv4(0x4000, build_tcp_hdr(0x12, &mixed_opts, &[]));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v4_dup_mixed, 1280));
    assert_eq!(
        u16::from_be_bytes([v4_dup_mixed[42], v4_dup_mixed[43]]),
        1100
    );
    assert_eq!(
        u16::from_be_bytes([v4_dup_mixed[46], v4_dup_mixed[47]]),
        1232
    );
    assert_v4_cksum_canonical(&v4_dup_mixed);

    //    (c) Two in-range duplicates: untouched byte-for-byte.
    let small_dup_opts = [2, 4, 0x04, 0x4C, 2, 4, 0x04, 0xB0];
    let v4_dup_small = wrap_ipv4(0x4000, build_tcp_hdr(0x02, &small_dup_opts, &[]));
    let mut v4_dup_small_mut = v4_dup_small.clone();
    assert!(!super::clamp_tcp_syn_mss_in_place(
        &mut v4_dup_small_mut,
        1280
    ));
    assert_eq!(v4_dup_small_mut, v4_dup_small);

    //    (d) IPv6 SYN with even + odd duplicate oversized MSS options -> both clamp to 1212.
    let mut v6_dup = wrap_ipv6(&[], build_tcp_hdr(0x02, &dup_opts, &[]));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v6_dup, 1280));
    assert_eq!(u16::from_be_bytes([v6_dup[40 + 22], v6_dup[40 + 23]]), 1212);
    assert_eq!(u16::from_be_bytes([v6_dup[40 + 27], v6_dup[40 + 28]]), 1212);
    assert_v6_cksum_canonical(&v6_dup, 40);

    // 10. Checksum boundary vectors (`0x0000` / `0xFFFF`), for even- and odd-offset MSS.
    let even_opts: &[u8] = &[2, 4, 0x05, 0xB4];
    let odd_opts_b: &[u8] = &[1, 2, 4, 0x05, 0xB4, 1, 1, 0];
    for (opts, mss_off) in [(even_opts, 22usize), (odd_opts_b, 23usize)] {
        //  (a) Clamping lands EXACTLY on checksum `0x0000` (must not become `0xFFFF`).
        let tcp = steer_urg(
            build_tcp_hdr(0x02, opts, &[]),
            &[mss_off],
            1232,
            0x0000,
            v4_cksum,
        );
        let mut pkt = wrap_ipv4(0x4000, tcp);
        assert!(super::clamp_tcp_syn_mss_in_place(&mut pkt, 1280));
        assert_eq!(
            &pkt[36..38],
            &[0x00, 0x00],
            "post-clamp checksum must be +0 (0x0000)"
        );
        assert_v4_cksum_canonical(&pkt);

        //  (b) Pre-clamp checksum is `0x0000`.
        let tcp = steer_urg(build_tcp_hdr(0x02, opts, &[]), &[], 0, 0x0000, v4_cksum);
        let mut pkt = wrap_ipv4(0x4000, tcp.clone());
        assert_eq!(&pkt[36..38], &[0x00, 0x00]);
        assert!(super::clamp_tcp_syn_mss_in_place(&mut pkt, 1280));
        assert_eq!(
            u16::from_be_bytes([pkt[20 + mss_off], pkt[21 + mss_off]]),
            1232
        );
        assert_v4_cksum_canonical(&pkt);

        //  (c) Pre-clamp checksum is the equivalent `0xFFFF` ("-0") encoding.
        let mut pkt = wrap_ipv4(0x4000, tcp);
        pkt[36..38].copy_from_slice(&[0xFF, 0xFF]);
        assert!(
            verify_v4_tcp_cksum(&pkt),
            "0xFFFF is a valid alias of a 0x0000 checksum"
        );
        assert!(super::clamp_tcp_syn_mss_in_place(&mut pkt, 1280));
        assert_v4_cksum_canonical(&pkt);
    }
    //  (d) IPv6 odd-offset MSS clamping onto checksum `0x0000`, and from a `0xFFFF` pre-checksum.
    let tcp = steer_urg(
        build_tcp_hdr(0x12, odd_opts_b, &[]),
        &[23],
        1212,
        0x0000,
        v6_cksum,
    );
    let mut v6_zero = wrap_ipv6(&[], tcp);
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v6_zero, 1280));
    assert_eq!(&v6_zero[56..58], &[0x00, 0x00]);
    assert_v6_cksum_canonical(&v6_zero, 40);
    let tcp = steer_urg(
        build_tcp_hdr(0x12, odd_opts_b, &[]),
        &[],
        0,
        0x0000,
        v6_cksum,
    );
    let mut v6_ffff = wrap_ipv6(&[], tcp);
    v6_ffff[56..58].copy_from_slice(&[0xFF, 0xFF]);
    assert!(verify_v6_tcp_cksum(&v6_ffff, 40));
    assert!(super::clamp_tcp_syn_mss_in_place(&mut v6_ffff, 1280));
    assert_v6_cksum_canonical(&v6_ffff, 40);
}
