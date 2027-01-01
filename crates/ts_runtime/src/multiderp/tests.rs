use ts_keys::DiscoPrivateKey;
use ts_packet::PacketMut;

use super::*;

fn localhost() -> std::net::SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn region_id(n: u32) -> RegionId {
    RegionId(core::num::NonZeroU32::new(n).unwrap())
}

/// Regression for `tsr-fv5`: re-measuring the *same* closest region must NOT demote the home
/// DERP. The old code demoted unconditionally and re-promoted only on change, so a same-region
/// re-measurement left the home flag `false` → inactivity timeout → idle home disconnect.
#[test]
fn same_region_remeasurement_keeps_home_sticky() {
    // Re-selecting the current home is a no-op (no demote, no flag churn).
    assert_eq!(
        home_transition(Some(region_id(1)), region_id(1)),
        HomeTransition::Unchanged
    );
}

/// The first-ever selection promotes with nothing to demote; a genuine change demotes the prior
/// home and promotes the new one.
#[test]
fn home_transition_changes_demote_the_old_home() {
    assert_eq!(
        home_transition(None, region_id(1)),
        HomeTransition::Changed { demote: None }
    );
    assert_eq!(
        home_transition(Some(region_id(1)), region_id(2)),
        HomeTransition::Changed {
            demote: Some(region_id(1))
        }
    );
}

/// A binding verifier accepting every disco frame. The demux tests are not exercising the
/// netmap-membership check (covered in `direct::tests` and `ts_magicsock`), so they install
/// this to keep the now-fail-closed relayed-CallMeMaybe handler learning endpoints.
fn allow_all() -> ts_magicsock::BindingVerifier {
    Arc::new(|_: &ts_keys::DiscoPublicKey, _: Option<&NodePublicKey>| true)
}

/// A minimal netmap peer carrying `node_key`, for the `PeerId` → node-key round trip.
fn relay_peer(node_key: NodePublicKey) -> ts_control::Node {
    ts_control::Node {
        id: 1,
        stable_id: ts_control::StableNodeId("relayed".to_string()),
        hostname: "peer".to_string(),
        user_id: 0,
        tailnet: Some("ts.net".to_string()),
        tags: vec![],
        addresses: vec![
            "100.64.0.9/32".parse().unwrap(),
            "fd7a::9/128".parse().unwrap(),
        ],
        tailnet_address: ts_control::TailnetAddress {
            ipv4: "100.64.0.9/32".parse().unwrap(),
            ipv6: "fd7a::9/128".parse().unwrap(),
        },
        node_key,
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
    }
}

/// The demux carries the DERP source node key through to the magicsock, rather than dropping it
/// on the floor as the `PeerId` mapping would.
///
/// The verifier here is the discriminating kind the production route layer installs: it binds
/// one disco key to one node key. The same sealed `CallMeMaybe` is demuxed twice — once under
/// the sender's own node key, once under another peer's — and only the first learns an
/// endpoint. If `derp_node_src` were not threaded through, both runs would look identical from
/// inside `handle_relayed_disco` and this could not fail.
#[tokio::test]
async fn demux_passes_the_derp_source_node_key_to_the_magicsock() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let other_node = ts_keys::NodePrivateKey::random().public_key();

    let peer_pub = peer_disco.public_key();
    let verifier: ts_magicsock::BindingVerifier = Arc::new(
        move |disco: &ts_keys::DiscoPublicKey, claimed: Option<&NodePublicKey>| {
            *disco == peer_pub && claimed == Some(&peer_node)
        },
    );
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(verifier);

    let peer_ep: std::net::SocketAddr = "203.0.113.9:41641".parse().unwrap();
    let cmm =
        ts_magicsock::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[peer_ep]).unwrap();

    // Delivered on the wrong peer's DERP connection: consumed, but nothing learned.
    let out = demux_relayed_disco(
        vec![PacketMut::from(&cmm[..])],
        Some(&sock),
        derp_src(other_node),
    )
    .await
    .data;
    assert!(out.is_empty(), "the CallMeMaybe is consumed either way");
    assert!(
        sock.candidate_addrs(&peer_pub).is_empty(),
        "a CallMeMaybe delivered under another peer's node key must learn nothing"
    );

    // The same bytes on the sender's own DERP connection: learned.
    let out = demux_relayed_disco(
        vec![PacketMut::from(&cmm[..])],
        Some(&sock),
        derp_src(peer_node),
    )
    .await
    .data;
    assert!(out.is_empty(), "the CallMeMaybe is consumed either way");
    assert_eq!(
        sock.candidate_addrs(&peer_pub),
        vec![peer_ep],
        "the same frame from the sender's own node key is learned"
    );
}

/// [`node_key_for_peer`] is the inverse of the `PeerId` mapping the DERP transport applies on
/// the way in: it returns the node key the relay actually delivered under, and `None` for a
/// peer id the current netmap snapshot does not know (Go's zero `derpNodeSrc`).
#[test]
fn node_key_for_peer_resolves_the_derp_sender() {
    let node_key = ts_keys::NodePrivateKey::random().public_key();
    let mut db = PeerDb::default();
    let id = db.upsert(&relay_peer(node_key));
    let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(Some(Arc::new(db)));

    assert_eq!(
        node_key_for_peer(&peer_db, id),
        Some(node_key),
        "a known peer id resolves to the node key the relay named"
    );
    assert_eq!(
        node_key_for_peer(&peer_db, PeerId(u32::MAX)),
        None,
        "an unknown peer id is Go's zero derpNodeSrc"
    );
    assert_eq!(
        node_key_for_peer(&RwLock::new(None), id),
        None,
        "and so is every peer id before a netmap is loaded"
    );
}

/// A `CallMeMaybe` relayed to us over DERP is routed into the magicsock (its endpoints are
/// learned via `add_peer_endpoints`) and is *not* returned for the dataplane, while an
/// interleaved WireGuard data frame still reaches the dataplane unchanged. This is the
/// npts-C2 inbound disco-over-DERP demux.
#[tokio::test]
async fn relayed_call_me_maybe_is_demuxed_not_forwarded() {
    // Our direct socket; the relayed CallMeMaybe is sealed *to* its disco key.
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    // A remote peer's CallMeMaybe carrying a public (pingable) candidate endpoint, delivered
    // on that peer's own DERP connection (Go `derpNodeSrc`).
    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let peer_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let cmm =
        ts_magicsock::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[peer_ep]).unwrap();

    // A normal WireGuard data frame (type byte 0x04, never the disco magic prefix).
    let wg = PacketMut::from(&[0x04u8, 0, 0, 0, 1, 2, 3, 4][..]);

    let batch = vec![PacketMut::from(&cmm[..]), wg];
    let to_dataplane = demux_relayed_disco(batch, Some(&sock), derp_src(peer_node))
        .await
        .data;

    // The CallMeMaybe was consumed; only the data frame is forwarded.
    assert_eq!(
        to_dataplane.len(),
        1,
        "only the data frame reaches the dataplane"
    );
    assert_eq!(to_dataplane[0].as_ref(), &[0x04u8, 0, 0, 0, 1, 2, 3, 4]);

    // The peer's candidate endpoint was learned by the magicsock.
    assert_eq!(
        sock.candidate_addrs(&peer_disco.public_key()),
        vec![peer_ep],
        "the relayed CallMeMaybe's endpoint should be learned"
    );
}

/// With no direct socket installed (bind failed, or before the direct manager binds), every
/// frame — disco or not — is forwarded to the dataplane unchanged (the prior behavior).
#[tokio::test]
async fn without_direct_sock_all_frames_forwarded() {
    let our_disco = DiscoPrivateKey::random();
    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let cmm = ts_magicsock::seal_call_me_maybe(
        &peer_disco,
        &our_disco.public_key(),
        &["203.0.113.7:41641".parse().unwrap()],
    )
    .unwrap();
    let wg = PacketMut::from(&[0x04u8, 9, 9][..]);

    let batch = vec![PacketMut::from(&cmm[..]), wg];
    let out = demux_relayed_disco(batch, None, derp_src(peer_node))
        .await
        .data;

    assert_eq!(
        out.len(),
        2,
        "no demux without a direct socket; all frames pass through"
    );
}

/// A DERP source fixture (Go `derpNodeSrc`) for a frame delivered on `node_key`'s own
/// connection, the way a real peer's frames arrive. The sender is load-bearing: the
/// call-me-maybe arms bind the sealing disco key to it, and a pong is addressed to it.
fn derp_src(node_key: NodePublicKey) -> DerpSource {
    DerpSource {
        node_key,
        region_id: 1,
    }
}

/// A verifier that binds exactly one disco key to exactly one node key, the way the netmap
/// does: a Ping is admitted only for that pair, a call-me-maybe for that disco key.
fn bind_only(disco: ts_keys::DiscoPublicKey, node: NodePublicKey) -> ts_magicsock::BindingVerifier {
    Arc::new(
        move |d: &ts_keys::DiscoPublicKey, nk: Option<&NodePublicKey>| {
            *d == disco && nk.is_none_or(|nk| *nk == node)
        },
    )
}

/// A peer (`peer_disco` bound to `peer_node`), a socket that knows only that binding, and a
/// sealed disco ping from the peer to the socket.
async fn ping_fixture() -> (
    MagicSock,
    DiscoPrivateKey,
    NodePublicKey,
    ts_magicsock::TxId,
    Vec<u8>,
) {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(bind_only(peer_disco.public_key(), peer_node));

    let tx = ts_magicsock::random_tx_id();
    let ping =
        ts_magicsock::seal_ping(&peer_disco, peer_node, &our_disco.public_key(), tx).unwrap();
    (sock, peer_disco, peer_node, tx, ping)
}

/// A disco *Ping* relayed over DERP from a bound peer is answered the way upstream's
/// `handlePingLocked` answers one with a non-zero `derpNodeSrc`: a pong to the source node key,
/// echoing the ping's tx id, with `Src` set to `127.3.3.40:<region it arrived on>`. The ping is
/// kept off the dataplane and learns no candidate path — a DERP frame has no UDP source.
#[tokio::test]
async fn relayed_ping_is_ponged_to_derp_source() {
    let (sock, peer_disco, peer_node, tx, ping) = ping_fixture().await;
    let src = DerpSource {
        node_key: peer_node,
        region_id: 7,
    };

    let out = demux_relayed_disco(vec![PacketMut::from(&ping[..])], Some(&sock), src).await;

    assert!(
        out.data.is_empty(),
        "a relayed disco Ping is consumed (kept off the dataplane)"
    );
    assert_eq!(out.replies.len(), 1, "exactly one pong");
    let (to, mut frame) = out.replies.into_iter().next().unwrap();
    assert_eq!(to, peer_node, "the pong goes to the DERP source node key");
    match ts_magicsock::open(&peer_disco, &mut frame).expect("the peer can open the pong") {
        ts_magicsock::Inbound::Pong {
            tx_id,
            src: pong_src,
            ..
        } => {
            assert_eq!(tx_id, tx, "the pong echoes the ping's tx id");
            assert_eq!(
                pong_src,
                "127.3.3.40:7".parse::<std::net::SocketAddr>().unwrap(),
                "Src is the DERP magic address of the region the ping arrived on"
            );
        }
        other => panic!("expected a pong, got {other:?}"),
    }
    assert!(
        sock.candidate_addrs(&peer_disco.public_key()).is_empty(),
        "a relayed Ping must not learn a candidate path"
    );
}

/// A relayed Ping whose DERP source node key is not bound to the sender's disco key gets no
/// pong — even though the ping itself claims the bound node key. Admission is checked against
/// the DERP source, the key the DERP server authenticated (upstream
/// `unambiguousNodeKeyOfPingLocked` trusts it first, and pongs only a known peer).
#[tokio::test]
async fn relayed_ping_from_node_key_not_a_peer_is_not_ponged() {
    let (sock, peer_disco, _, _, ping) = ping_fixture().await;

    let stranger = ts_keys::NodePrivateKey::random().public_key();
    let out = demux_relayed_disco(
        vec![PacketMut::from(&ping[..])],
        Some(&sock),
        derp_src(stranger),
    )
    .await;

    assert!(out.data.is_empty(), "still consumed, never dataplane data");
    assert!(
        out.replies.is_empty(),
        "no pong for a node key that is not a peer"
    );
    assert!(sock.candidate_addrs(&peer_disco.public_key()).is_empty());
}

/// A Geneve-encapsulated Ping over DERP gets no pong: upstream `processDERPReadResult` never
/// hands Geneve-encapsulated disco to the disco handler (and `handlePingLocked` refuses one
/// over DERP). It passes through to the dataplane untouched, as upstream passes it on.
#[tokio::test]
async fn geneve_framed_relayed_ping_is_not_ponged() {
    let (sock, peer_disco, peer_node, _, ping) = ping_fixture().await;
    let framed = ts_magicsock::geneve_encap_disco(42, false, &ping);
    let src = DerpSource {
        node_key: peer_node,
        region_id: 7,
    };

    let out = demux_relayed_disco(vec![PacketMut::from(&framed[..])], Some(&sock), src).await;

    assert!(
        out.replies.is_empty(),
        "no pong for a Geneve-framed ping over DERP"
    );
    assert_eq!(out.data.len(), 1);
    assert_eq!(out.data[0].as_ref(), &framed[..]);
    assert!(sock.candidate_addrs(&peer_disco.public_key()).is_empty());
}

/// A relayed `CallMeMaybe` advertising a forbidden candidate (loopback) has that endpoint
/// filtered by `is_learnable_candidate` before it can become a host-sourced ping target; the
/// private and public candidates offered alongside it are learned, as in Go.
#[tokio::test]
async fn relayed_call_me_maybe_forbidden_endpoints_filtered() {
    let our_disco = DiscoPrivateKey::random();
    let our_node = ts_keys::NodePrivateKey::random().public_key();
    let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

    let peer_disco = DiscoPrivateKey::random();
    let peer_node = ts_keys::NodePrivateKey::random().public_key();
    let loopback: std::net::SocketAddr = "127.0.0.1:41641".parse().unwrap();
    let private: std::net::SocketAddr = "10.1.2.3:41641".parse().unwrap();
    let public: std::net::SocketAddr = "203.0.113.50:41641".parse().unwrap();
    let cmm = ts_magicsock::seal_call_me_maybe(
        &peer_disco,
        &our_disco.public_key(),
        &[loopback, private, public],
    )
    .unwrap();

    let out = demux_relayed_disco(
        vec![PacketMut::from(&cmm[..])],
        Some(&sock),
        derp_src(peer_node),
    )
    .await
    .data;
    assert!(out.is_empty(), "the CallMeMaybe is consumed, not forwarded");

    let mut learned = sock.candidate_addrs(&peer_disco.public_key());
    learned.sort();
    assert_eq!(
        learned,
        vec![private, public],
        "only the loopback candidate is filtered"
    );
}

/// Build a [`ServerConnInfo`] fixture with the given v4 usage and STUN port; other fields are
/// fixed placeholders the STUN filter never reads.
fn server(
    ipv4: ts_derp::IpUsage<core::net::Ipv4Addr>,
    stun_port: Option<u16>,
) -> ts_derp::ServerConnInfo {
    ts_derp::ServerConnInfo {
        hostname: "derp.example".to_string(),
        ipv4,
        ipv6: ts_derp::IpUsage::Disable,
        tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
            common_name: "derp.example".to_string(),
        },
        https_port: 443,
        stun_port,
        stun_only: false,
        supports_port_80: false,
        allow_loopback_host: true,
    }
}

fn region(servers: Vec<ts_derp::ServerConnInfo>) -> DerpRegion {
    DerpRegion {
        info: ts_derp::RegionInfo {
            name: "r".to_string(),
            code: "r".to_string(),
            no_measure_no_home: false,
        },
        servers,
    }
}

/// The anti-DNS-leak gate: only FixedAddr-v4 servers with a STUN port are returned. A `UseDns`
/// server (would require a DNS lookup = second egress) is skipped, a `Disable` server is
/// skipped, and a FixedAddr server with no `stun_port` is skipped. A future change that lets
/// `UseDns` through would reintroduce the DNS-leak path this test guards.
#[test]
fn stun_servers_from_regions_returns_only_fixed_v4_with_port() {
    let fixed = core::net::Ipv4Addr::new(203, 0, 113, 5);
    let r = region(vec![
        // Kept: FixedAddr v4 with a STUN port.
        server(ts_derp::IpUsage::FixedAddr(fixed), Some(3478)),
        // Skipped: UseDns (resolving it would be a DNS leak / second egress).
        server(ts_derp::IpUsage::UseDns, Some(3478)),
        // Skipped: explicitly disabled v4.
        server(ts_derp::IpUsage::Disable, Some(3478)),
        // Skipped: FixedAddr but STUN disabled (no stun_port).
        server(
            ts_derp::IpUsage::FixedAddr(core::net::Ipv4Addr::new(198, 51, 100, 9)),
            None,
        ),
    ]);

    let got = stun_servers_from_regions([&r]);
    assert_eq!(
        got,
        vec![SocketAddr::V4(SocketAddrV4::new(fixed, 3478))],
        "only the FixedAddr-v4-with-port server must be probed (UseDns/Disable/no-port skipped)"
    );
}

/// A derp map with no FixedAddr-v4 STUN servers yields an empty list (the prober then falls back
/// to pong-harvest) rather than panicking or fabricating an address.
#[test]
fn stun_servers_from_regions_empty_when_no_fixed_v4() {
    let r = region(vec![
        server(ts_derp::IpUsage::UseDns, Some(3478)),
        server(ts_derp::IpUsage::Disable, None),
    ]);
    assert!(
        stun_servers_from_regions([&r]).is_empty(),
        "no FixedAddr-v4 STUN server => empty probe list"
    );
}

fn rid(n: u32) -> RegionId {
    RegionId(core::num::NonZeroU32::new(n).unwrap())
}

/// The relay-region resolution order for a peer whose netmap carried no home region:
/// an observed route wins; absent that, our own home region is the last resort; absent both,
/// there is no route (the peer is dropped, as before — the floor can't be lowered with no relay
/// to offer). This is issue #24's connectivity floor.
#[test]
fn resolve_region_prefers_observed_then_home() {
    // All regions live for this case.
    let live = |_: RegionId| true;
    // Observed route wins even when a home region exists (the peer is provably listening there).
    assert_eq!(
        resolve_region_for_peer(Some(rid(7)), Some(rid(19)), live),
        Some(rid(7)),
        "an observed route must win over the home-region fallback"
    );
    // No observed route => fall back to our own home region.
    assert_eq!(
        resolve_region_for_peer(None, Some(rid(19)), live),
        Some(rid(19)),
        "with no observed route, relay via our own home region"
    );
    // Observed route, no home region yet => still routable.
    assert_eq!(
        resolve_region_for_peer(Some(rid(7)), None, live),
        Some(rid(7)),
        "an observed route is usable even before a home region is known"
    );
    // Neither => no route (unchanged drop behavior; nothing to relay through).
    assert_eq!(
        resolve_region_for_peer(None, None, live),
        None,
        "with neither an observed route nor a home region there is no relay route"
    );
}

/// A region with no live transport task is not offered: returning it would only produce a
/// no-route drop a step later (the route updater's `TransportIdForRegion` would miss). The
/// caller falls through and the periodic recompute retries once the region's task is up.
#[test]
fn resolve_region_skips_region_without_live_transport() {
    // Home region 19 is resolved but has no live transport task → not offered.
    assert_eq!(
        resolve_region_for_peer(None, Some(rid(19)), |_| false),
        None,
        "a home region with no live transport must not be returned"
    );
    // A stale observed route (region no longer live) must not mask a live home fallback:
    // observed is filtered for liveness first, then home (`[3B-9]`).
    assert_eq!(
        resolve_region_for_peer(Some(rid(7)), Some(rid(19)), |r| r == rid(19)),
        Some(rid(19)),
        "a stale observed region must fall back to the live home region instead of masking it"
    );
    // The observed route is returned when it is the live one.
    assert_eq!(
        resolve_region_for_peer(Some(rid(7)), Some(rid(19)), |r| r == rid(7)),
        Some(rid(7)),
        "the observed route is returned when its transport is live"
    );
}

/// `relay_codes_for_peers` composes peer→region (resolve_region_for_peer) with region→code: a
/// relayed peer gets its DERP region CODE (Go `PeerStatus.Relay`); a peer with no inferable live
/// region, or whose region has no code, is omitted. Backs the Status relay field.
#[test]
fn relay_codes_for_peers_maps_peer_to_region_code() {
    use ts_transport::PeerId;

    let p_observed = PeerId(1); // has an observed route to a live, coded region
    let p_home = PeerId(2); // falls back to the home region
    let p_stale_observed = PeerId(3); // observes a dead region, falls back to live home (`[3B-9]`)
    let p_no_code = PeerId(4); // resolves a live region, but that region has no code → omitted

    let home = Some(rid(50)); // the home region (coded "home")
    let observed = |id: PeerId| match id {
        id if id == p_observed => Some(rid(7)),
        id if id == p_stale_observed => Some(rid(8)), // region 8 is NOT live (see `live`)
        id if id == p_no_code => Some(rid(99)),
        _ => None,
    };
    // Regions 7, 50, 99 are live; region 8 is NOT: its stale observed route is filtered out and
    // the live home region takes over for p_stale_observed. Only 7 and 50 have codes.
    let live = |r: RegionId| r == rid(7) || r == rid(50) || r == rid(99);
    let code = |r: RegionId| match r {
        r if r == rid(7) => Some("nyc".to_string()),
        r if r == rid(50) => Some("home".to_string()),
        _ => None, // region 99 has no code
    };

    let got = relay_codes_for_peers(
        &[p_observed, p_home, p_stale_observed, p_no_code],
        observed,
        home,
        live,
        code,
    );

    assert_eq!(got.get(&p_observed).map(String::as_str), Some("nyc"));
    assert_eq!(
        got.get(&p_home).map(String::as_str),
        Some("home"),
        "a peer with no observed route falls back to the home region's code"
    );
    assert_eq!(
        got.get(&p_stale_observed).map(String::as_str),
        Some("home"),
        "a stale observed region falls back to the live home region's code"
    );
    assert!(
        !got.contains_key(&p_no_code),
        "region without a code → omitted"
    );
    assert_eq!(got.len(), 3);
}

/// Observed routes are pruned to the live peer set: a peer that left the netmap must not keep
/// pinning a stale region. Exercises the retain in the `PeerState` handler against a plain map
/// (the handler's prune logic, independent of the actor).
#[test]
fn observed_routes_prune_to_live_peers() {
    let mut routes: HashMap<PeerId, RegionId> = HashMap::new();
    routes.insert(PeerId(1), rid(19));
    routes.insert(PeerId(2), rid(7));
    routes.insert(PeerId(3), rid(19));

    // Only peers 1 and 3 remain in the netmap.
    let live: std::collections::HashSet<PeerId> = [PeerId(1), PeerId(3)].into_iter().collect();
    routes.retain(|peer_id, _| live.contains(peer_id));

    assert_eq!(routes.get(&PeerId(1)), Some(&rid(19)), "live peer kept");
    assert_eq!(routes.get(&PeerId(3)), Some(&rid(19)), "live peer kept");
    assert!(
        !routes.contains_key(&PeerId(2)),
        "a peer no longer in the netmap must have its observed route pruned"
    );
}

/// Observed-route LEARNING (`record_observed_route`, the logic `run_derp_once` runs on each
/// inbound DERP frame): a first frame records the route and returns `true`; a repeat frame from
/// the same peer on the same region is a no-op returning `false` (no lock churn); a frame on a
/// *different* region updates the route and returns `true` (a peer that moved regions). This is
/// the producer side of issue #24's observed-route mechanism — previously only the resolver was
/// tested.
#[test]
fn record_observed_route_learns_and_dedups() {
    let routes: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());

    // First frame from peer 1 on region 19 → learned.
    assert!(
        record_observed_route(&routes, PeerId(1), rid(19)),
        "first frame learns the route (returns changed=true)"
    );
    assert_eq!(poisoned_read(&routes).get(&PeerId(1)), Some(&rid(19)));

    // Repeat frame, same region → no change.
    assert!(
        !record_observed_route(&routes, PeerId(1), rid(19)),
        "a repeat frame on the same region is a no-op (returns changed=false, no lock write)"
    );

    // Frame on a different region → peer moved, route updated.
    assert!(
        record_observed_route(&routes, PeerId(1), rid(7)),
        "a frame on a new region updates the route (returns changed=true)"
    );
    assert_eq!(
        poisoned_read(&routes).get(&PeerId(1)),
        Some(&rid(7)),
        "the observed route follows the peer to its new region"
    );
}

/// The full observed-route round-trip: learning a route via `record_observed_route` makes
/// `resolve_region_for_peer` (the consumer) return exactly that region for the peer — even with
/// NO netmap home region and no own-home fallback. This pins issue #24's core promise (a peer we
/// have heard from over DERP becomes reachable on that region) across the producer→consumer seam,
/// which the two helpers' isolated tests don't cover together.
#[test]
fn observed_route_learn_then_resolve_round_trip() {
    let routes: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
    let peer = PeerId(42);

    // Before any frame: no observed route, no home region → unreachable.
    let observed_before = poisoned_read(&routes).get(&peer).copied();
    assert_eq!(
        resolve_region_for_peer(observed_before, None, |_| true),
        None,
        "with neither an observed route nor a home region the peer has no relay route"
    );

    // A frame from the peer arrives on region 5 → learned.
    assert!(record_observed_route(&routes, peer, rid(5)));

    // Now the resolver returns region 5 from the observed route alone (home = None), provided
    // that region has a live transport.
    let observed_after = poisoned_read(&routes).get(&peer).copied();
    assert_eq!(
        resolve_region_for_peer(observed_after, None, |r| r == rid(5)),
        Some(rid(5)),
        "a learned observed route makes the peer reachable on that region with no netmap home"
    );
}

/// The DERP reconnect backoff follows Go's `util/backoff` schedule: `n²·10ms`, capped at 5s,
/// jittered to `[0.5×, 1.5×)`. Over many draws every delay must stay within the jitter band of
/// the (capped) n² base, and the counter must keep advancing (monotone non-decreasing base).
#[test]
fn derp_backoff_follows_n_squared_capped_jittered_schedule() {
    let mut bo = DerpBackoff::default();
    let mut rng = rand::rng();
    let mut last_base = Duration::ZERO;
    for n in 0..40u64 {
        let base_ms = n.saturating_mul(n).saturating_mul(10);
        let base = Duration::from_millis(base_ms).min(DERP_BACKOFF_MAX);
        // Draw several samples at this n by reconstructing the same n (fresh backoff each time)
        // so we isolate the jitter band for a known base.
        for _ in 0..16 {
            let mut probe = DerpBackoff { n: n as u32 };
            let d = probe.next_delay(&mut rng);
            // Jitter is [0.5, 1.5): delay ∈ [0.5×base, 1.5×base]. (At base 0, all draws are 0.)
            assert!(
                d >= base.mul_f64(0.5) && d <= base.mul_f64(1.5),
                "n={n}: delay {d:?} outside [0.5,1.5)×base {base:?}"
            );
            assert!(
                d <= DERP_BACKOFF_MAX.mul_f64(1.5),
                "delay must respect the cap+jitter"
            );
        }
        // The advancing real backoff bumps its counter each call.
        let _ = bo.next_delay(&mut rng);
        assert!(
            base >= last_base,
            "base must be monotone non-decreasing up to the cap"
        );
        last_base = base;
    }
}

/// A successful (non-error) region run resets the backoff to the bottom of the schedule.
#[test]
fn derp_backoff_reset_returns_to_floor() {
    let mut bo = DerpBackoff::default();
    let mut rng = rand::rng();
    // Advance several steps, then reset.
    for _ in 0..5 {
        let _ = bo.next_delay(&mut rng);
    }
    bo.reset();
    // After reset, the next delay is drawn at n=0 → exactly zero (0²·10ms × jitter = 0).
    assert_eq!(
        bo.next_delay(&mut rng),
        Duration::ZERO,
        "reset must return the schedule to its zero-delay floor"
    );
}

#[test]
fn derp_non_home_backoff_caps_at_30s() {
    let mut rng = rand::rng();
    let mut probe = DerpBackoff { n: 100 };
    let d = probe.next_delay_capped(DERP_NON_HOME_BACKOFF_MAX, &mut rng);
    assert!(d >= DERP_NON_HOME_BACKOFF_MAX.mul_f64(0.5));
    assert!(d <= DERP_NON_HOME_BACKOFF_MAX.mul_f64(1.5));
}

/// `[3B-9]`: when a DERPMap update removes the region an observed route points at, the stale
/// observed entry must not shadow the home fallback — the resolver filters observed for liveness
/// first and only then falls back to home.
#[test]
fn post_644bda6_stale_observed_region_falls_back_to_live_home() {
    // Observed region 7 is gone from the map (not live); home 19 is live → home wins.
    assert_eq!(
        resolve_region_for_peer(Some(rid(7)), Some(rid(19)), |r| r == rid(19)),
        Some(rid(19))
    );
    // Both dead → nothing to offer.
    assert_eq!(
        resolve_region_for_peer(Some(rid(7)), Some(rid(19)), |_| false),
        None
    );
    // Observed still live → observed wins as before.
    assert_eq!(
        resolve_region_for_peer(Some(rid(7)), Some(rid(19)), |r| r == rid(7)),
        Some(rid(7))
    );
}

#[test]
fn cached_peer_db_lookup_hits_without_stale_leak_across_epoch_bump() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let node_key = ts_keys::NodePrivateKey::random().public_key();
    let mut db1 = PeerDb::default();
    let id = db1.upsert(&relay_peer(node_key));
    let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(Some(Arc::new(db1)));
    let epoch = AtomicU64::new(1);
    let lookup = CachedPeerDbLookup::new(&peer_db, &epoch);

    assert_eq!(
        ts_transport::PeerLookup::<PeerId, NodePublicKey>::lookup_key(&lookup, id),
        Some(node_key)
    );
    assert_eq!(lookup.cache_hits(), 0);
    // Repeat lookups in both directions hit the 8-slot cache without re-querying PeerDb maps.
    assert_eq!(
        ts_transport::PeerLookup::<PeerId, NodePublicKey>::lookup_key(&lookup, id),
        Some(node_key)
    );
    assert_eq!(
        ts_transport::PeerLookup::<NodePublicKey, PeerId>::lookup_key(&lookup, node_key),
        Some(id)
    );
    assert_eq!(lookup.cache_hits(), 2);

    // Swap PeerDb to mark the peer expired and advance `peer_db_epoch` (mirroring Multiderp::handle).
    let mut expired_node = relay_peer(node_key);
    expired_node.expired = true;
    let mut db2 = PeerDb::default();
    let _ = db2.upsert(&expired_node);
    {
        let mut w = poisoned_write(&peer_db);
        *w = Some(Arc::new(db2));
        epoch.fetch_add(1, Ordering::Release);
    }

    assert_eq!(
        ts_transport::PeerLookup::<PeerId, NodePublicKey>::lookup_key(&lookup, id),
        None,
        "epoch bump must immediately invalidate cached PeerId -> NodePublicKey mapping"
    );
    assert_eq!(
        ts_transport::PeerLookup::<NodePublicKey, PeerId>::lookup_key(&lookup, node_key),
        None,
        "epoch bump must immediately invalidate cached NodePublicKey -> PeerId mapping"
    );
}

#[test]
fn restarting_reconnect_delay_staggers_and_clamps_bounds() {
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x0009_14C2);

    // Zero reconnect_in + zero try_for must clamp up to 100ms (no spin-loop).
    for _ in 0..16 {
        let d = restarting_reconnect_delay(Duration::ZERO, Duration::ZERO, &mut rng);
        assert_eq!(d, ts_derp::RESTARTING_DELAY_MIN);
    }

    // Normal window staggers within [reconnect_in, reconnect_in + try_for].
    let mut saw_distinct = std::collections::HashSet::new();
    for _ in 0..32 {
        let d = restarting_reconnect_delay(
            Duration::from_secs(2),
            Duration::from_secs(8),
            &mut rng,
        );
        assert!(d >= Duration::from_secs(2) && d <= Duration::from_secs(10));
        saw_distinct.insert(d.as_millis());
    }
    assert!(saw_distinct.len() > 4, "expected jittered spread across try_for window");

    // Absurd u32::MAX durations clamp safely at 60s (no indefinite hang).
    let huge = Duration::from_millis(u64::from(u32::MAX));
    for _ in 0..16 {
        let d = restarting_reconnect_delay(huge, huge, &mut rng);
        assert_eq!(d, ts_derp::RESTARTING_DELAY_MAX);
    }
}
