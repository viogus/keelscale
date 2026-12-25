use super::*;

/// The wire `Node.User` id must be carried onto the domain `Node.user_id` by the `From` impl
/// (the field the runtime joins against the netmap `UserProfiles` table for `WhoIs.user`).
/// Guards against the `From` impl wiring the wrong serde field or dropping it.
#[test]
fn from_wire_node_carries_user_id() {
    let mut wire = ts_control_serde::Node {
        user: 4242,
        ..Default::default()
    };
    wire.name = "host.tail.ts.net.".into();
    let domain: Node = (&wire).into();
    assert_eq!(domain.user_id, 4242);

    // Default (no owner / tagged node) stays 0.
    let tagged = ts_control_serde::Node::default();
    assert_eq!(Node::from(&tagged).user_id, 0);
}

/// The wire `Hostinfo.sshHostKeys` must be projected onto the domain `Node.ssh_host_keys`
/// (the field `tailscale ssh` reads via `StatusNode` to pin a peer's host key). Present →
/// carried verbatim; absent → empty (never fabricated).
#[test]
fn from_wire_node_carries_ssh_host_keys() {
    let wire = ts_control_serde::Node {
        host_info: ts_control_serde::HostInfo {
            ssh_host_keys: Some(vec![
                "ssh-ed25519 AAAAC3Nz host",
                "ecdsa-sha2-nistp256 AAAAE2Vj host",
            ]),
            ..Default::default()
        },
        ..Default::default()
    };
    let domain: Node = (&wire).into();
    assert_eq!(
        domain.ssh_host_keys,
        vec![
            "ssh-ed25519 AAAAC3Nz host".to_string(),
            "ecdsa-sha2-nistp256 AAAAE2Vj host".to_string(),
        ]
    );

    // Absent on the wire → empty Vec, not fabricated.
    let bare = ts_control_serde::Node::default();
    assert!(Node::from(&bare).ssh_host_keys.is_empty());
}

/// A node from an **IPv4-only** tailnet (IPv6-off control plane / Headscale) carries a
/// single-element `addresses` list. This used to fail deserialization ("invalid length 1,
/// expected a tuple of size 2") when `addresses` was a fixed 2-tuple; it must now parse and
/// derive the v4 identity, with the unused v6 a synthesized placeholder.
#[test]
fn from_wire_node_ipv4_only_addresses() {
    let wire = ts_control_serde::Node {
        addresses: vec!["100.64.0.5/32".parse().unwrap()],
        ..Default::default()
    };
    let domain: Node = (&wire).into();
    assert_eq!(
        domain.tailnet_address.ipv4,
        "100.64.0.5/32".parse().unwrap()
    );
    // No v6 on the wire → unspecified placeholder (never read in IPv4-only mode).
    assert_eq!(
        domain.tailnet_address.ipv6,
        ipnet::Ipv6Net::new(core::net::Ipv6Addr::UNSPECIFIED, 128).unwrap()
    );
    // AllowedIPs absent → falls back to the node's own assigned prefixes (just the v4 here).
    assert_eq!(
        domain.accepted_routes,
        vec!["100.64.0.5/32".parse::<ipnet::IpNet>().unwrap()]
    );
}

/// A dual-stack node carries both families (any order); the domain picks the first of each.
#[test]
fn from_wire_node_dual_stack_addresses() {
    let wire = ts_control_serde::Node {
        addresses: vec![
            "100.64.0.7/32".parse().unwrap(),
            "fd7a:115c:a1e0::7/128".parse().unwrap(),
        ],
        ..Default::default()
    };
    let domain: Node = (&wire).into();
    assert_eq!(
        domain.tailnet_address.ipv4,
        "100.64.0.7/32".parse().unwrap()
    );
    assert_eq!(
        domain.tailnet_address.ipv6,
        "fd7a:115c:a1e0::7/128".parse().unwrap()
    );
}

/// A wire peer that owns `100.64.0.9/32` and is handed `route` plus the default route in its
/// `AllowedIPs`. `unsigned` sets `UnsignedPeerAPIOnly`; everything else is identical between
/// the two, so the only variable in the test below is that flag.
fn wire_peer_advertising(
    stable_id: &'static str,
    route: &str,
    unsigned: bool,
) -> ts_control_serde::Node<'static> {
    ts_control_serde::Node {
        stable_id: ts_control_serde::StableNodeId(stable_id),
        addresses: vec!["100.64.0.9/32".parse().unwrap()],
        allowed_ips: Some(vec![
            "100.64.0.9/32".parse().unwrap(),
            route.parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ]),
        unsigned_peer_api_only: unsigned,
        ..Default::default()
    }
}

/// `UnsignedPeerAPIOnly` must clamp a peer's accepted routes back to its own addresses, so a
/// control server cannot grant an unsigned (lock-exempt) peer network access via advertised
/// routes. Mirrors Go's `upgradeNode` in `control/controlclient/map.go`.
///
/// The signed peer is the control: it advertises the **same** route and the same default route,
/// and keeps both. Without it this test would still pass if the `From` impl simply dropped every
/// advertised route.
#[test]
fn from_wire_unsigned_peer_api_only_clamps_routes_to_own_addresses() {
    let own: ipnet::IpNet = "100.64.0.9/32".parse().unwrap();
    let subnet: ipnet::IpNet = "192.0.2.0/24".parse().unwrap();
    let default_route: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();

    let unsigned: Node = (&wire_peer_advertising("nUnsigned", "192.0.2.0/24", true)).into();
    let signed: Node = (&wire_peer_advertising("nSigned", "192.0.2.0/24", false)).into();

    // The flag is carried onto the domain node, not silently dropped.
    assert!(unsigned.unsigned_peer_api_only);
    assert!(!signed.unsigned_peer_api_only);

    // Unsigned: clamped to its own addresses. The advertised subnet and the default route are
    // both gone, whatever control sent.
    assert_eq!(unsigned.accepted_routes, vec![own]);

    // Signed: the identical advertisement survives verbatim.
    assert_eq!(
        signed.accepted_routes,
        vec![own, subnet, default_route],
        "the clamp must be specific to UnsignedPeerAPIOnly, not a blanket route drop"
    );

    // Consequences the rest of the fork reads. `is_router` reports the unsigned peer routes
    // nothing but itself...
    assert!(!unsigned.is_router());
    assert!(signed.is_router());

    // ...and no route-install policy can resurrect the advertisement: even with
    // `--accept-routes` on AND the peer selected as the exit node — the most permissive input
    // `routes_to_install` accepts — the unsigned peer yields only its own address.
    let installed: Vec<_> = unsigned
        .routes_to_install(true, Some(&unsigned.stable_id))
        .copied()
        .collect();
    assert_eq!(installed, vec![own]);

    // The same permissive inputs against the signed peer do install the subnet and the /0,
    // proving the difference is the flag and not the policy arguments.
    let installed_signed: Vec<_> = signed
        .routes_to_install(true, Some(&signed.stable_id))
        .copied()
        .collect();
    assert_eq!(installed_signed, vec![own, subnet, default_route]);
}

/// The wire default (`UnsignedPeerAPIOnly` absent) must leave `AllowedIPs` untouched, including
/// the capver-112 "null AllowedIPs means the node's own addresses" fallback. Guards against the
/// clamp being applied on the wrong branch.
#[test]
fn from_wire_default_is_not_clamped() {
    let wire = ts_control_serde::Node {
        addresses: vec!["100.64.0.9/32".parse().unwrap()],
        allowed_ips: Some(vec!["198.51.100.0/24".parse().unwrap()]),
        ..Default::default()
    };
    assert!(!wire.unsigned_peer_api_only);
    let domain: Node = (&wire).into();
    assert_eq!(
        domain.accepted_routes,
        vec!["198.51.100.0/24".parse::<ipnet::IpNet>().unwrap()]
    );
}

/// An unsigned peer with **no** `AllowedIPs` on the wire still lands on its own addresses (the
/// clamp and the capver-112 fallback agree), and a multi-prefix unsigned peer keeps *all* of
/// its assigned prefixes — the clamp is to `Addresses`, not to the v4/v6 identity pair.
#[test]
fn from_wire_unsigned_peer_clamp_keeps_every_assigned_prefix() {
    let wire = ts_control_serde::Node {
        addresses: vec![
            "100.64.0.9/32".parse().unwrap(),
            "fd7a:115c:a1e0::9/128".parse().unwrap(),
        ],
        allowed_ips: None,
        unsigned_peer_api_only: true,
        ..Default::default()
    };
    let domain: Node = (&wire).into();
    assert_eq!(
        domain.accepted_routes,
        vec![
            "100.64.0.9/32".parse::<ipnet::IpNet>().unwrap(),
            "fd7a:115c:a1e0::9/128".parse::<ipnet::IpNet>().unwrap(),
        ]
    );
    assert!(!domain.is_router());
}

/// The deserialization regression itself: a MapResponse-style Node JSON with a 1-element
/// `Addresses` array must parse (this is the exact shape the dev-Headscale sends).
#[test]
fn deserialize_node_with_single_address() {
    let json = r#"{
        "ID": 1,
        "StableID": "n1",
        "Name": "host.tail.ts.net.",
        "User": 1,
        "Addresses": ["100.64.0.9/32"],
        "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000",
        "Machine": null,
        "DiscoKey": null,
        "AllowedIPs": null,
        "Endpoints": []
    }"#;
    let wire: ts_control_serde::Node = serde_json::from_str(json).expect("1-addr node parses");
    assert_eq!(wire.addresses.len(), 1);
    let domain: Node = (&wire).into();
    assert_eq!(
        domain.tailnet_address.ipv4,
        "100.64.0.9/32".parse().unwrap()
    );
}

/// The consume side end to end: a MapResponse-shaped wire Node carrying a
/// `services/<opaque-id>` capability decodes into the domain node, and the service — including
/// an action type this build has never heard of — is surfaced rather than dropping the node.
#[test]
fn visible_services_parse_from_the_services_cap() {
    let json = r#"{
        "ID": 1,
        "StableID": "n1",
        "Name": "host.tail.ts.net.",
        "User": 1,
        "Addresses": ["100.64.0.9/32"],
        "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000",
        "Machine": null,
        "DiscoKey": null,
        "AllowedIPs": null,
        "Endpoints": [],
        "CapMap": {
            "services/01HQ": [{
                "Name": "svc:postgres",
                "DisplayName": "Analytics DB",
                "Addrs": ["100.65.32.7"],
                "Ports": ["tcp:5432", "tcp:22"],
                "Actions": [
                    {
                        "Type": "postgresql",
                        "Port": 5432,
                        "Attributes": {
                            "tailscale.com/cap/resource-name": "metrics"
                        }
                    },
                    { "Type": "ftp", "Port": 22 }
                ]
            }],
            "services/01HR": [{ "Name": "svc:web", "Ports": ["tcp:80"] }]
        }
    }"#;
    let wire: ts_control_serde::Node =
        serde_json::from_str(json).expect("a node advertising services parses");
    let domain: Node = (&wire).into();

    let services = domain.visible_services();
    assert_eq!(services.len(), 2);

    let pg = &services[0];
    assert_eq!(pg.name.0, "svc:postgres");
    assert_eq!(pg.display_name, "Analytics DB");
    assert_eq!(pg.addrs, vec!["100.65.32.7".parse::<IpAddr>().unwrap()]);
    assert_eq!(pg.ports.len(), 2);
    // Both actions survive decoding, the unrecognized slug included.
    assert_eq!(pg.actions.len(), 2);
    assert_eq!(
        pg.actions[0].action_type,
        ts_control_serde::SERVICE_ACTION_TYPE_POSTGRESQL
    );
    assert_eq!(
        pg.actions[0].attributes[ts_control_serde::SERVICE_ACTION_ATTRIBUTE_RESOURCE_NAME].get(),
        r#""metrics""#
    );
    assert!(!pg.actions[1].action_type.is_known());
    // …but only the recognized one is offered to a caller about to act on it.
    assert_eq!(pg.known_actions().count(), 1);

    assert_eq!(services[1].name.0, "svc:web");
    assert!(services[1].actions.is_empty());

    // The services cap is a consume-side grant only: it does not make this a service host.
    assert!(!domain.is_service_host());
}

/// A `services/` value that is not a `ServiceDetails` at all costs only itself: the other
/// services still come back, and the node is still usable.
#[test]
fn visible_services_skips_an_unparseable_value() {
    let mut n = node("peer", Some("ts.net"));
    n.cap_map.insert(
        "services/broken".to_string(),
        vec!["\"not an object\"".to_string()],
    );
    n.cap_map.insert(
        "services/good".to_string(),
        vec![r#"{"Name":"svc:web","Ports":["tcp:80"]}"#.to_string()],
    );

    let services = n.visible_services();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].name.0, "svc:web");
}

/// No services cap at all is the common case and yields nothing, not an error.
#[test]
fn visible_services_empty_without_the_cap() {
    let n = node("peer", Some("ts.net"));
    assert!(n.visible_services().is_empty());
}

#[test]
fn key_expiry_semantics() {
    let now: DateTime<Utc> = "2026-06-05T00:00:00Z".parse().unwrap();
    let past: DateTime<Utc> = "2020-01-01T00:00:00Z".parse().unwrap();
    let future: DateTime<Utc> = "2099-01-01T00:00:00Z".parse().unwrap();

    let mut n = node("h", Some("t.ts.net"));

    // No expiry set => never expired (Go zero-value semantics).
    n.node_key_expiry = None;
    assert!(!n.key_expired(now));
    assert_eq!(n.key_expiry(), None);

    // Future expiry => not yet expired.
    n.node_key_expiry = Some(future);
    assert!(!n.key_expired(now));
    assert_eq!(n.key_expiry(), Some(future));

    // Past expiry => expired.
    n.node_key_expiry = Some(past);
    assert!(n.key_expired(now));
}

#[test]
fn key_expiry_unix_agrees_with_chrono() {
    // The chrono-free variants (`key_expired_at_unix` / `key_expiry_unix`) must agree with the
    // chrono variants for the same none/future/past cases (Unix seconds of the same instants).
    let now: DateTime<Utc> = "2026-06-05T00:00:00Z".parse().unwrap();
    let past: DateTime<Utc> = "2020-01-01T00:00:00Z".parse().unwrap();
    let future: DateTime<Utc> = "2099-01-01T00:00:00Z".parse().unwrap();
    let now_unix = now.timestamp();

    let mut n = node("h", Some("t.ts.net"));

    // No expiry => never expired; the unix accessor reports `None`.
    n.node_key_expiry = None;
    assert_eq!(n.key_expired(now), n.key_expired_at_unix(now_unix));
    assert!(!n.key_expired_at_unix(now_unix));
    assert_eq!(n.key_expiry_unix(), None);

    // Future expiry => not yet expired; unix accessor matches the chrono timestamp.
    n.node_key_expiry = Some(future);
    assert_eq!(n.key_expired(now), n.key_expired_at_unix(now_unix));
    assert!(!n.key_expired_at_unix(now_unix));
    assert_eq!(n.key_expiry_unix(), Some(future.timestamp()));

    // Past expiry => expired; unix accessor matches the chrono timestamp.
    n.node_key_expiry = Some(past);
    assert_eq!(n.key_expired(now), n.key_expired_at_unix(now_unix));
    assert!(n.key_expired_at_unix(now_unix));
    assert_eq!(n.key_expiry_unix(), Some(past.timestamp()));
}

#[test]
fn key_expiry_boundary_is_not_expired() {
    // A key whose expiry exactly equals `now` is NOT expired: the code uses strict `<`, matching
    // Go's `Before`. Both the chrono and chrono-free variants must agree at the boundary.
    let now: DateTime<Utc> = "2026-06-05T00:00:00Z".parse().unwrap();
    let now_unix = now.timestamp();

    let mut n = node("h", Some("t.ts.net"));
    n.node_key_expiry = Some(now);

    assert!(!n.key_expired(now));
    assert!(!n.key_expired_at_unix(now_unix));
}

#[test]
fn is_peer_relay_returns_field() {
    let mut n = node("h", Some("t.ts.net"));

    n.peer_relay = true;
    assert!(n.is_peer_relay());

    n.peer_relay = false;
    assert!(!n.is_peer_relay());
}

/// A minimal well-formed peer, shared with the `expiry` module's tests so both reason about
/// the same node shape.
pub(crate) fn test_node() -> Node {
    node("h", Some("t.ts.net"))
}

fn node(hostname: &str, tailnet: Option<&str>) -> Node {
    Node {
        id: 1,
        stable_id: StableId("n1".to_string()),
        hostname: hostname.to_string(),
        user_id: 0,
        tailnet: tailnet.map(str::to_string),
        tags: vec![],
        addresses: vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ],
        tailnet_address: TailnetAddress {
            ipv4: "100.64.0.1/32".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
        },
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
        cap: CapabilityVersion::default(),
        cap_map: NodeCapMap::new(),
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

#[test]
fn matches_name_is_case_and_trailing_dot_insensitive() {
    let n = node("MyHost", Some("tail-scale.ts.net"));

    // bare hostname, any case
    assert!(n.matches_name("myhost"));
    assert!(n.matches_name("MYHOST"));
    assert!(n.matches_name("MyHost"));

    // fqdn, any case, with and without trailing dot
    assert!(n.matches_name("myhost.tail-scale.ts.net"));
    assert!(n.matches_name("MYHOST.TAIL-SCALE.TS.NET"));
    assert!(n.matches_name("myhost.tail-scale.ts.net."));
    assert!(n.matches_name("MyHost.Tail-Scale.TS.NET."));

    // wrong host / wrong tailnet must not match
    assert!(!n.matches_name("other"));
    assert!(!n.matches_name("myhost.other.ts.net"));
}

#[test]
fn matches_name_no_tailnet() {
    let n = node("solo", None);
    assert!(n.matches_name("solo"));
    assert!(n.matches_name("SOLO."));
    assert!(!n.matches_name("solo.ts.net"));
}

#[test]
fn is_tailscale_ip_ranges() {
    // CGNAT v4
    assert!(is_tailscale_ip("100.64.0.1".parse().unwrap()));
    assert!(is_tailscale_ip("100.127.255.254".parse().unwrap()));
    // ChromeOS carve-out is excluded
    assert!(!is_tailscale_ip("100.115.92.5".parse().unwrap()));
    // outside CGNAT
    assert!(!is_tailscale_ip("10.0.0.1".parse().unwrap()));
    assert!(!is_tailscale_ip("100.128.0.1".parse().unwrap()));
    // Tailscale ULA v6
    assert!(is_tailscale_ip("fd7a:115c:a1e0::1".parse().unwrap()));
    assert!(!is_tailscale_ip("fd00::1".parse().unwrap()));
}

/// Ported from upstream's `TestNodeIsRouter` (`tailcfg/tailcfg_test.go`, `8d830599b`): a node
/// is a router exactly when its `AllowedIPs` reach past its own `Addresses`. The absent case
/// (a plain node advertising only its own addresses) is asserted alongside the present one,
/// since "no routes besides my own" is the answer that must not drift.
#[test]
fn is_router_reports_routes_beyond_own_addresses() {
    let v4: ipnet::Ipv4Net = "100.64.0.1/32".parse().unwrap();
    let v6: ipnet::Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let self4 = ipnet::IpNet::V4(v4);
    let self6 = ipnet::IpNet::V6(v6);

    let cases: &[(&str, Vec<ipnet::IpNet>, bool)] = &[
        ("empty", vec![], false),
        ("plain-ipv4", vec![self4], false),
        ("plain-ipv6", vec![self6], false),
        ("plain-ipv4-ipv6", vec![self4, self6], false),
        ("duplicates", vec![self4, self4], false),
        (
            "exit-node-ipv4",
            vec![self4, "0.0.0.0/0".parse().unwrap()],
            true,
        ),
        ("exit-node-ipv6", vec![self6, "::/0".parse().unwrap()], true),
        (
            "exit-node-ipv4-ipv6",
            vec![
                self4,
                self6,
                "0.0.0.0/0".parse().unwrap(),
                "::/0".parse().unwrap(),
            ],
            true,
        ),
        (
            "subnet-router-ipv4",
            vec![self4, "192.0.2.0/24".parse().unwrap()],
            true,
        ),
        (
            "subnet-router-ipv6",
            vec![self6, "2001:db8::/32".parse().unwrap()],
            true,
        ),
        (
            "subnet-router-ipv4-ipv6",
            vec![
                self4,
                self6,
                "192.0.2.0/24".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ],
            true,
        ),
        // Go's `IsRouter` has no Tailscale-range exception: another peer's /32 is still a
        // routed address. This is where it parts ways with `is_subnet_route`.
        (
            "other-tailnet-host",
            vec![self4, "100.64.5.5/32".parse().unwrap()],
            true,
        ),
    ];

    for (name, allowed, want) in cases {
        let mut n = node("host", Some("ts.net"));
        n.addresses = vec![self4, self6];
        n.tailnet_address = TailnetAddress { ipv4: v4, ipv6: v6 };
        n.accepted_routes = allowed.clone();
        assert_eq!(n.is_router(), *want, "{name}");
    }
}

/// Go's `IsRouter` tests each `AllowedIPs` prefix against the node's **whole** `Addresses`
/// slice, so every prefix control assigned is "its own". The wire field is a variable-length
/// list, not a v4/v6 pair, so a tailnet may hand a node more than one prefix of a family; such
/// a node must not be reported as a router on account of the extra one — which comparing only
/// against the first-of-family `tailnet_address` pair does. Runs through the production `From`
/// impl so the retention of the full list is pinned along with the predicate.
#[test]
fn is_router_tests_every_assigned_address_not_only_the_first_of_each_family() {
    let second4: ipnet::IpNet = "100.64.0.9/32".parse().unwrap();
    let second6: ipnet::IpNet = "fd7a:115c:a1e0::9/128".parse().unwrap();
    let wire = ts_control_serde::Node {
        addresses: vec![
            "100.64.0.1/32".parse().unwrap(),
            second4,
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
            second6,
        ],
        ..Default::default()
    };
    let domain: Node = (&wire).into();

    // The identity projection is still the first prefix of each family...
    assert_eq!(
        domain.tailnet_address.ipv4,
        "100.64.0.1/32".parse().unwrap()
    );
    // ...but every assigned prefix is retained, and (AllowedIPs absent ⇒ routes are exactly
    // the addresses) none of them makes the node a router.
    assert_eq!(domain.addresses, wire.addresses);
    assert!(
        !domain.is_router(),
        "a node whose routes are exactly its own assigned prefixes is not a router"
    );

    // Either second-of-family address on its own is still not a routed prefix.
    for extra in [second4, second6] {
        let mut n = domain.clone();
        n.accepted_routes = vec![extra];
        assert!(
            !n.is_router(),
            "{extra} is one of this node's own addresses"
        );
    }

    // The predicate still fires for a route that does reach past every assigned address.
    let mut router = domain.clone();
    router.accepted_routes.push("192.0.2.0/24".parse().unwrap());
    assert!(router.is_router(), "a real subnet route makes it a router");
}

#[test]
fn is_subnet_route_distinguishes_self_from_subnet() {
    let n = node("host", Some("ts.net"));

    // The node's own /32 and /128 are self-addresses, not subnet routes.
    assert!(!n.is_subnet_route(&"100.64.0.1/32".parse().unwrap()));
    assert!(!n.is_subnet_route(&"fd7a:115c:a1e0::1/128".parse().unwrap()));
    // A different single Tailscale IP is still a self-address (Tailscale-assigned host).
    assert!(!n.is_subnet_route(&"100.64.5.5/32".parse().unwrap()));
    // A LAN /24 the node advertises is a subnet route.
    assert!(n.is_subnet_route(&"192.168.1.0/24".parse().unwrap()));
    // A single non-Tailscale host IP counts as a subnet route.
    assert!(n.is_subnet_route(&"8.8.8.8/32".parse().unwrap()));
    // The default route is treated as a subnet route.
    assert!(n.is_subnet_route(&"0.0.0.0/0".parse().unwrap()));
    assert!(n.is_subnet_route(&"::/0".parse().unwrap()));
}

#[test]
fn is_self_address_rejects_unassigned_cgnat_and_subnets() {
    let mut n = node("host", Some("ts.net"));
    n.service_vips
        .insert("svc:web".to_string(), vec!["100.64.99.1".parse().unwrap()]);

    assert!(n.is_self_address(&"100.64.0.1/32".parse().unwrap()));
    assert!(n.is_self_address(&"fd7a:115c:a1e0::1/128".parse().unwrap()));
    assert!(n.is_self_address(&"100.64.99.1/32".parse().unwrap()));

    // Aliyun IMDS, VPC DNS, arbitrary CGNAT IPs, and subnets are NOT self addresses.
    assert!(!n.is_self_address(&"100.100.100.200/32".parse().unwrap()));
    assert!(!n.is_self_address(&"100.100.2.136/32".parse().unwrap()));
    assert!(!n.is_self_address(&"100.64.5.5/32".parse().unwrap()));
    assert!(!n.is_self_address(&"100.64.0.0/24".parse().unwrap()));
    assert!(!n.is_self_address(&"0.0.0.0/32".parse().unwrap()));
}

#[test]
fn hostile_service_vips_and_reserved_addresses_are_never_self() {
    let mut n = node("host", Some("ts.net"));
    n.service_vips.insert(
        "svc:evil".to_string(),
        [
            "169.254.169.254",
            "127.0.0.1",
            "192.168.1.1",
            "100.100.2.136",
            "100.100.100.200",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect(),
    );
    n.addresses.push("100.100.2.136/32".parse().unwrap());
    n.addresses.push("127.0.0.1/32".parse().unwrap());
    for r in [
        "169.254.169.254/32",
        "127.0.0.1/32",
        "192.168.1.1/32",
        "100.100.2.136/32",
        "100.100.100.200/32",
    ] {
        assert!(
            !n.is_self_address(&r.parse().unwrap()),
            "{r} must not be self"
        );
    }
    // Reserved infra IPs are subnet routes (need --accept-routes) even though in CGNAT.
    assert!(n.is_subnet_route(&"100.100.2.136/32".parse().unwrap()));
    assert!(n.is_subnet_route(&"100.100.100.100/32".parse().unwrap()));
    assert!(!n.is_subnet_route(&"100.64.7.7/32".parse().unwrap()));

    // Non-Tailscale `SelfNode.addresses` (LAN/Azure/public/IMDSv6) are NEVER self addresses.
    n.addresses.push("192.168.1.1/32".parse().unwrap());
    n.addresses.push("168.63.129.16/32".parse().unwrap());
    n.addresses.push("1.1.1.1/32".parse().unwrap());
    n.addresses.push("fd00:ec2::254/128".parse().unwrap());
    for r in [
        "192.168.1.1/32",
        "168.63.129.16/32",
        "1.1.1.1/32",
        "fd00:ec2::254/128",
    ] {
        assert!(
            !n.is_self_address(&r.parse().unwrap()),
            "{r} must not be self"
        );
    }

    // Peer with non-Tailscale `Addresses` (`accepted_routes = addresses`) must still be treated
    // as advertising subnet routes so `--accept-routes=false` drops them.
    let mut rogue_peer = node("rogue", Some("ts.net"));
    let bad4: ipnet::IpNet = "192.168.1.1/32".parse().unwrap();
    let bad6: ipnet::IpNet = "fd00:ec2::254/128".parse().unwrap();
    rogue_peer.addresses = vec![bad4, bad6];
    rogue_peer.tailnet_address = TailnetAddress {
        ipv4: "192.168.1.1/32".parse().unwrap(),
        ipv6: "fd00:ec2::254/128".parse().unwrap(),
    };
    rogue_peer.accepted_routes = vec![bad4, bad6];
    assert!(rogue_peer.is_subnet_route(&bad4));
    assert!(rogue_peer.is_subnet_route(&bad6));
    assert_eq!(rogue_peer.routes_to_install(false, None).count(), 0);
}

#[test]
fn service_vips_from_cap_map_drops_non_tailscale_and_reserved_ips() {
    let mut cap_map = NodeCapMap::new();
    cap_map.insert(
        ts_control_serde::NODE_ATTR_SERVICE_HOST.to_string(),
        vec![
            r#"{"svc:web":["100.64.9.9","169.254.169.254","100.100.2.136","10.0.0.1"]}"#
                .to_string(),
        ],
    );
    let vips = service_vips_from_cap_map(&cap_map);
    assert_eq!(
        vips.get("svc:web").cloned().unwrap_or_default(),
        vec!["100.64.9.9".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn forbidden_non_exit_prefix_checks_overlap_both_ways() {
    for r in [
        "100.100.2.136/32",
        "100.100.2.138/32",
        "100.100.100.200/32",
        "100.100.100.100/32",
        "100.64.0.0/10",
        "100.64.0.0/24",
        "64.0.0.0/2",
        "0.0.0.0/2",
        "127.0.0.1/32",
        "169.254.169.254/32",
        "224.0.0.0/8",
        "240.0.0.0/8",
        "::1/128",
        "fd7a:115c:a1e0::/48",
        "fd7a:115c:a1e0::/64",
        "fd7a:115c:a1e0::53/128",
        "fe80::/64",
        "ff02::1/128",
        "::/2",
        "::ffff:169.254.169.254/128",
        "::ffff:127.0.0.1/128",
        "::ffff:0:0/96",
    ] {
        assert!(
            is_forbidden_non_exit_prefix(&r.parse().unwrap()),
            "{r} must be forbidden"
        );
    }
    for r in [
        "100.64.0.5/32",
        "100.115.92.0/24",
        "192.168.1.0/24",
        "10.0.0.0/8",
        "192.0.0.0/3",
        "0.0.0.0/0",
        "0.0.0.0/1",
        "::/0",
        "fd7a:115c:a1e0::5/128",
        "2001:db8::/32",
    ] {
        assert!(
            !is_forbidden_non_exit_prefix(&r.parse().unwrap()),
            "{r} must be allowed"
        );
    }
}

#[test]
fn routes_to_install_gates_subnets_on_accept_routes() {
    let mut n = node("host", Some("ts.net"));
    let self4: ipnet::IpNet = "100.64.0.1/32".parse().unwrap();
    let self6: ipnet::IpNet = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let subnet: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
    n.accepted_routes = vec![self4, self6, subnet];

    // accept_routes off: only the self addresses are installed.
    let off: Vec<_> = n.routes_to_install(false, None).copied().collect();
    assert_eq!(off, vec![self4, self6]);

    // accept_routes on: the advertised subnet is installed too.
    let on: Vec<_> = n.routes_to_install(true, None).copied().collect();
    assert_eq!(on, vec![self4, self6, subnet]);
}

#[test]
fn routes_to_install_default_route_only_for_selected_exit_node() {
    let mut n = node("host", Some("ts.net"));
    n.stable_id = StableId("exit1".to_string());
    let self4: ipnet::IpNet = "100.64.0.1/32".parse().unwrap();
    let default4: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();
    let default6: ipnet::IpNet = "::/0".parse().unwrap();
    n.accepted_routes = vec![self4, default4, default6];

    // No exit node selected: default routes are excluded even with accept_routes on
    // (fail-closed — internet-bound traffic has no overlay route and is dropped).
    let none_off: Vec<_> = n.routes_to_install(false, None).copied().collect();
    assert_eq!(none_off, vec![self4]);
    let none_on: Vec<_> = n.routes_to_install(true, None).copied().collect();
    assert_eq!(none_on, vec![self4]);

    // A *different* peer selected as exit node: this peer still gets no default route.
    let other = StableId("exit2".to_string());
    let other_sel: Vec<_> = n.routes_to_install(false, Some(&other)).copied().collect();
    assert_eq!(other_sel, vec![self4]);

    // This peer selected as the exit node: its default routes are installed.
    let me = StableId("exit1".to_string());
    let sel: Vec<_> = n.routes_to_install(false, Some(&me)).copied().collect();
    assert_eq!(sel, vec![self4, default4, default6]);
}

#[test]
fn routes_to_install_excludes_expired_peers_including_selected_exit() {
    let mut n = node("host", Some("ts.net"));
    n.accepted_routes = [
        "100.64.0.1/32",
        "fd7a:115c:a1e0::1/128",
        "192.168.1.0/24",
        "0.0.0.0/0",
        "::/0",
    ]
    .into_iter()
    .map(|route| route.parse().unwrap())
    .collect();
    n.expired = true;
    for accept_routes in [false, true] {
        for selected in [None, Some(&n.stable_id)] {
            assert_eq!(n.routes_to_install(accept_routes, selected).count(), 0);
        }
    }
    n.expired = false;
    assert_eq!(n.routes_to_install(true, Some(&n.stable_id)).count(), 5);
}

#[test]
fn split_default_exit_requires_both_halves_and_truncates_accepted_routes() {
    let half_wire = ts_control_serde::Node {
        addresses: vec!["100.64.0.10/32".parse().unwrap()],
        allowed_ips: Some(vec![
            "100.64.0.10/32".parse().unwrap(),
            "0.0.0.0/1".parse().unwrap(),
            "192.168.10.5/24".parse().unwrap(),
        ]),
        ..Default::default()
    };
    let half_node: Node = (&half_wire).into();
    assert!(
        half_node
            .accepted_routes
            .contains(&"192.168.10.0/24".parse().unwrap())
    );
    assert!(!half_node.advertises_exit_v4());
    assert!(!half_node.advertises_exit_node());
    let half_sel: Vec<_> = half_node
        .routes_to_install(true, Some(&half_node.stable_id))
        .copied()
        .collect();
    assert!(!half_sel.contains(&"0.0.0.0/1".parse().unwrap()));

    let mut full_split = node("split-exit", Some("ts.net"));
    full_split.stable_id = StableId("split-exit".into());
    full_split.accepted_routes = vec![
        "100.64.0.11/32".parse().unwrap(),
        "0.0.0.0/1".parse().unwrap(),
        "128.0.0.0/1".parse().unwrap(),
        "::/1".parse().unwrap(),
    ];
    assert!(full_split.advertises_exit_v4());
    assert!(!full_split.advertises_exit_v6());
    assert!(full_split.advertises_exit_node());
    let full_sel: Vec<_> = full_split
        .routes_to_install(false, Some(&full_split.stable_id))
        .copied()
        .collect();
    assert!(full_sel.contains(&"0.0.0.0/1".parse().unwrap()));
    assert!(full_sel.contains(&"128.0.0.0/1".parse().unwrap()));
    assert!(!full_sel.contains(&"::/1".parse().unwrap()));
}

#[test]
fn h12_unsigned_peer_api_only_clamps_forged_addresses_and_subnet_routes() {
    let hostile_wire = ts_control_serde::Node {
        unsigned_peer_api_only: true,
        addresses: vec![
            "100.64.0.42/32".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "100.64.0.99/32".parse().unwrap(),
            "fd7a:115c:a1e0::42/128".parse().unwrap(),
            "fd7a:115c:a1e0::/48".parse().unwrap(),
        ],
        allowed_ips: Some(vec![
            "100.64.0.42/32".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ]),
        ..Default::default()
    };
    let parsed: Node = (&hostile_wire).into();
    assert_eq!(
        parsed.accepted_routes,
        vec![
            "100.64.0.42/32".parse::<ipnet::IpNet>().unwrap(),
            "fd7a:115c:a1e0::42/128".parse::<ipnet::IpNet>().unwrap(),
        ],
        "[H-12] UnsignedPeerAPIOnly must clamp accepted_routes strictly to single validated /32 & /128 host prefixes"
    );
    let installed: Vec<_> = parsed
        .routes_to_install(true, Some(&parsed.stable_id))
        .copied()
        .collect();
    assert_eq!(
        installed, parsed.accepted_routes,
        "[H-12] UnsignedPeerAPIOnly node must never install exit or subnet routes"
    );

    // [M-03] Forbidden non-exit prefix consistency
    for forbidden in [
        "168.63.129.16/32",
        "fd00:ec2::254/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "::/96",
        "2002::/16",
    ] {
        assert!(super::is_forbidden_non_exit_prefix(
            &forbidden.parse().unwrap()
        ));
    }
}

fn exit_node_with(id: &str, ipv4: &str, hostname: &str, tailnet: Option<&str>) -> Node {
    let mut n = node(hostname, tailnet);
    n.stable_id = StableId(id.to_string());
    n.tailnet_address.ipv4 = format!("{ipv4}/32").parse().unwrap();
    n
}

#[test]
fn exit_node_selector_resolves_by_id_ip_and_name() {
    let a = exit_node_with("nA", "100.64.0.5", "alpha", Some("ts.net"));
    let b = exit_node_with("nB", "100.64.0.6", "beta", Some("ts.net"));
    let peers = [a, b];
    let it = || peers.iter();

    // By stable id.
    assert_eq!(
        ExitNodeSelector::StableId(StableId("nB".into())).resolve(it()),
        Some(StableId("nB".into()))
    );
    // By tailnet IP.
    assert_eq!(
        ExitNodeSelector::Ip("100.64.0.5".parse().unwrap()).resolve(it()),
        Some(StableId("nA".into()))
    );
    // By MagicDNS name (fqdn, case-insensitive).
    assert_eq!(
        ExitNodeSelector::Name("BETA.ts.net".into()).resolve(it()),
        Some(StableId("nB".into()))
    );
    // By bare hostname.
    assert_eq!(
        ExitNodeSelector::Name("alpha".into()).resolve(it()),
        Some(StableId("nA".into()))
    );
    // Unresolvable selector => None (fail-closed at the call site).
    assert_eq!(
        ExitNodeSelector::Ip("100.64.0.99".parse().unwrap()).resolve(it()),
        None
    );
    assert_eq!(ExitNodeSelector::Name("ghost".into()).resolve(it()), None);
}

#[test]
fn exit_node_selector_resolution_is_deterministic_on_ties() {
    // Two peers sharing a name (transient netmap state): the smallest stable id wins, so the
    // outbound table and inbound source filter — which resolve independently — agree.
    let a = exit_node_with("nZ", "100.64.0.5", "dup", Some("ts.net"));
    let b = exit_node_with("nA", "100.64.0.6", "dup", Some("ts.net"));
    let peers = [a, b];

    assert_eq!(
        ExitNodeSelector::Name("dup".into()).resolve(peers.iter()),
        Some(StableId("nA".into())),
        "smallest stable id wins the tie"
    );
    // Order of iteration must not change the result.
    assert_eq!(
        ExitNodeSelector::Name("dup".into()).resolve(peers.iter().rev()),
        Some(StableId("nA".into()))
    );
}

#[test]
fn peerapi_doh_url_requires_port_and_capability() {
    let mut n = node("exit", Some("ts.net"));
    n.tailnet_address.ipv4 = "100.64.0.5/32".parse().unwrap();

    // No peerAPI port advertised: cannot proxy DNS.
    n.peerapi_port = None;
    n.cap = CapabilityVersion::V130;
    assert_eq!(n.peerapi_doh_url(), None);

    // Port advertised but capability too old and no explicit service: cannot proxy.
    n.peerapi_port = Some(8080);
    n.cap = CapabilityVersion::V25;
    n.peerapi_dns_proxy = false;
    assert_eq!(n.peerapi_doh_url(), None);

    // Port + new-enough capability: yields the DoH URL on the IPv4 address.
    n.cap = CapabilityVersion::V26;
    assert_eq!(
        n.peerapi_doh_url().as_deref(),
        Some("http://100.64.0.5:8080/dns-query")
    );

    // Port + explicit peerapi-dns-proxy service, even with an old capability.
    n.cap = CapabilityVersion::V25;
    n.peerapi_dns_proxy = true;
    assert_eq!(
        n.peerapi_doh_url().as_deref(),
        Some("http://100.64.0.5:8080/dns-query")
    );

    // WireGuard-only peers never run a peerAPI: no DoH URL even with a port.
    n.is_wireguard_only = true;
    assert_eq!(n.peerapi_doh_url(), None);
}

#[test]
fn peerapi_doh_addr_matches_url_gate() {
    let mut n = node("exit", Some("ts.net"));
    n.tailnet_address.ipv4 = "100.64.0.5/32".parse().unwrap();
    n.peerapi_port = Some(8080);
    n.cap = CapabilityVersion::V26;

    // The addr form the DoH client dials is the same gated endpoint as the URL.
    assert_eq!(
        n.peerapi_doh_addr(),
        Some("100.64.0.5:8080".parse().unwrap())
    );
    // And it composes into exactly the URL form.
    assert_eq!(
        n.peerapi_doh_url().as_deref(),
        Some("http://100.64.0.5:8080/dns-query")
    );

    // Gated off the same way: no port => no addr.
    n.peerapi_port = None;
    assert_eq!(n.peerapi_doh_addr(), None);
}

#[test]
fn peerapi_addr_returns_addr_when_advertised() {
    let mut n = node("peer", Some("ts.net"));
    n.tailnet_address.ipv4 = "100.64.0.5/32".parse().unwrap();
    n.peerapi_port = Some(8089);

    // Not gated on the DNS-proxy capability: a plain advertised peerAPI port is enough.
    assert_eq!(n.peerapi_addr(), Some("100.64.0.5:8089".parse().unwrap()));
}

#[test]
fn peerapi_addr_none_when_no_port() {
    let mut n = node("peer", Some("ts.net"));
    n.tailnet_address.ipv4 = "100.64.0.5/32".parse().unwrap();
    n.peerapi_port = None;

    assert_eq!(n.peerapi_addr(), None);
}

#[test]
fn peerapi_addr_none_for_wireguard_only() {
    let mut n = node("peer", Some("ts.net"));
    n.tailnet_address.ipv4 = "100.64.0.5/32".parse().unwrap();
    n.peerapi_port = Some(8089);
    n.is_wireguard_only = true;

    // WireGuard-only peers run no peerAPI, even with a port set.
    assert_eq!(n.peerapi_addr(), None);
}

#[test]
fn resolves_subdomains_gated_on_the_node_attribute() {
    let mut n = node("peer", Some("ts.net"));
    assert!(
        !n.resolves_subdomains(),
        "no attribute → not a subdomain host: control has to opt the node in"
    );
    n.cap_map
        .insert("dns-subdomain-resolve".to_string(), vec![]);
    assert!(
        n.resolves_subdomains(),
        "the dns-subdomain-resolve attribute makes this node a subdomain host"
    );
}

/// The DNS forwarder's TCP retry is ON by default, so the attribute has to be read as the *off*
/// switch it is: absent means retry. Getting the polarity backwards would silently disable the
/// retry on every tailnet that never set the attribute — the failure the retry exists to remove.
#[test]
fn dns_forwarder_tcp_retries_disabled_only_by_the_node_attribute() {
    let mut n = node("peer", Some("ts.net"));
    assert!(
        !n.disable_dns_forwarder_tcp_retries(),
        "no attribute → the retry stays on: this is the off switch, not the on switch"
    );
    n.cap_map
        .insert("dns-forwarder-disable-tcp-retries".to_string(), vec![]);
    assert!(
        n.disable_dns_forwarder_tcp_retries(),
        "the dns-forwarder-disable-tcp-retries attribute turns the TCP retry off"
    );
}

/// The debug-always-stun attribute is control's only way to keep the periodic STUN sweep running
/// once the datapath has gone idle, so its key has to be the literal Go sends
/// (`NodeAttrDebugForceBackgroundSTUN`). Absent is the quiet default.
#[test]
fn force_background_stun_gated_on_the_node_attribute() {
    let mut n = node("self", Some("ts.net"));
    assert!(
        !n.force_background_stun(),
        "no attribute → the idle stop applies, which is the quiet default"
    );
    n.cap_map.insert("debug-always-stun".to_string(), vec![]);
    assert!(
        n.force_background_stun(),
        "the debug-always-stun attribute keeps the background sweep running"
    );
}

#[test]
fn one_cgnat_is_a_tri_state_read_off_the_query_string_keys() {
    let mut n = node("self", Some("ts.net"));
    assert_eq!(
        n.one_cgnat(),
        None,
        "neither attribute → control has no opinion, the platform default decides"
    );

    // The key carries a query string; the bare `one-cgnat` is not the attribute and must not
    // be mistaken for either half of the tri-state.
    n.cap_map.insert("one-cgnat".to_string(), vec![]);
    assert_eq!(
        n.one_cgnat(),
        None,
        "a bare `one-cgnat` key is not one of the two attributes control sets"
    );

    n.cap_map.insert("one-cgnat?v=false".to_string(), vec![]);
    assert_eq!(
        n.one_cgnat(),
        Some(false),
        "`one-cgnat?v=false` declines the forced collapse"
    );

    n.cap_map.insert("one-cgnat?v=true".to_string(), vec![]);
    assert_eq!(
        n.one_cgnat(),
        Some(true),
        "a node holding both attributes collapses: the enabling attribute is checked first"
    );

    n.cap_map.remove("one-cgnat?v=false");
    assert_eq!(
        n.one_cgnat(),
        Some(true),
        "`one-cgnat?v=true` alone collapses"
    );
}

#[test]
fn delta_updates_disabled_reads_the_disable_delta_updates_attribute() {
    let mut n = node("self", Some("ts.net"));
    assert!(
        !n.delta_updates_disabled(),
        "absent attribute → the incremental path, which is the default"
    );

    // The attribute is the bare key; the presence of the key is the whole signal, and its
    // value (control sends an empty one) is never read.
    n.cap_map
        .insert("disable-delta-updates".to_string(), vec![]);
    assert!(
        n.delta_updates_disabled(),
        "control granted the attribute → decline the incremental path"
    );

    n.cap_map.remove("disable-delta-updates");
    assert!(
        !n.delta_updates_disabled(),
        "control withdrawing the attribute returns the node to the incremental path"
    );
}

#[test]
fn silent_disco_reads_the_silent_disco_attribute() {
    let mut n = node("self", Some("ts.net"));
    assert!(
        !n.silent_disco(),
        "absent attribute → keep heartbeating, which is the default"
    );

    // The attribute is the bare key; the presence of the key is the whole signal, and its
    // value (control sends an empty one) is never read.
    n.cap_map.insert("silent-disco".to_string(), vec![]);
    assert!(
        n.silent_disco(),
        "control granted the attribute → stop heartbeating peers"
    );

    n.cap_map.remove("silent-disco");
    assert!(
        !n.silent_disco(),
        "control withdrawing the attribute returns the node to the heartbeat cadence"
    );
}

/// Control's `only-tcp-443` attribute is read off the self node's cap map, and — because
/// upstream's `SetOnlyTCP443` is live rather than start-time — withdrawing it reads back as
/// `false` on the very next netmap.
#[test]
fn only_tcp_443_reads_the_only_tcp_443_attribute() {
    let mut n = node("self", Some("ts.net"));
    assert!(
        !n.only_tcp_443(),
        "absent attribute → UDP as before, which is the default"
    );

    // The attribute is the bare key; the presence of the key is the whole signal, and its
    // value (control sends an empty one) is never read.
    n.cap_map.insert("only-tcp-443".to_string(), vec![]);
    assert!(
        n.only_tcp_443(),
        "control granted the attribute → this node emits nothing but TCP/443"
    );

    n.cap_map.remove("only-tcp-443");
    assert!(
        !n.only_tcp_443(),
        "control withdrawing the attribute must restore UDP, with no restart"
    );
}

#[test]
fn peerapi_from_services_extracts_v4_port_and_dns_proxy_flag() {
    use ts_control_serde::{Service, ServiceProto};

    let services = [
        Service {
            proto: ServiceProto::PeerApi4,
            port: 8080,
            description: "peerapi".into(),
        },
        Service {
            proto: ServiceProto::PeerApi6,
            port: 9090,
            description: "peerapi6".into(),
        },
        Service {
            proto: ServiceProto::PeerApiDnsProxy,
            port: 1,
            description: "dns".into(),
        },
    ];
    let (port, dns_proxy) = peerapi_from_services(Some(&services));
    assert_eq!(port, Some(8080), "only the IPv4 peerAPI port is taken");
    assert!(dns_proxy);

    // No services at all.
    assert_eq!(peerapi_from_services(None), (None, false));
}

#[test]
fn exit_node_selector_parses_ip_vs_name() {
    assert_eq!(
        "auto".parse::<ExitNodeSelector>().unwrap(),
        ExitNodeSelector::Auto
    );
    assert_eq!(
        "AUTO".parse::<ExitNodeSelector>().unwrap(),
        ExitNodeSelector::Auto
    );
    assert_eq!(
        "100.64.0.5".parse::<ExitNodeSelector>().unwrap(),
        ExitNodeSelector::Ip("100.64.0.5".parse().unwrap())
    );
    assert_eq!(
        "fd7a::5".parse::<ExitNodeSelector>().unwrap(),
        ExitNodeSelector::Ip("fd7a::5".parse().unwrap())
    );
    assert_eq!(
        "my-exit.ts.net".parse::<ExitNodeSelector>().unwrap(),
        ExitNodeSelector::Name("my-exit.ts.net".into())
    );
}

#[test]
fn c03_h03_unsigned_peer_clamps_ips_dns_and_preserves_wire_caps() {
    let mut wire = wire_peer_advertising("unsigned-42", "192.168.10.0/24", true);
    wire.cap_map.insert(
        "tailscale.com/cap/relay",
        ts_capability::node::Values(vec![]),
    );
    wire.host_info.services = Some(vec![ts_control_serde::Service {
        proto: ts_control_serde::ServiceProto::PeerApiDnsProxy,
        port: 1,
        description: "dns".into(),
    }]);
    let node = Node::from(&wire);
    assert!(node.unsigned_peer_api_only);
    assert!(node.cap_map.is_empty());
    assert!(!node.peerapi_dns_proxy);
    assert!(node.exit_node_dns_resolvers.is_empty());
    let expected_v4: ipnet::IpNet = "100.64.0.9/32".parse().unwrap();
    assert_eq!(
        node.tailnet_address.ipv4.addr(),
        std::net::Ipv4Addr::new(100, 64, 0, 9)
    );
    assert!(node.tailnet_address.ipv6.addr().is_unspecified());
    assert_eq!(node.addresses, vec![expected_v4]);
    assert_eq!(node.accepted_routes, vec![expected_v4]);
    assert_eq!(node.unsigned_wire_caps, vec!["tailscale.com/cap/relay"]);

    // Non-tailnet or non-host self prefixes must fail closed to unspecified + empty routes.
    let mut wire_bad = wire_peer_advertising("unsigned-bad", "192.168.10.0/24", true);
    wire_bad.addresses = vec![
        "192.168.10.1/32".parse().unwrap(),
        "fe80::1/128".parse().unwrap(),
    ];
    let bad_node = Node::from(&wire_bad);
    assert!(bad_node.tailnet_address.ipv4.addr().is_unspecified());
    assert!(bad_node.tailnet_address.ipv6.addr().is_unspecified());
    assert!(bad_node.addresses.is_empty());
    assert!(bad_node.accepted_routes.is_empty());
}

#[test]
fn l03_h09_unspecified_rejected_and_signed_tailnet_address_clamped() {
    let wire_non_host = ts_control_serde::Node {
        addresses: vec![
            "100.64.0.0/10".parse().unwrap(),
            "fd7a:115c:a1e0::/48".parse().unwrap(),
        ],
        ..Default::default()
    };
    let node = Node::from(&wire_non_host);
    assert!(node.tailnet_address.ipv4.addr().is_unspecified());
    assert!(node.tailnet_address.ipv6.addr().is_unspecified());
    assert!(
        !node
            .tailnet_address
            .contains(std::net::Ipv4Addr::UNSPECIFIED.into())
    );
    assert!(
        !node
            .tailnet_address
            .contains(std::net::Ipv6Addr::UNSPECIFIED.into())
    );

    let sel_v4 = ExitNodeSelector::Ip(std::net::Ipv4Addr::UNSPECIFIED.into());
    let sel_v6 = ExitNodeSelector::Ip(std::net::Ipv6Addr::UNSPECIFIED.into());
    assert!(sel_v4.resolve([&node].into_iter()).is_none());
    assert!(sel_v6.resolve([&node].into_iter()).is_none());
}

#[test]
fn post_b654850_signed_node_scans_past_bad_primary_and_filters_non_self_routes() {
    let wire = ts_control_serde::Node {
        addresses: vec![
            "127.0.0.1/32".parse().unwrap(),
            "100.64.0.9/32".parse().unwrap(),
            "10.20.0.0/24".parse().unwrap(),
        ],
        ..Default::default()
    };
    let node = Node::from(&wire);
    assert_eq!(node.tailnet_address.ipv4, "100.64.0.9/32".parse().unwrap());
    let routes: Vec<ipnet::IpNet> = node.routes_to_install(false, None).copied().collect();
    assert!(routes.contains(&"100.64.0.9/32".parse().unwrap()));
    assert!(
        !routes.contains(&"10.20.0.0/24".parse().unwrap()),
        "subnet route inside addresses must not bypass accept_routes == false"
    );

    let mut bad_self = node;
    bad_self.tailnet_address.ipv4 = "127.0.0.1/32".parse().unwrap();
    assert!(bad_self.peerapi_addr().is_none());
    assert!(bad_self.peerapi_doh_addr().is_none());
}

#[test]
fn post_93fc38e_refresh_service_vips_and_reject_port_zero() {
    use ts_control_serde::{Service, ServiceProto};

    let services = [
        Service {
            proto: ServiceProto::PeerApi4,
            port: 0,
            description: "zero".into(),
        },
        Service {
            proto: ServiceProto::PeerApi6,
            port: 0,
            description: "zero6".into(),
        },
        Service {
            proto: ServiceProto::PeerApiDnsProxy,
            port: 1,
            description: "dns".into(),
        },
    ];
    let (port, dns_proxy) = peerapi_from_services(Some(&services));
    assert_eq!(port, None);
    assert!(dns_proxy);

    let mut n = test_node();
    n.tailnet_address.ipv4 = "100.64.0.12/32".parse().unwrap();
    n.peerapi_port = Some(0);
    assert!(n.peerapi_addr().is_none());
    assert!(n.peerapi_doh_addr().is_none());

    n.cap_map.insert(
        ts_control_serde::NODE_ATTR_SERVICE_HOST.to_owned(),
        vec![r#"{"svc:web":["100.64.200.1"]}"#.to_owned()],
    );
    n.refresh_service_vips();
    assert!(
        n.service_vips
            .values()
            .flatten()
            .any(|ip| *ip == "100.64.200.1".parse::<std::net::IpAddr>().unwrap())
    );
}

#[test]
fn post_e7ead44_service_vips_drops_empty_and_resolve_in_tailnet() {
    let mut n = test_node();
    n.cap_map.insert(
        ts_control_serde::NODE_ATTR_SERVICE_HOST.to_owned(),
        vec![r#"{"svc:empty":[],"svc:bad":["127.0.0.1"],"svc:ok":["100.64.200.2"]}"#.to_owned()],
    );
    n.refresh_service_vips();
    assert!(!n.service_vips.contains_key("svc:empty"));
    assert!(!n.service_vips.contains_key("svc:bad"));
    assert_eq!(
        n.service_vips.get("svc:ok").map(Vec::as_slice),
        Some(["100.64.200.2".parse().unwrap()].as_slice())
    );

    let mut same_tn = test_node();
    same_tn.stable_id = StableId("same-exit".to_owned());
    same_tn.hostname = "exit".to_owned();
    same_tn.tailnet = Some("home.ts.net".to_owned());
    same_tn.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
    same_tn.tailnet_address.ipv4 = "100.64.0.50/32".parse().unwrap();

    let mut foreign_tn = test_node();
    foreign_tn.stable_id = StableId("foreign-exit".to_owned());
    foreign_tn.hostname = "exit".to_owned();
    foreign_tn.tailnet = Some("other.ts.net".to_owned());
    foreign_tn.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
    foreign_tn.tailnet_address.ipv4 = "100.64.0.60/32".parse().unwrap();

    let sel = ExitNodeSelector::Name("exit".to_owned());
    let got = sel
        .resolve_in_tailnet([&foreign_tn, &same_tn].into_iter(), Some("home.ts.net"))
        .expect("bare selector must match local tailnet peer");
    assert_eq!(got, same_tn.stable_id);
    assert!(
        sel.resolve_in_tailnet([&foreign_tn].into_iter(), Some("home.ts.net"))
            .is_none(),
        "bare selector must not match a foreign tailnet peer"
    );
}

#[test]
fn post_33064f1_service_vips_name_validation_and_strict_tailnet_scoping() {
    let mut n = test_node();
    n.cap_map.insert(
        ts_control_serde::NODE_ATTR_SERVICE_HOST.to_owned(),
        vec![
            r#"{"":["100.64.200.1"],"not-a-svc":["100.64.200.2"],"svc:good":["100.64.200.3"]}"#
                .to_owned(),
        ],
    );
    n.refresh_service_vips();
    assert!(!n.service_vips.contains_key(""));
    assert!(!n.service_vips.contains_key("not-a-svc"));
    assert_eq!(
        n.service_vips.get("svc:good").map(Vec::as_slice),
        Some(["100.64.200.3".parse().unwrap()].as_slice())
    );

    // Foreign single-label or invalid-domain suffix stays in hostname rather than collapsing to `exit`.
    let raw_foreign: ts_control_serde::Node = serde_json::from_str(
        r#"{
            "ID": 7,
            "StableID": "foreign-raw",
            "Name": "exit.ext_org.ts.net.",
            "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
            "Addresses": ["100.64.0.70/32"],
            "AllowedIPs": ["100.64.0.70/32", "0.0.0.0/0"]
        }"#,
    )
    .unwrap();
    let parsed = Node::from(&raw_foreign);
    assert_eq!(parsed.tailnet, None);
    assert_eq!(parsed.hostname, "exit.ext_org.ts.net");
    assert!(!parsed.in_local_tailnet(Some("home.ts.net")));

    // Bare selector fails closed on `tailnet: None` and prefers exit-advertising peer on tie.
    let mut no_tn = exit_node_with("a-none", "100.64.0.40", "gw", None);
    no_tn.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
    let mut non_exit = exit_node_with("a-plain", "100.64.0.41", "gw", Some("home.ts.net"));
    non_exit.accepted_routes = vec!["100.64.0.41/32".parse().unwrap()];
    let mut real_exit = exit_node_with("z-exit", "100.64.0.42", "gw", Some("home.ts.net"));
    real_exit.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
    let sel = ExitNodeSelector::Name("gw".to_owned());
    assert_eq!(
        sel.resolve_in_tailnet(
            [&no_tn, &non_exit, &real_exit].into_iter(),
            Some("home.ts.net.")
        ),
        Some(StableId("z-exit".to_owned()))
    );
    assert_eq!(
        sel.resolve_in_tailnet([&no_tn].into_iter(), Some("home.ts.net")),
        None
    );
}

#[test]
fn post_7f7a06a_control_chars_whitespace_dot_and_dotted_tailnetless_exit_selector() {
    let raw: ts_control_serde::Node = serde_json::from_str(
        r#"{
            "ID": 8,
            "StableID": "ctrl-dot",
            "Name": "exit.\u0007home.ts.net.",
            "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
            "Addresses": ["100.64.0.80/32"],
            "AllowedIPs": ["100.64.0.80/32", "0.0.0.0/0"]
        }"#,
    )
    .unwrap();
    let parsed = Node::from(&raw);
    assert_eq!(parsed.hostname, "exit");
    assert_eq!(parsed.tailnet.as_deref(), Some("home.ts.net"));
    assert!(parsed.in_local_tailnet(Some("  home.ts.net.  ")));
    assert!(parsed.in_local_tailnet(Some("home.ts.net . ")));

    let mut no_tn_dotted = exit_node_with("no-tn-dot", "100.64.0.81", "gw.home.ts.net", None);
    no_tn_dotted.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
    let sel = ExitNodeSelector::Name("gw.home.ts.net".to_owned());
    assert_eq!(
        sel.resolve_in_tailnet([&no_tn_dotted].into_iter(), Some("home.ts.net")),
        None
    );
}

#[test]
fn owned_from_wire_node_matches_borrowed_and_dedups_small_and_large_route_lists() {
    // 1) Small route list (<= 16 inline dedup fast path), including non-zero host bits in subnets
    //    that truncate to the same network prefix and must deduplicate while preserving first-seen order.
    let small_wire = ts_control_serde::Node {
        id: 10,
        stable_id: ts_control_serde::StableNodeId("small-routes"),
        name: "router.home.ts.net.".into(),
        addresses: vec![
            "100.64.0.10/32".parse().unwrap(),
            "fd7a:115c:a1e0::10/128".parse().unwrap(),
        ],
        allowed_ips: Some(vec![
            "100.64.0.10/32".parse().unwrap(),
            "198.51.100.5/24".parse().unwrap(),
            "198.51.100.0/24".parse().unwrap(),
            "fd7a:115c:a1e0::10/128".parse().unwrap(),
            "203.0.113.1/24".parse().unwrap(),
        ]),
        ..Default::default()
    };
    let from_ref = Node::from(&small_wire);
    let from_owned = Node::from(small_wire);
    assert_eq!(from_owned, from_ref);
    assert_eq!(
        from_owned.accepted_routes,
        vec![
            "100.64.0.10/32".parse().unwrap(),
            "198.51.100.0/24".parse().unwrap(),
            "fd7a:115c:a1e0::10/128".parse().unwrap(),
            "203.0.113.0/24".parse().unwrap(),
        ]
    );

    // 2) Large route list (> 16 HashSet fallback path) with duplicates interspersed.
    let mut allowed = Vec::new();
    for i in 0..24u8 {
        allowed.push(format!("10.20.{i}.7/24").parse().unwrap());
        allowed.push(format!("10.20.{i}.0/24").parse().unwrap());
    }
    let large_wire = ts_control_serde::Node {
        id: 11,
        stable_id: ts_control_serde::StableNodeId("large-routes"),
        name: "hub.home.ts.net.".into(),
        addresses: vec!["100.64.0.11/32".parse().unwrap()],
        allowed_ips: Some(allowed),
        ..Default::default()
    };
    let large_ref = Node::from(&large_wire);
    let large_owned = Node::from(large_wire);
    assert_eq!(large_owned, large_ref);
    assert_eq!(large_owned.accepted_routes.len(), 24);
    assert_eq!(
        large_owned.accepted_routes[0],
        "10.20.0.0/24".parse::<ipnet::IpNet>().unwrap()
    );
    assert_eq!(
        large_owned.accepted_routes[23],
        "10.20.23.0/24".parse::<ipnet::IpNet>().unwrap()
    );

    // 3) Owned PeerChange and UserProfile conversions match reference conversions.
    let patch_wire: ts_control_serde::PeerChange = serde_json::from_str(
        r#"{"NodeID":11,"DERPRegion":901,"Endpoints":["203.0.113.1:41641"],"Online":true}"#,
    )
    .unwrap();
    assert_eq!(PeerChange::from(&patch_wire), PeerChange::from(patch_wire));

    let profile_wire = ts_control_serde::UserProfile {
        id: 77,
        login_name: "ops@example.com".into(),
        display_name: Some("Ops".into()),
        profile_pic_url: None,
        groups: vec!["group:infra".into()],
    };
    assert_eq!(
        UserProfile::from(&profile_wire),
        UserProfile::from(profile_wire)
    );
}
