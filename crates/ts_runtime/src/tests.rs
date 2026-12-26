use super::*;

/// `None` must leave the netstack's own default TCP window in place (the 256 KiB throughput
/// default), and must not silently coerce to some other value.
#[test]
fn netstack_config_none_uses_netstack_default() {
    let default = netstack::netcore::Config::default();
    let built = netstack_config_from(None, None);
    assert_eq!(
        built.tcp_buffer_size, default.tcp_buffer_size,
        "None must inherit the netstack default TCP buffer size"
    );
}

#[test]
fn netstack_config_mtu_defaults_to_overlay_not_generic_1500() {
    // The crux of the fix: with no explicit MTU, the netstack must use the 1280 overlay MTU, NOT
    // smoltcp's generic 1500 default — otherwise it advertises an MSS that overflows the tunnel.
    let built = netstack_config_from(None, None);
    assert_eq!(
        built.mtu,
        usize::from(DEFAULT_OVERLAY_MTU),
        "netstack MTU must default to the 1280 overlay MTU, not the 1500 netstack default"
    );
    assert_ne!(built.mtu, 1500, "must not leave the generic 1500 default");
}

#[test]
fn netstack_config_honors_explicit_mtu_and_rejects_zero() {
    // An explicit (control-supplied) MTU is honored verbatim.
    assert_eq!(netstack_config_from(None, Some(1400)).mtu, 1400);
    // A stray 0 is not a usable MTU; fall back to the overlay default (mirrors the TUN).
    assert_eq!(
        netstack_config_from(None, Some(0)).mtu,
        usize::from(DEFAULT_OVERLAY_MTU)
    );
}

#[test]
fn netstack_config_overlay_mtu_matches_tun_default() {
    // The netstack MTU default and the TUN MTU default must be the same value, or the two
    // netstacks and the TUN would disagree on the segment size budget.
    assert_eq!(
        DEFAULT_OVERLAY_MTU, 1280,
        "overlay MTU must match the TUN device default (tun_config_from_control)"
    );
}

/// `Some(n)` must override the TCP window (the memory-vs-throughput knob exit-node operators
/// reach for), reaching the config that both netstacks are built from.
#[test]
fn netstack_config_some_overrides_buffer() {
    let built = netstack_config_from(Some(64 * 1024), None);
    assert_eq!(
        built.tcp_buffer_size,
        64 * 1024,
        "Some(n) must override the TCP buffer size that both netstacks use"
    );

    // Forwarder raises `None` to 128 KiB, yet strictly honors an explicit `Some(64 * 1024)` cap.
    let fwd_default = forwarder_netstack_config_from(&netstack_config_from(None, None), None);
    assert_eq!(fwd_default.tcp_buffer_size, 128 * 1024);
    assert_eq!(fwd_default.udp_buffer_size, 16_384);

    let fwd_capped = forwarder_netstack_config_from(&built, Some(64 * 1024));
    assert_eq!(
        fwd_capped.tcp_buffer_size,
        64 * 1024,
        "explicit Some(64 KiB) must never be silently overridden to 128 KiB on the forwarder"
    );
}

/// `set_advertise_routes` must feed the wire and the forwarder the IDENTICAL filtered set:
/// IPv4-only (IPv6 dropped under the IPv6-off posture), deduplicated, order preserved.
#[test]
fn filter_advertise_routes_keeps_v4_dedups_drops_v6() {
    let v4a: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
    let v4b: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
    let v6: ipnet::IpNet = "2001:db8::/32".parse().unwrap();

    // Mixed input with a duplicate v4 and a v6 prefix.
    let out = filter_advertise_routes(vec![v4a, v6, v4b, v4a]);

    assert_eq!(
        out,
        vec![v4a, v4b],
        "v6 dropped, duplicate v4 collapsed, first-occurrence order preserved"
    );

    // Split-default /1 and forbidden host-local / infra prefixes are dropped.
    let blocked: Vec<ipnet::IpNet> = [
        "0.0.0.0/1",
        "128.0.0.0/1",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.100.100.200/32",
        "100.64.0.0/10",
        "10.0.0.0/8",
    ]
    .into_iter()
    .map(|s| s.parse().unwrap())
    .collect();
    assert_eq!(
        filter_advertise_routes(blocked),
        vec!["10.0.0.0/8".parse().unwrap()]
    );
}

/// An all-IPv6 request filters to empty (we never advertise a route we won't forward) rather
/// than erroring — clearing the advertised set is a legitimate outcome.
#[test]
fn filter_advertise_routes_all_v6_is_empty() {
    let v6: ipnet::IpNet = "2001:db8::/32".parse().unwrap();
    assert!(filter_advertise_routes(vec![v6]).is_empty());
}

/// `compose_advertised_routes` folds the exit-node default-route pair onto the filtered subnet routes
/// when (and only when) the exit-node flag is set — so `set_advertise_routes` and
/// `set_advertise_exit_node` compose. The two preferences are independent.
#[test]
fn compose_advertised_routes_folds_exit_node() {
    let subnet: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
    let default_v4: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();
    let default_v6: ipnet::IpNet = "::/0".parse().unwrap();

    // Exit node off: just the (filtered) subnet routes.
    assert_eq!(
        compose_advertised_routes(vec![subnet], false),
        vec![subnet],
        "exit-node off ⇒ no default route"
    );
    // Exit node on: subnet routes PLUS the default-route pair.
    assert_eq!(
        compose_advertised_routes(vec![subnet], true),
        vec![subnet, default_v4, default_v6],
        "exit-node on ⇒ 0.0.0.0/0 + ::/0 appended"
    );
    // Exit node on with NO subnet routes: just the default route.
    assert_eq!(
        compose_advertised_routes(vec![], true),
        vec![default_v4, default_v6],
        "exit-node alone advertises only the default-route pair"
    );
    // Idempotent: an explicit 0.0.0.0/0 already in the routes isn't duplicated by the fold.
    assert_eq!(
        compose_advertised_routes(vec![default_v4], true),
        vec![default_v4, default_v6],
        "the exit-node fold dedups against an explicit default route"
    );
}

/// A `HandlerError` from the logout RPC carries the real `LogoutError` and must pass through
/// verbatim. An `Internal(_)` payload (distinct from the `_ => NetworkError` fallback) makes the
/// passthrough observable.
#[test]
fn flatten_logout_send_err_handler_error_passes_through() {
    let inner = ts_control::LogoutError::Internal(ts_control::LogoutInternalErrorKind::Http);
    assert!(matches!(inner, ts_control::LogoutError::Internal(_)));
    let e: actor::SendError<control_runner::Logout, ts_control::LogoutError> =
        actor::SendError::HandlerError(inner.clone());
    assert_eq!(flatten_logout_send_err(e), inner);
}

/// A non-handler send failure (actor stopped) is a delivery problem, not a logout result, and
/// collapses to a transient `NetworkError` (logout is idempotent, so a retry is safe).
#[test]
fn flatten_logout_send_err_actor_stopped_is_network_error() {
    let e: actor::SendError<control_runner::Logout, ts_control::LogoutError> =
        actor::SendError::ActorStopped;
    assert_eq!(
        flatten_logout_send_err(e),
        ts_control::LogoutError::NetworkError
    );
}

#[test]
fn build_whois_for_self_node_matches_single_ip_and_rejects_subnet_or_other_ip() {
    let node = ts_control::Node {
        id: 1,
        stable_id: ts_control::StableNodeId("self-1".to_owned()),
        hostname: "router-a".to_owned(),
        user_id: 7,
        tailnet: Some("tailnet.example.net".to_owned()),
        tags: vec!["tag:home".to_owned()],
        addresses: vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ],
        tailnet_address: ts_control::TailnetAddress {
            ipv4: "100.64.0.1/32".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
        },
        node_key: ts_keys::NodePublicKey::from([9u8; 32]),
        node_key_expiry: None,
        expired: false,
        online: Some(true),
        last_seen: None,
        machine_key: None,
        disco_key: None,
        accepted_routes: vec!["192.168.10.0/24".parse().unwrap()],
        underlay_addresses: Vec::new(),
        derp_region: None,
        cap: Default::default(),
        cap_map: Default::default(),
        peerapi_port: None,
        peerapi_dns_proxy: false,
        is_wireguard_only: false,
        exit_node_dns_resolvers: Vec::new(),
        peer_relay: false,
        ssh_host_keys: Vec::new(),
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
    };
    let prof = ts_control::UserProfile {
        id: 7,
        login_name: "admin@example.com".to_owned(),
        display_name: None,
        groups: vec!["group:ops".to_owned()],
    };

    // Self v4/v6 single IPs resolve.
    let v4_who = build_whois_for_self_node(
        node.clone(),
        Some(prof.clone()),
        &[],
        "100.64.0.1".parse().unwrap(),
    )
    .expect("self IPv4 should resolve");
    assert_eq!(v4_who.node.hostname, "router-a");
    assert_eq!(v4_who.user().as_deref(), Some("admin@example.com"));
    assert_eq!(v4_who.user_groups(), ["group:ops"]);

    assert!(
        build_whois_for_self_node(
            node.clone(),
            Some(prof.clone()),
            &[],
            "fd7a:115c:a1e0::1".parse().unwrap(),
        )
        .is_some()
    );

    // Peer IP and self advertised LAN IP must NOT match self single-IP ownership.
    assert!(
        build_whois_for_self_node(
            node.clone(),
            Some(prof.clone()),
            &[],
            "100.64.0.2".parse().unwrap(),
        )
        .is_none()
    );
    assert!(
        build_whois_for_self_node(
            node.clone(),
            Some(prof),
            &[],
            "192.168.10.1".parse().unwrap()
        )
        .is_none()
    );

    // `[H-04]`: `peer_whois_caps` must evaluate `src = peer_ip -> dst = self_ip` and check
    // `peer_node.has_node_attr`, never granting reverse (`self -> peer`) or `self_node` attrs!
    let mut self_n = node.clone();
    self_n
        .cap_map
        .insert("cap/self-only".to_owned(), Vec::new());
    let mut peer_n = node;
    peer_n.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
    peer_n.addresses = vec!["100.64.0.2/32".parse().unwrap()];
    peer_n
        .cap_map
        .insert("cap/peer-attr".to_owned(), Vec::new());

    let grants = vec![
        ts_packetfilter::serde_state::CapGrant {
            src_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            src_node_caps: vec!["cap/self-only".to_owned()],
            dst_pfxs: vec!["100.64.0.2/32".parse().unwrap()],
            caps: [("example.com/admin".to_owned(), vec!["true".to_owned()])].into(),
        },
        ts_packetfilter::serde_state::CapGrant {
            src_pfxs: Vec::new(),
            src_node_caps: vec!["cap/peer-attr".to_owned()],
            dst_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            caps: [("example.com/viewer".to_owned(), vec!["1".to_owned()])].into(),
        },
    ];
    let got = peer_whois_caps(&grants, &peer_n, "100.64.0.2".parse().unwrap(), &self_n);
    assert!(!got.contains_key("example.com/admin"));
    assert_eq!(got.get("example.com/viewer"), Some(&vec!["1".to_owned()]));
}
