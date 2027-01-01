use super::*;

#[test]
fn find_header_end_locates_terminator() {
    assert_eq!(find_header_end(b"GET / HTTP/1.1\r\n\r\n"), Some(18));
    assert_eq!(
        find_header_end(b"GET / HTTP/1.1\r\nX: 1\r\n\r\nBODY"),
        Some(24)
    );
    assert_eq!(find_header_end(b"GET / HTTP/1.1\r\n"), None);
}

#[test]
fn parse_get_decodes_base64url_dns_param() {
    // base64url of a 4-byte placeholder query.
    let raw = [0xab, 0xcd, 0x01, 0x00];
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    match parse_get(Some(&format!("dns={encoded}"))) {
        DohRequest::Query(b) => assert_eq!(b, raw),
        _ => panic!("expected Query"),
    }
}

#[test]
fn parse_get_rejects_missing_or_bad_param() {
    assert!(matches!(parse_get(None), DohRequest::BadRequest));
    assert!(matches!(parse_get(Some("foo=bar")), DohRequest::BadRequest));
    assert!(matches!(
        parse_get(Some("dns=!!!notbase64!!!")),
        DohRequest::BadRequest
    ));
}

#[test]
fn parse_response_head_returns_content_length_on_200() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 42\r\nConnection: close\r\n\r\n";
    assert_eq!(parse_response_head(head).unwrap(), 42);
}

#[test]
fn parse_response_head_rejects_non_200() {
    let head = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    assert!(parse_response_head(head).is_err());
}

#[test]
fn parse_response_head_rejects_missing_length() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n";
    assert!(parse_response_head(head).is_err());
}

#[test]
fn parse_response_head_rejects_oversized_body() {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        MAX_CLIENT_RESPONSE + 1
    );
    assert!(parse_response_head(head.as_bytes()).is_err());
}

/// A DNS message is at most 65,535 bytes, because that is all a DNS-over-TCP length prefix can
/// frame. A 65,536-byte delegated body is therefore not a DNS message at all: accept it and
/// `dns_over_tcp::serve_conn` cannot put a `u16` prefix on it and drops the client's connection
/// instead of answering. Reject it here, where the failure is a `fallback` the client still
/// gets.
#[test]
fn parse_response_head_rejects_body_too_large_to_frame_over_tcp() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n";
    assert!(
        parse_response_head(head).is_err(),
        "a 65,536-byte body exceeds the DNS-over-TCP framing limit"
    );

    // ...and one byte less is the largest DNS message there is: still accepted, and it frames.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 65535\r\n\r\n";
    let len = parse_response_head(head).expect("65,535 bytes is a legal DNS message");
    assert_eq!(len, 65_535);
    assert!(
        u16::try_from(len).is_ok(),
        "every accepted body must fit a two-byte length prefix"
    );
}

#[test]
fn encode_formerr_sets_response_and_rcode() {
    let msg = encode_formerr(0x1234);
    assert_eq!(&msg[0..2], &[0x12, 0x34]);
    assert_eq!(msg[2] & 0x80, 0x80, "QR response bit set");
    assert_eq!(msg[3] & 0x0F, 0x01, "FORMERR rcode");
}

/// A peer [`Node`][ts_control::Node] named `<hostname>.user.ts.net` at the given tailnet
/// prefixes, for the peer db the view resolves sources and names against.
fn peer_node(hostname: &str, v4: &str, v6: &str) -> ts_control::Node {
    use ts_control::{Node, NodeCapMap, StableNodeId, TailnetAddress};
    Node {
        id: 1,
        stable_id: StableNodeId("n1".to_string()),
        hostname: hostname.to_string(),
        user_id: 0,
        tailnet: Some("user.ts.net".to_string()),
        tags: vec![],
        addresses: vec![v4.parse().unwrap(), v6.parse().unwrap()],
        tailnet_address: TailnetAddress {
            ipv4: v4.parse().unwrap(),
            ipv6: v6.parse().unwrap(),
        },
        node_key: {
            let mut sk = [0u8; 32];
            for (i, b) in hostname.bytes().chain(v4.bytes()).enumerate() {
                sk[1 + (i % 30)] ^= b.wrapping_add(i as u8);
            }
            sk[31] = 0x42;
            ts_keys::NodePrivateKey::from(sk).public_key()
        },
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
        service_vips: Default::default(),
        unsigned_peer_api_only: false,
        unsigned_wire_caps: vec![],
    }
}

use ts_control::DnsConfig;

/// Build a raw DNS query buffer for `labels` (`qtype` / IN).
fn query_with_type(id: u16, labels: &[&str], qtype: u16) -> Vec<u8> {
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
    buf.push(0); // root
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    buf
}

/// Build a raw DNS query buffer for `labels` (A/IN).
fn query_for(id: u16, labels: &[&str]) -> Vec<u8> {
    query_with_type(id, labels, 1)
}

fn rcode(resp: &[u8]) -> u8 {
    resp[3] & 0x0F
}

/// A view with MagicDNS on, one upstream resolver, and the given filtered set.
fn view(filtered: &[&str]) -> DnsView {
    DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_string()],
            fallback_resolvers: vec![ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                use_with_exit_node: false,
            }],
            exit_node_filtered_set: filtered.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        },
        // The accept-dns gate defaults to `false` (Default); set it true so these DoH tests
        // exercise the serving/forwarding path, not the gated-off REFUSED path.
        accept_dns: true,
        ..Default::default()
    }
}

#[test]
fn filtered_name_is_refused() {
    let v = view(&["blocked.example.com"]);
    let q = query_for(0x1, &["blocked", "example", "com"]);
    match server_decide(&v, &q, true, None) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "REFUSED"),
        other => panic!("filtered name must not forward, got {other:?}"),
    }
}

#[test]
fn recursive_query_refused_when_egress_disabled() {
    // A public name that would otherwise forward must be REFUSED when this node hasn't opted
    // into exit egress — fail-closed, no leak of the real host IP.
    let v = view(&[]);
    let q = query_for(0x2, &["example", "com"]);
    match server_decide(&v, &q, false, None) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "REFUSED"),
        other => panic!("must not forward when egress disabled, got {other:?}"),
    }
}

#[test]
fn recursive_query_forwards_when_egress_enabled() {
    let v = view(&[]);
    let q = query_for(0x3, &["example", "com"]);
    match server_decide(&v, &q, true, None) {
        ServerDecision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("9.9.9.9:53".parse().unwrap())]
            );
        }
        other => panic!("expected forward when egress enabled, got {other:?}"),
    }
}

#[test]
fn authoritative_answer_is_not_gated() {
    // A tailnet name under a search domain is authoritative (NXDOMAIN here since no peer), and
    // is answered regardless of the egress gate — it never forwards.
    let v = view(&[]);
    let q = query_for(0x4, &["host", "user", "ts", "net"]);
    match server_decide(&v, &q, false, None) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 3, "NXDOMAIN, not REFUSED"),
        other => panic!("tailnet name must not forward, got {other:?}"),
    }
}

/// With a host resolver, every name the server would forward goes to it, as in Go's
/// `HandlePeerDNSQuery`: a split-DNS name (its resolver is an address on the tailnet's side, not
/// the exit host's LAN), a public name, and a name the tailnet has no resolver for. Tailnet names
/// stay authoritative, and with egress off nothing is forwarded.
#[test]
fn a_host_resolver_takes_every_forwarded_name() {
    let host: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let mut split = view(&[]);
    split.cfg.routes.insert(
        "corp.example".to_string(),
        vec![ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("10.0.0.53:53".parse().unwrap()),
            use_with_exit_node: false,
        }],
    );
    let mut bare = view(&[]);
    bare.cfg.fallback_resolvers.clear();

    for (what, v, labels) in [
        ("split-DNS name", &split, &["db", "corp", "example"][..]),
        ("public name", &split, &["example", "com"][..]),
        (
            "name with no tailnet resolver",
            &bare,
            &["example", "com"][..],
        ),
    ] {
        let q = query_for(0x7, labels);
        match server_decide(v, &q, true, Some(host)) {
            ServerDecision::ForwardHost { upstream, .. } => {
                assert_eq!(upstream, host, "{what}");
            }
            ServerDecision::Forward { .. } => {
                panic!("{what}: expected ForwardHost when host_resolver is set")
            }
            ServerDecision::Reply(resp) => {
                panic!(
                    "{what}: answered rcode {} instead of forwarded",
                    rcode(&resp)
                )
            }
        }
        assert!(
            matches!(
                server_decide(v, &q, false, Some(host)),
                ServerDecision::Reply(_)
            ),
            "{what}: forwarded with exit egress off"
        );
    }

    let q = query_for(0x8, &["host", "user", "ts", "net"]);
    match server_decide(&split, &q, true, Some(host)) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 3, "tailnet name: NXDOMAIN"),
        other => panic!("tailnet name must not forward, got {other:?}"),
    }

    // [H-12] Even when control sets `magic_dns: false`, an exit node with `forward_exit_egress`
    // must still forward routed peer DoH queries to its host resolver (and REFUSE when egress off).
    let mut magic_off = DnsView::default();
    magic_off.cfg.magic_dns = false;
    let q_pub = query_for(0x9, &["example", "com"]);
    match server_decide(&magic_off, &q_pub, true, Some(host)) {
        ServerDecision::ForwardHost { upstream, .. } => assert_eq!(upstream, host),
        other => panic!("exit DoH server must forward even with magic_dns=false, got {other:?}"),
    }
    match server_decide(&magic_off, &q_pub, false, Some(host)) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "REFUSED when egress off"),
        other => panic!("must refuse when egress off, got {other:?}"),
    }
}

/// The host resolver's reply to `query`: the query with QR set, and TC when `truncated`.
fn host_answer(query: &[u8], truncated: bool) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] |= 0x80;
    if truncated {
        resp[2] |= 0x02;
    }
    resp
}

/// A view whose only tailnet resolver is a loopback port nothing answers on, so a query that
/// went there instead of to the host resolver comes back SERVFAIL rather than leaving the box.
fn view_with_dead_tailnet_resolver() -> DnsView {
    let mut v = view(&[]);
    v.cfg.fallback_resolvers = vec![ts_control::DnsResolver {
        transport: ts_control::ResolverTransport::Udp("127.0.0.1:9".parse().unwrap()),
        use_with_exit_node: false,
    }];
    v
}

/// Run the production `resolve` with `host` as the host resolver. The netstack channel comes
/// from a piped netstack that is never run: the host path never touches it.
async fn resolve_on_host(query: &[u8], host: SocketAddr) -> Vec<u8> {
    use netstack::HasChannel;

    let (netstack, _pipe) = netstack::piped(netstack::netcore::Config::default());
    let view = view_with_dead_tailnet_resolver();
    resolve(
        &view,
        query,
        &crate::forwarder_actor::OverlayChannel::Ready(netstack.command_channel()),
        true,
        Some(host),
        None,
    )
    .await
}

/// The host resolver's UDP answer is what the asking peer gets.
#[tokio::test]
async fn a_host_resolver_answers_over_udp() {
    let resolver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host = resolver.local_addr().unwrap();
    let served = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, from) = resolver.recv_from(&mut buf).await.unwrap();
        let resp = host_answer(&buf[..n], false);
        resolver.send_to(&resp, from).await.unwrap();
        resp
    });

    let got = resolve_on_host(&query_for(0x51, &["example", "com"]), host).await;
    let sent = timeout(Duration::from_secs(1), served)
        .await
        .expect("the host resolver was never asked")
        .unwrap();
    assert_eq!(got, sent);
}

/// A truncated UDP answer from the host resolver is asked again over TCP, and the full TCP
/// answer is what the asking peer gets.
#[tokio::test]
async fn a_truncated_host_answer_is_retried_over_tcp() {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(host).await.unwrap();
    let served = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        udp.send_to(&host_answer(&buf[..n], true), from)
            .await
            .unwrap();

        let (mut conn, _) = tcp.accept().await.unwrap();
        let mut len = [0u8; 2];
        conn.read_exact(&mut len).await.unwrap();
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        conn.read_exact(&mut query).await.unwrap();
        let full = host_answer(&query, false);
        let len = u16::try_from(full.len()).unwrap();
        conn.write_all(&len.to_be_bytes()).await.unwrap();
        conn.write_all(&full).await.unwrap();
        full
    });

    let got = resolve_on_host(&query_for(0x52, &["example", "com"]), host).await;
    let full = timeout(Duration::from_secs(1), served)
        .await
        .expect("the host resolver was not asked over UDP then TCP")
        .unwrap();
    assert_eq!(got, full);
    assert_eq!(got[2] & 0x02, 0, "the TCP answer, not the truncated one");
}

#[test]
fn peer_names_subdomains_extra_records_and_cgnat_ptrs_do_not_bleed_across_exit_doh() {
    // An exit node's `/dns-query` must never disclose its own PeerDb, `dns-subdomain-resolve`
    // subtrees, ExtraRecords, or CGNAT PTR hostnames across ACL boundaries, while keeping
    // tailnet-suffix, CGNAT, and `ip6.arpa` NXDOMAIN anti-leak guards intact. Local `decide`
    // on the same view continues serving all four authoritatively.
    use std::sync::Arc;

    use crate::peer_tracker::PeerDb;

    const QTYPE_A: u16 = 1;
    const QTYPE_PTR: u16 = 12;
    const QTYPE_AAAA: u16 = 28;

    let mut node = peer_node("host", "100.64.0.1/32", "fd7a:115c:a1e0::1/128");
    node.cap_map
        .insert("dns-subdomain-resolve".to_string(), vec![]);

    let mut db = PeerDb::default();
    db.upsert(&node);
    let mut v = view(&[]);
    v.enable_ipv6 = true;
    v.peers = Some(Arc::new(db));
    v.cfg.extra_records.push(ts_control::ExtraRecord {
        name: "internal.corp.example".to_string(),
        addr: "10.20.30.40".parse().unwrap(),
    });

    for (what, q) in [
        (
            "peer A",
            query_with_type(0x9, &["host", "user", "ts", "net"], QTYPE_A),
        ),
        (
            "peer AAAA",
            query_with_type(0xA, &["host", "user", "ts", "net"], QTYPE_AAAA),
        ),
        (
            "subdomain A",
            query_with_type(0xB, &["my", "host", "user", "ts", "net"], QTYPE_A),
        ),
        (
            "CGNAT PTR",
            query_with_type(0xC, &["1", "0", "64", "100", "in-addr", "arpa"], QTYPE_PTR),
        ),
    ] {
        match server_decide(&v, &q, true, None) {
            ServerDecision::Reply(resp) => {
                assert_eq!(rcode(&resp), 3, "{what}: exit DoH must answer NXDOMAIN");
                assert_eq!(
                    u16::from_be_bytes([resp[6], resp[7]]),
                    0,
                    "{what}: exit DoH must carry 0 answers"
                );
            }
            other => {
                panic!("{what}: must stay fail-closed NXDOMAIN and never forward, got {other:?}")
            }
        }
    }

    let q_extra = query_for(0xD, &["internal", "corp", "example"]);
    match server_decide(&v, &q_extra, true, None) {
        ServerDecision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("9.9.9.9:53".parse().unwrap())]
            );
        }
        other => panic!(
            "ExtraRecord name must forward upstream rather than leak local record, got {other:?}"
        ),
    }
    match server_decide(&v, &q_extra, false, None) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "egress off -> REFUSED"),
        other => panic!("must not forward when egress disabled, got {other:?}"),
    }

    // Local MagicDNS resolver on the exact same view keeps answering all four locally.
    for (what, q, want_last_4) in [
        (
            "local peer A",
            query_with_type(0x10, &["host", "user", "ts", "net"], QTYPE_A),
            Some([100u8, 64, 0, 1]),
        ),
        (
            "local subdomain A",
            query_with_type(0x11, &["my", "host", "user", "ts", "net"], QTYPE_A),
            Some([100u8, 64, 0, 1]),
        ),
        (
            "local ExtraRecord A",
            query_with_type(0x12, &["internal", "corp", "example"], QTYPE_A),
            Some([10u8, 20, 30, 40]),
        ),
        (
            "local CGNAT PTR",
            query_with_type(0x13, &["1", "0", "64", "100", "in-addr", "arpa"], QTYPE_PTR),
            None,
        ),
    ] {
        match crate::magic_dns::decide(&v, &q).expect("local decide answers") {
            Decision::Reply(resp) => {
                assert_eq!(rcode(&resp), 0, "{what}: local NoError");
                assert_eq!(
                    u16::from_be_bytes([resp[6], resp[7]]),
                    1,
                    "{what}: 1 answer"
                );
                if let Some(ip4) = want_last_4 {
                    assert_eq!(&resp[resp.len() - 4..], &ip4, "{what}: IPv4 answer");
                }
            }
            Decision::Forward { .. } => panic!("{what}: local decide should answer locally"),
        }
    }
}

/// The DoH *server* never marks a peer's answer truncated for size. Upstream's
/// `HandlePeerDNSQuery` forwards with family `"tcp"` and the guard at the top of
/// `checkResponseSizeAndSetTC` drops the check entirely; the peer that asked us runs the same
/// check itself, against its own client's transport, before relaying our answer onward. Setting
/// `TC` here would tell that peer's client to retry over a transport it never needed.
#[test]
fn a_peers_doh_answer_is_never_marked_truncated_for_size() {
    let query = query_for(0x5, &["example", "com"]);
    let mut answer = query.clone();
    answer[2] |= 0x80; // QR=1
    answer.resize(900, 0xAB); // over the 512 bytes a query with no OPT record advertises

    let out = check_response_size_and_set_tc(&query, answer.clone(), PEER_CLIENT_TRANSPORT);
    assert_eq!(
        out, answer,
        "the DoH server relays the peer's answer byte-for-byte"
    );
    assert_eq!(
        out[2] & 0x02,
        0,
        "TC is the requesting peer's call to make, not ours"
    );
}

#[test]
fn unparseable_body_is_formerr() {
    match server_decide(&view(&[]), &[0xAB, 0xCD, 0xFF], true, None) {
        ServerDecision::Reply(resp) => {
            assert_eq!(&resp[0..2], &[0xAB, 0xCD]);
            assert_eq!(rcode(&resp), 1, "FORMERR");
        }
        other => panic!("garbage must not forward, got {other:?}"),
    }
}

#[test]
fn server_decide_serves_routed_peer_when_exit_node_accept_dns_is_false() {
    use crate::peer_tracker::PeerDb;
    use std::sync::Arc;

    // 1. Netstack exit node (`accept_dns: false`, `serve_tailnet_when_unaccepted: false`)
    let node = peer_node("peer-a", "100.64.0.2/32", "fd7a:115c:a1e0::2/128");
    let mut db = PeerDb::default();
    db.upsert(&node);

    let mut netstack_view = view(&["blocked.example.com"]);
    netstack_view.accept_dns = false;
    netstack_view.serve_tailnet_when_unaccepted = false;
    netstack_view.peers = Some(Arc::new(db.clone()));

    let q_pub = query_for(0x31, &["upstream", "example"]);
    match server_decide(&netstack_view, &q_pub, true, None) {
        ServerDecision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("9.9.9.9:53".parse().unwrap())]
            );
        }
        other => panic!("expected forward with egress enabled, got {other:?}"),
    }
    match server_decide(&netstack_view, &q_pub, false, None) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "egress off -> REFUSED"),
        other => panic!("must not forward when egress disabled, got {other:?}"),
    }

    let q_filtered = query_for(0x32, &["blocked", "example", "com"]);
    match server_decide(&netstack_view, &q_filtered, true, None) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "filtered -> REFUSED"),
        other => panic!("filtered name must not forward, got {other:?}"),
    }

    let q_tailnet = query_for(0x33, &["peer-a", "user", "ts", "net"]);
    match server_decide(&netstack_view, &q_tailnet, true, None) {
        ServerDecision::Reply(resp) => {
            assert_eq!(
                rcode(&resp),
                3,
                "tailnet A -> NXDOMAIN (no peer bleed or forward)"
            );
            assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        }
        other => panic!("tailnet name must not forward, got {other:?}"),
    }

    const QTYPE_PTR: u16 = 12;
    let q_known_peer_ptr =
        query_with_type(0x36, &["2", "0", "64", "100", "in-addr", "arpa"], QTYPE_PTR);
    match server_decide(&netstack_view, &q_known_peer_ptr, true, None) {
        ServerDecision::Reply(resp) => {
            assert_eq!(rcode(&resp), 3, "known peer CGNAT PTR -> NXDOMAIN");
        }
        other => panic!("known peer CGNAT PTR must not forward, got {other:?}"),
    }

    let q_cgnat = query_with_type(
        0x34,
        &["99", "0", "64", "100", "in-addr", "arpa"],
        QTYPE_PTR,
    );
    match server_decide(&netstack_view, &q_cgnat, true, None) {
        ServerDecision::Reply(resp) => {
            assert_eq!(rcode(&resp), 3, "unknown CGNAT PTR -> NXDOMAIN")
        }
        other => panic!("CGNAT PTR must not forward, got {other:?}"),
    }

    let mut ip6_labels = vec!["1"; 32];
    ip6_labels.extend(["ip6", "arpa"]);
    let q_ip6 = query_with_type(0x35, &ip6_labels, QTYPE_PTR);
    match server_decide(&netstack_view, &q_ip6, true, None) {
        ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 3, "ip6.arpa PTR -> NXDOMAIN"),
        other => panic!("ip6.arpa PTR must not forward, got {other:?}"),
    }

    // 2. TUN exit node (`accept_dns: false`, `serve_tailnet_when_unaccepted: true`, empty fallback_resolvers, host_resolver set)
    let host: SocketAddr = "10.99.0.10:53".parse().unwrap();
    let mut tun_view = view(&[]);
    tun_view.accept_dns = false;
    tun_view.serve_tailnet_when_unaccepted = true;
    tun_view.cfg.fallback_resolvers.clear();
    tun_view.peers = Some(Arc::new(db));

    match server_decide(&tun_view, &q_pub, true, Some(host)) {
        ServerDecision::ForwardHost { upstream, .. } => assert_eq!(upstream, host),
        other => panic!("TUN exit DoH should forward to host_resolver, got {other:?}"),
    }
    #[cfg(feature = "tun")]
    match crate::magic_dns::decide_for_tun(&tun_view, &q_pub).expect("decides locally") {
        Decision::Reply(resp) => {
            assert_eq!(rcode(&resp), 5, "local TUN lookup must stay REFUSED")
        }
        Decision::Forward { .. } => {
            panic!("local TUN lookup with accept_dns=false must not forward")
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The source gate (Go `isPeerAPIDNSAllowed`).
//
// Both directions are tested on purpose: a gate that never refuses and a gate that always
// refuses look identical from one side. Every refusal below is asserted with
// `forward_exit_egress = true` and against a query the server *would* have resolved, so what is
// being measured is the gate and not the egress opt-in.

/// A ruleset granting `src_pfx` TCP access to `dst_pfx` on `ports`, as control compiles one.
fn tcp_rule(
    src_pfx: &str,
    dst_pfx: &str,
    ports: std::ops::RangeInclusive<u16>,
) -> ts_packetfilter::Rule {
    ts_packetfilter::Rule {
        src: ts_packetfilter::SrcMatch {
            pfxs: vec![src_pfx.parse().unwrap()],
            caps: vec![],
        },
        protos: vec![ts_packetfilter::IpProto::TCP],
        dst: vec![ts_packetfilter::DstMatch {
            ports,
            ips: vec![dst_pfx.parse().unwrap()],
        }],
    }
}

/// A live filter carrying `rules`, in the shape the packet-filter updater publishes.
fn filter_of(rules: Vec<ts_packetfilter::Rule>) -> Arc<dyn ts_packetfilter::Filter + Send + Sync> {
    let mut f = ts_packetfilter::HashbrownFilter::new();
    f.insert("acl".to_string(), rules);
    Arc::new(f)
}

/// A view holding one peer at `100.64.0.1`/`fd7a::1` plus one upstream resolver, so a public
/// name is a genuine `Forward` and a refusal can only have come from the gate.
fn view_with_peer() -> DnsView {
    let mut db = crate::peer_tracker::PeerDb::default();
    db.upsert(&peer_node("host", "100.64.0.1/32", "fd7a:115c:a1e0::1/128"));
    let mut v = view(&[]);
    v.peers = Some(Arc::new(db));
    v
}

/// What this server does with one `/dns-query` POST. Mirrors `handle_conn`'s sequence at the
/// seams the types allow — the netstack `TcpStream` cannot be constructed in a unit test (the
/// same limitation `crate::peerapi`'s tests record) — by calling the two production functions
/// `handle_conn` calls, in its order: gate first, resolve only if the gate allowed.
enum Served {
    /// The gate refused: `403`, and `server_decide` was never reached.
    Forbidden,
    /// The gate allowed, and this is what the server decided about the name.
    Dns(ServerDecision),
}

fn doh_request_path(
    view: &DnsView,
    filter: Option<&(dyn ts_packetfilter::Filter + Send + Sync)>,
    src: std::net::IpAddr,
    query: &[u8],
    forward_exit_egress: bool,
) -> Served {
    if !dns_source_allowed(view, filter, src) {
        return Served::Forbidden;
    }
    Served::Dns(server_decide(view, query, forward_exit_egress, None))
}

#[test]
fn probe_destination_is_off_tailnet_per_family() {
    // Public global-unicast probe per family (`1.0.0.1` for v4 so `ExitNodeLanFilter`'s
    // `0.0.0.0/8` block does not deny valid exit-node DoH clients, `2000::` for v6).
    assert_eq!(
        internet_probe_dst("100.64.0.1".parse().unwrap()),
        "1.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(
        internet_probe_dst("fd7a::1".parse().unwrap()),
        "2000::".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
fn a_peer_the_acl_grants_internet_is_answered() {
    // Control grants this peer the internet through us on port 53 — Go's
    // `CheckTCP(peer, 0.0.0.0, 53) == Accept`. The query is resolved as before.
    let v = view_with_peer();
    let filter = filter_of(vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 53..=53)]);
    let src: std::net::IpAddr = "100.64.0.1".parse().unwrap();

    assert!(dns_source_allowed(&v, Some(&*filter), src));

    let q = query_for(0x10, &["example", "com"]);
    match doh_request_path(&v, Some(&*filter), src, &q, true) {
        Served::Dns(ServerDecision::Forward { .. }) => {}
        Served::Dns(other) => panic!("expected Forward, got {other:?}"),
        Served::Forbidden => panic!("an ACL-granted peer must still get its answer"),
    }
}

#[test]
fn a_peer_the_acl_denies_gets_403_and_no_resolution() {
    // The common tailnet policy: this peer may reach every port of every tailnet node — which
    // is how it reached the peerAPI port at all — but control grants it no internet access
    // through us. Go refuses its DNS with `403`, and so do we.
    let v = view_with_peer();
    let filter = filter_of(vec![tcp_rule(
        "100.64.0.1/32",
        "100.64.0.0/10",
        0..=u16::MAX,
    )]);
    let src: std::net::IpAddr = "100.64.0.1".parse().unwrap();

    assert!(!dns_source_allowed(&v, Some(&*filter), src));

    // Exit egress is ON, so the refusal below is the source gate's and not the egress opt-in's:
    // ungated, this exact query forwards.
    let q = query_for(0x11, &["example", "com"]);
    assert!(
        matches!(
            server_decide(&v, &q, true, None),
            ServerDecision::Forward { .. }
        ),
        "the name itself is one this node would have resolved"
    );
    assert!(matches!(
        doh_request_path(&v, Some(&*filter), src, &q, true),
        Served::Forbidden
    ));

    // And the authoritative half is refused too: the gate is about which peer asked, not which
    // name it asked for, so this peer does not get MagicDNS answers for our tailnet either.
    let tailnet_q = query_for(0x12, &["host", "user", "ts", "net"]);
    assert!(matches!(
        doh_request_path(&v, Some(&*filter), src, &tailnet_q, true),
        Served::Forbidden
    ));
}

#[test]
fn a_source_that_is_no_known_peer_is_refused() {
    // Go's peerAPI resolves the connection's source to a peer before any handler runs and drops
    // the connection when it cannot. An allow-everything ACL does not rescue an unknown source.
    let v = view_with_peer();
    let filter = filter_of(vec![tcp_rule("0.0.0.0/0", "0.0.0.0/0", 0..=u16::MAX)]);

    assert!(!dns_source_allowed(
        &v,
        Some(&*filter),
        "198.51.100.7".parse().unwrap()
    ));
}

#[test]
fn no_compiled_filter_yet_refuses() {
    // Go: `f := b.filterAtomic.Load(); if f == nil { return false }`. Before the first netmap
    // there is nothing to check the peer against, so it is a refusal — never an allow.
    let v = view_with_peer();
    assert!(!dns_source_allowed(&v, None, "100.64.0.1".parse().unwrap()));
}

#[test]
fn an_ipv6_peer_is_checked_against_the_global_unicast_probe() {
    // Same two directions for the v6 arm, where Go probes `2000::` instead of `0.0.0.0`: a rule
    // covering global unicast admits, a tailnet-only rule does not.
    let v = view_with_peer();
    let src: std::net::IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();

    let internet = filter_of(vec![tcp_rule("fd7a:115c:a1e0::1/128", "2000::/3", 53..=53)]);
    assert!(dns_source_allowed(&v, Some(&*internet), src));

    let tailnet_only = filter_of(vec![tcp_rule(
        "fd7a:115c:a1e0::1/128",
        "fd7a:115c:a1e0::/48",
        0..=u16::MAX,
    )]);
    assert!(!dns_source_allowed(&v, Some(&*tailnet_only), src));
}

#[test]
fn a_rule_on_another_port_does_not_open_dns() {
    // The gate asks about port 53 specifically (Go's `CheckTCP(..., 53)`): a peer granted the
    // internet on 443 alone is not granted this node's resolver.
    let v = view_with_peer();
    let filter = filter_of(vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 443..=443)]);

    assert!(!dns_source_allowed(
        &v,
        Some(&*filter),
        "100.64.0.1".parse().unwrap()
    ));
}

// ---------------------------------------------------------------------------------------------
// How the filter gets here.
//
// The gate above is only as good as its input: it refuses when it has no filter, so a filter
// that goes missing on the way is not a silent no-op, it is this node refusing peers control's
// ACL admits, until control happens to send another one. These exercise the delivery path from
// the production `PacketfilterUpdater` to the value `handle_conn` passes to `dns_source_allowed`.

use crate::actor::{Actor, ActorRef, Context, Message, Spawn, mailbox};

/// A minimal `ForwarderConfig` for standing up an `Env` (mirrors the sibling actor tests;
/// nothing here reads the forwarding fields).
fn forwarder_cfg() -> crate::env::ForwarderConfig {
    crate::env::ForwarderConfig {
        accept_routes: false,
        snat_subnet_routes: true,
        accept_dns: true,
        exit_node: None,
        forward_routes: vec![],
        forward_tcp_ports: vec![],
        forward_udp_ports: vec![],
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
    }
}

/// A netmap update carrying `rules` as control's packet filter, and nothing else.
fn netmap_with(rules: Vec<ts_packetfilter::Rule>) -> Arc<ts_control::StateUpdate> {
    Arc::new(ts_control::StateUpdate {
        session_handle: None,
        seq: 0,
        keep_alive: false,
        new_map_session: false,
        derp: None,
        node: None,
        peer_update: None,
        peer_patches: Vec::new(),
        user_profiles: Vec::new(),
        ping: None,
        packetfilter: Some((Some(rules), Default::default())),
        cap_grants: None,
        pop_browser_url: None,
        dial_plan: None,
        dns_config: None,
        online_change: Default::default(),
        peer_seen_change: Default::default(),
        control_time: None,
        health: None,
        display_messages: Default::default(),
        packetfilter_overflow: false,
        cap_grants_overflow: false,
        ..Default::default()
    })
}

/// Stand up the production packet-filter updater over a fresh `Env`, returning it with the live
/// filter cell the peerAPI DoH gate reads.
fn updater_with_cell() -> (
    ActorRef<crate::packetfilter::PacketfilterUpdater>,
    crate::packetfilter::LiveFilterRx,
    watch::Sender<Option<crate::packetfilter::PacketFilterState>>,
    crate::env::Env,
) {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    // The shutdown sender is dropped here on purpose: nothing in these tests reads it, and the
    // `Env` only ever borrows the receiver.
    let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
    let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
    let (filter_tx, filter_rx) = watch::channel(None);
    let updater = crate::packetfilter::PacketfilterUpdater::spawn((
        env.clone(),
        cap_grants_tx,
        filter_tx.clone(),
        watch::channel(false).0,
    ));
    (updater, filter_rx, filter_tx, env)
}

/// Run the gate against whatever the cell currently holds, exactly as `handle_conn` does
/// (`filter_rx.borrow().clone()`, then `dns_source_allowed`).
fn gate_says_yes(view: &DnsView, filter_rx: &crate::packetfilter::LiveFilterRx, src: &str) -> bool {
    let filter = filter_rx.borrow().clone();
    dns_source_allowed(view, filter.as_ref().map(|f| &*f.0), src.parse().unwrap())
}

/// A filter compiled before the gate existed still reaches it. The peerAPI server task is
/// spawned by `MagicDnsActor::on_start`, which runs on its own task and can therefore attach at
/// any point relative to the first netmap; a cell written by the updater is readable whenever
/// the reader shows up, so "the gate started late" cannot turn into "the gate refuses
/// everyone".
#[tokio::test]
async fn a_gate_that_attaches_after_the_first_netmap_still_reads_the_filter() {
    let (updater, filter_rx, filter_tx, _env) = updater_with_cell();
    let v = view_with_peer();

    // Before any netmap: no filter, so the gate refuses (Go's `f == nil`).
    assert!(
        !gate_says_yes(&v, &filter_rx, "100.64.0.1"),
        "no compiled filter yet must refuse"
    );

    // Control grants this peer the internet through us on 53.
    updater
        .tell(netmap_with(vec![tcp_rule(
            "100.64.0.1/32",
            "0.0.0.0/0",
            53..=53,
        )]))
        .await
        .expect("netmap delivered to the packet-filter updater");
    wait_for_filter(&filter_rx).await;

    // The production shape first: `Runtime::spawn` builds the receiver *before* the updater
    // spawns and hands that one to `MagicDnsActor`, so this is the receiver the gate really
    // reads.
    assert!(
        gate_says_yes(&v, &filter_rx, "100.64.0.1"),
        "the receiver held since before the updater spawned must see the compiled filter"
    );

    // And a receiver created *now* — a peerAPI server task that started after that netmap —
    // reads the filter that was compiled before it existed.
    let late_rx = filter_tx.subscribe();
    assert!(
        gate_says_yes(&v, &late_rx, "100.64.0.1"),
        "a gate attaching after the compile must still see the filter"
    );
}

/// The gate tracks policy: a later netmap that takes the grant away reaches it too, and the
/// same peer is refused. Without this direction the test above would pass against a cell that
/// is written once and then goes stale.
#[tokio::test]
async fn a_revoked_grant_reaches_the_gate_too() {
    let (updater, mut filter_rx, _filter_tx, _env) = updater_with_cell();
    let v = view_with_peer();

    updater
        .tell(netmap_with(vec![tcp_rule(
            "100.64.0.1/32",
            "0.0.0.0/0",
            53..=53,
        )]))
        .await
        .expect("first netmap delivered");
    wait_for_filter(&filter_rx).await;
    assert!(gate_says_yes(&v, &filter_rx, "100.64.0.1"));

    // Control re-issues the policy with the peer's internet access removed; it keeps tailnet
    // access, which is how it reaches the peerAPI port at all.
    filter_rx.mark_unchanged();
    updater
        .tell(netmap_with(vec![tcp_rule(
            "100.64.0.1/32",
            "100.64.0.0/10",
            0..=u16::MAX,
        )]))
        .await
        .expect("second netmap delivered");
    filter_rx
        .changed()
        .await
        .expect("the revocation reaches the cell");

    assert!(
        !gate_says_yes(&v, &filter_rx, "100.64.0.1"),
        "a revoked grant must reach the gate, not leave it admitting on a stale filter"
    );
}

/// Why the cell, and not a bus subscription feeding one.
///
/// The old shape applied the filter *inside* a bus handler, which is the shape `MagicDnsActor`
/// has: it parks in handlers — its `Query` handler awaits a DNS forward for up to five seconds
/// — and while it is parked, its idea of the filter cannot move. That is enough on its own to
/// leave the gate refusing a peer control has granted, whether the newer filter was queued
/// behind the park or skipped outright by best-effort delivery.
///
/// So this test parks a subscriber in its handler on the first of three policies and then
/// contrasts two answers from the *same* production `dns_source_allowed`: one against the cell
/// the updater writes, one against the newest filter that parked subscriber actually holds.
/// They differ, and that difference is the defect.
#[tokio::test]
async fn a_parked_bus_subscriber_goes_stale_while_the_cell_does_not() {
    let (updater, mut filter_rx, _filter_tx, env) = updater_with_cell();
    let v = view_with_peer();

    // A subscriber that parks in its first handler. The mailbox is the smallest there is, so
    // the two publishes behind the park are queued at most one deep and best-effort delivery
    // may skip the rest outright — either way this subscriber's filter stops moving.
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let last_seen: TapState = Arc::new(std::sync::Mutex::new(None));
    let (release_tx, release_rx) = watch::channel(false);
    let tap = ParkedFilterTap::spawn_with_mailbox(
        (seen.clone(), last_seen.clone(), release_rx),
        mailbox::bounded(1),
    );
    env.subscribe::<crate::packetfilter::PacketFilterState>(&tap)
        .await
        .expect("tap subscribed to the filter bus");

    // Three policies in a row. Only the last one grants this peer DNS.
    for rules in [
        vec![tcp_rule("100.64.0.1/32", "100.64.0.0/10", 0..=u16::MAX)],
        vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 443..=443)],
        vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 53..=53)],
    ] {
        filter_rx.mark_unchanged();
        updater
            .tell(netmap_with(rules))
            .await
            .expect("netmap delivered");
        filter_rx
            .changed()
            .await
            .expect("each compiled filter reaches the cell");
    }

    // The tap is registered before any of the three, so the first one reaches it — and its
    // handler then parks, so the count cannot rise past one while `release_tx` is unset. That
    // is what the contrast below rests on: the subscriber is stuck on policy #1, and it is
    // stuck there whether the bus dropped the later two or merely queued them.
    wait_for_count(&seen, 1).await;
    let delivered = seen.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        delivered, 1,
        "the tap must be parked on the first policy for the contrast below to mean anything"
    );
    assert!(
        gate_says_yes(&v, &filter_rx, "100.64.0.1"),
        "the gate answers from the newest compiled filter, not from what the bus managed to deliver"
    );

    // And the same gate, asked against the newest filter that subscriber actually holds — the
    // answer the peerAPI DoH gate gave while it applied the filter inside a bus handler —
    // refuses the peer control has granted. The two answers differ, which is the whole defect.
    let stale = last_seen.lock().unwrap().clone();
    assert!(
        !dns_source_allowed(
            &v,
            stale.as_ref().map(|f| &*f.0),
            "100.64.0.1".parse().unwrap()
        ),
        "the parked subscriber is supposed to be stuck on an older policy here"
    );

    release_tx.send_replace(true);
}

/// Wait for `counter` to reach `want`, failing the test rather than hanging.
async fn wait_for_count(counter: &std::sync::atomic::AtomicUsize, want: usize) {
    for _ in 0..200 {
        if counter.load(std::sync::atomic::Ordering::SeqCst) >= want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "timed out waiting for the bus tap to receive {want}: got {}",
        counter.load(std::sync::atomic::Ordering::SeqCst)
    );
}

/// Wait for the cell to hold a compiled filter, failing the test rather than hanging.
async fn wait_for_filter(filter_rx: &crate::packetfilter::LiveFilterRx) {
    for _ in 0..200 {
        if filter_rx.borrow().is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for the packet-filter updater to write the live filter cell");
}

/// The newest filter a bus subscriber actually received — the value a gate fed from a bus
/// subscription would be answering from.
type TapState = Arc<std::sync::Mutex<Option<crate::packetfilter::PacketFilterState>>>;

/// A bus subscriber that parks in its handler, the way `MagicDnsActor` parks while a DNS
/// forward is in flight. Records what it actually received.
struct ParkedFilterTap {
    seen: Arc<std::sync::atomic::AtomicUsize>,
    last_seen: TapState,
    release: watch::Receiver<bool>,
}

impl Actor for ParkedFilterTap {
    type Args = (
        Arc<std::sync::atomic::AtomicUsize>,
        TapState,
        watch::Receiver<bool>,
    );
    type Error = crate::Error;

    async fn on_start(
        (seen, last_seen, release): Self::Args,
        _slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            seen,
            last_seen,
            release,
        })
    }
}

impl Message<crate::packetfilter::PacketFilterState> for ParkedFilterTap {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: crate::packetfilter::PacketFilterState,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Scoped: the guard must not be held across the park below.
        {
            *self.last_seen.lock().unwrap() = Some(msg);
        }
        self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        loop {
            let released = *self.release.borrow_and_update();
            if released || self.release.changed().await.is_err() {
                return;
            }
        }
    }
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn forward_doh_tun_host_round_trips_and_caps_oversized_udp_answers() {
    let query = query_for(0x7171, &["big", "example", "com"]);
    let mut oversized_answer = query.clone();
    oversized_answer[2] |= 0x80; // QR = 1
    oversized_answer.resize(8192, 0xAA);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = listener.local_addr().unwrap();
    let body_srv = oversized_answer.clone();
    let query_len = query.len();
    let want_hdr = format!("content-length: {query_len}");
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut conn, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = conn.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = find_header_end(&req_buf) {
                    let hdr = std::str::from_utf8(&req_buf[..hdr_end])
                        .unwrap()
                        .to_ascii_lowercase();
                    if hdr.contains(&want_hdr) && req_buf.len() >= hdr_end + query_len {
                        break;
                    }
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                body_srv.len()
            );
            conn.write_all(resp.as_bytes()).await.unwrap();
            conn.write_all(&body_srv).await.unwrap();
            drop(conn.shutdown().await);
        }
    });

    let fallback = vec![0x71, 0x71, 0x80, 0x02];
    assert_eq!(
        forward_doh_tun_host(
            None,
            doh_addr,
            &query,
            fallback.clone(),
            ClientTransport::Udp
        )
        .await,
        fallback,
        "missing TUN self_v4 must fail closed to fallback"
    );

    let udp_reply = forward_doh_tun_host(
        Some(Ipv4Addr::LOCALHOST),
        doh_addr,
        &query,
        fallback.clone(),
        ClientTransport::Udp,
    )
    .await;
    assert_eq!(
        udp_reply.len(),
        crate::magic_dns::MAX_UPSTREAM_RESPONSE,
        "UDP client reply must be capped to datagram limit"
    );
    assert_ne!(udp_reply[2] & 0x02, 0, "capped UDP reply must set TC=1");

    let tcp_reply = forward_doh_tun_host(
        Some(Ipv4Addr::LOCALHOST),
        doh_addr,
        &query,
        fallback,
        ClientTransport::Tcp,
    )
    .await;
    assert_eq!(tcp_reply, oversized_answer);
    srv.await.unwrap();
}

#[test]
fn finish_doh_round_trip_rejects_short_qr0_wrong_txid_and_wrong_question() {
    let query = query_for(0x4141, &["good", "example", "com"]);
    let fallback = vec![0x41, 0x41, 0x80, 0x02];
    let doh_addr: SocketAddr = "100.64.0.9:8080".parse().unwrap();

    let mut qr0 = query.clone();
    qr0[2] &= !0x80;
    let mut wrong_txid = query.clone();
    wrong_txid[2] |= 0x80;
    wrong_txid[0] ^= 0xFF;
    let mut wrong_q = query_for(0x4141, &["evil", "example", "net"]);
    wrong_q[2] |= 0x80;

    for bad in [vec![], vec![0u8; 11], qr0, wrong_txid, wrong_q] {
        let got = finish_doh_round_trip(
            Ok(Ok(bad.clone())),
            doh_addr,
            &query,
            &query,
            fallback.clone(),
            ClientTransport::Udp,
            "test",
        );
        assert_eq!(got, fallback, "bad DoH body {bad:?} must fail closed");
    }

    let mut ok_resp = query.clone();
    ok_resp[2] |= 0x80;
    let got = finish_doh_round_trip(
        Ok(Ok(ok_resp.clone())),
        doh_addr,
        &query,
        &query,
        fallback,
        ClientTransport::Tcp,
        "test",
    );
    assert_eq!(got, ok_resp);
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn forward_doh_tun_host_rejects_mismatched_txid_and_question() {
    let query = query_for(0x6262, &["check", "example", "com"]);
    let mut wrong_q = query_for(0x6262, &["other", "example", "com"]);
    wrong_q[2] |= 0x80;
    let mut wrong_txid = query.clone();
    wrong_txid[2] |= 0x80;
    wrong_txid[1] ^= 0x01;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = listener.local_addr().unwrap();
    let bodies = vec![wrong_txid, wrong_q];
    let query_len = query.len();
    let want_hdr = format!("content-length: {query_len}");
    let srv = tokio::spawn(async move {
        for body in bodies {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = conn.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = find_header_end(&req_buf) {
                    let hdr = std::str::from_utf8(&req_buf[..hdr_end])
                        .unwrap()
                        .to_ascii_lowercase();
                    if hdr.contains(&want_hdr) && req_buf.len() >= hdr_end + query_len {
                        break;
                    }
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            conn.write_all(resp.as_bytes()).await.unwrap();
            conn.write_all(&body).await.unwrap();
            drop(conn.shutdown().await);
        }
    });

    let fallback = vec![0x62, 0x62, 0x80, 0x02];
    for _ in 0..2 {
        let got = forward_doh_tun_host(
            Some(Ipv4Addr::LOCALHOST),
            doh_addr,
            &query,
            fallback.clone(),
            ClientTransport::Udp,
        )
        .await;
        assert_eq!(got, fallback);
    }
    srv.await.unwrap();
}

#[tokio::test]
async fn m17_l10_lf_framing_mismatch_returns_bad_request_and_chunked_doh_response_decodes() {
    // 1. `[M-17]`: Bare `\n\n` ahead of `\r\n\r\n` (`parsed != header_end`) must return
    //    `BadRequest` cleanly instead of tripping `debug_assert_eq!` or mis-slicing POST body.
    let smuggled = b"POST /dns-query HTTP/1.1\nHost: peer\nContent-Type: application/dns-message\nContent-Length: 4\n\nAAAA\r\n\r\nBBBB";
    let hdr_end = find_header_end(smuggled).unwrap();
    let mut empty = std::io::Cursor::new(Vec::<u8>::new());
    assert!(matches!(
        read_request(&mut empty, smuggled.to_vec(), hdr_end)
            .await
            .unwrap(),
        Some(DohRequest::BadRequest)
    ));

    // 2. `[L-10]`: `read_doh_response` decodes `Transfer-Encoding: chunked` and rejects simultaneous
    //    `Transfer-Encoding: chunked` + `Content-Length`.
    let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n\x12\x34\x81\x80\r\n8\r\n\x00\x01\x00\x00\x00\x00\x00\x00\r\n0\r\n\r\n";
    let mut cursor = std::io::Cursor::new(chunked.to_vec());
    let body = read_doh_response(&mut cursor)
        .await
        .expect("chunked DoH response decodes");
    assert_eq!(
        body,
        vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ]
    );

    let conflicting =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 12\r\n\r\n";
    let mut conflict_cur = std::io::Cursor::new(conflicting.to_vec());
    assert!(read_doh_response(&mut conflict_cur).await.is_err());
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn h01_h10_tun_host_refuses_underlay_when_exit_proxy_configured_and_proxies_tcp_dns() {
    let dead_proxy_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_proxy_addr = dead_proxy_sock.local_addr().unwrap();
    drop(dead_proxy_sock);
    let proxy_cfg = ts_forwarder::ProxyConfig {
        addr: dead_proxy_addr,
        scheme: ts_forwarder::ProxyScheme::Socks5,
        auth: None,
    };

    let v = view(&[]);
    let q = query_for(0x4110, &["public", "example", "com"]);
    let started = tokio::time::Instant::now();
    let resp = resolve(
        &v,
        &q,
        &crate::forwarder_actor::OverlayChannel::TunHost(Ipv4Addr::new(100, 64, 0, 1)),
        true,
        None,
        Some(&proxy_cfg),
    )
    .await;
    assert_eq!(rcode(&resp), RCODE_SERVFAIL);
    assert!(
        started.elapsed() < core::time::Duration::from_millis(500),
        "TunHost with exit_proxy configured must fail closed on dead proxy without raw underlay UDP"
    );
}

#[test]
fn h10_dns_source_allowed_rejects_expired_and_unsigned_peers() {
    let mut v = view(&[]);
    let mut allow_all = crate::packetfilter::PacketFilterState(Arc::new(
        ts_packetfilter::HashbrownFilter::from_iter([(
            "default".to_owned(),
            vec![ts_packetfilter::Rule {
                src: ts_packetfilter::SrcMatch {
                    pfxs: vec!["0.0.0.0/0".parse().unwrap()],
                    caps: vec![],
                },
                protos: vec![ts_packetfilter::IpProto::TCP],
                dst: vec![ts_packetfilter::DstMatch {
                    ips: vec!["0.0.0.0/0".parse().unwrap()],
                    ports: 0..=65535,
                }],
            }],
        )]),
    ));
    let src_ip: std::net::IpAddr = "100.64.0.9".parse().unwrap();
    let mut db = crate::peer_tracker::PeerDb::default();
    let mut p = peer_node("p-exp", "100.64.0.9/32", "::/128");
    p.expired = true;
    db.upsert(&p);
    v.peers = Some(Arc::new(db));
    assert!(!dns_source_allowed(&v, Some(allow_all.0.as_ref()), src_ip));

    let mut db2 = crate::peer_tracker::PeerDb::default();
    let mut p2 = peer_node("p-unsigned", "100.64.0.9/32", "::/128");
    p2.unsigned_peer_api_only = true;
    db2.upsert(&p2);
    v.peers = Some(Arc::new(db2));
    assert!(!dns_source_allowed(&v, Some(allow_all.0.as_ref()), src_ip));
    let _ = &mut allow_all;
}

#[tokio::test]
async fn m13_doh_get_accepts_ip_port_host_and_post_rejects_smuggling_headers() {
    let raw_get = b"GET /dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB HTTP/1.1\r\n\
Host: 100.64.0.2:53880\r\n\
Accept: application/dns-message\r\n\r\n";
    let (mut client, mut server) = tokio::io::duplex(4096);
    tokio::io::AsyncWriteExt::write_all(&mut client, raw_get)
        .await
        .unwrap();
    drop(client);
    let parsed = read_request(&mut server, raw_get.to_vec(), raw_get.len())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(parsed, DohRequest::Query(_)),
        "GET with Host: <ip>:<port> and Accept: application/dns-message must succeed"
    );

    let te_post = b"POST /dns-query HTTP/1.1\r\n\
Host: 100.64.0.2:53880\r\n\
Content-Type: application/dns-message\r\n\
Content-Length: 4\r\n\
Transfer-Encoding: chunked\r\n\r\nAAAA";
    let (mut client_te, mut server_te) = tokio::io::duplex(4096);
    tokio::io::AsyncWriteExt::write_all(&mut client_te, te_post)
        .await
        .unwrap();
    drop(client_te);
    let te_parsed = read_request(
        &mut server_te,
        te_post.to_vec(),
        te_post.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(te_parsed, DohRequest::BadRequest),
        "POST with Transfer-Encoding must be rejected"
    );

    let dup_cl_post = b"POST /dns-query HTTP/1.1\r\n\
Host: 100.64.0.2:53880\r\n\
Content-Type: application/dns-message\r\n\
Content-Length: 4\r\n\
Content-Length: 4\r\n\r\nAAAA";
    let (mut client_cl, mut server_cl) = tokio::io::duplex(4096);
    tokio::io::AsyncWriteExt::write_all(&mut client_cl, dup_cl_post)
        .await
        .unwrap();
    drop(client_cl);
    let cl_parsed = read_request(
        &mut server_cl,
        dup_cl_post.to_vec(),
        dup_cl_post
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
            + 4,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(cl_parsed, DohRequest::BadRequest),
        "POST with duplicate Content-Length must be rejected"
    );
}

#[test]
fn l04_incremental_chunked_decoder_handles_split_chunks_and_rejects_bad_size() {
    let encoded = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let decoded = try_decode_chunked_body(encoded).unwrap().unwrap();
    assert_eq!(decoded, b"hello world");
    assert!(try_decode_chunked_body(b"5\r\nhel").unwrap().is_none());
    assert!(try_decode_chunked_body(b"zz\r\n").is_err());
}

#[tokio::test]
async fn post_93fc38e_peerapi_doh_blocks_overlay_split_dns_pivot() {
    use netstack::HasChannel;

    let mut cfg = DnsConfig {
        fallback_resolvers: Vec::new(),
        ..Default::default()
    };
    cfg.routes.insert(
        "corp.internal".to_owned(),
        vec![ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("100.64.0.99:53".parse().unwrap()),
            use_with_exit_node: false,
        }],
    );
    let mut v = view(&[]);
    v.cfg = cfg;
    let q = query_for(0x9301, &["app", "corp", "internal"]);
    assert!(
        matches!(
            server_decide(&v, &q, true, None),
            ServerDecision::Reply(ref r) if rcode(r) == RCODE_SERVFAIL
        ),
        "split-DNS targeting tailnet IP must not be selected by server_decide"
    );

    // Exit proxy short-circuits forward_exit_egress even when using Ready overlay channel.
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let proxy_cfg = ts_forwarder::ProxyConfig {
        addr: dead_addr,
        scheme: ts_forwarder::ProxyScheme::Socks5,
        auth: None,
    };
    let mut v_pub = view(&[]);
    v_pub.cfg = DnsConfig {
        fallback_resolvers: vec![ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("100.64.0.99:53".parse().unwrap()),
            use_with_exit_node: false,
        }],
        ..Default::default()
    };
    let (netstack, _pipe) = netstack::piped(netstack::netcore::Config::default());
    let qp = query_for(0x9302, &["example", "com"]);
    let resp = resolve(
        &v_pub,
        &qp,
        &crate::forwarder_actor::OverlayChannel::Ready(netstack.command_channel()),
        true,
        None,
        Some(&proxy_cfg),
    )
    .await;
    assert_eq!(rcode(&resp), RCODE_SERVFAIL);
}

#[tokio::test]
async fn post_e7ead44_peerapi_doh_resolvers_fallback_and_overlay_pivot_block() {
    use netstack::HasChannel;

    // PeerAPI DoH blocks overlay/private-only `view.cfg.resolvers` when `fallback_resolvers` is empty.
    let mut v = view(&[]);
    v.cfg = DnsConfig {
        resolvers: vec![ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("100.64.0.99:53".parse().unwrap()),
            use_with_exit_node: false,
        }],
        fallback_resolvers: Vec::new(),
        ..Default::default()
    };
    let (netstack, _pipe) = netstack::piped(netstack::netcore::Config::default());
    let qp = query_for(0xe701, &["example", "com"]);
    let resp = resolve(
        &v,
        &qp,
        &crate::forwarder_actor::OverlayChannel::Ready(netstack.command_channel()),
        true,
        None,
        None,
    )
    .await;
    assert_eq!(rcode(&resp), RCODE_SERVFAIL);
}
