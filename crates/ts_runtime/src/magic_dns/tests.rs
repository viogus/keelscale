use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ts_control::{DohEndpoint, ResolverTransport, StableNodeId, TailnetAddress};

use super::*;

/// Test wrapper: run [`decide`] and extract the reply bytes. These tests configure no
/// upstream resolvers, so an unresolved name fails closed to a `Reply` (NXDOMAIN), never a
/// `Forward`; a `Forward` here is a bug and panics.
fn answer(view: &DnsView, buf: &[u8]) -> Option<Vec<u8>> {
    match decide(view, buf)? {
        Decision::Reply(resp) => Some(resp),
        Decision::Forward { .. } => panic!("unexpected forward in authoritative-only test"),
    }
}

/// Build a `Node` named `host.user.ts.net` with a known v4/v6 tailnet address.
fn test_node() -> Node {
    Node {
        id: 1,
        stable_id: StableNodeId("n1".to_string()),
        hostname: "host".to_string(),
        user_id: 0,
        tailnet: Some("user.ts.net".to_string()),
        tags: vec![],
        addresses: vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a::1/128".parse().unwrap(),
        ],
        tailnet_address: TailnetAddress {
            ipv4: "100.64.0.1/32".parse().unwrap(),
            ipv6: "fd7a::1/128".parse().unwrap(),
        },
        node_key: ts_keys::NodePrivateKey::from([0x33u8; 32]).public_key(),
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

/// A view with MagicDNS on and a single peer in the db.
fn view_with_peer() -> DnsView {
    let mut db = PeerDb::default();
    db.upsert(&test_node());

    DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_string()],
            ..Default::default()
        },
        peers: Some(Arc::new(db)),
        self_node: None,
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        ..Default::default()
    }
}

/// Build a raw DNS query buffer for `labels` with the given id, qtype, qclass.
fn build_query(id: u16, labels: &[&str], qtype: u16, qclass: u16) -> Vec<u8> {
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
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&qclass.to_be_bytes());
    buf
}

/// `build_query` plus an EDNS(0) OPT record in the additional section advertising `udp_size` as
/// the requestor's UDP payload size (RFC 6891: root NAME, TYPE 41, CLASS = the size), in the
/// only shape Go's `findOPTRecord` accepts: last record in the message, version 0, `RDLEN` 0.
fn build_edns_query(id: u16, labels: &[&str], qtype: u16, qclass: u16, udp_size: u16) -> Vec<u8> {
    let mut buf = build_query(id, labels, qtype, qclass);
    buf[11] = 1; // ARCOUNT = 1
    buf.push(0); // NAME: root
    buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE: OPT
    buf.extend_from_slice(&udp_size.to_be_bytes()); // CLASS: requestor's UDP payload size
    buf.extend_from_slice(&0u32.to_be_bytes()); // TTL: extended rcode + flags
    buf.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH: no options
    buf
}

/// Like [`build_edns_query`] but with one EDNS option in the OPT record's RDATA, so `RDLEN` is
/// non-zero — the shape a stub resolver sending a DNS cookie (option code 10) produces.
fn build_edns_query_with_option(
    id: u16,
    labels: &[&str],
    qtype: u16,
    qclass: u16,
    udp_size: u16,
    option_code: u16,
    option_data: &[u8],
) -> Vec<u8> {
    let mut buf = build_edns_query(id, labels, qtype, qclass, udp_size);
    let rdata_len = 4 + option_data.len();
    let rdlength_at = buf.len() - 2;
    buf[rdlength_at..].copy_from_slice(&(rdata_len as u16).to_be_bytes());
    buf.extend_from_slice(&option_code.to_be_bytes());
    buf.extend_from_slice(&(option_data.len() as u16).to_be_bytes());
    buf.extend_from_slice(option_data);
    buf
}

/// Parse a response header: returns `(id, rcode, ancount)`.
fn parse_header(resp: &[u8]) -> (u16, u8, u16) {
    let id = u16::from_be_bytes([resp[0], resp[1]]);
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    (id, (flags & 0x000F) as u8, ancount)
}

#[test]
fn a_query_for_known_peer_answers_v4() {
    let view = view_with_peer();
    let buf = build_query(0x1234, &["host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (id, rcode, ancount) = parse_header(&resp);
    assert_eq!(id, 0x1234);
    assert_eq!(rcode, 0, "NoError");
    assert_eq!(ancount, 1);

    // The trailing RDATA of the single A record is the peer's tailnet v4 octets.
    let tail = &resp[resp.len() - 4..];
    assert_eq!(tail, &[100, 64, 0, 1]);
}

#[test]
fn aaaa_query_for_known_peer_is_nodata_when_ipv6_off() {
    // Gate OFF (default): an AAAA query for a known overlay peer must return NoError with an
    // empty answer (NODATA) — NOT the overlay v6 address, which the IPv4-only client can't
    // route. This is the anti-fingerprint / no-dead-connections posture.
    let view = view_with_peer();
    assert!(!view.enable_ipv6, "default gate is off");
    let buf = build_query(0x5, &["host", "user", "ts", "net"], 28, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError (NODATA)");
    assert_eq!(ancount, 0, "empty answer: no AAAA handed out with IPv6 off");
}

#[test]
fn a_query_still_resolves_when_ipv6_off() {
    // Gate OFF must not touch the A (v4) path: the v4 answer is byte-for-byte unchanged.
    let view = view_with_peer();
    let buf = build_query(0x6, &["host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError");
    assert_eq!(ancount, 1);
    let tail = &resp[resp.len() - 4..];
    assert_eq!(tail, &[100, 64, 0, 1]);
}

#[test]
fn aaaa_query_for_known_peer_answers_v6_when_ipv6_on() {
    // Gate ON: historical behavior — answer AAAA from the overlay v6 address.
    let mut view = view_with_peer();
    view.enable_ipv6 = true;
    let buf = build_query(0x5, &["host", "user", "ts", "net"], 28, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError");
    assert_eq!(ancount, 1);

    let expected = "fd7a::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
    let tail = &resp[resp.len() - 16..];
    assert_eq!(tail, expected);
}

#[test]
fn aaaa_for_unknown_tailnet_name_is_nxdomain_not_forwarded_with_ipv6_off() {
    // Anti-leak, unchanged by the gate: an AAAA for a name under the tailnet suffix that has no
    // overlay match still fails closed to NXDOMAIN — never forwarded to a recursive upstream,
    // even with resolvers configured. (Gate OFF only changes the *positive* overlay match into
    // NODATA; a non-match still routes through `forward_or_nxdomain`.)
    let mut db = PeerDb::default();
    db.upsert(&test_node());
    let view = DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_string()],
            fallback_resolvers: vec![DnsResolver {
                transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                use_with_exit_node: false,
            }],
            ..Default::default()
        },
        peers: Some(Arc::new(db)),
        self_node: None,
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        ..Default::default()
    };
    let buf = build_query(0x5A, &["ghost", "user", "ts", "net"], 28, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(rcode, 3, "NxDomain: tailnet AAAA not leaked upstream");
        }
        Decision::Forward { .. } => panic!("tailnet AAAA must never be forwarded"),
    }
}

#[test]
fn bare_hostname_resolves() {
    // The name index also stores the bare hostname.
    let view = view_with_peer();
    let buf = build_query(0x7, &["host"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0);
    assert_eq!(ancount, 1);
}

#[test]
fn unknown_off_tailnet_name_with_no_upstream_is_servfail() {
    // An off-tailnet name with no resolver configured cannot be forwarded. Go answers SERVFAIL
    // (a soft "couldn't resolve"), not NXDOMAIN — asserting non-existence of a real name we
    // simply have no upstream for would poison a downstream stub's negative cache. (A *tailnet*
    // name with no overlay match stays NXDOMAIN — see `tailnet_name_is_never_forwarded` — and a
    // negative split-DNS route stays NXDOMAIN — see `negative_route_is_nxdomain_not_forwarded`.)
    let view = view_with_peer();
    let buf = build_query(0x9, &["nope", "example", "com"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(
        rcode, 2,
        "ServFail: off-tailnet name, nothing to forward to"
    );
    assert_eq!(ancount, 0);
}

#[test]
fn magic_dns_off_is_refused() {
    // Fail closed: with MagicDNS disabled, even a known name is refused.
    let mut view = view_with_peer();
    view.cfg.magic_dns = false;
    let buf = build_query(0xAB, &["host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 5, "Refused");
    assert_eq!(ancount, 0);
}

#[test]
fn accept_dns_false_refuses_otherwise_answerable_query() {
    // The accept-dns gate (Go `CorpDNS`): with `accept_dns == false` the node ignores the
    // tailnet DNS config, so even a known peer name that would normally answer authoritatively is
    // REFUSED (the responder serves nothing) — mirroring Go applying an empty `dns.Config`.
    let mut view = view_with_peer();
    assert!(view.cfg.magic_dns, "MagicDNS itself is on");
    view.accept_dns = false;
    let buf = build_query(0xDD, &["host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 5, "Refused: accept_dns off ⇒ serve nothing");
    assert_eq!(ancount, 0);

    // Flip accept_dns back ON (the config was never destroyed, only gated): the same query now
    // answers authoritatively — proving the OFF→ON restore is automatic.
    view.accept_dns = true;
    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError: accept_dns on ⇒ the known peer answers");
    assert_eq!(ancount, 1);
    let tail = &resp[resp.len() - 4..];
    assert_eq!(tail, &[100, 64, 0, 1], "the peer's tailnet v4 is served");
}

#[test]
fn default_view_serves_nothing() {
    // The default (no dns_config seen) has magic_dns == false: fail closed.
    let view = DnsView::default();
    let buf = build_query(0x1, &["host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    assert_eq!(rcode, 5, "Refused");
}

#[test]
fn unsupported_qtype_on_tailnet_name_is_nodata_not_refused() {
    // TXT (type 16) for a tailnet-authoritative name: the name exists but we hold no TXT, so —
    // like Go — return NODATA (empty NOERROR), NOT REFUSED (which would make a stub abandon the
    // resolver) and NOT NXDOMAIN (the name exists). The name is never forwarded (anti-leak).
    let view = view_with_peer();
    let buf = build_query(0x1, &["host", "user", "ts", "net"], 16, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError (NODATA), not Refused");
    assert_eq!(ancount, 0, "no answer records (NODATA)");
}

#[test]
fn unsupported_qtype_off_tailnet_forwards_or_servfails() {
    // A non-A/AAAA/PTR qtype for an OFF-tailnet name must be forwardable like A/AAAA — never
    // REFUSED. With no upstream configured in this view it soft-fails to SERVFAIL (the same
    // disposition an off-tailnet A query gets here), proving the qtype no longer short-circuits
    // to REFUSED. HTTPS/SVCB is type 65 (the browser HTTP/3 + ECH case the old REFUSED broke).
    let view = view_with_peer();
    let buf = build_query(0x1, &["example", "com"], 65, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    assert_eq!(
        rcode, 2,
        "off-tailnet, no upstream -> SERVFAIL (forwardable, not Refused)"
    );
}

#[test]
fn unimplemented_qtype_on_tailnet_name_is_notimp() {
    // NS (2), SOA (6), HINFO (13), AXFR (252) for a tailnet-authoritative name must answer NOTIMP
    // (rcode 4), matching Go `resolveLocal`'s `case dns.TypeNS, dns.TypeSOA, dns.TypeAXFR,
    // dns.TypeHINFO: return RCodeNotImplemented`. Returning NODATA (rcode 0) here was a clean
    // fingerprint (a `dig SOA user.ts.net` answer differs from real tailscaled). The name is
    // still never forwarded (anti-leak).
    let view = view_with_peer();
    for qtype in [2u16, 6, 13, 252] {
        let buf = build_query(0x1, &["host", "user", "ts", "net"], qtype, 1);
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 4, "qtype {qtype} on a tailnet name must be NOTIMP");
        assert_eq!(ancount, 0, "NOTIMP carries no answer records");
    }
}

#[test]
fn unimplemented_qtype_off_tailnet_still_forwards_not_notimp() {
    // The NOTIMP disposition is ONLY for a name we are authoritative for. An NS query for an
    // off-tailnet name must still forward (here: SERVFAIL, no upstream) — NOT NOTIMP — exactly
    // like the off-tailnet HTTPS/SVCB case above. Guards the NOTIMP change against over-reach.
    let view = view_with_peer();
    let buf = build_query(0x1, &["example", "com"], 2, 1); // NS, off-tailnet
    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    assert_eq!(
        rcode, 2,
        "off-tailnet NS -> SERVFAIL (forwardable), not NOTIMP"
    );
}

#[test]
fn malformed_query_is_dropped() {
    // A response (QR bit set) is not a query; we drop it (no answer).
    let mut buf = build_query(0x1, &["host"], 1, 1);
    buf[2] = 0x80; // set QR bit
    assert!(answer(&view_with_peer(), &buf).is_none());
}

#[test]
fn ptr_for_known_ip_answers_fqdn() {
    let view = view_with_peer();
    // Reverse name for 100.64.0.1 => 1.0.64.100.in-addr.arpa
    let buf = build_query(0x33, &["1", "0", "64", "100", "in-addr", "arpa"], 12, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError");
    assert_eq!(ancount, 1);

    // The PTR rdata encodes the peer's fqdn "host.user.ts.net" as length-prefixed labels.
    let expected = {
        let mut out = Vec::new();
        for label in ["host", "user", "ts", "net"] {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    };
    let tail = &resp[resp.len() - expected.len()..];
    assert_eq!(tail, expected.as_slice());
}

#[test]
fn ptr_for_unknown_public_ip_off_tailnet_is_servfail() {
    let view = view_with_peer();
    // 9.9.9.9 is a public IP, not a known tailnet IP and not in the CGNAT reverse zone — so its
    // reverse query is an ordinary off-tailnet name. With no upstream to forward it to, that is
    // SERVFAIL (soft), not NXDOMAIN. (A CGNAT/ip6.arpa reverse for an unmatched tailnet IP still
    // fails closed to NXDOMAIN as an anti-leak guard — see `ptr_for_unknown_tailnet_ip_*`.)
    let buf = build_query(0x34, &["9", "9", "9", "9", "in-addr", "arpa"], 12, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    assert_eq!(
        rcode, 2,
        "ServFail: off-tailnet public-IP reverse, no upstream"
    );
}

#[test]
fn ptr_for_unknown_tailnet_ip_is_nxdomain_not_forwarded() {
    // A view WITH an upstream resolver: an off-tailnet reverse query would forward, but a
    // reverse query for an unmatched IP in the CGNAT range (100.64.0.0/10) must fail closed to
    // NXDOMAIN — the probed tailnet IP must never leak upstream.
    let mut db = PeerDb::default();
    db.upsert(&test_node());
    let view = DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_string()],
            fallback_resolvers: vec![DnsResolver {
                transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                use_with_exit_node: false,
            }],
            ..Default::default()
        },
        peers: Some(Arc::new(db)),
        self_node: None,
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        ..Default::default()
    };

    // 100.64.0.9 is in CGNAT range but owned by no peer => NXDOMAIN, never a Forward.
    let buf = build_query(0x35, &["9", "0", "64", "100", "in-addr", "arpa"], 12, 1);
    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(rcode, 3, "NxDomain");
        }
        Decision::Forward { .. } => {
            panic!("tailnet CGNAT PTR must never be forwarded upstream")
        }
    }
}

/// Anti-leak regression for the exotic-qtype forward path: a NON-PTR query (TXT, type 16) for a
/// tailnet CGNAT reverse name, with an upstream configured, must STILL fail closed to NXDOMAIN —
/// never forward. The PTR arm guards this, but the `QType::Other` path routes through
/// `forward_or_nodata`, which must re-apply the reverse-zone guard or the tailnet IP leaks.
#[test]
fn exotic_qtype_for_tailnet_cgnat_reverse_is_nxdomain_not_forwarded() {
    let mut db = PeerDb::default();
    db.upsert(&test_node());
    let view = DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_string()],
            fallback_resolvers: vec![DnsResolver {
                transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                use_with_exit_node: false,
            }],
            ..Default::default()
        },
        peers: Some(Arc::new(db)),
        self_node: None,
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        ..Default::default()
    };

    // TXT (16) for a CGNAT reverse name => NXDOMAIN, never a Forward (no tailnet-IP leak).
    let buf = build_query(0x36, &["9", "0", "64", "100", "in-addr", "arpa"], 16, 1);
    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(rcode, 3, "NxDomain");
        }
        Decision::Forward { .. } => {
            panic!("a non-PTR query for a tailnet CGNAT reverse name must never forward")
        }
    }
}

/// Same anti-leak guard for an `ip6.arpa` reverse name under an exotic qtype: must NXDOMAIN, not
/// forward (revealing a tailnet ULA was probed).
#[test]
fn exotic_qtype_for_ip6_arpa_is_nxdomain_not_forwarded() {
    let view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("9.9.9.9:53")],
        vec![],
    );
    // An ip6.arpa reverse name with a TXT (16) qtype must fail closed.
    let buf = build_query(
        0x37,
        &[
            "1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "a",
            "7", "d", "f", "ip6", "arpa",
        ],
        16,
        1,
    );
    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(rcode, 3, "NxDomain");
        }
        Decision::Forward { .. } => panic!("an ip6.arpa exotic-qtype query must never forward"),
    }
}

#[test]
fn is_tailnet_cgnat_classifies_range() {
    assert!(is_tailnet_cgnat("100.64.0.0".parse().unwrap()));
    assert!(is_tailnet_cgnat("100.64.0.1".parse().unwrap()));
    assert!(is_tailnet_cgnat("100.127.255.255".parse().unwrap()));
    // Outside the /10:
    assert!(!is_tailnet_cgnat("100.63.255.255".parse().unwrap()));
    assert!(!is_tailnet_cgnat("100.128.0.0".parse().unwrap()));
    assert!(!is_tailnet_cgnat("9.9.9.9".parse().unwrap()));
    // The MagicDNS resolver IP 100.100.100.100 is itself inside the /10.
    assert!(is_tailnet_cgnat("100.100.100.100".parse().unwrap()));
}

#[test]
fn response_matches_query_validates_id_and_qr() {
    // query id 0x1234, QR=0
    let query = build_query(0x1234, &["a", "com"], 1, 1);

    // A well-formed response: same id, QR=1.
    let mut good = query.clone();
    good[2] |= 0x80;
    assert!(response_matches_query(&query, &good));

    // Same id but QR still 0 (not a response): rejected.
    assert!(!response_matches_query(&query, &query));

    // QR=1 but a different transaction id: rejected (off-path forgery).
    let mut wrong_id = good.clone();
    wrong_id[0] ^= 0xFF;
    assert!(!response_matches_query(&query, &wrong_id));

    // Too-short buffers: rejected.
    assert!(!response_matches_query(&query, &[0u8; 2]));
    assert!(!response_matches_query(&[0u8; 3], &good));
}

#[test]
fn self_node_resolves_when_no_peer_match() {
    // With the peer db empty but a self node set, the self node answers for its own name.
    let view = DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec![],
            ..Default::default()
        },
        peers: None,
        self_node: Some(test_node()),
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        ..Default::default()
    };
    let buf = build_query(0x44, &["host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0);
    assert_eq!(ancount, 1);
    let tail = &resp[resp.len() - 4..];
    assert_eq!(tail, &[100, 64, 0, 1]);
}

#[test]
fn partially_qualified_name_resolves_via_search_domain() {
    // "host.user" is not indexed directly, but the "user.ts.net" search domain qualifies it
    // to "host.user.user.ts.net"... which does NOT match. The realistic case is "host" (bare,
    // already indexed) and "host.user.ts.net" (fqdn). Verify a name needing suffix expansion:
    // with search domain "ts.net" the partially-qualified "host.user" => "host.user.ts.net".
    let mut view = view_with_peer();
    view.cfg.search_domains = vec!["ts.net".to_string()];
    let buf = build_query(0x55, &["host", "user"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError via search-domain expansion");
    assert_eq!(ancount, 1);
    let tail = &resp[resp.len() - 4..];
    assert_eq!(tail, &[100, 64, 0, 1]);
}

#[test]
fn extra_record_a_answers_when_no_peer_match() {
    // A control-pushed static A record answers for a non-peer name, fail-closed otherwise.
    let mut view = view_with_peer();
    view.cfg.extra_records = vec![ts_control::ExtraRecord {
        name: "static.user.ts.net".to_string(),
        addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
    }];
    let buf = build_query(0x77, &["static", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError from extra record");
    assert_eq!(ancount, 1);
    let tail = &resp[resp.len() - 4..];
    assert_eq!(tail, &[100, 64, 0, 9]);
}

#[test]
fn extra_record_matches_query_case_insensitively() {
    // The query name is canonicalized (lowercased) at decode time, so a mixed-case query
    // matches a lowercase extra record.
    let mut view = view_with_peer();
    view.cfg.extra_records = vec![ts_control::ExtraRecord {
        name: "static.user.ts.net".to_string(),
        addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
    }];
    let buf = build_query(0x7A, &["Static", "User", "TS", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError: case-insensitive match");
    assert_eq!(ancount, 1);
    let tail = &resp[resp.len() - 4..];
    assert_eq!(tail, &[100, 64, 0, 9]);
}

#[test]
fn extra_record_not_expanded_by_search_domain() {
    // Unlike peer names, an extra record is matched as an FQDN only: a bare query that would
    // need search-domain expansion to reach the record name must NOT resolve.
    let mut view = view_with_peer();
    view.cfg.extra_records = vec![ts_control::ExtraRecord {
        name: "static.user.ts.net".to_string(),
        addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
    }];
    // "static" would only reach "static.user.ts.net" via the "user.ts.net" search domain.
    let buf = build_query(0x7B, &["static"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    // Not search-expanded → treated as the bare off-tailnet name "static", which has no upstream
    // here, so SERVFAIL (soft). The point of the test — that the extra record is NOT reachable
    // via search expansion — holds regardless of the failure rcode.
    assert_eq!(
        rcode, 2,
        "ServFail: bare 'static' is not search-expanded to the extra record"
    );
}

#[test]
fn extra_record_aaaa_family_is_isolated() {
    // An A-only extra record must NOT answer an AAAA query for the same name (NxDomain).
    let mut view = view_with_peer();
    view.cfg.extra_records = vec![ts_control::ExtraRecord {
        name: "v4only.user.ts.net".to_string(),
        addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
    }];
    let buf = build_query(0x78, &["v4only", "user", "ts", "net"], 28, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    assert_eq!(rcode, 3, "NxDomain: A record does not satisfy AAAA");
}

#[test]
fn extra_record_ignored_when_magic_dns_off() {
    // Fail closed: extra records are never served while MagicDNS is disabled.
    let mut view = view_with_peer();
    view.cfg.magic_dns = false;
    view.cfg.extra_records = vec![ts_control::ExtraRecord {
        name: "static.user.ts.net".to_string(),
        addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
    }];
    let buf = build_query(0x79, &["static", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    assert_eq!(rcode, 5, "Refused");
}

/// The node attribute control sets to make every subdomain of a node resolve to it (Go
/// `tailcfg/nodecap`'s `NodeAttrDNSSubdomainResolve`).
const DNS_SUBDOMAIN_RESOLVE: &str = "dns-subdomain-resolve";

/// A view holding a single peer `host.user.ts.net` that carries the `dns-subdomain-resolve`
/// node attribute, so control has declared every name under it to resolve to its addresses.
fn view_with_subdomain_host() -> DnsView {
    let mut node = test_node();
    node.cap_map
        .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);

    let mut db = PeerDb::default();
    db.upsert(&node);

    let mut view = view_with_peer();
    view.peers = Some(Arc::new(db));
    view
}

#[test]
fn subdomain_of_a_subdomain_host_resolves_to_it() {
    // `my.host.user.ts.net` has no record of its own; its parent `host.user.ts.net` carries the
    // attribute, so it answers with the parent's address.
    let view = view_with_subdomain_host();
    let buf = build_query(0x90, &["my", "host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError from the subdomain host");
    assert_eq!(ancount, 1);
    assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
}

#[test]
fn a_multi_label_subdomain_of_a_subdomain_host_resolves() {
    // The walk climbs every parent, not one level: `be.my.host` reaches `host` just as
    // `my.host` does. One level of parent is not what upstream implements.
    let view = view_with_subdomain_host();
    let buf = build_query(0x91, &["be", "my", "host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError: the walk is not depth-limited");
    assert_eq!(ancount, 1);
    assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
}

#[test]
fn subdomain_of_a_peer_without_the_attribute_is_nxdomain() {
    // The attribute is what turns the walk on. Without it — the default for every node — a
    // subdomain of a peer name is still authoritatively absent.
    let view = view_with_peer();
    assert!(
        !view
            .node_by_name("host.user.ts.net")
            .expect("peer is present")
            .resolves_subdomains(),
        "the plain test peer carries no node attribute"
    );
    let buf = build_query(0x92, &["my", "host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 3, "NxDomain: no attribute, no subdomain resolution");
    assert_eq!(ancount, 0);
}

#[test]
fn an_exact_match_beats_the_subdomain_host() {
    // The walk is the *miss* path: a name that resolves exactly — here a control-pushed extra
    // record — keeps its own answer, and never takes the parent's.
    let mut view = view_with_subdomain_host();
    view.cfg.extra_records = vec![ts_control::ExtraRecord {
        name: "my.host.user.ts.net".to_string(),
        addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
    }];
    let buf = build_query(0x93, &["my", "host", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError");
    assert_eq!(ancount, 1);
    assert_eq!(
        &resp[resp.len() - 4..],
        &[100, 64, 0, 9],
        "the exact record answers, not the subdomain host's address"
    );
}

#[test]
fn the_subdomain_walk_stops_at_the_tailnet_zone() {
    // A node whose own FQDN *is* the search domain must not make the whole zone a wildcard:
    // the walk stops at the zone apex rather than climbing into names we do not serve.
    let mut zone_node = test_node();
    zone_node.hostname = "user".to_string();
    zone_node.tailnet = Some("ts.net".to_string());
    zone_node
        .cap_map
        .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);
    assert_eq!(zone_node.fqdn(false), "user.ts.net", "the zone apex itself");

    let mut db = PeerDb::default();
    db.upsert(&zone_node);
    let mut view = view_with_peer();
    view.peers = Some(Arc::new(db));

    for labels in [
        ["nothing", "user", "ts", "net"].as_slice(),
        ["deeper", "nothing", "user", "ts", "net"].as_slice(),
    ] {
        let buf = build_query(0x94, labels, 1, 1);
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 3, "NxDomain: the walk stopped at {:?}", labels);
        assert_eq!(ancount, 0);
    }
}

#[test]
fn the_subdomain_walk_does_not_search_expand_a_bare_label() {
    // The peer-name index also holds bare hostnames, so a peer named after a public suffix must
    // not swallow every name under it: only a fully-qualified parent is a walk candidate. Go
    // cannot do this at all — its resolver does no search-list expansion.
    let mut suffix_node = test_node();
    suffix_node.hostname = "com".to_string();
    suffix_node
        .cap_map
        .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);

    let mut db = PeerDb::default();
    db.upsert(&suffix_node);
    let mut view = view_with_peer();
    view.peers = Some(Arc::new(db));

    let buf = build_query(0x95, &["www", "example", "com"], 1, 1);
    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(
        rcode, 2,
        "ServFail: an off-tailnet name with no upstream, NOT the peer named 'com'"
    );
    assert_eq!(ancount, 0, "no answer manufactured from a bare hostname");

    // The qualified form of the same peer still resolves its subdomains: the bound rejects the
    // bare label, not the subdomain host.
    let buf = build_query(0x96, &["www", "com", "user", "ts", "net"], 1, 1);
    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError from com.user.ts.net");
    assert_eq!(ancount, 1);
    assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
}

#[test]
fn aaaa_for_a_subdomain_host_follows_the_ipv6_gate() {
    // The subdomain answer is the parent node's address, so it takes the same AAAA gate an
    // exact peer match does: NODATA with IPv6 off, the overlay v6 with it on.
    let mut view = view_with_subdomain_host();
    let buf = build_query(0x97, &["my", "host", "user", "ts", "net"], 28, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError (NODATA) with the gate off");
    assert_eq!(ancount, 0);

    view.enable_ipv6 = true;
    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError");
    assert_eq!(ancount, 1);
    let expected = "fd7a::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
    assert_eq!(&resp[resp.len() - 16..], expected);
}

#[test]
fn a_subdomain_of_the_self_node_resolves_when_it_has_the_attribute() {
    // The walk runs over the same name lookup the exact match uses, so the self node is a
    // subdomain host too when control sets the attribute on it.
    let mut self_node = test_node();
    self_node.hostname = "me".to_string();
    self_node
        .cap_map
        .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);

    let mut view = view_with_peer();
    view.peers = None;
    view.self_node = Some(self_node);

    let buf = build_query(0x98, &["a", "b", "me", "user", "ts", "net"], 1, 1);
    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError from the self node");
    assert_eq!(ancount, 1);
    assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
}

#[test]
fn non_in_class_on_tailnet_name_is_nodata_not_answered_as_in() {
    // A CHAOS-class (3) query for a tailnet name must NOT be answered as IN (no overlay A), and
    // must NOT be REFUSED (Go does no class check on the local path). It's an unsupported
    // authoritative class -> NODATA (empty NOERROR), and never forwarded (tailnet name).
    let view = view_with_peer();
    let buf = build_query(0x66, &["host", "user", "ts", "net"], 1, 3);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(
        rcode, 0,
        "NoError (NODATA), not Refused and not an IN answer"
    );
    assert_eq!(
        ancount, 0,
        "must not hand out the overlay A for a non-IN class"
    );
}

#[test]
fn non_in_class_off_tailnet_forwards_or_servfails() {
    // A non-IN class for an OFF-tailnet name is forwardable (Go forwards it), never REFUSED.
    // No upstream here -> SERVFAIL, proving the class gate no longer short-circuits to Refused.
    let view = view_with_peer();
    let buf = build_query(0x66, &["example", "com"], 1, 3);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, _) = parse_header(&resp);
    assert_eq!(
        rcode, 2,
        "off-tailnet non-IN class, no upstream -> SERVFAIL, not Refused"
    );
}

/// A view with MagicDNS on, the `user.ts.net` search domain, and the given split-DNS routes
/// + global resolvers.
fn view_with_routes(
    routes: std::collections::BTreeMap<String, Vec<DnsResolver>>,
    resolvers: Vec<DnsResolver>,
    fallback: Vec<DnsResolver>,
) -> DnsView {
    DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_string()],
            routes,
            resolvers,
            fallback_resolvers: fallback,
            ..Default::default()
        },
        peers: None,
        self_node: None,
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        ..Default::default()
    }
}

fn udp(addr: &str) -> DnsResolver {
    DnsResolver {
        transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
        use_with_exit_node: false,
    }
}

#[test]
fn split_dns_route_forwards_to_matching_upstream() {
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
    let view = view_with_routes(routes, vec![], vec![]);
    let buf = build_query(0x100, &["api", "corp", "example"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("10.0.0.53:53".parse().unwrap())]
            );
        }
        Decision::Reply(_) => panic!("expected forward to the split-DNS upstream"),
    }
}

#[test]
fn exotic_qtype_off_tailnet_forwards_to_upstream() {
    // The core of the fix: an HTTPS/SVCB (type 65) query for an off-tailnet name with a matching
    // route must FORWARD to the upstream (verbatim), exactly like an A query would — not REFUSE
    // and not NXDOMAIN. This is the browser HTTP/3 + ECH case the old blanket-REFUSE broke.
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
    let view = view_with_routes(routes, vec![], vec![]);
    let buf = build_query(0x102, &["api", "corp", "example"], 65, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward {
            upstreams, query, ..
        } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("10.0.0.53:53".parse().unwrap())]
            );
            assert_eq!(query, buf, "the exotic-qtype query is forwarded verbatim");
        }
        Decision::Reply(_) => {
            panic!("an off-tailnet HTTPS-record query must forward, not reply")
        }
    }
}

#[test]
fn non_in_class_off_tailnet_forwards_to_upstream() {
    // A non-IN class for an off-tailnet routed name forwards too (Go does no class check on the
    // local path). Proves the class gate no longer short-circuits to REFUSED before routing.
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
    let view = view_with_routes(routes, vec![], vec![]);
    let buf = build_query(0x103, &["api", "corp", "example"], 1, 3);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("10.0.0.53:53".parse().unwrap())]
            );
        }
        Decision::Reply(_) => {
            panic!("an off-tailnet non-IN-class query must forward, not reply")
        }
    }
}

/// The local responder bounds concurrent in-flight forwards: `serve` acquires one
/// `MAX_INFLIGHT_FORWARDS` permit per spawned forward task and drops the query fail-closed when
/// the pool is exhausted (a client spraying forwardable names can't open unbounded overlay
/// sockets). This pins the gating semantics `serve` relies on — drained pool refuses a new
/// permit; releasing one restores capacity — and the cap constant itself. (The async `serve`
/// loop has no netstack-free test seam, so the semaphore behavior is exercised directly here, the
/// same `Arc<Semaphore>::try_acquire_owned` the loop uses.)
#[test]
fn forward_inflight_cap_fails_closed_when_saturated() {
    use std::sync::Arc;

    use tokio::sync::Semaphore;

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_FORWARDS));

    // Drain every permit (one per concurrently in-flight forward).
    let mut held = Vec::with_capacity(MAX_INFLIGHT_FORWARDS);
    for _ in 0..MAX_INFLIGHT_FORWARDS {
        held.push(
            inflight
                .clone()
                .try_acquire_owned()
                .expect("permits available below the cap"),
        );
    }

    // At the cap, the next forward is refused — `serve` would drop the query, not spawn.
    assert!(
        inflight.clone().try_acquire_owned().is_err(),
        "a saturated forward pool must refuse a new permit (fail closed)"
    );

    // Completing an in-flight forward releases its permit and restores capacity.
    drop(held.pop());
    assert!(
        inflight.clone().try_acquire_owned().is_ok(),
        "releasing a permit must let the next forward proceed"
    );
}

/// A permit moved into a spawned forward task (the `let _permit = permit;` shape `serve` uses)
/// must stay held for the *whole* task body — across the `.await` on the upstream — and release
/// only when the task completes. This guards the regression the saturation test above can't see:
/// "tidying" `let _permit = permit;` to `let _ = permit;` would drop the permit immediately,
/// re-opening unbounded concurrency while leaving the synchronous drain/restore test green. Here a
/// 1-permit pool is consumed by a task that holds it across a yield; the pool must read empty
/// while the task runs and refill once it finishes.
#[tokio::test]
async fn forward_permit_is_held_for_the_task_lifetime_not_dropped_early() {
    use std::sync::Arc;

    use tokio::sync::Semaphore;

    let inflight = Arc::new(Semaphore::new(1));
    let permit = inflight
        .clone()
        .try_acquire_owned()
        .expect("the sole permit is available");

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        // Same shape as `serve`'s spawned forward: the permit is a named binding moved into the
        // task, so it lives until the body ends — not dropped at the `let`.
        let _permit = permit;
        started_tx.send(()).unwrap();
        // Stand in for the `.await` on the upstream forward.
        release_rx.await.unwrap();
    });

    started_rx.await.unwrap();
    // While the task runs, the permit it moved in is still held — the pool is empty.
    assert!(
        inflight.clone().try_acquire_owned().is_err(),
        "a permit moved into a running task must stay held across its await"
    );

    // Let the task finish; its permit drops with the body and capacity returns.
    release_tx.send(()).unwrap();
    task.await.unwrap();
    assert!(
        inflight.clone().try_acquire_owned().is_ok(),
        "the permit must be released once the task body completes"
    );
}

/// The address of the `n`th fake upstream resolver (RFC 5737 documentation range).
fn upstream_addr(n: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(198, 51, 100, n), 53))
}

/// Turn `query` into an upstream response: echo the header and question back with `QR` set and
/// `rcode` in the header's low nibble, then append `tail` verbatim, counted as `ancount` answer
/// records. The forwarder relays bytes and never parses past the question, so an opaque tail is
/// what tells two upstreams' responses apart — and stands in for the RFC 8914 extended DNS error
/// a real resolver puts in its own SERVFAIL/REFUSED.
fn upstream_response(query: &[u8], rcode: u8, ancount: u16, tail: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] |= 0x80; // QR = 1 (this is a response)
    resp[3] = (resp[3] & 0xF0) | rcode;
    resp[6..8].copy_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(tail);
    resp
}

/// One scripted upstream for [`run_forward_walk`]: the upstream's address, and the
/// `(source address, datagram)` it hands back — `None` when nothing came back at all.
type ScriptedUpstream = (SocketAddr, Option<(SocketAddr, Vec<u8>)>);

/// Run the real [`forward_walk`] over a scripted set of upstreams: each entry is
/// `(upstream, answer)`, where `answer` is the `(source address, datagram)` that upstream hands
/// back (`None` = nothing came back — a timeout, a bind/send/recv failure). Returns the bytes
/// the client would get **and** the upstreams the walk actually asked, so a test can tell "the
/// second upstream answered" apart from "the walk stopped at the first".
///
/// The script stands in for [`ask_upstream`]'s overlay socket exchange only; every decision
/// under test — the source/transaction-id check, the REFUSED/SERVFAIL soft-error rules, which
/// response is relayed — is made by the production code being called. Every scripted answer
/// arrives over the UDP hop, which is the hop the walk's own rules are about, and is read by the
/// production race with the TCP hop switched off ([`TcpRetry::Disabled`]), so a scripted soft
/// error reaches the walk as the failure [`ask_upstream`] would hand it. The TCP hop is
/// [`race_udp_and_tcp`]'s business and is tested there.
async fn run_forward_walk(
    script: &[ScriptedUpstream],
    query: &[u8],
    fallback: Vec<u8>,
) -> (Vec<u8>, Vec<SocketAddr>) {
    let upstreams: Vec<SocketAddr> = script.iter().map(|(upstream, _)| *upstream).collect();
    let asked = std::cell::RefCell::new(Vec::new());

    let response = forward_walk(
        &upstreams,
        query,
        fallback,
        ClientTransport::Udp,
        |upstream| {
            asked.borrow_mut().push(upstream);
            let datagram = script
                .iter()
                .find(|(scripted, _)| *scripted == upstream)
                .and_then(|(_, datagram)| datagram.clone());
            race_udp_and_tcp(
                upstream,
                query,
                ClientTransport::Udp,
                TcpRetry::Disabled,
                move || std::future::ready(datagram),
                || std::future::ready(None),
            )
        },
    )
    .await;

    (response, asked.into_inner())
}

/// A first upstream answering REFUSED must NOT end the forward. A broken or misconfigured
/// resolver refuses instantly and would otherwise beat a healthy one that is still working,
/// handing the stub resolver a refusal as though it were the answer — complete DNS failure
/// wherever a split-DNS route or a fallback list names more than one resolver.
#[tokio::test]
async fn refused_first_upstream_does_not_end_the_walk() {
    let query = build_query(0x201, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
    let answer = upstream_response(&query, 0, 1, b"the real answer");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[
            (first, Some((first, refusal))),
            (second, Some((second, answer.clone()))),
        ],
        &query,
        fallback,
    )
    .await;

    assert_eq!(
        asked,
        vec![first, second],
        "a REFUSED from the first upstream must not stop the walk"
    );
    assert_eq!(
        got, answer,
        "the healthy second upstream's answer is what reaches the client"
    );
}

/// SERVFAIL is soft in the same way: the walk goes on and the healthy upstream's answer wins.
#[tokio::test]
async fn servfail_first_upstream_does_not_end_the_walk() {
    let query = build_query(0x202, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let soft_fail = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail");
    let answer = upstream_response(&query, 0, 1, b"the real answer");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[
            (first, Some((first, soft_fail))),
            (second, Some((second, answer.clone()))),
        ],
        &query,
        fallback,
    )
    .await;

    assert_eq!(asked, vec![first, second], "SERVFAIL is a soft error too");
    assert_eq!(
        got, answer,
        "the second upstream's answer reaches the client"
    );
}

/// An RCODE that is *not* soft is an answer: NXDOMAIN ends the walk where it is found, and the
/// upstreams after it are never asked. (Making everything soft would turn a legitimate
/// "no such name" into a needless extra round trip — and, with a second refusing upstream, into
/// a different answer entirely.)
#[tokio::test]
async fn nxdomain_ends_the_walk_at_the_first_upstream() {
    let query = build_query(0x203, &["nope", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let nxdomain = upstream_response(&query, 3, 0, b"no such name");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[
            (first, Some((first, nxdomain.clone()))),
            (
                second,
                Some((second, upstream_response(&query, 0, 1, b"late"))),
            ),
        ],
        &query,
        fallback,
    )
    .await;

    assert_eq!(asked, vec![first], "NXDOMAIN is an answer: stop asking");
    assert_eq!(got, nxdomain, "and it is what the client gets");
}

/// When every upstream refuses, the client gets the FIRST refusal, byte for byte — not the
/// caller's synthesized SERVFAIL. The upstream's own bytes can carry an RFC 8914 extended DNS
/// error explaining the refusal; a locally built packet throws that away.
#[tokio::test]
async fn every_upstream_refusing_returns_the_first_refusal_verbatim() {
    let query = build_query(0x204, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let first_refusal =
        upstream_response(&query, RCODE_REFUSED, 0, b"first refusal + extended error");
    let second_refusal = upstream_response(&query, RCODE_REFUSED, 0, b"second refusal");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[
            (first, Some((first, first_refusal.clone()))),
            (second, Some((second, second_refusal.clone()))),
        ],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(
        asked,
        vec![first, second],
        "every upstream is given its turn"
    );
    assert_eq!(
        got, first_refusal,
        "an all-refused forward relays the first upstream's own REFUSED bytes"
    );
    assert_ne!(
        got, fallback,
        "the synthesized SERVFAIL must not replace an upstream's own response"
    );
    assert_ne!(got, second_refusal, "the FIRST refusal is the one kept");
}

/// The first *soft* response is the one kept whichever code it carried: a SERVFAIL followed by a
/// REFUSED relays the upstream's own SERVFAIL, extended error and all, rather than the
/// synthesized one the caller supplied.
#[tokio::test]
async fn every_upstream_soft_failing_returns_the_upstream_servfail_not_the_fallback() {
    let query = build_query(0x205, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let upstream_servfail = upstream_response(
        &query,
        RCODE_SERVFAIL,
        0,
        b"upstream servfail + extended error",
    );
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"second refusal");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk(
        &[
            (first, Some((first, upstream_servfail.clone()))),
            (second, Some((second, refusal))),
        ],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(
        got, upstream_servfail,
        "the upstream's own SERVFAIL is relayed verbatim, keeping any extended DNS error"
    );
    assert_ne!(got, fallback, "not the locally synthesized SERVFAIL");
}

/// A first REFUSED is relayed only when every failure was a refusal. When a later upstream
/// answered SERVFAIL, Go's tally has seen a non-refusal and the first failure is not a SERVFAIL,
/// so the client gets the synthesized SERVFAIL — neither the refusal nor the later SERVFAIL.
#[tokio::test]
async fn refusal_then_servfail_returns_the_fallback_not_the_refusal() {
    let query = build_query(0x20a, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"first refusal");
    let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[
            (first, Some((first, refusal.clone()))),
            (second, Some((second, servfail.clone()))),
        ],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(asked, vec![first, second]);
    assert_eq!(
        got, fallback,
        "a SERVFAIL anywhere means the first REFUSED is not what the client is told"
    );
    assert_ne!(got, refusal);
    assert_ne!(got, servfail, "only a FIRST failure's SERVFAIL is relayed");
}

/// The same when the later upstream said nothing at all: a timeout is a non-refusal failure, so
/// the first REFUSED gives way to the synthesized SERVFAIL.
#[tokio::test]
async fn refusal_then_silent_upstream_returns_the_fallback_not_the_refusal() {
    let query = build_query(0x20b, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"first refusal");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[(first, Some((first, refusal.clone()))), (second, None)],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(asked, vec![first, second]);
    assert_eq!(got, fallback, "a silent upstream is not a refusal");
}

/// When the first failure is a silence, a later upstream's SERVFAIL is not relayed either: Go
/// relays an upstream's bytes only when the FIRST error carries them.
#[tokio::test]
async fn silent_upstream_then_servfail_returns_the_fallback() {
    let query = build_query(0x20c, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk(
        &[(first, None), (second, Some((second, servfail.clone())))],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(got, fallback);
    assert_ne!(got, servfail);
}

/// A lone upstream that refuses still has its refusal relayed: with nothing else to wait for,
/// treating REFUSED as soft changes nothing about what the client is told.
#[tokio::test]
async fn lone_refusing_upstream_still_has_its_refusal_relayed() {
    let query = build_query(0x206, &["api", "example", "com"], 1, 1);
    let only = upstream_addr(1);
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) =
        run_forward_walk(&[(only, Some((only, refusal.clone())))], &query, fallback).await;

    assert_eq!(asked, vec![only]);
    assert_eq!(
        got, refusal,
        "a single upstream's REFUSED is the client's answer"
    );
}

/// The anti-poisoning check still runs BEFORE any of the soft-error handling: a datagram whose
/// transaction id is not the one we asked with is discarded outright and never remembered as
/// "the first REFUSED", so an off-path injector cannot plant the response an all-refused forward
/// ends up relaying.
#[tokio::test]
async fn wrong_transaction_id_response_is_discarded_not_remembered_as_a_soft_error() {
    let query = build_query(0x207, &["api", "example", "com"], 1, 1);
    let only = upstream_addr(1);
    let mut poisoned = upstream_response(&query, RCODE_REFUSED, 0, b"injected");
    poisoned[0] ^= 0xFF; // a transaction id we never asked with
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk(
        &[(only, Some((only, poisoned.clone())))],
        &query,
        fallback.clone(),
    )
    .await;

    assert_ne!(
        got, poisoned,
        "a mismatched transaction id must never be relayed"
    );
    assert_eq!(
        got, fallback,
        "with the datagram discarded nothing answered, so the synthesized fallback stands"
    );
}

/// The same for the source check: a well-formed REFUSED that echoes the question and the
/// transaction id but arrives from an address we did not query is discarded before it can become
/// the forward's remembered soft error.
#[tokio::test]
async fn off_path_source_response_is_discarded_not_remembered_as_a_soft_error() {
    let query = build_query(0x208, &["api", "example", "com"], 1, 1);
    let (only, off_path) = (upstream_addr(1), upstream_addr(9));
    let poisoned = upstream_response(&query, RCODE_REFUSED, 0, b"injected");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk(
        &[(only, Some((off_path, poisoned.clone())))],
        &query,
        fallback.clone(),
    )
    .await;

    assert_ne!(
        got, poisoned,
        "a datagram from an unqueried source must never be relayed"
    );
    assert_eq!(
        got, fallback,
        "with the datagram discarded nothing answered, so the synthesized fallback stands"
    );
}

/// An upstream that says nothing at all (timeout, bind/send/recv failure) is simply skipped, and
/// the next upstream's answer is what the client gets.
#[tokio::test]
async fn silent_upstream_is_skipped_for_the_next_one() {
    let query = build_query(0x209, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let answer = upstream_response(&query, 0, 1, b"the real answer");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[(first, None), (second, Some((second, answer.clone())))],
        &query,
        fallback,
    )
    .await;

    assert_eq!(asked, vec![first, second]);
    assert_eq!(got, answer);
}

/// A REFUSED is relayed only when EVERY upstream refused. Once a later upstream SERVFAILs, the
/// forward did not fail by policy alone, and Go's forwarder answers SERVFAIL: its first error is
/// not a SERVFAIL response, so it synthesizes one rather than relaying the refusal.
#[tokio::test]
async fn refusal_then_servfail_is_the_fallback_not_the_refusal() {
    let query = build_query(0x20A, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
    let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[
            (first, Some((first, refusal.clone()))),
            (second, Some((second, servfail.clone()))),
        ],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(asked, vec![first, second]);
    assert_eq!(
        got, fallback,
        "a refusal mixed with a SERVFAIL is a SERVFAIL"
    );
    assert_ne!(got, refusal, "the first refusal must not be relayed");
    assert_ne!(
        got, servfail,
        "nor a later SERVFAIL that was not the first failure"
    );
}

/// The same when the later upstream never answers: a transport failure is not a refusal, so the
/// forward is no longer "every upstream refused" and the client gets the SERVFAIL fallback.
#[tokio::test]
async fn refusal_then_silence_is_the_fallback_not_the_refusal() {
    let query = build_query(0x20B, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[(first, Some((first, refusal.clone()))), (second, None)],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(asked, vec![first, second]);
    assert_eq!(got, fallback, "a refusal then no answer is a SERVFAIL");
}

/// A datagram the anti-poisoning check discards counts as a non-refusal failure too (Go's
/// transaction-id mismatch is an error that is not `errRefused`), so it also stops an earlier
/// refusal from being relayed.
#[tokio::test]
async fn refusal_then_mismatched_response_is_the_fallback_not_the_refusal() {
    let query = build_query(0x20C, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
    let mut mismatched = upstream_response(&query, RCODE_REFUSED, 0, b"wrong txid");
    mismatched[0] ^= 0xFF;
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk(
        &[
            (first, Some((first, refusal))),
            (second, Some((second, mismatched))),
        ],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(got, fallback);
}

/// An upstream SERVFAIL is relayed only when it was the FIRST failure. After an upstream that
/// never answered, Go's first error is a transport error, not a SERVFAIL response, so it
/// synthesizes the SERVFAIL rather than relaying the later upstream's.
#[tokio::test]
async fn silence_then_servfail_is_the_fallback_not_the_upstream_servfail() {
    let query = build_query(0x20D, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[(first, None), (second, Some((second, servfail.clone())))],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(asked, vec![first, second]);
    assert_eq!(got, fallback);
    assert_ne!(got, servfail);
}

/// The mirror of the case above, and the only branch that still relays an upstream's bytes once
/// a non-refusal has been seen: the FIRST failure is an upstream SERVFAIL and the second
/// upstream is silent. The held SERVFAIL is relayed verbatim, so its RFC 8914 extended DNS error
/// survives rather than being thrown away for the synthesized one.
///
/// No other test reaches that branch with `saw_non_refused` set by an upstream that sent
/// nothing at all, so this one pins that a later failure carrying no bytes neither replaces the
/// held SERVFAIL nor demotes the forward to `fallback`.
#[tokio::test]
async fn servfail_then_silent_upstream_relays_the_upstream_servfail() {
    let query = build_query(0x20e, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"first servfail");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk(
        &[(first, Some((first, servfail.clone()))), (second, None)],
        &query,
        fallback,
    )
    .await;

    assert_eq!(
        asked,
        vec![first, second],
        "the walk must ask both upstreams"
    );
    assert_eq!(
        got, servfail,
        "the first failure's own SERVFAIL bytes are relayed, not the synthesized fallback"
    );
}

/// An upstream's own soft error is relayed as it was read, as Go relays `rcodeResponseError.res`:
/// no `TC` for the client's advertised size. This query advertises no EDNS size, so a client
/// limit of 512 applies to an *answer*; a REFUSED padded past it — as a long RFC 8914 extended
/// error text would pad it — still reaches the client whole and with `TC` clear.
#[tokio::test]
async fn a_relayed_soft_error_is_not_marked_truncated_for_the_client_size() {
    let query = build_query(0x41A, &["example", "com"], 1, 1);
    let only = upstream_addr(1);
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, &[0xEE; 700]);
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk(
        &[(only, Some((only, refusal.clone())))],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(got, refusal, "relayed byte for byte");
    assert_eq!(got[2] & 0x02, 0, "TC clear, as Go sends it");

    // The one bound kept is the datagram's, and it is Go's own for the UDP hop: `sendUDP` cuts
    // what it read to `maxResponseBytes` before the RCODE switch returns — without setting TC.
    let mut full_ring = upstream_response(&query, RCODE_SERVFAIL, 0, b"");
    full_ring.resize(MAX_UPSTREAM_RESPONSE + 1, 0xEE);
    let (got, _asked) =
        run_forward_walk(&[(only, Some((only, full_ring.clone())))], &query, fallback).await;

    assert_eq!(
        got,
        full_ring[..MAX_UPSTREAM_RESPONSE],
        "cut to one datagram"
    );
    assert_eq!(got[2] & 0x02, 0, "and still not marked truncated");
}

/// Off a datagram entirely — fetched over TCP for a TCP client — a relayed soft error is not cut
/// at all.
#[test]
fn a_soft_error_fetched_over_tcp_for_a_tcp_client_is_relayed_whole() {
    let query = build_query(0x41B, &["example", "com"], 1, 1);
    let mut big = upstream_response(&query, RCODE_SERVFAIL, 0, b"");
    big.resize(MAX_UPSTREAM_RESPONSE + 5000, 0xEE);

    let out = relay_soft_error(
        UpstreamAnswer {
            from: upstream_addr(1),
            resp: big.clone(),
            via: UpstreamTransport::Tcp,
        },
        ClientTransport::Tcp,
    );
    assert_eq!(out, big);
}

/// A discarded datagram counts as a non-refusal failure whatever it claims to carry: a spoofed
/// NOERROR answer with a transaction id we never asked with is neither relayed nor mistaken for
/// the walk's end, and still stops an earlier refusal from being relayed.
#[tokio::test]
async fn refusal_then_discarded_answer_is_the_fallback_not_the_refusal() {
    let query = build_query(0x20E, &["api", "example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"first refusal");
    let mut poisoned = upstream_response(&query, 0, 1, b"injected");
    poisoned[0] ^= 0xFF; // a transaction id we never asked with
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk(
        &[
            (first, Some((first, refusal))),
            (second, Some((second, poisoned))),
        ],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(got, fallback);
}

#[test]
fn longest_suffix_route_wins() {
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("example".to_string(), vec![udp("10.0.0.1:53")]);
    routes.insert("corp.example".to_string(), vec![udp("10.0.0.2:53")]);
    let view = view_with_routes(routes, vec![], vec![]);
    let buf = build_query(0x101, &["api", "corp", "example"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("10.0.0.2:53".parse().unwrap())],
                "longer suffix wins"
            );
        }
        Decision::Reply(_) => panic!("expected forward"),
    }
}

#[test]
fn negative_route_is_nxdomain_not_forwarded() {
    // An empty upstream list is a negative route: fail closed, never forward.
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("blocked.example".to_string(), vec![]);
    let view = view_with_routes(routes, vec![udp("8.8.8.8:53")], vec![]);
    let buf = build_query(0x102, &["x", "blocked", "example"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(rcode, 3, "NxDomain: negative route is not forwarded");
        }
        Decision::Forward { .. } => panic!("negative route must not forward"),
    }
}

#[test]
fn unrouted_name_forwards_to_fallback_then_global() {
    // No route matches: fallback resolvers are preferred over global resolvers.
    let view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("8.8.8.8:53")],
        vec![udp("1.1.1.1:53")],
    );
    let buf = build_query(0x103, &["example", "com"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())],
                "fallback preferred"
            );
        }
        Decision::Reply(_) => panic!("expected forward to fallback"),
    }
}

#[test]
fn unrouted_name_forwards_to_global_when_no_fallback() {
    let view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("8.8.8.8:53")],
        vec![],
    );
    let buf = build_query(0x104, &["example", "com"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap())]
            );
        }
        Decision::Reply(_) => panic!("expected forward to global resolver"),
    }
}

#[test]
fn tailnet_name_is_never_forwarded() {
    // Anti-leak: a name under a tailnet search domain that has no overlay match must fail
    // closed to NXDOMAIN, never leak to an upstream resolver, even with resolvers configured.
    let view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("8.8.8.8:53")],
        vec![udp("1.1.1.1:53")],
    );
    // "ghost.user.ts.net" is under the tailnet suffix but matches no peer.
    let buf = build_query(0x105, &["ghost", "user", "ts", "net"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(rcode, 3, "NxDomain: tailnet name not leaked upstream");
        }
        Decision::Forward { .. } => panic!("tailnet name must never be forwarded"),
    }
}

#[test]
fn no_resolvers_off_tailnet_is_servfail_not_nxdomain() {
    // No route, no resolvers: an OFF-tailnet name cannot be forwarded. Go answers SERVFAIL
    // (forwarder.go:1207 "no upstream resolvers set, returning SERVFAIL"), NOT NXDOMAIN — a
    // cacheable non-existence for a real name we merely couldn't forward would poison downstream
    // stub caches. We still never forward (the name does not leak); we just soft-fail.
    let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
    let buf = build_query(0x106, &["example", "com"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(
                rcode, 2,
                "ServFail: off-tailnet name with no upstream to forward to"
            );
        }
        Decision::Forward { .. } => panic!("must not forward with no resolvers"),
    }
}

#[test]
fn route_with_only_ipv6_upstreams_off_tailnet_is_servfail() {
    // A split-DNS route exists but every resolver is IPv6 (filtered out under the IPv4-only
    // egress): we have a route yet nowhere to forward. That is an inability to forward an
    // off-tailnet name, so SERVFAIL (soft), not a fabricated NXDOMAIN.
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("corp.example".to_string(), vec![udp("[2001:db8::53]:53")]);
    let view = view_with_routes(routes, vec![], vec![]);
    let buf = build_query(0x108, &["host", "corp", "example"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(
                rcode, 2,
                "ServFail: route's resolvers all filtered out (IPv6-only), cannot forward"
            );
        }
        Decision::Forward { .. } => panic!("must not forward when all upstreams are filtered"),
    }
}

/// The SERVFAIL this node synthesizes is Go's `servfailResponse`: the query's own header with
/// QR, AA and RCODE set, and nothing else changed. RA stays as the client sent it — clear, for
/// the RD=1 query every stub resolver sends — where a locally built answer would set it; the
/// AD and CD bits and the opcode survive; Z is dropped. The same bytes stand in both for "no
/// upstream to ask" and, as the forward's fallback, for "every upstream failed".
#[test]
fn a_synthesized_servfail_copies_the_query_header_as_go_does() {
    let mut buf = build_query(0x10A, &["example", "com"], 1, 1);
    buf[2] = 0x01; // RD
    buf[3] = 0x70; // Z | AD | CD, RA clear
    let check = |resp: &[u8], what: &str| {
        assert_eq!(&resp[..2], &buf[..2], "{what}: the query's id");
        assert_eq!(
            resp[2], 0x85,
            "{what}: QR | AA | RD — nothing else in the high byte"
        );
        assert_eq!(
            resp[3], 0x32,
            "{what}: AD | CD as sent, RA not set, Z dropped, RCODE = SERVFAIL"
        );
        assert_eq!(&resp[4..6], &[0, 1], "{what}: one question, echoed");
        assert_eq!(&resp[6..12], &[0; 6], "{what}: no other records");
        assert_eq!(&resp[12..], &buf[12..], "{what}: the question as asked");
    };

    let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => check(&resp, "no upstream"),
        Decision::Forward { .. } => panic!("must not forward with no resolvers"),
    }

    let view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("192.0.2.53:53")],
        vec![],
    );
    match decide(&view, &buf).expect("decides") {
        Decision::Forward { servfail, .. } => check(&servfail, "forward fallback"),
        Decision::Reply(_) => panic!("an off-tailnet name with a resolver is forwarded"),
    }

    // A non-QUERY opcode and a TC bit on the query are copied too.
    buf[2] = 0x13; // opcode 2 (STATUS) | TC | RD
    let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => assert_eq!(resp[2], 0x80 | 0x10 | 0x04 | 0x03),
        Decision::Forward { .. } => panic!("must not forward with no resolvers"),
    }
}

#[test]
fn overlay_match_wins_over_forwarding() {
    // A known peer name resolves authoritatively even when upstream resolvers are configured.
    let mut db = PeerDb::default();
    db.upsert(&test_node());
    let view = DnsView {
        cfg: DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_string()],
            resolvers: vec![udp("8.8.8.8:53")],
            ..Default::default()
        },
        peers: Some(Arc::new(db)),
        self_node: None,
        exit_doh: None,
        enable_ipv6: false,
        accept_dns: true,
        ..Default::default()
    };
    let buf = build_query(0x107, &["host", "user", "ts", "net"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, ancount) = parse_header(&resp);
            assert_eq!(rcode, 0, "authoritative answer wins");
            assert_eq!(ancount, 1);
        }
        _ => panic!("expected authoritative reply"),
    }

    // In TUN mode with `--accept-dns=false`, tailnet names still resolve via 100.100.100.100,
    // while off-tailnet names are refused without forwarding.
    let mut unaccepted_tun = view.clone();
    unaccepted_tun.accept_dns = false;
    unaccepted_tun.serve_tailnet_when_unaccepted = true;
    match decide(&unaccepted_tun, &buf).expect("decides tailnet query") {
        Decision::Reply(resp) => {
            let (_, rcode, ancount) = parse_header(&resp);
            assert_eq!(rcode, 0);
            assert_eq!(ancount, 1);
        }
        _ => panic!("expected authoritative tailnet reply when accept_dns=false in TUN mode"),
    }
    let off_tailnet = build_query(0x108, &["example", "com"], 1, 1);
    match decide(&unaccepted_tun, &off_tailnet).expect("decides off-tailnet query") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(
                rcode, 5,
                "off-tailnet query must return REFUSED when accept_dns=false"
            );
        }
        _ => panic!("must not forward off-tailnet query when accept_dns=false"),
    }
}

#[test]
fn ipv6_reverse_ptr_is_nxdomain_not_forwarded() {
    // Anti-leak: an `ip6.arpa` reverse PTR for a tailnet ULA (fd7a:…) must fail closed to
    // NXDOMAIN, never be forwarded — even with an upstream resolver configured. This fork is
    // IPv4-only on the tailnet; forwarding would reveal that a v6 address was probed.
    let view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("8.8.8.8:53")],
        vec![udp("1.1.1.1:53")],
    );
    // Reverse name for fd7a::1 (nibble-reversed) under ip6.arpa. The exact nibble labels don't
    // matter to the guard — any name ending in ip6.arpa must fail closed.
    let labels = vec![
        "1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
        "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "a", "7", "d", "f", "ip6", "arpa",
    ];
    let buf = build_query(0x200, &labels, 12, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Reply(resp) => {
            let (_, rcode, _) = parse_header(&resp);
            assert_eq!(
                rcode, 3,
                "NxDomain: ip6.arpa reverse must not leak upstream"
            );
        }
        Decision::Forward { .. } => panic!("ip6.arpa PTR must never be forwarded"),
    }
}

/// Both transports a client can reach this node over, for the race rules that hold for either.
const BOTH_CLIENTS: [ClientTransport; 2] = [ClientTransport::Udp, ClientTransport::Tcp];

/// A UDP hop that hears nothing and gives up the way [`ask_upstream_udp`] does: after
/// [`UPSTREAM_TIMEOUT`], with `None`. A resolver whose UDP path drops or stalls.
async fn silent_udp_hop() -> Option<(SocketAddr, Vec<u8>)> {
    tokio::time::sleep(UPSTREAM_TIMEOUT).await;
    None
}

/// The retry this module exists for: an upstream answer with the `TC` bit set is re-asked over
/// TCP, and the TCP answer — not the truncated datagram — is what the walk relays.
///
/// Two of Go's bounds are pinned here alongside it. The retry goes to the **same** resolver
/// (walking on would hand the query to a resolver the first one already answered), which is why
/// this asserts on `from`; and it re-sends the **same** query, which is why the TCP hop records
/// the bytes it was asked for.
#[tokio::test]
async fn a_truncated_udp_answer_is_retried_over_tcp_to_the_same_resolver() {
    let query = build_query(0x400, &["big", "example", "com"], 16, 1);
    let upstream = upstream_addr(1);
    // What the UDP hop can carry: the resolver cut the record set and said so.
    let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
    truncated[2] |= 0x02; // TC
    // What TCP can carry: the whole set, far past what any datagram here could hold.
    let whole = upstream_response(&query, 0, 40, &[0xAB; 8000]);

    for client in BOTH_CLIENTS {
        let retries = std::cell::Cell::new(0);
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, truncated.clone()))),
            || {
                retries.set(retries.get() + 1);
                std::future::ready(Some(whole.clone()))
            },
        )
        .await
        .expect("the upstream answered");

        assert_eq!(
            answer.resp, whole,
            "{client:?}: the TCP answer replaces the truncated datagram"
        );
        assert_eq!(
            answer.via,
            UpstreamTransport::Tcp,
            "{client:?}: and is labelled as having come over TCP, so the relay cap knows not to \
             chop it"
        );
        assert_eq!(
            answer.from, upstream,
            "{client:?}: the retry goes to the SAME resolver, never on to the next one"
        );
        assert_eq!(
            retries.get(),
            1,
            "{client:?}: one retry, not one per upstream and not one per attempt"
        );
    }
}

/// Go falls back to the truncated UDP response when the TCP retry fails, rather than to
/// SERVFAIL. A truncated answer still has an intact header and question and a `TC` bit the stub
/// resolver can act on; a synthesized failure is strictly less than we already had.
#[tokio::test]
async fn a_failed_tcp_retry_relays_the_truncated_udp_answer() {
    let query = build_query(0x401, &["big", "example", "com"], 16, 1);
    let upstream = upstream_addr(1);
    let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
    truncated[2] |= 0x02; // TC

    for client in BOTH_CLIENTS {
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, truncated.clone()))),
            // The resolver refused the connection, reset it, or never framed an answer.
            || std::future::ready(None),
        )
        .await
        .expect("a failed retry must not lose the answer we already had");

        assert_eq!(
            answer.resp, truncated,
            "{client:?}: the truncated UDP answer is relayed, not a synthesized failure"
        );
        assert_eq!(
            answer.via,
            UpstreamTransport::Udp,
            "{client:?}: and it is still a datagram answer, so the relay cap still applies to it"
        );
    }
}

/// A reply that fit is never retried: the retry exists for the answer that did not, and for
/// nothing else. For a UDP client, whose UDP hop has the resolver to itself for
/// [`UDP_RACE_TIMEOUT`], a prompt answer that fit means no TCP connection at all — one per
/// forwarded query would double the work this node makes every upstream resolver do.
#[tokio::test]
async fn an_answer_that_is_not_truncated_is_never_retried() {
    let query = build_query(0x402, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let fits = upstream_response(&query, 0, 1, b"a small answer");

    let retried = std::cell::Cell::new(false);
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        || std::future::ready(Some((upstream, fits.clone()))),
        || {
            retried.set(true);
            std::future::ready(None)
        },
    )
    .await
    .expect("the upstream answered");

    assert!(
        !retried.get(),
        "an untruncated answer must not open a TCP connection"
    );
    assert_eq!(answer.resp, fits);
    assert_eq!(answer.via, UpstreamTransport::Udp);
}

/// A TCP client gets no UDP head start — Go's race timeout is 0 for it — so its TCP hop is
/// already running when the UDP answer lands. An answer that fit still wins: the TCP hop is
/// dropped, not waited for, and its answer never replaces the one UDP brought.
#[tokio::test(start_paused = true)]
async fn a_tcp_client_races_both_hops_and_an_answer_that_fit_still_wins() {
    let query = build_query(0x409, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let fits = upstream_response(&query, 0, 1, b"a small answer");
    let started = tokio::time::Instant::now();

    let tcp_started_at = std::cell::Cell::new(None);
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Tcp,
        TcpRetry::Enabled,
        async || {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((upstream, fits.clone()))
        },
        || {
            tcp_started_at.set(Some(started.elapsed()));
            // A TCP hop still connecting when UDP answers.
            std::future::pending()
        },
    )
    .await
    .expect("the upstream answered");

    assert_eq!(
        tcp_started_at.get(),
        Some(Duration::ZERO),
        "a TCP client's TCP hop starts alongside the UDP hop, not after a head start"
    );
    assert_eq!(answer.resp, fits, "the answer that fit wins the race");
    assert_eq!(answer.via, UpstreamTransport::Udp);
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(100),
        "and the race ends when it lands, without waiting on the TCP hop"
    );
}

/// Behaviour (1) of Go's race: a resolver that never answers over UDP but answers over TCP
/// still resolves — once the UDP hop's head start runs out, not once [`UPSTREAM_TIMEOUT`] does.
/// Before the race, the UDP hop was waited out in full and returned nothing, so the walk moved on
/// to the next resolver or ended in SERVFAIL without TCP ever being tried.
#[tokio::test(start_paused = true)]
async fn a_silent_udp_hop_falls_back_to_tcp_after_the_race_timeout() {
    let query = build_query(0x40A, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let over_tcp = upstream_response(&query, 0, 1, b"answered over tcp");

    for (client, head_start) in [
        (ClientTransport::Udp, UDP_RACE_TIMEOUT),
        (ClientTransport::Tcp, Duration::ZERO),
    ] {
        let started = tokio::time::Instant::now();
        let tcp_started_at = std::cell::Cell::new(None);
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            TcpRetry::Enabled,
            silent_udp_hop,
            || {
                tcp_started_at.set(Some(started.elapsed()));
                std::future::ready(Some(over_tcp.clone()))
            },
        )
        .await
        .expect("a resolver that answers over TCP resolves");

        assert_eq!(answer.resp, over_tcp, "{client:?}");
        assert_eq!(answer.via, UpstreamTransport::Tcp, "{client:?}");
        assert_eq!(answer.from, upstream, "{client:?}: the same resolver");
        assert_eq!(
            tcp_started_at.get(),
            Some(head_start),
            "{client:?}: TCP joins the race when the UDP hop's head start runs out"
        );
        assert!(
            started.elapsed() < UPSTREAM_TIMEOUT,
            "{client:?}: the answer must not wait out the UDP hop's own timeout ({:?})",
            started.elapsed()
        );
    }
}

/// A UDP hop that has already **failed** does not sit out its head start: Go's `Race.Start`
/// starts the fallback the moment the first function returns an error, and so does this.
#[tokio::test(start_paused = true)]
async fn a_failed_udp_hop_starts_tcp_at_once() {
    let query = build_query(0x40B, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let over_tcp = upstream_response(&query, 0, 1, b"answered over tcp");
    let started = tokio::time::Instant::now();

    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        // Bind or send failed: nothing will come back.
        || std::future::ready(None),
        || std::future::ready(Some(over_tcp.clone())),
    )
    .await
    .expect("the TCP hop answered");

    assert_eq!(answer.resp, over_tcp);
    assert_eq!(answer.via, UpstreamTransport::Tcp);
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "no head start is waited out for a hop that already failed"
    );

    // And when both hops fail there is no answer, so the walk moves on.
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        || std::future::ready(None),
        || std::future::ready(None),
    )
    .await;
    assert!(answer.is_err(), "both hops failed: nothing to relay");
}

/// The race is symmetric: a TCP hop that fails first leaves it to the UDP hop, which is waited
/// for rather than abandoned.
#[tokio::test(start_paused = true)]
async fn a_failed_tcp_hop_leaves_the_race_to_the_udp_hop() {
    let query = build_query(0x40C, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let over_udp = upstream_response(&query, 0, 1, b"answered over udp");

    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Tcp,
        TcpRetry::Enabled,
        async || {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Some((upstream, over_udp.clone()))
        },
        || std::future::ready(None),
    )
    .await
    .expect("the UDP hop answered after the TCP hop failed");

    assert_eq!(answer.resp, over_udp);
    assert_eq!(answer.via, UpstreamTransport::Udp);
}

/// The race sits inside the walk, not beside it: a first resolver that is silent over UDP but
/// answers over TCP is the resolver that answers. The walk never reaches the second one, and the
/// client has its answer after the head start, not after the UDP hop's full timeout.
#[tokio::test(start_paused = true)]
async fn a_resolver_silent_over_udp_answers_the_walk_over_tcp() {
    let query = build_query(0x40D, &["example", "com"], 1, 1);
    let first = upstream_addr(1);
    let second = upstream_addr(2);
    let over_tcp = upstream_response(&query, 0, 1, b"the first resolver over tcp");
    let started = tokio::time::Instant::now();

    let asked = std::cell::RefCell::new(Vec::new());
    let response = forward_walk(
        &[first, second],
        &query,
        servfail_response(),
        ClientTransport::Udp,
        |upstream| {
            asked.borrow_mut().push(upstream);
            let over_tcp = over_tcp.clone();
            race_udp_and_tcp(
                upstream,
                &query,
                ClientTransport::Udp,
                TcpRetry::Enabled,
                silent_udp_hop,
                move || std::future::ready(Some(over_tcp)),
            )
        },
    )
    .await;

    assert_eq!(response, over_tcp);
    assert_eq!(
        asked.into_inner(),
        vec![first],
        "the resolver that answered over TCP ends the walk"
    );
    assert_eq!(started.elapsed(), UDP_RACE_TIMEOUT);
}

/// The other way an answer did not fit: the upstream sent one this forwarder cannot relay in a
/// single datagram ([`MAX_UPSTREAM_RESPONSE`]), with `TC` clear because it fit the resolver's
/// own idea of a datagram. [`cap_response`] is about to cut it and set `TC` — so the retry has
/// to fire on it too, or that name resolves only ever as a cut answer. Go detects the same
/// case by reading into a `maxResponseBytes+1` buffer and setting `TC` on the reply it hands
/// its own truncation check.
#[tokio::test]
async fn an_oversize_answer_is_retried_even_with_tc_clear() {
    let query = build_edns_query(0x407, &["big", "example", "com"], 16, 1, 4096);
    let upstream = upstream_addr(1);
    // The one oversize datagram the netstack's 4096-byte receive ring can deliver, TC clear.
    let mut full_ring = upstream_response(&query, 0, 1, b"");
    full_ring.resize(MAX_UPSTREAM_RESPONSE + 1, 0xAB);
    assert_eq!(
        full_ring[2] & 0x02,
        0,
        "the upstream did not mark it truncated"
    );
    let whole = upstream_response(&query, 0, 40, &[0xAB; 8000]);

    for client in BOTH_CLIENTS {
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, full_ring.clone()))),
            || std::future::ready(Some(whole.clone())),
        )
        .await
        .expect("the upstream answered");

        assert_eq!(
            answer.resp, whole,
            "{client:?}: an answer too big for one datagram is re-asked over TCP, TC bit or no \
             TC bit"
        );
        assert_eq!(answer.via, UpstreamTransport::Tcp);
    }
}

/// `dns-forwarder-disable-tcp-retries` is the TCP hop's **off** switch, and the polarity is the
/// whole point: a node control never set it on keeps using TCP. Read from the self node through
/// the view, and honoured at the one place that would open the connection — on **every** arm of
/// the race: not for a truncated answer, not for a silent UDP hop once its head start runs out,
/// and not alongside UDP for a TCP client.
#[tokio::test(start_paused = true)]
async fn the_node_attribute_turns_the_tcp_retry_off() {
    let mut view = view_with_peer();
    assert_eq!(
        view.upstream_tcp_retry(),
        TcpRetry::Enabled,
        "no self node yet ⇒ the retry is on, because on is the default"
    );

    let mut node = test_node();
    view.self_node = Some(node.clone());
    assert_eq!(
        view.upstream_tcp_retry(),
        TcpRetry::Enabled,
        "a self node without the attribute ⇒ still on"
    );

    node.cap_map
        .insert("dns-forwarder-disable-tcp-retries".to_string(), vec![]);
    view.self_node = Some(node);
    assert_eq!(
        view.upstream_tcp_retry(),
        TcpRetry::Disabled,
        "the attribute control sets is what turns it off"
    );

    let query = build_query(0x403, &["big", "example", "com"], 16, 1);
    let upstream = upstream_addr(1);
    let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
    truncated[2] |= 0x02; // TC

    for client in BOTH_CLIENTS {
        // With it off, a truncated answer is relayed as it came — no TCP connection at all.
        let retried = std::cell::Cell::new(false);
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            view.upstream_tcp_retry(),
            || std::future::ready(Some((upstream, truncated.clone()))),
            || {
                retried.set(true);
                std::future::ready(None)
            },
        )
        .await
        .expect("the upstream answered");

        assert!(
            !retried.get(),
            "{client:?}: the attribute must stop the TCP retry being made at all"
        );
        assert_eq!(
            answer.resp, truncated,
            "{client:?}: relayed truncated, as control asked"
        );
        assert_eq!(answer.via, UpstreamTransport::Udp);

        // And a UDP hop that never answers is waited out, not raced: no fallback either.
        let started = tokio::time::Instant::now();
        let raced = std::cell::Cell::new(false);
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            view.upstream_tcp_retry(),
            silent_udp_hop,
            || {
                raced.set(true);
                std::future::ready(Some(truncated.clone()))
            },
        )
        .await;

        assert!(
            !raced.get(),
            "{client:?}: the attribute must keep the TCP hop out of the race too"
        );
        assert!(answer.is_err(), "{client:?}: UDP said nothing, so nothing");
        assert_eq!(
            started.elapsed(),
            UPSTREAM_TIMEOUT,
            "{client:?}: the UDP hop runs to its own timeout, as it did before the race"
        );
    }
}

/// An off-path injector must not be able to buy a TCP connection to a resolver with a datagram
/// it forged. A `TC`-marked datagram from the wrong source, or one that does not echo the
/// question we asked, is relayed to [`forward_walk`] exactly as before — which discards it — and
/// costs no connection on the way.
#[tokio::test]
async fn a_forged_truncated_datagram_does_not_buy_a_tcp_connection() {
    let query = build_query(0x404, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);

    let retried = std::cell::Cell::new(false);
    let mut tcp_hop = || {
        retried.set(true);
        std::future::ready(None)
    };

    let mut from_elsewhere = upstream_response(&query, 0, 1, b"injected");
    from_elsewhere[2] |= 0x02; // TC
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        || std::future::ready(Some((upstream_addr(9), from_elsewhere.clone()))),
        &mut tcp_hop,
    )
    .await
    .expect("the datagram is still handed on for the walk to discard");
    assert!(
        !retried.get(),
        "a datagram from the wrong source must not be retried"
    );
    assert_eq!(answer.via, UpstreamTransport::Udp);

    let other_question = build_query(0x404, &["other", "example", "com"], 1, 1);
    let mut wrong_question = upstream_response(&other_question, 0, 1, b"injected");
    wrong_question[2] |= 0x02; // TC
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        || std::future::ready(Some((upstream, wrong_question.clone()))),
        &mut tcp_hop,
    )
    .await
    .expect("the datagram is still handed on for the walk to discard");
    assert!(
        !retried.get(),
        "a datagram answering another question must not be retried"
    );
    assert_eq!(answer.via, UpstreamTransport::Udp);
}

/// Where the TCP hop is already running — a TCP client's, which starts with the UDP hop — a
/// forged datagram does not end the race either: it is not an answer, so the resolver's own
/// TCP answer is what comes back.
#[tokio::test]
async fn a_forged_datagram_does_not_cut_short_a_running_tcp_hop() {
    let query = build_query(0x40E, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let injected = upstream_response(&query, 0, 1, b"injected");
    let over_tcp = upstream_response(&query, 0, 1, b"the resolver over tcp");

    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Tcp,
        TcpRetry::Enabled,
        || std::future::ready(Some((upstream_addr(9), injected.clone()))),
        || std::future::ready(Some(over_tcp.clone())),
    )
    .await
    .expect("the TCP hop answered");

    assert_eq!(answer.resp, over_tcp);
    assert_eq!(answer.via, UpstreamTransport::Tcp);
}

/// The TCP hop gets the same scrutiny as the datagram, and for a reason the datagram check does
/// not have: the hop that loses this race is **dropped**. A TCP message that does not echo the
/// query is one `forward_walk` will discard, so letting it win takes the UDP answer down with
/// it — the future is cancelled and the answer never arrives — and a query that resolves over
/// UDP comes back SERVFAIL instead. Scored as a failed hop, the race stays with UDP.
#[tokio::test(start_paused = true)]
async fn a_mismatched_tcp_answer_leaves_the_race_to_the_udp_hop() {
    let query = build_query(0x410, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let over_udp = upstream_response(&query, 0, 1, b"the resolver over udp");
    // A resolver answering a question we never asked, framed over the connection we opened for
    // this one: `response_matches_query` is what tells the two apart.
    let other_question = build_query(0x410, &["other", "example", "com"], 1, 1);
    let mismatched = upstream_response(&other_question, 0, 1, b"an answer to something else");

    // A TCP client races both hops from the start, so the mismatched message is ready while the
    // UDP hop is still in flight — the case where winning would cost the answer.
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Tcp,
        TcpRetry::Enabled,
        async || {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((upstream, over_udp.clone()))
        },
        || std::future::ready(Some(mismatched.clone())),
    )
    .await
    .expect("the UDP hop's answer must survive a mismatched TCP message");

    assert_eq!(
        answer.resp, over_udp,
        "the mismatched TCP message must not win a race the UDP hop was still running"
    );
    assert_eq!(answer.via, UpstreamTransport::Udp);

    // And with nothing else running, a mismatched message is no answer at all: the walk moves
    // on to the next resolver rather than relaying it.
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        || std::future::ready(None),
        || std::future::ready(Some(mismatched.clone())),
    )
    .await;

    assert!(
        answer.is_err(),
        "a failed UDP hop plus a mismatched TCP message is not an answer"
    );
}

/// The truncation retry has the same hole and the worst outcome of it: a truncated answer is a
/// real answer being *held*, and a mismatched TCP reply that replaced it would lose it outright
/// — the same loss a failed TCP retry is already careful not to cause.
#[tokio::test]
async fn a_mismatched_tcp_retry_relays_the_truncated_udp_answer() {
    let query = build_query(0x411, &["big", "example", "com"], 16, 1);
    let upstream = upstream_addr(1);
    let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
    truncated[2] |= 0x02; // TC
    // Same question, wrong transaction id: a stale answer to the previous query on a reused
    // connection is the everyday way to get one of these without an attacker.
    let mut stale = upstream_response(&query, 0, 40, &[0xAB; 600]);
    stale[0] ^= 0xFF;

    for client in BOTH_CLIENTS {
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, truncated.clone()))),
            || std::future::ready(Some(stale.clone())),
        )
        .await
        .expect("a mismatched retry must not lose the answer we already had");

        assert_eq!(
            answer.resp, truncated,
            "{client:?}: the truncated UDP answer is relayed, not the mismatched TCP message"
        );
        assert_eq!(answer.via, UpstreamTransport::Udp, "{client:?}");
    }
}

/// The other side of the fallback, in the shape of Go's `TestForwarderNetstackUpstream`, which
/// bounds its elapsed time by `udpRaceTimeout`: a resolver whose UDP path works must be answered
/// over UDP, inside [`UDP_RACE_TIMEOUT`], with no TCP hop started. The race would otherwise hide
/// a broken UDP hop behind the right bytes arriving two seconds late over TCP — which is why the
/// clock is checked, not only the bytes.
#[tokio::test(start_paused = true)]
async fn a_working_udp_hop_answers_inside_the_race_timeout_without_tcp() {
    let query = build_query(0x40F, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let over_udp = upstream_response(&query, 0, 1, b"the resolver over udp");
    let started = tokio::time::Instant::now();

    let tcp_started = std::cell::Cell::new(false);
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        async || {
            // A round trip to a resolver that is up.
            tokio::time::sleep(Duration::from_millis(50)).await;
            Some((upstream, over_udp.clone()))
        },
        || {
            tcp_started.set(true);
            std::future::ready(Some(b"never wanted".to_vec()))
        },
    )
    .await
    .expect("the upstream answered");

    assert_eq!(answer.resp, over_udp);
    assert_eq!(answer.via, UpstreamTransport::Udp);
    assert!(
        started.elapsed() < UDP_RACE_TIMEOUT,
        "a working UDP path answers before TCP would ever be tried ({:?})",
        started.elapsed()
    );
    assert!(!tcp_started.get(), "and no TCP connection is opened");
}

/// A SERVFAIL or REFUSED over UDP is a failed hop, not an answer: Go's `sendUDP` returns it as
/// an `rcodeResponseError`, so `Race.Start` starts the TCP hop to the same resolver at once, and
/// that hop's answer is the resolver's answer. Before this, the datagram won the race and the TCP
/// hop was never tried, so a resolver that soft-fails over UDP but answers over TCP did not
/// resolve here.
#[tokio::test(start_paused = true)]
async fn a_udp_soft_error_starts_the_tcp_hop_at_once_and_its_answer_wins() {
    let query = build_query(0x412, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let over_tcp = upstream_response(&query, 0, 1, b"answered over tcp");

    for rcode in [RCODE_SERVFAIL, RCODE_REFUSED] {
        let soft = upstream_response(&query, rcode, 0, b"soft over udp");
        for client in BOTH_CLIENTS {
            let started = tokio::time::Instant::now();
            let tcp_started_at = std::cell::Cell::new(None);
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Enabled,
                || std::future::ready(Some((upstream, soft.clone()))),
                || {
                    tcp_started_at.set(Some(started.elapsed()));
                    std::future::ready(Some(over_tcp.clone()))
                },
            )
            .await
            .expect("the TCP hop answered");

            assert_eq!(
                answer.resp, over_tcp,
                "rcode {rcode}, {client:?}: the TCP answer, not the soft error"
            );
            assert_eq!(answer.via, UpstreamTransport::Tcp);
            assert_eq!(answer.from, upstream, "the same resolver");
            assert_eq!(
                tcp_started_at.get(),
                Some(Duration::ZERO),
                "rcode {rcode}, {client:?}: no head start is waited out after a soft error"
            );
        }
    }
}

/// When both hops soft-fail the resolver has failed, and the failure is Go's joined error read
/// the way `forwardWithDestChan` reads it: refused if EITHER hop refused, and carrying the soft
/// error of the hop that settled first.
#[tokio::test]
async fn both_hops_soft_failing_is_a_failure_carrying_the_first_soft_error() {
    let query = build_query(0x413, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail over udp");
    let refused = upstream_response(&query, RCODE_REFUSED, 0, b"refused over tcp");

    let failure = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Udp,
        TcpRetry::Enabled,
        || std::future::ready(Some((upstream, servfail.clone()))),
        || std::future::ready(Some(refused.clone())),
    )
    .await
    .expect_err("neither hop answered");
    assert!(
        failure.refused,
        "a REFUSED on either hop makes the resolver refused (errors.Is on the joined error)"
    );
    assert_eq!(
        failure.first_soft.map(|soft| soft.resp),
        Some(servfail.clone()),
        "the soft error kept is the first to settle — the UDP hop's SERVFAIL"
    );

    // A soft error and a transport failure: the soft error is all there is to keep, and the
    // resolver is refused only if that soft error is a refusal.
    for (rcode, refused) in [(RCODE_SERVFAIL, false), (RCODE_REFUSED, true)] {
        let soft = upstream_response(&query, rcode, 0, b"soft over udp");
        let failure = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, soft.clone()))),
            || std::future::ready(None),
        )
        .await
        .expect_err("neither hop answered");
        assert_eq!(failure.refused, refused, "rcode {rcode}");
        assert_eq!(failure.first_soft.map(|soft| soft.resp), Some(soft));
    }
}

/// The same rule on the other hop: a SERVFAIL or REFUSED over TCP (Go's `sendTCP` returns it as
/// an `rcodeResponseError`) leaves the race to the UDP hop, which is waited for rather than
/// beaten by the soft error.
#[tokio::test(start_paused = true)]
async fn a_tcp_soft_error_leaves_the_race_to_the_udp_hop() {
    let query = build_query(0x414, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let over_udp = upstream_response(&query, 0, 1, b"answered over udp");
    let soft = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail over tcp");

    // A TCP client races both hops from the start, so the TCP soft error is in while the UDP
    // hop is still in flight.
    let answer = race_udp_and_tcp(
        upstream,
        &query,
        ClientTransport::Tcp,
        TcpRetry::Enabled,
        async || {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((upstream, over_udp.clone()))
        },
        || std::future::ready(Some(soft.clone())),
    )
    .await
    .expect("the UDP hop answered after the TCP hop soft-failed");

    assert_eq!(answer.resp, over_udp);
    assert_eq!(answer.via, UpstreamTransport::Udp);
}

/// A truncated answer held while TCP retries it is not given up for a soft error over TCP: Go's
/// `send` finds the `truncatedResponseError` in the joined error and returns its bytes.
#[tokio::test]
async fn a_soft_tcp_retry_relays_the_truncated_udp_answer() {
    let query = build_query(0x415, &["big", "example", "com"], 16, 1);
    let upstream = upstream_addr(1);
    let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
    truncated[2] |= 0x02; // TC
    let soft = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail over tcp");

    for client in BOTH_CLIENTS {
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            client,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, truncated.clone()))),
            || std::future::ready(Some(soft.clone())),
        )
        .await
        .expect("a soft-failed retry must not lose the answer we already had");

        assert_eq!(answer.resp, truncated, "{client:?}");
        assert_eq!(answer.via, UpstreamTransport::Udp, "{client:?}");
    }
}

/// With the TCP hop switched off, a soft error over UDP is still a failure and not an answer —
/// and no connection is opened to find a better one.
#[tokio::test]
async fn with_tcp_off_a_udp_soft_error_is_a_failure_and_opens_no_connection() {
    let query = build_query(0x416, &["example", "com"], 1, 1);
    let upstream = upstream_addr(1);
    let refused = upstream_response(&query, RCODE_REFUSED, 0, b"refused over udp");

    for client in BOTH_CLIENTS {
        let dialled = std::cell::Cell::new(false);
        let failure = race_udp_and_tcp(
            upstream,
            &query,
            client,
            TcpRetry::Disabled,
            || std::future::ready(Some((upstream, refused.clone()))),
            || {
                dialled.set(true);
                std::future::ready(None)
            },
        )
        .await
        .expect_err("a REFUSED is not an answer");

        assert!(!dialled.get(), "{client:?}: TCP is off");
        assert!(failure.refused, "{client:?}");
        assert_eq!(
            failure.first_soft.map(|soft| soft.resp),
            Some(refused.clone())
        );
    }
}

/// One scripted upstream for [`run_forward_walk_over_both_hops`]: its address, the datagram its
/// UDP hop brings back, and the message its TCP hop brings back (`None` = nothing came back).
type TwoHopUpstream = (SocketAddr, Option<Vec<u8>>, Option<Vec<u8>>);

/// Run the real [`forward_walk`] over the real [`race_udp_and_tcp`] for a UDP client, with both
/// hops of each upstream scripted. Returns the client's bytes and the upstreams asked.
async fn run_forward_walk_over_both_hops(
    script: &[TwoHopUpstream],
    query: &[u8],
    fallback: Vec<u8>,
) -> (Vec<u8>, Vec<SocketAddr>) {
    let upstreams: Vec<SocketAddr> = script.iter().map(|(upstream, ..)| *upstream).collect();
    let asked = std::cell::RefCell::new(Vec::new());

    let response = forward_walk(
        &upstreams,
        query,
        fallback,
        ClientTransport::Udp,
        |upstream| {
            asked.borrow_mut().push(upstream);
            let (_, over_udp, over_tcp) = script
                .iter()
                .find(|(scripted, ..)| *scripted == upstream)
                .cloned()
                .expect("a scripted upstream");
            race_udp_and_tcp(
                upstream,
                query,
                ClientTransport::Udp,
                TcpRetry::Enabled,
                move || std::future::ready(over_udp.map(|resp| (upstream, resp))),
                move || std::future::ready(over_tcp),
            )
        },
    )
    .await;

    (response, asked.into_inner())
}

/// Consequence (1) of the audit: a resolver that soft-fails over UDP but answers over TCP
/// resolves, and the walk never hands the query to a second resolver Go would not have asked.
#[tokio::test]
async fn a_resolver_that_soft_fails_over_udp_but_answers_over_tcp_ends_the_walk() {
    let query = build_query(0x417, &["example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let over_tcp = upstream_response(&query, 0, 1, b"the first resolver over tcp");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    for rcode in [RCODE_SERVFAIL, RCODE_REFUSED] {
        let (got, asked) = run_forward_walk_over_both_hops(
            &[
                (
                    first,
                    Some(upstream_response(&query, rcode, 0, b"soft over udp")),
                    Some(over_tcp.clone()),
                ),
                (
                    second,
                    Some(upstream_response(&query, 0, 1, b"the second resolver")),
                    None,
                ),
            ],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(
            got, over_tcp,
            "rcode {rcode}: the first resolver's TCP answer"
        );
        assert_eq!(
            asked,
            vec![first],
            "rcode {rcode}: the second is never asked"
        );
    }
}

/// Consequence (2): the refused tally counts a refusal on either hop. The second resolver's UDP
/// SERVFAIL is followed by a TCP REFUSED, which Go counts as refused, so every resolver refused
/// and the first refusal is relayed. Scored on the UDP datagram alone, the SERVFAIL made it a
/// non-refusal and the client got the synthesized SERVFAIL instead.
#[tokio::test]
async fn a_refusal_on_either_hop_counts_toward_every_upstream_refusing() {
    let query = build_query(0x418, &["example", "com"], 1, 1);
    let (first, second) = (upstream_addr(1), upstream_addr(2));
    let first_refusal = upstream_response(&query, RCODE_REFUSED, 0, b"first refusal");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, asked) = run_forward_walk_over_both_hops(
        &[
            (first, Some(first_refusal.clone()), None),
            (
                second,
                Some(upstream_response(
                    &query,
                    RCODE_SERVFAIL,
                    0,
                    b"servfail over udp",
                )),
                Some(upstream_response(
                    &query,
                    RCODE_REFUSED,
                    0,
                    b"refused over tcp",
                )),
            ),
        ],
        &query,
        fallback.clone(),
    )
    .await;

    assert_eq!(asked, vec![first, second]);
    assert_eq!(got, first_refusal, "every resolver was refused on some hop");
    assert_ne!(got, fallback);
}

/// And the relayed bytes are the first soft error to settle, whatever its code: a lone resolver
/// that answers SERVFAIL over UDP and REFUSED over TCP is refused, and Go relays the SERVFAIL
/// it found first in the joined error.
#[tokio::test]
async fn an_all_refused_forward_relays_the_first_soft_error_to_settle() {
    let query = build_query(0x419, &["example", "com"], 1, 1);
    let only = upstream_addr(1);
    let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail over udp");
    let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

    let (got, _asked) = run_forward_walk_over_both_hops(
        &[(
            only,
            Some(servfail.clone()),
            Some(upstream_response(
                &query,
                RCODE_REFUSED,
                0,
                b"refused over tcp",
            )),
        )],
        &query,
        fallback,
    )
    .await;

    assert_eq!(got, servfail);
}

/// The relay cap is a datagram bound, so the one path it must not chop is the one that never
/// touches a datagram: fetched over the TCP hop, handed to a TCP client. Chopping there would
/// hand the stub resolver the same truncated answer it retried over TCP to escape, and the name
/// would still not resolve through this node.
///
/// The same answer on its way to a **UDP** client is still cut to one datagram and marked `TC`
/// — it has to fit the datagram it leaves in — which is what sends that client to
/// `dns_over_tcp`, where it is served whole.
#[test]
fn a_tcp_fetched_answer_is_relayed_whole_to_a_tcp_client() {
    let query = build_edns_query(0x405, &["big", "example", "com"], 16, 1, 4096);
    let mut big = query.clone();
    big[2] |= 0x80; // QR = 1
    big.resize(MAX_UPSTREAM_RESPONSE + 5000, 0xAB);

    let out = cap_response(
        &query,
        big.clone(),
        ClientTransport::Tcp,
        UpstreamTransport::Tcp,
    );
    assert_eq!(
        out, big,
        "TCP end to end: the whole answer, unchopped and unmarked"
    );

    let out = cap_response(&query, big, ClientTransport::Udp, UpstreamTransport::Tcp);
    assert_eq!(
        out.len(),
        MAX_UPSTREAM_RESPONSE,
        "the same answer still has to fit the datagram a UDP client is answered in"
    );
    assert_ne!(
        out[2] & 0x02,
        0,
        "and is marked truncated, which is what sends that client to the TCP responder"
    );
}

/// The TCP hop's framing, driven end to end over an in-memory stream: the query goes out under
/// a two-byte big-endian length prefix (RFC 1035 §4.2.2) in ONE write, and the answer is read
/// back out from under its own prefix. Framing is what a DNS-over-TCP resolver rejects a
/// connection for, so it is checked against a reader rather than asserted about.
#[tokio::test]
async fn tcp_exchange_frames_the_query_and_reads_the_framed_answer() {
    let query = build_query(0x406, &["big", "example", "com"], 16, 1);
    let answer = upstream_response(&query, 0, 40, &[0xAB; 8000]);

    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let resolver = {
        let query = query.clone();
        let answer = answer.clone();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            server.read_exact(&mut len_buf).await.unwrap();
            let len = usize::from(u16::from_be_bytes(len_buf));
            assert_eq!(len, query.len(), "the prefix declares the query's length");
            let mut got = vec![0u8; len];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, query, "and the query follows it verbatim");

            let mut framed = u16::try_from(answer.len()).unwrap().to_be_bytes().to_vec();
            framed.extend_from_slice(&answer);
            server.write_all(&framed).await.unwrap();
        })
    };

    let got = tcp_exchange(&mut client, &query)
        .await
        .expect("a well-framed answer is read back");
    resolver
        .await
        .expect("the resolver side saw a framed query");

    assert_eq!(
        got, answer,
        "the answer comes back whole — 8000 bytes no datagram here could have carried"
    );
}

/// The `TC` bit a truncated UDP answer sets is what sends a stub resolver to TCP (RFC 1035
/// §4.2.1). Setting it *again* on the TCP answer sends that resolver straight back into another
/// retry, so the client's advertised UDP payload size — a property of the datagram it would
/// have been answered in, and one RFC 7766 §8 gives a TCP client no equivalent of — is applied
/// only to a [`ClientTransport::Udp`] client. Same query, same answer, two transports.
#[test]
fn client_udp_limit_is_not_applied_to_a_tcp_client() {
    // No EDNS OPT record, so the client's limit is the classic 512 bytes.
    let query = build_query(0x310, &["example", "com"], 1, 1);
    let mut answer = query.clone();
    answer[2] |= 0x80; // make it a response (QR=1)
    answer.resize(900, 0xAB); // over 512, under MAX_UPSTREAM_RESPONSE: only the client limit bites

    let udp = cap_response(
        &query,
        answer.clone(),
        ClientTransport::Udp,
        UpstreamTransport::Udp,
    );
    assert_ne!(
        udp[2] & 0x02,
        0,
        "a UDP client that advertised 512 bytes is told the 900-byte answer is truncated"
    );
    assert_eq!(udp.len(), 900, "and the body is left intact either way");

    let tcp = cap_response(&query, answer, ClientTransport::Tcp, UpstreamTransport::Udp);
    assert_eq!(
        tcp[2] & 0x02,
        0,
        "the same answer over TCP is NOT marked: the client already did the TCP retry"
    );
    assert_eq!(tcp.len(), 900, "and is relayed whole");
}

/// The relay cap is a different claim from the client's datagram size, and for an answer that
/// crossed the UDP hop it holds on both client transports: when [`MAX_UPSTREAM_RESPONSE`] really
/// did cut the message, `TC` says so. Handing a TCP client a chopped body with `TC` clear would
/// be a malformed-but-"complete" answer.
#[test]
fn a_chopped_answer_is_marked_truncated_on_both_transports() {
    let query = build_edns_query(0x311, &["example", "com"], 1, 1, 4096);
    let mut big = query.clone();
    big[2] |= 0x80;
    big.resize(MAX_UPSTREAM_RESPONSE + 500, 0xAB);

    let out = cap_response(&query, big, ClientTransport::Tcp, UpstreamTransport::Udp);
    assert_eq!(out.len(), MAX_UPSTREAM_RESPONSE, "capped to one datagram");
    assert_ne!(
        out[2] & 0x02,
        0,
        "we really did chop the body, so TC is set for a TCP client too"
    );
}

#[test]
fn cap_response_sets_tc_when_truncated() {
    // An oversize upstream answer is capped to a single datagram AND marked truncated (TC bit)
    // so the stub resolver retries over TCP rather than trusting a chopped message. The query
    // advertises a big EDNS buffer so only the relay cap can be what fires here.
    let query = build_edns_query(0x300, &["example", "com"], 1, 1, 4096);
    let mut big = query.clone();
    big[2] |= 0x80; // make it a response (QR=1)
    big.resize(MAX_UPSTREAM_RESPONSE + 500, 0xAB);

    let out = cap_response(&query, big, ClientTransport::Udp, UpstreamTransport::Udp);
    assert_eq!(out.len(), MAX_UPSTREAM_RESPONSE, "capped to one datagram");
    assert_ne!(out[2] & 0x02, 0, "TC bit set on truncation");
}

#[test]
fn cap_response_leaves_small_response_untouched() {
    // A response that fits both bounds is returned verbatim with no TC bit forced on.
    let query = build_query(0x301, &["example", "com"], 1, 1);
    let mut small = query.clone();
    small[2] |= 0x80;
    let before = small.clone();

    let out = cap_response(&query, small, ClientTransport::Udp, UpstreamTransport::Udp);
    assert_eq!(out, before, "small response unchanged");
    assert_eq!(out[2] & 0x02, 0, "TC bit not set when no truncation");
}

#[test]
fn cap_is_a_relay_bound_not_the_read_bound() {
    // `forward_query` reads with `recv_from_bytes`, which issues `Recv { max_len: None }`, so
    // the netstack has already copied the whole datagram out before `cap_response` runs: the
    // cap bounds what we relay, not what we read or allocate. What bounds the read is the
    // netstack UDP socket's receive ring (`udp_buffer_size`, which `ts_runtime` leaves at the
    // `netcore` default) -- smoltcp drops a datagram larger than that ring at enqueue instead
    // of delivering it, and hands us everything up to and including the ring whole. The ring
    // being *wider* than the cap is what shows the two are different bounds: the read can put
    // more bytes in front of `cap_response` than the cap will relay.
    let ring = netstack::netcore::Config::default().udp_buffer_size;
    assert!(
        ring > MAX_UPSTREAM_RESPONSE,
        "the netstack udp receive ring ({ring}) no longer exceeds the relay cap \
         ({MAX_UPSTREAM_RESPONSE}): the cap would then be unreachable through this socket, and \
         the doc describing it as a relay bound the read can overrun is wrong"
    );

    // The largest answer the cap passes is relayed byte-for-byte. Ask with an EDNS buffer that
    // covers the whole datagram, so the client-limit check (the other half of `cap_response`)
    // is not what we are measuring.
    let query = build_edns_query(0x302, &["example", "com"], 1, 1, 4096);
    let mut largest = query.clone();
    largest[2] |= 0x80; // QR=1
    largest.resize(MAX_UPSTREAM_RESPONSE, 0xAB);
    let before = largest.clone();

    let out = cap_response(
        &query,
        largest,
        ClientTransport::Udp,
        UpstreamTransport::Udp,
    );
    assert_eq!(out, before, "an answer at the cap must be relayed verbatim");
    assert_eq!(
        out[2] & 0x02,
        0,
        "TC must not be set on a datagram that was never chopped"
    );
}

#[test]
fn full_ring_datagram_is_chopped_and_marked_truncated() {
    // Upstream's bound is `const maxResponseBytes = 4095` (net/dns/resolver/tsdns.go @
    // 9ea7cba44591e0cd840c6c94d23274dd222059bf). `sendUDP` reads into `maxResponseBytes+1`
    // bytes exactly so a 4096-byte answer is detectable as "did not fit", then cuts it to 4095
    // and sets TC. Here the netstack's 4096-byte receive ring plays the part of Go's `+1`: a
    // full-ring datagram is the one deliverable size the cap does not pass, and it must come
    // back with the same shape a Go forwarder would have produced. With the cap at 4096 this
    // datagram was relayed whole with TC clear, while a Go client on the same tailnet answering
    // the same query returned 4095 bytes marked truncated.
    let ring = netstack::netcore::Config::default().udp_buffer_size;
    let query = build_edns_query(0x303, &["example", "com"], 1, 1, 4096);
    let mut full_ring = query.clone();
    full_ring[2] |= 0x80; // QR=1
    full_ring.resize(ring, 0xAB);

    let out = cap_response(
        &query,
        full_ring,
        ClientTransport::Udp,
        UpstreamTransport::Udp,
    );
    assert_eq!(
        out.len(),
        4095,
        "a full-ring answer must be cut to upstream's maxResponseBytes"
    );
    assert_ne!(out[2] & 0x02, 0, "TC bit set on the chopped answer");
}

#[test]
fn forwarded_reply_over_512_sets_tc_for_a_plain_query() {
    // A query with no EDNS OPT record is limited to 512 bytes (RFC 1035), so a 900-byte
    // forwarded reply -- well under the 4095 relay cap, and therefore relayed with TC clear
    // before this check existed -- must come back marked truncated, body intact.
    let query = build_query(0x400, &["example", "com"], 1, 1);
    let mut reply = query.clone();
    reply[2] |= 0x80; // QR=1
    reply.resize(900, 0xAB);

    let out = cap_response(
        &query,
        reply.clone(),
        ClientTransport::Udp,
        UpstreamTransport::Udp,
    );

    assert_ne!(
        out[2] & 0x02,
        0,
        "a 900-byte reply to a non-EDNS query must have TC set"
    );
    assert_eq!(out.len(), 900, "the body is left intact, not chopped");
    assert_eq!(
        out[3..],
        reply[3..],
        "only the flags byte carrying TC may differ"
    );
}

#[test]
fn forwarded_reply_under_advertised_edns_size_leaves_tc_clear() {
    // The same 900-byte reply, but the client advertised a 4096-byte EDNS buffer: it fits, so
    // TC must stay clear and the datagram must be relayed byte-for-byte.
    let query = build_edns_query(0x401, &["example", "com"], 1, 1, 4096);
    let mut reply = query.clone();
    reply[2] |= 0x80; // QR=1
    reply.resize(900, 0xAB);
    let before = reply.clone();

    let out = cap_response(&query, reply, ClientTransport::Udp, UpstreamTransport::Udp);

    assert_eq!(
        out, before,
        "a reply within the advertised buffer is verbatim"
    );
    assert_eq!(out[2] & 0x02, 0, "TC must stay clear");
}

/// Go's `findOPTRecord` accepts an OPT record only in the final 11 bytes of the message, with a
/// root NAME, EDNS version 0 and `RDLEN == 0`; anything else is "no EDNS", i.e. the 512-byte
/// RFC 1035 limit. Every rejection below is a case where a laxer reader would honour a large
/// advertised buffer and leave `TC` clear on an answer a Go node marks truncated.
#[test]
fn client_udp_limit_reads_the_opt_record() {
    // No OPT record => the RFC 1035 512-byte limit.
    let plain = build_query(0x402, &["example", "com"], 1, 1);
    assert_eq!(client_udp_limit(&plain), NO_EDNS_UDP_LIMIT);

    // An OPT record's CLASS field carries the advertised size.
    let edns = build_edns_query(0x403, &["example", "com"], 1, 1, 1232);
    assert_eq!(client_udp_limit(&edns), 1232);

    // A value below 512 is taken verbatim. RFC 6891 6.2.3 would floor it at 512, but Go does
    // not (`maxSize = int(ednsSize)`), so a Rust node that did would leave `TC` clear where a
    // Go node on the same tailnet sets it.
    let tiny = build_edns_query(0x404, &["example", "com"], 1, 1, 64);
    assert_eq!(client_udp_limit(&tiny), 64);

    // An OPT record that is not the last record in the message is not read at all: upstream
    // only ever looks at the final 11 bytes.
    let mut trailing_rr = build_edns_query(0x405, &["example", "com"], 1, 1, 2048);
    // A 1-byte-RDATA TXT (type 16) record for the root name, appended after the OPT.
    trailing_rr.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 1, 0]);
    trailing_rr[11] = 2; // ARCOUNT = 2
    assert_eq!(client_udp_limit(&trailing_rr), NO_EDNS_UDP_LIMIT);

    // An OPT record carrying options — a DNS cookie, EDNS Client Subnet — has RDLEN != 0 and is
    // rejected. This is the common case, not a corner: stub resolvers send cookies routinely.
    let cookie = build_edns_query_with_option(0x406, &["example", "com"], 1, 1, 4096, 10, &[0; 8]);
    assert_eq!(client_udp_limit(&cookie), NO_EDNS_UDP_LIMIT);

    // An unknown EDNS version is left alone rather than guessed at.
    let mut future_version = build_edns_query(0x407, &["example", "com"], 1, 1, 4096);
    let ttl_at = future_version.len() - 6; // TTL = extended RCODE (1) | VERSION (1) | flags (2)
    future_version[ttl_at + 1] = 1; // EDNS version 1
    assert_eq!(client_udp_limit(&future_version), NO_EDNS_UDP_LIMIT);

    // A non-root OPT NAME is rejected.
    let mut named = build_edns_query(0x408, &["example", "com"], 1, 1, 4096);
    let name_at = named.len() - 11;
    named[name_at] = 0xC0; // a compression pointer where the root label must be
    assert_eq!(client_udp_limit(&named), NO_EDNS_UDP_LIMIT);

    // ARCOUNT == 0 means there is no additional section to hold an OPT, whatever the trailing
    // bytes happen to look like.
    let mut no_ar = build_edns_query(0x409, &["example", "com"], 1, 1, 4096);
    no_ar[11] = 0;
    assert_eq!(client_udp_limit(&no_ar), NO_EDNS_UDP_LIMIT);

    // A truncated message falls back to the conservative limit, never a larger one.
    let mut chopped = build_edns_query(0x40A, &["example", "com"], 1, 1, 4096);
    chopped.truncate(chopped.len() - 8);
    assert_eq!(client_udp_limit(&chopped), NO_EDNS_UDP_LIMIT);
}

/// The whole point of the narrow OPT reader, end to end: a stub resolver that advertises 4096
/// **and** sends a DNS cookie is capped at 512, so the 900-byte forwarded reply comes back with
/// `TC` set. A reader that walked the additional section properly would honour the 4096 and
/// leave `TC` clear — which is the answer no Go node on the tailnet would have produced.
#[test]
fn an_opt_record_carrying_options_is_not_honoured() {
    let query = build_edns_query_with_option(0x40B, &["example", "com"], 1, 1, 4096, 10, &[0; 8]);
    let mut reply = query.clone();
    reply[2] |= 0x80; // QR=1
    reply.resize(900, 0xAB);

    let out = cap_response(&query, reply, ClientTransport::Udp, UpstreamTransport::Udp);
    assert_ne!(
        out[2] & 0x02,
        0,
        "an OPT record with options is no EDNS at all upstream: the 512-byte limit applies"
    );
    assert_eq!(out.len(), 900, "the body is left intact, not chopped");
}

/// An advertised size below 512 is honoured as-is. Go floors nothing: `maxSize = int(ednsSize)`
/// whenever an OPT record is present, and only a request with no OPT record falls back to 512.
#[test]
fn an_advertised_size_below_512_is_not_floored() {
    let query = build_edns_query(0x40C, &["example", "com"], 1, 1, 200);
    let mut reply = query.clone();
    reply[2] |= 0x80; // QR=1
    reply.resize(300, 0xAB);

    let out = cap_response(&query, reply, ClientTransport::Udp, UpstreamTransport::Udp);
    assert_ne!(
        out[2] & 0x02,
        0,
        "300 bytes overflows the 200 the client asked for, so TC is set"
    );
    assert_eq!(out.len(), 300, "the body is left intact, not chopped");
}

/// Upstream runs the size check on answers the resolver builds itself, not only on forwarded
/// ones (`Resolver.Query` calls `checkResponseSizeAndSetTC` right after `respond` succeeds). An
/// authoritative answer is capped at 512 bytes, which says nothing about a client that
/// advertised less than that.
#[test]
fn an_authoritative_answer_over_the_advertised_size_is_marked() {
    let view = view_with_peer();
    let buf = build_edns_query(0x40D, &["host", "user", "ts", "net"], 1, 1, 20);

    let resp = answer(&view, &buf).expect("answers");
    assert!(
        resp.len() > 20,
        "the fixture only works if the answer overflows the advertised 20 bytes"
    );

    let marked = check_response_size_and_set_tc(&buf, resp.clone(), ClientTransport::Udp);
    assert_ne!(
        marked[2] & 0x02,
        0,
        "an answer we composed ourselves can still overflow a small advertised buffer"
    );
    assert_eq!(marked.len(), resp.len(), "the body is left intact");
    assert_eq!(
        marked[3..],
        resp[3..],
        "only the flags byte carrying TC may differ"
    );
}

#[test]
fn response_matches_query_rejects_mismatched_question() {
    // id + QR match but the echoed question differs (different QNAME) => rejected. This guards
    // against an off-path injector that guesses the id but answers a different question.
    let query = build_query(0x1234, &["a", "com"], 1, 1);

    let mut wrong_question = build_query(0x1234, &["b", "com"], 1, 1);
    wrong_question[2] |= 0x80; // QR=1, same id
    assert!(
        !response_matches_query(&query, &wrong_question),
        "different QNAME must be rejected"
    );

    // A different QTYPE with the same name is also rejected.
    let mut wrong_qtype = build_query(0x1234, &["a", "com"], 28, 1);
    wrong_qtype[2] |= 0x80;
    assert!(
        !response_matches_query(&query, &wrong_qtype),
        "different QTYPE must be rejected"
    );

    // The exact echoed question with QR=1 is accepted.
    let mut good = query.clone();
    good[2] |= 0x80;
    assert!(
        response_matches_query(&query, &good),
        "matching question accepted"
    );
}

#[test]
fn suffix_matches_handles_boundaries_and_empty() {
    // Exact and label-boundary matches.
    assert!(suffix_matches("corp", "corp"));
    assert!(suffix_matches("a.corp", "corp"));
    assert!(suffix_matches("a.b.corp", "corp"));
    // Not a label boundary.
    assert!(!suffix_matches("acorp", "corp"));
    // Empty suffix never matches (defense-in-depth against `ends_with("")`).
    assert!(!suffix_matches("anything.example", ""));
    assert!(!suffix_matches("", ""));
}

#[test]
fn empty_search_domain_does_not_capture_everything() {
    // Defense-in-depth: an empty search domain must NOT make every name look like a tailnet
    // name (which would fail-close legitimate recursive queries / mis-route). With an empty
    // suffix present alongside a real resolver, an off-tailnet name still forwards.
    let mut view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("8.8.8.8:53")],
        vec![],
    );
    view.cfg.search_domains = vec![String::new()];
    let buf = build_query(0x400, &["example", "com"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap())]
            );
        }
        Decision::Reply(_) => {
            panic!("empty search domain must not treat every name as tailnet")
        }
    }
}

#[test]
fn empty_route_suffix_does_not_capture_everything() {
    // Defense-in-depth: an empty route suffix must not match every name (which would route all
    // queries to that route's upstreams). With an empty-suffix route present, an unrelated name
    // still falls through to the global resolver.
    let mut routes = std::collections::BTreeMap::new();
    routes.insert(String::new(), vec![udp("10.9.9.9:53")]);
    let view = view_with_routes(routes, vec![udp("8.8.8.8:53")], vec![]);
    let buf = build_query(0x401, &["example", "com"], 1, 1);

    match decide(&view, &buf).expect("decides") {
        Decision::Forward { upstreams, .. } => {
            assert_eq!(
                upstreams,
                vec![UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap())],
                "empty route suffix must not capture; falls through to global"
            );
        }
        Decision::Reply(_) => panic!("expected forward to global resolver"),
    }
}

fn udp_exit(addr: &str) -> DnsResolver {
    DnsResolver {
        transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
        use_with_exit_node: true,
    }
}

#[test]
fn recursive_forward_is_flagged_route_forward_is_not() {
    // A recursive (global/fallback) forward sets `recursive = true` (eligible for DoH
    // delegation); a deliberately-configured split-DNS route sets `recursive = false`.
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
    let view = view_with_routes(routes, vec![udp("8.8.8.8:53")], vec![]);

    let routed = build_query(0x500, &["api", "corp", "example"], 1, 1);
    match decide(&view, &routed).expect("decides") {
        Decision::Forward { recursive, .. } => {
            assert!(!recursive, "split-DNS route is not a recursive forward")
        }
        Decision::Reply(_) => panic!("expected route forward"),
    }

    let global = build_query(0x501, &["example", "com"], 1, 1);
    match decide(&view, &global).expect("decides") {
        Decision::Forward { recursive, .. } => {
            assert!(recursive, "unrouted name is a recursive forward")
        }
        Decision::Reply(_) => panic!("expected recursive forward"),
    }
}

#[test]
fn recursive_plan_keeps_udp_without_exit_node() {
    // No active exit node: a recursive forward stays on its default upstreams.
    let view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("8.8.8.8:53")],
        vec![],
    );
    let default = vec![UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap())];
    assert_eq!(
        recursive_plan(&view, default.clone()),
        RecursivePlan::Upstreams(default)
    );
}

#[test]
fn recursive_plan_delegates_to_doh_with_exit_node() {
    // Exit node active, no kept-local resolvers: recursive queries delegate to the exit node's
    // DoH endpoint so resolution egresses from the exit node, not this host.
    let mut view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![udp("8.8.8.8:53")],
        vec![],
    );
    let doh: SocketAddr = "100.64.0.5:8080".parse().unwrap();
    view.exit_doh = Some(doh);
    assert_eq!(
        recursive_plan(
            &view,
            vec![UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap())]
        ),
        RecursivePlan::Doh(doh)
    );
}

#[test]
fn recursive_plan_keeps_use_with_exit_node_resolvers_local() {
    // Public resolvers flagged `use_with_exit_node` stay usable while private/RFC1918 resolvers
    // are filtered out so recursive queries cannot leak onto the local LAN (`RT3 H-2`).
    let mut view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![
            udp_exit("10.0.0.53:53"),
            udp_exit("9.9.9.9:53"),
            udp("8.8.8.8:53"),
        ],
        vec![],
    );
    view.exit_doh = Some("100.64.0.5:8080".parse().unwrap());
    assert_eq!(
        recursive_plan(
            &view,
            vec![UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap())]
        ),
        RecursivePlan::Upstreams(vec![UpstreamTarget::Udp("9.9.9.9:53".parse().unwrap())])
    );
}

#[test]
fn recursive_plan_filters_forbidden_use_with_exit_node_resolvers_to_doh() {
    let mut view = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![
            udp_exit("169.254.169.254:53"),
            udp_exit("100.100.100.100:53"),
            udp_exit("127.0.0.1:53"),
            udp_exit("100.64.0.1:53"),
            udp_exit("8.8.8.8:0"),
            udp_exit("[::1]:53"),
            udp("1.1.1.1:53"),
        ],
        vec![],
    );
    view.self_node = Some(test_node());
    let doh: SocketAddr = "100.64.0.5:8080".parse().unwrap();
    view.exit_doh = Some(doh);
    assert_eq!(
        recursive_plan(
            &view,
            vec![UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())]
        ),
        RecursivePlan::Doh(doh),
        "all forbidden UseWithExitNode resolvers must be dropped so recursion delegates to exit DoH"
    );
    #[cfg(feature = "tun")]
    assert_eq!(
        crate::magic_dns::tun_forward_plan(
            &view,
            vec![UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())],
            true
        ),
        crate::magic_dns::TunForwardPlan::Doh(doh),
        "TUN forward plan must likewise delegate to exit DoH when only forbidden UseWithExitNode resolvers exist"
    );
}

#[test]
fn doh_resolvers_filter_ipv6_and_forbidden_bootstraps_and_preserve_use_with_exit_node() {
    fn doh_res(url: &str, bootstrap: &[&str], exit_node: bool) -> DnsResolver {
        let ips: Vec<IpAddr> = bootstrap.iter().map(|s| s.parse().unwrap()).collect();
        DnsResolver {
            transport: ResolverTransport::Doh(
                DohEndpoint::parse(url, &ips).expect("valid doh url"),
            ),
            use_with_exit_node: exit_node,
        }
    }

    // 1. IPv6-only DoH split-DNS route must stay SERVFAIL (not NXDOMAIN).
    let mut routes = std::collections::BTreeMap::new();
    routes.insert(
        "v6doh.example".to_string(),
        vec![doh_res("https://[2001:db8::53]/dns-query", &[], false)],
    );
    routes.insert(
        "badboot.example".to_string(),
        vec![doh_res(
            "https://doh.invalid/dns-query",
            &[
                "127.0.0.1",
                "169.254.169.254",
                "100.100.100.100",
                "2001:db8::1",
            ],
            false,
        )],
    );
    // 2. Valid public DoH with UseWithExitNode=true stays local instead of exit-node DoH.
    let mut view = view_with_routes(
        routes,
        vec![doh_res("https://cloudflare-dns.com/dns-query", &[], true)],
        vec![],
    );
    view.exit_doh = Some("100.64.0.5:8080".parse().unwrap());

    for sub in ["v6doh", "badboot"] {
        let q = build_query(0x610, &["a", sub, "example"], 1, 1);
        match decide(&view, &q).expect("decides") {
            Decision::Reply(resp) => assert_eq!(parse_header(&resp).1, 2, "{sub}: SERVFAIL"),
            Decision::Forward { .. } => panic!("{sub}: forbidden/v6 DoH must not forward"),
        }
    }

    let q_pub = build_query(0x611, &["example", "com"], 1, 1);
    let upstreams = match decide(&view, &q_pub).expect("decides") {
        Decision::Forward { upstreams, .. } => upstreams,
        other => panic!("expected DoH forward, got {other:?}"),
    };
    assert_eq!(upstreams.len(), 1);
    assert_eq!(
        upstreams[0].consulted_addrs(),
        vec![
            "1.1.1.1:443".parse().unwrap(),
            "1.0.0.1:443".parse().unwrap(),
        ]
    );
    assert_eq!(
        recursive_plan(&view, upstreams.clone()),
        RecursivePlan::Upstreams(upstreams)
    );
}

// --- SOA on authoritative negative answers (RFC 2308) -----------------------------------

/// Read an uncompressed name at `off`, returning it dotted and the offset just past it.
fn read_name(resp: &[u8], mut off: usize) -> (String, usize) {
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = resp[off] as usize;
        assert_eq!(len & 0xC0, 0, "no compression pointer expected here");
        off += 1;
        if len == 0 {
            break;
        }
        labels.push(String::from_utf8(resp[off..off + len].to_vec()).expect("ascii label"));
        off += len;
    }
    (labels.join("."), off)
}

/// The number of records in a response's authority section (NSCOUNT).
fn nscount(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[8], resp[9]])
}

/// Walk an answer-less response to its authority section and read the SOA there, returning
/// `(zone, record TTL, SERIAL, MINIMUM)`. `None` when the authority section is empty.
///
/// Also asserts the record's shape as it goes: TYPE=SOA, CLASS=IN, and MNAME/RNAME both equal
/// the owner name (the placeholders Go writes).
fn parse_soa(resp: &[u8]) -> Option<(String, u32, u32, u32)> {
    let (.., ancount) = parse_header(resp);
    assert_eq!(ancount, 0, "parse_soa only walks answer-less responses");
    if nscount(resp) == 0 {
        return None;
    }
    assert_eq!(nscount(resp), 1, "at most one SOA");

    // Question: QNAME then QTYPE + QCLASS.
    let (_, off) = read_name(resp, 12);
    // Authority record: NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA.
    let (zone, off) = read_name(resp, off + 4);
    let u16_at = |at: usize| u16::from_be_bytes([resp[at], resp[at + 1]]);
    let u32_at = |at: usize| u32::from_be_bytes(resp[at..at + 4].try_into().unwrap());
    assert_eq!(u16_at(off), 6, "TYPE = SOA");
    assert_eq!(u16_at(off + 2), 1, "CLASS = IN");
    let ttl = u32_at(off + 4);
    let rdlength = u16_at(off + 8) as usize;

    // RDATA: MNAME, RNAME, SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM.
    let rdata_start = off + 10;
    let (mname, off) = read_name(resp, rdata_start);
    let (rname, off) = read_name(resp, off);
    assert_eq!(mname, zone, "MNAME is the zone (placeholder)");
    assert_eq!(rname, zone, "RNAME is the zone (placeholder)");
    let serial = u32_at(off);
    let minimum = u32_at(off + 16);
    assert_eq!(
        off + 20 - rdata_start,
        rdlength,
        "RDLENGTH covers exactly the SOA fields"
    );
    assert_eq!(resp.len(), off + 20, "the SOA is the last record");
    Some((zone, ttl, serial, minimum))
}

/// Roughly-now, for asserting the SOA SERIAL is a unix timestamp rather than a constant.
fn now_unix() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs() as u32
}

/// An NXDOMAIN for a name under a tailnet search domain is authoritative, so it carries that
/// search domain's SOA with the 10-second negative TTL. Without it a downstream cache picks its
/// own (much longer) negative lifetime and a node renamed to that name stays unresolvable.
#[test]
fn nxdomain_for_tailnet_name_carries_the_search_domain_soa() {
    let view = view_with_peer();
    let buf = build_query(0x1111, &["nope", "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 3, "NXDOMAIN");
    assert_eq!(ancount, 0);

    let (zone, ttl, serial, minimum) = parse_soa(&resp).expect("an SOA in the authority section");
    assert_eq!(zone, "user.ts.net", "the search domain containing the name");
    assert_eq!(ttl, 10, "negative TTL");
    assert_eq!(minimum, 10, "MINIMUM also bounds negative caching");
    // The serial is the response time in unix seconds, not a fixed placeholder.
    assert!(
        serial.abs_diff(now_unix()) < 60,
        "SERIAL should be about now, got {serial}"
    );
}

/// A NODATA — the name exists but we hold no address of the queried family, which is what an
/// AAAA query for a peer becomes with the IPv6 gate off — is negative too, and takes the SOA.
#[test]
fn nodata_aaaa_for_known_peer_carries_the_soa() {
    let view = view_with_peer();
    assert!(!view.enable_ipv6, "default gate is off");
    let buf = build_query(0x2222, &["host", "user", "ts", "net"], 28, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 0, "NoError (NODATA)");
    assert_eq!(ancount, 0);
    let (zone, ttl, _, minimum) = parse_soa(&resp).expect("an SOA in the authority section");
    assert_eq!(zone, "user.ts.net");
    assert_eq!((ttl, minimum), (10, 10));
}

/// A reverse query for an unmatched IP in the tailnet CGNAT range is authoritatively absent, so
/// it carries the SOA of the reverse zone that covers it — the same per-/16 `in-addr.arpa`
/// chunk real tailscaled advertises, not the search domain.
#[test]
fn cgnat_reverse_miss_carries_the_reverse_zone_soa() {
    let view = view_with_peer();
    // Reverse name for an unclaimed 100.64.0.0/10 address, least-significant octet first.
    let buf = build_query(0x3333, &["9", "0", "64", "100", "in-addr", "arpa"], 12, 1);

    let resp = answer(&view, &buf).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!(rcode, 3, "NXDOMAIN");
    assert_eq!(ancount, 0);
    let (zone, ttl, _, minimum) = parse_soa(&resp).expect("an SOA in the authority section");
    assert_eq!(zone, "64.100.in-addr.arpa", "the CGNAT reverse zone");
    assert_eq!((ttl, minimum), (10, 10));
}

/// The exotic-qtype path re-applies the CGNAT reverse guard, and its NXDOMAIN is just as
/// authoritative — so it carries the same reverse-zone SOA the PTR arm does.
#[test]
fn exotic_qtype_cgnat_reverse_nxdomain_carries_the_soa() {
    let view = view_with_peer();
    // TXT (16) for a CGNAT reverse name.
    let buf = build_query(0x4444, &["9", "0", "64", "100", "in-addr", "arpa"], 16, 1);

    let resp = answer(&view, &buf).expect("answers");
    assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
    let (zone, ..) = parse_soa(&resp).expect("an SOA in the authority section");
    assert_eq!(zone, "64.100.in-addr.arpa");
}

/// A negative split-DNS route (a route with no resolvers) is Go's `localDomains` verbatim: the
/// NXDOMAIN it produces is authoritative and names the route's own suffix as its zone.
#[test]
fn negative_route_nxdomain_carries_the_route_zone_soa() {
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("corp.example".to_string(), vec![]);
    let view = view_with_routes(routes, vec![], vec![]);
    let buf = build_query(0x5555, &["intranet", "corp", "example"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
    let (zone, ttl, _, minimum) = parse_soa(&resp).expect("an SOA in the authority section");
    assert_eq!(zone, "corp.example");
    assert_eq!((ttl, minimum), (10, 10));
}

/// Answers we are NOT authoritative for carry no SOA: a SERVFAIL is a soft failure with nothing
/// to cache, and an `ip6.arpa` NXDOMAIN is this fork's blanket anti-leak refusal, not a claim to
/// serve the IPv6 reverse tree.
#[test]
fn non_authoritative_negative_answers_carry_no_soa() {
    let view = view_with_peer();

    // Off-tailnet name, no upstream configured => SERVFAIL.
    let servfail = answer(&view, &build_query(0x6, &["example", "com"], 1, 1)).expect("answers");
    assert_eq!(parse_header(&servfail).1, 2, "ServFail");
    assert_eq!(nscount(&servfail), 0, "SERVFAIL carries no SOA");

    // An ip6.arpa reverse name. The exact nibble labels do not matter to the guard.
    let mut labels: Vec<&str> = vec!["1"; 32];
    labels.push("ip6");
    labels.push("arpa");
    let ip6 = answer(&view, &build_query(0x7, &labels, 12, 1)).expect("answers");
    assert_eq!(parse_header(&ip6).1, 3, "NXDOMAIN");
    assert_eq!(nscount(&ip6), 0, "ip6.arpa NXDOMAIN carries no SOA");

    // MagicDNS off => REFUSED, which asserts nothing about the name.
    let mut off = view_with_peer();
    off.cfg.magic_dns = false;
    let refused = answer(
        &off,
        &build_query(0x8, &["host", "user", "ts", "net"], 1, 1),
    )
    .expect("answers");
    assert_eq!(parse_header(&refused).1, 5, "Refused");
    assert_eq!(nscount(&refused), 0, "REFUSED carries no SOA");
}

/// A NODATA for a type we simply do not serve on a name we do (TXT on a tailnet name) carries
/// no SOA: Go sets `SOAZone` on a no-data answer only for an A/AAAA/ALL question.
#[test]
fn nodata_for_an_unserved_qtype_carries_no_soa() {
    let view = view_with_peer();
    let resp = answer(
        &view,
        &build_query(0x9, &["host", "user", "ts", "net"], 16, 1),
    )
    .expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!((rcode, ancount), (0, 0), "NODATA");
    assert_eq!(nscount(&resp), 0);
}

/// A positive answer has an empty authority section and a 5-second TTL. The short TTL is the
/// positive half of the same argument: the netmap is local and in-memory, so a re-query is
/// nearly free, while a downstream cache would otherwise hide a node rename for the full TTL.
#[test]
fn positive_answer_has_ttl_5_and_no_authority_section() {
    let view = view_with_peer();
    let resp = answer(
        &view,
        &build_query(0xA, &["host", "user", "ts", "net"], 1, 1),
    )
    .expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!((rcode, ancount), (0, 1), "one A record");
    assert_eq!(nscount(&resp), 0, "a positive answer claims no zone");
    // The single A record's tail is TTL, RDLENGTH, RDATA.
    let ttl_at = resp.len() - 10;
    let ttl = u32::from_be_bytes(resp[ttl_at..ttl_at + 4].try_into().unwrap());
    assert_eq!(ttl, 5, "positive TTL");
}

/// An authoritative negative answer with its SOA attached must still fit the classic 512-byte
/// UDP limit, so the client-limit check leaves TC clear on it for a client that advertised no
/// EDNS buffer. (A client that advertises *less* than 512 is a different case and is marked —
/// see `an_authoritative_answer_over_the_advertised_size_is_marked`.)
#[test]
fn nxdomain_with_soa_stays_within_the_client_udp_limit() {
    let view = view_with_peer();
    let long = "a".repeat(63);
    let buf = build_query(0xB, &[&long, "user", "ts", "net"], 1, 1);

    let resp = answer(&view, &buf).expect("answers");
    assert_eq!(nscount(&resp), 1, "the SOA fits beside this question");
    assert!(resp.len() <= 512, "still one classic UDP datagram");

    let marked = check_response_size_and_set_tc(&buf, resp.clone(), ClientTransport::Udp);
    assert_eq!(marked, resp, "nothing to mark: an authoritative reply fits");
    assert_eq!(
        u16::from_be_bytes([marked[2], marked[3]]) & 0x0200,
        0,
        "TC must stay clear"
    );
}

/// When the zone is so long that its SOA no longer fits under the 512-byte cap, the SOA is
/// dropped rather than the answer being truncated: the NXDOMAIN goes back complete, with an
/// empty authority section, TC clear, and still within a client's UDP limit. Losing the SOA
/// only means a resolver falls back to its own negative-cache policy.
#[test]
fn an_soa_that_will_not_fit_is_dropped_and_the_nxdomain_still_answers() {
    let long = "a".repeat(63);
    let zone = [long.as_str(), long.as_str(), long.as_str()].join(".");
    let mut view = view_with_peer();
    view.cfg.search_domains = vec![zone.clone()];

    let buf = build_query(0xC, &["x", &long, &long, &long], 1, 1);
    let resp = answer(&view, &buf).expect("answers");

    assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
    assert_eq!(nscount(&resp), 0, "the SOA did not fit and was dropped");
    assert!(resp.len() <= 512, "response stays within the UDP limit");
    let marked = check_response_size_and_set_tc(&buf, resp.clone(), ClientTransport::Udp);
    assert_eq!(
        u16::from_be_bytes([marked[2], marked[3]]) & 0x0200,
        0,
        "a dropped SOA must not set TC: the fork cannot serve the TCP retry it would ask for"
    );
}

/// The zone is the *longest* authoritative suffix containing the name, so a name under a
/// sub-zone gets the sub-zone's SOA rather than the shorter search domain's.
#[test]
fn the_longest_authoritative_zone_wins() {
    let mut routes = std::collections::BTreeMap::new();
    routes.insert("sub.user.ts.net".to_string(), vec![]);
    let mut view = view_with_routes(routes, vec![], vec![]);
    view.cfg.search_domains = vec!["user.ts.net".to_string()];

    let buf = build_query(0xD, &["nope", "sub", "user", "ts", "net"], 1, 1);
    let resp = answer(&view, &buf).expect("answers");
    assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
    let (zone, ..) = parse_soa(&resp).expect("an SOA in the authority section");
    assert_eq!(zone, "sub.user.ts.net");
}

/// A name we resolved only by search-domain qualification (a short name like `host`) is not
/// itself inside a zone we serve, so its negative answer names no zone — matching Go, whose
/// `authoritativeZoneFor` is given the query name as asked.
#[test]
fn a_short_name_outside_every_zone_gets_no_soa() {
    let mut view = view_with_peer();
    view.enable_ipv6 = false;
    // `host` resolves to the peer via search-domain qualification, and with IPv6 off the AAAA
    // is a NODATA — but `host` sits under no zone we serve.
    let resp = answer(&view, &build_query(0xE, &["host"], 28, 1)).expect("answers");
    let (_, rcode, ancount) = parse_header(&resp);
    assert_eq!((rcode, ancount), (0, 0), "NODATA");
    assert_eq!(nscount(&resp), 0, "no zone contains a single-label name");
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn forward_query_tun_uses_marked_host_sockets_without_waking_smoltcp() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let udp_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp_srv.local_addr().unwrap();
    let tcp_srv = tokio::net::TcpListener::bind(addr).await.unwrap();

    // Serve 1 UDP answer (regular A) + 1 truncated UDP answer -> TCP retry with full A record.
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        for step in 0..2 {
            let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
            assert!(n >= 12);
            let mut resp = encode_response(
                u16::from_be_bytes([buf[0], buf[1]]),
                &decode_query(&buf[..n]).unwrap().question,
                true,
                Rcode::NoError,
                &[RData::A([203, 0, 113, 77])],
                None,
            );
            if step == 1 {
                resp[2] |= 0x02; // Set TC so `forward_query_tun` must retry via marked TCP.
            }
            udp_srv.send_to(&resp, peer).await.unwrap();
        }

        let (mut conn, _) = tcp_srv.accept().await.unwrap();
        let mut len_buf = [0u8; 2];
        conn.read_exact(&mut len_buf).await.unwrap();
        let qlen = usize::from(u16::from_be_bytes(len_buf));
        let mut q = vec![0u8; qlen];
        conn.read_exact(&mut q).await.unwrap();
        let tcp_resp = encode_response(
            u16::from_be_bytes([q[0], q[1]]),
            &decode_query(&q).unwrap().question,
            true,
            Rcode::NoError,
            &[RData::A([203, 0, 113, 88])],
            None,
        );
        let rlen = u16::try_from(tcp_resp.len()).unwrap().to_be_bytes();
        conn.write_all(&rlen).await.unwrap();
        conn.write_all(&tcp_resp).await.unwrap();
    });

    let channel = crate::forwarder_actor::LazyForwarderChannel::empty_for_test();
    let overlay_bind = Some(Ipv4Addr::LOCALHOST);
    let hops = [crate::magic_dns::TunUpstreamHop::UnderlayHost(addr)];

    let q1 = build_query(0x3131, &["underlay", "example"], 1, 1);
    let r1 = crate::magic_dns::forward_query_tun(
        overlay_bind,
        &hops,
        &q1,
        servfail_for_query(&q1, 0x3131, &decode_query(&q1).unwrap().question),
        ClientTransport::Udp,
        TcpRetry::Enabled,
    )
    .await;
    assert_eq!(parse_header(&r1).1, 0);
    assert!(r1.ends_with(&[203, 0, 113, 77]), "expected UDP A record");

    let q2 = build_query(0x4242, &["truncated", "example"], 1, 1);
    let r2 = crate::magic_dns::forward_query_tun(
        overlay_bind,
        &hops,
        &q2,
        servfail_for_query(&q2, 0x4242, &decode_query(&q2).unwrap().question),
        ClientTransport::Udp,
        TcpRetry::Enabled,
    )
    .await;
    assert_eq!(parse_header(&r2).1, 0);
    assert_eq!(r2[2] & 0x02, 0, "TCP retry answer must clear TC");
    assert!(
        r2.ends_with(&[203, 0, 113, 88]),
        "expected TCP retry A record"
    );

    // Verify `TunUpstreamHop::Overlay` resolves directly over unmarked sockets bound to
    // `overlay_bind` without touching `LazyForwarderChannel`, and fails closed when `None`.
    let overlay_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let overlay_addr = overlay_srv.local_addr().unwrap();
    let overlay_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = overlay_srv.recv_from(&mut buf).await.unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        let resp = encode_response(
            u16::from_be_bytes([buf[0], buf[1]]),
            &decode_query(&buf[..n]).unwrap().question,
            true,
            Rcode::NoError,
            &[RData::A([100, 64, 9, 9])],
            None,
        );
        overlay_srv.send_to(&resp, peer).await.unwrap();
    });
    let overlay_hops = [crate::magic_dns::TunUpstreamHop::Overlay(overlay_addr)];
    let q3 = build_query(0x5353, &["overlay", "example"], 1, 1);
    let q3_sf = servfail_for_query(&q3, 0x5353, &decode_query(&q3).unwrap().question);
    assert_eq!(
        crate::magic_dns::forward_query_tun(
            None,
            &overlay_hops,
            &q3,
            q3_sf.clone(),
            ClientTransport::Udp,
            TcpRetry::Disabled,
        )
        .await,
        q3_sf,
        "missing self_v4 must fail closed to SERVFAIL"
    );
    let r3 = crate::magic_dns::forward_query_tun(
        overlay_bind,
        &overlay_hops,
        &q3,
        q3_sf,
        ClientTransport::Udp,
        TcpRetry::Disabled,
    )
    .await;
    assert_eq!(parse_header(&r3).1, 0);
    assert!(r3.ends_with(&[100, 64, 9, 9]));
    overlay_task.await.unwrap();

    assert!(
        !channel.is_initialized(),
        "UnderlayHost and Overlay TUN forwarding must NEVER wake ForwarderActor/smoltcp"
    );
    srv_task.await.unwrap();
}

#[cfg(feature = "tun")]
#[test]
fn h12_exit_global_dns_forwards_in_tun_even_when_control_disables_magic_dns() {
    let doh_addr: SocketAddr = "100.64.0.99:5380".parse().unwrap();
    let view = DnsView {
        cfg: DnsConfig {
            magic_dns: false,
            ..Default::default()
        },
        accept_dns: true,
        exit_node_configured: true,
        exit_doh: Some(doh_addr),
        ..Default::default()
    };
    let query = build_query(0x7712, &["example", "com"], 1, 1);
    match crate::magic_dns::decide_for_tun(&view, &query).expect("decides") {
        Decision::Forward {
            upstreams,
            recursive,
            ..
        } => {
            assert!(recursive, "catch-all query must be recursive");
            assert_eq!(
                crate::magic_dns::tun_forward_plan(&view, upstreams, recursive),
                TunForwardPlan::Doh(doh_addr)
            );
        }
        Decision::Reply(resp) => {
            panic!(
                "exit_global_dns must forward to Exit DoH instead of returning REFUSED (rcode={})",
                parse_header(&resp).1
            );
        }
    }
}

#[test]
fn m18_ptr_exact_6_labels_cgnat_partial_reverse_nxdomain_and_response_opcode_qdcount_checked() {
    // 1. `ptr_to_ipv4` rejects > 6 labels (`1.0.64.100.extra.in-addr.arpa`).
    let seven = crate::dns_wire::Name(vec![
        "1".into(),
        "0".into(),
        "64".into(),
        "100".into(),
        "extra".into(),
        "in-addr".into(),
        "arpa".into(),
    ]);
    assert_eq!(seven.ptr_to_ipv4(), None);

    // 2. `decode_query` rejects `QDCOUNT == 2`.
    let mut two_q = build_query(0x1818, &["example", "com"], 1, 1);
    two_q[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert!(crate::dns_wire::decode_query(&two_q).is_err());

    // 3. Partial CGNAT reverse names (`64.100.in-addr.arpa`, `0.64.100.in-addr.arpa`,
    //    `100.in-addr.arpa`) must answer locally (`NXDOMAIN`) and NEVER forward upstream even when
    //    fallback resolvers are configured, while non-CGNAT `1.100.in-addr.arpa` forwards.
    let mut view = view_with_peer();
    view.cfg.fallback_resolvers.push(ts_control::DnsResolver {
        transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
        use_with_exit_node: false,
    });
    for blocked_labels in [
        &["64", "100", "in-addr", "arpa"][..],
        &["0", "64", "100", "in-addr", "arpa"][..],
        &["100", "in-addr", "arpa"][..],
    ] {
        for qtype in [12u16, 2u16, 16u16] {
            let q = build_query(0x1819, blocked_labels, qtype, 1);
            match decide(&view, &q).expect("decides") {
                Decision::Reply(resp) => {
                    assert_eq!(
                        parse_header(&resp).1,
                        3,
                        "partial CGNAT reverse {blocked_labels:?} qtype={qtype} must NXDOMAIN locally"
                    );
                }
                Decision::Forward { .. } => {
                    panic!("partial CGNAT reverse {blocked_labels:?} leaked upstream!")
                }
            }
        }
    }
    let public_100 = build_query(0x1820, &["1", "100", "in-addr", "arpa"], 12, 1);
    assert!(matches!(
        decide(&view, &public_100),
        Some(Decision::Forward { .. })
    ));

    // 4. `response_matches_query` rejects mismatched OPCODE or `QDCOUNT != 1`.
    let q = build_query(0x1821, &["example", "com"], 1, 1);
    let mut bad_opcode = upstream_response(&q, 0, 1, b"ok");
    bad_opcode[2] ^= 0x08; // flip OPCODE bit
    assert!(!crate::magic_dns::forward::response_matches_query(
        &q,
        &bad_opcode
    ));

    let mut bad_qd = upstream_response(&q, 0, 1, b"ok");
    bad_qd[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert!(!crate::magic_dns::forward::response_matches_query(
        &q, &bad_qd
    ));
}

#[test]
fn h12_m08_unsatisfied_exit_fails_closed_and_unspecified_ip_returns_nodata() {
    let mut v = DnsView::default();
    v.cfg.magic_dns = true;
    v.exit_node_configured = true;
    v.exit_node_unsatisfied = true;
    v.exit_doh = Some("100.64.0.5:8080".parse().unwrap());
    let plan = recursive_plan(&v, vec![UpstreamTarget::Udp("1.1.1.1:53".parse().unwrap())]);
    assert!(matches!(plan, RecursivePlan::Upstreams(ref u) if u.is_empty()));

    let mut v2 = DnsView {
        accept_dns: true,
        ..Default::default()
    };
    v2.cfg.magic_dns = true;
    v2.cfg.search_domains = vec!["ts.net".to_owned()];
    v2.self_node = Some(ts_control::Node {
        hostname: "self".to_owned(),
        tailnet: Some("ts.net".to_owned()),
        tailnet_address: ts_control::TailnetAddress {
            ipv4: "0.0.0.0/32".parse().unwrap(),
            ipv6: "::/128".parse().unwrap(),
        },
        ..test_node()
    });
    let q = build_query(0x1830, &["self", "ts", "net"], 1, 1);
    let Some(Decision::Reply(resp)) = decide(&v2, &q) else {
        panic!("expected NODATA reply for unspecified self IP");
    };
    assert_eq!(resp[3] & 0x0F, 0); // NoError
    assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // ANCOUNT == 0
}

#[test]
fn post_33064f1_bare_self_node_priority_and_vpc_dns_not_blocked() {
    let mut v = DnsView {
        accept_dns: true,
        ..Default::default()
    };
    v.cfg.magic_dns = true;
    v.cfg.search_domains = vec!["other.ts.net".to_owned(), "home.ts.net".to_owned()];
    let mut self_n = test_node();
    self_n.hostname = "router".to_owned();
    self_n.tailnet = Some("home.ts.net".to_owned());
    self_n.tailnet_address.ipv4 = "100.64.0.1/32".parse().unwrap();
    v.self_node = Some(self_n);

    let mut foreign = test_node();
    foreign.hostname = "router".to_owned();
    foreign.tailnet = Some("other.ts.net".to_owned());
    foreign.tailnet_address.ipv4 = "100.64.0.99/32".parse().unwrap();
    let mut db = crate::peer_tracker::PeerDb::default();
    db.upsert(&foreign);
    v.peers = Some(Arc::new(db));

    assert_eq!(
        v.resolve_addr("router", true),
        Some("100.64.0.1".parse().unwrap())
    );

    #[cfg(feature = "tun")]
    {
        let snap = OverlayRouteSnapshot {
            accept_routes: true,
            peers_loaded: false,
            ..Default::default()
        };
        assert!(!snap.is_blocked_v4(AWS_VPC_DNS_V4));
    }
}

#[test]
fn post_7f7a06a_magic_dns_bare_query_prefers_local_over_foreign_search_domain() {
    let mut v = DnsView {
        accept_dns: true,
        ..Default::default()
    };
    v.cfg.magic_dns = true;
    v.cfg.search_domains = vec!["other.ts.net".to_owned(), "home.ts.net".to_owned()];
    let mut local_peer = test_node();
    local_peer.stable_id = ts_control::StableNodeId("local-gw".to_owned());
    local_peer.hostname = "gw".to_owned();
    local_peer.tailnet = Some("home.ts.net".to_owned());
    local_peer.tailnet_address.ipv4 = "100.64.0.10/32".parse().unwrap();

    let mut foreign = test_node();
    foreign.stable_id = ts_control::StableNodeId("foreign-gw".to_owned());
    foreign.hostname = "gw".to_owned();
    foreign.tailnet = Some("other.ts.net".to_owned());
    foreign.tailnet_address.ipv4 = "100.64.0.99/32".parse().unwrap();

    let mut db = crate::peer_tracker::PeerDb::default();
    db.set_local_tailnet(Some("home.ts.net".to_owned()));
    db.upsert(&foreign);
    db.upsert(&local_peer);
    v.peers = Some(Arc::new(db));

    assert_eq!(
        v.resolve_addr("gw", true),
        Some("100.64.0.10".parse().unwrap())
    );
}

#[test]
fn post_35f8b10_expired_self_node_does_not_resolve_in_dns_view() {
    let mut me = test_node();
    me.hostname = "selfhost".to_owned();
    me.tailnet = Some("home.ts.net".to_owned());
    me.tailnet_address.ipv4 = "100.64.0.5/32".parse().unwrap();
    me.expired = true;
    let mut v = DnsView {
        accept_dns: true,
        self_node: Some(me),
        ..Default::default()
    };
    v.cfg.magic_dns = true;
    v.cfg.search_domains = vec!["home.ts.net".to_owned()];
    assert_eq!(v.resolve_addr("selfhost", true), None);
}

#[test]
fn post_d4ccb32_empty_bootstrap_doh_does_not_shadow_exit_doh() {
    let exit_doh: SocketAddr = "100.64.0.9:100".parse().unwrap();
    let hostname_doh = DohUpstream {
        url: Arc::from("https://dns.example.invalid/dns-query"),
        host: Arc::from("dns.example.invalid"),
        host_header: Arc::from("dns.example.invalid"),
        port: 443,
        path_and_query: Arc::from("/dns-query"),
        bootstrap_v4: vec![],
    };
    let mut v = DnsView {
        accept_dns: true,
        exit_node_configured: true,
        exit_doh: Some(exit_doh),
        ..Default::default()
    };
    v.cfg.resolvers = vec![ts_control::DnsResolver {
        transport: ts_control::ResolverTransport::Doh(
            ts_control::DohEndpoint::parse("https://dns.example.invalid/dns-query", &[]).unwrap(),
        ),
        use_with_exit_node: true,
    }];
    assert_eq!(
        filter_exit_recursive_targets(&v, vec![UpstreamTarget::Doh(hostname_doh)], false),
        vec![]
    );
    assert_eq!(recursive_plan(&v, vec![]), RecursivePlan::Doh(exit_doh));
}

#[test]
fn post_644bda6_unrouted_cgnat_does_not_shadow_exit_doh() {
    let exit_doh: SocketAddr = "100.64.0.9:100".parse().unwrap();
    let mut expired = test_node();
    expired.expired = true;
    expired.addresses = vec!["100.64.0.5/32".parse().unwrap()];
    expired.tailnet_address.ipv4 = "100.64.0.5/32".parse().unwrap();
    let mut db = PeerDb::default();
    db.upsert(&expired);

    let mut v = view_with_routes(
        std::collections::BTreeMap::new(),
        vec![
            udp_exit("100.64.0.5:53"),
            udp_exit("100.115.92.5:53"),
            udp_exit("100.100.100.100:53"),
            udp_exit("0.1.2.3:53"),
            udp_exit("240.1.2.3:53"),
            udp_exit("168.63.129.16:53"),
        ],
        vec![],
    );
    // The realistic state: an exit node IS configured (so `is_overlay_routed_v4` short-circuits
    // true) and the DoH delegation endpoint is set. The CGNAT/forbidden-prefix gate must still
    // reject these targets (`Dual 3A H-1`), not be masked by the exit node's default route.
    v.exit_node_configured = true;
    v.exit_doh = Some(exit_doh);
    v.peers = Some(Arc::new(db));

    for ip in [
        Ipv4Addr::new(100, 64, 0, 5),
        Ipv4Addr::new(100, 115, 92, 5),
        Ipv4Addr::new(100, 100, 100, 100),
        Ipv4Addr::new(0, 1, 2, 3),
        Ipv4Addr::new(240, 1, 2, 3),
        Ipv4Addr::new(168, 63, 129, 16),
    ] {
        assert!(
            !is_safe_exit_recursive_ip_v4(&v, ip),
            "unrouted CGNAT/reserved {ip} must not be a safe exit-recursive target even with an exit node configured"
        );
    }
    assert_eq!(
        recursive_plan(&v, vec![]),
        RecursivePlan::Doh(exit_doh),
        "filtered unrouted CGNAT must not shadow the exit node DoH endpoint"
    );
}

#[test]
fn post_644bda6_cgnat_safe_only_when_live_non_exit_peer_routes() {
    // A live, tunnel-owning peer at 100.64.0.1 IS a safe exit-recursive target even when an exit
    // node is configured; CGNAT addresses no live peer routes (ChromeOS CGNAT included) are not.
    let live = test_node();
    let mut db = PeerDb::default();
    db.upsert(&live);
    let mut v = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
    v.exit_node_configured = true;
    v.peers = Some(Arc::new(db));

    assert!(
        is_safe_exit_recursive_ip_v4(&v, Ipv4Addr::new(100, 64, 0, 1)),
        "CGNAT routed by a live non-exit peer is safe"
    );
    for ip in [Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::new(100, 115, 92, 5)] {
        assert!(
            !is_safe_exit_recursive_ip_v4(&v, ip),
            "{ip} is unrouted CGNAT and must not be safe despite exit_node_configured"
        );
    }
}

#[test]
fn post_644bda6_chromeos_cgnat_blocked_unrouted() {
    // ChromeOS's 100.115.92.0/23 is inside 100.64/10 and is not tailnet address space; it must be
    // caught by the fail-closed unrouted-overlay gate like any other CGNAT (`RT3 #1`).
    let ip = Ipv4Addr::new(100, 115, 92, 5);
    let mut v = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
    assert!(
        v.is_blocked_unrouted_overlay_v4(ip, true),
        "no peers loaded: ChromeOS CGNAT must be blocked"
    );

    let expired = {
        let mut n = test_node();
        n.expired = true;
        n
    };
    let mut db = PeerDb::default();
    db.upsert(&expired);
    v.peers = Some(Arc::new(db));
    assert!(
        v.is_blocked_unrouted_overlay_v4(ip, true),
        "peers loaded but none routes it: ChromeOS CGNAT must be blocked"
    );

    // A live peer's own tailnet address is routed and must not be blocked.
    let mut db = PeerDb::default();
    db.upsert(&test_node());
    v.peers = Some(Arc::new(db));
    assert!(
        !v.is_blocked_unrouted_overlay_v4(Ipv4Addr::new(100, 64, 0, 1), true),
        "live peer's own address is overlay-routed"
    );
}
