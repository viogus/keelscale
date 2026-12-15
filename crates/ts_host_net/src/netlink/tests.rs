use super::*;

fn push_test_nla(buf: &mut Vec<u8>, nla_type: u16, val: &[u8]) {
    push_nla(buf, nla_type, val);
}

fn build_synthetic_nlmsg(msg_type: u16, flags: u16, seq: u32, pid: u32, body: &[u8]) -> Vec<u8> {
    let mut msg = begin_nlmsg(msg_type, flags, seq, pid, body.len());
    msg.extend_from_slice(body);
    finalize_nlmsg(&mut msg);
    msg
}

#[test]
fn route_replace_and_del_wire_messages_exact() {
    // V4 unicast dev route -> RT_SCOPE_LINK, RTA_TABLE=5280, truncated RTA_DST, RTA_OIF.
    let v4_untrunc: Ipv4Net = "10.99.0.5/24".parse().unwrap();
    let msg = build_route_replace_msg(
        7,
        42,
        5280,
        IpPrefix::V4(v4_untrunc),
        RouteAction::Unicast { oif: 9 },
    );
    let frames = parse_nlmsgs(&msg).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].msg_type, RTM_NEWROUTE);
    assert_eq!(
        frames[0].flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    );
    assert_eq!(frames[0].seq, 7);
    assert_eq!(frames[0].pid, 42);
    let p = frames[0].payload;
    assert_eq!(p[0], AF_INET);
    assert_eq!(p[1], 24);
    assert_eq!(p[4], RT_TABLE_UNSPEC);
    assert_eq!(p[5], RTPROT_BOOT);
    assert_eq!(p[6], RT_SCOPE_LINK);
    assert_eq!(p[7], RTN_UNICAST);
    let nlas = parse_nlas(&p[RTMSG_HDRLEN..]).unwrap();
    assert_eq!(
        nlas,
        vec![
            (RTA_TABLE, &5280u32.to_ne_bytes()[..]),
            (RTA_DST, &[10, 99, 0, 0][..]),
            (RTA_OIF, &9u32.to_ne_bytes()[..]),
        ]
    );

    // V6 unicast dev route -> RT_SCOPE_UNIVERSE.
    let v6: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let msg_v6 = build_route_replace_msg(
        8,
        42,
        5280,
        IpPrefix::V6(v6),
        RouteAction::Unicast { oif: 9 },
    );
    let f6 = &parse_nlmsgs(&msg_v6).unwrap()[0];
    assert_eq!(f6.payload[0], AF_INET6);
    assert_eq!(f6.payload[6], RT_SCOPE_UNIVERSE);
    assert_eq!(f6.payload[7], RTN_UNICAST);

    // V4 throw route -> RTN_THROW, no RTA_OIF.
    let throw_v4: Ipv4Net = "192.168.10.0/24".parse().unwrap();
    let msg_throw =
        build_route_replace_msg(9, 42, 5280, IpPrefix::V4(throw_v4), RouteAction::Throw);
    let ft = &parse_nlmsgs(&msg_throw).unwrap()[0];
    assert_eq!(ft.payload[6], RT_SCOPE_UNIVERSE);
    assert_eq!(ft.payload[7], RTN_THROW);
    let nlas_t = parse_nlas(&ft.payload[RTMSG_HDRLEN..]).unwrap();
    assert_eq!(
        nlas_t,
        vec![
            (RTA_TABLE, &5280u32.to_ne_bytes()[..]),
            (RTA_DST, &[192, 168, 10, 0][..]),
        ]
    );

    // V6 blackhole route -> RTN_BLACKHOLE, no RTA_OIF.
    let bh_v6: Ipv6Net = "::/1".parse().unwrap();
    let msg_bh = build_route_replace_msg(10, 42, 5280, IpPrefix::V6(bh_v6), RouteAction::Blackhole);
    let fbh = &parse_nlmsgs(&msg_bh).unwrap()[0];
    assert_eq!(fbh.payload[0], AF_INET6);
    assert_eq!(fbh.payload[1], 1);
    assert_eq!(fbh.payload[7], RTN_BLACKHOLE);

    // Del route -> RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, RT_SCOPE_NOWHERE.
    let del_msg = build_route_del_msg(11, 42, 5280, IpPrefix::V4(throw_v4), RouteAction::Throw);
    let fd = &parse_nlmsgs(&del_msg).unwrap()[0];
    assert_eq!(fd.msg_type, RTM_DELROUTE);
    assert_eq!(fd.flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(fd.payload[5], RTPROT_UNSPEC);
    assert_eq!(fd.payload[6], RT_SCOPE_NOWHERE);
    assert_eq!(fd.payload[7], RTN_THROW);

    // Default route (/0) omits RTA_DST so kernel accepts it cleanly.
    let def_v4: Ipv4Net = "0.0.0.0/0".parse().unwrap();
    let def_msg = build_route_replace_msg(
        12,
        42,
        5280,
        IpPrefix::V4(def_v4),
        RouteAction::Unicast { oif: 3 },
    );
    let fdef = &parse_nlmsgs(&def_msg).unwrap()[0];
    assert_eq!(fdef.payload[1], 0);
    let nlas_def = parse_nlas(&fdef.payload[RTMSG_HDRLEN..]).unwrap();
    assert!(!nlas_def.iter().any(|(k, _)| *k == RTA_DST));
}

#[test]
fn route_dump_and_dumped_del_wire_messages_exact() {
    let dump_msg = build_route_dump_msg(1, 2, IpFamily::V4, 5280);
    let f = &parse_nlmsgs(&dump_msg).unwrap()[0];
    assert_eq!(f.msg_type, RTM_GETROUTE);
    assert_eq!(f.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(f.payload[0], AF_INET);
    assert_eq!(&f.payload[1..RTMSG_HDRLEN], &[0u8; RTMSG_HDRLEN - 1]);
    assert_eq!(
        parse_nlas(&f.payload[RTMSG_HDRLEN..]).unwrap(),
        vec![(RTA_TABLE, &5280u32.to_ne_bytes()[..])]
    );

    let dumped = DumpedRoute {
        family: IpFamily::V6,
        dst_len: 64,
        src_len: 0,
        tos: 0,
        table: 5280,
        route_type: RTN_UNICAST,
        dst: Some(vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        src: None,
        oif: Some(12),
        gateway: None,
        via: None,
        multipath: None,
        priority: Some(1024),
        nh_id: None,
        has_extra_nexthop: false,
    };
    let del = build_dumped_route_del_msg(99, 123, &dumped);
    let fd = &parse_nlmsgs(&del).unwrap()[0];
    assert_eq!(fd.msg_type, RTM_DELROUTE);
    assert_eq!(fd.payload[0], AF_INET6);
    assert_eq!(fd.payload[1], 64);
    assert_eq!(fd.payload[6], RT_SCOPE_NOWHERE);
    assert_eq!(fd.payload[7], RTN_UNICAST);
    let parsed = parse_route_msg(fd.payload).unwrap().unwrap();
    assert_eq!(parsed.family, IpFamily::V6);
    assert_eq!(parsed.table, 5280);
    assert_eq!(parsed.oif, Some(12));
    assert_eq!(parsed.priority, Some(1024));
}

#[test]
fn addr_replace_v6_wire_message_exact() {
    let net: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let msg = build_addr_replace_v6_msg(5, 88, 17, net);
    let f = &parse_nlmsgs(&msg).unwrap()[0];
    assert_eq!(f.msg_type, RTM_NEWADDR);
    assert_eq!(
        f.flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    );
    assert_eq!(f.payload[0], AF_INET6);
    assert_eq!(f.payload[1], 128);
    assert_eq!(f.payload[2], IFA_F_NODAD as u8);
    assert_eq!(f.payload[3], RT_SCOPE_UNIVERSE);
    assert_eq!(read_u32_ne(&f.payload[4..8]), 17);
    let nlas = parse_nlas(&f.payload[IFADDRMSG_HDRLEN..]).unwrap();
    let expected_addr = net.addr().octets();
    assert_eq!(
        nlas,
        vec![
            (IFA_LOCAL, &expected_addr[..]),
            (IFA_ADDRESS, &expected_addr[..]),
            (IFA_FLAGS, &IFA_F_NODAD.to_ne_bytes()[..]),
        ]
    );

    let del_msg = build_addr_del_v6_msg(6, 88, 17, net);
    let df = &parse_nlmsgs(&del_msg).unwrap()[0];
    assert_eq!(df.msg_type, RTM_DELADDR);
    assert_eq!(df.flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(df.payload[0], AF_INET6);
    assert_eq!(df.payload[1], 128);
    assert_eq!(df.payload[2], 0);
    assert_eq!(df.payload[3], RT_SCOPE_UNIVERSE);
    assert_eq!(read_u32_ne(&df.payload[4..8]), 17);
    let dnlas = parse_nlas(&df.payload[IFADDRMSG_HDRLEN..]).unwrap();
    assert_eq!(
        dnlas,
        vec![
            (IFA_LOCAL, &expected_addr[..]),
            (IFA_ADDRESS, &expected_addr[..]),
        ]
    );
}

#[test]
fn rule_dump_and_all_rule_specs_roundtrip_wire() {
    let dump = build_rule_dump_msg(3, 9, IpFamily::V6);
    let f = &parse_nlmsgs(&dump).unwrap()[0];
    assert_eq!(f.msg_type, RTM_GETRULE);
    assert_eq!(f.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(f.payload.len(), FIB_RULE_HDRLEN);
    assert_eq!(f.payload[0], AF_INET6);
    assert_eq!(&f.payload[1..], &[0u8; FIB_RULE_HDRLEN - 1]);

    let specs = [
        FibRuleSpec {
            family: IpFamily::V4,
            priority: 5240,
            action: FR_ACT_TO_TBL,
            table: Some(RT_TABLE_MAIN),
            fwmark: Some((0x90000, 0xff0000)),
            suppress_prefixlen: None,
        },
        FibRuleSpec {
            family: IpFamily::V4,
            priority: 5245,
            action: FR_ACT_TO_TBL,
            table: Some(RT_TABLE_DEFAULT),
            fwmark: Some((0x90000, 0xff0000)),
            suppress_prefixlen: None,
        },
        FibRuleSpec {
            family: IpFamily::V4,
            priority: 5260,
            action: FR_ACT_TO_TBL,
            table: Some(RT_TABLE_MAIN),
            fwmark: None,
            suppress_prefixlen: Some(0),
        },
        FibRuleSpec {
            family: IpFamily::V4,
            priority: 5265,
            action: FR_ACT_TO_TBL,
            table: Some(5280),
            fwmark: None,
            suppress_prefixlen: None,
        },
        FibRuleSpec {
            family: IpFamily::V6,
            priority: 5266,
            action: FR_ACT_TO_TBL,
            table: Some(RT_TABLE_MAIN),
            fwmark: None,
            suppress_prefixlen: Some(0),
        },
        FibRuleSpec {
            family: IpFamily::V6,
            priority: 5267,
            action: FR_ACT_UNREACHABLE,
            table: None,
            fwmark: None,
            suppress_prefixlen: None,
        },
        FibRuleSpec {
            family: IpFamily::V4,
            priority: 5280,
            action: FR_ACT_TO_TBL,
            table: Some(RT_TABLE_MAIN),
            fwmark: None,
            suppress_prefixlen: Some(0),
        },
        FibRuleSpec {
            family: IpFamily::V4,
            priority: 5290,
            action: FR_ACT_TO_TBL,
            table: Some(5280),
            fwmark: None,
            suppress_prefixlen: None,
        },
    ];

    for (i, spec) in specs.iter().enumerate() {
        let add_msg = build_rule_msg(i as u32, 100, true, spec);
        let af = &parse_nlmsgs(&add_msg).unwrap()[0];
        assert_eq!(af.msg_type, RTM_NEWRULE);
        assert_eq!(
            af.flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        let parsed = parse_rule_msg(af.payload).unwrap();
        assert!(parsed.matches(spec), "roundtrip mismatch for {spec:?}");

        let del_msg = build_rule_msg(i as u32, 100, false, spec);
        let df = &parse_nlmsgs(&del_msg).unwrap()[0];
        assert_eq!(df.msg_type, RTM_DELRULE);
        assert_eq!(df.flags, NLM_F_REQUEST | NLM_F_ACK);
        let parsed_del = parse_rule_msg(df.payload).unwrap();
        assert!(parsed_del.matches(spec));
    }
}

#[test]
fn parse_rule_handles_suppress_sentinel_and_selectors() {
    // Rule with FRA_SUPPRESS_PREFIXLEN == u32::MAX (Linux "unset"), FRA_SUPPRESS_IFGROUP == u32::MAX,
    // and FRA_PROTOCOL (metadata, NOT a selector) should match a plain lookup-table rule.
    let mut body = vec![AF_INET, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
    push_test_nla(&mut body, FRA_PRIORITY, &5265u32.to_ne_bytes());
    push_test_nla(&mut body, FRA_TABLE, &5280u32.to_ne_bytes());
    push_test_nla(&mut body, FRA_SUPPRESS_PREFIXLEN, &u32::MAX.to_ne_bytes());
    push_test_nla(&mut body, FRA_SUPPRESS_IFGROUP, &u32::MAX.to_ne_bytes());
    push_test_nla(&mut body, FRA_PROTOCOL, &[2u8]);

    let parsed = parse_rule_msg(&body).unwrap();
    assert_eq!(parsed.suppress_prefixlen, None);
    assert!(!parsed.has_selectors);
    let lookup_spec = FibRuleSpec {
        family: IpFamily::V4,
        priority: 5265,
        action: FR_ACT_TO_TBL,
        table: Some(5280),
        fwmark: None,
        suppress_prefixlen: None,
    };
    assert!(parsed.matches(&lookup_spec));

    // Now add selector attributes and header selector fields -> has_selectors == true, must NOT match.
    for (selector_kind, selector_val) in [
        (FRA_IIFNAME, &b"eth0\0"[..]),
        (FRA_OIFNAME, &b"wan0\0"[..]),
        (FRA_UID_RANGE, &[0u8; 8][..]),
        (FRA_DST, &[10, 0, 0, 1][..]),
        (FRA_SRC, &[192, 168, 1, 1][..]),
        (FRA_FLOW, &1u32.to_ne_bytes()[..]),
        (FRA_TUN_ID, &42u64.to_ne_bytes()[..]),
        (FRA_L3MDEV, &[1u8][..]),
        (FRA_IP_PROTO, &[6u8][..]),
        (FRA_SPORT_RANGE, &[0u8; 4][..]),
        (FRA_DPORT_RANGE, &[0u8; 4][..]),
        (FRA_DSCP, &[0x2eu8][..]),
        (FRA_FLOWLABEL, &[0u8; 8][..]),
        (FRA_SUPPRESS_IFGROUP, &10u32.to_ne_bytes()[..]),
        (FRA_GOTO, &100u32.to_ne_bytes()[..]),
        // Wrong-length allowlisted attributes must also fail closed into `has_selectors = true`.
        (FRA_FWMARK, &[1u8, 2][..]),
        (FRA_FWMASK, &[1u8, 2][..]),
        (FRA_PRIORITY, &[1u8, 2][..]),
        (FRA_TABLE, &[1u8, 2][..]),
        (FRA_SUPPRESS_PREFIXLEN, &[1u8, 2][..]),
        (FRA_PROTOCOL, &[2u8, 3][..]),
    ] {
        let mut b = body.clone();
        push_test_nla(&mut b, selector_kind, selector_val);
        let r = parse_rule_msg(&b).unwrap();
        assert!(
            r.has_selectors,
            "expected has_selectors for nla {selector_kind}"
        );
        assert!(!r.matches(&lookup_spec));
    }

    // `FRA_PAD` is non-selector metadata like `FRA_PROTOCOL`.
    let mut with_pad = body.clone();
    push_test_nla(&mut with_pad, FRA_PAD, &[]);
    let pad_rule = parse_rule_msg(&with_pad).unwrap();
    assert!(!pad_rule.has_selectors);
    assert!(pad_rule.matches(&lookup_spec));

    // Non-zero header dst_len or rule flags (`FIB_RULE_INVERT`) marks selector present.
    let mut with_dst_len = body.clone();
    with_dst_len[1] = 24;
    assert!(parse_rule_msg(&with_dst_len).unwrap().has_selectors);

    let mut with_invert_flag = body;
    with_invert_flag[8..12].copy_from_slice(&1u32.to_ne_bytes());
    assert!(parse_rule_msg(&with_invert_flag).unwrap().has_selectors);

    // `FibRule::wildcard_matches` models kernel `rule_find()` subset-wildcard deletion.
    let admin_marked_rule = FibRule {
        family: IpFamily::V4,
        priority: 5265,
        action: FR_ACT_TO_TBL,
        table: 5280,
        fwmark: Some(0x100),
        fwmask: Some(0xff00),
        suppress_prefixlen: None,
        has_selectors: true,
    };
    assert!(admin_marked_rule.wildcard_matches(&lookup_spec));
    assert!(!admin_marked_rule.matches(&lookup_spec));

    let other_table_spec = FibRuleSpec {
        table: Some(254),
        ..lookup_spec
    };
    assert!(!admin_marked_rule.wildcard_matches(&other_table_spec));
}

#[test]
fn parse_route_skips_cloned_and_parses_nlmsg_error_and_malformed_safely() {
    // Cloned route returns Ok(None).
    let mut cloned = vec![0u8; RTMSG_HDRLEN];
    cloned[0] = AF_INET;
    cloned[8..12].copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
    assert_eq!(parse_route_msg(&cloned).unwrap(), None);

    // NLMSG_ERROR ACK (errno = 0) with NLM_F_ACK_TLVS.
    let orig = build_synthetic_nlmsg(RTM_NEWRULE, NLM_F_REQUEST, 44, 55, &[0u8; 4]);
    let mut ack_payload = Vec::new();
    ack_payload.extend_from_slice(&0i32.to_ne_bytes());
    ack_payload.extend_from_slice(&orig[..NLMSG_HDRLEN]);
    let ack = parse_nlmsg_error(NLM_F_ACK_TLVS | NLM_F_CAPPED, &ack_payload).unwrap();
    assert_eq!(ack.errno, 0);
    assert_eq!(ack.orig_seq, 44);
    assert_eq!(ack.orig_pid, 55);
    assert_eq!(ack.extack, None);

    // NLMSG_ERROR with NLM_F_CAPPED | NLM_F_ACK_TLVS and extack string.
    let mut capped_err = Vec::new();
    capped_err.extend_from_slice(&(-libc_like_errno::EEXIST).to_ne_bytes());
    capped_err.extend_from_slice(&orig[..NLMSG_HDRLEN]);
    push_test_nla(&mut capped_err, NLMSGERR_ATTR_MSG, b"File exists\0");
    let rep = parse_nlmsg_error(NLM_F_CAPPED | NLM_F_ACK_TLVS, &capped_err).unwrap();
    assert_eq!(rep.errno, 17);
    assert_eq!(rep.extack.as_deref(), Some("File exists"));

    // Uncapped NLMSG_ERROR places TLVs after aligned echoed full request message.
    let mut uncapped_err = Vec::new();
    uncapped_err.extend_from_slice(&(-libc_like_errno::EINVAL).to_ne_bytes());
    uncapped_err.extend_from_slice(&orig);
    push_test_nla(&mut uncapped_err, NLMSGERR_ATTR_MSG, b"Bad attribute");
    let urep = parse_nlmsg_error(NLM_F_ACK_TLVS, &uncapped_err).unwrap();
    assert_eq!(urep.errno, 22);
    assert_eq!(urep.extack.as_deref(), Some("Bad attribute"));

    // i32::MIN never panics on negation; positive raw error codes are rejected.
    let mut min_err = Vec::new();
    min_err.extend_from_slice(&i32::MIN.to_ne_bytes());
    min_err.extend_from_slice(&orig[..NLMSG_HDRLEN]);
    assert_eq!(parse_nlmsg_error(0, &min_err).unwrap().errno, 22);

    let mut pos_err = Vec::new();
    pos_err.extend_from_slice(&17i32.to_ne_bytes());
    pos_err.extend_from_slice(&orig[..NLMSG_HDRLEN]);
    assert_eq!(
        parse_nlmsg_error(0, &pos_err),
        Err(NetlinkDecodeError::InvalidErrorCode(17))
    );

    // `extract_extack_msg` direct checks (absent, NUL-trimmed, non-UTF8).
    let mut tlvs = Vec::new();
    push_test_nla(&mut tlvs, 99, b"ignored");
    assert_eq!(extract_extack_msg(&tlvs), None);
    push_test_nla(&mut tlvs, NLMSGERR_ATTR_MSG, &[b'o', b'k', 0xff, 0]);
    assert_eq!(extract_extack_msg(&tlvs).as_deref(), Some("ok\u{fffd}"));

    // Multi-frame `parse_nlmsgs` handles unaligned `nlmsg_len` + alignment padding between frames.
    let mut multi = Vec::new();
    // Frame 1: nlmsg_len = 21 (16 hdr + 5 payload), padded to 24.
    multi.extend_from_slice(&21u32.to_ne_bytes());
    multi.extend_from_slice(&NLMSG_NOOP.to_ne_bytes());
    multi.extend_from_slice(&NLM_F_MULTI.to_ne_bytes());
    multi.extend_from_slice(&11u32.to_ne_bytes());
    multi.extend_from_slice(&22u32.to_ne_bytes());
    multi.extend_from_slice(&[1, 2, 3, 4, 5, 0, 0, 0]);
    multi.extend_from_slice(&build_synthetic_nlmsg(
        NLMSG_DONE,
        NLM_F_MULTI,
        11,
        22,
        &[0; 4],
    ));
    let mframes = parse_nlmsgs(&multi).unwrap();
    assert_eq!(mframes.len(), 2);
    assert_eq!(mframes[0].payload, &[1, 2, 3, 4, 5]);
    assert_eq!(mframes[1].msg_type, NLMSG_DONE);

    // Unaligned NLA (5B payload -> padded to 12B total) + `NLA_F_NESTED` / `NLA_F_NET_BYTEORDER` flags.
    let mut nla_buf = Vec::new();
    push_test_nla(&mut nla_buf, RTA_DST | 0x8000, &[1, 2, 3, 4, 5]);
    push_test_nla(&mut nla_buf, RTA_OIF | 0x4000, &9u32.to_ne_bytes());
    let parsed_nlas = parse_nlas(&nla_buf).unwrap();
    assert_eq!(
        parsed_nlas,
        vec![
            (RTA_DST, &[1, 2, 3, 4, 5][..]),
            (RTA_OIF, &9u32.to_ne_bytes()[..]),
        ]
    );

    // Malformed / truncated buffers fail cleanly without panicking or looping.
    assert!(parse_nlmsgs(&[0u8; 8]).is_err());
    let mut zero_len_msg = vec![0u8; 16];
    zero_len_msg[0..4].copy_from_slice(&8u32.to_ne_bytes());
    assert!(parse_nlmsgs(&zero_len_msg).is_err());
    let mut overlong_msg = vec![0u8; 16];
    overlong_msg[0..4].copy_from_slice(&999u32.to_ne_bytes());
    assert!(parse_nlmsgs(&overlong_msg).is_err());

    assert!(parse_nlas(&[0u8; 2]).is_err());
    let mut short_attr = vec![0u8; 4];
    short_attr[0..2].copy_from_slice(&2u16.to_ne_bytes());
    assert!(parse_nlas(&short_attr).is_err());
    let mut overlong_attr = vec![0u8; 8];
    overlong_attr[0..2].copy_from_slice(&100u16.to_ne_bytes());
    assert!(parse_nlas(&overlong_attr).is_err());
}

#[test]
fn route_prefix_validation_dumped_del_msg_and_keep_matching() {
    // `dst_len > 0` without `RTA_DST`, `dst_len > max_bits`, and `src_len` errors fail closed.
    let mut missing_dst = vec![0u8; RTMSG_HDRLEN];
    missing_dst[0] = AF_INET;
    missing_dst[1] = 24;
    assert!(matches!(
        parse_route_msg(&missing_dst),
        Err(NetlinkDecodeError::InvalidRoutePrefix {
            family: IpFamily::V4,
            dst_len: 24,
            src_len: 0
        })
    ));

    let mut overlong_v4 = vec![0u8; RTMSG_HDRLEN];
    overlong_v4[0] = AF_INET;
    overlong_v4[1] = 33;
    push_test_nla(&mut overlong_v4, RTA_DST, &[10, 0, 0, 0]);
    assert!(matches!(
        parse_route_msg(&overlong_v4),
        Err(NetlinkDecodeError::InvalidRoutePrefix { .. })
    ));

    let mut missing_src = vec![0u8; RTMSG_HDRLEN];
    missing_src[0] = AF_INET6;
    missing_src[2] = 64;
    assert!(matches!(
        parse_route_msg(&missing_src),
        Err(NetlinkDecodeError::InvalidRoutePrefix {
            family: IpFamily::V6,
            dst_len: 0,
            src_len: 64
        })
    ));

    let mut overlong_v6_src = vec![0u8; RTMSG_HDRLEN];
    overlong_v6_src[0] = AF_INET6;
    overlong_v6_src[2] = 129;
    assert!(matches!(
        parse_route_msg(&overlong_v6_src),
        Err(NetlinkDecodeError::InvalidRoutePrefix { .. })
    ));

    // `build_dumped_route_del_msg` for `/0` default route + `gateway` + `priority` + `table < 256`.
    let gw_route = DumpedRoute {
        family: IpFamily::V4,
        dst_len: 0,
        src_len: 0,
        tos: 0,
        table: 100,
        route_type: RTN_UNICAST,
        dst: None,
        src: None,
        oif: Some(3),
        gateway: Some(vec![10, 0, 0, 1]),
        via: None,
        multipath: None,
        priority: Some(50),
        nh_id: None,
        has_extra_nexthop: false,
    };
    let del_bytes = build_dumped_route_del_msg(9, 12, &gw_route);
    let del_frame = &parse_nlmsgs(&del_bytes).unwrap()[0];
    assert_eq!(del_frame.msg_type, RTM_DELROUTE);
    assert_eq!(del_frame.payload[4], 100);
    let del_nlas = parse_nlas(&del_frame.payload[RTMSG_HDRLEN..]).unwrap();
    assert!(!del_nlas.iter().any(|(t, _)| *t == RTA_TABLE));
    let reparsed = parse_route_msg(del_frame.payload).unwrap().unwrap();
    assert_eq!(reparsed, gw_route);

    // `dumped_route_matches_keep`: handles unicast match, metrics, nexthop attrs, and v6 blackhole.
    let keep_v4_net: Ipv4Net = "10.20.0.0/24".parse().unwrap();
    let keep_bh_v6: Ipv6Net = "::/1".parse().unwrap();
    let keep = vec![
        (IpPrefix::V4(keep_v4_net), RouteAction::Unicast { oif: 7 }),
        (IpPrefix::V6(keep_bh_v6), RouteAction::Blackhole),
    ];

    let exact_v4 = DumpedRoute {
        family: IpFamily::V4,
        dst_len: 24,
        src_len: 0,
        tos: 0,
        table: 5280,
        route_type: RTN_UNICAST,
        dst: Some(vec![10, 20, 0, 0]),
        src: None,
        oif: Some(7),
        gateway: None,
        via: None,
        multipath: None,
        priority: Some(0),
        nh_id: None,
        has_extra_nexthop: false,
    };
    assert!(dumped_route_matches_keep(&exact_v4, &keep));
    assert!(dumped_route_matches_keep(
        &DumpedRoute {
            priority: None,
            ..exact_v4.clone()
        },
        &keep
    ));
    assert!(!dumped_route_matches_keep(
        &DumpedRoute {
            priority: Some(50),
            ..exact_v4.clone()
        },
        &keep
    ));

    let wrong_oif = DumpedRoute {
        oif: Some(8),
        ..exact_v4.clone()
    };
    assert!(!dumped_route_matches_keep(&wrong_oif, &keep));

    let with_gw = DumpedRoute {
        gateway: Some(vec![10, 20, 0, 1]),
        ..exact_v4
    };
    assert!(!dumped_route_matches_keep(&with_gw, &keep));

    for attr in [RTA_MULTIPATH, RTA_VIA, RTA_NH_ID] {
        let mut exotic = vec![
            AF_INET,
            24,
            0,
            0,
            RT_TABLE_UNSPEC,
            RTPROT_BOOT,
            RT_SCOPE_LINK,
            RTN_UNICAST,
            0,
            0,
            0,
            0,
        ];
        push_test_nla(&mut exotic, RTA_TABLE, &5280u32.to_ne_bytes());
        push_test_nla(&mut exotic, RTA_DST, &[10, 20, 0, 0]);
        if attr != RTA_MULTIPATH {
            push_test_nla(&mut exotic, RTA_OIF, &7u32.to_ne_bytes());
        }
        let val: Vec<u8> = if attr == RTA_NH_ID {
            // Linux `nexthop_compat_mode=1` emits compatibility `RTA_GATEWAY` + `RTA_OIF` alongside `RTA_NH_ID`.
            push_test_nla(&mut exotic, RTA_GATEWAY, &[10, 20, 0, 1]);
            42u32.to_ne_bytes().to_vec()
        } else if attr == RTA_VIA {
            vec![
                AF_INET6, 0, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]
        } else {
            // Synthetic 8-byte `rtnexthop` header (`rtnh_len=8`, `rtnh_ifindex=9`).
            let mut mp = vec![8, 0, 0, 0];
            mp.extend_from_slice(&9i32.to_ne_bytes());
            mp
        };
        push_test_nla(&mut exotic, attr, &val);
        let parsed_exotic = parse_route_msg(&exotic).unwrap().unwrap();
        assert!(parsed_exotic.has_extra_nexthop);
        assert!(!dumped_route_matches_keep(&parsed_exotic, &keep));
        let del_ex = build_dumped_route_del_msg(10, 12, &parsed_exotic);
        let del_ex_frame = &parse_nlmsgs(&del_ex).unwrap()[0];
        let ex_nlas = parse_nlas(&del_ex_frame.payload[RTMSG_HDRLEN..]).unwrap();
        if attr == RTA_NH_ID {
            assert_eq!(parsed_exotic.nh_id, Some(42));
            assert!(ex_nlas.contains(&(RTA_NH_ID, &42u32.to_ne_bytes()[..])));
            assert!(
                !ex_nlas
                    .iter()
                    .any(|(t, _)| *t == RTA_OIF || *t == RTA_GATEWAY)
            );
        } else if attr == RTA_VIA {
            assert_eq!(parsed_exotic.nh_id, None);
            assert_eq!(parsed_exotic.via.as_deref(), Some(val.as_slice()));
            assert!(ex_nlas.contains(&(RTA_VIA, val.as_slice())));
            assert!(ex_nlas.contains(&(RTA_OIF, &7u32.to_ne_bytes()[..])));
        } else {
            assert_eq!(parsed_exotic.nh_id, None);
            assert_eq!(parsed_exotic.multipath.as_deref(), Some(val.as_slice()));
            assert!(ex_nlas.contains(&(RTA_MULTIPATH, val.as_slice())));
            assert!(!ex_nlas.iter().any(|(t, _)| *t == RTA_OIF));
        }
    }

    let mut bh_dst = vec![0u8; 16];
    let v6_bh = DumpedRoute {
        family: IpFamily::V6,
        dst_len: 1,
        src_len: 0,
        tos: 0,
        table: 5280,
        route_type: RTN_BLACKHOLE,
        dst: Some(std::mem::take(&mut bh_dst)),
        src: None,
        oif: Some(1),
        gateway: None,
        via: None,
        multipath: None,
        priority: Some(IP6_RT_PRIO_USER),
        nh_id: None,
        has_extra_nexthop: false,
    };
    assert!(dumped_route_matches_keep(&v6_bh, &keep));
    assert!(dumped_route_matches_keep(
        &DumpedRoute {
            priority: None,
            ..v6_bh.clone()
        },
        &keep
    ));
    assert!(!dumped_route_matches_keep(
        &DumpedRoute {
            priority: Some(256),
            ..v6_bh
        },
        &keep
    ));
}

mod libc_like_errno {
    pub(super) const EEXIST: i32 = 17;
    pub(super) const EINVAL: i32 = 22;
}

#[cfg(target_os = "linux")]
#[test]
fn abi_constants_match_libc() {
    assert_eq!(i32::from(AF_UNSPEC), libc::AF_UNSPEC);
    assert_eq!(i32::from(AF_INET), libc::AF_INET);
    assert_eq!(i32::from(AF_INET6), libc::AF_INET6);
    assert_eq!(i32::from(NLMSG_NOOP), libc::NLMSG_NOOP);
    assert_eq!(i32::from(NLMSG_ERROR), libc::NLMSG_ERROR);
    assert_eq!(i32::from(NLMSG_DONE), libc::NLMSG_DONE);
    assert_eq!(i32::from(NLM_F_REQUEST), libc::NLM_F_REQUEST);
    assert_eq!(i32::from(NLM_F_MULTI), libc::NLM_F_MULTI);
    assert_eq!(i32::from(NLM_F_ACK), libc::NLM_F_ACK);
    assert_eq!(i32::from(NLM_F_DUMP_INTR), libc::NLM_F_DUMP_INTR);
    assert_eq!(i32::from(NLM_F_DUMP), libc::NLM_F_DUMP);
    assert_eq!(i32::from(NLM_F_CREATE), libc::NLM_F_CREATE);
    assert_eq!(i32::from(NLM_F_REPLACE), libc::NLM_F_REPLACE);
    assert_eq!(i32::from(NLM_F_EXCL), libc::NLM_F_EXCL);
    assert_eq!(i32::from(NLM_F_CAPPED), libc::NLM_F_CAPPED);
    assert_eq!(i32::from(NLM_F_ACK_TLVS), libc::NLM_F_ACK_TLVS);
    assert_eq!(RTM_NEWLINK, libc::RTM_NEWLINK);
    assert_eq!(RTM_DELLINK, libc::RTM_DELLINK);
    assert_eq!(RTM_NEWADDR, libc::RTM_NEWADDR);
    assert_eq!(RTM_DELADDR, libc::RTM_DELADDR);
    assert_eq!(RTM_GETADDR, libc::RTM_GETADDR);
    assert_eq!(RTM_NEWROUTE, libc::RTM_NEWROUTE);
    assert_eq!(RTM_DELROUTE, libc::RTM_DELROUTE);
    assert_eq!(RTM_GETROUTE, libc::RTM_GETROUTE);
    assert_eq!(RTM_NEWRULE, libc::RTM_NEWRULE);
    assert_eq!(RTM_DELRULE, libc::RTM_DELRULE);
    assert_eq!(RTM_GETRULE, libc::RTM_GETRULE);
    assert_eq!(RTA_DST, libc::RTA_DST);
    assert_eq!(RTA_SRC, libc::RTA_SRC);
    assert_eq!(RTA_OIF, libc::RTA_OIF);
    assert_eq!(RTA_GATEWAY, libc::RTA_GATEWAY);
    assert_eq!(RTA_PRIORITY, libc::RTA_PRIORITY);
    assert_eq!(RTA_MULTIPATH, libc::RTA_MULTIPATH);
    assert_eq!(RTA_TABLE, libc::RTA_TABLE);
    #[cfg(target_env = "gnu")]
    assert_eq!(RTA_VIA, libc::RTA_VIA);
    #[cfg(not(target_env = "gnu"))]
    assert_eq!(RTA_VIA, 18);
    assert_eq!(RTPROT_UNSPEC, libc::RTPROT_UNSPEC);
    assert_eq!(RTPROT_BOOT, libc::RTPROT_BOOT);
    assert_eq!(RT_SCOPE_UNIVERSE, libc::RT_SCOPE_UNIVERSE);
    assert_eq!(RT_SCOPE_LINK, libc::RT_SCOPE_LINK);
    assert_eq!(RT_SCOPE_NOWHERE, libc::RT_SCOPE_NOWHERE);
    assert_eq!(RT_TABLE_UNSPEC, libc::RT_TABLE_UNSPEC);
    assert_eq!(RT_TABLE_DEFAULT, u32::from(libc::RT_TABLE_DEFAULT));
    assert_eq!(RT_TABLE_MAIN, u32::from(libc::RT_TABLE_MAIN));
    assert_eq!(RT_TABLE_LOCAL, u32::from(libc::RT_TABLE_LOCAL));
    assert_eq!(RTM_F_CLONED, libc::RTM_F_CLONED);
    assert_eq!(RTN_UNICAST, libc::RTN_UNICAST);
    assert_eq!(RTN_BLACKHOLE, libc::RTN_BLACKHOLE);
    assert_eq!(RTN_THROW, libc::RTN_THROW);
    assert_eq!(IFA_ADDRESS, libc::IFA_ADDRESS);
    assert_eq!(IFA_LOCAL, libc::IFA_LOCAL);
    assert_eq!(IFA_LABEL, libc::IFA_LABEL);
    assert_eq!(IFA_FLAGS, libc::IFA_FLAGS);
    assert_eq!(IFA_F_NODAD, libc::IFA_F_NODAD);
    assert_eq!(IFA_F_DADFAILED, libc::IFA_F_DADFAILED);
    assert_eq!(IFF_UP, libc::IFF_UP as u32);
    assert_eq!(RTNLGRP_IPV4_RULE, libc::RTNLGRP_IPV4_RULE as i32);
    assert_eq!(RTNLGRP_IPV6_RULE, libc::RTNLGRP_IPV6_RULE as i32);
    assert_eq!(IFLA_IFNAME, libc::IFLA_IFNAME);
    assert_eq!(NLMSG_HDRLEN, core::mem::size_of::<libc::nlmsghdr>());
    assert_eq!(IFINFOMSG_HDRLEN, core::mem::size_of::<libc::ifinfomsg>());
    assert_eq!(core::mem::size_of::<libc::nlmsgerr>(), 20);
    assert_eq!(RTMSG_HDRLEN, 12);
    assert_eq!(IFADDRMSG_HDRLEN, core::mem::size_of::<libc::ifaddrmsg>());
    assert_eq!(NLA_HDRLEN, core::mem::size_of::<libc::nlattr>());
}

#[test]
fn link_del_wire_message_exact_and_validates_ifname() {
    let msg = build_link_del_msg(11, 99, "keel0").unwrap();
    let frames = parse_nlmsgs(&msg).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].msg_type, RTM_DELLINK);
    assert_eq!(frames[0].flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(frames[0].seq, 11);
    assert_eq!(frames[0].pid, 99);
    assert!(
        frames[0].payload[..IFINFOMSG_HDRLEN]
            .iter()
            .all(|&b| b == 0)
    );
    let nlas = parse_nlas(&frames[0].payload[IFINFOMSG_HDRLEN..]).unwrap();
    assert_eq!(nlas, vec![(IFLA_IFNAME, b"keel0\0".as_slice())]);
    assert_eq!(msg.len() % 4, 0);

    for bad in [
        "",
        "-keel0",
        "keel 0",
        "keel\0",
        "keel/0",
        "0123456789abcdef",
    ] {
        assert!(build_link_del_msg(1, 2, bad).is_err(), "bad name {bad:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn live_kernel_if_nametoindex_lo() {
    let mut backend = sys::LinuxNetlinkBackend::new();
    let idx = backend.if_index("lo").expect("loopback must exist");
    assert!(idx > 0);
    assert!(backend.if_index("keel-no-such-if").is_err());
    assert!(backend.if_index("bad\0if").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn live_kernel_dump_rules_and_table_5280_routes() {
    let mut backend = sys::LinuxNetlinkBackend::new();

    // Standard kernel RPDB always has local/main/default rules with unset suppress_prefixlen
    // when `CONFIG_IP_MULTIPLE_TABLES=y`; kernels compiled without multiple tables return
    // `RuleDump::Unsupported` and alias table 5280 onto `main`, so skip table 5280 ops then.
    if let RuleDump::Supported(v4_rules) = backend
        .list_rules(IpFamily::V4)
        .expect("RTM_GETRULE IPv4 must succeed without CAP_NET_ADMIN")
    {
        assert!(
            v4_rules.iter().any(|r| r.table == RT_TABLE_MAIN
                && r.suppress_prefixlen.is_none()
                && !r.has_selectors),
            "expected main table rule without selectors in v4 dump: {v4_rules:?}"
        );
        assert!(
            v4_rules
                .iter()
                .any(|r| r.table == RT_TABLE_LOCAL || r.table == RT_TABLE_DEFAULT),
            "expected local/default rule in v4 dump: {v4_rules:?}"
        );

        // Listing/flushing/pruning table 5280 uses strict user-space table filtering (even if
        // kernel lacks strict chk) and only exercises empty flush/prune when no live daemon
        // routes exist.
        let v4_routes = backend
            .list_table_routes(IpFamily::V4, 5280)
            .expect("table 5280 v4 list must succeed");
        if v4_routes.is_empty() {
            backend
                .route_flush_table(IpFamily::V4, 5280)
                .expect("table 5280 v4 flush on empty table must succeed");
            backend
                .route_prune_stale(IpFamily::V4, 5280, &[])
                .expect("table 5280 v4 prune on empty table must succeed");
        }
    }

    if std::path::Path::new("/proc/net/if_inet6").exists()
        && let RuleDump::Supported(v6_rules) = backend
            .list_rules(IpFamily::V6)
            .expect("RTM_GETRULE IPv6 must succeed or report Unsupported without CAP_NET_ADMIN")
    {
        assert!(
            v6_rules.iter().any(|r| r.table == RT_TABLE_MAIN
                && r.suppress_prefixlen.is_none()
                && !r.has_selectors),
            "expected main table rule without selectors in v6 dump: {v6_rules:?}"
        );
        let v6_routes = backend
            .list_table_routes(IpFamily::V6, 5280)
            .expect("table 5280 v6 list must succeed");
        if v6_routes.is_empty() {
            backend
                .route_flush_table(IpFamily::V6, 5280)
                .expect("table 5280 v6 flush on empty table must succeed");
            backend
                .route_prune_stale(IpFamily::V6, 5280, &[])
                .expect("table 5280 v6 prune on empty table must succeed");
        }
    }

    // Refusing system tables prevents catastrophic host route deletion even if called erroneously.
    for bad_table in [0, RT_TABLE_DEFAULT, RT_TABLE_MAIN, RT_TABLE_LOCAL] {
        assert!(
            backend.route_flush_table(IpFamily::V4, bad_table).is_err(),
            "must refuse flushing system table {bad_table}"
        );
    }
}

#[test]
fn link_set_up_addr_v4_and_addr_dump_wire_messages_and_parsers() {
    assert!(build_link_set_up_msg(1, 9, 0).is_err());
    assert!(build_link_set_up_msg(1, 9, u32::MAX).is_err());
    let up_msg = build_link_set_up_msg(3, 99, 7).unwrap();
    let up_frames = parse_nlmsgs(&up_msg).unwrap();
    assert_eq!(up_frames.len(), 1);
    assert_eq!(up_frames[0].msg_type, RTM_NEWLINK);
    assert_eq!(up_frames[0].flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(up_frames[0].payload.len(), IFINFOMSG_HDRLEN);
    assert_eq!(up_frames[0].payload[0], AF_UNSPEC);
    assert_eq!(read_i32_ne(&up_frames[0].payload[4..8]), 7);
    assert_eq!(read_u32_ne(&up_frames[0].payload[8..12]), IFF_UP);
    assert_eq!(read_u32_ne(&up_frames[0].payload[12..16]), IFF_UP);

    let dump_v4 = build_addr_dump_msg(4, 99, IpFamily::V4, 7);
    let df = parse_nlmsgs(&dump_v4).unwrap();
    assert_eq!(df[0].msg_type, RTM_GETADDR);
    assert_eq!(df[0].flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(df[0].payload[0], AF_INET);
    assert_eq!(read_u32_ne(&df[0].payload[4..8]), 7);

    let v4: Ipv4Net = "100.64.0.1/32".parse().unwrap();
    let add_v4 = build_addr_replace_v4_msg(5, 99, 7, v4);
    let af = parse_nlmsgs(&add_v4).unwrap();
    assert_eq!(af[0].msg_type, RTM_NEWADDR);
    assert_eq!(
        af[0].flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    );
    assert_eq!(parse_addr_msg_v4(af[0].payload, 7).unwrap(), Some(v4));
    assert_eq!(parse_addr_msg_v4(af[0].payload, 8).unwrap(), None);

    let del_v4 = build_addr_del_v4_msg(6, 99, 7, v4);
    let delf = parse_nlmsgs(&del_v4).unwrap();
    assert_eq!(delf[0].msg_type, RTM_DELADDR);
    assert_eq!(delf[0].flags, NLM_F_REQUEST | NLM_F_ACK);
    assert_eq!(parse_addr_msg_v4(delf[0].payload, 7).unwrap(), Some(v4));

    // Point-to-point peer mismatch (`IFA_LOCAL != IFA_ADDRESS`) must not masquerade as self `/32`.
    let mut ptp = vec![AF_INET, 32, 0, RT_SCOPE_UNIVERSE];
    ptp.extend_from_slice(&7u32.to_ne_bytes());
    push_test_nla(&mut ptp, IFA_LOCAL, &[100, 64, 0, 1]);
    push_test_nla(&mut ptp, IFA_ADDRESS, &[10, 0, 0, 1]);
    assert_eq!(parse_addr_msg_v4(&ptp, 7).unwrap(), None);

    // `IFA_F_DADFAILED` IPv6 address must not count as healthy live self_v6.
    let v6: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let add_v6 = build_addr_replace_v6_msg(7, 99, 7, v6);
    let v6f = parse_nlmsgs(&add_v6).unwrap();
    assert_eq!(parse_addr_msg_v6(v6f[0].payload, 7).unwrap(), Some(v6));
    let mut dadfailed = v6f[0].payload.to_vec();
    push_test_nla(&mut dadfailed, IFA_FLAGS, &IFA_F_DADFAILED.to_ne_bytes());
    assert_eq!(parse_addr_msg_v6(&dadfailed, 7).unwrap(), None);
}

#[test]
fn tamper_filter_detects_only_tun_and_keel_removals_without_self_trigger() {
    let mut filter = TamperFilter::new("tailscale0".to_owned(), Some(7));

    // 1. Self-healing `NEW` messages and `IFF_UP` link messages MUST NOT trigger (`false`).
    let v4: Ipv4Net = "100.64.0.1/32".parse().unwrap();
    let v6: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let new_addr_v4 = build_addr_replace_v4_msg(1, 0, 7, v4);
    let new_addr_v6 = build_addr_replace_v6_msg(2, 0, 7, v6);
    let new_route = build_route_replace_msg(
        3,
        0,
        5280,
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 },
    );
    let new_rule = build_rule_msg(4, 0, true, &crate::linux::rule_lookup_table(IpFamily::V4));
    let link_up = build_link_set_up_msg(5, 0, 7).unwrap();
    for benign in [&new_addr_v4, &new_addr_v6, &new_route, &new_rule, &link_up] {
        assert!(!filter.ingest_packet(benign));
    }

    // 2. Unrelated interfaces, link-local `fe80::` churn, `main` table routes, cloned routes,
    //    and non-Keelscale rule priorities MUST NOT trigger (`false`).
    let del_other_if = build_addr_del_v4_msg(6, 0, 99, v4);
    assert!(!filter.ingest_packet(&del_other_if));

    let mut ll_del_body = vec![AF_INET6, 64, 0, RT_SCOPE_LINK];
    ll_del_body.extend_from_slice(&7u32.to_ne_bytes());
    let ll_del = build_synthetic_nlmsg(RTM_DELADDR, 0, 7, 0, &ll_del_body);
    assert!(!filter.ingest_packet(&ll_del));

    let del_main_route = build_route_del_msg(
        8,
        0,
        RT_TABLE_MAIN,
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 },
    );
    assert!(!filter.ingest_packet(&del_main_route));

    let mut cloned_del_body = vec![
        AF_INET,
        32,
        0,
        0,
        RT_TABLE_UNSPEC,
        RTPROT_BOOT,
        RT_SCOPE_LINK,
        RTN_UNICAST,
    ];
    cloned_del_body.extend_from_slice(&RTM_F_CLONED.to_ne_bytes());
    push_test_nla(&mut cloned_del_body, RTA_TABLE, &5280u32.to_ne_bytes());
    let cloned_del = build_synthetic_nlmsg(RTM_DELROUTE, 0, 9, 0, &cloned_del_body);
    assert!(!filter.ingest_packet(&cloned_del));

    let del_other_rule = build_rule_msg(
        10,
        0,
        false,
        &FibRuleSpec {
            family: IpFamily::V4,
            priority: 100,
            action: crate::netlink::FR_ACT_TO_TBL,
            table: Some(100),
            fwmark: None,
            suppress_prefixlen: None,
        },
    );
    assert!(!filter.ingest_packet(&del_other_rule));

    // 3. Real tamper events (`RTM_DELADDR` on `tailscale0`, `RTM_DELROUTE` in `table 5280`,
    //    `RTM_DELRULE` on `5265`, `RTM_NEWLINK` ~IFF_UP, `RTM_DELLINK`) MUST trigger (`true`).
    let del_tun_v4 = build_addr_del_v4_msg(11, 0, 7, v4);
    assert!(filter.ingest_packet(&del_tun_v4));

    let del_5280_route = build_route_del_msg(
        12,
        0,
        5280,
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 },
    );
    assert!(filter.ingest_packet(&del_5280_route));

    let del_keel_rule =
        build_rule_msg(13, 0, false, &crate::linux::rule_lookup_table(IpFamily::V4));
    assert!(filter.ingest_packet(&del_keel_rule));

    let mut link_down_body = vec![AF_UNSPEC, 0, 0, 0];
    link_down_body.extend_from_slice(&7i32.to_ne_bytes());
    link_down_body.extend_from_slice(&0u32.to_ne_bytes()); // ~IFF_UP
    link_down_body.extend_from_slice(&IFF_UP.to_ne_bytes());
    let link_down = build_synthetic_nlmsg(RTM_NEWLINK, 0, 14, 0, &link_down_body);
    assert!(filter.ingest_packet(&link_down));

    // Recreated `tailscale0` on new `if_index = 42` updates tracked index on `RTM_NEWLINK`
    // (without triggering while `IFF_UP` is set) and catches subsequent `RTM_DELLINK`.
    let mut recreate_body = vec![AF_UNSPEC, 0, 0, 0];
    recreate_body.extend_from_slice(&42i32.to_ne_bytes());
    recreate_body.extend_from_slice(&IFF_UP.to_ne_bytes());
    recreate_body.extend_from_slice(&IFF_UP.to_ne_bytes());
    push_test_nla(&mut recreate_body, IFLA_IFNAME, b"tailscale0\0");
    let recreate_msg = build_synthetic_nlmsg(RTM_NEWLINK, 0, 15, 0, &recreate_body);
    assert!(!filter.ingest_packet(&recreate_msg));
    assert_eq!(filter.if_index(), Some(42));

    // Spoofed `IFA_LABEL = "tailscale0:alias"` on a foreign interface (`ifa_index = 99`) must
    // NOT overwrite `tun_if_index = Some(42)` or trigger tamper, while custom-labeled IPv4
    // `RTM_DELADDR` on the real `tun_if_index = 42` MUST still trigger.
    let mut foreign_alias_del = vec![AF_INET, 32, 0, RT_SCOPE_UNIVERSE];
    foreign_alias_del.extend_from_slice(&99u32.to_ne_bytes());
    push_test_nla(&mut foreign_alias_del, IFA_LABEL, b"tailscale0:alias\0");
    let foreign_alias_msg = build_synthetic_nlmsg(RTM_DELADDR, 0, 16, 0, &foreign_alias_del);
    assert!(!filter.ingest_packet(&foreign_alias_msg));
    assert_eq!(filter.if_index(), Some(42));

    let mut custom_label_tun_del = vec![AF_INET, 32, 0, RT_SCOPE_UNIVERSE];
    custom_label_tun_del.extend_from_slice(&42u32.to_ne_bytes());
    push_test_nla(&mut custom_label_tun_del, IFA_LABEL, b"other0\0");
    let custom_label_msg = build_synthetic_nlmsg(RTM_DELADDR, 0, 17, 0, &custom_label_tun_del);
    assert!(filter.ingest_packet(&custom_label_msg));

    let mut dellink_body = vec![AF_UNSPEC, 0, 0, 0];
    dellink_body.extend_from_slice(&42i32.to_ne_bytes());
    dellink_body.extend_from_slice(&0u32.to_ne_bytes());
    dellink_body.extend_from_slice(&0u32.to_ne_bytes());
    let dellink_msg = build_synthetic_nlmsg(RTM_DELLINK, 0, 18, 0, &dellink_body);
    assert!(filter.ingest_packet(&dellink_msg));
    assert_eq!(filter.if_index(), None);

    // 4. Self-originated `RTM_DEL*` notifications carrying `nlmsg_pid` in `OwnNetlinkPids`
    //    (e.g. `route_prune_stale` or `rollback_new` / `undo_v6_route`) MUST NOT self-trigger,
    //    whereas external processes (`other_pid`) and kernel notifications (`nlmsg_pid == 0`)
    //    in the exact same or subsequent datagram MUST still trigger!
    let own_pids = Arc::new(OwnNetlinkPids::new());
    own_pids.record(424242);
    let mut self_aware =
        TamperFilter::with_own_pids("tailscale0".to_owned(), Some(7), Arc::clone(&own_pids));
    let self_del_route = build_route_del_msg(
        19,
        424242,
        5280,
        IpPrefix::V6("fd7a:115c:a1e0::9/128".parse().unwrap()),
        RouteAction::Unicast { oif: 7 },
    );
    let self_del_addr = build_addr_del_v4_msg(20, 424242, 7, v4);
    assert!(!self_aware.ingest_packet(&self_del_route));
    assert!(!self_aware.ingest_packet(&self_del_addr));

    let mut combined_pkt = self_del_route.clone();
    let ext_del_route = build_route_del_msg(
        21,
        999999,
        5280,
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 },
    );
    combined_pkt.extend_from_slice(&ext_del_route);
    assert!(self_aware.ingest_packet(&combined_pkt));

    let kernel_del_addr = build_addr_del_v4_msg(22, 0, 7, v4);
    assert!(self_aware.ingest_packet(&kernel_del_addr));

    // Removing a closed socket's port id must immediately stop suppressing events from that pid.
    own_pids.remove(424242);
    assert!(!own_pids.contains(424242));
    assert!(self_aware.ingest_packet(&self_del_route));
}
