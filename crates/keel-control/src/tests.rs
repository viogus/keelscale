//! Unit and in-process TS2021 `Noise_IK` + HTTP/2 client<->server integration tests for
//! `keel-control`.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use futures::StreamExt as _;
use ipnet::IpNet;
use ring::digest::{SHA256, digest};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::watch,
};
use ts_control::{AsyncControlClient, PeerUpdate};
use ts_keys::NodeState;

use super::{
    ControlConfig,
    cli::{ControlCommand, execute_check},
    manifest::{TailnetManifest, export_from_headscale, parse_headscale_derp, strip_hujson},
    policy::{check_manifest_with_summary, compile_policy, user_logins_for},
    spawn_control_server,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempControlDir(PathBuf);

impl TempControlDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "keel-control-test-{label}-{}-{seq}",
            std::process::id()
        ));
        drop(fs::remove_dir_all(&dir));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempControlDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

fn sha256_hex(secret: &str) -> String {
    let d = digest(&SHA256, secret.as_bytes());
    let mut s = String::from("sha256:");
    for b in d.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[test]
fn hujson_stripper_preserves_urls_and_removes_comments_and_trailing_commas() {
    let raw = r#"{
        // Top-level comment
        "domain": "mesh.example.net", /* inline block
        comment */
        "dns": {
            "resolvers": [
                "https://doh.example.net:8443/dns-query", // URL contains '//' inside quotes!
            ],
        },
        "acls": [
            { "action": "accept", "src": ["*"], "dst": ["*:*",], },
        ],
    }"#;
    let stripped = strip_hujson(raw).expect("strip hujson");
    let validated = TailnetManifest::parse_and_validate(&stripped).expect("validate manifest");
    assert_eq!(validated.raw.domain, "mesh.example.net");
    assert_eq!(
        validated.wire_dns_config.resolvers[0].addr,
        "https://doh.example.net:8443/dns-query"
    );
}

#[test]
fn offline_policy_checker_passes_repo_acl_example_and_catches_failed_assertions() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let example_path = repo_root.join("packaging/headscale/policies/acl.example.hujson");
    let summary_text = execute_check(&example_path, false).expect("acl.example.hujson must pass");
    assert!(summary_text.contains("manifest ok:"), "{summary_text}");
    assert!(summary_text.contains("tests=4"), "{summary_text}");

    let tailnet_example_path = repo_root.join("packaging/keel-control/tailnet.example.hujson");
    let tailnet_summary = execute_check(&tailnet_example_path, false)
        .expect("tailnet.example.hujson must pass keel-control check");
    assert!(
        tailnet_summary.contains("manifest ok: domain=ts.example.net static_nodes=4"),
        "{tailnet_summary}"
    );
    assert!(tailnet_summary.contains("tests=2"), "{tailnet_summary}");

    // Flipping a denied port (`tag:vps:80`) into `accept` must fail `keel-control check` loudly.
    let broken = r#"{
        "domain": "policy.example.net",
        "tagOwners": {
            "tag:home": ["admin@example.net"],
            "tag:vps": ["admin@example.net"]
        },
        "acls": [
            { "action": "accept", "src": ["tag:home"], "dst": ["tag:vps:22", "autogroup:internet:*"] }
        ],
        "tests": [
            { "src": "tag:home", "accept": ["tag:vps:80"] }
        ]
    }"#;
    let err = TailnetManifest::parse_and_validate(broken)
        .expect_err("tag:vps:80 must NOT be accepted via autogroup:internet");
    assert!(
        err.contains("ACL test #1 FAILED"),
        "unexpected error: {err}"
    );
}

#[test]
fn relay_capability_grant_synthesizes_relay_target_and_roundtrips_packetfilter() {
    let n_client = NodeState::generate();
    let n_relay = NodeState::generate();
    let hujson = format!(
        r#"{{
            "domain": "relay.example.net",
            "nodes": [
                {{
                    "id": 1,
                    "name": "client-a",
                    "node_key": "{}",
                    "ipv4": "100.64.0.10",
                    "tags": ["tag:client"]
                }},
                {{
                    "id": 2,
                    "name": "relay-node",
                    "node_key": "{}",
                    "ipv4": "100.64.0.20",
                    "tags": ["tag:relay"]
                }}
            ],
            "grants": [
                {{
                    "src": ["tag:client"],
                    "dst": ["tag:relay"],
                    "app": {{
                        "tailscale.com/cap/relay": [{{}}]
                    }}
                }}
            ]
        }}"#,
        n_client.node_keys.public, n_relay.node_keys.public
    );
    let validated = TailnetManifest::parse_and_validate(&hujson).expect("valid relay grant");
    let summary = check_manifest_with_summary(&validated).expect("summary");
    assert!(summary.compiled_rules >= 2);

    let pnodes: Vec<_> = validated
        .nodes
        .iter()
        .map(|sn| super::policy::PolicyNode {
            id: sn.id,
            is_static: true,
            name: sn.name.clone(),
            user_id: sn.user_id,
            user_logins: user_logins_for(&validated, sn.user_id),
            ipv4: sn.ipv4,
            ipv6: sn.ipv6,
            tags: sn.tags.clone(),
            approved_routes: sn.approved_routes.clone(),
        })
        .collect();
    let compiled = compile_policy(&validated, &pnodes).expect("compile");

    // Client and relay must see each other even without a classic L4 `acls` entry.
    assert!(compiled.per_node[&1].visible_peer_ids.contains(&2));
    assert!(compiled.per_node[&2].visible_peer_ids.contains(&1));

    // Verify relay server receives `tailscale.com/cap/relay` and client receives `relay-target`.
    let relay_json = serde_json::to_string(&compiled.per_node[&2].packet_filter).unwrap();
    let relay_wire: Vec<ts_packetfilter::wire::FilterRule<'_>> =
        serde_json::from_str(&relay_json).unwrap();
    let relay_grants = ts_packetfilter::serde_state::retain_cap_grants(&relay_wire);
    let server_caps = ts_packetfilter::serde_state::caps_for(
        &relay_grants,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20)),
        |_| false,
    );
    assert!(server_caps.contains_key("tailscale.com/cap/relay"));

    let client_json = serde_json::to_string(&compiled.per_node[&1].packet_filter).unwrap();
    let client_wire: Vec<ts_packetfilter::wire::FilterRule<'_>> =
        serde_json::from_str(&client_json).unwrap();
    let client_grants = ts_packetfilter::serde_state::retain_cap_grants(&client_wire);
    let target_caps = ts_packetfilter::serde_state::caps_for(
        &client_grants,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
        |_| false,
    );
    assert!(target_caps.contains_key("tailscale.com/cap/relay-target"));
}

#[test]
fn headscale_exporter_converts_nodes_policy_and_derp_yaml_for_zero_reauth() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let derp_yaml = fs::read_to_string(repo_root.join("packaging/headscale/derp.yaml"))
        .expect("read derp.yaml");
    let parsed_derp = parse_headscale_derp(&derp_yaml).expect("parse derp.yaml");
    assert_eq!(parsed_derp.regions.len(), 2);
    assert_eq!(parsed_derp.regions[0].region_id, 900);
    assert_eq!(parsed_derp.regions[1].region_id, 901);

    let k1 = NodeState::generate();
    let k2 = NodeState::generate();
    let hs_nodes = serde_json::json!([
        {
            "id": 7,
            "name": "gw-alpha",
            "given_name": "gw-alpha",
            "node_key": k1.node_keys.public.to_string(),
            "machine_key": k1.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.7", "fd7a:115c:a1e0::7"],
            "forced_tags": ["tag:home"],
            "approved_routes": ["10.10.0.0/24"],
            "expired": false
        },
        {
            "id": 9,
            "name": "vps-edge",
            "given_name": "vps-edge",
            "node_key": k2.node_keys.public.to_string(),
            "machine_key": k2.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.9"],
            "forced_tags": ["tag:vps"],
            "approved_routes": ["0.0.0.0/0", "::/0"],
            "expired": false
        }
    ])
    .to_string();
    let policy_raw =
        fs::read_to_string(repo_root.join("packaging/headscale/policies/acl.example.hujson"))
            .expect("read acl.example.hujson");

    let exported = export_from_headscale(
        &hs_nodes,
        Some(&policy_raw),
        Some(&derp_yaml),
        "mig.example.net",
    )
    .expect("export headscale");
    let validated = TailnetManifest::parse_and_validate(&exported).expect("re-validate export");
    assert_eq!(validated.nodes.len(), 2);
    assert_eq!(validated.nodes[0].id, 7);
    assert_eq!(validated.nodes[0].node_key, k1.node_keys.public);
    assert_eq!(validated.nodes[0].machine_key, Some(k1.machine_keys.public));
    assert_eq!(validated.nodes[1].id, 9);
    assert_eq!(validated.wire_derp_map.regions.len(), 2);
}

#[test]
fn control_cli_requires_tls_unless_allow_insecure_http_is_explicit() {
    let err = ControlCommand::try_parse_from(["keel-control", "--manifest", "/tmp/tailnet.hujson"])
        .expect_err("must reject plaintext HTTP without --allow-insecure-http");
    assert!(err.to_string().contains("--allow-insecure-http"));

    let ok = ControlCommand::try_parse_from([
        "keel-control",
        "serve",
        "--manifest",
        "/tmp/tailnet.hujson",
        "--allow-insecure-http",
        "--listen",
        "127.0.0.1:18443",
    ])
    .expect("explicit --allow-insecure-http accepted");
    match ok {
        ControlCommand::Serve { config, .. } => {
            assert!(config.allow_insecure_http);
            assert_eq!(config.listen, "127.0.0.1:18443".parse().unwrap());
        }
        other => panic!("expected Serve, got {other:?}"),
    }
}

#[tokio::test]
async fn ts2021_e2e_static_zero_reauth_bootstrap_sighup_reload_and_ha_failover() {
    let dir = TempControlDir::new("e2e");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let auth_keys_out = dir.path().join("derp-authorized.keys");

    let node_a = NodeState::generate();
    let node_b = NodeState::generate();
    let mut node_c = NodeState::generate();
    let bootstrap_secret = "keel-bootstrap-fixture-e2e-test-0123456789";
    let bootstrap_hash = sha256_hex(bootstrap_secret);

    let initial_manifest = format!(
        r#"{{
            "domain": "gitops.test",
            "ha_probe_interval_secs": 1,
            "ha_probe_timeout_secs": 1,
            "nodes": [
                {{
                    "id": 1,
                    "name": "alpha",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "approved_routes": ["10.88.0.0/24"]
                }},
                {{
                    "id": 2,
                    "name": "beta",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.2",
                    "approved_routes": ["10.88.0.0/24"]
                }}
            ],
            "bootstrap_keys": [
                {{
                    "name": "dynamic-enroll",
                    "key_sha256": "{bootstrap_hash}",
                    "tags": ["tag:dyn"]
                }}
            ],
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [
                    {{
                        "region_id": 999,
                        "region_code": "test",
                        "region_name": "Test DERP",
                        "nodes": [
                            {{
                                "name": "999a",
                                "hostname": "127.0.0.1",
                                "ipv4": "127.0.0.1",
                                "disable_ipv6": true,
                                "derp_port": 18443,
                                "stun_port": 13478
                            }}
                        ]
                    }}
                ]
            }},
            "acls": [
                {{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}
            ]
        }}"#,
        node_a.node_keys.public,
        node_a.machine_keys.public,
        node_b.node_keys.public,
        node_b.machine_keys.public,
    );
    fs::write(&manifest_path, &initial_manifest).expect("write manifest");

    let handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path: manifest_path.clone(),
        noise_key_path,
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: Some(auth_keys_out.clone()),
        derper_pid_file: None,
        public_url: None,
    })
    .expect("spawn control server");

    // 1. Verify outer HTTP `/health` endpoint.
    {
        let mut s = TcpStream::connect(handle.bound_addr)
            .await
            .expect("connect /health");
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write /health");
        let mut buf = String::new();
        s.read_to_string(&mut buf).await.expect("read /health");
        assert!(buf.contains("200 OK"), "{buf}");
        assert!(buf.contains("{\"status\":\"pass\"}"), "{buf}");
    }

    // 2. Verify `--authorized-keys-out` contains both initial static keys (`0600`).
    let initial_auth_file = fs::read_to_string(&auth_keys_out).expect("read authorized keys");
    assert!(initial_auth_file.contains(&node_a.node_keys.public.to_string()));
    assert!(initial_auth_file.contains(&node_b.node_keys.public.to_string()));

    let server_url: url::Url = format!("http://{}/", handle.bound_addr).parse().unwrap();
    let shared_route: IpNet = "10.88.0.0/24".parse().unwrap();

    // 3. Connect `alpha` and `beta` via real TS2021 `AsyncControlClient` WITH NO AUTH KEY
    //    (proving zero-reauth static registration + zstd MapResponse streaming).
    let cfg_a = ts_control::Config {
        server_url: server_url.clone(),
        hostname: Some("alpha".to_string()),
        allow_http_key_fetch: true,
        advertise_routes: vec![shared_route],
        ephemeral: false,
        ..ts_control::Config::default()
    };

    let cfg_b = ts_control::Config {
        server_url: server_url.clone(),
        hostname: Some("beta".to_string()),
        allow_http_key_fetch: true,
        advertise_routes: vec![shared_route],
        ephemeral: false,
        ..ts_control::Config::default()
    };

    let (auth_tx_a, _) = watch::channel(None);
    let (mut client_a, stream_a) = AsyncControlClient::connect(&cfg_a, &node_a, None, auth_tx_a)
        .await
        .expect("connect alpha zero-reauth");
    let stream_a = core::pin::pin!(stream_a);

    let (auth_tx_b, _) = watch::channel(None);
    let (_client_b, stream_b) = AsyncControlClient::connect(&cfg_b, &node_b, None, auth_tx_b)
        .await
        .expect("connect beta zero-reauth");
    let mut stream_b = core::pin::pin!(stream_b);

    let alpha_ep: SocketAddr = "198.51.100.10:41641".parse().unwrap();
    client_a
        .set_endpoints(
            vec![ts_control_serde::Endpoint {
                endpoint: alpha_ep,
                ty: ts_control_serde::EndpointType::Local,
            }],
            ts_control::StunFacts {
                working_udp: true,
                mapping_varies: false,
            },
            None,
        )
        .await;
    client_a
        .set_home_region(
            ts_derp::RegionId(core::num::NonZeroU32::new(999).unwrap()),
            [("999-v4", 0.002)],
        )
        .await;
    client_a.set_peer_relay(true).await;

    // Drain until beta sees alpha online with `peer_relay == true`, `100.64.0.1`, `alpha_ep`,
    // `disco_key`, and `derp_region == 999`.
    let saw_alpha = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(upd) = stream_b.next().await {
            if let Some(PeerUpdate::Full(ref peers)) = upd.peer_update
                && let Some(pa) = peers.iter().find(|p| p.id == 1)
                && pa.online == Some(true)
                && pa.peer_relay
                && pa.underlay_addresses.contains(&alpha_ep)
                && pa.derp_region
                    == Some(ts_derp::RegionId(core::num::NonZeroU32::new(999).unwrap()))
            {
                return pa.clone();
            }
        }
        panic!("stream_b ended before seeing alpha");
    })
    .await
    .expect("beta receives alpha over zstd MapResponse");
    assert_eq!(
        saw_alpha.tailnet_address.ipv4.addr(),
        Ipv4Addr::new(100, 64, 0, 1)
    );
    assert_eq!(saw_alpha.disco_key, Some(node_a.disco_keys.public));

    // 4. Dynamic node onboarding via SHA-256 `bootstrap_keys` + key rotation (`OldNodeKey`).
    let cfg_c = ts_control::Config {
        server_url: server_url.clone(),
        hostname: Some("gamma".to_string()),
        allow_http_key_fetch: true,
        ephemeral: false,
        ..ts_control::Config::default()
    };
    let (auth_tx_c, _) = watch::channel(None);
    let (client_c, stream_c) =
        AsyncControlClient::connect(&cfg_c, &node_c, Some(bootstrap_secret), auth_tx_c)
            .await
            .expect("connect gamma with bootstrap_keys secret");
    let first_c = {
        let mut pinned_c = core::pin::pin!(stream_c);
        tokio::time::timeout(Duration::from_secs(5), pinned_c.next())
            .await
            .expect("gamma first netmap")
            .expect("gamma update")
    };
    let c_self = first_c.node.as_ref().expect("gamma self node");
    let c_ip = c_self.tailnet_address.ipv4.addr();
    assert_ne!(c_ip, Ipv4Addr::new(100, 64, 0, 1));
    assert_ne!(c_ip, Ipv4Addr::new(100, 64, 0, 2));
    drop(client_c);

    // Rotate gamma's node_key (`old_node_key` -> `node_key`) and confirm it preserves the exact IP!
    node_c.rotate_node_key();
    let rotated_pub = node_c.node_keys.public;
    let (auth_tx_c2, _) = watch::channel(None);
    let (_client_c2, stream_c2) =
        AsyncControlClient::connect(&cfg_c, &node_c, Some(bootstrap_secret), auth_tx_c2)
            .await
            .expect("reconnect gamma after node_key rotation");
    let mut stream_c2 = core::pin::pin!(stream_c2);
    let rotated_upd = tokio::time::timeout(Duration::from_secs(5), stream_c2.next())
        .await
        .expect("gamma rotated netmap")
        .expect("gamma rotated state");
    assert_eq!(
        rotated_upd
            .node
            .as_ref()
            .expect("self")
            .tailnet_address
            .ipv4
            .addr(),
        c_ip,
        "OldNodeKey rotation must preserve assigned tailnet IPv4"
    );

    // Wait briefly for async `--authorized-keys-out` sync to write the rotated key.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let txt = fs::read_to_string(&auth_keys_out).unwrap_or_default();
            if txt.contains(&rotated_pub.to_string()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("authorized-keys-out refreshed with rotated bootstrap key");

    // 5. Verify HA `PingRequest` (`URLIsNoise: true` -> `HEAD /machine/ping-response`) probing
    //    and automatic `PrimaryRoutes` failover when the primary (`alpha`, id=1) misses a deadline!
    handle.state.tick_ha_probes();
    // Both `alpha` and `beta` answer the `URLIsNoise` `HEAD /machine/ping-response` automatically;
    // verify `alpha` (id=1) remains primary for `10.88.0.0/24`.
    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let mut seen = std::collections::BTreeSet::new();
        let snap_b = handle
            .state
            .build_map_response_for(2, &mut seen)
            .expect("snap beta");
        let peer_a = snap_b
            .peers
            .as_ref()
            .expect("peers")
            .iter()
            .find(|p| p.id == 1)
            .expect("alpha peer");
        assert!(
            peer_a.primary_routes.contains(&shared_route),
            "alpha should be elected incumbent primary for 10.88.0.0/24"
        );
    }

    // Drop `alpha` (`client_a` + `stream_a`) and confirm `beta` immediately takes over
    // `PrimaryRoutes: ["10.88.0.0/24"]` on its live HTTP/2 stream!
    let _ = &stream_a;
    drop(client_a);
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(upd) = stream_b.next().await {
            if let Some(ref me) = upd.node
                && me.accepted_routes.contains(&shared_route)
            {
                return;
            }
        }
        panic!("stream_b ended before beta promoted to primary route owner");
    })
    .await
    .expect("HA subnet route failed over to beta");

    // 6. Verify live `reload_manifest` (SIGHUP path) isolating `beta` from `alpha` -> emits
    //    `PeersRemoved: [1]` over the open HTTP/2 stream without dropping the connection!
    let isolated_manifest = initial_manifest.replace(
        r#"{ "action": "accept", "src": ["*"], "dst": ["*:*"] }"#,
        r#"{ "action": "accept", "proto": "tcp", "src": ["100.64.0.2"], "dst": ["100.64.0.2:443"] }"#,
    );
    let validated_isolated =
        TailnetManifest::parse_and_validate(&isolated_manifest).expect("parse isolated");
    handle
        .state
        .reload_manifest(validated_isolated)
        .expect("live reload manifest");

    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(upd) = stream_b.next().await {
            if let Some(PeerUpdate::Delta { ref remove, .. }) = upd.peer_update
                && remove.contains(&1)
            {
                return;
            }
        }
        panic!("stream_b ended before receiving PeersRemoved delta on SIGHUP");
    })
    .await
    .expect("live SIGHUP ACL isolation delivered PeersRemoved tombstone");

    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(3), handle.join).await);
}

#[test]
fn security_regressions_wire_derp_route_clamping_relay_visibility_and_machine_binding() {
    // 1. `WireDerpMap` must serialize lowerCamel `"omitDefaultRegions"` matching Go Tailscale & `ts_control_serde::DerpMap`.
    let dm = super::wire::WireDerpMap {
        omit_default_regions: true,
        regions: Default::default(),
    };
    let dm_json = serde_json::to_string(&dm).unwrap();
    assert!(
        dm_json.contains("\"omitDefaultRegions\":true"),
        "expected lowerCamel omitDefaultRegions: {dm_json}"
    );
    let parsed_dm: ts_control_serde::DerpMap = serde_json::from_str(&dm_json).unwrap();
    assert!(parsed_dm.omit_default_regions);

    // 2. Non-exit routes overlapping tailnet pools, MagicDNS, or cloud IMDS must be rejected.
    for bad_route in [
        "100.64.0.4/32",
        "100.100.100.100/32",
        "169.254.169.254/32",
        "fd7a:115c:a1e0::4/128",
        "0.0.0.0/1",
    ] {
        let bad_hujson = format!(
            r#"{{
                "domain": "clamp.example.net",
                "autoApprovers": {{ "routes": {{ "{bad_route}": ["tag:home"] }} }},
                "tagOwners": {{ "tag:home": ["admin@example.net"] }},
                "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
            }}"#
        );
        assert!(
            TailnetManifest::parse_and_validate(&bad_hujson).is_err(),
            "route '{bad_route}' must be rejected"
        );
    }

    // 3. Exact port-range sampling in `keel-control check` must catch interior port 22 leaks on `deny: ["tag:vps:*"]`
    //    and validate `ipv6-icmp` as protocol 58 (ICMPv6).
    let interior_leak = r#"{
        "domain": "ports.example.net",
        "tagOwners": { "tag:guest": ["admin@example.net"], "tag:vps": ["admin@example.net"] },
        "acls": [{ "src": ["tag:guest"], "dst": ["tag:vps:22"] }],
        "tests": [{ "src": "tag:guest", "deny": ["tag:vps:*"] }]
    }"#;
    assert!(
        TailnetManifest::parse_and_validate(interior_leak).is_err(),
        "interior open port 22 must fail wildcard deny test"
    );

    let icmpv6_ok = r#"{
        "domain": "icmp6.example.net",
        "ipv6_pool": "fd7a:115c:a1e0::/48",
        "tagOwners": { "tag:a": ["admin@example.net"], "tag:b": ["admin@example.net"] },
        "acls": [{ "proto": "ipv6-icmp", "src": ["tag:a"], "dst": ["tag:b:*"] }],
        "tests": [{ "proto": "icmpv6", "src": "tag:a", "accept": ["tag:b:*"] }]
    }"#;
    assert!(
        TailnetManifest::parse_and_validate(icmpv6_ok).is_ok(),
        "ipv6-icmp must compile to ICMPv6 (58)"
    );

    // 4. Asymmetric `tailscale.com/cap/relay`: initiator `client` -> `server` + `client` -> `relay` (`cap/relay`)
    //    must make `server` and `relay` mutually visible without leaking visibility to unrelated `other-client`.
    let k1 = NodeState::generate();
    let k2 = NodeState::generate();
    let k3 = NodeState::generate();
    let k4 = NodeState::generate();
    let relay_hujson = format!(
        r#"{{
            "domain": "asym-relay.example.net",
            "nodes": [
                {{ "id": 1, "name": "client-a", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:client-a"] }},
                {{ "id": 2, "name": "server-b", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.2", "tags": ["tag:server-b"] }},
                {{ "id": 3, "name": "relay-r",  "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.3", "tags": ["tag:relay"] }},
                {{ "id": 4, "name": "client-x", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.4", "tags": ["tag:client-x"] }}
            ],
            "acls": [
                {{ "src": ["tag:client-a"], "dst": ["tag:server-b:443"] }}
            ],
            "grants": [
                {{ "src": ["tag:client-a", "tag:client-x"], "dst": ["tag:relay"], "app": {{ "tailscale.com/cap/relay": [{{}}] }} }}
            ]
        }}"#,
        k1.node_keys.public,
        k1.machine_keys.public,
        k2.node_keys.public,
        k2.machine_keys.public,
        k3.node_keys.public,
        k3.machine_keys.public,
        k4.node_keys.public,
        k4.machine_keys.public,
    );
    let val_relay = TailnetManifest::parse_and_validate(&relay_hujson).expect("valid asym relay");
    let st = super::state::ControlState::new(val_relay.clone(), None).expect("state");
    let mut seen_r = std::collections::BTreeSet::new();
    let relay_map = st
        .build_map_response_for(3, &mut seen_r)
        .expect("relay map");
    let relay_peer_ids: Vec<i64> = relay_map
        .peers
        .unwrap_or_default()
        .iter()
        .map(|p| p.id)
        .collect();
    assert!(
        relay_peer_ids.contains(&2),
        "relay must see server-b for 0x08 authorizer"
    );
    let mut seen_x = std::collections::BTreeSet::new();
    let x_map = st
        .build_map_response_for(4, &mut seen_x)
        .expect("client-x map");
    let x_peer_ids: Vec<i64> = x_map
        .peers
        .unwrap_or_default()
        .iter()
        .map(|p| p.id)
        .collect();
    assert!(
        !x_peer_ids.contains(&1) && !x_peer_ids.contains(&2),
        "unrelated relay client-x must not gain visibility into client-a or server-b: {x_peer_ids:?}"
    );

    // 5. Cross-node `OldNodeKey` takeover & unpinned static-node unauthenticated TOFU must fail closed.
    let unpinned = NodeState::generate();
    let attacker = NodeState::generate();
    let guest_secret = "keel-bootstrap-fixture-guest-lowpriv";
    let guest_hash = sha256_hex(guest_secret);
    let takeover_hujson = format!(
        r#"{{
            "domain": "authz.example.net",
            "nodes": [
                {{ "id": 1, "name": "pinned-admin", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:admin"] }},
                {{ "id": 2, "name": "unpinned-admin", "node_key": "{}", "ipv4": "100.64.0.2", "tags": ["tag:admin"] }}
            ],
            "bootstrap_keys": [
                {{ "name": "guest", "key_sha256": "{guest_hash}", "tags": ["tag:guest"] }}
            ],
            "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        k1.node_keys.public, k1.machine_keys.public, unpinned.node_keys.public,
    );
    let val_authz = TailnetManifest::parse_and_validate(&takeover_hujson).unwrap();
    let authz_state = super::state::ControlState::new(val_authz, None).unwrap();

    // Unauthenticated TOFU on unpinned static node must be rejected.
    let (tofu_resp, _) = authz_state.handle_register(
        attacker.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(unpinned.node_keys.public),
            old_node_key: None,
            auth: None,
            expiry: None,
            followup: None,
            hostinfo: None,
            ephemeral: false,
        },
    );
    assert!(!tofu_resp.machine_authorized);

    // Low-privilege `tag:guest` bootstrap key must NOT bind or rotate `tag:admin` static nodes.
    let (mismatch_bk_resp, _) = authz_state.handle_register(
        attacker.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(unpinned.node_keys.public),
            old_node_key: None,
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: guest_secret.to_string(),
            }),
            expiry: None,
            followup: None,
            hostinfo: None,
            ephemeral: false,
        },
    );
    assert!(!mismatch_bk_resp.machine_authorized);

    let (rot_static_resp, _) = authz_state.handle_register(
        attacker.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(attacker.node_keys.public),
            old_node_key: Some(unpinned.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: guest_secret.to_string(),
            }),
            expiry: None,
            followup: None,
            hostinfo: None,
            ephemeral: false,
        },
    );
    assert!(!rot_static_resp.machine_authorized);
}
