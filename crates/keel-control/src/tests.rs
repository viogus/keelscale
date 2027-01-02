//! Unit and in-process TS2021 `Noise_IK` + HTTP/2 client<->server integration tests for
//! `keel-control`.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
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

pub(crate) struct TempControlDir(PathBuf);

impl TempControlDir {
    pub(crate) fn new(label: &str) -> Self {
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

    pub(crate) fn path(&self) -> &std::path::Path {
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
        noise_key_path: noise_key_path.clone(),
        state_path: Some(super::persist::default_state_path_for_noise_key(
            &noise_key_path,
        )),
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: Some(auth_keys_out.clone()),
        derper_pid_file: None,
        public_url: None,
        metrics_listen: None,
        metrics_token_file: None,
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
    // Deterministically consume beta's initial full snapshot before alpha's dynamic MapRequests
    // so follow-up updates arrive over the live stream (reproducing slower CI/ASan scheduling).
    let init_b = tokio::time::timeout(Duration::from_secs(5), stream_b.next())
        .await
        .expect("beta initial netmap")
        .expect("beta initial update");
    assert!(matches!(init_b.peer_update, Some(PeerUpdate::Full(_))));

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
    // `disco_key`, and `derp_region == 999` (delivered as incremental `PeersChanged` deltas now
    // that beta's initial full snapshot has already been consumed).
    let saw_alpha = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(upd) = stream_b.next().await {
            if let Some(
                PeerUpdate::Full(ref peers) | PeerUpdate::Delta { upsert: ref peers, .. },
            ) = upd.peer_update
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

#[tokio::test]
async fn dynamic_bootstrap_nodes_and_tofu_static_bindings_survive_control_restart() {
    let dir = TempControlDir::new("restart-persistence");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let state_path = super::persist::default_state_path_for_noise_key(&noise_key_path);
    let auth_keys_1 = dir.path().join("authorized_1.keys");
    let auth_keys_2 = dir.path().join("authorized_2.keys");

    let static_pinned = NodeState::generate();
    let static_unpinned = NodeState::generate();
    let dyn_durable = NodeState::generate();
    let dyn_ephemeral = NodeState::generate();
    let impersonator = NodeState::generate();

    let durable_secret = "keel-restart-durable-fixture-secret";
    let durable_sha = sha256_hex(durable_secret);
    let ephem_secret = "keel-restart-ephemeral-fixture-secret";
    let ephem_sha = sha256_hex(ephem_secret);

    let hujson = format!(
        r#"{{
            "domain": "persist.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "ipv6_pool": "fd7a:115c:a1e0::/48",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{
                "tag:core": ["admin@example.net"],
                "tag:edge": ["admin@example.net"],
                "tag:ephem": ["admin@example.net"]
            }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "pinned-core",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "ipv6": "fd7a:115c:a1e0::1",
                    "tags": ["tag:core"]
                }},
                {{
                    "id": 2,
                    "name": "unpinned-core",
                    "node_key": "{}",
                    "ipv4": "100.64.0.2",
                    "ipv6": "fd7a:115c:a1e0::2",
                    "tags": ["tag:core"]
                }}
            ],
            "bootstrap_keys": [
                {{
                    "name": "core-tofu",
                    "key_sha256": "{}",
                    "tags": ["tag:core"],
                    "ephemeral": false
                }},
                {{
                    "name": "ephem-ci",
                    "key_sha256": "{}",
                    "tags": ["tag:ephem"],
                    "ephemeral": true
                }}
            ],
            "autoApprovers": {{
                "routes": {{
                    "10.77.0.0/24": ["tag:core"]
                }}
            }},
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [{{
                    "region_id": 999,
                    "region_code": "local",
                    "region_name": "Local Test DERP",
                    "nodes": [{{ "name": "999a", "hostname": "127.0.0.1", "ipv4": "127.0.0.1", "disable_ipv6": true }}]
                }}]
            }},
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        static_pinned.node_keys.public,
        static_pinned.machine_keys.public,
        static_unpinned.node_keys.public,
        durable_sha,
        ephem_sha,
    );
    fs::write(&manifest_path, &hujson).expect("write manifest");

    // Generation 1: onboard durable dynamic node, TOFU-bind unpinned static node, and onboard ephemeral node.
    let dyn_v4: Ipv4Addr;
    let dyn_route: IpNet = "10.77.0.0/24".parse().unwrap();
    {
        let h1 = spawn_control_server(ControlConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            listen_v4_fallback: false,
            manifest_path: manifest_path.clone(),
            noise_key_path: noise_key_path.clone(),
            state_path: Some(state_path.clone()),
            tls_cert_and_key: None,
            allow_insecure_http: true,
            authorized_keys_out: Some(auth_keys_1.clone()),
            derper_pid_file: None,
            public_url: None,
            metrics_listen: None,
            metrics_token_file: None,
        })
        .expect("spawn control #1");
        let url1: url::Url = format!("http://{}/", h1.bound_addr).parse().unwrap();

        // 1a. TOFU-bind `static_unpinned` using `durable_secret`.
        let cfg_unpinned = ts_control::Config {
            server_url: url1.clone(),
            hostname: Some("unpinned-core".to_string()),
            allow_http_key_fetch: true,
            ..ts_control::Config::default()
        };
        let (tx_u, _) = watch::channel(None);
        let (_cu, su) = AsyncControlClient::connect(
            &cfg_unpinned,
            &static_unpinned,
            Some(durable_secret),
            tx_u,
        )
        .await
        .expect("initial TOFU bind for unpinned static node");
        let mut su = core::pin::pin!(su);
        let first_u = tokio::time::timeout(Duration::from_secs(5), su.next())
            .await
            .expect("unpinned netmap")
            .expect("unpinned update");
        assert_eq!(
            first_u.node.as_ref().unwrap().tailnet_address.ipv4.addr(),
            Ipv4Addr::new(100, 64, 0, 2)
        );

        // 1b. Dynamically onboard `dyn_durable` with auto-approved subnet route `10.77.0.0/24`.
        let cfg_dyn = ts_control::Config {
            server_url: url1.clone(),
            hostname: Some("durable-router".to_string()),
            allow_http_key_fetch: true,
            advertise_routes: vec![dyn_route],
            ephemeral: false,
            ..ts_control::Config::default()
        };
        let (tx_d, _) = watch::channel(None);
        let (_cd, sd) =
            AsyncControlClient::connect(&cfg_dyn, &dyn_durable, Some(durable_secret), tx_d)
                .await
                .expect("onboard durable dynamic node");
        let mut sd = core::pin::pin!(sd);
        let first_d = tokio::time::timeout(Duration::from_secs(5), sd.next())
            .await
            .expect("durable dyn netmap")
            .expect("durable dyn update");
        let self_d = first_d.node.as_ref().expect("self node");
        dyn_v4 = self_d.tailnet_address.ipv4.addr();
        assert!(self_d.accepted_routes.contains(&dyn_route));

        // 1c. Connect an `ephemeral: true` node and verify it is NOT written to `control-state.json`.
        let cfg_eph = ts_control::Config {
            server_url: url1.clone(),
            hostname: Some("ephem-runner".to_string()),
            allow_http_key_fetch: true,
            ephemeral: true,
            ..ts_control::Config::default()
        };
        let (tx_e, _) = watch::channel(None);
        let (_ce, se) =
            AsyncControlClient::connect(&cfg_eph, &dyn_ephemeral, Some(ephem_secret), tx_e)
                .await
                .expect("onboard ephemeral node");
        let mut se = core::pin::pin!(se);
        drop(
            tokio::time::timeout(Duration::from_secs(5), se.next())
                .await
                .expect("ephemeral netmap"),
        );

        let persisted_raw = fs::read_to_string(&state_path).expect("read control-state.json");
        assert!(persisted_raw.contains(&dyn_durable.node_keys.public.to_string()));
        assert!(persisted_raw.contains(&static_unpinned.machine_keys.public.to_string()));
        assert!(
            !persisted_raw.contains(&dyn_ephemeral.node_keys.public.to_string()),
            "ephemeral bootstrap nodes must never be persisted to disk"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o600, "control-state.json must be strictly 0600");
        }

        let _ = h1.shutdown_tx.send(true);
        drop(tokio::time::timeout(Duration::from_secs(5), h1.join).await);
    }

    // Generation 2: fresh `keel-control` process restart — clients reconnect WITH NO AUTH KEY.
    let h2 = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path: manifest_path.clone(),
        noise_key_path: noise_key_path.clone(),
        state_path: Some(state_path.clone()),
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: Some(auth_keys_2.clone()),
        derper_pid_file: None,
        public_url: None,
        metrics_listen: None,
        metrics_token_file: None,
    })
    .expect("spawn control #2 after restart");
    let url2: url::Url = format!("http://{}/", h2.bound_addr).parse().unwrap();

    // `--authorized-keys-out` must immediately include the persisted dynamic node at startup!
    let boot_auth_keys = fs::read_to_string(&auth_keys_2).expect("read boot authorized keys");
    assert!(boot_auth_keys.contains(&dyn_durable.node_keys.public.to_string()));
    assert!(!boot_auth_keys.contains(&dyn_ephemeral.node_keys.public.to_string()));

    // Durable dynamic node reconnects with `auth_key = None` and preserves IP + subnet route.
    let cfg_dyn_re = ts_control::Config {
        server_url: url2.clone(),
        hostname: Some("durable-router".to_string()),
        allow_http_key_fetch: true,
        advertise_routes: vec![dyn_route],
        ephemeral: false,
        ..ts_control::Config::default()
    };
    let (tx_dr, _) = watch::channel(None);
    let (_cdr, sdr) = AsyncControlClient::connect(&cfg_dyn_re, &dyn_durable, None, tx_dr)
        .await
        .expect("durable dynamic node must reconnect after restart with zero auth key");
    let mut sdr = core::pin::pin!(sdr);
    let re_d_upd = tokio::time::timeout(Duration::from_secs(5), sdr.next())
        .await
        .expect("reconnected dynamic netmap")
        .expect("reconnected dynamic update");
    let re_d = re_d_upd.node.as_ref().expect("self node");
    assert_eq!(re_d.tailnet_address.ipv4.addr(), dyn_v4);
    assert!(re_d.accepted_routes.contains(&dyn_route));

    // Unpinned static node reconnects with `auth_key = None` using its persisted TOFU MachineKey.
    let cfg_unpinned_re = ts_control::Config {
        server_url: url2.clone(),
        hostname: Some("unpinned-core".to_string()),
        allow_http_key_fetch: true,
        ..ts_control::Config::default()
    };
    let (tx_ur, _) = watch::channel(None);
    let (_cur, sur) = AsyncControlClient::connect(&cfg_unpinned_re, &static_unpinned, None, tx_ur)
        .await
        .expect("unpinned static node must reconnect after restart with persisted TOFU binding");
    let mut sur = core::pin::pin!(sur);
    drop(
        tokio::time::timeout(Duration::from_secs(5), sur.next())
            .await
            .expect("reconnected unpinned static netmap"),
    );

    // Impersonator knowing `static_unpinned`'s `node_key` but a different `MachineKey` must fail!
    let (hijack_resp, _) = h2.state.handle_register(
        impersonator.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(static_unpinned.node_keys.public),
            ..Default::default()
        },
    );
    assert!(!hijack_resp.machine_authorized);

    // Ephemeral node trying to reconnect after restart without `auth_key` must be rejected!
    let (eph_resp, _) = h2.state.handle_register(
        dyn_ephemeral.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_ephemeral.node_keys.public),
            ..Default::default()
        },
    );
    assert!(!eph_resp.machine_authorized);

    let _ = h2.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), h2.join).await);
}

#[test]
fn startup_reconciliation_revokes_persisted_dynamic_nodes_when_bootstrap_key_removed() {
    let dir = TempControlDir::new("revoke-on-restart");
    let state_path = dir.path().join("control-state.json");
    let secret = "keel-revoke-restart-fixture-secret";
    let sha = sha256_hex(secret);
    let dyn_node = NodeState::generate();

    let with_bk = format!(
        r#"{{
            "domain": "rev.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:ops": ["admin@example.net"] }},
            "bootstrap_keys": [{{ "key_sha256": "{sha}", "tags": ["tag:ops"], "ephemeral": false }}],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#
    );
    let m1 = TailnetManifest::parse_and_validate(&with_bk).unwrap();
    let st1 = super::state::ControlState::new_with_state_file(m1, None, Some(state_path.clone()))
        .unwrap();
    let (resp1, _) = st1.handle_register(
        dyn_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_node.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(resp1.machine_authorized);
    assert!(
        st1.authorized_node_keys()
            .contains(&dyn_node.node_keys.public)
    );
    drop(st1);

    // Operator removes `bootstrap_keys` from `tailnet.hujson` before restarting `keel-control`.
    let without_bk = r#"{
        "domain": "rev.example.net",
        "ipv4_pool": "100.64.0.0/24",
        "users": [{ "id": 1, "login_name": "admin@example.net" }],
        "acls": [{ "action": "accept", "src": ["*"], "dst": ["*:*"] }]
    }"#;
    let m2 = TailnetManifest::parse_and_validate(without_bk).unwrap();
    let st2 = super::state::ControlState::new_with_state_file(m2, None, Some(state_path.clone()))
        .unwrap();
    assert!(
        !st2.authorized_node_keys()
            .contains(&dyn_node.node_keys.public)
    );
    let (resp2, _) = st2.handle_register(
        dyn_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_node.node_keys.public),
            ..Default::default()
        },
    );
    assert!(!resp2.machine_authorized);
    let scrubbed = fs::read_to_string(&state_path).unwrap();
    assert!(!scrubbed.contains(&dyn_node.node_keys.public.to_string()));
}

#[test]
fn corrupt_or_world_readable_state_file_fails_closed_at_startup() {
    let dir = TempControlDir::new("corrupt-state");
    let state_path = dir.path().join("control-state.json");
    let base = r#"{
        "domain": "fc.example.net",
        "users": [{ "id": 1, "login_name": "admin@example.net" }],
        "acls": [{ "action": "accept", "src": ["*"], "dst": ["*:*"] }]
    }"#;

    fs::write(&state_path, "{ broken_json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let m = TailnetManifest::parse_and_validate(base).unwrap();
    assert!(
        super::state::ControlState::new_with_state_file(m.clone(), None, Some(state_path.clone()))
            .is_err(),
        "corrupt control-state.json must fail closed rather than silently wiping dynamic nodes"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(&state_path, "{\"version\":1}\n").unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            super::state::ControlState::new_with_state_file(m, None, Some(state_path)).is_err(),
            "0644 control-state.json must be refused"
        );
    }
}

#[test]
fn state_file_none_cli_flag_disables_persistence_for_pure_in_memory_mode() {
    let parsed = ControlCommand::try_parse_from([
        "keel-control",
        "serve",
        "--manifest",
        "/etc/keelscale/tailnet.hujson",
        "--allow-insecure-http",
        "--noise-key-path",
        "/var/lib/keelscale/control-noise.key",
        "--state-file",
        "none",
    ])
    .expect("parse --state-file none");
    match parsed {
        ControlCommand::Serve { config, .. } => {
            assert_eq!(config.state_path, None);
        }
        other => panic!("expected Serve, got {other:?}"),
    }

    let default_parsed = ControlCommand::try_parse_from([
        "keel-control",
        "serve",
        "--manifest",
        "/etc/keelscale/tailnet.hujson",
        "--allow-insecure-http",
        "--noise-key-path",
        "/var/db/keelscale/custom-noise.key",
    ])
    .expect("parse default --state-file");
    match default_parsed {
        ControlCommand::Serve { config, .. } => {
            assert_eq!(
                config.state_path,
                Some(PathBuf::from("/var/db/keelscale/custom-state.json"))
            );
        }
        other => panic!("expected Serve, got {other:?}"),
    }

    assert_eq!(
        super::persist::default_state_path_for_noise_key(Path::new(
            "/var/lib/keelscale/control-noise.key"
        )),
        PathBuf::from("/var/lib/keelscale/control-state.json")
    );
    assert_ne!(
        super::persist::default_state_path_for_noise_key(Path::new("/var/lib/keelscale/a.key")),
        super::persist::default_state_path_for_noise_key(Path::new("/var/lib/keelscale/b.key")),
        "co-located instances with distinct --noise-key-path filenames must not share a state file"
    );
}

#[test]
fn post_644bda6_bare_relative_noise_key_path_default_state_path_has_no_dot_prefix() {
    assert_eq!(
        super::persist::default_state_path_for_noise_key(Path::new("control-noise.key")),
        PathBuf::from("control-state.json")
    );
    assert_eq!(
        super::persist::default_state_path_for_noise_key(Path::new("alpha.key")),
        PathBuf::from("alpha.state.json")
    );

    let parsed = ControlCommand::try_parse_from([
        "keel-control",
        "serve",
        "--manifest",
        "/etc/keelscale/tailnet.hujson",
        "--allow-insecure-http",
        "--noise-key-path",
        "control-noise.key",
    ])
    .expect("parse bare relative --noise-key-path");
    match parsed {
        ControlCommand::Serve { config, .. } => {
            assert_eq!(
                config.state_path,
                Some(PathBuf::from("control-state.json")),
                "bare relative --noise-key-path must derive a bare relative default state path"
            );
        }
        other => panic!("expected Serve, got {other:?}"),
    }
}

#[test]
fn token_bucket_rate_limiter_throttles_rapid_connect_close_loops_and_refills() {
    use std::sync::Arc;
    use std::time::Instant;

    let lim = Arc::new(super::server::HandshakeRateLimiter::with_token_bucket(
        4, 6, 2, "test-tb",
    ));
    let t0 = Instant::now();
    let v4: IpAddr = "198.51.100.42".parse().unwrap();

    // Burst of 6 rapid connect+close cycles (`active == 0` after each drop) succeeds, then 7th fails!
    for i in 0..6 {
        let g = lim
            .try_acquire_at(v4, t0)
            .unwrap_or_else(|| panic!("burst token {i} should succeed"));
        drop(g);
    }
    assert!(
        lim.try_acquire_at(v4, t0).is_none(),
        "depleted token bucket must persist across BucketGuard drop and throttle 7th rapid reconnect"
    );

    // After 500ms at 2 tokens/sec, exactly 1 token refills.
    let t1 = t0 + Duration::from_millis(500);
    let g1 = lim
        .try_acquire_at(v4, t1)
        .expect("1 refilled token at +500ms");
    drop(g1);
    assert!(lim.try_acquire_at(v4, t1).is_none());

    // IPv6 addresses within the same `/64` prefix share the same rate-limit bucket.
    let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
    let v6_b: IpAddr = "2001:db8:abcd:1234::9999".parse().unwrap();
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(lim.try_acquire_at(v6_a, t0).expect("v6_a slot"));
        held.push(lim.try_acquire_at(v6_b, t0).expect("v6_b slot"));
    }
    assert!(
        lim.try_acquire_at(v6_b, t0).is_none(),
        "concurrent cap 4 must apply across the shared IPv6 /64 prefix"
    );
}

#[tokio::test]
async fn unauthenticated_post_upgrade_noise_flood_cannot_starve_registered_nodes() {
    let dir = TempControlDir::new("unauth-h2-isolation");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let legit = NodeState::generate();

    let hujson = format!(
        r#"{{
            "domain": "dos.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:prod": ["admin@example.net"] }},
            "nodes": [{{
                "id": 1,
                "name": "prod-1",
                "node_key": "{}",
                "machine_key": "{}",
                "ipv4": "100.64.0.1",
                "tags": ["tag:prod"]
            }}],
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [{{
                    "region_id": 999,
                    "region_code": "local",
                    "region_name": "Local Test DERP",
                    "nodes": [{{ "name": "999a", "hostname": "127.0.0.1", "ipv4": "127.0.0.1", "disable_ipv6": true }}]
                }}]
            }},
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        legit.node_keys.public, legit.machine_keys.public,
    );
    fs::write(&manifest_path, &hujson).unwrap();

    let handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        listen_v4_fallback: true,
        manifest_path,
        noise_key_path,
        state_path: None,
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: None,
        metrics_token_file: None,
    })
    .expect("spawn control server");
    let port = handle.bound_addr.port();
    let v4_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    // Flood post-`101` upgraded `Noise_IK` connections from `127.0.0.1` — including replayed
    // message-1 handshakes claiming `legit`'s registered `MachinePublicKey` — without sending any
    // inner Noise-encrypted RPC. ZERO permits from `session_sem` (`1024`) may be consumed!
    let cap_ver = ts_capability::CapabilityVersion::CURRENT;
    let prologue = format!("Tailscale Control Protocol v{}", u16::from(cap_ver));
    let (_legit_hs, replayed_legit_b64) = ts_control::noise::Handshake::initialize(
        &prologue,
        &legit.machine_keys.private,
        &handle.control_public_key,
        cap_ver,
    )
    .expect("capture message-1 for registered machine_key");

    let mut attacker_sockets = Vec::new();
    for idx in 0..10 {
        let b64 = if idx % 2 == 0 {
            replayed_legit_b64.clone()
        } else {
            let random_mk = ts_keys::MachineKeyPair::new();
            ts_control::noise::Handshake::initialize(
                &prologue,
                &random_mk.private,
                &handle.control_public_key,
                cap_ver,
            )
            .expect("init noise handshake")
            .1
        };
        if let Ok(mut tcp) = TcpStream::connect(v4_target).await {
            let req = format!(
                "POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: {b64}\r\n\r\n"
            );
            drop(tcp.write_all(req.as_bytes()).await);
            let mut resp_buf = [0u8; 256];
            drop(tokio::time::timeout(Duration::from_millis(100), tcp.read(&mut resp_buf)).await);
            attacker_sockets.push(tcp);
        }
    }

    assert_eq!(
        handle.session_sem.available_permits(),
        super::server::MAX_ACTIVE_NOISE_SESSIONS,
        "unauthenticated or replayed Noise_IK message-1 upgrades must consume 0 authenticated session permits"
    );

    // If dual-stack IPv6 loopback `[::1]` is available (a distinct IP bucket from `127.0.0.1`),
    // connect `legit` immediately while `127.0.0.1`'s 4 unauth slots are saturated; otherwise
    // release `127.0.0.1`'s unauth slots and verify promotion consumes 1 authenticated permit.
    let legit_url: url::Url = if handle.bound_addr.is_ipv6()
        && TcpStream::connect(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            port,
        ))
        .await
        .is_ok()
    {
        format!("http://[::1]:{port}/").parse().unwrap()
    } else {
        drop(attacker_sockets.drain(..));
        tokio::time::sleep(Duration::from_millis(50)).await;
        format!("http://127.0.0.1:{port}/").parse().unwrap()
    };

    let cfg_legit = ts_control::Config {
        server_url: legit_url,
        hostname: Some("prod-1".to_string()),
        allow_http_key_fetch: true,
        ..ts_control::Config::default()
    };
    let (tx, _) = watch::channel(None);
    let (_client, stream) = AsyncControlClient::connect(&cfg_legit, &legit, None, tx)
        .await
        .expect("registered node authenticates and promotes into session_sem");
    let mut stream = core::pin::pin!(stream);
    let first = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .expect("legit netmap timeout")
        .expect("legit netmap");
    assert_eq!(
        first.node.as_ref().unwrap().tailnet_address.ipv4.addr(),
        Ipv4Addr::new(100, 64, 0, 1)
    );
    assert!(
        handle.session_sem.available_permits() < super::server::MAX_ACTIVE_NOISE_SESSIONS,
        "authenticated H2 session must hold a permit in session_sem after inner RPC succeeds"
    );

    drop(attacker_sockets);
    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), handle.join).await);
}

#[tokio::test]
async fn authenticated_noise_h2_session_survives_post_upgrade_auth_deadline() {
    let dir = TempControlDir::new("authed-h2-survives-deadline");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let node_a = NodeState::generate();
    let node_b = NodeState::generate();

    let hujson = format!(
        r#"{{
            "domain": "deadline.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:prod": ["admin@example.net"] }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "node-a",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "tags": ["tag:prod"]
                }},
                {{
                    "id": 2,
                    "name": "node-b",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.2",
                    "tags": ["tag:prod"]
                }}
            ],
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [{{
                    "region_id": 999,
                    "region_code": "local",
                    "region_name": "Local Test DERP",
                    "nodes": [{{ "name": "999a", "hostname": "127.0.0.1", "ipv4": "127.0.0.1", "disable_ipv6": true }}]
                }}]
            }},
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        node_a.node_keys.public,
        node_a.machine_keys.public,
        node_b.node_keys.public,
        node_b.machine_keys.public,
    );
    fs::write(&manifest_path, &hujson).unwrap();

    let handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path,
        noise_key_path,
        state_path: None,
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: None,
        metrics_token_file: None,
    })
    .expect("spawn control server");
    let server_url: url::Url = format!("http://{}/", handle.bound_addr).parse().unwrap();

    // 1. Connect authenticated `node_a` and confirm initial netmap arrives.
    let cfg_a = ts_control::Config {
        server_url: server_url.clone(),
        hostname: Some("node-a".to_string()),
        allow_http_key_fetch: true,
        ..ts_control::Config::default()
    };
    let (tx_a, _) = watch::channel(None);
    let (_client_a, stream_a) = AsyncControlClient::connect(&cfg_a, &node_a, None, tx_a)
        .await
        .expect("node_a connects and authenticates");
    let mut stream_a = core::pin::pin!(stream_a);
    let first = tokio::time::timeout(Duration::from_secs(3), stream_a.next())
        .await
        .expect("node_a initial netmap timeout")
        .expect("node_a initial netmap");
    assert_eq!(
        first.node.as_ref().unwrap().tailnet_address.ipv4.addr(),
        Ipv4Addr::new(100, 64, 0, 1)
    );

    // 2. Open a raw post-101 upgraded Noise_IK connection that never sends an inner RPC.
    let cap_ver = ts_capability::CapabilityVersion::CURRENT;
    let prologue = format!("Tailscale Control Protocol v{}", u16::from(cap_ver));
    let random_mk = ts_keys::MachineKeyPair::new();
    let (_unauth_hs, unauth_b64) = ts_control::noise::Handshake::initialize(
        &prologue,
        &random_mk.private,
        &handle.control_public_key,
        cap_ver,
    )
    .expect("init unauth noise handshake");
    let mut unauth_tcp = TcpStream::connect(handle.bound_addr)
        .await
        .expect("connect unauth raw socket");
    let req = format!(
        "POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: {unauth_b64}\r\n\r\n"
    );
    unauth_tcp
        .write_all(req.as_bytes())
        .await
        .expect("write unauth upgrade request");
    let mut resp = Vec::new();
    let mut tmp = [0u8; 256];
    tokio::time::timeout(Duration::from_secs(2), async {
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = unauth_tcp.read(&mut tmp).await.expect("read upgrade response");
            assert!(n > 0, "unauth upgrade closed before HTTP 101");
            resp.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("read HTTP 101 upgrade headers");
    assert!(
        resp.starts_with(b"HTTP/1.1 101"),
        "expected HTTP 101 Switching Protocols, got: {:?}",
        String::from_utf8_lossy(&resp)
    );

    // 3. Wait past POST_UPGRADE_AUTH_TIMEOUT (5s): authenticated stream must stay open (no EOF).
    let deadline =
        tokio::time::Instant::now() + super::server::POST_UPGRADE_AUTH_TIMEOUT + Duration::from_millis(600);
    loop {
        match tokio::time::timeout_at(deadline, stream_a.next()).await {
            Ok(Some(_)) => continue,
            Ok(None) => panic!("authenticated Noise HTTP/2 map stream closed before auth deadline elapsed"),
            Err(_) => break,
        }
    }
    assert!(
        handle.session_sem.available_permits() < super::server::MAX_ACTIVE_NOISE_SESSIONS,
        "authenticated H2 session must still hold a session_sem permit past POST_UPGRADE_AUTH_TIMEOUT"
    );

    // 4. Connect `node_b` after the deadline and verify `node_a`'s existing stream receives a live update.
    let cfg_b = ts_control::Config {
        server_url,
        hostname: Some("node-b".to_string()),
        allow_http_key_fetch: true,
        ..ts_control::Config::default()
    };
    let (tx_b, _) = watch::channel(None);
    let (_client_b, _stream_b) = AsyncControlClient::connect(&cfg_b, &node_b, None, tx_b)
        .await
        .expect("node_b connects after auth deadline");
    let update = tokio::time::timeout(Duration::from_secs(3), stream_a.next())
        .await
        .expect("node_a live update after auth deadline timeout");
    assert!(
        update.is_some(),
        "node_a existing stream must stay alive and deliver updates after node_b joins"
    );

    // 5. Unauthenticated raw post-101 socket must be closed by the server shortly after the deadline.
    let unauth_closed = tokio::time::timeout(Duration::from_secs(2), async {
        let mut buf = [0u8; 256];
        loop {
            match unauth_tcp.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        unauth_closed,
        "unauthenticated post-101 Noise HTTP/2 session must still be evicted after POST_UPGRADE_AUTH_TIMEOUT"
    );

    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), handle.join).await);
}

#[tokio::test]
async fn per_node_map_stream_cap_evicts_stale_streams_and_enforces_hard_ceiling() {
    let n1 = NodeState::generate();
    let hujson = format!(
        r#"{{
            "domain": "streams.example.net",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:svc": ["admin@example.net"] }},
            "nodes": [{{
                "id": 1,
                "name": "svc-1",
                "node_key": "{}",
                "machine_key": "{}",
                "ipv4": "100.64.0.1",
                "tags": ["tag:svc"]
            }}],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        n1.node_keys.public, n1.machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).unwrap();
    let state = super::state::ControlState::new(manifest, None).unwrap();
    let map_req = super::wire::WireMapRequest {
        version: 109,
        node_key: Some(n1.node_keys.public),
        stream: true,
        ..Default::default()
    };

    let (g1, mut rx1, _) = state
        .open_map_session(n1.machine_keys.public, &map_req)
        .expect("stream 1");
    let (g2, mut rx2, _) = state
        .open_map_session(n1.machine_keys.public, &map_req)
        .expect("stream 2");
    // Opening stream 3 (> MAX_MAP_STREAMS_PER_NODE = 2) must evict stream 1's ping channel!
    let (g3, mut rx3, _) = state
        .open_map_session(n1.machine_keys.public, &map_req)
        .expect("stream 3");
    assert_eq!(
        rx1.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected),
        "oldest map stream must be signalled to close when MAX_MAP_STREAMS_PER_NODE is exceeded"
    );
    assert_eq!(
        rx2.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    );
    assert_eq!(
        rx3.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    );

    // Holding 6 un-dropped guards hits `HARD_MAX_INFLIGHT_STREAMS_PER_NODE`, returning `TooManyStreams`.
    let (g4, _, _) = state
        .open_map_session(n1.machine_keys.public, &map_req)
        .unwrap();
    let (g5, _, _) = state
        .open_map_session(n1.machine_keys.public, &map_req)
        .unwrap();
    let (g6, _, _) = state
        .open_map_session(n1.machine_keys.public, &map_req)
        .unwrap();
    assert_eq!(
        state
            .open_map_session(n1.machine_keys.public, &map_req)
            .err(),
        Some(super::state::MapReject::TooManyStreams)
    );
    drop((g1, g2, g3, g4, g5, g6));
}

#[test]
fn outer_http1_head_parser_handles_partial_pipelined_oversized_and_duplicate_handshake_headers() {
    use super::server::{MAX_HTTP_HEADER_BYTES, OuterH1ParseError, parse_outer_h1_head};

    assert_eq!(
        parse_outer_h1_head(b"GET /key HTTP/1.1\r\nHost: x"),
        Ok(None)
    );

    let oversized = vec![b'A'; MAX_HTTP_HEADER_BYTES];
    assert!(matches!(
        parse_outer_h1_head(&oversized),
        Err(OuterH1ParseError::HeadersTooLarge)
    ));

    let abs = parse_outer_h1_head(b"GET http://ctl.example.net:8443/key?v=109 HTTP/1.0\r\n\r\n")
        .unwrap()
        .unwrap();
    assert_eq!(abs.path, "/key");
    assert_eq!(abs.query.as_deref(), Some("v=109"));
    assert!(abs.is_http10);
    assert!(abs.close_requested);

    let dup_hs = parse_outer_h1_head(
        b"POST /ts2021 HTTP/1.1\r\nHost: ctl\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: AAA=\r\nX-Tailscale-Handshake: BBB=\r\n\r\n",
    )
    .unwrap()
    .unwrap();
    assert!(dup_hs.is_ts2021_upgrade);
    assert!(dup_hs.bad_handshake_hdr);
    assert_eq!(dup_hs.init_hdr, None);

    let chunked = parse_outer_h1_head(
        b"POST /ts2021 HTTP/1.1\r\nHost: ctl\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .unwrap()
    .unwrap();
    assert!(chunked.bad_body);
}

#[test]
fn hujson_stripper_differential_edge_cases_escaped_quotes_block_comments_and_unterminated() {
    let tricky = r#"{
        "a": "string with // line and /* block */ and ,} and \\\" escaped quote",
        "b": "ends-with-backslash\\", // comment immediately after escaped backslash
        "c": [1, 2, /* comment between trailing comma and bracket */ ]
    }"#;
    let stripped = strip_hujson(tricky).expect("strip tricky hujson");
    let v: serde_json::Value = serde_json::from_str(&stripped).expect("parse stripped json");
    assert_eq!(
        v["a"],
        "string with // line and /* block */ and ,} and \\\" escaped quote"
    );
    assert_eq!(v["b"], "ends-with-backslash\\");
    assert_eq!(v["c"], serde_json::json!([1, 2]));

    assert!(strip_hujson("{\"unterminated\": \"abc").is_err());
    assert!(strip_hujson("{\"unterminated_comment\": 1 /* no end").is_err());
}

#[tokio::test]
async fn register_reserves_session_capacity_before_mutating_or_persisting_state() {
    let dir = TempControlDir::new("pre-register-capacity");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let state_path = dir.path().join("control-state.json");
    let secret = "keel-cap-reserve-fixture-secret";
    let sha = sha256_hex(secret);
    let dyn_node = NodeState::generate();

    let hujson = format!(
        r#"{{
            "domain": "cap.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:edge": ["admin@example.net"] }},
            "bootstrap_keys": [{{ "key_sha256": "{sha}", "tags": ["tag:edge"], "ephemeral": false }}],
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [{{
                    "region_id": 999,
                    "region_code": "local",
                    "region_name": "Local Test DERP",
                    "nodes": [{{ "name": "999a", "hostname": "127.0.0.1", "ipv4": "127.0.0.1", "disable_ipv6": true }}]
                }}]
            }},
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#
    );
    fs::write(&manifest_path, &hujson).unwrap();

    let handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path,
        noise_key_path,
        state_path: Some(state_path.clone()),
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: None,
        metrics_token_file: None,
    })
    .expect("spawn control server");

    // Exhaust all authenticated session permits (`1024`) before `dyn_node` sends `/machine/register`.
    let exhausted = handle
        .session_sem
        .acquire_many(super::server::MAX_ACTIVE_NOISE_SESSIONS as u32)
        .await
        .expect("exhaust session_sem");

    let cfg = ts_control::Config {
        server_url: format!("http://{}/", handle.bound_addr).parse().unwrap(),
        hostname: Some("cap-test".to_string()),
        allow_http_key_fetch: true,
        ephemeral: false,
        ..ts_control::Config::default()
    };
    let (tx1, _) = watch::channel(None);
    assert!(
        AsyncControlClient::connect(&cfg, &dyn_node, Some(secret), tx1)
            .await
            .is_err(),
        "register must fail with 503 when authenticated session capacity is full"
    );
    assert!(
        !handle
            .state
            .authorized_node_keys()
            .contains(&dyn_node.node_keys.public),
        "failed 503 registration must NOT leave a ghost node in ControlState"
    );
    assert!(
        !state_path.exists(),
        "failed 503 registration must NOT write control-state.json"
    );

    // Release capacity and confirm retry succeeds and persists cleanly.
    drop(exhausted);
    let (tx2, _) = watch::channel(None);
    let (_client, stream) = AsyncControlClient::connect(&cfg, &dyn_node, Some(secret), tx2)
        .await
        .expect("register succeeds once capacity is available");
    let mut pinned = core::pin::pin!(stream);
    drop(
        tokio::time::timeout(Duration::from_secs(3), pinned.next())
            .await
            .expect("netmap"),
    );
    assert!(
        handle
            .state
            .authorized_node_keys()
            .contains(&dyn_node.node_keys.public)
    );
    assert!(state_path.exists());

    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), handle.join).await);
}

#[tokio::test]
async fn persistence_write_failure_rolls_back_registration_and_flips_health_to_503() {
    let dir = TempControlDir::new("persist-rollback-health");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let state_path = dir.path().join("control-state.json");
    let secret = "keel-persist-fail-fixture-secret";
    let sha = sha256_hex(secret);
    let dyn_node = NodeState::generate();

    let hujson = format!(
        r#"{{
            "domain": "pfail.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:edge": ["admin@example.net"] }},
            "bootstrap_keys": [{{ "key_sha256": "{sha}", "tags": ["tag:edge"], "ephemeral": false }}],
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [{{
                    "region_id": 999,
                    "region_code": "local",
                    "region_name": "Local Test DERP",
                    "nodes": [{{ "name": "999a", "hostname": "127.0.0.1", "ipv4": "127.0.0.1", "disable_ipv6": true }}]
                }}]
            }},
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#
    );
    fs::write(&manifest_path, &hujson).unwrap();

    let handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path,
        noise_key_path,
        state_path: Some(state_path.clone()),
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: None,
        metrics_token_file: None,
    })
    .expect("spawn control server");

    // Place a non-empty directory at `state_path` after startup so `rename` fails deterministically
    // (`EISDIR`/`ENOTEMPTY`) even when tests run as root.
    fs::create_dir_all(state_path.join("blocker")).unwrap();

    let (resp, _) = handle.state.handle_register(
        dyn_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_node.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(
        !resp.machine_authorized && resp.error.contains("persistence failed"),
        "persist failure must reject registration: {resp:?}"
    );
    assert!(
        !handle
            .state
            .authorized_node_keys()
            .contains(&dyn_node.node_keys.public),
        "failed persistence must roll back dynamic node from in-memory ControlState"
    );
    assert!(!handle.state.is_persist_healthy());

    // `/health` must now report `503 Service Unavailable` with `state_persistence_failed`.
    {
        let mut s = TcpStream::connect(handle.bound_addr).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).await.unwrap();
        assert!(raw.contains("503 Service Unavailable"), "{raw}");
        assert!(raw.contains("state_persistence_failed"), "{raw}");
    }

    // Remove blocker directory -> retry registration -> succeeds and `/health` recovers to `200 OK`!
    fs::remove_dir_all(&state_path).unwrap();
    let (resp_ok, _) = handle.state.handle_register(
        dyn_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_node.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(resp_ok.machine_authorized);
    assert!(handle.state.is_persist_healthy());
    {
        let mut s = TcpStream::connect(handle.bound_addr).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).await.unwrap();
        assert!(raw.contains("200 OK"), "{raw}");
        assert!(raw.contains("\"status\":\"pass\""), "{raw}");
    }

    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), handle.join).await);
}

#[tokio::test]
async fn evicting_stage_pool_and_per_machine_quota_resist_distributed_unauth_and_single_machine_floods()
 {
    use super::server::{EvictingStagePool, HandshakeRateLimiter, MachineSessionLimiter};
    use std::sync::Arc;

    // 1. Saturate a 16-slot unauth stage pool across 8 distinct `/64` prefixes (2 connections each).
    //    When a single legitimate client arrives from a fresh `/64`, it must immediately acquire a
    //    slot and evict the oldest connection from a multi-connection bucket (`count > 1`).
    let pool = Arc::new(EvictingStagePool::new(16, 32, "test-unauth"));
    let ip_lim = Arc::new(HandshakeRateLimiter::with_token_bucket(4, 16, 4, "test-ip"));
    let mut held = Vec::new();
    let mut cancels = Vec::new();
    for subnet in 1u16..=8 {
        let ip: IpAddr = format!("2001:db8:{subnet:x}::1").parse().unwrap();
        for _ in 0..2 {
            let (guard, cancel_rx) = pool.try_acquire(ip, &ip_lim).expect("initial unauth slot");
            held.push(guard);
            cancels.push(cancel_rx);
        }
    }

    let legit_ip: IpAddr = "2001:db8:9999::1".parse().unwrap();
    let (_legit_guard, mut legit_cancel) = pool
        .try_acquire(legit_ip, &ip_lim)
        .expect("legit client must evict oldest stalled attacker instead of being dropped");
    tokio::time::timeout(Duration::from_millis(50), cancels[0].cancelled())
        .await
        .expect("oldest multi-connection attacker slot must be cancelled");
    let (_extra_guard, _) = pool
        .try_acquire("2001:db8:2::9".parse().unwrap(), &ip_lim)
        .expect("multi-conn bucket evicts another multi-conn bucket");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), legit_cancel.cancelled())
            .await
            .is_err(),
        "single-connection legitimate client must be protected while multi-connection attacker buckets exist"
    );
    drop(held);

    // 2. Per-`MachinePublicKey` quota: one valid machine opening > 4 authenticated connections
    //    evicts its own oldest connection and hits the hard ceiling at 8 without affecting other machines.
    let m_lim = Arc::new(MachineSessionLimiter::new(4, 8));
    let mk_attacker = NodeState::generate().machine_keys.public;
    let mk_other = NodeState::generate().machine_keys.public;

    let mut m_guards = Vec::new();
    let mut m_rxs = Vec::new();
    for _ in 0..5 {
        let res = m_lim
            .try_reserve(mk_attacker)
            .expect("within hard_max_inflight");
        let (tx, rx) = watch::channel(false);
        m_rxs.push(rx);
        m_guards.push(res.activate(super::state::PreflightAuth::Dynamic, tx));
    }
    assert!(
        *m_rxs[0].borrow(),
        "5th authenticated session for same machine key must signal oldest session to close"
    );
    assert!(!*m_rxs[1].borrow());
    let r6 = m_lim.try_reserve(mk_attacker).unwrap();
    let r7 = m_lim.try_reserve(mk_attacker).unwrap();
    let r8 = m_lim.try_reserve(mk_attacker).unwrap();
    assert!(
        m_lim.try_reserve(mk_attacker).is_none(),
        "single machine key must never exceed HARD_MAX_SESSIONS_PER_MACHINE"
    );
    assert!(
        m_lim.try_reserve(mk_other).is_some(),
        "other machines must remain unaffected when one machine hits its per-machine cap"
    );
    drop((m_guards, m_rxs, r6, r7, r8));
}

#[tokio::test]
async fn map_update_and_open_session_reject_with_503_and_zero_mutation_on_persist_failure() {
    let dir = TempControlDir::new("map-persist-fail");
    let state_path = dir.path().join("control-state.json");
    let secret = "keel-map-persist-fixture-secret";
    let sha = sha256_hex(secret);
    let dyn_node = NodeState::generate();

    let hujson = format!(
        r#"{{
            "domain": "mappersist.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:edge": ["admin@example.net"] }},
            "bootstrap_keys": [{{
                "key_sha256": "{sha}",
                "tags": ["tag:edge"],
                "auto_approve_routes": ["10.77.0.0/24"],
                "ephemeral": false
            }}],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).unwrap();
    let state =
        super::state::ControlState::new_with_state_file(manifest, None, Some(state_path.clone()))
            .unwrap();

    let (reg_resp, _) = state.handle_register(
        dyn_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_node.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(reg_resp.machine_authorized);

    // Replace `state_path` with a non-empty directory so durable `save_persisted_state` fails.
    fs::remove_file(&state_path).unwrap();
    fs::create_dir_all(state_path.join("blocker")).unwrap();

    let new_disco = NodeState::generate().disco_keys.public;
    let map_req = super::wire::WireMapRequest {
        version: 115,
        node_key: Some(dyn_node.node_keys.public),
        disco_key: Some(new_disco),
        hostinfo: Some(super::wire::WireHostInfo {
            routable_ips: vec!["10.77.0.0/24".parse().unwrap()],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        state.apply_map_update(dyn_node.machine_keys.public, &map_req),
        Err(super::state::MapReject::PersistFailed)
    );
    let mut stream_req = map_req.clone();
    stream_req.stream = true;
    assert_eq!(
        state
            .open_map_session(dyn_node.machine_keys.public, &stream_req)
            .err(),
        Some(super::state::MapReject::PersistFailed)
    );
    assert!(!state.is_persist_healthy());

    let mut seen = std::collections::BTreeSet::new();
    let snap_before = state.build_map_response_for(1, &mut seen).unwrap();
    let self_before = snap_before.node.unwrap();
    assert_eq!(
        self_before.cap, 109,
        "failed durable map update must not mutate in-memory cap"
    );
    assert_eq!(
        self_before.disco_key, None,
        "failed durable map update must not mutate in-memory disco_key"
    );

    fs::remove_dir_all(&state_path).unwrap();
    assert!(
        state
            .apply_map_update(dyn_node.machine_keys.public, &map_req)
            .is_ok()
    );
    assert!(state.is_persist_healthy());
    let reloaded = super::persist::load_persisted_state(&state_path)
        .unwrap()
        .unwrap();
    assert_eq!(reloaded.dynamic_nodes[0].cap, 115);
    assert_eq!(reloaded.dynamic_nodes[0].disco_key, Some(new_disco));
}

#[tokio::test]
async fn dynamic_key_rotation_cleans_up_active_streams_and_static_expiry_reject_preserves_unbound_state()
 {
    let secret = "keel-rot-and-expiry-secret";
    let sha = sha256_hex(secret);
    let static_legit = NodeState::generate();
    let attacker_mk = NodeState::generate().machine_keys.public;
    let dyn_machine = NodeState::generate();

    let hujson = format!(
        r#"{{
            "domain": "rot.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:svc": ["admin@example.net"] }},
            "nodes": [{{
                "id": 1,
                "name": "static-unbound",
                "node_key": "{}",
                "ipv4": "100.64.0.1",
                "tags": ["tag:svc"]
            }}],
            "bootstrap_keys": [{{ "key_sha256": "{sha}", "tags": ["tag:svc"], "ephemeral": false }}],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        static_legit.node_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).unwrap();
    let state = super::state::ControlState::new(manifest, None).unwrap();

    // 1. Rejected past-expiry registration on an unpinned static node must NOT poison `bound_machine_key`!
    let (bad_exp, _) = state.handle_register(
        attacker_mk,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(static_legit.node_keys.public),
            expiry: Some(chrono::Utc::now() - chrono::Duration::seconds(60)),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(!bad_exp.machine_authorized);

    let (good_static, _) = state.handle_register(
        static_legit.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(static_legit.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(
        good_static.machine_authorized,
        "legitimate static node must still bind cleanly after a rejected past-expiry attempt: {good_static:?}"
    );

    // 2. Enroll dynamic node and rotate `OldNodeKey -> NodeKey` 10 times (> HARD_MAX_INFLIGHT = 6)
    //    while opening & dropping map streams on every generation.
    let mut cur_nk = dyn_machine.node_keys.public;
    let (reg0, _) = state.handle_register(
        dyn_machine.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(cur_nk),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(reg0.machine_authorized);

    for _ in 0..10 {
        let (guard, mut ping_rx, _) = state
            .open_map_session(
                dyn_machine.machine_keys.public,
                &super::wire::WireMapRequest {
                    version: 109,
                    node_key: Some(cur_nk),
                    stream: true,
                    ..Default::default()
                },
            )
            .expect("open stream before rotation");

        let next_nk = NodeState::generate().node_keys.public;
        let (rot_resp, _) = state.handle_register(
            dyn_machine.machine_keys.public,
            super::wire::WireRegisterRequest {
                version: 109,
                node_key: Some(next_nk),
                old_node_key: Some(cur_nk),
                auth: Some(super::wire::WireRegisterAuth {
                    auth_key: secret.to_string(),
                }),
                ..Default::default()
            },
        );
        assert!(rot_resp.machine_authorized);
        assert_eq!(
            ping_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected),
            "key rotation must immediately close old-key map stream ping channel"
        );
        drop(guard);
        cur_nk = next_nk;
    }

    let mut seen = std::collections::BTreeSet::new();
    let static_view = state.build_map_response_for(1, &mut seen).unwrap();
    let dyn_peer = &static_view.peers.as_ref().unwrap()[0];
    assert_eq!(
        dyn_peer.online,
        Some(false),
        "dropped pre-rotation streams must not leave node permanently online"
    );
    let (_final_guard, _, _) = state
        .open_map_session(
            dyn_machine.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 109,
                node_key: Some(cur_nk),
                stream: true,
                ..Default::default()
            },
        )
        .expect("11th stream after 10 key rotations must succeed cleanly");
}

#[test]
fn public_url_https_guard_strict_policy_user_validation_and_special_mode_bits() {
    assert!(
        ControlCommand::try_parse_from([
            "keel-control",
            "serve",
            "--manifest",
            "/tmp/tailnet.hujson",
            "--allow-insecure-http",
            "--public-url",
            "http://control.example.net:8080",
        ])
        .is_err(),
        "plaintext http:// --public-url on non-loopback host must be refused"
    );
    assert!(
        ControlCommand::try_parse_from([
            "keel-control",
            "serve",
            "--manifest",
            "/tmp/tailnet.hujson",
            "--allow-insecure-http",
            "--public-url",
            "https://control.example.net",
        ])
        .is_ok()
    );
    assert!(
        ControlCommand::try_parse_from([
            "keel-control",
            "serve",
            "--manifest",
            "/tmp/tailnet.hujson",
            "--allow-insecure-http",
            "--public-url",
            "http://127.0.0.1:8080",
        ])
        .is_ok()
    );

    let bad_user_hujson = r#"{
        "domain": "strictuser.example.net",
        "users": [{ "id": 1, "login_name": "alice@example.net" }],
        "acls": [{ "action": "accept", "src": ["typo@example.net"], "dst": ["*:*"] }]
    }"#;
    let err = TailnetManifest::parse_and_validate(bad_user_hujson).expect_err(
        "undeclared user@domain principal must fail manifest validation when 'users' is declared",
    );
    assert!(err.contains("typo@example.net"), "{err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempControlDir::new("special-bits");
        let sp = dir.path().join("control-state.json");
        super::persist::save_persisted_state(
            &sp,
            &super::persist::PersistedControlState::default(),
        )
        .unwrap();
        fs::set_permissions(&sp, fs::Permissions::from_mode(0o1600)).unwrap();
        assert!(
            super::persist::load_persisted_state(&sp).is_err(),
            "sticky/setuid/setgid bits on control-state.json must be refused"
        );
    }
}

#[tokio::test]
async fn m02_durable_register_fast_to_slow_consumes_single_token() {
    use std::sync::Arc;

    let dir = TempControlDir::new("m02-durable-single");
    let state_path = dir.path().join("control-state.json");
    let secret = "keel-m02-durable-single-secret";
    let sha = sha256_hex(secret);
    let hujson = format!(
        r#"{{
            "domain": "durable.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:edge": ["admin@example.net"] }},
            "bootstrap_keys": [{{ "key_sha256": "{sha}", "tags": ["tag:edge"], "ephemeral": false }}]
        }}"#
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).unwrap();
    let state = Arc::new(
        super::state::ControlState::new_with_state_file(manifest, None, Some(state_path)).unwrap(),
    );
    let node = NodeState::generate();
    let (resp, should_persist) = state.handle_register(
        node.machine_keys.public,
        super::wire::WireRegisterRequest {
            version: 109,
            node_key: Some(node.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(resp.machine_authorized, "register must authorize: {resp:?}");
    assert!(should_persist, "new durable node must persist");
    // Reset bucket, then bump `version` via `handle_register_prechecked_async` to enter
    // `try_register_existing_fast` -> `NeedsSlowPath { durable_prechecked: true }`.
    state.lock_inner().machine_durable_persist_buckets.clear();
    let (resp2, _unexpired_flag) = state
        .handle_register_prechecked_async(
            node.machine_keys.public,
            super::wire::WireRegisterRequest {
                version: 110,
                node_key: Some(node.node_keys.public),
                ..Default::default()
            },
        )
        .await;
    assert!(
        resp2.machine_authorized,
        "re-register must authorize: {resp2:?}"
    );
    // MACHINE_DURABLE_PERSIST_BURST is 16; exactly 1 token was debited so 15 more succeed immediately.
    // Pin the drain timestamp to the bucket's own last_refill so wall-clock refill cannot mask the
    // single debit on slow/sanitizer runs.
    let mut g = state.lock_inner();
    let now = g
        .machine_durable_persist_buckets
        .get(&node.machine_keys.public)
        .expect("machine durable bucket created by registration")
        .last_refill();
    let mut remaining = 0usize;
    while g.allow_durable_persist(node.machine_keys.public, now) {
        remaining += 1;
        if remaining > 20 {
            break;
        }
    }
    assert_eq!(
        remaining, 15,
        "durable fast->slow registration must debit exactly 1 durable token (not 2)"
    );
}

#[tokio::test]
async fn post_35f8b10_commit_clears_disco_and_identity_checked_map_response() {
    let dir = TempControlDir::new("post35f8b10-disco-map");
    let state_path = dir.path().join("control-state.json");
    let node_a = NodeState::generate();
    let node_b = NodeState::generate();
    let bk_secret = "ks-bk-post35f8b10";
    let bk_sha = sha256_hex(bk_secret);
    let hujson = format!(
        r#"{{
            "domain": "post35f8b10.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "ops@example.net" }}],
            "tagOwners": {{ "tag:edge": ["ops@example.net"] }},
            "nodes": [
                {{ "id": 1, "name": "alpha", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1" }}
            ],
            "bootstrap_keys": [
                {{ "key_sha256": "{bk_sha}", "tags": ["tag:edge"], "ephemeral": false }}
            ],
            "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        node_a.node_keys.public, node_a.machine_keys.public,
    );
    let val = TailnetManifest::parse_and_validate(&hujson).expect("valid manifest");
    let state =
        super::state::ControlState::new_with_state_file(val.clone(), None, Some(state_path))
            .expect("state");

    let mut seen = std::collections::BTreeSet::new();
    // Mismatched node key returns None.
    assert!(
        state
            .build_map_response_for_identity(
                1,
                node_b.node_keys.public,
                node_a.machine_keys.public,
                &mut seen,
            )
            .is_none()
    );
    assert!(
        state
            .build_map_response_for_identity(
                1,
                node_a.node_keys.public,
                node_a.machine_keys.public,
                &mut seen,
            )
            .is_some()
    );

    // Register dynamic node, assign disco key, expire it, and verify unexpiry clears disco_key.
    let (reg, _) = state.handle_register(
        node_b.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(node_b.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: bk_secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(reg.machine_authorized);
    let dk = ts_keys::DiscoPrivateKey::random().public_key();
    let bid = state
        .apply_map_update(
            node_b.machine_keys.public,
            &super::wire::WireMapRequest {
                node_key: Some(node_b.node_keys.public),
                disco_key: Some(dk),
                ..Default::default()
            },
        )
        .expect("map update");
    assert_eq!(state.lock_inner().nodes[&bid].disco_key, Some(dk));
    // Expire then unexpire via register with bootstrap key.
    drop(state.handle_register(
        node_b.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(node_b.node_keys.public),
            expiry: Some(chrono::Utc::now() - chrono::Duration::seconds(60)),
            ..Default::default()
        },
    ));
    assert!(state.lock_inner().nodes[&bid].expired);
    assert_eq!(state.lock_inner().nodes[&bid].disco_key, None);
    let (unexp, _) = state.handle_register(
        node_b.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(node_b.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: bk_secret.to_string(),
            }),
            expiry: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
            ..Default::default()
        },
    );
    assert!(unexp.machine_authorized);
    assert_eq!(state.lock_inner().nodes[&bid].disco_key, None);

    // `commit_cand_onto_live` directly copies `cand.disco_key = None`.
    let mut live = state.lock_inner().nodes[&bid].clone();
    live.disco_key = Some(dk);
    let mut cand = live.clone();
    cand.disco_key = None;
    super::state_helpers::commit_cand_onto_live(&mut live, cand);
    assert_eq!(live.disco_key, None);
}

#[test]
fn post_44e71b3_dynamic_node_without_hostinfo_does_not_claim_auto_approve_routes() {
    let tmp = TempControlDir::new("post-44e71b3-dyn-no-hi");
    let bk_secret = "kctl-post44e71b3-dyn-no-hi-secret";
    let manifest_json = format!(
        r#"{{
  "domain": "post44e71b3.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:rtr": ["ops@example.com"]}},
  "bootstrap_keys": [{{
    "key_sha256": "{}",
    "tags": ["tag:rtr"],
    "auto_approve_routes": ["10.77.0.0/24", "0.0.0.0/0"]
  }}],
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        sha256_hex(bk_secret)
    );
    let state_path = tmp.path().join("state.json");
    let manifest = TailnetManifest::parse_and_validate(&manifest_json).expect("valid manifest");
    let state = super::state::ControlState::new_with_state_file(
        manifest.clone(),
        None,
        Some(state_path.clone()),
    )
    .unwrap();
    let node_a = NodeState::generate();
    let (reg, _) = state.handle_register(
        node_a.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(node_a.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: bk_secret.to_string(),
            }),
            hostinfo: None,
            ..Default::default()
        },
    );
    assert!(reg.machine_authorized);
    {
        let inner = state.lock_inner();
        let nid = inner.key_to_id[&node_a.node_keys.public];
        let rec = &inner.nodes[&nid];
        assert!(!rec.is_static);
        assert!(!rec.has_reported_hostinfo);
        assert!(
            rec.candidate_approved_routes(&inner.manifest).is_empty(),
            "dynamic node with hostinfo=None must not fabricate auto_approve_routes"
        );
        assert!(inner.primary_owners.is_empty());
    }
    // Restart with empty persisted advertised_routes must keep routes empty.
    let reloaded =
        super::state::ControlState::new_with_state_file(manifest, None, Some(state_path)).unwrap();
    let inner = reloaded.lock_inner();
    let nid = inner.key_to_id[&node_a.node_keys.public];
    assert!(
        inner.nodes[&nid]
            .candidate_approved_routes(&inner.manifest)
            .is_empty()
    );
    assert!(inner.primary_owners.is_empty());
}

#[test]
fn post_d1d7da5_expired_dynamic_node_clears_persisted_routes() {
    let tmp = TempControlDir::new("post-d1d7da5-exp-routes");
    let bk_secret = "kctl-postd1d7da5-exp-routes-secret";
    let manifest_json = format!(
        r#"{{
  "domain": "postd1d7da5.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:rtr": ["ops@example.com"]}},
  "bootstrap_keys": [{{
    "key_sha256": "{}",
    "tags": ["tag:rtr"],
    "auto_approve_routes": ["10.77.0.0/24"]
  }}],
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        sha256_hex(bk_secret)
    );
    let state_path = tmp.path().join("state.json");
    let manifest = TailnetManifest::parse_and_validate(&manifest_json).expect("valid manifest");
    let state = super::state::ControlState::new_with_state_file(
        manifest.clone(),
        None,
        Some(state_path.clone()),
    )
    .unwrap();
    let node_a = NodeState::generate();
    let route: ipnet::IpNet = "10.77.0.0/24".parse().unwrap();
    let (reg, _) = state.handle_register(
        node_a.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(node_a.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: bk_secret.to_string(),
            }),
            hostinfo: Some(super::wire::WireHostInfo {
                routable_ips: vec![route],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    assert!(reg.machine_authorized);
    let (exp_reg, _) = state.handle_register(
        node_a.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(node_a.node_keys.public),
            expiry: Some(chrono::Utc::now() - chrono::Duration::hours(1)),
            ..Default::default()
        },
    );
    assert!(exp_reg.node_key_expired);
    {
        let inner = state.lock_inner();
        let nid = inner.key_to_id[&node_a.node_keys.public];
        let rec = &inner.nodes[&nid];
        assert!(rec.expired);
        assert!(rec.advertised_routes.is_empty());
        assert!(rec.hostinfo.routable_ips.is_empty());
        assert!(!rec.has_reported_hostinfo);
    }
    let persisted = super::persist::load_persisted_state(&state_path)
        .unwrap()
        .expect("persisted state exists");
    assert_eq!(persisted.dynamic_nodes.len(), 1);
    assert!(persisted.dynamic_nodes[0].advertised_routes.is_empty());

    // Simulate a legacy persisted state file with routes on an expired node: restore must clear.
    let mut legacy = persisted;
    legacy.dynamic_nodes[0].advertised_routes = vec![route];
    super::persist::save_persisted_state(&state_path, &legacy).unwrap();
    let reloaded =
        super::state::ControlState::new_with_state_file(manifest, None, Some(state_path)).unwrap();
    let inner = reloaded.lock_inner();
    let nid = inner.key_to_id[&node_a.node_keys.public];
    assert!(inner.nodes[&nid].advertised_routes.is_empty());
    assert!(inner.nodes[&nid].hostinfo.routable_ips.is_empty());
    assert!(!inner.nodes[&nid].has_reported_hostinfo);
}

#[test]
fn post_d1d7da5_pure_online_flip_skips_unrelated_peer_broadcast_across_multi_rev_burst() {
    let to_hex = |seed: u8| -> String {
        ts_keys::NodePrivateKey::from([seed; 32])
            .public_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let (k1, k2, k3) = (to_hex(0x11), to_hex(0x22), to_hex(0x33));
    let manifest_json = format!(
        r#"{{
  "domain": "revburst.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [
    {{"id": 1, "login_name": "a@example.com"}},
    {{"id": 2, "login_name": "b@example.com"}}
  ],
  "nodes": [
    {{"id": 1, "name": "alice", "user": "a@example.com", "ipv4": "100.64.0.1", "node_key": "nodekey:{k1}"}},
    {{"id": 2, "name": "bob", "user": "b@example.com", "ipv4": "100.64.0.2", "node_key": "nodekey:{k2}"}},
    {{"id": 3, "name": "carol", "user": "b@example.com", "ipv4": "100.64.0.3", "node_key": "nodekey:{k3}"}}
  ],
  "acls": [{{"src": ["b@example.com"], "dst": ["b@example.com:*"]}}]
}}"#
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_json).expect("valid manifest");
    let state = super::state::ControlState::new_with_state_file(manifest, None, None).unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(1u64);
    drop(rx);
    let mut inner = state.lock_inner();
    let start_rev = inner.revision;
    let (tx2, _rx2) = tokio::sync::watch::channel(start_rev);
    // Flip bob (2) and carol (3) online without route/policy change across 2 revisions.
    super::state_helpers::handle_node_online_transition(&mut inner, &tx2, 2, false);
    super::state_helpers::handle_node_online_transition(&mut inner, &tx2, 3, false);
    let end_rev = inner.revision;
    assert_eq!(end_rev, start_rev + 2);
    let alice_visible = std::collections::BTreeSet::new();
    assert!(super::state_helpers::can_skip_single_node_rev_inner(
        &inner,
        start_rev,
        end_rev,
        1,
        &alice_visible,
    ));
    let bob_visible: std::collections::BTreeSet<i64> = [3].into_iter().collect();
    assert!(!super::state_helpers::can_skip_single_node_rev_inner(
        &inner,
        start_rev,
        end_rev,
        2,
        &bob_visible,
    ));
    // A global revision inside the window prevents skipping.
    super::state_helpers::bump_revision(&mut inner, &tx2);
    assert!(!super::state_helpers::can_skip_single_node_rev_inner(
        &inner,
        start_rev,
        inner.revision,
        1,
        &alice_visible,
    ));
}

#[test]
fn post_b9dc61e_isolated_ephemeral_churn_and_self_expiry_bk_quota() {
    let to_hex = |seed: u8| -> String {
        ts_keys::NodePrivateKey::from([seed; 32])
            .public_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let k_alice = to_hex(0x41);
    let manifest_json = format!(
        r#"{{
  "domain": "churn.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [
    {{"id": 1, "login_name": "a@example.com"}},
    {{"id": 2, "login_name": "dyn@example.com"}}
  ],
  "nodes": [
    {{"id": 1, "name": "alice", "user": "a@example.com", "ipv4": "100.64.0.1", "node_key": "nodekey:{k_alice}"}}
  ],
  "bootstrap_keys": [
    {{"key_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "user": "dyn@example.com", "ephemeral": true}}
  ],
  "acls": [{{"src": ["a@example.com"], "dst": ["a@example.com:*"]}}]
}}"#
    );
    // Use real SHA-256 of "bk-secret-1" so bootstrap auth succeeds.
    let bk_secret = "bk-secret-1";
    let bk_hash: String = ring::digest::digest(&ring::digest::SHA256, bk_secret.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let manifest_json = manifest_json.replace(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        &bk_hash,
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_json).expect("valid manifest");
    let state = super::state::ControlState::new_with_state_file(manifest, None, None).unwrap();
    let start_rev = state.lock_inner().revision;

    let dyn_mk = ts_keys::MachinePrivateKey::from([0x51; 32]).public_key();
    let dyn_nk = ts_keys::NodePrivateKey::from([0x52; 32]).public_key();
    let req = super::wire::WireRegisterRequest {
        node_key: Some(dyn_nk),
        ephemeral: true,
        auth: Some(super::wire::WireRegisterAuth {
            auth_key: bk_secret.to_owned(),
        }),
        ..Default::default()
    };
    let (resp, created) = state.handle_register(dyn_mk, req);
    assert!(created && resp.machine_authorized);

    let end_rev = state.lock_inner().revision;
    assert_eq!(end_rev, start_rev + 1);
    let alice_visible = std::collections::BTreeSet::new();
    assert!(super::state_helpers::can_skip_single_node_rev_inner(
        &state.lock_inner(),
        start_rev,
        end_rev,
        1,
        &alice_visible,
    ));

    // Auth-key-free self-expiry still charges `register_bk_buckets` via the node's stored digest.
    let bk_digest = super::state_helpers::sha256_auth_secret(bk_secret);
    {
        let mut inner = state.lock_inner();
        inner.register_bk_buckets.clear();
    }
    let exp_req = super::wire::WireRegisterRequest {
        node_key: Some(dyn_nk),
        expiry: Some(chrono::Utc::now() - chrono::TimeDelta::seconds(5)),
        ..Default::default()
    };
    assert!(state.try_acquire_register_quota(dyn_mk, &exp_req));
    assert!(
        state
            .lock_inner()
            .register_bk_buckets
            .contains_key(&bk_digest)
    );
}

#[test]
fn single_use_preauth_key_rejects_distinct_node_via_memory_and_persisted_state() {
    let tmp = TempControlDir::new("single-use-preauth");
    let state_path = tmp.path().join("control-state.json");
    let secret = "kctl-single-use-preauth-secret";
    let manifest_json = format!(
        r#"{{
  "domain": "single.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:edge": ["ops@example.com"]}},
  "bootstrap_keys": [{{
    "key_sha256": "{}",
    "tags": ["tag:edge"],
    "ephemeral": false,
    "reusable": false
  }}],
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        sha256_hex(secret)
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_json).unwrap();
    let state = super::state::ControlState::new_with_state_file(
        manifest.clone(),
        None,
        Some(state_path.clone()),
    )
    .unwrap();
    let node_a = NodeState::generate();
    let req = |node: &NodeState| super::wire::WireRegisterRequest {
        node_key: Some(node.node_keys.public),
        auth: Some(super::wire::WireRegisterAuth {
            auth_key: secret.to_string(),
        }),
        ..Default::default()
    };
    let (resp_a, created_a) = state.handle_register(node_a.machine_keys.public, req(&node_a));
    assert!(created_a && resp_a.machine_authorized, "{resp_a:?}");

    // A distinct node must be rejected by the in-memory consumed digest set.
    let node_b = NodeState::generate();
    let (resp_b, created_b) = state.handle_register(node_b.machine_keys.public, req(&node_b));
    assert!(!resp_b.machine_authorized, "{resp_b:?}");
    assert!(!created_b);

    // The consumed digest is also durable: after restart the key stays single-use.
    let restarted =
        super::state::ControlState::new_with_state_file(manifest, None, Some(state_path)).unwrap();
    let (resp_after_restart, created_after_restart) =
        restarted.handle_register(node_b.machine_keys.public, req(&node_b));
    assert!(
        !resp_after_restart.machine_authorized,
        "{resp_after_restart:?}"
    );
    assert!(!created_after_restart);

    // Expiring the original consumer must not resurrect the single-use key for another node.
    drop(restarted.handle_register(
        node_a.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(node_a.node_keys.public),
            expiry: Some(chrono::Utc::now() - chrono::Duration::minutes(1)),
            ..Default::default()
        },
    ));
    let (resp_expired_other, _) =
        restarted.handle_register(node_b.machine_keys.public, req(&node_b));
    assert!(
        !resp_expired_other.machine_authorized,
        "{resp_expired_other:?}"
    );
    let (resp_expired_self, _) =
        restarted.handle_register(node_a.machine_keys.public, req(&node_a));
    assert!(
        !resp_expired_self.machine_authorized,
        "{resp_expired_self:?}"
    );

    // Without a state file, the in-memory consumed digest must still enforce single-use.
    let manifest_none = TailnetManifest::parse_and_validate(&manifest_json).unwrap();
    let state_none =
        super::state::ControlState::new_with_state_file(manifest_none, None, None).unwrap();
    let node_c = NodeState::generate();
    let (resp_c, created_c) = state_none.handle_register(node_c.machine_keys.public, req(&node_c));
    assert!(created_c && resp_c.machine_authorized, "{resp_c:?}");
    let node_d = NodeState::generate();
    let (resp_d, created_d) = state_none.handle_register(node_d.machine_keys.public, req(&node_d));
    assert!(!resp_d.machine_authorized, "{resp_d:?}");
    assert!(!created_d);
}

#[test]
fn single_use_preauth_is_enforced_for_fast_path_and_static_tofu_without_state_file() {
    let secret = "kctl-single-use-fast-path-secret";
    let sha = sha256_hex(secret);
    let static_a = NodeState::generate();
    let manifest_json = format!(
        r#"{{
  "domain": "fast-preauth.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:edge": ["ops@example.com"]}},
  "nodes": [
    {{"id": 1, "name": "static-a", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:edge"]}}
  ],
  "bootstrap_keys": [{{
    "key_sha256": "{}",
    "tags": ["tag:edge"],
    "ephemeral": false,
    "reusable": false
  }}],
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        static_a.node_keys.public, static_a.machine_keys.public, sha
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_json).unwrap();
    let state = super::state::ControlState::new_with_state_file(manifest, None, None).unwrap();
    let secret_req = |node_key: ts_keys::NodePublicKey| super::wire::WireRegisterRequest {
        node_key: Some(node_key),
        auth: Some(super::wire::WireRegisterAuth {
            auth_key: secret.to_string(),
        }),
        ..Default::default()
    };

    // Consume the single-use key on a dynamic node.
    let dynamic_b = NodeState::generate();
    let (resp_b, created_b) = state.handle_register(
        dynamic_b.machine_keys.public,
        secret_req(dynamic_b.node_keys.public),
    );
    assert!(created_b && resp_b.machine_authorized, "{resp_b:?}");

    // A pinned static node hitting the fast path must not bypass the consumed-key check.
    let (resp_a, created_a) = state.handle_register(
        static_a.machine_keys.public,
        secret_req(static_a.node_keys.public),
    );
    assert!(!resp_a.machine_authorized, "{resp_a:?}");
    assert!(!created_a);

    // Unpinned static TOFU without a state file must also record the consumed digest.
    let tofu_manifest_json = format!(
        r#"{{
  "domain": "tofu-preauth.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:edge": ["ops@example.com"]}},
  "nodes": [
    {{"id": 1, "name": "tofu", "node_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:edge"]}}
  ],
  "bootstrap_keys": [{{
    "key_sha256": "{}",
    "tags": ["tag:edge"],
    "ephemeral": false,
    "reusable": false
  }}],
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        static_a.node_keys.public, sha
    );
    let tofu_manifest = TailnetManifest::parse_and_validate(&tofu_manifest_json).unwrap();
    let tofu_state =
        super::state::ControlState::new_with_state_file(tofu_manifest, None, None).unwrap();
    let (resp_tofu, _) = tofu_state.handle_register(
        static_a.machine_keys.public,
        secret_req(static_a.node_keys.public),
    );
    assert!(resp_tofu.machine_authorized, "{resp_tofu:?}");
    let dynamic_c = NodeState::generate();
    let (resp_c, created_c) = tofu_state.handle_register(
        dynamic_c.machine_keys.public,
        secret_req(dynamic_c.node_keys.public),
    );
    assert!(!resp_c.machine_authorized, "{resp_c:?}");
    assert!(!created_c);
}

#[test]
fn route_approvals_are_remapped_when_reload_reallocates_dynamic_node_id() {
    let tmp = TempControlDir::new("route-approval-remap");
    let state_path = tmp.path().join("state.json");
    let secret = "kctl-route-approval-remap-secret";
    let sha = sha256_hex(secret);
    let static_a = NodeState::generate();
    let static_c = NodeState::generate();
    let dynamic_b = NodeState::generate();
    let key_str = |node: &NodeState| node.node_keys.public.to_string();
    let mk_str = |node: &NodeState| node.machine_keys.public.to_string();
    let manifest_one = format!(
        r#"{{
  "domain": "remap.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:edge": ["ops@example.com"]}},
  "nodes": [
    {{"id": 1, "name": "static-a", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:edge"]}}
  ],
  "bootstrap_keys": [{{"key_sha256": "{}", "tags": ["tag:edge"], "ephemeral": false, "reusable": true}}],
  "route_approvals": {{"2": ["10.20.0.0/16"]}},
  "route_approval_owners": {{"2": "{}"}},
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        key_str(&static_a),
        mk_str(&static_a),
        sha,
        key_str(&dynamic_b)
    );
    let validated_one = TailnetManifest::parse_and_validate(&manifest_one).unwrap();
    let state =
        super::state::ControlState::new_with_state_file(validated_one, None, Some(state_path))
            .unwrap();
    let (reg, _) = state.handle_register(
        dynamic_b.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(dynamic_b.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(reg.machine_authorized, "{reg:?}");
    {
        let mut inner = state.lock_inner();
        let manifest = inner.manifest.clone();
        let (id, rec) = inner
            .nodes
            .iter_mut()
            .find(|(_, rec)| !rec.is_static && rec.node_key == dynamic_b.node_keys.public)
            .expect("dynamic node");
        assert_eq!(*id, 2);
        rec.advertised_routes = vec!["10.20.0.0/16".parse().unwrap()];
        assert!(
            rec.candidate_approved_routes(&manifest)
                .contains(&"10.20.0.0/16".parse().unwrap()),
            "initial route approval must apply to dynamic node 2"
        );
    }

    // Add a static node taking ID 2; the dynamic node is reallocated to ID 3 and its approval
    // must follow the node rather than staying bound to the numeric ID.
    let manifest_two = format!(
        r#"{{
  "domain": "remap.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:edge": ["ops@example.com"]}},
  "nodes": [
    {{"id": 1, "name": "static-a", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:edge"]}},
    {{"id": 2, "name": "static-c", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.9", "tags": ["tag:edge"]}}
  ],
  "bootstrap_keys": [{{"key_sha256": "{}", "tags": ["tag:edge"], "ephemeral": false, "reusable": true}}],
  "route_approvals": {{"2": ["10.20.0.0/16"]}},
  "route_approval_owners": {{"2": "{}"}},
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        key_str(&static_a),
        mk_str(&static_a),
        key_str(&static_c),
        mk_str(&static_c),
        sha,
        key_str(&dynamic_b)
    );
    let validated_two = TailnetManifest::parse_and_validate(&manifest_two).unwrap();
    state
        .reload_manifest(validated_two)
        .expect("reload manifest");
    let mut inner = state.lock_inner();
    let manifest = inner.manifest.clone();
    assert!(!manifest.raw.route_approvals.contains_key(&2));
    assert_eq!(
        manifest
            .raw
            .route_approvals
            .get(&3)
            .unwrap_or_else(|| panic!(
                "approvals={:?} nodes={:?}",
                manifest.raw.route_approvals,
                inner.nodes.keys().collect::<Vec<_>>()
            )),
        &vec!["10.20.0.0/16".parse().unwrap()]
    );
    let (id, rec) = inner
        .nodes
        .iter_mut()
        .find(|(_, rec)| !rec.is_static && rec.node_key == dynamic_b.node_keys.public)
        .expect("dynamic node after reload");
    assert_eq!(*id, 3);
    assert!(
        rec.candidate_approved_routes(&manifest)
            .contains(&"10.20.0.0/16".parse().unwrap()),
        "remapped route approval must apply to reallocated dynamic node 3"
    );
}

#[test]
fn encoded_keep_alive_frame_reuses_static_allocation_for_raw_and_zstd() {
    let raw1 = super::wire::encoded_keep_alive_frame(false);
    let raw2 = super::wire::encoded_keep_alive_frame(false);
    assert_eq!(
        raw1.as_ptr(),
        raw2.as_ptr(),
        "raw KeepAlive frame must share one process-wide OnceLock Bytes allocation"
    );
    let raw_len = u32::from_le_bytes(raw1[..4].try_into().unwrap()) as usize;
    assert_eq!(raw_len, raw1.len() - 4);

    let zstd1 = super::wire::encoded_keep_alive_frame(true);
    let zstd2 = super::wire::encoded_keep_alive_frame(true);
    assert_eq!(
        zstd1.as_ptr(),
        zstd2.as_ptr(),
        "zstd KeepAlive frame must share one process-wide OnceLock Bytes allocation"
    );
    let zstd_len = u32::from_le_bytes(zstd1[..4].try_into().unwrap()) as usize;
    assert_eq!(zstd_len, zstd1.len() - 4);

    let mut dec = ts_control::NetmapFrameDecoder::default();
    let up_raw = dec
        .state_update(&raw1[4..])
        .expect("decode raw KeepAlive frame");
    assert!(up_raw.keep_alive);
    assert!(up_raw.peer_update.is_none());

    let up_zstd = dec
        .state_update(&zstd1[4..])
        .expect("decode zstd KeepAlive frame");
    assert!(up_zstd.keep_alive);
    assert!(up_zstd.peer_update.is_none());
}

#[test]
fn map_stream_emits_compact_peers_changed_delta_and_decodes_cleanly_in_ts_control() {
    let secret = "kctl-incremental-delta-secret";
    let sha = sha256_hex(secret);
    let nodes: Vec<NodeState> = (0..5).map(|_| NodeState::generate()).collect();
    let dyn_node = NodeState::generate();
    let manifest_str = format!(
        r#"{{
  "domain": "delta.example.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "tagOwners": {{"tag:mesh": ["ops@example.com"]}},
  "nodes": [
    {{"id": 1, "name": "node-1", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:mesh"]}},
    {{"id": 2, "name": "node-2", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.2", "tags": ["tag:mesh"]}},
    {{"id": 3, "name": "node-3", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.3", "tags": ["tag:mesh"]}},
    {{"id": 4, "name": "node-4", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.4", "tags": ["tag:mesh"]}},
    {{"id": 5, "name": "node-5", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.5", "tags": ["tag:mesh"]}}
  ],
  "bootstrap_keys": [{{
    "key_sha256": "{sha}",
    "tags": ["tag:mesh"],
    "ephemeral": false,
    "reusable": true
  }}],
  "acls": [{{"src": ["*"], "dst": ["*:*"]}}]
}}"#,
        nodes[0].node_keys.public,
        nodes[0].machine_keys.public,
        nodes[1].node_keys.public,
        nodes[1].machine_keys.public,
        nodes[2].node_keys.public,
        nodes[2].machine_keys.public,
        nodes[3].node_keys.public,
        nodes[3].machine_keys.public,
        nodes[4].node_keys.public,
        nodes[4].machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_str).unwrap();
    let state = super::state::ControlState::new(manifest, None).unwrap();

    let (session, _ping_rx, mut rev_rx) = state
        .open_map_session(
            nodes[0].machine_keys.public,
            &super::wire::WireMapRequest {
                node_key: Some(nodes[0].node_keys.public),
                stream: true,
                ..Default::default()
            },
        )
        .expect("open map session for node-1");

    let mut cursor = super::state::MapStreamCursor::new();
    let mut decoder = ts_control::NetmapFrameDecoder::default();

    // 1. Opening frame: full snapshot carrying Node, Peers (4 peers), DERPMap, DNSConfig, PacketFilter.
    let rev0 = *rev_rx.borrow_and_update();
    let init_resp = state
        .build_map_stream_update(&session, rev0, &mut cursor)
        .expect("recipient authorized")
        .expect("initial snapshot frame");
    assert_eq!(init_resp.peers.as_ref().map(Vec::len), Some(4));
    assert!(init_resp.peers_changed.is_none());
    assert!(init_resp.node.is_some());
    assert!(init_resp.packet_filter.is_some());
    assert!(init_resp.derp_map.is_some());
    assert!(init_resp.dns_config.is_some());

    // 2. Single-peer endpoint update on node-3 -> compact PeersChanged delta without policy fields!
    let ep3: SocketAddr = "203.0.113.33:41641".parse().unwrap();
    state
        .apply_map_update(
            nodes[2].machine_keys.public,
            &super::wire::WireMapRequest {
                node_key: Some(nodes[2].node_keys.public),
                endpoints: vec![ep3],
                ..Default::default()
            },
        )
        .expect("update node-3 endpoints");
    let rev1 = *rev_rx.borrow_and_update();
    assert!(rev1 > rev0);
    let delta1 = state
        .build_map_stream_update(&session, rev1, &mut cursor)
        .expect("recipient authorized")
        .expect("delta frame for node-3 endpoint update");
    assert!(delta1.peers.is_none());
    assert!(delta1.node.is_none(), "recipient node-1 did not change");
    assert!(delta1.packet_filter.is_none());
    assert!(delta1.derp_map.is_none());
    assert!(delta1.dns_config.is_none());
    assert!(delta1.domain.is_none());
    assert!(delta1.user_profiles.is_empty());
    assert!(delta1.health.is_none());
    let changed1 = delta1.peers_changed.as_ref().expect("PeersChanged present");
    assert_eq!(changed1.len(), 1);
    assert_eq!(changed1[0].id, 3);
    assert_eq!(changed1[0].endpoints, vec![ep3]);

    let delta1_json = serde_json::to_string(&delta1).unwrap();
    for omitted_key in [
        "\"Peers\"",
        "\"PacketFilter\"",
        "\"DERPMap\"",
        "\"DNSConfig\"",
        "\"UserProfiles\"",
        "\"Domain\"",
        "\"Health\"",
        "\"Node\"",
    ] {
        assert!(
            !delta1_json.contains(omitted_key),
            "incremental delta JSON must omit {omitted_key}: {delta1_json}"
        );
    }
    let delta1_wire = super::wire::encode_map_frame(&delta1, true).unwrap();
    let decoded1 = decoder
        .state_update(&delta1_wire[4..])
        .expect("ts_control must decode compact zstd PeersChanged delta");
    assert!(!decoded1.keep_alive);
    assert!(decoded1.packetfilter.is_none());
    assert!(decoded1.derp.is_none());
    assert!(decoded1.dns_config.is_none());
    assert!(decoded1.node.is_none());
    match decoded1.peer_update {
        Some(PeerUpdate::Delta { upsert, remove }) => {
            assert!(remove.is_empty());
            assert_eq!(upsert.len(), 1);
            assert_eq!(upsert[0].id, 3);
        }
        other => panic!("expected PeerUpdate::Delta for node 3, got {other:?}"),
    }

    // 3. Coalesced updates on node-4 THEN node-2 -> PeersChanged sorted in ascending Node::id [2, 4].
    state
        .apply_map_update(
            nodes[3].machine_keys.public,
            &super::wire::WireMapRequest {
                node_key: Some(nodes[3].node_keys.public),
                endpoints: vec!["203.0.113.44:41641".parse().unwrap()],
                ..Default::default()
            },
        )
        .unwrap();
    state
        .apply_map_update(
            nodes[1].machine_keys.public,
            &super::wire::WireMapRequest {
                node_key: Some(nodes[1].node_keys.public),
                endpoints: vec!["203.0.113.22:41641".parse().unwrap()],
                ..Default::default()
            },
        )
        .unwrap();
    let rev2 = *rev_rx.borrow_and_update();
    let delta2 = state
        .build_map_stream_update(&session, rev2, &mut cursor)
        .unwrap()
        .expect("coalesced delta frame");
    let ids2: Vec<i64> = delta2
        .peers_changed
        .as_ref()
        .unwrap()
        .iter()
        .map(|n| n.id)
        .collect();
    assert_eq!(
        ids2,
        vec![2, 4],
        "PeersChanged must be sorted in ascending Node::id order"
    );

    // 4. Recipient's own endpoint update -> delta carries `Node: Some(...)` without `Peers` or `PacketFilter`.
    let ep1: SocketAddr = "203.0.113.11:41641".parse().unwrap();
    state
        .apply_map_update(
            nodes[0].machine_keys.public,
            &super::wire::WireMapRequest {
                node_key: Some(nodes[0].node_keys.public),
                endpoints: vec![ep1],
                ..Default::default()
            },
        )
        .unwrap();
    let rev3 = *rev_rx.borrow_and_update();
    let self_delta = state
        .build_map_stream_update(&session, rev3, &mut cursor)
        .unwrap()
        .expect("self-node delta");
    assert!(self_delta.peers.is_none());
    assert!(self_delta.peers_changed.is_none());
    assert!(self_delta.packet_filter.is_none());
    assert_eq!(self_delta.node.as_ref().unwrap().endpoints, vec![ep1]);

    // 5. Dynamic node registration & expiry mutate `PacketFilter` SrcIPs -> `policy_rev` advances
    //    and delivers a refreshed `PacketFilter` (and `PeersRemoved` when expired).
    let (reg_dyn, _) = state.handle_register(
        dyn_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(dyn_node.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(reg_dyn.machine_authorized);
    let rev4 = *rev_rx.borrow_and_update();
    let full_after_join = state
        .build_map_stream_update(&session, rev4, &mut cursor)
        .unwrap()
        .expect("policy refresh after dynamic peer join");
    assert!(
        full_after_join.packet_filter.is_some(),
        "dynamic peer join alters SrcIPs so PacketFilter must be resent"
    );
    assert_eq!(full_after_join.peers.as_ref().map(Vec::len), Some(5));

    // Expire dynamic node -> `PacketFilter` refreshed AND `PeersRemoved` lists dynamic node ID 6.
    let (exp_dyn, _) = state.handle_register(
        dyn_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(dyn_node.node_keys.public),
            expiry: Some(chrono::Utc::now() - chrono::Duration::seconds(10)),
            ..Default::default()
        },
    );
    assert!(exp_dyn.node_key_expired);
    let rev5 = *rev_rx.borrow_and_update();
    let full_after_exp = state
        .build_map_stream_update(&session, rev5, &mut cursor)
        .unwrap()
        .expect("policy refresh after dynamic peer expiry");
    assert!(full_after_exp.packet_filter.is_some());
    assert_eq!(full_after_exp.peers_removed, Some(vec![6]));
}

#[test]
fn parse_serve_args_supports_metrics_listen_token_file_and_rejects_raw_metrics_token_argv() {
    let ok = ControlCommand::try_parse_from([
        "keel-control",
        "serve",
        "--manifest",
        "/tmp/tailnet.hujson",
        "--allow-insecure-http",
        "--listen",
        "127.0.0.1:18443",
        "--metrics-listen",
        "127.0.0.1:19091",
        "--metrics-token-file",
        "/tmp/metrics.token",
    ])
    .expect("parse --metrics-listen and --metrics-token-file");
    match ok {
        ControlCommand::Serve { config, .. } => {
            assert_eq!(
                config.metrics_listen,
                Some("127.0.0.1:19091".parse().unwrap())
            );
            assert_eq!(
                config.metrics_token_file,
                Some(PathBuf::from("/tmp/metrics.token"))
            );
        }
        other => panic!("expected Serve, got {other:?}"),
    }

    let disabled = ControlCommand::try_parse_from([
        "keel-control",
        "serve",
        "--manifest",
        "/tmp/tailnet.hujson",
        "--allow-insecure-http",
        "--metrics-listen=none",
    ])
    .expect("parse --metrics-listen=none");
    match disabled {
        ControlCommand::Serve { config, .. } => {
            assert_eq!(config.metrics_listen, None);
            assert_eq!(config.metrics_token_file, None);
        }
        other => panic!("expected Serve, got {other:?}"),
    }

    // Raw `--metrics-token` CLI flags must be explicitly refused so secrets never leak in argv/ps!
    for bad in [
        vec![
            "keel-control",
            "serve",
            "--manifest",
            "/tmp/tailnet.hujson",
            "--allow-insecure-http",
            "--metrics-token",
            "super-secret-bearer-token-value",
        ],
        vec![
            "keel-control",
            "serve",
            "--manifest",
            "/tmp/tailnet.hujson",
            "--allow-insecure-http",
            "--metrics-token=super-secret-bearer-token-value",
        ],
    ] {
        let err = ControlCommand::try_parse_from(bad)
            .expect_err("raw --metrics-token must be rejected")
            .to_string();
        assert!(
            err.contains("--metrics-token-file") && err.contains("KEEL_CONTROL_METRICS_TOKEN"),
            "error must direct operator to --metrics-token-file or KEEL_CONTROL_METRICS_TOKEN: {err}"
        );
    }
}

#[tokio::test]
async fn non_loopback_metrics_listen_without_bearer_token_fails_closed_at_startup() {
    let dir = TempControlDir::new("metrics-fail-closed");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let node_a = NodeState::generate();
    let hujson = format!(
        r#"{{
            "domain": "metrics-auth.example.net",
            "nodes": [{{
                "id": 1,
                "name": "gw-a",
                "node_key": "{}",
                "machine_key": "{}",
                "ipv4": "100.64.0.1"
            }}],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        node_a.node_keys.public, node_a.machine_keys.public,
    );
    fs::write(&manifest_path, &hujson).unwrap();

    // 1. Non-loopback `0.0.0.0:0` without token MUST fail closed at startup.
    let err_v4 = match spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path: manifest_path.clone(),
        noise_key_path: noise_key_path.clone(),
        state_path: None,
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        metrics_token_file: None,
    }) {
        Ok(h) => {
            let _ = h.shutdown_tx.send(true);
            panic!("non-loopback 0.0.0.0 metrics listener without token must fail closed");
        }
        Err(e) => e,
    };
    assert!(
        err_v4.contains("--metrics-token-file") || err_v4.contains("KEEL_CONTROL_METRICS_TOKEN"),
        "unexpected error: {err_v4}"
    );

    // 2. Short (< 16 bytes) token file MUST fail closed even on loopback `127.0.0.1:0`!
    let short_tok = dir.path().join("short.token");
    crate::sys::write_private_file_atomic(&short_tok, b"too-short\n", false).unwrap();
    let err_short = match spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path: manifest_path.clone(),
        noise_key_path: noise_key_path.clone(),
        state_path: None,
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        metrics_token_file: Some(short_tok),
    }) {
        Ok(h) => {
            let _ = h.shutdown_tx.send(true);
            panic!("short (<16B) metrics token must fail closed");
        }
        Err(e) => e,
    };
    assert!(err_short.contains("16"), "unexpected error: {err_short}");

    // 3. Group/world-readable (`0644`) token file MUST fail closed on Unix!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let loose_tok = dir.path().join("loose.token");
        fs::write(&loose_tok, b"metrics-valid-length-bearer-token-012345\n").unwrap();
        fs::set_permissions(&loose_tok, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            spawn_control_server(ControlConfig {
                listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                listen_v4_fallback: false,
                manifest_path: manifest_path.clone(),
                noise_key_path: noise_key_path.clone(),
                state_path: None,
                tls_cert_and_key: None,
                allow_insecure_http: true,
                authorized_keys_out: None,
                derper_pid_file: None,
                public_url: None,
                metrics_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
                metrics_token_file: Some(loose_tok),
            })
            .is_err(),
            "0644 metrics token file must be refused"
        );
    }

    // 4. Non-loopback `0.0.0.0:0` WITH a `0600` `>= 16`-byte token file succeeds cleanly.
    let good_tok = dir.path().join("good.token");
    crate::sys::write_private_file_atomic(
        &good_tok,
        b"metrics-valid-length-bearer-token-012345\n",
        false,
    )
    .unwrap();
    let ok_handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path,
        noise_key_path,
        state_path: None,
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        metrics_token_file: Some(good_tok),
    })
    .expect("non-loopback metrics listener with valid 0600 token file must start");
    assert!(ok_handle.metrics_bound_addr.is_some());
    let _ = ok_handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), ok_handle.join).await);
}

#[tokio::test]
async fn metrics_listener_serves_prometheus_text_enforces_bearer_token_and_public_listener_keeps_metrics_404()
 {
    let dir = TempControlDir::new("metrics-e2e");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let state_path = dir.path().join("control-state.json");
    let token_path = dir.path().join("metrics.token");
    let bearer_token = "keel-metrics-test-token-9876543210abcdef";
    crate::sys::write_private_file_atomic(&token_path, format!("{bearer_token}\n").as_bytes(), false)
        .unwrap();

    let static_node = NodeState::generate();
    let dyn_node = NodeState::generate();
    let boot_secret = "keel-metrics-bootstrap-secret-0123456789";
    let boot_hash = sha256_hex(boot_secret);

    let hujson = format!(
        r#"{{
            "domain": "obs.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "secret-admin@example.net" }}],
            "tagOwners": {{ "tag:obs": ["secret-admin@example.net"] }},
            "nodes": [{{
                "id": 1,
                "name": "secret-static-gw",
                "node_key": "{}",
                "machine_key": "{}",
                "ipv4": "100.64.0.1",
                "tags": ["tag:obs"]
            }}],
            "bootstrap_keys": [{{
                "name": "obs-enroll",
                "key_sha256": "{boot_hash}",
                "tags": ["tag:obs"],
                "ephemeral": false
            }}],
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [{{
                    "region_id": 999,
                    "region_code": "test",
                    "region_name": "Test DERP",
                    "nodes": [{{
                        "name": "999a",
                        "hostname": "127.0.0.1",
                        "ipv4": "127.0.0.1",
                        "disable_ipv6": true,
                        "derp_port": 18443,
                        "stun_port": 13478
                    }}]
                }}]
            }},
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        static_node.node_keys.public, static_node.machine_keys.public,
    );
    fs::write(&manifest_path, &hujson).unwrap();

    let handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path,
        noise_key_path,
        state_path: Some(state_path),
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        metrics_token_file: Some(token_path),
    })
    .expect("spawn control server with metrics listener");
    let metrics_addr = handle.metrics_bound_addr.expect("metrics bound addr");

    async fn raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(req.as_bytes()).await.expect("write");
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out))
            .await
            .expect("read timeout")
            .expect("read");
        String::from_utf8(out).expect("utf8 response")
    }

    // 1. Public `--listen` port MUST return `404 Not Found` on `/metrics` (even with Bearer token).
    let pub_resp = raw_http(
        handle.bound_addr,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        pub_resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "public TS2021 listener must never expose /metrics: {pub_resp}"
    );

    // 2. `--metrics-listen` without / wrong / duplicate Authorization header -> `401 Unauthorized`.
    for bad_req in [
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string(),
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token-value-0000000\r\nConnection: close\r\n\r\n".to_string(),
        format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_token}\r\nAuthorization: Bearer {bearer_token}\r\nConnection: close\r\n\r\n"
        ),
        "POST /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string(),
    ] {
        let unauth = raw_http(metrics_addr, &bad_req).await;
        assert!(
            unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n")
                && unauth.contains("WWW-Authenticate: Bearer"),
            "expected 401 Unauthorized, got: {unauth}"
        );
    }

    // 3. Authenticated `POST /metrics` -> `405 Method Not Allowed`; non-zero body -> `400`;
    //    unknown path -> `404`; `HEAD /metrics` -> `200 OK` with empty body.
    let post_resp = raw_http(
        metrics_addr,
        &format!(
            "POST /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        post_resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "expected 405 on POST /metrics: {post_resp}"
    );

    let body_resp = raw_http(
        metrics_addr,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_token}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping"
        ),
    )
    .await;
    assert!(
        body_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "expected 400 on GET with request body: {body_resp}"
    );

    // 4. Trigger real control-plane activity:
    //    - 1 bad `/ts2021` Noise handshake (`err`)
    //    - 1 dynamic node onboarding + live `/machine/map` stream (`ok` handshake, `register`, `map_stream`)
    //    - 1 simulated manifest reload counter bump
    let bad_noise = raw_http(
        handle.bound_addr,
        "POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: invalid_base64!!\r\n\r\n",
    )
    .await;
    assert!(bad_noise.starts_with("HTTP/1.1 400 Bad Request\r\n"));

    let cfg_dyn = ts_control::Config {
        server_url: format!("http://{}/", handle.bound_addr).parse().unwrap(),
        hostname: Some("secret-dynamic-host".to_string()),
        allow_http_key_fetch: true,
        ephemeral: false,
        ..ts_control::Config::default()
    };
    let (auth_tx, _) = watch::channel(None);
    let (_client, stream) =
        AsyncControlClient::connect(&cfg_dyn, &dyn_node, Some(boot_secret), auth_tx)
            .await
            .expect("connect dynamic node");
    let mut stream = core::pin::pin!(stream);
    let _first = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("initial netmap")
        .expect("peer update");
    // `AsyncControlClient::poll_connection` dispatches its initial non-streaming `Hostinfo`
    // `MapRequest` (`RpcEndpoint::MapPoll`) concurrently alongside `stream.next()` inside
    // `tokio::select!`; wait for that in-flight `MapPoll` to complete before scraping `/metrics`.
    tokio::time::timeout(Duration::from_secs(5), async {
        while handle.metrics.rpc_count(
            super::metrics::RpcEndpoint::MapPoll,
            super::metrics::RpcResult::Ok,
        ) == 0
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("initial hostinfo map_poll recorded");

    handle
        .metrics
        .record_reload(super::metrics::ReloadTarget::Manifest, true, 1_700_000_123);

    // 5. `HEAD /metrics` returns `200 OK` headers with empty body.
    let head_resp = raw_http(
        metrics_addr,
        &format!(
            "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    let (head_hdrs, head_body) = head_resp.split_once("\r\n\r\n").expect("HTTP head split");
    assert!(head_hdrs.starts_with("HTTP/1.1 200 OK\r\n"), "{head_hdrs}");
    assert!(
        head_hdrs.contains("Content-Length: ") && !head_hdrs.contains("Content-Length: 0\r\n"),
        "HEAD /metrics must report non-zero Content-Length: {head_hdrs}"
    );
    assert!(head_body.is_empty(), "HEAD response must omit body: {head_body}");

    // Authenticated unknown path -> `404 Not Found`; oversized (> 4 KiB) header block -> `431`.
    let unknown_resp = raw_http(
        metrics_addr,
        &format!(
            "GET /health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        unknown_resp.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "metrics listener must serve only /metrics: {unknown_resp}"
    );
    let oversized_resp = raw_http(
        metrics_addr,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
            "A".repeat(4500)
        ),
    )
    .await;
    assert!(
        oversized_resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "oversized header block on metrics listener must return 431: {oversized_resp}"
    );

    // 6. `GET /metrics` returns valid Prometheus `0.0.4` exposition with zero sensitive labels!
    let get_resp = raw_http(
        metrics_addr,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    let (hdrs, body) = get_resp.split_once("\r\n\r\n").expect("HTTP split");
    assert!(hdrs.starts_with("HTTP/1.1 200 OK\r\n"), "{hdrs}");
    assert!(
        hdrs.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"),
        "{hdrs}"
    );
    assert!(hdrs.contains("Cache-Control: no-store\r\n"), "{hdrs}");

    fn metric_u64(body: &str, prefix: &str) -> u64 {
        let line = body
            .lines()
            .find(|l| {
                l.strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with(' '))
            })
            .unwrap_or_else(|| panic!("missing metric `{prefix}` in:\n{body}"));
        line[prefix.len() + 1..]
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("bad u64 in `{line}`: {e}"))
    }

    for expected_line in [
        &format!(
            "keel_control_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        ),
        "keel_control_state_persistence_healthy 1",
        "keel_control_authorized_keys_sync_healthy 1",
        "keel_control_tls_enabled 0",
        "keel_control_nodes{kind=\"static\"} 1",
        "keel_control_nodes{kind=\"dynamic\"} 1",
        "keel_control_nodes{kind=\"ephemeral\"} 0",
        "keel_control_nodes_expired 0",
        "keel_control_nodes_online 1",
        "keel_control_map_streams_active 1",
        "keel_control_sessions_active{stage=\"authed_dynamic\"} 1",
        "keel_control_noise_handshakes_total{result=\"err\"} 1",
        "keel_control_rpc_requests_total{endpoint=\"map_poll\",result=\"ok\"} 1",
        "keel_control_rpc_requests_total{endpoint=\"map_stream\",result=\"ok\"} 1",
        "keel_control_reloads_total{target=\"manifest\",result=\"ok\"} 1",
        "keel_control_last_reload_success_timestamp_seconds{target=\"manifest\"} 1700000123",
    ] {
        assert!(
            body.lines().any(|l| l == expected_line),
            "missing expected metric line `{expected_line}` in:\n{body}"
        );
    }
    assert!(metric_u64(body, "keel_control_noise_handshakes_total{result=\"ok\"}") >= 1);
    assert!(metric_u64(body, "keel_control_rpc_requests_total{endpoint=\"key\",result=\"ok\"}") >= 1);
    assert!(
        metric_u64(
            body,
            "keel_control_rpc_requests_total{endpoint=\"register\",result=\"ok\"}"
        ) >= 1
    );

    // Verify ZERO sensitive or high-cardinality strings appear anywhere in `/metrics`.
    for forbidden in [
        "secret-static-gw",
        "secret-dynamic-host",
        "secret-admin@example.net",
        "obs.example.net",
        "100.64.",
        "nodekey:",
        "mkey:",
        bearer_token,
        boot_secret,
    ] {
        assert!(
            !body.contains(forbidden),
            "sensitive/high-cardinality value `{forbidden}` leaked into /metrics:\n{body}"
        );
    }

    // 7. Verify TLS leaf `notAfter` + remaining seconds rendering through a real Ed25519
    //    `ReloadableCertResolver` loaded from PEM files (`0600` private key).
    {
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair as _},
        };
        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 128 {
                out.push(len as u8);
            } else if len <= 0xff {
                out.push(0x81);
                out.push(len as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            out.extend_from_slice(content);
            out
        }
        fn pem_encode(label: &str, der: &[u8]) -> String {
            const ALPH: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
            for c in der.chunks(3) {
                let b0 = c[0];
                let b1 = *c.get(1).unwrap_or(&0);
                let b2 = *c.get(2).unwrap_or(&0);
                b64.push(ALPH[usize::from(b0 >> 2)] as char);
                b64.push(ALPH[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
                if c.len() > 1 {
                    b64.push(ALPH[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
                } else {
                    b64.push('=');
                }
                if c.len() > 2 {
                    b64.push(ALPH[usize::from(b2 & 0x3f)] as char);
                } else {
                    b64.push('=');
                }
            }
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            out.push_str(&format!("-----END {label}-----\n"));
            out
        }

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let ed25519_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70])); // OID 1.3.101.112
        let cn_rdn = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x55, 0x04, 0x03]),
                        der_tlv(0x0c, b"control.example.net"),
                    ]
                    .concat(),
                ),
            ),
        );
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x18, b"20550102030405Z"),
            ]
            .concat(),
        );
        let mut pub_bitstring = vec![0x00];
        pub_bitstring.extend_from_slice(kp.public_key().as_ref());
        let spki = der_tlv(
            0x30,
            &[ed25519_alg.clone(), der_tlv(0x03, &pub_bitstring)].concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
                der_tlv(0x02, &[0x01]),
                ed25519_alg.clone(),
                cn_rdn.clone(),
                validity,
                cn_rdn,
                spki,
            ]
            .concat(),
        );
        let sig = kp.sign(&tbs);
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = der_tlv(
            0x30,
            &[tbs, ed25519_alg, der_tlv(0x03, &sig_bits)].concat(),
        );

        let cert_path = dir.path().join("control.crt");
        let key_path = dir.path().join("control.key");
        fs::write(&cert_path, pem_encode("CERTIFICATE", &cert_der)).unwrap();
        crate::sys::write_private_file_atomic(
            &key_path,
            pem_encode("PRIVATE KEY", pkcs8.as_ref()).as_bytes(),
            false,
        )
        .unwrap();
        let resolver = super::tls::ReloadableCertResolver::load(cert_path, key_path)
            .expect("load Ed25519 certificate resolver");
        assert_eq!(resolver.leaf_not_after_unix(), Some(2_682_471_845));

        let tls_prom = super::metrics::render_prometheus_metrics(
            &handle.state,
            &super::admission::ConnectionPools::new(),
            Some(&resolver),
            &handle.metrics,
            2_682_470_845,
        );
        assert!(tls_prom.lines().any(|l| l == "keel_control_tls_enabled 1"));
        assert!(
            tls_prom
                .lines()
                .any(|l| l == "keel_control_tls_cert_not_after_timestamp_seconds 2682471845")
        );
        assert!(
            tls_prom
                .lines()
                .any(|l| l == "keel_control_tls_cert_remaining_seconds 1000")
        );
    }

    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), handle.join).await);
}

#[tokio::test]
async fn metrics_round2_regressions_raw_handshake_timeout_register_persist_error_idle_eviction_tls_and_init_scripts()
 {
    // 1. OpenRC & FreeBSD service scripts must support dedicated `keel_control_metrics_listen`
    //    and `keel_control_metrics_token_file` variables AND validate IPv6 `[::1]:9091` / `[::]:9091`
    //    addresses cleanly without `extra_args` globbing!
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let openrc_path = repo_root.join("scripts/init/keel-control.openrc");
    let freebsd_path = repo_root.join("packaging/freebsd/keel_control");
    for script in [&openrc_path, &freebsd_path] {
        let status = std::process::Command::new("/bin/sh")
            .arg("-n")
            .arg(script)
            .status()
            .expect("sh -n");
        assert!(status.success(), "sh -n failed on {}", script.display());
        let text = fs::read_to_string(script).expect("read init script");
        assert!(
            text.contains("keel_control_metrics_listen")
                && text.contains("keel_control_metrics_token_file"),
            "{} must support dedicated keel_control_metrics_listen and keel_control_metrics_token_file",
            script.display()
        );
    }
    // Actively exercise `keel_control_valid_listen` on bracketed IPv6 metrics addresses (`[::1]:9091`, `[::]:9091`).
    let sh_check = std::process::Command::new("/bin/sh")
        .arg("-ec")
        .arg(
            r#"
            eval "$(awk '/^keel_control_valid_listen\(\)/,/^}/' "$1")"
            keel_control_valid_listen "[::1]:9091"
            keel_control_valid_listen "[::]:9091"
            keel_control_valid_listen "127.0.0.1:9091"
            ! keel_control_valid_listen ";rm -rf /"
            "#,
        )
        .arg("sh")
        .arg(&openrc_path)
        .status()
        .expect("run keel_control_valid_listen check");
    assert!(sh_check.success(), "keel_control_valid_listen must accept IPv6 bracketed addresses");

    // 2. Empty / `none` / `off` on `--metrics-token-file` must fail closed in CLI parsing so an
    //    unset shell variable (`--metrics-token-file "$UNSET"`) never silently disables Bearer auth.
    for bad_tok_arg in ["", "none", "off"] {
        assert!(
            ControlCommand::try_parse_from([
                "keel-control",
                "serve",
                "--manifest",
                "/tmp/tailnet.hujson",
                "--allow-insecure-http",
                "--metrics-listen",
                "127.0.0.1:19091",
                "--metrics-token-file",
                bad_tok_arg,
            ])
            .is_err(),
            "--metrics-token-file='{bad_tok_arg}' must fail closed"
        );
    }

    // 3. Spin up an unauthenticated loopback `--metrics-listen 127.0.0.1:0` instance to test:
    //    (a) 16 idle slowloris connections cannot starve a 17th legitimate `/metrics` scrape,
    //    (b) cancelled/timed-out raw post-`101` `/ts2021` handshake increments `noise_handshakes_total{result="err"}`,
    //    (c) `/machine/register` persistence failure increments `rpc_requests_total{endpoint="register",result="error"}`,
    //    (d) static `authed_static` session counter increments and decrements on disconnect, and
    //        `ephemeral` + `expired` node gauges reflect non-zero counts accurately.
    let dir = TempControlDir::new("metrics-r2");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let state_path = dir.path().join("control-state.json");
    let static_node = NodeState::generate();
    let eph_node = NodeState::generate();
    let dyn_exp_node = NodeState::generate();
    let dyn_fail_node = NodeState::generate();
    let boot_secret = "keel-r2-metrics-bootstrap-secret-0123456789";
    let boot_hash = sha256_hex(boot_secret);

    let hujson = format!(
        r#"{{
            "domain": "r2.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:r2": ["admin@example.net"] }},
            "nodes": [{{
                "id": 1,
                "name": "static-r2",
                "node_key": "{}",
                "machine_key": "{}",
                "ipv4": "100.64.0.1",
                "tags": ["tag:r2"]
            }}],
            "bootstrap_keys": [{{
                "name": "r2-reusable",
                "key_sha256": "{boot_hash}",
                "tags": ["tag:r2"],
                "reusable": true,
                "ephemeral": false
            }}],
            "derp_map": {{
                "omit_default_regions": true,
                "regions": [{{
                    "region_id": 999,
                    "region_code": "test",
                    "region_name": "Test DERP",
                    "nodes": [{{
                        "name": "999a",
                        "hostname": "127.0.0.1",
                        "ipv4": "127.0.0.1",
                        "disable_ipv6": true,
                        "derp_port": 18443,
                        "stun_port": 13478
                    }}]
                }}]
            }},
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        static_node.node_keys.public, static_node.machine_keys.public,
    );
    fs::write(&manifest_path, &hujson).unwrap();

    // Non-loopback `[::]:0` without token must also fail closed, and sharing `--listen`'s bound
    // port on `--metrics-listen` must fail closed.
    assert!(
        spawn_control_server(ControlConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            listen_v4_fallback: false,
            manifest_path: manifest_path.clone(),
            noise_key_path: noise_key_path.clone(),
            state_path: None,
            tls_cert_and_key: None,
            allow_insecure_http: true,
            authorized_keys_out: None,
            derper_pid_file: None,
            public_url: None,
            metrics_listen: Some(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                0
            )),
            metrics_token_file: None,
        })
        .is_err(),
        "non-loopback [::]:0 without token must fail closed"
    );

    let handle = spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        listen_v4_fallback: false,
        manifest_path: manifest_path.clone(),
        noise_key_path: noise_key_path.clone(),
        state_path: Some(state_path.clone()),
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        metrics_token_file: None,
    })
    .expect("spawn unauthenticated loopback metrics listener");
    let metrics_addr = handle.metrics_bound_addr.expect("metrics_bound_addr");

    // Attempting to bind a control server whose `--metrics-listen` conflicts with `--listen` must
    // fail closed (including canonicalized IPv4-mapped IPv6 `[::ffff:127.0.0.1]` vs `127.0.0.1`)!
    let conflict_err = match spawn_control_server(ControlConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19999),
        listen_v4_fallback: false,
        manifest_path: manifest_path.clone(),
        noise_key_path: noise_key_path.clone(),
        state_path: None,
        tls_cert_and_key: None,
        allow_insecure_http: true,
        authorized_keys_out: None,
        derper_pid_file: None,
        public_url: None,
        metrics_listen: Some(SocketAddr::new(
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            19999,
        )),
        metrics_token_file: None,
    }) {
        Ok(_) => panic!("conflicting IPv4 vs IPv4-mapped IPv6 port must fail closed"),
        Err(e) => e,
    };
    assert!(
        conflict_err.contains("conflicting with public control --listen"),
        "expected address conflict error, got: {conflict_err}"
    );

    async fn scrape(addr: SocketAddr) -> String {
        let mut s = TcpStream::connect(addr).await.expect("connect scrape");
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write scrape");
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out))
            .await
            .expect("scrape read timeout")
            .expect("scrape read");
        String::from_utf8(out).unwrap()
    }

    // (a) Open 16 idle TCP connections to `metrics_addr` without sending bytes; a 17th legitimate
    //     scrape must evict a duplicate/stalled slot immediately and return `200 OK`! Also verify
    //     non-loopback per-IP `4/IP` cap + `250ms` distributed-IP grace eviction directly.
    {
        use super::admission::{EvictingStagePool, HandshakeRateLimiter};
        use std::sync::Arc;
        let m_pool = Arc::new(EvictingStagePool::with_grace(
            super::metrics::MAX_CONCURRENT_METRICS_CONNS,
            24,
            Duration::from_millis(250),
            "test-metrics",
        ));
        let m_ip = Arc::new(HandshakeRateLimiter::with_token_bucket(4, 32, 8, "test-metrics-ip"));
        let attacker_ip: IpAddr = "198.51.100.7".parse().unwrap();
        let mut attacker_slots = Vec::new();
        for _ in 0..16 {
            if let Some((g, _)) = m_pool.try_acquire(attacker_ip, &m_ip) {
                attacker_slots.push(g);
            }
        }
        assert_eq!(
            attacker_slots.len(),
            4,
            "single remote IP must be capped at 4 metrics slots"
        );
        let prom_ip: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(
            m_pool.try_acquire(prom_ip, &m_ip).is_some(),
            "remote Prometheus scraper must immediately acquire a slot when single IP floods"
        );
        drop(attacker_slots);
    }
    let mut idles = Vec::with_capacity(super::metrics::MAX_CONCURRENT_METRICS_CONNS);
    for _ in 0..super::metrics::MAX_CONCURRENT_METRICS_CONNS {
        idles.push(TcpStream::connect(metrics_addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let survived_scrape = scrape(metrics_addr).await;
    assert!(
        survived_scrape.starts_with("HTTP/1.1 200 OK\r\n"),
        "16 idle connections must not starve legitimate /metrics scrape: {survived_scrape}"
    );
    drop(idles);

    // (b) Connect `static_node` (`authed_static = 1`), an `ephemeral` node (`ephemeral = 1`), and
    //     register + self-expire `dyn_exp_node` (`nodes_expired = 1`).
    let url: url::Url = format!("http://{}/", handle.bound_addr).parse().unwrap();
    let (st_tx, _) = watch::channel(None);
    let (st_client, st_stream) = AsyncControlClient::connect(
        &ts_control::Config {
            server_url: url.clone(),
            hostname: Some("static-r2".to_string()),
            allow_http_key_fetch: true,
            ..Default::default()
        },
        &static_node,
        None,
        st_tx,
    )
    .await
    .expect("connect static_node");
    let mut st_pinned = Box::pin(st_stream);
    drop(
        tokio::time::timeout(Duration::from_secs(3), st_pinned.next())
            .await
            .unwrap(),
    );

    handle.state.handle_register(
        eph_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(eph_node.node_keys.public),
            ephemeral: true,
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: boot_secret.to_string(),
            }),
            ..Default::default()
        },
    );
    handle.state.handle_register(
        dyn_exp_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(dyn_exp_node.node_keys.public),
            auth: Some(super::wire::WireRegisterAuth {
                auth_key: boot_secret.to_string(),
            }),
            ..Default::default()
        },
    );
    handle.state.handle_register(
        dyn_exp_node.machine_keys.public,
        super::wire::WireRegisterRequest {
            node_key: Some(dyn_exp_node.node_keys.public),
            expiry: Some(chrono::Utc::now() - chrono::Duration::seconds(5)),
            ..Default::default()
        },
    );

    let active_body = scrape(metrics_addr).await;
    assert!(
        active_body
            .lines()
            .any(|l| l == "keel_control_sessions_active{stage=\"authed_static\"} 1")
    );
    assert!(
        active_body
            .lines()
            .any(|l| l == "keel_control_nodes{kind=\"ephemeral\"} 1")
    );
    assert!(
        active_body
            .lines()
            .any(|l| l == "keel_control_nodes_expired 1")
    );

    drop(st_pinned);
    drop(st_client);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after_disc = scrape(metrics_addr).await;
    assert!(
        after_disc
            .lines()
            .any(|l| l == "keel_control_sessions_active{stage=\"authed_static\"} 0"),
        "disconnecting static session must decrement authed_static back to 0:\n{after_disc}"
    );

    // (c) Break `state_path` (replace file with non-empty directory) and attempt durable register
    //     over Noise HTTP/2: must increment `rpc_requests_total{endpoint="register",result="error"}`!
    fs::remove_file(&state_path).unwrap();
    fs::create_dir_all(state_path.join("blocker")).unwrap();
    let (fail_tx, _) = watch::channel(None);
    assert!(
        AsyncControlClient::connect(
            &ts_control::Config {
                server_url: url,
                hostname: Some("fail-persist".to_string()),
                allow_http_key_fetch: true,
                ephemeral: false,
                ..Default::default()
            },
            &dyn_fail_node,
            Some(boot_secret),
            fail_tx,
        )
        .await
        .is_err()
    );

    // (d) Raw post-`101` `/ts2021` upgrade stalled until `PREAUTH_TIMEOUT` (5s) must increment
    //     `keel_control_noise_handshakes_total{result="err"}`!
    {
        let mut raw_up = TcpStream::connect(handle.bound_addr).await.unwrap();
        raw_up
            .write_all(
                b"POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf101 = [0u8; 256];
        let n = raw_up.read(&mut buf101).await.unwrap();
        assert!(
            std::str::from_utf8(&buf101[..n])
                .unwrap()
                .contains("101 Switching Protocols")
        );
        let mut eof = [0u8; 16];
        let closed_n = tokio::time::timeout(Duration::from_secs(6), raw_up.read(&mut eof))
            .await
            .expect("server PREAUTH_TIMEOUT must close stalled raw upgrade")
            .unwrap_or(0);
        assert_eq!(closed_n, 0);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let final_scrape = scrape(metrics_addr).await;
    assert!(
        final_scrape
            .lines()
            .any(|l| l == "keel_control_rpc_requests_total{endpoint=\"register\",result=\"error\"} 1"),
        "register persistence failure must record result=\"error\":\n{final_scrape}"
    );
    assert!(
        final_scrape
            .lines()
            .any(|l| l == "keel_control_noise_handshakes_total{result=\"err\"} 1"),
        "stalled post-101 raw /ts2021 timeout must record noise_handshakes_total{{result=\"err\"}}:\n{final_scrape}"
    );

    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), handle.join).await);

    // 4. Non-loopback `--metrics-listen 0.0.0.0:0` when TLS (`--cert-path` / `--key-path`) is
    //    configured MUST terminate TLS (HTTPS) on `--metrics-listen` so Bearer tokens never travel
    //    in cleartext, rejecting unencrypted plaintext HTTP requests!
    {
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair as _},
        };
        use tokio_rustls::{
            TlsConnector,
            rustls::{
                ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
                client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
                pki_types::{CertificateDer, ServerName, UnixTime},
            },
        };

        #[derive(Debug)]
        struct PinnedDerVerifier(Vec<u8>);
        impl ServerCertVerifier for PinnedDerVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, RustlsError> {
                if end_entity.as_ref() == self.0.as_slice() {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(RustlsError::General("cert mismatch".to_string()))
                }
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, RustlsError> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, RustlsError> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::ED25519]
            }
        }

        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 128 {
                out.push(len as u8);
            } else if len <= 0xff {
                out.push(0x81);
                out.push(len as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            out.extend_from_slice(content);
            out
        }
        fn pem_encode(label: &str, der: &[u8]) -> String {
            const ALPH: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
            for c in der.chunks(3) {
                let b0 = c[0];
                let b1 = *c.get(1).unwrap_or(&0);
                let b2 = *c.get(2).unwrap_or(&0);
                b64.push(ALPH[usize::from(b0 >> 2)] as char);
                b64.push(ALPH[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
                b64.push(if c.len() > 1 {
                    ALPH[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char
                } else {
                    '='
                });
                b64.push(if c.len() > 2 {
                    ALPH[usize::from(b2 & 0x3f)] as char
                } else {
                    '='
                });
            }
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            out.push_str(&format!("-----END {label}-----\n"));
            out
        }

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let ed25519_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
        let cn_rdn = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x55, 0x04, 0x03]),
                        der_tlv(0x0c, b"metrics-tls.example.net"),
                    ]
                    .concat(),
                ),
            ),
        );
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x18, b"20500101000000Z"),
            ]
            .concat(),
        );
        let mut pub_bits = vec![0x00];
        pub_bits.extend_from_slice(kp.public_key().as_ref());
        let spki = der_tlv(0x30, &[ed25519_alg.clone(), der_tlv(0x03, &pub_bits)].concat());
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
                der_tlv(0x02, &[0x01]),
                ed25519_alg.clone(),
                cn_rdn.clone(),
                validity,
                cn_rdn,
                spki,
            ]
            .concat(),
        );
        let sig = kp.sign(&tbs);
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = der_tlv(0x30, &[tbs, ed25519_alg, der_tlv(0x03, &sig_bits)].concat());

        let tls_dir = TempControlDir::new("metrics-nonloop-tls");
        let cert_path = tls_dir.path().join("server.crt");
        let key_path = tls_dir.path().join("server.key");
        let tok_path = tls_dir.path().join("metrics.token");
        let tls_tok = "tls-nonloopback-metrics-token-0123456789";
        fs::write(&cert_path, pem_encode("CERTIFICATE", &cert_der)).unwrap();
        crate::sys::write_private_file_atomic(
            &key_path,
            pem_encode("PRIVATE KEY", pkcs8.as_ref()).as_bytes(),
            false,
        )
        .unwrap();
        crate::sys::write_private_file_atomic(&tok_path, format!("{tls_tok}\n").as_bytes(), false)
            .unwrap();

        let tls_handle = spawn_control_server(ControlConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            listen_v4_fallback: false,
            manifest_path: manifest_path.clone(),
            noise_key_path: tls_dir.path().join("noise.key"),
            state_path: None,
            tls_cert_and_key: Some((cert_path, key_path)),
            allow_insecure_http: false,
            authorized_keys_out: None,
            derper_pid_file: None,
            public_url: None,
            metrics_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
            metrics_token_file: Some(tok_path),
        })
        .expect("spawn TLS control server with non-loopback metrics");
        let tls_metrics_port = tls_handle.metrics_bound_addr.unwrap().port();
        let tls_metrics_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tls_metrics_port);

        // Plaintext HTTP against the non-loopback TLS metrics port must NOT return HTTP 200 OK!
        {
            let mut plain = TcpStream::connect(tls_metrics_target).await.unwrap();
            drop(
                plain
                    .write_all(
                        format!(
                            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tls_tok}\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await,
            );
            let mut plain_out = Vec::new();
            drop(plain.read_to_end(&mut plain_out).await);
            assert!(
                !String::from_utf8_lossy(&plain_out).contains("200 OK"),
                "plaintext HTTP must fail on TLS-wrapped non-loopback --metrics-listen"
            );
        }

        // HTTPS via `TlsConnector` with valid Bearer token returns `200 OK` and `keel_control_tls_enabled 1`!
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(PinnedDerVerifier(cert_der)))
            .with_no_client_auth();
        let connector = TlsConnector::from(std::sync::Arc::new(client_cfg));
        let tcp = TcpStream::connect(tls_metrics_target).await.unwrap();
        let mut tls_s = connector
            .connect(
                ServerName::try_from("metrics-tls.example.net").unwrap(),
                tcp,
            )
            .await
            .expect("TLS handshake on non-loopback metrics listener");
        tls_s
            .write_all(
                format!(
                    "GET /metrics HTTP/1.1\r\nHost: metrics-tls.example.net\r\nAuthorization: Bearer {tls_tok}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut https_out = Vec::new();
        tls_s.read_to_end(&mut https_out).await.unwrap();
        let https_text = String::from_utf8(https_out).unwrap();
        assert!(https_text.starts_with("HTTP/1.1 200 OK\r\n"), "{https_text}");
        assert!(
            https_text.lines().any(|l| l == "keel_control_tls_enabled 1"),
            "{https_text}"
        );
        assert!(
            https_text
                .lines()
                .any(|l| l == "keel_control_tls_cert_not_after_timestamp_seconds 2524608000"),
            "{https_text}"
        );

        let _ = tls_handle.shutdown_tx.send(true);
        drop(tokio::time::timeout(Duration::from_secs(5), tls_handle.join).await);
    }
}

#[test]
fn udp_header_mask_capability_propagates_to_wire_node_cap_map() {
    let node_v0913 = NodeState::generate();
    let node_v0912 = NodeState::generate();
    let hujson = format!(
        r#"{{
            "domain": "maskcap.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "ops@example.net" }}],
            "nodes": [
                {{ "id": 1, "name": "new-node", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1" }},
                {{ "id": 2, "name": "old-node", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.2" }}
            ],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        node_v0913.node_keys.public,
        node_v0913.machine_keys.public,
        node_v0912.node_keys.public,
        node_v0912.machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).expect("valid manifest");
    let state = super::state::ControlState::new(manifest, None).expect("state");

    // Node 1 advertises `UdpHeaderMask: true` (v0.9.13); Node 2 omits it (v0.9.12).
    state
        .apply_map_update(
            node_v0913.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(node_v0913.node_keys.public),
                hostinfo: Some(super::wire::WireHostInfo {
                    udp_header_mask: true,
                    udp_header_mask_v2: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("v0.9.13 map update");
    state
        .apply_map_update(
            node_v0912.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(node_v0912.node_keys.public),
                hostinfo: Some(super::wire::WireHostInfo::default()),
                ..Default::default()
            },
        )
        .expect("v0.9.12 map update");

    let mut seen = std::collections::BTreeSet::new();
    let resp = state.build_map_response_for(1, &mut seen).expect("map resp");
    let self_node = resp.node.expect("self node");
    assert!(
        self_node
            .cap_map
            .contains_key(ts_capability::node::CAP_UDP_HEADER_MASK),
        "v0.9.13 self node must receive keelscale.io/cap/udp-header-mask in CapMap"
    );
    assert!(
        self_node
            .cap_map
            .contains_key(ts_capability::node::CAP_UDP_HEADER_MASK_V2),
        "v0.9.14 self node must receive keelscale.io/cap/udp-header-mask-v2 in CapMap"
    );
    let peers = resp.peers.expect("peers");
    let old_peer = peers.iter().find(|p| p.id == 2).expect("old peer");
    assert!(
        !old_peer
            .cap_map
            .contains_key(ts_capability::node::CAP_UDP_HEADER_MASK),
        "v0.9.12 peer must NOT receive keelscale.io/cap/udp-header-mask in CapMap"
    );
    assert!(
        !old_peer
            .cap_map
            .contains_key(ts_capability::node::CAP_UDP_HEADER_MASK_V2),
        "v0.9.12 peer must NOT receive keelscale.io/cap/udp-header-mask-v2 in CapMap"
    );
}

#[test]
fn udp_fec_capability_propagates_to_wire_node_cap_map() {
    // Wire compatibility: v0.9.12 JSON without UdpFec deserializes cleanly, and default omits UdpFec.
    let v0912_hi: super::wire::WireHostInfo =
        serde_json::from_str(r#"{"Hostname":"legacy-node"}"#).expect("v0.9.12 HostInfo JSON");
    assert!(!v0912_hi.udp_fec);
    let default_json =
        serde_json::to_string(&super::wire::WireHostInfo::default()).expect("serialize default");
    assert!(
        !default_json.contains("UdpFec"),
        "default WireHostInfo must omit UdpFec for v0.9.12 wire parity: {default_json}"
    );

    let node_v0913 = NodeState::generate();
    let node_v0912 = NodeState::generate();
    let hujson = format!(
        r#"{{
            "domain": "feccap.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "ops@example.net" }}],
            "nodes": [
                {{ "id": 1, "name": "new-node", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.1" }},
                {{ "id": 2, "name": "old-node", "node_key": "{}", "machine_key": "{}", "ipv4": "100.64.0.2" }}
            ],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        node_v0913.node_keys.public,
        node_v0913.machine_keys.public,
        node_v0912.node_keys.public,
        node_v0912.machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).expect("valid manifest");
    let state = super::state::ControlState::new(manifest, None).expect("state");

    // Node 1 advertises `UdpFec: true` (v0.9.13); Node 2 omits it (v0.9.12).
    state
        .apply_map_update(
            node_v0913.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(node_v0913.node_keys.public),
                hostinfo: Some(super::wire::WireHostInfo {
                    udp_fec: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("v0.9.13 map update");
    state
        .apply_map_update(
            node_v0912.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(node_v0912.node_keys.public),
                hostinfo: Some(super::wire::WireHostInfo::default()),
                ..Default::default()
            },
        )
        .expect("v0.9.12 map update");

    let mut seen = std::collections::BTreeSet::new();
    let resp = state.build_map_response_for(1, &mut seen).expect("map resp");
    let self_node = resp.node.expect("self node");
    assert!(
        self_node
            .cap_map
            .contains_key(ts_capability::node::CAP_UDP_FEC),
        "v0.9.13 self node must receive keelscale.io/cap/udp-fec in CapMap"
    );
    let peers = resp.peers.expect("peers");
    let old_peer = peers.iter().find(|p| p.id == 2).expect("old peer");
    assert!(
        !old_peer
            .cap_map
            .contains_key(ts_capability::node::CAP_UDP_FEC),
        "v0.9.12 peer must NOT receive keelscale.io/cap/udp-fec in CapMap"
    );
}

#[test]
fn peer_wire_cache_isolates_is_self_fields_and_invalidates_on_ha_failover() {
    use std::{collections::BTreeSet, sync::Arc, time::Duration};

    let r1 = NodeState::generate();
    let r2 = NodeState::generate();
    let peer3 = NodeState::generate();
    let hujson = format!(
        r#"{{
            "domain": "ha-cache.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "ops@example.net" }}],
            "tagOwners": {{ "tag:router": ["ops@example.net"] }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "router-1",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "tags": ["tag:router"],
                    "approved_routes": ["10.99.0.0/24"]
                }},
                {{
                    "id": 2,
                    "name": "router-2",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.2",
                    "tags": ["tag:router"],
                    "approved_routes": ["10.99.0.0/24"]
                }},
                {{
                    "id": 3,
                    "name": "client-3",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.3"
                }}
            ],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        r1.node_keys.public,
        r1.machine_keys.public,
        r2.node_keys.public,
        r2.machine_keys.public,
        peer3.node_keys.public,
        peer3.machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).expect("valid manifest");
    let state = super::state::ControlState::new(manifest, None).expect("state");

    // Both HA routers advertise approved 10.99.0.0/24, while router-1 ALSO sends private
    // `request_tags` and unapproved `10.250.0.0/24` in `Hostinfo.RoutableIPs`.
    let approved_pfx: ipnet::IpNet = "10.99.0.0/24".parse().unwrap();
    let unapproved_pfx: ipnet::IpNet = "10.250.0.0/24".parse().unwrap();
    state
        .apply_map_update(
            r1.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(r1.node_keys.public),
                hostinfo: Some(super::wire::WireHostInfo {
                    request_tags: vec!["tag:secret-req".to_string()],
                    routable_ips: vec![approved_pfx, unapproved_pfx],
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("r1 update");
    state
        .apply_map_update(
            r2.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(r2.node_keys.public),
                hostinfo: Some(super::wire::WireHostInfo {
                    routable_ips: vec![approved_pfx],
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("r2 update");

    // Bring both routers online so router-1 is elected primary for 10.99.0.0/24.
    let (_s1, _p1, _rv1) = state
        .open_map_session(
            r1.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(r1.node_keys.public),
                stream: true,
                ..Default::default()
            },
        )
        .expect("r1 stream");
    let (_s2, _p2, _rv2) = state
        .open_map_session(
            r2.machine_keys.public,
            &super::wire::WireMapRequest {
                version: 125,
                node_key: Some(r2.node_keys.public),
                stream: true,
                ..Default::default()
            },
        )
        .expect("r2 stream");

    // Populate peer wire cache via client-3 (`is_self == false`) twice and verify Arc reuse.
    let mut seen3_a = BTreeSet::new();
    let resp3_a = state
        .build_map_response_for(3, &mut seen3_a)
        .expect("resp3_a");
    let mut seen3_b = BTreeSet::new();
    let resp3_b = state
        .build_map_response_for(3, &mut seen3_b)
        .expect("resp3_b");
    let r1_peer_a = resp3_a
        .peers
        .as_ref()
        .unwrap()
        .iter()
        .find(|p| p.id == 1)
        .unwrap();
    let r1_peer_b = resp3_b
        .peers
        .as_ref()
        .unwrap()
        .iter()
        .find(|p| p.id == 1)
        .unwrap();
    assert!(
        Arc::ptr_eq(r1_peer_a.as_arc(), r1_peer_b.as_arc()),
        "peer wire cache must reuse the same Arc<WireNode> across recipients when state is unchanged"
    );
    assert!(
        Arc::ptr_eq(
            &resp3_a.packet_filter.as_ref().unwrap().0,
            &resp3_b.packet_filter.as_ref().unwrap().0
        ),
        "CompiledNodePolicy::packet_filter must share Arc<Vec<WireFilterRule>> without deep-cloning"
    );

    // Encode both `resp3_a` (peer view of router-1) and `resp1` (self view of router-1) to wire JSON
    // and verify `is_self` fields never cross-contaminate via cached RawValue.
    let frame3_a = super::wire::encode_map_frame(&resp3_a, false).expect("frame3_a");
    let json3_a: serde_json::Value = serde_json::from_slice(&frame3_a[4..]).expect("json3_a");
    let peer_r1_json = json3_a["Peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["ID"] == 1)
        .unwrap();
    assert!(
        peer_r1_json["Hostinfo"].get("RequestTags").is_none(),
        "is_self == false peer JSON must strip RequestTags"
    );
    assert_eq!(
        peer_r1_json["Hostinfo"]["RoutableIPs"],
        serde_json::json!(["10.99.0.0/24"]),
        "is_self == false peer JSON must strip unapproved RoutableIPs"
    );
    assert_eq!(
        peer_r1_json["PrimaryRoutes"],
        serde_json::json!(["10.99.0.0/24"])
    );

    let mut seen1 = BTreeSet::new();
    let resp1 = state.build_map_response_for(1, &mut seen1).expect("resp1");
    let frame1 = super::wire::encode_map_frame(&resp1, false).expect("frame1");
    let json1: serde_json::Value = serde_json::from_slice(&frame1[4..]).expect("json1");
    assert_eq!(
        json1["Node"]["Hostinfo"]["RequestTags"],
        serde_json::json!(["tag:secret-req"]),
        "is_self == true self Node JSON must retain RequestTags"
    );
    assert_eq!(
        json1["Node"]["Hostinfo"]["RoutableIPs"],
        serde_json::json!(["10.99.0.0/24", "10.250.0.0/24"]),
        "is_self == true self Node JSON must retain self-reported RoutableIPs"
    );

    // Trigger HA PrimaryRoutes failover from router-1 to router-2 via an expired HA probe
    // WITHOUT mutating router-1 or router-2's NodeRecord fields directly.
    {
        let mut g = state.lock_inner();
        g.pending_ha_probes.insert(
            "expired-r1-probe".to_string(),
            super::state_helpers::PendingHaProbe {
                node_id: 1,
                deadline: std::time::Instant::now() - Duration::from_secs(1),
            },
        );
    }
    state.tick_ha_probes();

    // Verify peer wire cache invalidated automatically on HA failover (`topology_route_gen`).
    let mut seen3_post = BTreeSet::new();
    let resp3_post = state
        .build_map_response_for(3, &mut seen3_post)
        .expect("resp3_post");
    let frame3_post = super::wire::encode_map_frame(&resp3_post, false).expect("frame3_post");
    let json3_post: serde_json::Value =
        serde_json::from_slice(&frame3_post[4..]).expect("json3_post");
    let post_peers = json3_post["Peers"].as_array().unwrap();
    let post_r1 = post_peers.iter().find(|p| p["ID"] == 1).unwrap();
    let post_r2 = post_peers.iter().find(|p| p["ID"] == 2).unwrap();
    assert!(
        post_r1.get("PrimaryRoutes").is_none(),
        "failed-over router-1 cached peer JSON must drop PrimaryRoutes immediately"
    );
    assert_eq!(
        post_r1["AllowedIPs"],
        serde_json::json!(["100.64.0.1/32"]),
        "failed-over router-1 cached peer JSON must drop 10.99.0.0/24 from AllowedIPs"
    );
    assert_eq!(
        post_r2["PrimaryRoutes"],
        serde_json::json!(["10.99.0.0/24"]),
        "promoted router-2 cached peer JSON must advertise PrimaryRoutes immediately"
    );
    assert_eq!(
        post_r2["AllowedIPs"],
        serde_json::json!(["100.64.0.2/32", "10.99.0.0/24"]),
        "promoted router-2 cached peer JSON must include 10.99.0.0/24 in AllowedIPs"
    );
}

#[test]
fn shared_filter_rules_clone_before_serialize_and_large_peers_changed_offload() {
    use super::wire::{
        SharedFilterRules, WireDstPort, WireFilterRule, WireHostInfo, WireMapResponse, WireNode,
        WirePeerNode, WirePortRange,
    };

    let rule_a = WireFilterRule::Network {
        src_ips: vec!["100.64.0.1".to_string()],
        ip_proto: Some(vec![6]),
        dst_ports: vec![WireDstPort {
            ip: "100.64.0.2".to_string(),
            ports: WirePortRange {
                first: 443,
                last: 443,
            },
        }],
    };
    let rule_b = WireFilterRule::Network {
        src_ips: vec!["100.64.0.9".to_string()],
        ip_proto: Some(vec![17]),
        dst_ports: vec![WireDstPort {
            ip: "100.64.0.10".to_string(),
            ports: WirePortRange {
                first: 53,
                last: 53,
            },
        }],
    };

    let mut base = SharedFilterRules::default();
    base.push(rule_a);
    // Clone BEFORE either instance has ever been serialized, then mutate the clone.
    let mut diverged = base.clone();
    diverged.push(rule_b);

    // Serialize `diverged` first: must NOT poison `base`'s OnceLock JSON cache.
    let div_json = serde_json::to_string(&diverged).expect("serialize diverged");
    let base_json = serde_json::to_string(&base).expect("serialize base");
    let div_arr: serde_json::Value = serde_json::from_str(&div_json).unwrap();
    let base_arr: serde_json::Value = serde_json::from_str(&base_json).unwrap();
    assert_eq!(div_arr.as_array().unwrap().len(), 2);
    assert_eq!(
        base_arr.as_array().unwrap().len(),
        1,
        "cloning SharedFilterRules before first serialization must not alias cached JSON across diverged rulesets"
    );

    // Also verify large incremental `peers_changed` (>= 16 peers) offloads zstd compression.
    let dummy_peer = WirePeerNode::from_wire_node(WireNode {
        id: 1,
        stable_id: "keel-node-1".to_string(),
        name: "n1.example.net.".to_string(),
        user: 1,
        key: NodeState::generate().node_keys.public,
        key_expiry: None,
        machine: None,
        disco_key: None,
        addresses: Vec::new(),
        allowed_ips: Vec::new(),
        endpoints: Vec::new(),
        legacy_derp: None,
        home_derp: None,
        hostinfo: WireHostInfo::default(),
        created: chrono::Utc::now(),
        cap: 125,
        tags: Vec::new(),
        primary_routes: Vec::new(),
        last_seen: None,
        online: Some(true),
        machine_authorized: true,
        cap_map: Default::default(),
        expired: false,
    });
    let delta_resp = WireMapResponse {
        peers_changed: Some(vec![dummy_peer; 16]),
        ..Default::default()
    };
    assert!(
        super::server::should_offload_map_frame_compression(&delta_resp, true),
        "16+ peers_changed delta frame must offload zstd compression behind COMPRESSION_SEM"
    );
}

#[test]
fn peer_wire_cache_invalidates_on_all_hostinfo_fields() {
    use std::collections::BTreeSet;

    use super::{
        state::ControlState,
        wire::{WireHostInfo, WireNetInfo, WireService},
    };

    let n1 = NodeState::generate();
    let n2 = NodeState::generate();
    let manifest_raw = format!(
        r#"{{
          "domain": "cache-hi.keel.internal",
          "users": [{{ "id": 1, "login_name": "ops@example.com" }}],
          "nodes": [
            {{ "id": 1, "name": "node-a", "user": "ops@example.com", "node_key": "{}", "ipv4": "100.64.0.1" }},
            {{ "id": 2, "name": "node-b", "user": "ops@example.com", "node_key": "{}", "ipv4": "100.64.0.2" }}
          ],
          "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        n1.node_keys.public, n2.node_keys.public
    );
    let validated = TailnetManifest::parse_and_validate(&manifest_raw).unwrap();
    let state = ControlState::new(validated, None).unwrap();

    // Seed node 2 with 1 service on port 80 and initial OS/IPNVersion/NetInfo, then populate cache.
    {
        let mut inner = state.lock_inner();
        let rec2 = inner.nodes.get_mut(&2).unwrap();
        rec2.has_reported_hostinfo = true;
        rec2.hostinfo = WireHostInfo {
            ipn_version: "0.9.10".to_string(),
            os: "linux".to_string(),
            os_version: "6.6".to_string(),
            services: vec![WireService {
                proto: "tcp".to_string(),
                port: 80,
                description: "http".to_string(),
            }],
            net_info: Some(WireNetInfo {
                preferred_derp: Some(1),
                working_udp: Some(false),
                mapping_varies_by_dest_ip: Some(true),
            }),
            ..Default::default()
        };
    }
    let mut seen = BTreeSet::new();
    let first = state.build_map_response_for(1, &mut seen).unwrap();
    let first_peer: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&first.peers.unwrap()[0]).unwrap()).unwrap();
    assert_eq!(first_peer["Hostinfo"]["OS"], "linux");
    assert_eq!(first_peer["Hostinfo"]["Services"][0]["Port"], 80);

    // Directly mutate `os`, `ipn_version`, `os_version`, `net_info`, and `services[0]` (keeping
    // `services.len() == 1`) WITHOUT calling `bump_cache_gen()`.
    {
        let mut inner = state.lock_inner();
        let rec2 = inner.nodes.get_mut(&2).unwrap();
        rec2.hostinfo.ipn_version = "0.9.14".to_string();
        rec2.hostinfo.os = "freebsd".to_string();
        rec2.hostinfo.os_version = "14.2".to_string();
        rec2.hostinfo.services[0].port = 8443;
        rec2.hostinfo.services[0].description = "https".to_string();
        rec2.hostinfo.net_info = Some(WireNetInfo {
            preferred_derp: Some(9),
            working_udp: Some(true),
            mapping_varies_by_dest_ip: Some(false),
        });
    }
    let mut seen2 = BTreeSet::new();
    let second = state.build_map_response_for(1, &mut seen2).unwrap();
    let second_peer: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&second.peers.unwrap()[0]).unwrap()).unwrap();
    assert_eq!(second_peer["Hostinfo"]["IPNVersion"], "0.9.14");
    assert_eq!(second_peer["Hostinfo"]["OS"], "freebsd");
    assert_eq!(second_peer["Hostinfo"]["OSVersion"], "14.2");
    assert_eq!(second_peer["Hostinfo"]["Services"][0]["Port"], 8443);
    assert_eq!(second_peer["Hostinfo"]["NetInfo"]["PreferredDERP"], 9);
}

#[test]
fn routes_cache_key_prevents_in_place_manifest_pointer_aba_collision() {
    use super::state::ControlState;

    let n1 = NodeState::generate();
    let m1_raw = format!(
        r#"{{
          "domain": "aba.keel.internal",
          "users": [{{ "id": 1, "login_name": "ops@example.com" }}],
          "nodes": [
            {{ "id": 1, "name": "gw", "user": "ops@example.com", "node_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:router"] }}
          ],
          "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        n1.node_keys.public
    );
    let m2_raw = format!(
        r#"{{
          "domain": "aba.keel.internal",
          "users": [{{ "id": 1, "login_name": "ops@example.com" }}],
          "nodes": [
            {{ "id": 1, "name": "gw", "user": "ops@example.com", "node_key": "{}", "ipv4": "100.64.0.1", "tags": ["tag:router"] }}
          ],
          "auto_approvers": {{ "exit_node": ["tag:router"] }},
          "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        n1.node_keys.public
    );
    let m1 = TailnetManifest::parse_and_validate(&m1_raw).unwrap();
    let m2 = TailnetManifest::parse_and_validate(&m2_raw).unwrap();

    let state = ControlState::new(m1.clone(), None).unwrap();
    {
        let mut inner = state.lock_inner();
        let rec = inner.nodes.get_mut(&1).unwrap();
        rec.has_reported_hostinfo = true;
        rec.advertised_routes = ["0.0.0.0/0".parse().unwrap()].into_iter().collect();
    }

    let mut boxed_manifest = Box::new(m1);
    let addr_before = std::ptr::from_ref(&*boxed_manifest) as usize;
    {
        let inner = state.lock_inner();
        let rec = inner.nodes.get(&1).unwrap();
        assert!(
            rec.candidate_approved_routes(&boxed_manifest).is_empty(),
            "without autoApprovers, 0.0.0.0/0 must not be approved"
        );
    }

    // Overwrite `ValidatedManifest` in-place at the EXACT same memory address (simulating ABA reuse).
    *boxed_manifest = m2;
    let addr_after = std::ptr::from_ref(&*boxed_manifest) as usize;
    assert_eq!(addr_before, addr_after);

    let inner = state.lock_inner();
    let rec = inner.nodes.get(&1).unwrap();
    assert_eq!(
        rec.candidate_approved_routes(&boxed_manifest),
        vec!["0.0.0.0/0".parse::<ipnet::IpNet>().unwrap()],
        "monotonic manifest_id must invalidate routes cache even when manifest memory address is reused"
    );
}

#[test]
fn encode_zstd_json_frame_clears_and_shrinks_oversized_tls_scratch_on_serialize_error() {
    struct OversizedPayload(String);
    impl serde::Serialize for OversizedPayload {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&self.0)
        }
    }

    struct FailingAfterPartialWrite;
    impl serde::Serialize for FailingAfterPartialWrite {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq as _;
            let mut seq = serializer.serialize_seq(Some(2))?;
            seq.serialize_element(&"sensitive-partial-json-token")?;
            Err(serde::ser::Error::custom("injected serialize failure"))
        }
    }

    // Grow current thread's `ZSTD_ENCODER_TLS` scratch buffer well past `512 KiB`.
    let big = OversizedPayload("x".repeat(700 * 1024));
    assert!(super::wire::encode_zstd_json_frame(&big).is_ok());
    let (len_after_big, cap_after_big) = super::wire::zstd_tls_scratch_stats_for_test();
    assert_eq!(len_after_big, 0);
    assert!(cap_after_big > 512 * 1024);

    // Trigger an early `serde_json::to_writer` error: TLS scratch MUST clear partial bytes and
    // shrink back to `<= 128 KiB` instead of pinning `> 512 KiB` forever on this thread.
    assert!(super::wire::encode_zstd_json_frame(&FailingAfterPartialWrite).is_err());
    let (len_after_err, cap_after_err) = super::wire::zstd_tls_scratch_stats_for_test();
    assert_eq!(
        len_after_err, 0,
        "partial JSON bytes must be cleared from TLS scratch on error"
    );
    assert!(
        cap_after_err <= 128 * 1024,
        "oversized TLS scratch buffer must shrink on error path (got {cap_after_err} B)"
    );
}

#[tokio::test]
async fn merged_map_stream_guardian_sleeps_idle_and_reaps_cancelled_zero_window_stream_plus_idle_ha_park() {
    use std::sync::Arc;

    let n1 = NodeState::generate();
    let n2 = NodeState::generate();
    let ephem_secret = "res05-ephem-bootstrap-secret";
    let ephem_sha = {
        let d = digest(&SHA256, ephem_secret.as_bytes());
        let mut s = String::with_capacity(64);
        for b in d.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    };

    let idle_manifest_raw = format!(
        r#"{{
          "domain": "idle.keel.test",
          "users": [{{ "id": 1, "login_name": "ops@keel.test" }}],
          "nodes": [
            {{
              "id": 1,
              "name": "r1",
              "user": "ops@keel.test",
              "node_key": "{}",
              "machine_key": "{}",
              "ipv4": "100.64.0.1",
              "tags": ["tag:router"]
            }},
            {{
              "id": 2,
              "name": "r2",
              "user": "ops@keel.test",
              "node_key": "{}",
              "machine_key": "{}",
              "ipv4": "100.64.0.2",
              "tags": ["tag:router"]
            }}
          ],
          "bootstrap_keys": [
            {{ "name": "eph", "key_sha256": "{ephem_sha}", "tags": ["tag:router"], "ephemeral": true, "reusable": true }}
          ],
          "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        n1.node_keys.public, n1.machine_keys.public, n2.node_keys.public, n2.machine_keys.public,
    );
    let m_idle = TailnetManifest::parse_and_validate(&idle_manifest_raw).unwrap();
    let state = crate::state::ControlState::new(m_idle, None).unwrap();

    // 1. Idle static tailnet with no multi-owner HA routers and no unstreamed ephemerals:
    assert!(
        !state.needs_ha_tick(),
        "idle static tailnet without multi-owner HA routers or unstreamed ephemerals must park HA tick"
    );

    // Register an unstreamed dynamic ephemeral node: `needs_ha_tick()` must flip `true` and wake `ha_wake`.
    let ha_waiter = state.ha_wake_notifier().notified();
    tokio::pin!(ha_waiter);
    ha_waiter.as_mut().enable();
    let dyn_eph = NodeState::generate();
    let reg_req = crate::wire::WireRegisterRequest {
        version: 109,
        node_key: Some(dyn_eph.node_keys.public),
        auth: Some(crate::wire::WireRegisterAuth {
            auth_key: ephem_secret.to_string(),
        }),
        ephemeral: true,
        ..Default::default()
    };
    let (reg_resp, _) = state
        .handle_register_async(dyn_eph.machine_keys.public, reg_req)
        .await;
    assert!(reg_resp.machine_authorized);
    assert!(
        state.needs_ha_tick(),
        "unstreamed dynamic ephemeral must flip needs_ha_tick() to true"
    );
    tokio::time::timeout(Duration::from_millis(100), ha_waiter)
        .await
        .expect("registering unstreamed ephemeral must notify ha_wake");

    // Age the unstreamed ephemeral past 60s and reap via `tick_ha_probes()`: must return to `false`!
    {
        let mut inner = state.lock_inner();
        let eid = *inner.key_to_id.get(&dyn_eph.node_keys.public).unwrap();
        let rec = inner.nodes.get_mut(&eid).unwrap();
        rec.created -= chrono::Duration::seconds(120);
        rec.last_seen = None;
    }
    state.tick_ha_probes();
    assert!(
        !state.needs_ha_tick(),
        "reaping the last unstreamed ephemeral must return needs_ha_tick() to false"
    );

    // Reload manifest where `r1` and `r2` share approved subnet `10.99.0.0/24`: `needs_ha_tick()` flips `true`!
    let ha_manifest_raw = idle_manifest_raw
        .replace(
            r#""ipv4": "100.64.0.1","#,
            r#""ipv4": "100.64.0.1", "approved_routes": ["10.99.0.0/24"],"#,
        )
        .replace(
            r#""ipv4": "100.64.0.2","#,
            r#""ipv4": "100.64.0.2", "approved_routes": ["10.99.0.0/24"],"#,
        );
    let m_ha = TailnetManifest::parse_and_validate(&ha_manifest_raw).unwrap();
    state.reload_manifest_async(m_ha).await.unwrap();
    assert!(
        state.needs_ha_tick(),
        "two routers sharing a subnet must flip needs_ha_tick() to true"
    );

    // 2. Merged zero-idle-wakeup map stream guardian (`[M-10]` HTTP/2 `WINDOW_SIZE = 0` defense):
    let map_req = crate::wire::WireMapRequest {
        version: 109,
        node_key: Some(n1.node_keys.public),
        disco_key: Some(n1.disco_keys.public),
        stream: true,
        ..Default::default()
    };
    let (guard, ping_rx, rev_rx) = state
        .open_map_session_async(n1.machine_keys.public, map_req)
        .await
        .expect("open map session for r1");
    let pools = crate::server::ConnectionPools::new();
    let (unauth_slot, _unauth_cancel) = pools
        .preauth_pool
        .try_acquire(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &pools.preauth_ip_limiter,
        )
        .unwrap();
    let (authed_cancel_tx, _authed_cancel_rx) = watch::channel(false);
    let tracker = crate::admission::ConnAuthTracker::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        n1.machine_keys.public,
        unauth_slot,
        authed_cancel_tx,
        &pools,
    );
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let active_guard = tracker.enter_map_stream();
    let idle_polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let unpolled_body = crate::server::build_map_stream_body_for_test(
        Arc::clone(&state),
        guard,
        ping_rx,
        rev_rx,
        shutdown_rx,
        false,
        false,
        Arc::clone(&tracker),
        active_guard,
        Duration::from_millis(60),
        Duration::from_millis(20),
        Some(Arc::clone(&idle_polls)),
    );

    // Let the guardian enter its initial idle park, then sleep 70ms (>3x the 20ms drain poll interval)
    // without polling `unpolled_body`: guardian MUST sleep with 0 timer wakeups while `!drain_active`.
    tokio::task::yield_now().await;
    let polls_at_park = idle_polls.load(std::sync::atomic::Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert_eq!(
        idle_polls.load(std::sync::atomic::Ordering::Acquire),
        polls_at_park,
        "merged map stream guardian must incur 0 timer wakeups while idle"
    );
    assert!(!tracker.is_force_closed());

    // Now revoke `r1` via manifest reload while `unpolled_body` remains HELD UNPOLLED (simulating
    // an attacker holding HTTP/2 stream flow-control at `WINDOW_SIZE = 0`): guardian MUST wake on
    // `cancel_watch` and call `force_close_conn()` after `cancel_reap_delay` (`60ms`)!
    let revoked_raw = idle_manifest_raw.replace(
        &format!(
            r#"{{
              "id": 1,
              "name": "r1",
              "user": "ops@keel.test",
              "node_key": "{}",
              "machine_key": "{}",
              "ipv4": "100.64.0.1",
              "tags": ["tag:router"]
            }},"#,
            n1.node_keys.public, n1.machine_keys.public
        ),
        "",
    );
    let m_revoked = TailnetManifest::parse_and_validate(&revoked_raw).unwrap();
    state.reload_manifest_async(m_revoked).await.unwrap();
    tokio::task::yield_now().await;
    assert!(
        !tracker.is_force_closed(),
        "guardian must allow graceful drain window before force_close_conn"
    );
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(
        tracker.is_force_closed(),
        "merged guardian must force-close connection when cancelled stream is held unpolled at H2 WINDOW_SIZE=0"
    );
    drop(unpolled_body);
}

#[tokio::test]
async fn persist_rollback_and_post_persist_error_wake_ha_and_revocation_notifiers() {
    let tmp = TempControlDir::new("res05-persist-rollback-wake");
    let state_file = tmp.path().join("control-state.json");
    let ephem_secret = "res05-rb-ephem-secret";
    let durable_secret = "res05-rb-durable-secret";
    let sha_hex = |sec: &str| {
        let d = digest(&SHA256, sec.as_bytes());
        let mut s = String::with_capacity(64);
        for b in d.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    };

    let manifest_raw = format!(
        r#"{{
          "domain": "rb.keel.test",
          "users": [{{ "id": 1, "login_name": "ops@keel.test" }}],
          "nodes": [],
          "bootstrap_keys": [
            {{ "name": "eph", "key_sha256": "{}", "tags": ["tag:router"], "ephemeral": true, "reusable": true }},
            {{ "name": "dur", "key_sha256": "{}", "tags": ["tag:router"], "ephemeral": false, "reusable": true }}
          ],
          "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        sha_hex(ephem_secret),
        sha_hex(durable_secret),
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_raw).unwrap();
    let state =
        crate::state::ControlState::new_with_state_file(manifest, None, Some(state_file.clone()))
            .unwrap();

    // 1. Onboard unstreamed ephemeral node `E`, then sabotage `state_file` with a directory and
    //    attempt to promote `E` to durable (`ephemeral: false`) via `/machine/register`:
    //    `persist_override_with_rollback` fails and purges `E` — MUST notify `revocation_wake`!
    let node_e = NodeState::generate();
    let (resp1, _) = state
        .handle_register_async(
            node_e.machine_keys.public,
            crate::wire::WireRegisterRequest {
                version: 109,
                node_key: Some(node_e.node_keys.public),
                auth: Some(crate::wire::WireRegisterAuth {
                    auth_key: ephem_secret.to_string(),
                }),
                ephemeral: true,
                ..Default::default()
            },
        )
        .await;
    assert!(resp1.machine_authorized);

    fs::create_dir(&state_file).unwrap();
    let rev_waiter = state.revocation_wake_notifier().notified();
    tokio::pin!(rev_waiter);
    rev_waiter.as_mut().enable();

    let rotated = NodeState::generate();
    let (resp_fail, _) = state
        .handle_register_async(
            node_e.machine_keys.public,
            crate::wire::WireRegisterRequest {
                version: 109,
                node_key: Some(rotated.node_keys.public),
                old_node_key: Some(node_e.node_keys.public),
                auth: Some(crate::wire::WireRegisterAuth {
                    auth_key: durable_secret.to_string(),
                }),
                ephemeral: false,
                ..Default::default()
            },
        )
        .await;
    assert!(!resp_fail.machine_authorized);
    tokio::time::timeout(Duration::from_millis(100), rev_waiter)
        .await
        .expect("purging unstreamed ephemeral on persist rollback must notify revocation_wake");
}

#[tokio::test]
async fn ha_loop_tick_skips_redundant_self_revocation_wake_and_guardian_reaps_stalled_chunk_drain() {
    use http_body_util::BodyExt as _;
    use std::sync::Arc;

    let n1 = NodeState::generate();
    let ephem_secret = "res05-minor-ephem-secret";
    let ephem_sha = {
        let d = digest(&SHA256, ephem_secret.as_bytes());
        let mut s = String::with_capacity(64);
        for b in d.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    };
    let manifest_raw = format!(
        r#"{{
          "domain": "minor.keel.test",
          "users": [{{ "id": 1, "login_name": "ops@keel.test" }}],
          "nodes": [
            {{
              "id": 1,
              "name": "r1",
              "user": "ops@keel.test",
              "node_key": "{}",
              "machine_key": "{}",
              "ipv4": "100.64.0.1",
              "tags": ["tag:router"]
            }}
          ],
          "bootstrap_keys": [
            {{ "name": "eph", "key_sha256": "{ephem_sha}", "tags": ["tag:router"], "ephemeral": true, "reusable": true }}
          ],
          "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        n1.node_keys.public, n1.machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_raw).unwrap();
    let state = crate::state::ControlState::new(manifest, None).unwrap();

    // 1. Reaping a stale unstreamed ephemeral from inside the HA loop (`tick_ha_probes_for_ha_loop`)
    //    must NOT self-notify `revocation_wake` (since the HA loop calls `evict_unauthorized` on
    //    the very next line), whereas external `tick_ha_probes()` still notifies `revocation_wake`.
    let dyn_eph = NodeState::generate();
    let (reg_resp, _) = state
        .handle_register_async(
            dyn_eph.machine_keys.public,
            crate::wire::WireRegisterRequest {
                version: 109,
                node_key: Some(dyn_eph.node_keys.public),
                auth: Some(crate::wire::WireRegisterAuth {
                    auth_key: ephem_secret.to_string(),
                }),
                ephemeral: true,
                ..Default::default()
            },
        )
        .await;
    assert!(reg_resp.machine_authorized);
    {
        let mut inner = state.lock_inner();
        let eid = *inner.key_to_id.get(&dyn_eph.node_keys.public).unwrap();
        let rec = inner.nodes.get_mut(&eid).unwrap();
        rec.created -= chrono::Duration::seconds(120);
        rec.last_seen = None;
    }
    let rev_waiter = state.revocation_wake_notifier().notified();
    tokio::pin!(rev_waiter);
    rev_waiter.as_mut().enable();
    state.tick_ha_probes_for_ha_loop();
    assert!(!state.needs_ha_tick());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), rev_waiter)
            .await
            .is_err(),
        "tick_ha_probes_for_ha_loop must not emit redundant self revocation_wake"
    );

    // 2. Active chunk-drain stall (`drain_active == true` -> `stall_timeout` force-close):
    //    Poll the initial map frame chunk so `chunk_map_frame` flips `drain_active = true` and
    //    wakes `drain_notify`, then leave `body` unpolled past `stall_timeout` (`60ms`) without
    //    cancelling the session -> guardian MUST call `force_close_conn()`.
    let (guard, ping_rx, rev_rx) = state
        .open_map_session_async(
            n1.machine_keys.public,
            crate::wire::WireMapRequest {
                version: 109,
                node_key: Some(n1.node_keys.public),
                disco_key: Some(n1.disco_keys.public),
                stream: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let pools = crate::server::ConnectionPools::new();
    let (unauth_slot, _unauth_cancel) = pools
        .preauth_pool
        .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST), &pools.preauth_ip_limiter)
        .unwrap();
    let (authed_cancel_tx, _authed_cancel_rx) = watch::channel(false);
    let tracker = crate::admission::ConnAuthTracker::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        n1.machine_keys.public,
        unauth_slot,
        authed_cancel_tx,
        &pools,
    );
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let active_guard = tracker.enter_map_stream();
    let mut body = crate::server::build_map_stream_body_with_stall_for_test(
        Arc::clone(&state),
        guard,
        ping_rx,
        rev_rx,
        shutdown_rx,
        false,
        false,
        Arc::clone(&tracker),
        active_guard,
        Duration::from_millis(60),
        Duration::from_millis(15),
        Duration::from_millis(55),
        None,
    );
    let first_chunk = body.frame().await.expect("initial map chunk").unwrap();
    assert!(first_chunk.is_data());
    assert!(!tracker.is_force_closed());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tracker.is_force_closed(),
        "stalled active chunk drain must trigger guardian force_close_conn after stall_timeout"
    );
    drop(body);
}
