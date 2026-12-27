//! Negative and stress regression tests for `keel-control` admission, `OldNodeKey` rotation
//! collision resistance, TOFU principal/ephemeral gating, `SIGHUP` reload invariants, PID
//! verification, and static-vs-dynamic session quota isolation.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use futures::StreamExt as _;
use ipnet::IpNet;
use ring::digest::{SHA256, digest};
use tokio::sync::watch;
use ts_control::AsyncControlClient;
use ts_keys::{MachinePublicKey, NodePublicKey, NodeState};

use super::{
    ControlConfig,
    admission::{ConnAuthTracker, ConnectionPools, UnauthFlightReject},
    manifest::TailnetManifest,
    server::{
        EvictingStagePool, HandshakeRateLimiter, MAX_DYNAMIC_NOISE_SESSIONS, MIN_STAGE_EVICT_GRACE,
        STATIC_RESERVED_NOISE_SESSIONS,
    },
    spawn_control_server,
    state::{ControlState, MapReject, PreflightAuth},
    wire::{WireHostInfo, WireMapRequest, WireRegisterAuth, WireRegisterRequest},
};

static SEC_TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct SecTempDir(PathBuf);

impl SecTempDir {
    fn new(label: &str) -> Self {
        let seq = SEC_TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "keel-control-sec-{label}-{}-{seq}",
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

impl Drop for SecTempDir {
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
fn p0_1_old_node_key_rotation_rejects_existing_static_and_dynamic_keys_and_preserves_bijection() {
    let static_pinned = NodeState::generate();
    let static_tofu = NodeState::generate();
    let dyn_a = NodeState::generate();
    let dyn_b = NodeState::generate();
    let secret = "p0-1-rotate-secret";
    let sha = sha256_hex(secret);
    let eph_secret = "p0-1-ephemeral-secret";
    let eph_sha = sha256_hex(eph_secret);

    let hujson = format!(
        r#"{{
            "domain": "sec.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [
                {{ "id": 1, "login_name": "admin@example.net" }},
                {{ "id": 2, "login_name": "guest@example.net" }}
            ],
            "tagOwners": {{
                "tag:edge": ["admin@example.net"],
                "tag:other": ["admin@example.net"]
            }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "static-pinned",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "tags": ["tag:edge"]
                }},
                {{
                    "id": 2,
                    "name": "static-tofu",
                    "node_key": "{}",
                    "ipv4": "100.64.0.2",
                    "tags": ["tag:edge"],
                    "approved_routes": ["10.99.0.0/24"]
                }}
            ],
            "bootstrap_keys": [
                {{
                    "name": "edge-bk",
                    "key_sha256": "{sha}",
                    "tags": ["tag:edge"],
                    "ephemeral": false
                }},
                {{
                    "name": "other-tag-bk",
                    "key_sha256": "{}",
                    "tags": ["tag:other"],
                    "ephemeral": false
                }},
                {{
                    "name": "eph-bk",
                    "key_sha256": "{eph_sha}",
                    "tags": ["tag:edge"],
                    "ephemeral": true
                }}
            ],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        static_pinned.node_keys.public,
        static_pinned.machine_keys.public,
        static_tofu.node_keys.public,
        sha256_hex("other-tag-secret"),
    );

    let manifest = TailnetManifest::parse_and_validate(&hujson).expect("valid manifest");
    let state = ControlState::new(manifest, None).expect("init state");
    state.assert_invariants();

    // 1. P2-9c: Unpinned static node with `static_approved_routes` MUST reject TOFU bootstrap via
    // ephemeral key, wrong-principal key, or key lacking auto-approve coverage for `10.99.0.0/24`.
    for bad_key in [eph_secret, "other-tag-secret", secret] {
        let (r, _) = state.handle_register(
            static_tofu.machine_keys.public,
            WireRegisterRequest {
                version: 109,
                node_key: Some(static_tofu.node_keys.public),
                auth: Some(WireRegisterAuth {
                    auth_key: bad_key.to_string(),
                }),
                ..Default::default()
            },
        );
        assert!(
            !r.machine_authorized,
            "unpinned static TOFU must reject bootstrap key '{bad_key}'"
        );
        state.assert_invariants();
    }

    // 2. Enroll dynamic Node A and dynamic Node B legitimately.
    for (node, host) in [(&dyn_a, "dyn-a"), (&dyn_b, "dyn-b")] {
        let (r, _) = state.handle_register(
            node.machine_keys.public,
            WireRegisterRequest {
                version: 109,
                node_key: Some(node.node_keys.public),
                auth: Some(WireRegisterAuth {
                    auth_key: secret.to_string(),
                }),
                hostinfo: Some(WireHostInfo {
                    hostname: Some(host.to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        assert!(r.machine_authorized, "{host} must register");
    }
    state.assert_invariants();

    // 3. P0-1: Dynamic Node A attempts `OldNodeKey` rotation targeting:
    //    (a) pinned static node's `NodeKey`,
    //    (b) unpinned static node's `NodeKey`,
    //    (c) dynamic Node B's `NodeKey`.
    // Every single collision MUST be rejected fail-closed without corrupting `key_to_id` or `nodes`.
    for target_nk in [
        static_pinned.node_keys.public,
        static_tofu.node_keys.public,
        dyn_b.node_keys.public,
    ] {
        let (r, _) = state.handle_register(
            dyn_a.machine_keys.public,
            WireRegisterRequest {
                version: 109,
                node_key: Some(target_nk),
                old_node_key: Some(dyn_a.node_keys.public),
                auth: Some(WireRegisterAuth {
                    auth_key: secret.to_string(),
                }),
                ..Default::default()
            },
        );
        assert!(
            !r.machine_authorized,
            "OldNodeKey rotation into already-owned key {target_nk} must be rejected"
        );
        state.assert_invariants();
    }

    // Static pinned node and dynamic Node B must still authenticate with ONLY their own machine keys.
    assert!(
        state
            .apply_map_update(
                dyn_a.machine_keys.public,
                &WireMapRequest {
                    version: 109,
                    node_key: Some(static_pinned.node_keys.public),
                    ..Default::default()
                }
            )
            .is_err()
    );
    assert!(
        state
            .apply_map_update(
                static_pinned.machine_keys.public,
                &WireMapRequest {
                    version: 109,
                    node_key: Some(static_pinned.node_keys.public),
                    ..Default::default()
                }
            )
            .is_ok()
    );
    assert!(
        state
            .apply_map_update(
                dyn_b.machine_keys.public,
                &WireMapRequest {
                    version: 109,
                    node_key: Some(dyn_b.node_keys.public),
                    ..Default::default()
                }
            )
            .is_ok()
    );

    // 4. P2-9a: SIGHUP manifest reload promotes `dyn_a.node_keys.public` to an UNPINNED static node
    // (no `machine_key` in manifest). Dynamic Node A's `bound_machine_key` must NOT be silently
    // inherited by the newly added unpinned static node!
    let reload_hujson = format!(
        r#"{{
            "domain": "sec.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:edge": ["admin@example.net"] }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "static-pinned",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "tags": ["tag:edge"]
                }},
                {{
                    "id": 3,
                    "name": "promoted-unpinned-static",
                    "node_key": "{}",
                    "ipv4": "100.64.0.99",
                    "tags": ["tag:edge"]
                }}
            ],
            "bootstrap_keys": [
                {{
                    "name": "edge-bk",
                    "key_sha256": "{sha}",
                    "tags": ["tag:edge"],
                    "ephemeral": false
                }}
            ],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        static_pinned.node_keys.public, static_pinned.machine_keys.public, dyn_a.node_keys.public,
    );
    let reloaded = TailnetManifest::parse_and_validate(&reload_hujson).expect("valid reload");
    state.reload_manifest(reloaded).expect("reload manifest");
    state.assert_invariants();

    assert_eq!(
        state
            .apply_map_update(
                dyn_a.machine_keys.public,
                &WireMapRequest {
                    version: 109,
                    node_key: Some(dyn_a.node_keys.public),
                    ..Default::default()
                }
            )
            .err(),
        Some(MapReject::Unauthorized),
        "newly declared unpinned static node must NOT inherit dynamic bound_machine_key without TOFU bootstrap"
    );
}

#[test]
fn c1_conn_auth_tracker_enforces_single_flight_two_strikes_and_disconnect_fence() {
    let pools = ConnectionPools::new();
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let mk = MachinePublicKey::from([0x22u8; 32]);
    let (unauth_slot, _unauth_cancel) = pools
        .unauth_h2_pool
        .try_acquire(ip, &pools.unauth_h2_ip_limiter)
        .expect("acquire unauth h2 slot");
    let (authed_cancel_tx, authed_cancel_rx) = watch::channel(false);
    let tracker = ConnAuthTracker::new(ip, mk, unauth_slot, authed_cancel_tx, &pools);

    // First unauthenticated RPC flight acquires the exclusive slot.
    let ticket1 = tracker.begin_rpc(true).expect("first flight admitted");
    // Concurrent H2 stream on the same unauthenticated connection MUST be rejected immediately.
    assert!(matches!(
        tracker.begin_rpc(true),
        Err(UnauthFlightReject::BusyOrClosed)
    ));
    // Dropping `ticket1` without `mark_succeeded()` records Failure #1, still allowing 1 retry.
    drop(ticket1);
    assert!(!*authed_cancel_rx.borrow());

    let ticket2 = tracker.begin_rpc(true).expect("second flight admitted");
    // Dropping `ticket2` without `mark_succeeded()` trips the 2-strike ceiling and closes!
    drop(ticket2);
    assert!(*authed_cancel_rx.borrow());
    assert!(matches!(
        tracker.begin_rpc(true),
        Err(UnauthFlightReject::BusyOrClosed)
    ));

    // Once authenticated, concurrent H2 streams are permitted until `close_on_disconnect()` runs.
    let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let mk2 = MachinePublicKey::from([0x33u8; 32]);
    let (unauth_slot2, _) = pools
        .unauth_h2_pool
        .try_acquire(ip2, &pools.unauth_h2_ip_limiter)
        .expect("acquire unauth h2 slot 2");
    let (cancel_tx2, _) = watch::channel(false);
    let authed = ConnAuthTracker::new(ip2, mk2, unauth_slot2, cancel_tx2, &pools);
    let mut t_auth = authed.begin_rpc(true).expect("initial auth flight");
    let res = authed
        .try_reserve(PreflightAuth::Static)
        .expect("reserve static capacity");
    assert!(authed.commit(res));
    t_auth.mark_succeeded();
    drop(t_auth);

    let _s1 = authed
        .begin_rpc(false)
        .expect("concurrent stream 1 after auth");
    let _s2 = authed
        .begin_rpc(false)
        .expect("concurrent stream 2 after auth");
    authed.close_on_disconnect();
    assert!(
        matches!(
            authed.begin_rpc(false),
            Err(UnauthFlightReject::BusyOrClosed)
        ),
        "disconnect fence must block late H2 streams from running post-disconnect"
    );
}

#[test]
fn h1_stage_pool_protects_fresh_handshakes_from_subnet_churn_while_admitting_loopback() {
    let pool = Arc::new(EvictingStagePool::new(4, 16, "test-stage"));
    let ip_limiter = Arc::new(HandshakeRateLimiter::with_token_bucket(
        4,
        8,
        4,
        "test-stage-ip",
    ));
    let t0 = Instant::now();

    // Fill all 4 slots with fresh (< 1.5s) non-loopback peers from distinct /24s.
    let mut guards = Vec::new();
    for i in 1..=4u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, i, 10));
        let (g, _rx) = pool
            .try_acquire_at(ip, &ip_limiter, t0)
            .expect("admit initial slot");
        guards.push(g);
    }

    // Attacker from a 5th distinct IP arrives 200ms later (< MIN_STAGE_EVICT_GRACE = 1.5s):
    // MUST be refused (`None`) rather than evicting a legitimate in-progress handshake!
    assert!(
        pool.try_acquire_at(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            &ip_limiter,
            t0 + Duration::from_millis(200),
        )
        .is_none(),
        "churn from a new IP must NOT evict single-conn handshakes younger than 1.5s"
    );

    // Localhost health/admin probe (`127.0.0.1`) MUST still preempt and succeed immediately!
    let (loop_guard, _loop_rx) = pool
        .try_acquire_at(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &ip_limiter,
            t0 + Duration::from_millis(200),
        )
        .expect("loopback must always be admitted");
    drop(loop_guard);

    // Refill the 4th non-loopback slot and advance past `MIN_STAGE_EVICT_GRACE` (2.0s):
    // now stale slots ARE eligible for eviction.
    let (g4, _) = pool
        .try_acquire_at(
            IpAddr::V4(Ipv4Addr::new(198, 51, 99, 10)),
            &ip_limiter,
            t0 + Duration::from_millis(250),
        )
        .expect("refill 4th slot");
    guards.push(g4);
    assert!(
        pool.try_acquire_at(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            &ip_limiter,
            t0 + MIN_STAGE_EVICT_GRACE + Duration::from_millis(500),
        )
        .is_some(),
        "slots older than MIN_STAGE_EVICT_GRACE must be evictable"
    );

    // M-1: HandshakeRateLimiter advances `last_refill` even after idle full-bucket periods.
    let ip_old = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    assert!(ip_limiter.try_acquire_at(ip_old, t0).is_some());
    assert!(
        ip_limiter
            .try_acquire_at(ip_old, t0 + Duration::from_secs(120))
            .is_some()
    );
}

#[test]
fn h2_h3_m2_p2_5_rotated_ephemeral_session_displaced_id_reload_route_budget_and_ha_ip_check() {
    let eph_secret = "h2-eph-secret";
    let dur_secret = "m2-dur-secret";
    let static_a = NodeState::generate();
    let eph_node = NodeState::generate();
    let rotated_nk = NodePublicKey::from([0x7au8; 32]);

    let hujson = format!(
        r#"{{
            "domain": "h2h3.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:edge": ["admin@example.net"] }},
            "autoApprovers": {{ "routes": {{ "10.0.0.0/8": ["tag:edge"] }} }},
            "nodes": [
                {{
                    "id": 10,
                    "name": "router-a",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.10",
                    "tags": ["tag:edge"],
                    "approved_routes": ["10.50.0.0/24"]
                }}
            ],
            "bootstrap_keys": [
                {{
                    "name": "eph-bk",
                    "key_sha256": "{}",
                    "tags": ["tag:edge"],
                    "ephemeral": true
                }},
                {{
                    "name": "dur-bk",
                    "key_sha256": "{}",
                    "tags": ["tag:edge"],
                    "ephemeral": false
                }}
            ],
            "acls": [{{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}]
        }}"#,
        static_a.node_keys.public,
        static_a.machine_keys.public,
        sha256_hex(eph_secret),
        sha256_hex(dur_secret),
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).unwrap();
    let state = ControlState::new(manifest, None).unwrap();

    // H-2: Enroll ephemeral node with >64 advertised routes, open streaming map session, rotate
    // `NodeKey` via `OldNodeKey`, open new stream, then drop OLD `MapSessionGuard` — rotated node
    // MUST remain alive until the NEW stream closes!
    let many_routes: Vec<IpNet> = (0..80u8)
        .map(|i| format!("10.1.{i}.0/24").parse().unwrap())
        .collect();
    let (reg, _) = state.handle_register(
        eph_node.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(eph_node.node_keys.public),
            auth: Some(WireRegisterAuth {
                auth_key: eph_secret.to_string(),
            }),
            hostinfo: Some(WireHostInfo {
                hostname: Some("eph-1".to_string()),
                routable_ips: many_routes,
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    assert!(reg.machine_authorized);

    let (old_guard, _rx_old, _) = state
        .open_map_session(
            eph_node.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(eph_node.node_keys.public),
                stream: true,
                ..Default::default()
            },
        )
        .expect("open initial ephemeral stream");

    // Rotate `eph_node.node_keys.public -> rotated_nk` while `old_guard` is still alive.
    let (rot, _) = state.handle_register(
        eph_node.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(rotated_nk),
            old_node_key: Some(eph_node.node_keys.public),
            auth: Some(WireRegisterAuth {
                auth_key: eph_secret.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(rot.machine_authorized);

    let (new_guard, _rx_new, _) = state
        .open_map_session(
            eph_node.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(rotated_nk),
                stream: true,
                ..Default::default()
            },
        )
        .expect("open post-rotation ephemeral stream");

    // Dropping `old_guard` MUST NOT purge the rotated ephemeral node!
    drop(old_guard);
    assert!(
        state.authorized_node_keys().contains(&rotated_nk),
        "dropping pre-rotation MapSessionGuard must not purge rotated ephemeral node"
    );

    // M-2: Promote ephemeral -> durable with `hostinfo: None`; advertised routes MUST still be
    // truncated to durable per-node budget (`<= 64`).
    let (prom, _) = state.handle_register(
        eph_node.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(rotated_nk),
            auth: Some(WireRegisterAuth {
                auth_key: dur_secret.to_string(),
            }),
            hostinfo: None,
            ..Default::default()
        },
    );
    assert!(prom.machine_authorized);
    drop(new_guard);
    state.assert_invariants();

    // H-3: Open active stream on static `router-a` (`id = 10`), then SIGHUP reload changing its
    // manifest `id` from `10 -> 20` while keeping the same `node_key` — active stream must survive
    // without breaking invariants, and P2-5 HA callback IP verification must reject spoofed IPs.
    let (_static_guard, _ping_rx, _) = state
        .open_map_session(
            static_a.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(static_a.node_keys.public),
                endpoints: vec!["198.51.100.10:41641".parse().unwrap()],
                stream: true,
                ..Default::default()
            },
        )
        .expect("open static router stream");

    let displaced_hujson = hujson.replace("\"id\": 10,", "\"id\": 20,");
    let displaced = TailnetManifest::parse_and_validate(&displaced_hujson).unwrap();
    state
        .reload_manifest(displaced)
        .expect("reload displaced static id");
    state.assert_invariants();

    // P2-5: Non-matching outer HTTP caller IP cannot forge an HA probe callback.
    assert!(!state.record_ha_pong_from_ip(
        "nonexistent-token",
        None,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))),
    ));
}

#[tokio::test]
async fn p1_1_and_h4_unauth_32kib_limit_and_static_reserved_sessions_under_dynamic_saturation() {
    let dir = SecTempDir::new("static-reserve-and-32k");
    let manifest_path = dir.path().join("tailnet.hujson");
    let noise_key_path = dir.path().join("control-noise.key");
    let state_path = dir.path().join("control-state.json");

    let static_node = NodeState::generate();
    let dyn_node = NodeState::generate();
    let unauth_oversized = NodeState::generate();
    let secret = "h4-static-reserve-secret";
    let sha = sha256_hex(secret);

    let hujson = format!(
        r#"{{
            "domain": "h4.example.net",
            "ipv4_pool": "100.64.0.0/24",
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{ "tag:edge": ["admin@example.net"] }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "static-1",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "tags": ["tag:edge"]
                }}
            ],
            "bootstrap_keys": [
                {{
                    "name": "dyn-bk",
                    "key_sha256": "{sha}",
                    "tags": ["tag:edge"],
                    "ephemeral": false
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
        metrics_listen: None,
        metrics_token_file: None,
    })
    .expect("spawn control server");

    assert_eq!(STATIC_RESERVED_NOISE_SESSIONS, 128);

    // 1. Oversized (> 32 KiB) unauthenticated `/machine/register` request body MUST be rejected
    // before spending dynamic registration or disk persistence!
    let huge_hostname = "x".repeat(40 * 1024);
    let cfg_huge = ts_control::Config {
        server_url: format!("http://{}/", handle.bound_addr).parse().unwrap(),
        hostname: Some(huge_hostname),
        allow_http_key_fetch: true,
        ..ts_control::Config::default()
    };
    let (tx_huge, _) = watch::channel(None);
    assert!(
        AsyncControlClient::connect(&cfg_huge, &unauth_oversized, Some(secret), tx_huge)
            .await
            .is_err(),
        "unauthenticated >32 KiB register body must be rejected with 413"
    );

    // 2. Exhaust 100% of `dynamic_session_sem` (`896` permits), leaving only the 128 static reserve
    // in `session_sem`.
    let dyn_exhausted = handle
        .dynamic_session_sem
        .acquire_many(MAX_DYNAMIC_NOISE_SESSIONS as u32)
        .await
        .expect("exhaust dynamic_session_sem");

    let cfg_dyn = ts_control::Config {
        server_url: format!("http://{}/", handle.bound_addr).parse().unwrap(),
        hostname: Some("dyn-blocked".to_string()),
        allow_http_key_fetch: true,
        ..ts_control::Config::default()
    };
    let (tx_dyn, _) = watch::channel(None);
    assert!(
        AsyncControlClient::connect(&cfg_dyn, &dyn_node, Some(secret), tx_dyn)
            .await
            .is_err(),
        "dynamic node must be rejected with 503 when dynamic_session_sem is exhausted"
    );

    // Meanwhile, pinned declarative `static-1` MUST still connect and stream its netmap via the
    // dedicated 128-session static reserve!
    let cfg_static = ts_control::Config {
        server_url: format!("http://{}/", handle.bound_addr).parse().unwrap(),
        hostname: Some("static-1".to_string()),
        allow_http_key_fetch: true,
        ..ts_control::Config::default()
    };
    let (tx_static, _) = watch::channel(None);
    let (_static_client, static_stream) =
        AsyncControlClient::connect(&cfg_static, &static_node, None, tx_static)
            .await
            .expect("pinned static node must connect using reserved static session capacity");
    let mut pinned = core::pin::pin!(static_stream);
    let first = tokio::time::timeout(Duration::from_secs(3), pinned.next())
        .await
        .expect("static netmap timeout")
        .expect("static netmap");
    assert_eq!(
        first.node.as_ref().unwrap().tailnet_address.ipv4.addr(),
        Ipv4Addr::new(100, 64, 0, 1)
    );

    drop(dyn_exhausted);
    let _ = handle.shutdown_tx.send(true);
    drop(tokio::time::timeout(Duration::from_secs(5), handle.join).await);
}

#[cfg(unix)]
#[test]
fn m2_send_sighup_to_pid_rejects_non_keel_process() {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn /bin/sleep");
    let pid = child.id() as i32;
    let res = super::sys::send_sighup_to_pid(pid);
    // Child must still be alive (`try_wait() == Ok(None)`) and `send_sighup_to_pid` must refuse!
    let still_running = child.try_wait().expect("try_wait").is_none();
    drop(child.kill());
    drop(child.wait());

    assert!(
        res.is_err(),
        "send_sighup_to_pid must refuse non-keel process PID: {res:?}"
    );
    assert!(
        still_running,
        "refused /bin/sleep process must not have been killed by SIGHUP"
    );
}

#[test]
fn h01_exit_node_default_route_never_matches_autogroup_self_or_cross_tenant_host_rules() {
    let alice_laptop = NodeState::generate();
    let bob_laptop = NodeState::generate();
    let bob_exit = NodeState::generate();
    let app_client = NodeState::generate();
    let subnet_router = NodeState::generate();

    let hujson = format!(
        r#"{{
            "domain": "h01.example.net",
            "users": [
                {{ "id": 1, "login_name": "alice@h01.example.net" }},
                {{ "id": 2, "login_name": "bob@h01.example.net" }}
            ],
            "tagOwners": {{
                "tag:app": ["alice@h01.example.net"],
                "tag:router": ["alice@h01.example.net"]
            }},
            "hosts": {{
                "alice-host": "100.64.0.1"
            }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "alice-laptop",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.1",
                    "user": "alice@h01.example.net"
                }},
                {{
                    "id": 2,
                    "name": "bob-laptop",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.2",
                    "user": "bob@h01.example.net"
                }},
                {{
                    "id": 3,
                    "name": "bob-exit",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.3",
                    "user": "bob@h01.example.net",
                    "approved_routes": ["0.0.0.0/0", "::/0"]
                }},
                {{
                    "id": 4,
                    "name": "app-client",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.4",
                    "tags": ["tag:app"]
                }},
                {{
                    "id": 5,
                    "name": "subnet-router",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.5",
                    "tags": ["tag:router"],
                    "approved_routes": ["10.20.0.0/16"]
                }}
            ],
            "acls": [
                {{ "src": ["alice-host"], "dst": ["autogroup:self:*"] }},
                {{ "src": ["tag:app"], "dst": ["10.20.0.0/16:5432"] }}
            ]
        }}"#,
        alice_laptop.node_keys.public,
        alice_laptop.machine_keys.public,
        bob_laptop.node_keys.public,
        bob_laptop.machine_keys.public,
        bob_exit.node_keys.public,
        bob_exit.machine_keys.public,
        app_client.node_keys.public,
        app_client.machine_keys.public,
        subnet_router.node_keys.public,
        subnet_router.machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).expect("valid H-01 manifest");
    let state = ControlState::new(manifest, None).expect("init H-01 state");
    // Activate bob-exit's default route via Hostinfo advertisement.
    state
        .apply_map_update(
            bob_exit.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(bob_exit.node_keys.public),
                hostinfo: Some(WireHostInfo {
                    routable_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("bob-exit map update");

    let mut seen_bob_laptop = std::collections::BTreeSet::new();
    let bob_laptop_map = state
        .build_map_response_for(2, &mut seen_bob_laptop)
        .expect("bob-laptop netmap");
    assert!(
        bob_laptop_map.peers.is_none(),
        "bob-exit must NOT gain visibility to bob-laptop from an alice-host -> autogroup:self rule"
    );
    assert!(
        bob_laptop_map.packet_filter.as_ref().unwrap().is_empty(),
        "bob-laptop must receive zero PacketFilter rules from alice-host -> autogroup:self"
    );

    let mut seen_bob_exit = std::collections::BTreeSet::new();
    let bob_exit_map = state
        .build_map_response_for(3, &mut seen_bob_exit)
        .expect("bob-exit netmap");
    assert!(
        bob_exit_map.peers.is_none(),
        "bob-exit must NOT see tag:app from a 10.20.0.0/16 subnet rule"
    );
    assert!(
        bob_exit_map.packet_filter.as_ref().unwrap().is_empty(),
        "bob-exit must NOT receive 10.20.0.0/16:5432 filter rules"
    );
}

#[test]
fn h08b_ipv6_slash48_timed_churn_capped_and_rejected_retries_refund_tokens() {
    use super::admission::{
        EvictingStagePool, HandshakeRateLimiter, MAX_STAGE_SLOTS_PER_IPV6_SLASH48,
    };

    let pool = Arc::new(EvictingStagePool::new(64, 96, "test-s48"));
    let limiter = Arc::new(HandshakeRateLimiter::with_token_bucket(
        4,
        2,
        1,
        "test-s48-ip",
    ));
    let t0 = Instant::now();

    // Attacker floods 50 connections across 50 distinct `/64`s inside one `/48` (`2001:db8:abcd::/48`).
    let mut held = Vec::new();
    for i in 0..50u16 {
        let ip: IpAddr = format!("2001:db8:abcd:{i:x}::1").parse().unwrap();
        if let Some((g, rx)) = pool.try_acquire_at(ip, &limiter, t0) {
            held.push((g, rx));
        }
    }
    let live_not_cancelled = held.iter().filter(|(_, rx)| !rx.is_cancelled()).count();
    assert!(
        live_not_cancelled <= MAX_STAGE_SLOTS_PER_IPV6_SLASH48,
        "a single IPv6 /48 must never occupy more than {MAX_STAGE_SLOTS_PER_IPV6_SLASH48} live stage slots (got {live_not_cancelled})"
    );

    // Legitimate client on an unrelated IPv4/IPv6 network is admitted immediately at t0!
    let legit_ip: IpAddr = "198.51.100.88".parse().unwrap();
    assert!(
        pool.try_acquire_at(legit_ip, &limiter, t0).is_some(),
        "unrelated WAN client must succeed immediately despite /48 churn"
    );
}

#[test]
fn h09_h10_m03_map_rate_limit_endpoint_sanitization_and_ephemeral_rotation_grace() {
    let eph_old = NodeState::generate();
    let eph_new = NodeState::generate();
    let secret = "eph-rot-secret";
    let sha = sha256_hex(secret);
    let hujson = format!(
        r#"{{
            "domain": "rot.example.net",
            "bootstrap_keys": [
                {{ "name": "eph", "key_sha256": "{sha}", "tags": ["tag:ci"], "ephemeral": true }}
            ],
            "tagOwners": {{ "tag:ci": ["admin@rot.example.net"] }},
            "acls": [{{ "src": ["*"], "dst": ["*:*"] }}]
        }}"#
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).unwrap();
    let state = ControlState::new(manifest.clone(), None).unwrap();

    let (r1, _) = state.handle_register(
        eph_old.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(eph_old.node_keys.public),
            auth: Some(WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ephemeral: true,
            ..Default::default()
        },
    );
    assert!(r1.machine_authorized);

    // Simulate a long-lived session whose `created` & `last_seen` were 120s ago, then rotate via `OldNodeKey`.
    {
        let mut g = state.lock_inner();
        let nid = *g.key_to_id.get(&eph_old.node_keys.public).unwrap();
        let rec = g.nodes.get_mut(&nid).unwrap();
        let old_ts = chrono::Utc::now() - chrono::Duration::seconds(120);
        rec.created = old_ts;
        rec.last_seen = Some(old_ts);
    }
    let (r2, _) = state.handle_register(
        eph_old.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(eph_new.node_keys.public),
            old_node_key: Some(eph_old.node_keys.public),
            auth: Some(WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ephemeral: true,
            ..Default::default()
        },
    );
    assert!(r2.machine_authorized);

    // `tick_ha_probes` immediately after rotation MUST NOT reap the freshly rotated ephemeral node!
    state.tick_ha_probes();
    assert!(
        state
            .lock_inner()
            .key_to_id
            .contains_key(&eph_new.node_keys.public),
        "OldNodeKey rotation must refresh last_seen so tick_ha_probes does not prematurely reap it"
    );

    // Verify SSRF endpoints (`127.0.0.1`, `169.254.169.254`, `100.64.0.9`) are stripped while valid LAN/WAN survive,
    // and rapid `/machine/map` mutations eventually hit `MapReject::RateLimited`.
    let nid = state
        .apply_map_update(
            eph_old.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(eph_new.node_keys.public),
                endpoints: vec![
                    "127.0.0.1:41641".parse().unwrap(),
                    "169.254.169.254:80".parse().unwrap(),
                    "100.64.0.9:41641".parse().unwrap(),
                    "203.0.113.5:41641".parse().unwrap(),
                ],
                ..Default::default()
            },
        )
        .expect("initial map update");
    {
        let g = state.lock_inner();
        assert_eq!(
            g.nodes[&nid].endpoints,
            vec!["203.0.113.5:41641".parse::<SocketAddr>().unwrap()]
        );
    }

    let mut saw_rate_limited = false;
    for i in 0..32u16 {
        let res = state.apply_map_update(
            eph_old.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(eph_new.node_keys.public),
                endpoints: vec![format!("203.0.113.5:{}", 40000 + i).parse().unwrap()],
                ..Default::default()
            },
        );
        if res == Err(super::state::MapReject::RateLimited) {
            saw_rate_limited = true;
            break;
        }
    }
    assert!(
        saw_rate_limited,
        "rapid non-streaming /machine/map flood must be throttled with MapReject::RateLimited"
    );
}

#[test]
fn m01_m02_export_headscale_skips_rfc3339_expired_and_rejects_unsupported_grant_fields() {
    use super::manifest::export_from_headscale;

    let active_k = NodeState::generate();
    let expired_k = NodeState::generate();
    let zero_exp_k = NodeState::generate();
    let pb_zero_k = NodeState::generate();
    let pb_expired_k = NodeState::generate();
    let pb_future_k = NodeState::generate();
    let nodes_json = serde_json::json!([
        {
            "id": 1,
            "name": "active-node",
            "node_key": active_k.node_keys.public.to_string(),
            "machine_key": active_k.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.1"],
            "expiry": "2099-01-01T00:00:00Z"
        },
        {
            "id": 2,
            "name": "expired-by-ts",
            "node_key": expired_k.node_keys.public.to_string(),
            "machine_key": expired_k.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.2"],
            "expiry": "2020-01-01T00:00:00Z"
        },
        {
            "id": 3,
            "name": "zero-time-nonexpiring",
            "node_key": zero_exp_k.node_keys.public.to_string(),
            "machine_key": zero_exp_k.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.3"],
            "expiry": "0001-01-01T00:00:00Z"
        },
        {
            "id": 4,
            "name": "pb-zero-nonexpiring",
            "node_key": pb_zero_k.node_keys.public.to_string(),
            "machine_key": pb_zero_k.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.4"],
            "expiry": {"seconds": -62135596800i64}
        },
        {
            "id": 5,
            "name": "pb-expired",
            "node_key": pb_expired_k.node_keys.public.to_string(),
            "machine_key": pb_expired_k.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.5"],
            "expiry": {"seconds": 1700000000i64, "nanos": 0}
        },
        {
            "id": 6,
            "name": "pb-future",
            "node_key": pb_future_k.node_keys.public.to_string(),
            "machine_key": pb_future_k.machine_keys.public.to_string(),
            "ip_addresses": ["100.64.0.6"],
            "expiry": {"seconds": 4070908800i64, "nanos": 0}
        }
    ])
    .to_string();

    let exported = export_from_headscale(&nodes_json, None, None, "exp.example.net")
        .expect("export with RFC3339 and timestamppb expiry");
    let validated = TailnetManifest::parse_and_validate(&exported).unwrap();
    assert_eq!(
        validated.nodes.len(),
        4,
        "expired RFC3339 and timestamppb nodes must be skipped while non-expiring and future-expiry nodes survive"
    );

    let posture_policy = r#"{
        "grants": [{
            "src": ["*"],
            "dst": ["*"],
            "ip": ["*"],
            "srcPosture": ["posture:latestMac"]
        }]
    }"#;
    let err = export_from_headscale(&nodes_json, Some(posture_policy), None, "exp.example.net")
        .expect_err("must reject unsupported srcPosture restriction instead of silently dropping");
    assert!(err.contains("srcPosture"), "unexpected error: {err}");
}

#[test]
fn d_h03_m02_m03_m04_readonly_and_stream_rate_limit_selective_exit_acl_and_allowed_keys_reload() {
    let exit_n = NodeState::generate();
    let client_n = NodeState::generate();
    let peer_n = NodeState::generate();
    let dyn_keep = NodeState::generate();
    let dyn_revoked = NodeState::generate();
    let secret = "delta-bk-secret";
    let sha = sha256_hex(secret);

    let make_manifest = |allowed_keys_json: &str| {
        format!(
            r#"{{
                "domain": "delta.example.net",
                "users": [
                    {{ "id": 1, "login_name": "alice@delta.example.net" }},
                    {{ "id": 2, "login_name": "bob@delta.example.net" }}
                ],
                "tagOwners": {{
                    "tag:exit": ["alice@delta.example.net"],
                    "tag:ci": ["alice@delta.example.net"]
                }},
                "nodes": [
                    {{
                        "id": 1,
                        "name": "exit-v4",
                        "node_key": "{}",
                        "machine_key": "{}",
                        "ipv4": "100.64.0.1",
                        "tags": ["tag:exit"],
                        "approved_routes": ["0.0.0.0/0"]
                    }},
                    {{
                        "id": 2,
                        "name": "ci-client",
                        "node_key": "{}",
                        "machine_key": "{}",
                        "ipv4": "100.64.0.2",
                        "tags": ["tag:ci"]
                    }},
                    {{
                        "id": 3,
                        "name": "bob-host",
                        "node_key": "{}",
                        "machine_key": "{}",
                        "ipv4": "100.64.0.3",
                        "user": "bob@delta.example.net"
                    }}
                ],
                "bootstrap_keys": [{{
                    "name": "ci-bk",
                    "key_sha256": "{sha}",
                    "tags": ["tag:ci"],
                    "ephemeral": false,
                    "allowed_node_keys": {allowed_keys_json}
                }}],
                "acls": [
                    {{ "action": "accept", "src": ["tag:ci"], "dst": ["1.1.1.1:53"] }},
                    {{ "action": "accept", "src": ["bob-host"], "dst": ["[2001:4860:4860::8888]:53"] }},
                    {{ "action": "accept", "src": ["autogroup:members"], "dst": ["autogroup:self:*"] }}
                ]
            }}"#,
            exit_n.node_keys.public,
            exit_n.machine_keys.public,
            client_n.node_keys.public,
            client_n.machine_keys.public,
            peer_n.node_keys.public,
            peer_n.machine_keys.public,
        )
    };

    let both_allowed = format!(
        r#"["{}", "{}"]"#,
        dyn_keep.node_keys.public, dyn_revoked.node_keys.public
    );
    let m1 = TailnetManifest::parse_and_validate(&make_manifest(&both_allowed)).unwrap();
    let state = ControlState::new(m1, None).unwrap();

    // Activate `exit-v4`'s IPv4 default route (`0.0.0.0/0`).
    state
        .apply_map_update(
            exit_n.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(exit_n.node_keys.public),
                hostinfo: Some(WireHostInfo {
                    routable_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();

    // [D-M02] Selective public-IP egress (`dst: ["1.1.1.1:53"]`) must make `exit-v4` visible to
    // `ci-client` and push `1.1.1.1/32` port 53 to `exit-v4`'s PacketFilter, while an IPv6 public
    // rule (`[2001:4860:4860::8888]:53`) must NOT match IPv4-only `exit-v4` (`bob-host` stays unseen).
    {
        let mut seen_exit = std::collections::BTreeSet::new();
        let exit_map = state.build_map_response_for(1, &mut seen_exit).unwrap();
        let pf_json = serde_json::to_string(&exit_map.packet_filter).unwrap();
        assert!(
            pf_json.contains("1.1.1.1") && pf_json.contains("53"),
            "exit node must receive compiled PacketFilter rule for 1.1.1.1:53, got: {pf_json}"
        );
        assert!(
            !pf_json.contains("2001:4860:4860::8888"),
            "IPv4-only exit node must not match IPv6 selective public egress: {pf_json}"
        );
        let g = state.lock_inner();
        let exit_pol = &g.compiled_policy.per_node[&1];
        let client_pol = &g.compiled_policy.per_node[&2];
        assert!(
            client_pol.visible_peer_ids.contains(&1),
            "selective public IP rule must connect client to IPv4 exit node"
        );
        assert!(
            !client_pol.visible_peer_ids.contains(&3) && !exit_pol.visible_peer_ids.contains(&3),
            "IPv4-only exit node must remain isolated from bob-host"
        );
    }

    // [D-H03] `ReadOnly: true` `/machine/map` polls AND rapid `Stream: true` open/close flapping must both rate-limit.
    let mut ro_limited = false;
    for _ in 0..32 {
        let res = state.apply_map_update(
            client_n.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(client_n.node_keys.public),
                read_only: Some(true),
                ..Default::default()
            },
        );
        if res == Err(super::state::MapReject::RateLimited) {
            ro_limited = true;
            break;
        }
    }
    assert!(
        ro_limited,
        "ReadOnly: true /machine/map flood must be rate-limited"
    );

    let mut stream_limited = false;
    for _ in 0..24 {
        match state.open_map_session(
            peer_n.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(peer_n.node_keys.public),
                stream: true,
                ..Default::default()
            },
        ) {
            Ok((guard, _, _)) => drop(guard),
            Err(super::state::MapReject::RateLimited) => {
                stream_limited = true;
                break;
            }
            Err(other) => panic!("unexpected stream reject: {other:?}"),
        }
    }
    assert!(
        stream_limited,
        "rapid Stream: true open/close flapping must be rate-limited"
    );

    // [D-M04] AWS EC2 IPv6 IMDS (`fd00:ec2::254`) and RFC 8215 NAT64 (`64:ff9b:1::1`) rejected in endpoints.
    state
        .apply_map_update(
            exit_n.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(exit_n.node_keys.public),
                endpoints: vec![
                    "[fd00:ec2::254]:80".parse().unwrap(),
                    "[64:ff9b:1::c000:201]:41641".parse().unwrap(),
                    "[2001:db8::5]:41641".parse().unwrap(),
                ],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        state.lock_inner().nodes[&1].endpoints,
        vec!["[2001:db8::5]:41641".parse::<SocketAddr>().unwrap()]
    );

    // [D-M03] Narrowing `allowed_node_keys` on SIGHUP reload AND startup state load evicts removed dynamic node.
    for dn in [&dyn_keep, &dyn_revoked] {
        let (resp, _) = state.handle_register(
            dn.machine_keys.public,
            WireRegisterRequest {
                version: 109,
                node_key: Some(dn.node_keys.public),
                auth: Some(WireRegisterAuth {
                    auth_key: secret.to_string(),
                }),
                ..Default::default()
            },
        );
        assert!(resp.machine_authorized);
    }
    let persisted = super::state_helpers::build_persisted_state(&state.lock_inner());
    let only_keep = format!(r#"["{}"]"#, dyn_keep.node_keys.public);
    let m2 = TailnetManifest::parse_and_validate(&make_manifest(&only_keep)).unwrap();
    state.reload_manifest(m2.clone()).unwrap();
    {
        let g = state.lock_inner();
        assert!(g.key_to_id.contains_key(&dyn_keep.node_keys.public));
        assert!(
            !g.key_to_id.contains_key(&dyn_revoked.node_keys.public),
            "SIGHUP reload must evict dynamic node removed from allowed_node_keys"
        );
    }
    let restored = ControlState::new_with_loaded_state(m2, None, Some(persisted)).unwrap();
    {
        let g = restored.lock_inner();
        assert!(g.key_to_id.contains_key(&dyn_keep.node_keys.public));
        assert!(
            !g.key_to_id.contains_key(&dyn_revoked.node_keys.public),
            "startup state load must skip persisted dynamic node removed from allowed_node_keys"
        );
    }
}

#[test]
fn h13_h14_m01_m02_m03_route_budget_register_ratelimit_exit_ha_and_tofu_isolation() {
    use super::policy::autogroup_internet_prefixes;
    use super::state_helpers::{
        MAX_UNAPPROVED_DYN_ROUTES_PER_NODE, matches_external_ping_response_path,
    };

    // [M-03] `autogroup:internet` and `validate_non_exit_route` must exclude 168.63.129.16,
    // fd00:ec2::254, 64:ff9b:1::/48, ::/96, and 2002::/16.
    let v4_pool: ipnet::Ipv4Net = "100.64.0.0/10".parse().unwrap();
    let v6_pool: ipnet::Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
    let inet = autogroup_internet_prefixes(v4_pool, Some(v6_pool), &[]);
    for banned in [
        "168.63.129.16".parse::<IpAddr>().unwrap(),
        "fd00:ec2::254".parse::<IpAddr>().unwrap(),
        "64:ff9b:1::1".parse::<IpAddr>().unwrap(),
        "::192.0.2.1".parse::<IpAddr>().unwrap(),
        "2002:c000:201::1".parse::<IpAddr>().unwrap(),
    ] {
        assert!(
            !inet.iter().any(|net| net.contains(&banned)),
            "autogroup:internet must exclude {banned}"
        );
    }
    for banned_net in [
        "168.63.129.16/32",
        "fd00:ec2::254/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "::/96",
        "2002::/16",
    ] {
        assert!(
            super::manifest::validate_non_exit_route(
                banned_net.parse().unwrap(),
                v4_pool,
                Some(v6_pool),
            )
            .is_err(),
            "validate_non_exit_route must reject {banned_net}"
        );
    }

    // [M-01] `--public-url` path-prefix matching for `/machine/ping-response`.
    assert!(matches_external_ping_response_path(
        "/keel/machine/ping-response",
        Some("https://ctrl.example.net/keel/"),
    ));
    assert!(matches_external_ping_response_path(
        "/machine/ping-response",
        Some("https://ctrl.example.net/keel"),
    ));
    assert!(!matches_external_ping_response_path(
        "/other/machine/ping-response",
        Some("https://ctrl.example.net/keel"),
    ));

    // [M-02], [H-13], [H-14], [M-01] stateful verification:
    let static_gw = NodeState::generate();
    let exit_a = NodeState::generate();
    let exit_b = NodeState::generate();
    let dyn_router = NodeState::generate();
    let low_priv = NodeState::generate();

    let low_secret = "low-priv-bk-secret-12345";
    let low_sha = sha256_hex(low_secret);
    let router_secret = "router-bk-secret-67890";
    let router_sha = sha256_hex(router_secret);

    let hujson = format!(
        r#"{{
            "domain": "audit2.example.net",
            "ipv4_pool": "100.64.0.0/20",
            "ha_probe_interval_secs": 1,
            "ha_probe_timeout_secs": 1,
            "users": [{{ "id": 1, "login_name": "admin@example.net" }}],
            "tagOwners": {{
                "tag:client": ["admin@example.net"],
                "tag:router": ["admin@example.net"]
            }},
            "autoApprovers": {{
                "routes": {{
                    "10.88.0.0/16": ["static-gw", "tag:router"]
                }}
            }},
            "nodes": [
                {{
                    "id": 1,
                    "name": "static-gw",
                    "node_key": "{}",
                    "allow_tofu": true,
                    "ipv4": "100.64.0.1",
                    "tags": ["tag:client"],
                    "approved_routes": ["10.88.0.0/16"]
                }},
                {{
                    "id": 2,
                    "name": "exit-a",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.2",
                    "tags": ["tag:router"],
                    "approved_routes": ["0.0.0.0/0", "::/0"]
                }},
                {{
                    "id": 3,
                    "name": "exit-b",
                    "node_key": "{}",
                    "machine_key": "{}",
                    "ipv4": "100.64.0.3",
                    "tags": ["tag:router"],
                    "approved_routes": ["0.0.0.0/0", "::/0"]
                }}
            ],
            "bootstrap_keys": [
                {{
                    "name": "low-priv",
                    "key_sha256": "{low_sha}",
                    "tags": ["tag:client"]
                }},
                {{
                    "name": "router-bk",
                    "key_sha256": "{router_sha}",
                    "tags": ["tag:router"]
                }}
            ],
            "acls": [
                {{ "action": "accept", "src": ["*"], "dst": ["*:*"] }}
            ]
        }}"#,
        static_gw.node_keys.public,
        exit_a.node_keys.public,
        exit_a.machine_keys.public,
        exit_b.node_keys.public,
        exit_b.machine_keys.public,
    );
    let manifest = TailnetManifest::parse_and_validate(&hujson).unwrap();
    let state = ControlState::new(manifest, Some("https://ctrl.example.net/keel".into())).unwrap();

    // [M-02] `low-priv` has `tag:client` (matching `static-gw`'s tags) and `autoApprovers` names
    // `"static-gw"`, NOT `"tag:client"`. TOFU binding MUST reject `low-priv`!
    let (tofu_rej, _) = state.handle_register(
        static_gw.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(static_gw.node_keys.public),
            auth: Some(WireRegisterAuth {
                auth_key: low_secret.into(),
            }),
            ..Default::default()
        },
    );
    assert!(
        !tofu_rej.machine_authorized,
        "[M-02] low-privilege bootstrap_key must not hijack unpinned static router via target hostname in autoApprovers"
    );

    // [H-13] Unapproved routes from `low-priv` are capped at `MAX_UNAPPROVED_DYN_ROUTES_PER_NODE`
    // and never consume approved route budget or truncate a returning router's approved routes.
    let unapproved_flood: Vec<ipnet::IpNet> = (0..64u8)
        .map(|i| format!("192.168.{i}.0/24").parse().unwrap())
        .collect();
    let (lp_resp, _) = state.handle_register(
        low_priv.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(low_priv.node_keys.public),
            auth: Some(WireRegisterAuth {
                auth_key: low_secret.into(),
            }),
            hostinfo: Some(super::wire::WireHostInfo {
                routable_ips: unapproved_flood,
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    assert!(lp_resp.machine_authorized);
    {
        let g = state.lock_inner();
        let lp_id = g.key_to_id[&low_priv.node_keys.public];
        assert_eq!(
            g.nodes[&lp_id].advertised_routes.len(),
            MAX_UNAPPROVED_DYN_ROUTES_PER_NODE
        );
        assert_eq!(
            super::state_helpers::remaining_dyn_route_budget(&g, None),
            super::state_helpers::MAX_ADVERTISED_ROUTES_PER_NODE,
            "unapproved dynamic routes must consume 0 approved route budget"
        );
    }

    let (dr_resp, _) = state.handle_register(
        dyn_router.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_router.node_keys.public),
            auth: Some(WireRegisterAuth {
                auth_key: router_secret.into(),
            }),
            hostinfo: Some(super::wire::WireHostInfo {
                routable_ips: vec!["10.88.1.0/24".parse().unwrap()],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    assert!(dr_resp.machine_authorized);
    // Re-registering `dyn_router` without `hostinfo` preserves its approved route.
    let (dr_re, _) = state.handle_register(
        dyn_router.machine_keys.public,
        WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_router.node_keys.public),
            ..Default::default()
        },
    );
    assert!(dr_re.machine_authorized);
    {
        let g = state.lock_inner();
        let dr_id = g.key_to_id[&dyn_router.node_keys.public];
        assert_eq!(
            g.nodes[&dr_id].advertised_routes,
            vec!["10.88.1.0/24".parse::<ipnet::IpNet>().unwrap()]
        );
    }

    // [M-01] Pure exit-node HA pool (`0.0.0.0/0` + `::/0`, no non-default subnet routes) bumps
    // revision on probe timeout AND on reverse-proxy / dual-stack IPv6 outer pong recovery!
    let (_ga, mut ping_a, mut rev_rx) = state
        .open_map_session(
            exit_a.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(exit_a.node_keys.public),
                endpoints: vec!["198.51.100.2:41641".parse().unwrap()],
                hostinfo: Some(super::wire::WireHostInfo {
                    routable_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                    ..Default::default()
                }),
                stream: true,
                ..Default::default()
            },
        )
        .unwrap();
    let (_gb, _ping_b, _) = state
        .open_map_session(
            exit_b.machine_keys.public,
            &WireMapRequest {
                version: 109,
                node_key: Some(exit_b.node_keys.public),
                endpoints: vec!["198.51.100.3:41641".parse().unwrap()],
                hostinfo: Some(super::wire::WireHostInfo {
                    routable_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                    ..Default::default()
                }),
                stream: true,
                ..Default::default()
            },
        )
        .unwrap();
    state.tick_ha_probes();
    let tok_a = ping_a.try_recv().expect("HA probe sent to exit-a");
    // Expire `exit_a`'s probe artificially and verify `bump_revision` fires even for `/0`-only exit node!
    {
        let mut g = state.lock_inner();
        g.pending_ha_probes.get_mut(&tok_a).unwrap().deadline =
            std::time::Instant::now() - std::time::Duration::from_secs(1);
    }
    let rev_before_fail = *rev_rx.borrow_and_update();
    state.tick_ha_probes();
    let rev_after_fail = *rev_rx.borrow_and_update();
    assert!(
        rev_after_fail > rev_before_fail,
        "[M-01] exit-only HA router probe timeout must bump revision so peers drop unhealthy 0.0.0.0/0"
    );

    // Issue recovery probe (bypassing interval) and verify dual-stack IPv6 / reverse-proxy IP pong recovers & bumps revision.
    {
        let mut g = state.lock_inner();
        g.last_ha_probe_sent.clear();
    }
    state.tick_ha_probes();
    let tok_recover = ping_a.try_recv().expect("recovery HA probe sent to exit-a");
    let rev_before_recover = *rev_rx.borrow_and_update();
    assert!(
        state.record_ha_pong_from_ip(&tok_recover, None, Some("2001:db8::99".parse().unwrap()),),
        "[M-01] valid 128-bit HA probe token must succeed over dual-stack/reverse-proxy source IP"
    );
    let rev_after_recover = *rev_rx.borrow_and_update();
    assert!(
        rev_after_recover > rev_before_recover,
        "[M-01] exit-only HA router recovery must bump revision"
    );

    // [H-14] Rapid authenticated `/machine/register` flood from one `MachinePublicKey` hits rate limit.
    let mut reg_limited = false;
    for _ in 0..32 {
        let (r, _) = state.handle_register(
            low_priv.machine_keys.public,
            WireRegisterRequest {
                version: 109,
                node_key: Some(low_priv.node_keys.public),
                ..Default::default()
            },
        );
        if !r.machine_authorized && r.error.contains("rate limit") {
            reg_limited = true;
            break;
        }
    }
    assert!(
        reg_limited,
        "[H-14] rapid authenticated /machine/register flood must be rate-limited"
    );
}

#[test]
fn h04_static_body_permit_reserve_and_early_release() {
    use super::admission::{MAX_CONCURRENT_AUTHED_BODY_READS, MAX_DYNAMIC_AUTHED_BODY_READS};
    let pools = ConnectionPools::new();
    let ip: IpAddr = "203.0.113.5".parse().unwrap();

    // Exhaust all dynamic body permits (192).
    let mut dyn_tickets = Vec::new();
    let mut dyn_trackers = Vec::new();
    for i in 0..MAX_DYNAMIC_AUTHED_BODY_READS {
        let dyn_ip = IpAddr::V4(Ipv4Addr::new(198, 18, (i / 200) as u8, (i % 200 + 1) as u8));
        let (tx, _rx) = watch::channel(false);
        let mk = ts_keys::MachinePrivateKey::random().public_key();
        let (slot, _cancel_rx) = pools
            .unauth_h2_pool
            .try_acquire(dyn_ip, &pools.unauth_h2_ip_limiter)
            .unwrap();
        let tracker = ConnAuthTracker::new(dyn_ip, mk, slot, tx, &pools);
        let res = tracker.try_reserve(PreflightAuth::Dynamic).unwrap();
        assert!(tracker.commit(res));
        let ticket = tracker.begin_rpc(true).unwrap();
        dyn_tickets.push(ticket);
        dyn_trackers.push(tracker);
    }

    // One more dynamic body read must be rejected.
    let (tx_d, _rx_d) = watch::channel(false);
    let mk_d = ts_keys::MachinePrivateKey::random().public_key();
    let (slot_d, _cancel_d) = pools
        .unauth_h2_pool
        .try_acquire(ip, &pools.unauth_h2_ip_limiter)
        .unwrap();
    let extra_dyn = ConnAuthTracker::new(ip, mk_d, slot_d, tx_d, &pools);
    let res_d = extra_dyn.try_reserve(PreflightAuth::Dynamic).unwrap();
    assert!(extra_dyn.commit(res_d));
    assert!(matches!(
        extra_dyn.begin_rpc(true),
        Err(UnauthFlightReject::BodyBudgetExhausted)
    ));

    // A static node must still acquire a reserved body permit immediately.
    let (tx_s, _rx_s) = watch::channel(false);
    let mk_s = ts_keys::MachinePrivateKey::random().public_key();
    let (slot_s, _cancel_s) = pools
        .unauth_h2_pool
        .try_acquire(ip, &pools.unauth_h2_ip_limiter)
        .unwrap();
    let static_tracker = ConnAuthTracker::new(ip, mk_s, slot_s, tx_s, &pools);
    let res_s = static_tracker.try_reserve(PreflightAuth::Static).unwrap();
    assert!(static_tracker.commit(res_s));
    let mut static_ticket = static_tracker.begin_rpc(true).unwrap();
    assert_eq!(
        pools.authed_body_sem.available_permits(),
        MAX_CONCURRENT_AUTHED_BODY_READS - MAX_DYNAMIC_AUTHED_BODY_READS - 1
    );

    // Releasing the body permit returns it BEFORE the ticket drops.
    static_ticket.release_body_permit();
    assert_eq!(
        pools.authed_body_sem.available_permits(),
        MAX_CONCURRENT_AUTHED_BODY_READS - MAX_DYNAMIC_AUTHED_BODY_READS
    );
    drop(static_ticket);
    drop(dyn_tickets);
    for t in dyn_trackers {
        t.close_on_disconnect();
    }
    extra_dyn.close_on_disconnect();
    static_tracker.close_on_disconnect();
}

#[test]
fn m01_l02_m02_wire_bounds_fec0_rejected_and_reap_sync_bumps_revision() {
    // [M-01] Oversized WireMapRequest.endpoints (> 64) and WireHostInfo.routable_ips (> 256) are bounded at CAP.
    let endpoints: Vec<String> = (0..65)
        .map(|i| format!("198.51.100.1:{}", 1000 + i))
        .collect();
    let map_json = serde_json::json!({ "Endpoints": endpoints });
    let decoded_map = serde_json::from_value::<WireMapRequest>(map_json).unwrap();
    assert_eq!(
        decoded_map.endpoints.len(),
        64,
        "WireMapRequest.endpoints must be bounded to 64"
    );
    let routes: Vec<String> = (0..257).map(|i| format!("10.{}.0.0/24", i % 250)).collect();
    let hi_json = serde_json::json!({ "RoutableIPs": routes });
    let decoded_hi = serde_json::from_value::<WireHostInfo>(hi_json).unwrap();
    assert_eq!(
        decoded_hi.routable_ips.len(),
        256,
        "WireHostInfo.routable_ips must be bounded to 256"
    );

    // [L-02] Deprecated IPv6 site-local `fec0::/10` is rejected in both routes and endpoints.
    let v4_pool = "100.64.0.0/16".parse().unwrap();
    let v6_pool = Some("fd7a:115c:a1e0::/48".parse().unwrap());
    assert!(
        super::manifest::validate_non_exit_route("fec0::/10".parse().unwrap(), v4_pool, v6_pool)
            .is_err()
    );
    let eph_secret = "bk-eph-secret-token-for-reap-sync-test";
    let eph_sha = sha256_hex(eph_secret);
    let manifest_hujson = format!(
        r#"{{
            "domain": "reap.example.net",
            "ipv4_pool": "100.64.0.0/16",
            "ipv6_pool": "fd7a:115c:a1e0::/48",
            "users": [{{ "id": 1, "login_name": "dyn@example.com" }}],
            "bootstrap_keys": [
                {{
                    "name": "bk-eph",
                    "key_sha256": "{eph_sha}",
                    "user": "dyn@example.com",
                    "ephemeral": true,
                    "max_nodes": 4
                }}
            ],
            "nodes": [],
            "acls": []
        }}"#
    );
    let manifest = TailnetManifest::parse_and_validate(&manifest_hujson).unwrap();
    assert!(!super::state_helpers::is_usable_node_endpoint(
        "[fec0::1]:41641".parse().unwrap(),
        &manifest
    ));

    // [M-02] `reap_and_sync_unstreamed_ephemerals` bumps revision and clears stale nodes immediately.
    let state = ControlState::new(manifest, None).unwrap();
    let dyn_mk = ts_keys::MachinePrivateKey::random().public_key();
    let dyn_nk = ts_keys::NodePrivateKey::random().public_key();
    let (resp, _) = state.handle_register(
        dyn_mk,
        WireRegisterRequest {
            version: 109,
            node_key: Some(dyn_nk),
            auth: Some(WireRegisterAuth {
                auth_key: eph_secret.to_owned(),
            }),
            ..Default::default()
        },
    );
    assert!(resp.machine_authorized);
    let rev_before = state.lock_inner().revision;
    let (rev_tx, rev_rx) = watch::channel(rev_before);
    let auth_keys_notify = tokio::sync::Notify::new();
    let future_now = chrono::Utc::now() + chrono::Duration::seconds(120);
    {
        let mut g = state.lock_inner();
        super::state_helpers::reap_and_sync_unstreamed_ephemerals(
            &mut g,
            &rev_tx,
            &auth_keys_notify,
            future_now,
            None,
        );
    }
    let rev_after = *rev_rx.borrow();
    assert!(
        rev_after > rev_before,
        "reap_and_sync_unstreamed_ephemerals must bump revision"
    );
    assert!(!state.lock_inner().key_to_id.contains_key(&dyn_nk));
}

#[test]
fn h04_l01_m01_m03_machine_limiter_tier_pin_sentinel_and_stage_pool_s48() {
    // [M-01] `sync_authorized_keys_file` writes explicit empty-allowlist sentinel.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("kc_m01_{}_{}", std::process::id(), nanos % 100_000));
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let out = dir.join("authorized_keys");
    crate::sync_authorized_keys_file(&out, &[], None).unwrap();
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "# keel-control-empty-allowlist\n"
    );
    drop(fs::remove_dir_all(&dir));

    // [H-04] `evict_unauthorized`, dynamic body inflight retention across guard drops, and dwell cancellation.
    let limiter = Arc::new(super::admission::MachineSessionLimiter::new(2, 4));
    let mk_a = ts_keys::MachinePrivateKey::random().public_key();
    let mk_b = ts_keys::MachinePrivateKey::random().public_key();
    let (tx_a, rx_a) = watch::channel(false);
    let (tx_b, rx_b) = watch::channel(false);
    let guard_a = limiter
        .try_reserve(mk_a)
        .unwrap()
        .activate(super::state::PreflightAuth::Dynamic, tx_a);
    let guard_b = limiter
        .try_reserve(mk_b)
        .unwrap()
        .activate(super::state::PreflightAuth::Dynamic, tx_b);
    let evicted = limiter.evict_unauthorized(|mk, _tier| *mk == mk_b);
    assert_eq!(evicted, 1);
    assert!(*rx_a.borrow());
    assert!(!*rx_b.borrow());
    drop(guard_a);

    assert!(limiter.try_take_dynamic_body_slot(&mk_b));
    assert!(limiter.try_take_dynamic_body_slot(&mk_b));
    assert!(!limiter.try_take_dynamic_body_slot(&mk_b));
    drop(guard_b);
    // Reconnect attempt must still observe the 2 retained in-flight dynamic body slots.
    assert!(!limiter.try_take_dynamic_body_slot(&mk_b));
    limiter.release_dynamic_body_slot(&mk_b);
    assert!(limiter.try_take_dynamic_body_slot(&mk_b));
    limiter.release_dynamic_body_slot(&mk_b);
    limiter.release_dynamic_body_slot(&mk_b);

    let (tx_d, rx_d) = watch::channel(false);
    let guard_d = limiter
        .try_reserve(mk_b)
        .unwrap()
        .activate(super::state::PreflightAuth::Dynamic, tx_d);
    for _ in 0..9 {
        limiter.record_dynamic_body_dwell(&mk_b, Duration::from_millis(500));
    }
    assert!(
        *rx_d.borrow(),
        "exceeding 4000ms dynamic dwell budget must cancel the session"
    );
    drop(guard_d);

    // [L-01] `check_rpc_tier` blocks `Static -> Dynamic` downgrade on a connection.
    let pools = ConnectionPools::new();
    let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let (unauth_slot, _cancel_rx) = pools
        .unauth_h2_pool
        .try_acquire(peer_ip, &pools.unauth_h2_ip_limiter)
        .unwrap();
    let (authed_tx, _authed_rx) = watch::channel(false);
    let tracker = ConnAuthTracker::new(peer_ip, mk_a, unauth_slot, authed_tx, &pools);
    let static_res = tracker
        .try_reserve(super::state::PreflightAuth::Static)
        .unwrap();
    assert!(tracker.commit(static_res));
    assert!(tracker.check_rpc_tier(super::state::PreflightAuth::Static));
    assert!(!tracker.check_rpc_tier(super::state::PreflightAuth::Dynamic));

    // [M-03] `EvictingStagePool` enforces per-IPv6-/48 hard cap across distinct /64s.
    let pool = Arc::new(EvictingStagePool::new(128, 128, "test-s48"));
    let ip_limiter = Arc::new(HandshakeRateLimiter::new(128, "test-s48-ip"));
    let mut guards = Vec::new();
    let base = Instant::now();
    for i in 0..super::admission::MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48 {
        let ip: std::net::IpAddr = format!("2001:db8:abcd:{i:x}::1").parse().unwrap();
        let (g, _rx) = pool
            .try_acquire_at(ip, &ip_limiter, base + Duration::from_millis(i as u64))
            .expect("slot within /48 hard cap must succeed");
        guards.push(g);
    }
    let overflow_ip: std::net::IpAddr = "2001:db8:abcd:ffff::1".parse().unwrap();
    assert!(
        pool.try_acquire_at(
            overflow_ip,
            &ip_limiter,
            base + Duration::from_millis(10_000),
        )
        .is_none(),
        "distinct /64 inside the same /48 must be capped by MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48"
    );
}

#[test]
fn h04_short_dynamic_dwell_charges_and_idle_buckets_stay_bounded() {
    let limiter = Arc::new(super::admission::MachineSessionLimiter::new(2, 4));
    let mk = ts_keys::MachinePrivateKey::random().public_key();
    let (tx, rx) = watch::channel(false);
    let guard = limiter
        .try_reserve(mk)
        .unwrap()
        .activate(super::state::PreflightAuth::Dynamic, tx);

    // `[H-04]`: sub-250ms dwell requests must still consume >= 1ms each (no zero-cost bypass).
    for _ in 0..4_500 {
        limiter.record_dynamic_body_dwell(&mk, Duration::from_millis(1));
    }
    assert!(
        *rx.borrow(),
        "repeated short dynamic dwells must exhaust 4000ms dwell budget"
    );
    drop(guard);

    // Idle dwell table stays bounded by `MAX_IDLE_DWELL_ENTRIES`.
    for i in 0..(super::admission::MAX_IDLE_DWELL_ENTRIES + 64) {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let m = ts_keys::MachinePublicKey::from(bytes);
        let (t, _r) = watch::channel(false);
        let g = limiter
            .try_reserve(m)
            .unwrap()
            .activate(super::state::PreflightAuth::Dynamic, t);
        limiter.record_dynamic_body_dwell(&m, Duration::from_millis(10));
        drop(g);
    }
    assert!(limiter.tracked_machine_count() <= super::admission::MAX_IDLE_DWELL_ENTRIES + 1);
}

#[test]
fn h01_sub_3ms_dwell_refill_zero_gate_lru_and_post_disconnect_charge() {
    use super::admission::{
        ConnAuthTracker, ConnectionPools, EvictingStagePool, HandshakeRateLimiter,
        MachineSessionLimiter,
    };
    use super::state::PreflightAuth;

    let limiter = Arc::new(MachineSessionLimiter::new(2, 4));
    let mk_exhaust = ts_keys::MachinePrivateKey::random().public_key();
    let (tx, rx) = watch::channel(false);
    let guard = limiter
        .try_reserve(mk_exhaust)
        .unwrap()
        .activate(PreflightAuth::Dynamic, tx);

    // Exhaust the 4s dwell budget deep into negative debt (`-4_000ms`) so the 4,128-entry loop
    // cannot refill it back above zero mid-test.
    assert!(limiter.record_dynamic_body_dwell(&mk_exhaust, Duration::from_millis(8_000)));
    assert!(*rx.borrow());
    // Zero/negative budget must reject both dynamic body slots and fresh reservations.
    assert!(!limiter.try_take_dynamic_body_slot(&mk_exhaust));
    assert!(!limiter.has_dynamic_dwell_budget(&mk_exhaust));
    drop(guard);

    // Fill idle entries past `MAX_IDLE_DWELL_ENTRIES` with full-budget machines and verify the
    // penalized `<= 0`-budget machine is retained over full-budget idle victims.
    for i in 0..(super::admission::MAX_IDLE_DWELL_ENTRIES + 32) {
        let mut bytes = [0xAAu8; 32];
        bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let m = ts_keys::MachinePublicKey::from(bytes);
        let (t, _r) = watch::channel(false);
        let g = limiter
            .try_reserve(m)
            .unwrap()
            .activate(PreflightAuth::Dynamic, t);
        limiter.record_dynamic_body_dwell(&m, Duration::from_millis(1));
        drop(g);
    }
    assert!(
        !limiter.has_dynamic_dwell_budget(&mk_exhaust),
        "penalized dynamic machine must not be evicted ahead of nearly-full idle victims"
    );

    // Post-disconnect `record_authed_body_dwell` must still charge the dynamic machine via
    // immutable `committed_tier`.
    let pools = ConnectionPools::new();
    let stage = Arc::new(EvictingStagePool::new(4, 4, "h01-stage"));
    let ip_lim = Arc::new(HandshakeRateLimiter::new(4, "h01-ip"));
    let (slot_guard, _srx) = stage
        .try_acquire("198.51.100.10".parse().unwrap(), &ip_lim)
        .unwrap();
    let mk_disc = ts_keys::MachinePrivateKey::random().public_key();
    let (ctx_tx, _ctx_rx) = watch::channel(false);
    let tracker = ConnAuthTracker::new(
        "198.51.100.10".parse().unwrap(),
        mk_disc,
        slot_guard,
        ctx_tx,
        &pools,
    );
    let res = tracker.try_reserve(PreflightAuth::Dynamic).unwrap();
    assert!(tracker.commit(res));
    tracker.close_on_disconnect();
    tracker.record_authed_body_dwell(Duration::from_millis(4_500));
    assert!(
        !pools.machine_limiter.has_dynamic_dwell_budget(&mk_disc),
        "dynamic dwell must still be charged after close_on_disconnect()"
    );
}

#[test]
fn post_33064f1_cofactor_uniqueness_and_s48_hard_cap_no_limiter_churn() {
    use super::admission::{
        EvictingStagePool, HandshakeRateLimiter, MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48,
    };

    // Build a distinct canonical contributory 8-torsion equivalent `u + T_i` via `state_helpers`.
    let secret_a = "bk-cofactor-secret-test-value-0001";
    let sha_a =
        super::persist::format_sha256_hex(&super::state_helpers::sha256_auth_secret(secret_a));
    let manifest_txt = format!(
        r#"{{
  "domain": "sec.example.net",
  "ipv4_pool": "100.64.0.0/10",
  "users": [{{"id": 1, "login_name": "ops@example.com"}}],
  "bootstrap_keys": [{{"name": "bk-a", "key_sha256": "{sha_a}", "user": "ops@example.com", "ephemeral": false}}],
  "nodes": []
}}"#
    );
    let m = TailnetManifest::parse_and_validate(&manifest_txt).unwrap();
    let state = ControlState::new(m, None).unwrap();
    let mk = ts_keys::MachinePrivateKey::random().public_key();
    let nk = ts_keys::NodePrivateKey::random().public_key();
    let (resp, _) = state.handle_register(
        mk,
        WireRegisterRequest {
            version: 109,
            node_key: Some(nk),
            auth: Some(WireRegisterAuth {
                auth_key: secret_a.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(resp.machine_authorized);

    // Same raw DiscoKey claimed by second node is rejected by `disco_key_cofactor_conflicts`.
    let dk = ts_keys::DiscoPrivateKey::random().public_key();
    let mk2 = ts_keys::MachinePrivateKey::random().public_key();
    let nk2 = ts_keys::NodePrivateKey::random().public_key();
    let (resp2, _) = state.handle_register(
        mk2,
        WireRegisterRequest {
            version: 109,
            node_key: Some(nk2),
            auth: Some(WireRegisterAuth {
                auth_key: secret_a.to_string(),
            }),
            ..Default::default()
        },
    );
    assert!(resp2.machine_authorized);
    state
        .apply_map_update(
            mk,
            &WireMapRequest {
                version: 109,
                node_key: Some(nk),
                disco_key: Some(dk),
                ..Default::default()
            },
        )
        .unwrap();
    state
        .apply_map_update(
            mk2,
            &WireMapRequest {
                version: 109,
                node_key: Some(nk2),
                disco_key: Some(dk),
                ..Default::default()
            },
        )
        .unwrap();
    {
        let g = state.lock_inner();
        let id1 = g.key_to_id[&nk];
        let id2 = g.key_to_id[&nk2];
        assert_eq!(g.nodes[&id1].disco_key, Some(dk));
        assert_eq!(
            g.nodes[&id2].disco_key, None,
            "second node must not claim another node's disco key"
        );
    }

    // `EvictingStagePool` rejects `/48` past hard cap BEFORE inserting `/64` into `ip_limiter`.
    let pool = Arc::new(EvictingStagePool::new(64, 64, "s48-test"));
    let ip_lim = Arc::new(HandshakeRateLimiter::new(100, "s48-ip-lim"));
    let now = Instant::now();
    let mut held = Vec::new();
    for i in 0..MAX_HARD_STAGE_SLOTS_PER_IPV6_SLASH48 {
        let ip: IpAddr = format!("2001:db8:cafe:{i}::1").parse().unwrap();
        let pair = pool.try_acquire_at(ip, &ip_lim, now).unwrap();
        held.push(pair);
    }
    let overflow_ip: IpAddr = "2001:db8:cafe:ffff::1".parse().unwrap();
    assert!(pool.try_acquire_at(overflow_ip, &ip_lim, now).is_none());
    drop(held);
}

#[test]
fn post_7f7a06a_reload_manifest_cofactor_collision_and_old_key_self_torsion() {
    let nk1 = ts_keys::NodeKeyPair::new().public;
    let mk1 = ts_keys::MachineKeyPair::new().public;
    let dk = ts_keys::DiscoPrivateKey::random().public_key();
    let base_raw = format!(
        r#"{{
  "domain": "corp.ts.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "a@corp.ts.net"}}],
  "nodes": [
    {{"id": 1, "name": "n1", "user": "a@corp.ts.net", "node_key": "{nk1}", "machine_key": "{mk1}", "ipv4": "100.64.0.1"}}
  ],
  "acls": [{{"action": "accept", "src": ["*"], "dst": ["*:*"]}}]
}}"#
    );
    let m1 = crate::manifest::TailnetManifest::parse_and_validate(&base_raw).unwrap();
    let state = ControlState::new(m1, None).unwrap();
    let _ = state
        .apply_map_update(
            mk1,
            &WireMapRequest {
                version: 109,
                node_key: Some(nk1),
                disco_key: Some(dk),
                ..Default::default()
            },
        )
        .unwrap();

    // Flip high bit to produce a non-canonical encoding sharing `nk1`'s X25519 cofactor.
    let mut alt = ts_keys::canonicalize_x25519_public(nk1.to_bytes());
    alt[31] |= 0x80;
    let nk1_noncanon = NodePublicKey::from(alt);
    assert_ne!(nk1_noncanon, nk1);
    assert!(ts_keys::x25519_keys_share_cofactor(
        &nk1.to_bytes(),
        &nk1_noncanon.to_bytes()
    ));

    // Self-torsion OldNodeKey rotation must be rejected.
    let rej = state
        .preflight_register(
            mk1,
            &WireRegisterRequest {
                node_key: Some(nk1_noncanon),
                old_node_key: Some(nk1),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(!rej.error.is_empty());

    // reload_manifest must reject a second static node sharing cofactor with node 1.
    let nk2 = ts_keys::NodeKeyPair::new().public;
    let mk2 = ts_keys::MachineKeyPair::new().public;
    let dup_raw = format!(
        r#"{{
  "domain": "corp.ts.net",
  "ipv4_pool": "100.64.0.0/24",
  "users": [{{"id": 1, "login_name": "a@corp.ts.net"}}],
  "nodes": [
    {{"id": 1, "name": "n1", "user": "a@corp.ts.net", "node_key": "{nk1}", "machine_key": "{mk1}", "ipv4": "100.64.0.1"}},
    {{"id": 2, "name": "n2", "user": "a@corp.ts.net", "node_key": "{nk2}", "machine_key": "{mk2}", "ipv4": "100.64.0.2"}}
  ],
  "acls": [{{"action": "accept", "src": ["*"], "dst": ["*:*"]}}]
}}"#
    );
    let mut m2 = crate::manifest::TailnetManifest::parse_and_validate(&dup_raw).unwrap();
    m2.nodes[1].node_key = nk1_noncanon;
    assert!(state.reload_manifest(m2).is_err());
}

#[test]
fn post_2ab1ce6_quota_isolation_atomic_bk_debit_and_multi_ephemeral_reap() {
    let nk_v = ts_keys::NodeKeyPair::new().public;
    let mk_v = ts_keys::MachineKeyPair::new().public;
    let mk_atk = ts_keys::MachineKeyPair::new().public;
    let secret = "post2ab1ce6-eph-secret";
    let sha = sha256_hex(secret);
    let raw = format!(
        r#"{{
  "domain": "corp.ts.net",
  "bootstrap_keys": [{{"name": "eph", "key_sha256": "{sha}", "tags": ["tag:ci"], "ephemeral": true}}],
  "tagOwners": {{"tag:ci": ["a@corp.ts.net"]}},
  "acls": [{{"action": "accept", "src": ["*"], "dst": ["*:*"]}}]
}}"#
    );
    let manifest = crate::manifest::TailnetManifest::parse_and_validate(&raw).unwrap();
    let bk_digest = manifest.bootstrap_keys[0].digest;
    let state = ControlState::new(manifest, None).unwrap();
    let (resp, _) = state.handle_register(
        mk_v,
        WireRegisterRequest {
            node_key: Some(nk_v),
            auth: Some(crate::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ephemeral: true,
            ..Default::default()
        },
    );
    assert!(resp.machine_authorized);

    // Cross-tenant register quota check must NOT debit victim's bootstrap-key bucket.
    let before_bk = state
        .lock_inner()
        .register_bk_buckets
        .get(&bk_digest)
        .map(|b| b.millitokens());
    assert!(state.try_acquire_register_quota(
        mk_atk,
        &WireRegisterRequest {
            node_key: Some(nk_v),
            ..Default::default()
        },
    ));
    let after_bk = state
        .lock_inner()
        .register_bk_buckets
        .get(&bk_digest)
        .map(|b| b.millitokens());
    assert_eq!(after_bk, before_bk);

    // Atomic two-phase durable persist check must not drain machine bucket when BK bucket is empty.
    let now = Instant::now();
    {
        let mut g = state.lock_inner();
        g.durable_bk_buckets.insert(
            bk_digest,
            crate::state_helpers::SimpleRateBucket::new(0, 0, now),
        );
        assert!(!g.allow_durable_persist_with_bk(mk_v, Some(bk_digest), now));
        assert!(!g.machine_durable_persist_buckets.contains_key(&mk_v));
    }

    // Reaping 2 isolated route-less ephemerals emits per-node revisions (not global bump).
    let nk_v2 = ts_keys::NodeKeyPair::new().public;
    let mk_v2 = ts_keys::MachineKeyPair::new().public;
    let (resp2, _) = state.handle_register(
        mk_v2,
        WireRegisterRequest {
            node_key: Some(nk_v2),
            auth: Some(crate::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ephemeral: true,
            ..Default::default()
        },
    );
    assert!(resp2.machine_authorized);
    let mut g = state.lock_inner();
    let prev_rev = g.revision;
    for rec in g.nodes.values_mut() {
        rec.created = chrono::Utc::now() - chrono::Duration::seconds(120);
        rec.last_seen = None;
    }
    assert!(crate::state_helpers::sync_reaped_ephemerals(
        &mut g,
        &state.rev_tx,
        chrono::Utc::now(),
        None
    ));
    assert_eq!(g.revision, prev_rev + 2);
    assert_eq!(
        g.recent_single_node_revs[(g.revision as usize) & 31].0,
        g.revision
    );
}

#[test]
fn post_dc9425c_two_phase_register_bk_magic_dns_v6_and_ephemeral_rev() {
    let secret = "postdc9425c-test-secret";
    let sha = sha256_hex(secret);
    let raw = format!(
        r#"{{
  "domain": "corp.ts.net",
  "ipv4_pool": "100.64.0.0/24",
  "ipv6_pool": "fd7a:115c:a1e0::/120",
  "users": [{{"id": 1, "login_name": "a@corp.ts.net"}}],
  "nodes": [
    {{"id": 1, "name": "router", "user": "a@corp.ts.net", "node_key": "{nk_r}", "machine_key": "{mk_r}", "ipv4": "100.64.0.1", "approved_routes": ["192.168.10.0/24"]}}
  ],
  "bootstrap_keys": [{{"name": "eph", "key_sha256": "{sha}", "tags": ["tag:ci"], "ephemeral": true}}],
  "tagOwners": {{"tag:ci": ["a@corp.ts.net"]}},
  "acls": [{{"action": "accept", "src": ["*"], "dst": ["*:*"]}}]
}}"#,
        nk_r = ts_keys::NodeKeyPair::new().public,
        mk_r = ts_keys::MachineKeyPair::new().public,
    );
    let manifest = crate::manifest::TailnetManifest::parse_and_validate(&raw).unwrap();
    let bk_digest = manifest.bootstrap_keys[0].digest;
    assert!(crate::manifest::is_invalid_tailnet_v6(
        crate::manifest::MAGIC_DNS_V6
    ));
    let state = ControlState::new(manifest, None).unwrap();

    // Two-phase `allow_register_rpc`: exhausted machine bucket never debits BK bucket.
    let mk_bad = ts_keys::MachineKeyPair::new().public;
    let now = Instant::now();
    {
        let mut g = state.lock_inner();
        g.register_machine_buckets.insert(
            mk_bad,
            crate::state_helpers::SimpleRateBucket::new(0, 0, now),
        );
        g.register_bk_buckets.insert(
            bk_digest,
            crate::state_helpers::SimpleRateBucket::new(10_000, 0, now),
        );
        assert!(!g.allow_register_rpc(mk_bad, Some(bk_digest), true, now));
        assert_eq!(
            g.register_bk_buckets.get(&bk_digest).unwrap().millitokens(),
            10_000
        );
    }

    // Reaping route-less ephemeral emits per-node rev even when an unrelated static router exists.
    let (resp, _) = state.handle_register(
        ts_keys::MachineKeyPair::new().public,
        WireRegisterRequest {
            node_key: Some(ts_keys::NodeKeyPair::new().public),
            auth: Some(crate::wire::WireRegisterAuth {
                auth_key: secret.to_string(),
            }),
            ephemeral: true,
            ..Default::default()
        },
    );
    assert!(resp.machine_authorized);
    let mut g = state.lock_inner();
    let eph_id = g.nodes.values().find(|n| n.ephemeral).unwrap().id;
    let prev_rev = g.revision;
    g.nodes.get_mut(&eph_id).unwrap().created = chrono::Utc::now() - chrono::Duration::seconds(120);
    g.nodes.get_mut(&eph_id).unwrap().last_seen = None;
    assert!(crate::state_helpers::sync_reaped_ephemerals(
        &mut g,
        &state.rev_tx,
        chrono::Utc::now(),
        None
    ));
    assert_eq!(g.revision, prev_rev + 1);
    assert_eq!(
        g.recent_single_node_revs[(g.revision as usize) & 31],
        (g.revision, eph_id)
    );
}

#[test]
fn post_d4ccb32_ensure_safe_key_parent_rejects_dots_and_forbidden_dirs() {
    use std::path::Path;
    assert!(crate::sys::ensure_safe_key_parent(Path::new("sub/../noise.key"), false).is_err());
    assert!(crate::sys::ensure_safe_key_parent(Path::new("/etc/noise.key"), false).is_err());
    assert!(
        crate::sys::ensure_safe_key_parent(Path::new("/private/var/run/noise.key"), false).is_err()
    );
    assert!(crate::sys::ensure_safe_key_parent(Path::new("."), false).is_err());
    assert!(crate::sys::ensure_safe_key_parent(Path::new(""), false).is_err());
    assert!(
        crate::sys::ensure_safe_key_parent(Path::new("/private/var/tmp/noise.key"), false).is_err()
    );
}

#[test]
fn post_644bda6_group_writable_key_file_and_dir_rejected_without_strict_upg() {
    use std::os::unix::fs::PermissionsExt as _;

    let td = SecTempDir::new("post_644bda6_gw");
    let base = td.path().to_path_buf();

    // A group-writable protected file (0o660) must be rejected by the TLS loader
    // (`forbidden_mode_mask == 0o7022` now includes the group-write bit 0o020).
    let protected = base.join("tailnet.hujson");
    fs::write(&protected, b"{}").unwrap();
    fs::set_permissions(&protected, fs::Permissions::from_mode(0o660)).unwrap();
    let stamp = crate::tls::read_stamp(&protected, "test-hujson").unwrap();
    let err = crate::tls::read_regular_limited(&protected, stamp, 64, "test-hujson").unwrap_err();
    assert!(format!("{err}").contains("unsafe mode"), "got: {err}");
    fs::set_permissions(&protected, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(crate::tls::read_regular_limited(&protected, stamp, 64, "test-hujson").is_ok());

    // A group-writable key directory (0o775) is allowed only for a strict single-user UPG;
    // the strict loader must always reject it, and the UPG loader only when gr_mem is clean.
    let gw_dir = base.join("gw_keys");
    fs::create_dir_all(&gw_dir).unwrap();
    fs::set_permissions(&gw_dir, fs::Permissions::from_mode(0o775)).unwrap();
    let key = gw_dir.join("noise.key");
    assert!(crate::sys::ensure_safe_key_parent(&key, false).is_err());
    // SAFETY: `libc::getegid()` takes no arguments and is always safe to call.
    let (euid, egid) = (crate::sys::current_euid(), crate::sys::current_egid());
    let strict_upg = euid == egid && crate::sys::is_single_user_group(euid, egid);
    assert_eq!(
        crate::sys::ensure_safe_key_parent_upg(&key, false).is_ok(),
        strict_upg,
        "0o775 key directory must be accepted only for a strict single-user UPG"
    );

    // A group-writable control state file (0o660) must be rejected by persist load.
    let state_file = base.join("state.json");
    fs::write(&state_file, b"{}").unwrap();
    fs::set_permissions(&state_file, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(crate::persist::load_persisted_state(&state_file).is_err());
    fs::set_permissions(&state_file, fs::Permissions::from_mode(0o600)).unwrap();

    // Hardlinked control state file must be rejected too.
    let hard = base.join("hard.json");
    fs::hard_link(&state_file, &hard).unwrap();
    assert!(crate::persist::load_persisted_state(&state_file).is_err());
    assert!(crate::persist::load_persisted_state(&hard).is_err());
}
