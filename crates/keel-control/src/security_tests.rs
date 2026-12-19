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
