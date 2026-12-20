use super::*;

/// A substantive (non-keep-alive) response with the given session handle + seq.
fn update(handle: Option<&str>, seq: i64) -> StateUpdate {
    update_ka(handle, seq, false)
}

/// A response with an explicit keep-alive flag, for the backoff-reset gate tests.
fn update_ka(handle: Option<&str>, seq: i64, keep_alive: bool) -> StateUpdate {
    StateUpdate {
        session_handle: handle.map(ToOwned::to_owned),
        seq,
        keep_alive,
        new_map_session: false,
        derp: None,
        node: None,
        peer_update: None,
        peer_patches: Vec::new(),
        user_profiles: Vec::new(),
        ping: None,
        packetfilter: None,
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
    }
}

#[test]
fn advance_session_captures_handle_and_seq() {
    let mut session = MapSession::default();

    advance_session(&mut session, &update(Some("sess-1"), 5));

    assert_eq!(session.handle, "sess-1");
    assert_eq!(session.seq, 5);
}

#[test]
fn advance_session_keepalive_preserves_cursor() {
    let mut session = MapSession {
        handle: "sess-1".to_owned(),
        seq: 7,
    };

    // Keep-alive: no handle, seq == 0. The cursor must not regress.
    advance_session(&mut session, &update(None, 0));

    assert_eq!(session.handle, "sess-1");
    assert_eq!(session.seq, 7);
}

#[test]
fn advance_session_resets_seq_on_new_handle() {
    let mut session = MapSession {
        handle: "sess-1".to_owned(),
        seq: 42,
    };

    // Control started a fresh session: a new handle must reset seq so we never carry a stale
    // cursor from the prior session.
    advance_session(&mut session, &update(Some("sess-2"), 0));

    assert_eq!(session.handle, "sess-2");
    assert_eq!(session.seq, 0);
}

#[test]
fn advance_session_same_handle_keeps_seq() {
    let mut session = MapSession {
        handle: "sess-1".to_owned(),
        seq: 10,
    };

    // Re-issuing the same handle (not a new session) must not reset the cursor.
    advance_session(&mut session, &update(Some("sess-1"), 0));

    assert_eq!(session.handle, "sess-1");
    assert_eq!(session.seq, 10);
}

/// The backoff-reset gate keys on the `KeepAlive` flag, NOT on `seq`. A bare keep-alive must NOT
/// flag progress (else a keep-alive-only-then-close server pins the backoff at the bottom — the
/// deviation this fixes). A substantive netmap MUST reset **even when its `seq` is 0** — a
/// control plane without map-session resumption (e.g. Headscale) leaves `seq == 0` on every
/// response including full netmaps, so gating on `seq` would never reset the backoff against a
/// healthy such server (a silent regression worse than the original bug). Mirrors Go, which
/// classifies keep-alives solely by the `KeepAlive` bool and resets on every non-keep-alive
/// netmap (`UpdateFullNetmap`), never consulting `seq`.
#[test]
fn backoff_reset_keys_on_keepalive_not_seq() {
    // Keep-alives never reset, regardless of seq or handle.
    assert!(
        !frame_resets_backoff(&update_ka(None, 0, true)),
        "a keep-alive must not reset the backoff"
    );
    assert!(
        !frame_resets_backoff(&update_ka(Some("sess-1"), 0, true)),
        "a session-opening keep-alive must not reset the backoff"
    );

    // Substantive responses reset — INCLUDING seq == 0 (the Headscale / no-resumption case).
    // This is the regression guard: gating on `seq != 0` would FAIL this assertion.
    assert!(
        frame_resets_backoff(&update_ka(None, 0, false)),
        "a substantive netmap with seq==0 (Headscale-style) MUST reset the backoff"
    );
    assert!(
        frame_resets_backoff(&update_ka(Some("sess-1"), 0, false)),
        "a session-opening substantive netmap with seq==0 MUST reset the backoff"
    );
    // And the seq-bearing (SaaS resume-cursor) case still resets.
    assert!(
        frame_resets_backoff(&update_ka(Some("sess-1"), 1, false)),
        "a substantive response with a resume cursor (seq==1) must reset the backoff"
    );
}

#[test]
fn advance_session_rejects_overlong_handle() {
    let mut session = MapSession::default();
    let huge = "a".repeat(MAX_SESSION_HANDLE_LEN + 1);

    advance_session(&mut session, &update(Some(&huge), 3));

    // The handle is rejected (cursor handle stays empty); seq still advances.
    assert_eq!(session.handle, "");
    assert_eq!(session.seq, 3);
}

#[test]
fn advance_session_rejects_non_graphic_handle() {
    let mut session = MapSession::default();

    // A handle with control/whitespace bytes (log-injection risk) is rejected.
    advance_session(&mut session, &update(Some("bad\nhandle"), 1));

    assert_eq!(session.handle, "");
    assert_eq!(session.seq, 1);
}

/// The backoff delay for a given `n` must always land in `[0.5, 1.5)` of the unjittered
/// `min(n²·10ms, MAP_BACKOFF_MAX)` — the Go `util/backoff` envelope. Probing each `n` with a
/// fresh fixed-`n` `ControlBackoff` (the same technique `ts_runtime` uses for `DerpBackoff`)
/// keeps the assertion independent of the process RNG.
#[test]
fn control_backoff_delay_is_within_the_go_jitter_envelope() {
    let mut rng = rand::rng();
    for n in 0u32..80 {
        let unjittered_ms = u64::from(n)
            .saturating_mul(u64::from(n))
            .saturating_mul(10)
            .min(MAP_BACKOFF_MAX.as_millis() as u64);
        let unjittered = core::time::Duration::from_millis(unjittered_ms);

        // 100 draws per n to exercise the jitter range.
        for _ in 0..100 {
            let mut probe = ControlBackoff { n };
            let d = probe.next_delay(&mut rng);
            if unjittered.is_zero() {
                // n=0: the unjittered base is 0, so any jitter factor still yields exactly 0.
                assert_eq!(d, core::time::Duration::ZERO, "n=0 delay must be zero");
            } else {
                assert!(
                    d >= unjittered.mul_f64(0.5) && d < unjittered.mul_f64(1.5),
                    "n={n}: delay {d:?} outside [0.5,1.5) x {unjittered:?}"
                );
            }
        }
    }
}

/// The delay grows monotonically (in expectation) until the cap, then is bounded by the cap's
/// jitter envelope. We assert the *unjittered* schedule directly via the cap: by `n` large
/// enough that `n²·10ms >= 30s`, every draw is `< 1.5 × 30s` and `>= 0.5 × 30s`.
#[test]
fn control_backoff_saturates_at_the_cap() {
    let mut rng = rand::rng();
    // 30_000ms / 10 = 3000 = 55² (54.7..), so n >= 55 is past the cap.
    let mut probe = ControlBackoff { n: 1000 };
    let d = probe.next_delay(&mut rng);
    assert!(
        d >= MAP_BACKOFF_MAX.mul_f64(0.5) && d < MAP_BACKOFF_MAX.mul_f64(1.5),
        "saturated delay {d:?} outside the cap's jitter envelope"
    );
    // A huge `n` must not overflow the n²·10 multiply (saturating math).
    let mut probe = ControlBackoff { n: u32::MAX };
    let d = probe.next_delay(&mut rng);
    assert!(d < MAP_BACKOFF_MAX.mul_f64(1.5), "overflowed at u32::MAX");
}

/// `reset()` returns the schedule to the bottom: after several advances, a reset makes the next
/// delay the `n=0` delay (which is zero — `0²·10ms`), and the counter climbs again from there.
#[test]
fn control_backoff_reset_returns_to_bottom() {
    let mut rng = rand::rng();
    let mut bo = ControlBackoff::default();

    // Advance a few times.
    for _ in 0..5 {
        let _ = bo.next_delay(&mut rng);
    }
    assert!(bo.n > 0, "counter advanced");

    bo.reset();
    assert_eq!(bo.n, 0, "reset zeroes the counter");

    // The n=0 draw is 0ms (0²·10ms · jitter == 0), and the counter advances to 1 afterward.
    let d = bo.next_delay(&mut rng);
    assert_eq!(d, core::time::Duration::ZERO, "n=0 delay is zero");
    assert_eq!(bo.n, 1, "counter advances after the n=0 draw");
}

/// The load-bearing anti-DoS gate: [`reconnect_delay_after_poll`] resets the schedule ONLY when
/// the poll delivered a frame. A poll that delivered ZERO frames (the clean-EOF hot-loop, a
/// watchdog kill, or a frame swallowed to `None`) must NOT reset, so a zero-progress control
/// server escalates up the schedule instead of being hammered at full speed.
///
/// This pins the gate that protects the whole fix: if a future change resets the backoff on the
/// poll-*end* path (e.g. unconditionally on `Ok(())`) instead of on frame receipt, this test
/// fails — the frameless branch would start returning the `n=0` (zero) delay.
#[test]
fn reconnect_delay_resets_only_when_a_frame_arrived() {
    let mut rng = rand::rng();
    let mut backoff = ControlBackoff::default();

    // A run of frameless polls (zero progress) must escalate: each delay strictly larger than
    // the last in expectation, and crucially NONE collapses back to the n=0 zero delay.
    let mut last_n = backoff.n;
    for i in 0..6 {
        let d = reconnect_delay_after_poll(false, &mut backoff, &mut rng);
        assert!(
            backoff.n > last_n,
            "frameless poll {i} must advance the counter (no reset)"
        );
        last_n = backoff.n;
        if i > 0 {
            // Past n=0, a frameless reconnect is never the zero delay (the hot-loop we fixed).
            assert!(
                d > core::time::Duration::ZERO,
                "frameless reconnect {i} must be delayed, not a 0ms spin"
            );
        }
    }

    // Now a poll that DID receive a frame resets the schedule: the next delay is the n=0 zero
    // delay (immediate reconnect for a healthy, progressing poll), and the counter is back to 1.
    let d = reconnect_delay_after_poll(true, &mut backoff, &mut rng);
    assert_eq!(
        d,
        core::time::Duration::ZERO,
        "a poll that delivered a frame resets to the immediate (n=0) reconnect"
    );
    assert_eq!(backoff.n, 1, "reset then one draw leaves the counter at 1");
}

fn auth_url() -> Url {
    "https://login.example/a/abc123".parse().unwrap()
}

/// A mid-session `MachineNotAuthorized(url)` sets the re-auth cell to `Some(url)` — the exact
/// drop the bug fixes (the live `run` loop used to discard this URL and only log+backoff).
#[test]
fn mid_session_machine_not_authorized_sets_auth_url_cell() {
    let (tx, rx) = watch::channel(None);
    let url = auth_url();

    surface_reauth_url(&Error::MachineNotAuthorized(url.clone()), &tx);

    assert_eq!(*rx.borrow(), Some(url));
}

/// `MachineNotAuthorized(None)` (control offered no auth URL) maps upstream to
/// `Error::NeedsMachineAuth`, NOT `Error::MachineNotAuthorized`, so the helper must leave the
/// cell untouched (there is no URL to surface). Built from the *exact* upstream mapping
/// (register.rs `From<RegistrationError> for Error`) so this stays honest if that mapping ever
/// changes.
#[test]
fn machine_not_authorized_none_does_not_set_url_cell() {
    let (tx, rx) = watch::channel(None);
    let err = Error::from(crate::tokio::register::RegistrationError::MachineNotAuthorized(None));
    // Confirm the mapping is the no-URL await-approval variant (the precondition for the
    // assertion): it is the distinct `NeedsMachineAuth`, not a URL-carrying re-auth signal.
    assert!(matches!(err, Error::NeedsMachineAuth));

    surface_reauth_url(&err, &tx);

    assert_eq!(
        *rx.borrow(),
        None,
        "no auth URL on offer must not set the cell"
    );
}

/// A non-auth error (e.g. a transient network failure) must never set the cell either — only
/// `MachineNotAuthorized` is a re-auth signal.
#[test]
fn non_auth_error_does_not_set_url_cell() {
    let (tx, rx) = watch::channel(None);

    surface_reauth_url(&Error::NetworkError(crate::Operation::Registration), &tx);

    assert_eq!(*rx.borrow(), None);
}

/// The clear path: a re-register success (or a poll that delivered a frame) means a
/// previously-surfaced re-auth URL is stale, so `clear_reauth_url` resets the cell to `None`.
/// This is the recovery half of the fix — clearing at register-success (run_once's `Ok` arm)
/// empties the cell before the runtime bridge can re-read a stale `Some(url)` and clobber the
/// netmap's `Running` flip back to `NeedsLogin` (the review's recovery-race finding).
#[test]
fn clear_reauth_url_resets_a_pending_url() {
    let (tx, rx) = watch::channel(Some(auth_url()));
    clear_reauth_url(&tx);
    assert_eq!(*rx.borrow(), None);
}

/// Clearing an already-`None` cell is a no-op that does NOT notify (so the runtime bridge isn't
/// woken spuriously on every frame of a healthy, never-deauthorized session).
#[test]
fn clear_reauth_url_on_empty_cell_does_not_notify() {
    let (tx, rx) = watch::channel::<Option<Url>>(None);
    clear_reauth_url(&tx);
    // No change was published, so the receiver sees nothing new.
    assert!(!rx.has_changed().unwrap());
    assert_eq!(*rx.borrow(), None);
}

/// Recovery sequence at the cell level: surface a URL (failed re-register), then clear it
/// (the next re-register succeeds). The terminal cell state is `None`, so when the bridge next
/// reads it there is no stale `Some(url)` to re-assert `NeedsLogin` from.
#[test]
fn surface_then_clear_leaves_cell_empty() {
    let (tx, rx) = watch::channel(None);
    let url = auth_url();

    surface_reauth_url(&Error::MachineNotAuthorized(url.clone()), &tx);
    assert_eq!(*rx.borrow(), Some(url));

    clear_reauth_url(&tx); // models run_once's `Ok(())` arm on the recovering poll
    assert_eq!(*rx.borrow(), None);
}

fn ep(addr: &str, ty: ts_control_serde::EndpointType) -> ts_control_serde::Endpoint {
    ts_control_serde::Endpoint {
        endpoint: addr.parse().unwrap(),
        ty,
    }
}

/// THE load-bearing invariant: carried NetInfo is sent WHOLE on every request, never partial.
/// After a `SetDerpHomeRegion` sets the home region, a subsequent `SetEndpoints` (which sets the
/// UDP/NAT facets) must STILL carry the home region — otherwise control would see `PreferredDERP`
/// absent (→ 0) and flap the node's home relay. Mirror the command-arm mutate-then-build by
/// driving `CarriedNodeState` + the builder directly (no network).
// Incremental field mutation is the POINT here: it models the two separate commands
// (SetDerpHomeRegion, then SetEndpoints) each mutating the carried state in turn, exactly as the
// run-loop arms do. Struct-init syntax would hide that sequential semantics.
#[allow(clippy::field_reassign_with_default)]
#[test]
fn carried_net_info_sends_whole_set_not_partial() {
    use ts_control_serde::EndpointType::Stun;
    let node_keys = ts_keys::NodeState::generate();
    let mut carried = CarriedNodeState::default();

    // SetDerpHomeRegion: home region 5 + a latency sample.
    carried.preferred_derp = Some(region(5));
    carried.derp_latency = Some(BTreeMap::from([("5-v4".to_owned(), 0.012)]));

    // SetEndpoints arrives next: it sets the UDP/NAT facets...
    let endpoints = [
        ep("203.0.113.7:41641", Stun),
        ep("198.51.100.9:51000", Stun),
    ];
    let stun = crate::StunFacts::from_reflexive(&[endpoints[0].endpoint, endpoints[1].endpoint]);
    carried.working_udp = Some(stun.working_udp);
    carried.mapping_varies_by_dest_ip = Some(stun.mapping_varies);

    // ...and the request it builds must carry the WHOLE NetInfo (home region NOT dropped).
    let builder = carried.apply(MapRequestBuilder::new(&node_keys));
    let req = builder.build();
    let ni = req
        .host_info
        .as_ref()
        .and_then(|h| h.net_info.as_ref())
        .expect("net_info present");
    // `preferred_derp` on the wire is the serde `DerpRegionId`, which the builder derives from
    // the `ts_derp::RegionId` via `.0.into()`. Assert it persisted (region 5), non-None.
    let want = ts_control_serde::DerpRegionId::from(core::num::NonZeroU32::new(5).unwrap());
    assert_eq!(
        ni.preferred_derp,
        Some(want),
        "home region must persist across the endpoints request"
    );
    assert!(ni.derp_latency.is_some(), "derp latency must persist too");
    assert_eq!(ni.working_udp, Some(true));
    assert_eq!(ni.mapping_varies_by_dest_ip, Some(true));
}

/// Control takes the endpoints of every endpoint update (a non-streaming, non-read-only map
/// request) as the node's endpoints, so the home-region update and the post-connect Hostinfo
/// update must repeat the last advertised ones. Without them control dropped the node's
/// endpoints after a reconnect until they next changed.
#[allow(clippy::field_reassign_with_default)]
#[test]
fn every_request_carries_the_last_advertised_endpoints() {
    use ts_control_serde::EndpointType::{Local, PortMapped};
    let node_keys = ts_keys::NodeState::generate();
    let mut carried = CarriedNodeState::default();

    // SetEndpoints, as its run-loop arm records it.
    let endpoints = vec![
        ep("203.0.113.7:41642", PortMapped),
        ep("192.168.1.2:41642", Local),
    ];
    let stun = crate::StunFacts::from_reflexive(&[]);
    carried.set_endpoints(endpoints.clone(), stun, None);
    // Then a SetDerpHomeRegion, which changes only the home region.
    carried.preferred_derp = Some(region(4));
    let after_reconnect = carried.clone();

    let lite = || {
        MapRequestBuilder::new(&node_keys)
            .keep_alive(false)
            .omit_peers(true)
            .stream(false)
    };
    let requests = [
        ("home-region update", carried.apply(lite()).build()),
        (
            "hostinfo update after a reconnect",
            after_reconnect.apply(lite()).build(),
        ),
        (
            "streaming poll",
            carried
                .apply(
                    MapRequestBuilder::new(&node_keys)
                        .keep_alive(true)
                        .stream(true),
                )
                .build(),
        ),
    ];
    for (what, req) in &requests {
        assert_eq!(req.endpoints, endpoints, "{what}");
        let json = serde_json::to_value(req).unwrap();
        assert_eq!(
            json["Endpoints"],
            serde_json::json!(["203.0.113.7:41642", "192.168.1.2:41642"]),
            "{what}"
        );
        assert_eq!(json["EndpointTypes"], serde_json::json!([3, 1]), "{what}");
    }

    // A later SetEndpoints replaces them...
    let moved = vec![ep("198.51.100.9:41642", PortMapped)];
    carried.set_endpoints(moved.clone(), stun, None);
    carried.preferred_derp = Some(region(8));
    assert_eq!(carried.apply(lite()).build().endpoints, moved);

    // ...and one with no endpoints withdraws them: empty is wire-absent (Go `omitempty`),
    // which is also all that every request but `SetEndpoints` sent before.
    carried.set_endpoints(Vec::new(), stun, None);
    let json = serde_json::to_value(carried.apply(lite()).build()).unwrap();
    assert!(json.get("Endpoints").is_none(), "{json}");
    assert!(json.get("EndpointTypes").is_none(), "{json}");
}

/// A side command that arrives while the post-connect Hostinfo update is unsent or in flight
/// must wait for it. Otherwise control could apply that older snapshot after the command's
/// update and undo it.
#[tokio::test]
async fn startup_update_is_applied_before_a_side_update() {
    use std::sync::Mutex;

    for in_flight in [false, true] {
        // Control applies each update when its request completes; the last one applied wins.
        let applied = Arc::new(Mutex::new(Vec::new()));
        let (release_startup, released) = tokio::sync::oneshot::channel::<()>();
        let startup = {
            let applied = applied.clone();
            async move {
                let _ = released.await;
                applied.lock().unwrap().push("startup snapshot");
            }
        };
        let mut startup = core::pin::pin!(startup);
        let mut sent = false;
        if in_flight {
            // Sent, but control has not answered yet.
            let polled =
                core::future::poll_fn(|cx| core::task::Poll::Ready(startup.as_mut().poll(cx)))
                    .await;
            assert!(polled.is_pending());
        }

        let command = Command::SetHostname {
            hostname: "renamed".to_owned(),
        };
        let mut carried = CarriedNodeState::default();
        let side_update = async {
            begin_side_command(&command, &mut carried, startup.as_mut(), &mut sent).await;
            applied.lock().unwrap().push("side update");
        };
        let respond = async {
            tokio::task::yield_now().await;
            release_startup.send(()).unwrap();
        };
        tokio::join!(side_update, respond);

        assert!(sent, "in_flight={in_flight}");
        assert_eq!(
            *applied.lock().unwrap(),
            ["startup snapshot", "side update"],
            "in_flight={in_flight}"
        );
    }
}

/// A side command's state is recorded before it waits for the post-connect Hostinfo update.
/// If that update stalls, the watchdog drops the poll and the dequeued command with it; the
/// next poll must still send the command's endpoints, because the runtime does not advertise
/// an unchanged set again.
#[tokio::test(start_paused = true)]
async fn side_command_state_survives_a_watchdog_restart_while_waiting_for_startup() {
    use ts_control_serde::EndpointType::PortMapped;
    let node_keys = ts_keys::NodeState::generate();
    let endpoints = vec![ep("203.0.113.7:41642", PortMapped)];
    let command = Command::SetEndpoints {
        endpoints: endpoints.clone(),
        stun: crate::StunFacts::from_reflexive(&[]),
        port_map: None,
    };
    let mut carried = CarriedNodeState::default();

    let watchdog = MapPollWatchdog::new(watch::channel(false).0);
    let poll = async {
        // Control never answers the Hostinfo update.
        let mut startup = core::pin::pin!(core::future::pending::<()>());
        let mut sent = false;
        begin_side_command(&command, &mut carried, startup.as_mut(), &mut sent).await;
        Ok(())
    };
    assert!(
        watchdog.run(poll).await.is_err(),
        "the watchdog restarts the poll"
    );

    // The next poll's requests, built from the carried state.
    let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
    assert_eq!(req.endpoints, endpoints);
}

/// Record `command` the way the run loop does, after the post-connect Hostinfo update went out.
async fn record(carried: &mut CarriedNodeState, command: Command) {
    let mut startup = core::pin::pin!(core::future::pending::<()>());
    begin_side_command(&command, carried, startup.as_mut(), &mut true).await;
}

/// Which request, and the `HostInfo.RoutableIPs` and `HostInfo.Hostname` it sent.
type Sent = (&'static str, Option<Vec<ipnet::IpNet>>, Option<String>);

/// The routes and hostname of each request the run loop builds from `carried`: a side update,
/// and after a reconnect the re-register, the streaming map request and the post-connect
/// Hostinfo update. Built with the run loop's own [`MapRequests`] and `register_hostinfo`.
fn routes_and_hostname(carried: &CarriedNodeState, config: &crate::Config) -> [Sent; 4] {
    let node_keys = ts_keys::NodeState::generate();
    let requests = MapRequests::new(&node_keys, config);
    let session = MapSession::default();
    let after_reconnect = carried.clone();
    let fields = |what, hi: ts_control_serde::HostInfo<'_>| {
        (what, hi.routable_ips, hi.hostname.map(|h| h.into_owned()))
    };
    let map = |what, req: ts_control_serde::MapRequest<'_>| {
        fields(what, req.host_info.expect("hostinfo present"))
    };
    [
        map("side update", requests.update(carried)),
        fields(
            "re-register after a reconnect",
            crate::tokio::register::register_hostinfo(
                config,
                &after_reconnect,
                &requests.client_name,
                &requests.host,
                &requests.services_hash,
            ),
        ),
        map(
            "streaming map request after a reconnect",
            requests.streaming(&session, &after_reconnect),
        ),
        map(
            "hostinfo update after a reconnect",
            requests.update(&after_reconnect),
        ),
    ]
}

/// Runtime routes and hostname are recorded before the wait for the post-connect Hostinfo
/// update, like endpoints, so a watchdog restart during that wait does not lose them.
#[tokio::test(start_paused = true)]
async fn runtime_routes_and_hostname_survive_a_watchdog_restart_while_waiting_for_startup() {
    let runtime: ipnet::IpNet = "192.168.50.0/24".parse().unwrap();
    let config = crate::Config {
        advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
        hostname: Some("start-up".to_owned()),
        ..Default::default()
    };
    let mut carried = CarriedNodeState::default();

    let commands = [
        Command::SetRoutableIPs {
            routes: vec![runtime],
        },
        Command::SetHostname {
            hostname: "renamed".to_owned(),
        },
    ];
    for command in commands {
        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let poll = async {
            // Control never answers the Hostinfo update.
            let mut startup = core::pin::pin!(core::future::pending::<()>());
            let mut sent = false;
            begin_side_command(&command, &mut carried, startup.as_mut(), &mut sent).await;
            Ok(())
        };
        assert!(
            watchdog.run(poll).await.is_err(),
            "{command:?}: the watchdog restarts the poll"
        );
    }

    // The next poll's requests, built from the carried state.
    for (what, routes, hostname) in routes_and_hostname(&carried, &config) {
        assert_eq!(routes, Some(vec![runtime]), "{what}");
        assert_eq!(hostname.as_deref(), Some("renamed"), "{what}");
    }
}

/// Routes set at runtime ride on every later map request. Control replaces the node's Hostinfo
/// with each update, so the home-region, endpoint and hostname updates that rebuilt the routes
/// from the start-up config reverted a runtime `SetRoutableIPs` at control, and so did the
/// requests after a reconnect.
#[tokio::test]
async fn runtime_routes_ride_on_every_later_request() {
    let start_up: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
    let runtime: ipnet::IpNet = "192.168.50.0/24".parse().unwrap();
    let config = crate::Config {
        advertise_routes: vec![start_up],
        ..Default::default()
    };
    let mut carried = CarriedNodeState::default();

    // Until a `SetRoutableIPs`, the start-up routes.
    for (what, routes, _) in routes_and_hostname(&carried, &config) {
        assert_eq!(routes, Some(vec![start_up]), "{what}");
    }

    record(
        &mut carried,
        Command::SetRoutableIPs {
            routes: vec![runtime],
        },
    )
    .await;
    for (what, routes, _) in routes_and_hostname(&carried, &config) {
        assert_eq!(routes, Some(vec![runtime]), "SetRoutableIPs: {what}");
    }

    let side_commands = [
        Command::SetDerpHomeRegion {
            id: region(4),
            latencies: BTreeMap::new(),
        },
        Command::SetEndpoints {
            endpoints: vec![ep(
                "203.0.113.7:41642",
                ts_control_serde::EndpointType::Local,
            )],
            stun: crate::StunFacts::from_reflexive(&[]),
            port_map: None,
        },
        Command::SetHostname {
            hostname: "renamed".to_owned(),
        },
    ];
    for command in side_commands {
        let name = format!("{command:?}");
        record(&mut carried, command).await;
        for (what, routes, _) in routes_and_hostname(&carried, &config) {
            assert_eq!(routes, Some(vec![runtime]), "{name}: {what}");
        }
    }

    // Withdrawing every route at runtime does not bring the start-up ones back.
    record(&mut carried, Command::SetRoutableIPs { routes: Vec::new() }).await;
    for (what, routes, _) in routes_and_hostname(&carried, &config) {
        assert_eq!(routes, None, "withdrawn: {what}");
    }
}

/// A hostname set at runtime rides on every later map request, for the same reason as the
/// routes: an update that rebuilt it from the start-up config renamed the node back at control.
#[tokio::test]
async fn runtime_hostname_rides_on_every_later_request() {
    let config = crate::Config {
        hostname: Some("start-up".to_owned()),
        ..Default::default()
    };
    let mut carried = CarriedNodeState::default();

    // Until a `SetHostname`, the start-up hostname.
    for (what, _, hostname) in routes_and_hostname(&carried, &config) {
        assert_eq!(hostname.as_deref(), Some("start-up"), "{what}");
    }

    record(
        &mut carried,
        Command::SetHostname {
            hostname: "renamed".to_owned(),
        },
    )
    .await;
    for (what, _, hostname) in routes_and_hostname(&carried, &config) {
        assert_eq!(hostname.as_deref(), Some("renamed"), "SetHostname: {what}");
    }

    let side_commands = [
        Command::SetDerpHomeRegion {
            id: region(4),
            latencies: BTreeMap::new(),
        },
        Command::SetEndpoints {
            endpoints: Vec::new(),
            stun: crate::StunFacts::from_reflexive(&[]),
            port_map: None,
        },
        Command::SetRoutableIPs {
            routes: vec!["192.168.50.0/24".parse().unwrap()],
        },
    ];
    for command in side_commands {
        let name = format!("{command:?}");
        record(&mut carried, command).await;
        for (what, _, hostname) in routes_and_hostname(&carried, &config) {
            assert_eq!(hostname.as_deref(), Some("renamed"), "{name}: {what}");
        }
    }

    // A runtime hostname also applies to a node configured without one.
    let unnamed = crate::Config::default();
    for (what, _, hostname) in routes_and_hostname(&carried, &unnamed) {
        assert_eq!(
            hostname.as_deref(),
            Some("renamed"),
            "unnamed config: {what}"
        );
    }
}

/// The port-mapping facets ride on every request built from the carried state (the
/// streaming re-register after a reconnect included, since the state lives in `run`); UPnP stays
/// unset; `HavePortMap` false is omitted like Go's `omitzero`; a port-map-only endpoint list does
/// not make `WorkingUDP` true.
#[allow(clippy::field_reassign_with_default)]
#[test]
fn carried_port_map_facets_ride_on_every_request() {
    use ts_control_serde::EndpointType::{Local, PortMapped};
    let node_keys = ts_keys::NodeState::generate();
    let mut carried = CarriedNodeState::default();
    // A port-map-only advertisement: no reflexive address at all.
    let _endpoints = [
        ep("203.0.113.7:41641", PortMapped),
        ep("192.168.1.2:41641", Local),
    ];
    let stun = crate::StunFacts::from_reflexive(&[]);
    carried.working_udp = Some(stun.working_udp);
    carried.mapping_varies_by_dest_ip = Some(stun.mapping_varies);
    carried.port_map = Some(crate::PortMapFacets {
        upnp: None,
        pmp: Some(true),
        pcp: Some(false),
        have_port_map: true,
    });
    for _request in 0..3 {
        let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
        let ni = req.host_info.as_ref().unwrap().net_info.as_ref().unwrap();
        assert_eq!(ni.pmp, Some(true));
        assert_eq!(ni.pcp, Some(false));
        assert_eq!(ni.have_port_map, Some(true));
        assert_eq!(ni.upnp, None, "never probed, never claimed");
        assert_eq!(ni.working_udp, Some(false));
        let json = serde_json::to_string(ni).unwrap();
        assert!(json.contains(r#""PMP":true"#) && json.contains(r#""HavePortMap":true"#));
        assert!(!json.contains("UPnP"), "{json}");
    }
    carried.port_map = Some(crate::PortMapFacets {
        have_port_map: false,
        ..carried.port_map.unwrap()
    });
    let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
    let ni = req.host_info.as_ref().unwrap().net_info.as_ref().unwrap();
    assert_eq!(ni.have_port_map, None, "false is omitted");
    // No port mapper: none of the facets.
    carried.port_map = None;
    let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
    let ni = req.host_info.as_ref().unwrap().net_info.as_ref().unwrap();
    assert_eq!((ni.pmp, ni.pcp, ni.have_port_map), (None, None, None));
}

/// An all-`None` carried state applies nothing: the builder emits no NetInfo at all (wire-
/// identical to a node that has not yet learned anything — preserves the pre-change behavior).
#[test]
fn empty_carried_net_info_emits_no_net_info() {
    let node_keys = ts_keys::NodeState::generate();
    let carried = CarriedNodeState::default();
    let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
    assert!(
        req.host_info
            .as_ref()
            .and_then(|h| h.net_info.as_ref())
            .is_none(),
        "empty carried NetInfo must leave net_info absent on the wire"
    );
}

/// Every non-streaming update carries the complete Hostinfo, not only the host facts: control
/// replaces a node's Hostinfo wholesale with each one, so a field left out (tags, the peerAPI
/// service, the client name, ...) is erased for every peer.
#[test]
fn update_request_carries_the_complete_hostinfo() {
    let node_keys = ts_keys::NodeState::generate();
    let config = crate::Config {
        client_name: Some("test".to_owned()),
        tags: vec!["tag:web".to_owned()],
        peerapi_port: Some(4242),
        advertise_app_connector: true,
        auto_update_apply: Some(true),
        ..Default::default()
    };
    let client_name = config.format_client_name();
    let host = crate::hostinfo::HostInfoData::detect();
    let req = with_hostinfo(
        MapRequestBuilder::new(&node_keys),
        &config,
        &client_name,
        &host,
        "services-hash",
    )
    .stream(false)
    .build();

    let hi = req.host_info.as_ref().expect("hostinfo present");
    assert_eq!(hi.app, client_name);
    assert_eq!(hi.ipn_version, host.ipn_version);
    assert_eq!(hi.os, host.os);
    assert_eq!(hi.request_tags.as_deref(), Some(&["tag:web"][..]));
    assert!(
        hi.services
            .as_ref()
            .is_some_and(|s| s.iter().any(|s| s.port == 4242)),
        "peerAPI service advertised"
    );
    assert_eq!(hi.services_hash, "services-hash");
    assert_eq!(hi.app_connector, Some(true));
    assert!(hi.allows_update);
}

fn region(n: u32) -> ts_derp::RegionId {
    ts_derp::RegionId(core::num::NonZeroU32::new(n).unwrap())
}

/// The rotation `run` performs when a `Reauth` breaks the poll loop: rotating the loop's owned
/// `NodeState` records the PRIOR node public key as `old_node_key` and installs a fresh node key,
/// so the next `register` sends new+`OldNodeKey` (Go `doLogin`). Only the node key changes —
/// disco/machine keys are preserved, which is why an established tunnel does not flap. This pins
/// the exact mutation in `run`'s `if reauth_requested` arm.
#[test]
fn reauth_rotation_records_old_node_key_and_preserves_other_keys() {
    let mut node_keys = ts_keys::NodeState::generate();
    let prior_node = node_keys.node_keys.public;
    let disco_before = node_keys.disco_keys.public;
    let machine_before = node_keys.machine_keys.public;

    // The exact call `run` makes on the reauth path.
    node_keys.rotate_node_key();

    assert_eq!(
        node_keys.old_node_key,
        Some(prior_node),
        "the prior node key must be recorded as OldNodeKey for the re-register"
    );
    assert_ne!(
        node_keys.node_keys.public, prior_node,
        "a fresh node key must replace the expired one"
    );
    // Disco + machine keys are NOT rotated — the no-flap guarantee.
    assert_eq!(node_keys.disco_keys.public, disco_before);
    assert_eq!(node_keys.machine_keys.public, machine_before);
}

/// `AsyncControlClient::reauth` enqueues a `Command::Reauth` on the command channel — the wire
/// that carries the runtime's reauth decision to the live `run` loop (where `run_once`'s select
/// arm turns it into the break-for-reauth). Drive the public method against the raw receiver so
/// the test exercises the exact send path the runtime uses, without a control server.
#[tokio::test]
async fn reauth_enqueues_reauth_command() {
    let (command_tx, mut command_rx) = mpsc::channel(4);
    let (state_tx, _state_rx) = broadcast::channel(4);
    let mut client = AsyncControlClient {
        connected_rx: watch::channel(false).1,
        lagged_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        base_url: "https://control.example/".parse().unwrap(),
        state_tx,
        command_tx,
        _tasks: JoinSet::new(),
    };

    client.reauth().await;

    let cmd = command_rx.try_recv().expect("a command was enqueued");
    assert!(
        matches!(cmd, Command::Reauth),
        "reauth() must enqueue Command::Reauth, got {cmd:?}"
    );
}

/// Every request a poll sends carries the whole current state on the wire. The poll starts
/// from a carried state left by an earlier connection (routes, hostname and endpoints set at
/// runtime), as after a reconnect: the re-register, the streaming map request and the
/// post-connect Hostinfo update carry that state, not the start-up one from `config`. Then,
/// after a `SetEndpoints` and a `SetRoutableIPs`, both the `SetRoutableIPs` update and a later
/// `SetDerpHomeRegion` update carry the new routes and the last endpoints, and a final empty
/// `SetRoutableIPs` withdraws every route instead of falling back to `config`. Read from the
/// requests a fake control server received, so a send site that built its request from
/// `config` (or from a fresh state) fails here even though the builders are right.
#[tokio::test]
async fn side_updates_on_the_wire_carry_runtime_routes_and_last_endpoints() {
    let runtime: ipnet::IpNet = "192.168.50.0/24".parse().unwrap();
    let config = crate::Config {
        advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
        hostname: Some("start-up".to_owned()),
        ..Default::default()
    };
    // The state an earlier connection left behind.
    let mut carried = CarriedNodeState::default();
    for command in [
        Command::SetEndpoints {
            endpoints: vec![ep(
                "198.51.100.1:41641",
                ts_control_serde::EndpointType::Local,
            )],
            stun: crate::StunFacts::from_reflexive(&[]),
            port_map: None,
        },
        Command::SetRoutableIPs {
            routes: vec!["172.16.0.0/24".parse().unwrap()],
        },
        Command::SetHostname {
            hostname: "renamed".to_owned(),
        },
    ] {
        record(&mut carried, command).await;
    }
    let node_keys = ts_keys::NodeState::generate();
    let control_url: Url = "http://control.example/".parse().unwrap();
    let (h2_client, mut received) = crate::tokio::fake_control::connect().await;

    let (command_tx, mut command_rx) = mpsc::channel(4);
    let commands = [
        Command::SetEndpoints {
            endpoints: vec![ep(
                "203.0.113.7:41642",
                ts_control_serde::EndpointType::Local,
            )],
            stun: crate::StunFacts::from_reflexive(&[]),
            port_map: None,
        },
        Command::SetRoutableIPs {
            routes: vec![runtime],
        },
        Command::SetDerpHomeRegion {
            id: region(4),
            latencies: BTreeMap::new(),
        },
        Command::SetRoutableIPs { routes: Vec::new() },
    ];
    for command in commands {
        command_tx.send(command).await.unwrap();
    }

    let (state_tx, _state_rx) = broadcast::channel(4);
    let watchdog = MapPollWatchdog::new(watch::channel(false).0);
    let (auth_url_tx, _auth_url_rx) = watch::channel(None);
    let mut dialer = ControlDialer::default();
    let mut session = MapSession::default();
    let (mut received_frame, mut reauth_requested, mut register_succeeded) = (false, false, false);
    let mut probe_k_new = false;
    let mut node_keys = node_keys;
    let poll = poll_connection(
        &h2_client,
        &state_tx,
        &mut command_rx,
        &control_url,
        &mut node_keys,
        None,
        &config,
        &mut dialer,
        &mut session,
        &mut carried,
        &mut received_frame,
        &mut reauth_requested,
        &mut register_succeeded,
        &mut probe_k_new,
        &auth_url_tx,
        &watchdog,
        None,
    );
    // Every request, in order: the register, the streaming map request, then the non-streaming
    // map requests (the post-connect Hostinfo update and one per side command). Each is sent
    // only after the one before it was answered.
    let requests = async {
        let mut requests = Vec::new();
        let mut updates = 0;
        while updates < 5 {
            let (path, json) = received.recv().await.expect("the poll is still running");
            if path == "/machine/map" && json["Stream"] != true {
                updates += 1;
            }
            requests.push((path, json));
        }
        requests
    };
    let requests = tokio::time::timeout(core::time::Duration::from_secs(10), async {
        tokio::select! {
            outcome = poll => panic!("the poll ended early: {outcome:?}"),
            requests = requests => requests,
        }
    })
    .await
    .expect("five map updates within 10s");
    let paths: Vec<&str> = requests.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/machine/register",
            "/machine/map",
            "/machine/map",
            "/machine/map",
            "/machine/map",
            "/machine/map",
            "/machine/map"
        ]
    );
    let (register, streaming) = (&requests[0].1, &requests[1].1);
    assert_eq!(streaming["Stream"], true, "{streaming}");
    let updates: Vec<&serde_json::Value> = requests[2..].iter().map(|(_, j)| j).collect();

    // The reconnect's requests carry the state the earlier connection left.
    for (what, request) in [
        ("register", register),
        ("streaming", streaming),
        ("post-connect update", updates[0]),
    ] {
        assert_eq!(
            request["Hostinfo"]["RoutableIPs"],
            serde_json::json!(["172.16.0.0/24"]),
            "{what}: {request}"
        );
        assert_eq!(
            request["Hostinfo"]["Hostname"], "renamed",
            "{what}: {request}"
        );
    }
    // The endpoints ride on the streaming request and the post-connect update too.
    for (what, request) in [
        ("streaming", streaming),
        ("post-connect update", updates[0]),
    ] {
        assert_eq!(
            request["Endpoints"],
            serde_json::json!(["198.51.100.1:41641"]),
            "{what}: {request}"
        );
    }

    // The side updates carry the new routes and the last endpoints, and keep the hostname.
    for (what, update) in [
        ("SetRoutableIPs", &updates[2]),
        ("SetDerpHomeRegion", &updates[3]),
    ] {
        assert_eq!(
            update["Hostinfo"]["RoutableIPs"],
            serde_json::json!(["192.168.50.0/24"]),
            "{what}: {update}"
        );
        assert_eq!(
            update["Endpoints"],
            serde_json::json!(["203.0.113.7:41642"]),
            "{what}: {update}"
        );
        assert_eq!(
            update["Hostinfo"]["Hostname"], "renamed",
            "{what}: {update}"
        );
    }
    assert_eq!(
        updates[3]["Hostinfo"]["NetInfo"]["PreferredDERP"], 4,
        "{}",
        updates[3]
    );

    // An empty SetRoutableIPs withdraws every route; the start-up routes do not come back.
    assert_eq!(
        updates[4]["Hostinfo"]["RoutableIPs"],
        serde_json::Value::Null,
        "empty SetRoutableIPs: {}",
        updates[4]
    );
    assert_eq!(
        updates[4]["Hostinfo"]["Hostname"], "renamed",
        "{}",
        updates[4]
    );
}

/// The register request `register()` sends carries the carried runtime routes and hostname in
/// its Hostinfo, not the start-up ones from `config`, so the re-register on a reconnect does
/// not revert them at control. Read from the request body a fake control server received.
#[tokio::test]
async fn register_on_the_wire_carries_runtime_routes_and_hostname() {
    let config = crate::Config {
        advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
        hostname: Some("start-up".to_owned()),
        ..Default::default()
    };
    let mut carried = CarriedNodeState::default();
    record(
        &mut carried,
        Command::SetRoutableIPs {
            routes: vec!["192.168.50.0/24".parse().unwrap()],
        },
    )
    .await;
    record(
        &mut carried,
        Command::SetHostname {
            hostname: "renamed".to_owned(),
        },
    )
    .await;

    let node_keys = ts_keys::NodeState::generate();
    let control_url: Url = "http://control.example/".parse().unwrap();
    let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
    crate::tokio::register(
        &config,
        &carried,
        &control_url,
        None,
        None,
        &node_keys,
        &h2_client,
    )
    .await
    .expect("the fake control accepts the registration");

    let (path, json) = received.try_recv().expect("a register request");
    assert_eq!(path, "/machine/register");
    assert_eq!(
        json["Hostinfo"]["RoutableIPs"],
        serde_json::json!(["192.168.50.0/24"]),
        "{json}"
    );
    assert_eq!(json["Hostinfo"]["Hostname"], "renamed", "{json}");
}

#[tokio::test]
async fn poll_connection_notifies_key_sinks_immediately_on_register_success() {
    let mut node_keys = ts_keys::NodeState::generate();
    let initial_pub = node_keys.node_keys.public;

    let initial_persist = ts_keys::PersistState::from(&node_keys);
    let (persist_tx, persist_rx) = watch::channel(initial_persist.clone());
    let (active_tx, active_rx) = watch::channel(node_keys.node_keys.clone());
    let persist_sync = PersistSync::new(initial_persist);
    let (mut synced_rx, ack_guard) = persist_sync.subscribe_synced();
    let (aborted_tx, aborted_rx) = watch::channel((0u64, false));
    let sinks = KeyRotationSinks {
        persist: persist_tx,
        active_node_key: active_tx,
        persist_sync: Some(persist_sync),
        reauth_aborted: Some(aborted_tx),
    };

    // Simulate `run`'s `reauth_requested` branch: rotate and durably ack exact sequence
    // before `/machine/register`.
    node_keys.rotate_node_key();
    let rotated_pub = node_keys.node_keys.public;
    assert_ne!(rotated_pub, initial_pub);
    let acker = tokio::spawn(async move {
        synced_rx.changed().await.unwrap();
        let (seq, st) = synced_rx.borrow_and_update();
        assert_eq!(seq, 1);
        assert_eq!(st.node_key.public_key(), rotated_pub);
        // Acknowledge sequence 0 first — `notify_rotated` must NOT unblock until seq 1 is acked.
        synced_rx.ack_seq(0);
        tokio::task::yield_now().await;
        synced_rx.ack_seq(seq);
        ack_guard
    });
    assert!(sinks.notify_rotated(&node_keys).await);
    let _ack_guard = acker.await.unwrap();
    {
        let persisted = persist_rx.borrow();
        assert_eq!(persisted.node_key.public_key(), rotated_pub);
        assert_eq!(persisted.old_node_key, Some(initial_pub));
        assert_eq!(
            persisted
                .old_node_private_key
                .as_ref()
                .map(ts_keys::NodePrivateKey::public_key),
            Some(initial_pub),
            "prior private key must remain persisted until control confirms K_new"
        );
    }
    assert_eq!(
        active_rx.borrow().public,
        initial_pub,
        "active dataplane key must remain on the previous key until register succeeds"
    );

    let config = crate::Config::default();
    let control_url: Url = "http://control.example/".parse().unwrap();
    let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
    let (_command_tx, mut command_rx) = mpsc::channel(4);
    let (state_tx, _state_rx) = broadcast::channel(4);
    let watchdog = MapPollWatchdog::new(watch::channel(false).0);
    let (auth_url_tx, _auth_url_rx) = watch::channel(None);
    let mut dialer = ControlDialer::default();
    let mut session = MapSession::default();
    let mut carried = CarriedNodeState::default();
    let (mut received_frame, mut reauth_requested, mut register_succeeded) = (false, false, false);
    let mut probe_k_new = false;

    let poll = poll_connection(
        &h2_client,
        &state_tx,
        &mut command_rx,
        &control_url,
        &mut node_keys,
        None,
        &config,
        &mut dialer,
        &mut session,
        &mut carried,
        &mut received_frame,
        &mut reauth_requested,
        &mut register_succeeded,
        &mut probe_k_new,
        &auth_url_tx,
        &watchdog,
        Some(&sinks),
    );

    let check_live = async {
        let (path, reg_json) = received.recv().await.expect("register request");
        assert_eq!(path, "/machine/register");
        assert!(
            reg_json["OldNodeKey"].is_string()
                && !reg_json["OldNodeKey"].as_str().unwrap().is_empty(),
            "register request must carry OldNodeKey: {reg_json}"
        );
        // Wait for the streaming `/machine/map` request, which proves `poll_connection` is
        // STILL inside its long-lived map stream (has NOT returned yet).
        let (map_path, _) = received.recv().await.expect("streaming map request");
        assert_eq!(map_path, "/machine/map");
        assert_eq!(
            active_rx.borrow().public,
            rotated_pub,
            "active_node_key must switch immediately when register succeeds, before stream EOF"
        );
        let persisted = persist_rx.borrow();
        assert_eq!(persisted.node_key.public_key(), rotated_pub);
        assert_eq!(
            persisted.old_node_key, None,
            "old_node_key anchor must be cleared and persisted immediately on register success"
        );
        assert!(
            persisted.old_node_private_key.is_none(),
            "old_node_private_key must be cleared and persisted immediately on register success"
        );
        assert_eq!(*aborted_rx.borrow(), (0, false));
    };

    tokio::time::timeout(core::time::Duration::from_secs(5), async {
        tokio::select! {
            outcome = poll => panic!("poll ended unexpectedly: {outcome:?}"),
            () = check_live => {}
        }
    })
    .await
    .expect("register + map start within 5s");
}

#[tokio::test]
async fn reauth_auth_rejection_rolls_back_to_prior_private_key_and_signals_abort() {
    let mut node_keys = ts_keys::NodeState::generate();
    let initial_pub = node_keys.node_keys.public;

    let initial_persist = ts_keys::PersistState::from(&node_keys);
    let (persist_tx, persist_rx) = watch::channel(initial_persist.clone());
    let (active_tx, active_rx) = watch::channel(node_keys.node_keys.clone());
    let persist_sync = PersistSync::new(initial_persist);
    let (aborted_tx, aborted_rx) = watch::channel((0u64, false));
    let sinks = KeyRotationSinks {
        persist: persist_tx,
        active_node_key: active_tx,
        persist_sync: Some(persist_sync.clone()),
        reauth_aborted: Some(aborted_tx),
    };

    // Verify idempotent `PersistAckGuard::cancel` + `Drop` across two subscribers and `nack_seq`
    // returning `false` immediately without waiting 2s.
    let (_rx1, g1) = persist_sync.subscribe_synced();
    g1.cancel();
    let (mut rx2, _g2) = persist_sync.subscribe_synced();
    drop(g1); // dropping an already-cancelled guard must NOT detach `_g2`!

    node_keys.rotate_node_key();
    let nacker = tokio::spawn(async move {
        rx2.changed().await.unwrap();
        let (seq, _) = rx2.borrow_and_update();
        rx2.nack_seq(seq);
    });
    assert!(
        !sinks.notify_rotated(&node_keys).await,
        "nacked rotation must return false immediately so /machine/register is withheld"
    );
    nacker.await.unwrap();
    drop(_g2);

    let err = Error::Registration("invalid key: API key already used".to_owned());
    assert!(is_reauth_auth_rejection(&err));
    assert!(
        !is_reauth_auth_rejection(&Error::Internal(
            crate::InternalErrorKind::Http,
            crate::Operation::Registration
        )),
        "indeterminate HTTP/5xx/H2 errors must never trigger immediate Window-B rollback"
    );
    assert!(
        !is_reauth_auth_rejection(&Error::NetworkError(crate::Operation::Registration)),
        "network errors must never trigger immediate Window-B rollback"
    );
    let rolled_back = node_keys.rollback_node_key();
    assert!(rolled_back);
    sinks.notify_reauth_rollback(&node_keys, rolled_back, true);

    assert_eq!(node_keys.node_keys.public, initial_pub);
    assert_eq!(active_rx.borrow().public, initial_pub);
    let persisted = persist_rx.borrow();
    assert_eq!(persisted.node_key.public_key(), initial_pub);
    assert!(persisted.old_node_key.is_none());
    assert!(persisted.old_node_private_key.is_none());
    assert_eq!(*aborted_rx.borrow(), (1, true));
}

#[cfg(test)]
mod watchdog_reconnect_tests {
    use crate::tokio::map_stream::map_stream;
    use core::sync::atomic::{AtomicBool, Ordering};

    use tokio::{io::AsyncWriteExt, time::Instant};

    use super::super::*;

    struct PollResource(Arc<AtomicBool>);

    impl Drop for PollResource {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Drive the production watchdog and reconnect schedule with a real framed reader.
    #[tokio::test(start_paused = true)]
    async fn watchdog_reconnects_stalled_reader_or_side_rpc_and_recovers_health() {
        for stall_in_side_rpc in [false, true] {
            let (connected_tx, connected_rx) = watch::channel(false);
            let mut backoff = ControlBackoff::default();
            let started = Instant::now();
            let dropped = Arc::new(AtomicBool::new(false));
            let mut attempts = 0;
            for attempt in 0..2 {
                assert!(
                    !*connected_rx.borrow(),
                    "disconnected until a response arrives"
                );
                attempts += 1;
                let watchdog = MapPollWatchdog::new(connected_tx.clone());
                let (reader, mut writer) = tokio::io::duplex(1024);
                let body = br#"{"Seq":1}"#;
                writer
                    .write_all(&(body.len() as u32).to_le_bytes())
                    .await
                    .unwrap();
                writer.write_all(body).await.unwrap();
                dropped.store(false, Ordering::SeqCst);
                let resource = PollResource(dropped.clone());
                let mut received_frame = false;
                let poll = async {
                    let _resource = resource;
                    let mut stream = core::pin::pin!(map_stream(reader, None));
                    let response = stream.next().await.unwrap();
                    watchdog.response_received();
                    received_frame = frame_resets_backoff(&response);
                    assert!(*connected_rx.borrow(), "response clears the warning");
                    if attempt == 0 {
                        if stall_in_side_rpc {
                            // A pending endpoint update / C2N reply suspends the body's read timer.
                            core::future::pending::<()>().await;
                        } else {
                            // Keep the writer open: silence without FIN/RST or keep-alives.
                            assert!(stream.next().await.is_none());
                        }
                    }
                    Ok(())
                };
                let outcome = watchdog.run(poll).await;
                assert!(!*connected_rx.borrow());
                assert!(
                    dropped.load(Ordering::SeqCst),
                    "poll resources must be cancelled"
                );
                if attempt == 0 {
                    if stall_in_side_rpc {
                        assert!(matches!(
                            outcome,
                            Err(Error::NetworkError(crate::Operation::MapRequest))
                        ));
                    }
                    assert_eq!(started.elapsed(), core::time::Duration::from_secs(120));
                    let delay =
                        reconnect_delay_after_poll(received_frame, &mut backoff, &mut rand::rng());
                    tokio::time::sleep(delay).await;
                } else {
                    assert!(outcome.is_ok());
                }
            }
            assert_eq!(attempts, 2);
            assert!(started.elapsed() < core::time::Duration::from_secs(121));
        }
    }

    #[tokio::test]
    async fn poll_connection_resets_session_and_evicts_zero_peer_fresh_session() {
        use std::convert::Infallible;

        use bytes::Bytes;
        use http_body_util::{BodyExt, Full, StreamBody};
        use hyper::body::{Frame, Incoming};

        fn frame_json(json: &str) -> Bytes {
            let mut out = Vec::with_capacity(4 + json.len());
            out.extend_from_slice(&(json.len() as u32).to_le_bytes());
            out.extend_from_slice(json.as_bytes());
            Bytes::from(out)
        }

        for (new_handle_json, expected_handle) in [
            (r#"{"MapSessionHandle":"sess-new","Seq":0}"#, "sess-new"),
            (r#"{"Seq":0}"#, ""),
        ] {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let frame_bytes = frame_json(new_handle_json);
            let service = hyper::service::service_fn(
                move |req: ts_http_util::Request<Incoming>| {
                    let frame_bytes = frame_bytes.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await?.to_bytes();
                        let json: serde_json::Value =
                            serde_json::from_slice(&body).expect("json body");
                        let streaming = json["Stream"] == true;
                        let resp_body = if path == "/machine/register" {
                            Full::new(Bytes::from_static(
                            br#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"","Error":""}"#,
                        ))
                        .boxed()
                        } else if streaming {
                            let ka = frame_json(r#"{"KeepAlive":true}"#);
                            let s = futures_util::stream::iter([
                                Ok::<_, Infallible>(Frame::data(ka)),
                                Ok::<_, Infallible>(Frame::data(frame_bytes)),
                            ]);
                            StreamBody::new(s).boxed()
                        } else {
                            Full::new(Bytes::new()).boxed()
                        };
                        Ok::<_, hyper::Error>(ts_http_util::Response::new(resp_body))
                    }
                },
            );
            tokio::spawn(
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(server_io), service),
            );
            let h2_client = ts_http_util::http2::connect(client_io)
                .await
                .expect("http2 handshake");

            let mut node_keys = ts_keys::NodeState::generate();
            let config = crate::Config::default();
            let control_url: Url = "http://control.example/".parse().unwrap();
            let (_command_tx, mut command_rx) = mpsc::channel(4);
            let (state_tx, mut state_rx) = broadcast::channel(8);
            let watchdog = MapPollWatchdog::new(watch::channel(false).0);
            let (auth_url_tx, _auth_url_rx) = watch::channel(None);
            let mut dialer = ControlDialer::default();
            let mut session = MapSession {
                handle: "sess-old".to_owned(),
                seq: 42,
            };
            let mut carried = CarriedNodeState::default();
            let (mut received_frame, mut reauth_requested, mut register_succeeded) =
                (false, false, false);
            let mut probe_k_new = false;

            drop(
                poll_connection(
                    &h2_client,
                    &state_tx,
                    &mut command_rx,
                    &control_url,
                    &mut node_keys,
                    None,
                    &config,
                    &mut dialer,
                    &mut session,
                    &mut carried,
                    &mut received_frame,
                    &mut reauth_requested,
                    &mut register_succeeded,
                    &mut probe_k_new,
                    &auth_url_tx,
                    &watchdog,
                    None,
                )
                .await,
            );

            assert_eq!(session.handle, expected_handle);
            assert_eq!(session.seq, 0);

            let mut updates = Vec::new();
            while let Ok(u) = state_rx.try_recv() {
                if !u.keep_alive {
                    updates.push(u);
                }
            }
            assert_eq!(updates.len(), 1);
            assert!(updates[0].new_map_session);
            assert!(
                matches!(
                    updates[0].peer_update.as_ref(),
                    Some(crate::PeerUpdate::Full(peers)) if peers.is_empty()
                ),
                "new 0-peer session opening frame must emit PeerUpdate::Full([]) to clear stale peers: {:?}",
                updates[0].peer_update
            );
        }
    }

    #[tokio::test]
    async fn poll_connection_answers_url_only_ping_without_hijacking_opening_netmap() {
        use std::convert::Infallible;

        use bytes::Bytes;
        use http_body_util::{BodyExt, Full, StreamBody};
        use hyper::body::{Frame, Incoming};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn frame_json(json: &str) -> Bytes {
            let mut out = Vec::with_capacity(4 + json.len());
            out.extend_from_slice(&(json.len() as u32).to_le_bytes());
            out.extend_from_slice(json.as_bytes());
            Bytes::from(out)
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ping callback listener");
        let addr = listener.local_addr().unwrap();
        let (seen_tx, mut seen_rx) = mpsc::unbounded_channel::<String>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let done_cell = std::sync::Mutex::new(Some(done_tx));

        tokio::spawn(async move {
            let mut hits = 0usize;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let mut n = 0usize;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let r = stream.read(&mut buf[n..]).await.unwrap_or(0);
                    if r == 0 {
                        break;
                    }
                    n += r;
                }
                if let Ok(text) = core::str::from_utf8(&buf[..n])
                    && let Some(line) = text.lines().next()
                {
                    drop(seen_tx.send(line.to_owned()));
                }
                drop(
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await,
                );
                hits += 1;
                if hits == 2
                    && let Some(tx) = done_cell.lock().unwrap().take()
                {
                    let _ = tx.send(());
                }
            }
        });

        let ping1 = frame_json(&format!(
            r#"{{"ControlTime":"2026-12-16T00:00:00Z","PingRequest":{{"URL":"http://{addr}/machine/ping-response?id=pre"}}}}"#
        ));
        let opening = frame_json(r#"{"MapSessionHandle":"sess-ha","Seq":1}"#);
        let ping1_dup = ping1.clone();
        let ping2 = frame_json(&format!(
            r#"{{"PingRequest":{{"URL":"http://{addr}/machine/ping-response?id=post"}}}}"#
        ));

        let (stream_tx, stream_rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
        stream_tx.send(Ok(Frame::data(ping1))).await.unwrap();
        stream_tx.send(Ok(Frame::data(opening))).await.unwrap();
        stream_tx.send(Ok(Frame::data(ping1_dup))).await.unwrap();
        stream_tx.send(Ok(Frame::data(ping2))).await.unwrap();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(core::time::Duration::from_secs(5), done_rx).await;
            drop(stream_tx);
        });
        let stream_rx = std::sync::Mutex::new(Some(stream_rx));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let service = hyper::service::service_fn(move |req: ts_http_util::Request<Incoming>| {
            let rx_opt = if req.uri().path() == "/machine/map" {
                stream_rx.lock().unwrap().take()
            } else {
                None
            };
            async move {
                let path = req.uri().path().to_owned();
                let body = req.into_body().collect().await?.to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
                let streaming = json["Stream"] == true;
                let resp_body = if path == "/machine/register" {
                    Full::new(Bytes::from_static(
                        br#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"","Error":""}"#,
                    ))
                    .boxed()
                } else if streaming {
                    let rx = rx_opt.expect("single streaming map request");
                    StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)).boxed()
                } else {
                    Full::new(Bytes::new()).boxed()
                };
                Ok::<_, hyper::Error>(ts_http_util::Response::new(resp_body))
            }
        });
        tokio::spawn(
            hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(hyper_util::rt::TokioIo::new(server_io), service),
        );
        let h2_client = ts_http_util::http2::connect(client_io)
            .await
            .expect("http2 handshake");

        let control_url: Url = format!("http://{addr}/").parse().unwrap();
        let config = crate::Config {
            server_url: control_url.clone(),
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let mut node_keys = ts_keys::NodeState::generate();
        let (_command_tx, mut command_rx) = mpsc::channel(4);
        let (state_tx, mut state_rx) = broadcast::channel(8);
        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let (auth_url_tx, _auth_url_rx) = watch::channel(None);
        let mut dialer = ControlDialer::default();
        let mut session = MapSession::default();
        let mut carried = CarriedNodeState::default();
        let (mut received_frame, mut reauth_requested, mut register_succeeded, mut probe_k_new) =
            (false, false, false, false);

        poll_connection(
            &h2_client,
            &state_tx,
            &mut command_rx,
            &control_url,
            &mut node_keys,
            None,
            &config,
            &mut dialer,
            &mut session,
            &mut carried,
            &mut received_frame,
            &mut reauth_requested,
            &mut register_succeeded,
            &mut probe_k_new,
            &auth_url_tx,
            &watchdog,
            None,
        )
        .await
        .expect("poll_connection succeeds");

        assert_eq!(session.handle, "sess-ha");
        assert_eq!(session.seq, 1);

        let mut seen_requests = Vec::new();
        while let Ok(line) = seen_rx.try_recv() {
            seen_requests.push(line);
        }
        assert_eq!(
            seen_requests,
            vec![
                "HEAD /machine/ping-response?id=pre HTTP/1.1".to_owned(),
                "HEAD /machine/ping-response?id=post HTTP/1.1".to_owned(),
            ],
            "both unique PingRequests must be answered with HEAD while duplicate is suppressed"
        );

        let mut updates = Vec::new();
        while let Ok(u) = state_rx.try_recv() {
            updates.push(u);
        }
        assert_eq!(updates.len(), 4);
        assert!(
            !updates[0].new_map_session && updates[0].peer_update.is_none(),
            "pre-netmap PingRequest-only frame must not hijack opening new_map_session"
        );
        assert!(
            updates[1].new_map_session
                && matches!(
                    updates[1].peer_update.as_ref(),
                    Some(crate::PeerUpdate::Full(p)) if p.is_empty()
                ),
            "actual opening netmap frame must carry new_map_session = true"
        );
    }

    #[test]
    fn l01_is_ping_only_frame_rejects_other_fields() {
        let mut u = StateUpdate {
            ping: Some(
                serde_json::from_value(serde_json::json!({
                    "URL": "https://control.example.com/machine/ping-response?id=1"
                }))
                .unwrap(),
            ),
            ..Default::default()
        };
        assert!(is_ping_only_frame(&u));
        u.session_handle = Some("sess-1".to_owned());
        assert!(!is_ping_only_frame(&u));
    }
}
