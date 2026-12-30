//! Unit tests for ControlRunner.

use std::{collections::HashMap, time::Duration};

#[allow(dead_code)]
/// Choose the DERP home region id, applying Go's selection hysteresis
/// (`netcheck.addReportHistoryAndSetPreferredDERP`). Pure so the decision is unit-testable.
///
/// `measurements` is the current cycle sorted by latency ascending (so `measurements[0]` is the
/// raw-current best). `best_recent` is each region's smoothed (5-min-min) latency. Matching Go's
/// **asymmetric** comparison exactly: the new best candidate is chosen by the *smoothed* `best_recent`
/// latency (`bestAny`), while the old/home region is compared using its *current-cycle* (raw)
/// latency (`oldRegionCurLatency`). Smoothing the best damps oscillation of the best region across
/// the switch boundary that the raw-vs-raw comparison (the prior impl) would still flap on.
///
/// Keeps the `current` home region unless the new best is *meaningfully* lower-latency — switching
/// only when BOTH the current region's raw latency exceeds the smoothed-best by at least
/// `PREFERRED_DERP_ABSOLUTE_DIFF` (10ms) AND the smoothed-best is at most two-thirds of the current
/// region's raw latency (a >~33% improvement). On the first selection (`current` is `None`), when the
/// smoothed-best already IS the current region, or when the current region dropped out of the
/// measurements, returns the best directly. `None` only if `measurements` is empty.
fn select_home_region(
    current: Option<ts_derp::RegionId>,
    measurements: &[ts_netcheck::RegionResult],
    best_recent: &HashMap<ts_derp::RegionId, Duration>,
) -> Option<ts_derp::RegionId> {
    /// Go `netcheck.preferredDERPAbsoluteDiff`.
    const PREFERRED_DERP_ABSOLUTE_DIFF: Duration = Duration::from_millis(10);

    // The smoothed latency for a region: its `best_recent` if present, else its current sample (a
    // region seen only this cycle has a 1-sample history, so its min == its current latency anyway).
    let smoothed = |m: &ts_netcheck::RegionResult| -> Duration {
        best_recent.get(&m.id).copied().unwrap_or(m.latency)
    };

    // Pick the best candidate by SMOOTHED latency (Go `bestAny = min over regions of bestRecent`).
    // `measurements` is sorted by raw latency, but smoothing can reorder, so scan for the smoothed
    // minimum explicitly rather than trusting `measurements[0]`.
    let best = measurements.iter().min_by_key(|m| smoothed(m))?;
    let best_any = smoothed(best);

    let Some(old_id) = current.filter(|id| *id != best.id) else {
        // First selection, or the smoothed-best already is the current home region.
        return Some(best.id);
    };

    // Compare against the old region's CURRENT (raw) latency this cycle, if it is still present —
    // Go's `oldRegionCurLatency`, deliberately unsmoothed (the asymmetry).
    match measurements.iter().find(|m| m.id == old_id) {
        Some(old) => {
            // Byte-faithful to Go: `oldRegionCurLatency - bestAny < 10ms || bestAny >
            // oldRegionCurLatency/3*2`. `saturating_sub` matches Go's signed subtraction for the
            // `< 10ms` test (when `old < best_any` Go is negative → `< 10ms` true; saturating_sub
            // floors to 0 → also true). The two-thirds rule uses INTEGER `Duration` division
            // `(old/3)*2` — NOT float `* 2.0/3.0`: Go computes the threshold in integer nanoseconds
            // (`oldNs/3` truncates), and float arithmetic diverges from it at the exact 2/3 boundary
            // with whole-millisecond inputs (e.g. old=36ms, best=24ms: Go's `24ms > 24ms` is false →
            // switch, but float `0.024 > 0.0239999997` is true → keep). `Duration / u32` truncates
            // nanos exactly like Go and `* u32` is exact, reproducing `oldRegionCurLatency/3*2`.
            let keep_old = old.latency.saturating_sub(best_any) < PREFERRED_DERP_ABSOLUTE_DIFF
                || best_any > (old.latency / 3) * 2;
            Some(if keep_old { old.id } else { best.id })
        }
        // The current region is no longer reachable this cycle: take the new best.
        None => Some(best.id),
    }
}

#[cfg(test)]
mod reauth_bridge_tests {
    use tokio::sync::watch;

    use super::super::bridge_reauth_url_to_state;
    use crate::DeviceState;

    fn url(s: &str) -> url::Url {
        s.parse().unwrap()
    }

    /// The bridge maps a surfaced re-auth URL onto `DeviceState::NeedsLogin(url)` — the fix's core:
    /// a mid-session `MachineNotAuthorized` (forwarded by the control client as `Some(url)`) becomes
    /// the "needs login" state the IPN bus turns into `browse_to_url`.
    #[test]
    fn bridge_maps_auth_url_to_needs_login() {
        let u = url("https://login.example/auth");
        let (tx, rx) = watch::channel(DeviceState::Running);

        bridge_reauth_url_to_state(&tx, Some(&u));

        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));
    }

    /// `None` never drives a transition — the recovery to `Running` is the netmap self-node
    /// handler's job, so the bridge ignores a `None` and leaves the state untouched.
    #[test]
    fn bridge_none_leaves_state_unchanged() {
        let (tx, rx) = watch::channel(DeviceState::Running);

        bridge_reauth_url_to_state(&tx, None);

        assert_eq!(*rx.borrow(), DeviceState::Running);
    }

    /// Re-surfacing the same URL across retries does not re-fire the watch (`send_if_modified`
    /// dedupe against the cell's current value), so a stuck re-auth does not thrash subscribers.
    #[test]
    fn bridge_same_url_does_not_refire() {
        let u = url("https://login.example/auth");
        let (tx, mut rx) = watch::channel(DeviceState::Running);

        bridge_reauth_url_to_state(&tx, Some(&u)); // first: fires
        assert!(rx.has_changed().unwrap(), "first NeedsLogin fires");
        rx.mark_unchanged();
        bridge_reauth_url_to_state(&tx, Some(&u)); // same URL: deduped
        assert!(
            !rx.has_changed().unwrap(),
            "the same re-auth URL must not re-fire the state watch"
        );
    }

    /// A genuinely different re-auth URL after a prior one fires again (the dedupe tracks changes,
    /// it does not pin the first URL forever).
    #[test]
    fn bridge_new_url_after_prior_fires() {
        let a = url("https://login.example/a");
        let b = url("https://login.example/b");
        let (tx, rx) = watch::channel(DeviceState::Running);

        bridge_reauth_url_to_state(&tx, Some(&a));
        bridge_reauth_url_to_state(&tx, Some(&b));

        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(b));
    }

    /// End-to-end of the *clear* contract: after the bridge sets `NeedsLogin`, the netmap self-node
    /// path (modeled here as a direct `send_replace(Running)`, the exact transition the
    /// `StreamMessage::Next` handler performs on the next good self-node) flips back to `Running`.
    /// This pins that the bridge does NOT need a `None`-clear arm — recovery is owned elsewhere.
    #[test]
    fn running_netmap_clears_needs_login() {
        let u = url("https://login.example/auth");
        let (tx, rx) = watch::channel(DeviceState::Running);

        bridge_reauth_url_to_state(&tx, Some(&u));
        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));

        // The self-node handler's recovery transition (next good netmap self-node → Running).
        tx.send_replace(DeviceState::Running);
        assert_eq!(*rx.borrow(), DeviceState::Running);
    }

    /// Fix 2 — the bridge must NOT clobber an in-flight automatic re-auth. While the cell holds
    /// `Reauthenticating`, an auth URL surfaced by the rotated re-register (over the same
    /// `auth_url_tx` cell) must leave the state UNTOUCHED: flipping to `NeedsLogin` would surface a
    /// misleading `browse_to_url` on a headless node and, by moving the cell off `Reauthenticating`,
    /// re-arm a second node-key rotation that loses the original `OldNodeKey` anchor. The auto-reauth
    /// path owns the cell until it recovers to `Running` or trips to `Expired`.
    #[test]
    fn bridge_does_not_clobber_reauthenticating() {
        let u = url("https://login.example/auth");
        let (tx, rx) = watch::channel(DeviceState::Reauthenticating);

        bridge_reauth_url_to_state(&tx, Some(&u));

        assert_eq!(
            *rx.borrow(),
            DeviceState::Reauthenticating,
            "a surfaced auth URL must not downgrade an in-flight auto-reauth to NeedsLogin"
        );
    }

    /// The no-clobber guard is scoped to `Reauthenticating` only — it does not change the bridge's
    /// behavior in any other state. From `Running` (and likewise `Connecting`/`NeedsLogin`) a
    /// surfaced URL still drives `NeedsLogin` as before, so an ordinary interactive re-auth is
    /// unaffected.
    #[test]
    fn bridge_still_sets_needs_login_from_non_reauthenticating() {
        let u = url("https://login.example/auth");
        for start in [
            DeviceState::Running,
            DeviceState::Connecting,
            DeviceState::Expired,
        ] {
            let (tx, rx) = watch::channel(start);
            bridge_reauth_url_to_state(&tx, Some(&u));
            assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u.clone()));
        }
    }

    #[test]
    fn reauth_abort_exits_reauthenticating_to_expired_and_allows_subsequent_k_old_url() {
        let u = url("https://login.example/k-old");
        let (tx, rx) = watch::channel(DeviceState::Reauthenticating);
        super::super::apply_reauth_abort_to_state(&tx);
        assert_eq!(*rx.borrow(), DeviceState::Expired);

        // Once settled at `Expired`, a fresh `AuthURL` minted for `K_old` surfaces cleanly.
        bridge_reauth_url_to_state(&tx, Some(&u));
        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));

        // Non-Reauthenticating states are untouched.
        let (tx3, rx3) = watch::channel(DeviceState::Running);
        super::super::apply_reauth_abort_to_state(&tx3);
        assert_eq!(*rx3.borrow(), DeviceState::Running);
        assert!(!rx3.has_changed().unwrap());
    }

    #[test]
    fn expired_step_preserves_needs_login_while_running_and_reauthing_override() {
        let u = url("https://login.example/k-old");
        let (tx, rx) = watch::channel(DeviceState::NeedsLogin(u.clone()));

        assert!(!super::super::apply_reauth_step_to_state(
            &tx,
            &DeviceState::Expired
        ));
        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u.clone()));

        assert!(!super::super::apply_reauth_step_to_state(
            &tx,
            &DeviceState::Reauthenticating
        ));
        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));

        assert!(super::super::apply_reauth_step_to_state(
            &tx,
            &DeviceState::Running
        ));
        assert_eq!(*rx.borrow(), DeviceState::Running);

        tx.send_replace(DeviceState::Expired);
        assert!(super::super::apply_reauth_step_to_state(
            &tx,
            &DeviceState::Reauthenticating
        ));
        assert_eq!(*rx.borrow(), DeviceState::Reauthenticating);
    }
}

#[cfg(test)]
mod self_node_key_expired_tests {
    use std::time::{Duration, Instant};

    use chrono::{DateTime, TimeDelta, Utc};
    use ts_control::{EXPIRY_TIMER_SLACK_SECS, Node, StableNodeId, TailnetAddress};

    use super::super::{ControlClock, self_expiry_delay, self_node_key_expired};

    pub(super) fn make_self_node(
        key_byte: u8,
        expiry: Option<DateTime<Utc>>,
        expired: bool,
    ) -> Node {
        Node {
            id: 1,
            stable_id: StableNodeId("self-1".to_string()),
            hostname: "router".to_string(),
            user_id: 0,
            tailnet: Some("tailnet.internal".to_string()),
            tags: Vec::new(),
            addresses: vec![
                "100.64.0.1/32".parse().unwrap(),
                "fd7a:115c:a1e0::1/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.1/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
            },
            node_key: [key_byte; 32].into(),
            node_key_expiry: expiry,
            expired,
            online: Some(true),
            last_seen: None,
            machine_key: None,
            disco_key: None,
            accepted_routes: Vec::new(),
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
        }
    }

    #[test]
    fn honors_monotonic_control_clock_ntp_jumps_timer_delays_and_boot_latch() {
        let mono_t0 = Instant::now();
        let control_t = DateTime::from_timestamp(1_796_000_000, 0).unwrap();
        let future_exp = control_t + TimeDelta::minutes(5);

        // 1. Fast local clock (`local_now` 24h ahead of `control_time`, past `future_exp`):
        //    must NOT falsely report expired AND must schedule exact `5m + slack` delay.
        let fast_local = control_t + TimeDelta::hours(24);
        let mut clock = ControlClock::default();
        assert_eq!(
            clock.observe_with_local(control_t, fast_local, mono_t0),
            (true, true)
        );
        let node = make_self_node(1, Some(future_exp), false);
        let mut boot_latch = None;
        assert!(!self_node_key_expired(
            &node,
            &clock,
            mono_t0,
            fast_local,
            &mut boot_latch,
            false
        ));
        assert_eq!(
            self_expiry_delay(&node, &clock, mono_t0, fast_local),
            Some(Duration::from_secs(300 + EXPIRY_TIMER_SLACK_SECS as u64))
        );

        // 2. Pre-NTP router boot (`local_now = 1970-01-01`) followed by `sysntpd` jumping
        //    `CLOCK_REALTIME` forward to `control_t + 15s` while monotonic clock only advanced 15s:
        //    monotonic `ControlClock` must NOT double-count the +56.9y delta!
        let pre_ntp_local = DateTime::from_timestamp(0, 0).unwrap();
        let mut ntp_clock = ControlClock::default();
        assert_eq!(
            ntp_clock.observe_with_local(control_t, pre_ntp_local, mono_t0),
            (true, true)
        );
        assert_eq!(
            self_expiry_delay(&node, &ntp_clock, mono_t0, pre_ntp_local),
            Some(Duration::from_secs(300 + EXPIRY_TIMER_SLACK_SECS as u64)),
            "pre-NTP timer delay must be 310s, never 56.9 years"
        );
        let mono_t15 = mono_t0 + Duration::from_secs(15);
        let post_ntp_local = control_t + TimeDelta::seconds(15);
        assert!(
            !self_node_key_expired(
                &node,
                &ntp_clock,
                mono_t15,
                post_ntp_local,
                &mut boot_latch,
                false
            ),
            "post-boot NTP CLOCK_REALTIME jump must not falsely expire a healthy key"
        );
        assert_eq!(
            self_expiry_delay(&node, &ntp_clock, mono_t15, post_ntp_local),
            Some(Duration::from_secs(285 + EXPIRY_TIMER_SLACK_SECS as u64))
        );

        // Exact-second expiry (`mono_t300` -> `control_now == future_exp`) transitions to expired.
        let mono_t300 = mono_t0 + Duration::from_secs(300);
        assert!(self_node_key_expired(
            &node,
            &ntp_clock,
            mono_t300,
            pre_ntp_local,
            &mut boot_latch,
            false
        ));
        assert_eq!(
            self_expiry_delay(&node, &ntp_clock, mono_t300, pre_ntp_local),
            None
        );

        // 3. Wire `node.expired == true` with `node_key_expiry == None` is always expired.
        let wire_flagged = make_self_node(1, None, true);
        assert!(self_node_key_expired(
            &wire_flagged,
            &ControlClock::default(),
            mono_t0,
            pre_ntp_local,
            &mut boot_latch,
            false
        ));

        // 4. `boot_expired_key` latch holds across opening frame, cached non-Node re-evaluations,
        //    and unchanged post-connect echoes (`expiry_cleared_by_control == false`), clearing
        //    only when explicitly cleared (`true`), extended (`exp > control_now`), or rotated.
        let unflagged_no_exp = make_self_node(1, None, false);
        let mut boot_latch = Some(unflagged_no_exp.node_key);
        assert!(self_node_key_expired(
            &unflagged_no_exp,
            &ntp_clock,
            mono_t0,
            pre_ntp_local,
            &mut boot_latch,
            false
        ));
        assert_eq!(boot_latch, Some(unflagged_no_exp.node_key));

        assert!(!self_node_key_expired(
            &unflagged_no_exp,
            &ntp_clock,
            mono_t0,
            pre_ntp_local,
            &mut boot_latch,
            true
        ));
        assert_eq!(boot_latch, None);

        let mut boot_latch2 = Some(node.node_key);
        assert!(!self_node_key_expired(
            &node,
            &clock,
            mono_t0,
            fast_local,
            &mut boot_latch2,
            false
        ));
        assert_eq!(boot_latch2, None);

        let rotated = make_self_node(2, None, false);
        let mut boot_latch3 = Some(unflagged_no_exp.node_key);
        assert!(!self_node_key_expired(
            &rotated,
            &ControlClock::default(),
            mono_t0,
            pre_ntp_local,
            &mut boot_latch3,
            false
        ));
        assert_eq!(boot_latch3, None);

        // 5. Extreme `DateTime::<Utc>::MAX_UTC` is rejected (`[H-08]`) without panicking, and
        //    sub-1s cumulative drift eventually crosses the 1s threshold to re-anchor.
        let mut max_clock = ControlClock::default();
        assert!(!max_clock.observe(DateTime::<Utc>::MAX_UTC, mono_t0));
        assert!(!max_clock.is_anchored());

        let mut drift_clock = ControlClock::default();
        assert_eq!(
            drift_clock.observe_with_local(control_t, control_t, mono_t0),
            (true, true)
        );
        // +800ms drift (< 1000ms) keeps original anchor so cumulative +1600ms triggers `true`.
        assert_eq!(
            drift_clock.observe_with_local(
                control_t + TimeDelta::milliseconds(50_800),
                control_t + TimeDelta::seconds(50),
                mono_t0 + Duration::from_secs(50),
            ),
            (true, false)
        );
        assert_eq!(
            drift_clock.observe_with_local(
                control_t + TimeDelta::milliseconds(101_600),
                control_t + TimeDelta::seconds(100),
                mono_t0 + Duration::from_secs(100),
            ),
            (true, true)
        );
    }
}

#[cfg(test)]
mod retain_dns_config_tests {
    use tokio::sync::watch;

    use super::super::retain_dns_config;

    fn cfg(cert_domains: &[&str]) -> ts_control::DnsConfig {
        ts_control::DnsConfig {
            magic_dns: true,
            cert_domains: cert_domains.iter().map(|d| (*d).to_owned()).collect(),
            ..Default::default()
        }
    }

    /// A delta without a DNS config keeps the config and cert domains from the last response that
    /// carried one (Go `ms.lastDNSConfig`); a later config replaces both, even an empty one.
    #[test]
    fn delta_without_dns_config_keeps_the_last_one() {
        let (dns_tx, dns_rx) = watch::channel(None);
        let (cert_tx, cert_rx) = watch::channel(Vec::new());

        let full = cfg(&["host.tail0123.ts.net"]);
        retain_dns_config(&dns_tx, &cert_tx, Some(&full));
        retain_dns_config(&dns_tx, &cert_tx, None);
        assert_eq!(*dns_rx.borrow(), Some(full));
        assert_eq!(*cert_rx.borrow(), vec!["host.tail0123.ts.net".to_owned()]);

        let emptied = cfg(&[]);
        retain_dns_config(&dns_tx, &cert_tx, Some(&emptied));
        assert_eq!(*dns_rx.borrow(), Some(emptied));
        assert!(cert_rx.borrow().is_empty());
    }
}

#[cfg(test)]
mod sticky_pop_browser_url_tests {
    use tokio::sync::watch;

    use super::super::sticky_update_pop_browser_url;

    fn url(s: &str) -> url::Url {
        s.parse().unwrap()
    }

    /// A non-empty URL publishes to the cell.
    #[test]
    fn non_empty_url_publishes() {
        let (tx, rx) = watch::channel(None);
        let u = url("https://login.example/consent");
        sticky_update_pop_browser_url(&tx, Some(&u));
        assert_eq!(*rx.borrow(), Some(u));
    }

    /// An absent (`None`) update — the common netmap tick — must NOT reset the cell. This is the
    /// regression guard for the thrash bug (a reset-every-tick would coalesce the URL away on the bus).
    #[test]
    fn absent_update_does_not_reset() {
        let u = url("https://login.example/consent");
        let (tx, rx) = watch::channel(Some(u.clone()));
        // Simulate many empty netmap updates.
        for _ in 0..5 {
            sticky_update_pop_browser_url(&tx, None);
        }
        assert_eq!(
            *rx.borrow(),
            Some(u),
            "empty updates must not clear the URL"
        );
    }

    /// The same URL repeated does not re-fire the watch (in-place dedupe via `send_if_modified`), so
    /// a subscriber isn't woken spuriously. Proven by the borrow not having been marked changed.
    #[test]
    fn repeated_same_url_does_not_refire() {
        let u = url("https://login.example/consent");
        let (tx, mut rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&u)); // first: fires
        assert!(rx.has_changed().unwrap(), "first non-empty URL fires");
        rx.mark_unchanged();
        sticky_update_pop_browser_url(&tx, Some(&u)); // same: deduped
        assert!(
            !rx.has_changed().unwrap(),
            "repeating the same URL must not re-fire the watch"
        );
    }

    /// A genuinely new URL after a prior one fires again (sticky but tracks changes).
    #[test]
    fn new_url_after_prior_fires() {
        let a = url("https://login.example/a");
        let b = url("https://login.example/b");
        let (tx, rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&a));
        sticky_update_pop_browser_url(&tx, Some(&b));
        assert_eq!(*rx.borrow(), Some(b));
    }

    /// The realistic session sequence: a URL stays sticky through a run of `None` ticks, and a
    /// *different* URL after that gap still fires. Chains the legs the other tests cover in isolation
    /// (the actual control cadence is "URL, then many empty updates, then maybe a new URL").
    #[test]
    fn sticky_through_none_gap_then_new_url_fires() {
        let a = url("https://login.example/a");
        let b = url("https://login.example/b");
        let (tx, rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&a));
        for _ in 0..3 {
            sticky_update_pop_browser_url(&tx, None);
        }
        assert_eq!(*rx.borrow(), Some(a), "stayed sticky through the None gap");
        sticky_update_pop_browser_url(&tx, Some(&b));
        assert_eq!(
            *rx.borrow(),
            Some(b),
            "a new URL after a None gap still fires"
        );
    }

    /// Returning to a previously-seen URL (A → B → A) re-fires: the dedupe is against the cell's
    /// *current* value, not a full history, so A after B is a genuine change.
    #[test]
    fn returning_to_prior_url_refires() {
        let a = url("https://login.example/a");
        let b = url("https://login.example/b");
        let (tx, mut rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&a));
        sticky_update_pop_browser_url(&tx, Some(&b));
        rx.mark_unchanged();
        sticky_update_pop_browser_url(&tx, Some(&a)); // back to A: differs from current (B) → fires
        assert!(
            rx.has_changed().unwrap(),
            "returning to a prior URL re-fires"
        );
        assert_eq!(*rx.borrow(), Some(a));
    }

    /// End-to-end de-thrash: feed a realistic netmap cadence (empty, empty, URL, empty, empty)
    /// through the producer into a cell, and count the changes a `run_bus`-style subscriber would
    /// observe via `changed()`. The whole point of the fix is that exactly ONE change survives the
    /// surrounding `None` thrash — the pre-fix code (`send_replace` every tick) would have woken the
    /// subscriber on every empty tick and coalesced the URL away. This exercises the producer + the
    /// watch-subscribe path together (the two halves the unit tests cover in isolation).
    #[tokio::test]
    async fn end_to_end_one_change_survives_none_thrash() {
        let u = url("https://login.example/consent");
        let (tx, mut rx) = watch::channel(None);
        // The cadence control actually sends: mostly-empty MapResponses with one carrying the URL.
        let cadence = [None, None, Some(&u), None, None];
        for incoming in cadence {
            sticky_update_pop_browser_url(&tx, incoming);
        }
        // A subscriber sees exactly one change, and it carries the URL (not a coalesced `None`).
        let mut changes = 0;
        while rx.has_changed().unwrap() {
            let v = rx.borrow_and_update().clone();
            changes += 1;
            assert_eq!(v, Some(u.clone()), "the surviving change carries the URL");
        }
        assert_eq!(changes, 1, "exactly one change survives the None thrash");
    }
}

#[cfg(test)]
mod home_region_hysteresis_tests {
    use core::time::Duration;
    use std::{collections::HashMap, sync::Arc, time::Instant};

    use ts_derp::RegionId;
    use ts_netcheck::RegionResult;

    use super::super::{DERP_HISTORY_MAX_AGE, best_recent};
    use super::select_home_region;

    fn region(id: u32, latency_ms: u64) -> RegionResult {
        RegionResult {
            latency: Duration::from_millis(latency_ms),
            id: RegionId(core::num::NonZeroU32::new(id).unwrap()),
            latency_map_key: format!("region-{id}"),
            connected_remote: "127.0.0.1:0".parse().unwrap(),
        }
    }

    fn rid(id: u32) -> RegionId {
        RegionId(core::num::NonZeroU32::new(id).unwrap())
    }

    /// Call `select_home_region` with NO smoothing history — `best_recent` empty, so each region's
    /// smoothed latency falls back to its current sample, reproducing the original raw-vs-raw
    /// hysteresis these tests pin. (The smoothing-specific tests below pass a populated map.)
    fn sel(current: Option<RegionId>, m: &[RegionResult]) -> Option<RegionId> {
        select_home_region(current, m, &HashMap::new())
    }

    /// Empty measurements yield no selection.
    #[test]
    fn empty_measurements_select_none() {
        assert!(sel(Some(rid(1)), &[]).is_none());
        assert!(sel(None, &[]).is_none());
    }

    /// First selection (no current home region) takes the best (lowest-latency) region directly.
    #[test]
    fn first_selection_takes_best() {
        let m = [region(1, 20), region(2, 50)];
        assert_eq!(sel(None, &m).unwrap(), rid(1));
    }

    /// Jitter within the 10ms absolute-diff band keeps the current region (no flap). Current=region 2
    /// at 25ms; new best=region 1 at 20ms (only 5ms better) -> keep region 2.
    #[test]
    fn keeps_current_when_within_absolute_diff() {
        let m = [region(1, 20), region(2, 25)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(2),
            "a 5ms improvement (< 10ms) must not flap the home region"
        );
    }

    /// A meaningful improvement (>10ms AND best <= 2/3 of current) switches. Current=region 2 at
    /// 100ms; new best=region 1 at 20ms -> switch to region 1.
    #[test]
    fn switches_on_meaningful_improvement() {
        let m = [region(1, 20), region(2, 100)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(1),
            "a large improvement must switch the home region"
        );
    }

    /// The two-thirds rule: even past the 10ms absolute diff, an improvement that does not beat 2/3
    /// of the current latency keeps the current region. current=60ms, best=45ms: diff=15ms (>10ms,
    /// so the absolute test alone would switch), but 45 > 60*2/3=40, so keep.
    #[test]
    fn keeps_current_when_two_thirds_rule_not_met() {
        let m = [region(1, 45), region(2, 60)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(2),
            "best (45ms) is not <= 2/3 of current (40ms), so keep current despite >10ms diff"
        );
    }

    /// When the current home region is no longer present in the measurements, take the new best.
    #[test]
    fn switches_when_current_region_absent() {
        let m = [region(1, 20), region(3, 25)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(1),
            "a current region absent from the measurements falls through to the best"
        );
    }

    /// When the best already IS the current home region, it is kept (no spurious change).
    #[test]
    fn keeps_current_when_it_is_already_best() {
        let m = [region(2, 20), region(1, 50)];
        assert_eq!(sel(Some(rid(2)), &m).unwrap(), rid(2));
    }

    /// The exit-node suggestion ranks on the *union* of the retained partial measurements, not on
    /// the newest one — this fork's form of upstream's `TestRecentReportsRetainFullNetcheck`.
    ///
    /// Go retains reports for `fullReportInterval + ReportTimeout` so the history is guaranteed to
    /// hold one *full* netcheck. This fork never produces a full one: `complete_threshold` ends
    /// every measurement once three regions have answered, so the window instead has to hold enough
    /// *partial* reports for their union to cover every region. Both halves are asserted against
    /// the production code — `best_recent`, which `ControlRunner::recent_region_latency` serves the
    /// suggestion from, and `suggest_exit_node`, the ranking itself.
    #[test]
    fn partial_reports_union_keeps_every_region_rankable() {
        use ts_control::StableNodeId;

        use crate::exit_node_suggest::{ExitNodeCandidate, suggest_exit_node};

        let now = Instant::now();

        // Six measurement cycles, each naming only three regions — what a `complete_threshold: 3`
        // measurement produces against a real derp map. The nearby regions 1/2/3 answer nearly every
        // cycle; region 9 (far away, 300ms) got in exactly ONE cycle, four minutes ago; region 7 has
        // never been measured at all. The 10-minute-old cycle is outside the retention window and
        // its absurdly good 5ms sample for region 9 must not survive into the ranking.
        let history = vec![
            (now - Duration::from_secs(600), Arc::new(vec![region(9, 5)])),
            (
                now - Duration::from_secs(240),
                Arc::new(vec![region(1, 13), region(2, 20), region(9, 300)]),
            ),
            (
                now - Duration::from_secs(180),
                Arc::new(vec![region(1, 11), region(2, 21), region(3, 30)]),
            ),
            (
                now - Duration::from_secs(120),
                Arc::new(vec![region(1, 14), region(2, 19), region(3, 31)]),
            ),
            (
                now - Duration::from_secs(60),
                Arc::new(vec![region(1, 10), region(2, 23), region(3, 29)]),
            ),
            (
                now,
                Arc::new(vec![region(1, 12), region(2, 18), region(3, 28)]),
            ),
        ];

        // Half one: every region any in-window cycle reached still has a latency to rank on, at its
        // lowest in-window sample. Region 9's stale 5ms is evicted; its 300ms stands.
        let recent = best_recent(&history, now, DERP_HISTORY_MAX_AGE);
        for (id, want_ms) in [(1, 10), (2, 18), (3, 28), (9, 300)] {
            assert_eq!(
                recent.get(&rid(id)).copied(),
                Some(Duration::from_millis(want_ms)),
                "region {id} must still be rankable off the retained history"
            );
        }
        assert!(
            !recent.contains_key(&rid(7)),
            "a region no in-window cycle ever measured has no latency"
        );

        fn exit_node(id: u32, derp: u32) -> ExitNodeCandidate {
            ExitNodeCandidate {
                stable_id: StableNodeId(format!("stable{id}")),
                name: format!("peer{id}"),
                derp_region: Some(rid(derp)),
                online: Some(true),
                advertises_exit_route: true,
                has_suggest_cap: true,
            }
        }
        // One exit node in the far-but-measured region 9, one in the never-measured region 7.
        let candidates = [exit_node(9, 9), exit_node(7, 7)];
        let first_node = |nodes: &[ExitNodeCandidate], _: Option<&StableNodeId>| nodes[0].clone();

        // Half two: ranked on the history, region 9's four-minute-old 300ms beats region 7's nothing,
        // and the uniform region pick is never reached.
        let no_random = |_: &[RegionId]| panic!("select_region must not be reached");
        let got = suggest_exit_node(Some(1), &recent, &candidates, None, &no_random, &first_node)
            .expect("ok")
            .expect("some");
        assert_eq!(
            got.id,
            StableNodeId("stable9".to_owned()),
            "a region measured four minutes ago must still beat an unmeasured one"
        );

        // The regression this replaces: ranked on the NEWEST report alone — regions 1/2/3, the only
        // ones that cycle answered — neither candidate's region has a latency, so the suggestion
        // falls through to the uniform random pick and the unmeasured region 7 can win the coin flip.
        let newest: HashMap<RegionId, Duration> = history
            .last()
            .unwrap()
            .1
            .iter()
            .map(|r| (r.id, r.latency))
            .collect();
        let pick_seven = |regions: &[RegionId]| {
            assert!(regions.contains(&rid(7)) && regions.contains(&rid(9)));
            rid(7)
        };
        let got = suggest_exit_node(
            Some(1),
            &newest,
            &candidates,
            None,
            &pick_seven,
            &first_node,
        )
        .expect("ok")
        .expect("some");
        assert_eq!(
            got.id,
            StableNodeId("stable7".to_owned()),
            "ranking on one partial report leaves both candidates unmeasured and picks at random"
        );
    }

    /// `best_recent` is each region's MINIMUM latency over the in-window reports; a report older than
    /// `max_age` is excluded.
    #[test]
    fn best_recent_is_min_over_window_and_evicts_aged() {
        let now = Instant::now();
        // Two in-window reports for region 1 (50ms then 20ms) → min 20ms; region 2 once at 30ms.
        // One aged report (region 1 at 5ms) outside the window must be ignored.
        let history = vec![
            (
                now - Duration::from_secs(10 * 60), // aged out (> 5min)
                Arc::new(vec![region(1, 5)]),
            ),
            (
                now - Duration::from_secs(60),
                Arc::new(vec![region(1, 50), region(2, 30)]),
            ),
            (now, Arc::new(vec![region(1, 20)])),
        ];
        let br = best_recent(&history, now, DERP_HISTORY_MAX_AGE);
        assert_eq!(
            br.get(&rid(1)).copied(),
            Some(Duration::from_millis(20)),
            "region 1 min over the window is 20ms (the aged 5ms is excluded)"
        );
        assert_eq!(br.get(&rid(2)).copied(), Some(Duration::from_millis(30)));
    }

    /// The asymmetric comparison: the new best is chosen by its SMOOTHED (best_recent) latency while
    /// the old region is compared on its RAW current latency. A best region whose CURRENT sample
    /// looks much better but whose 5-min MIN is only marginally better must NOT flap the home region
    /// — exactly the oscillation the raw-vs-raw comparison would have switched on.
    #[test]
    fn smoothed_best_damps_oscillation_across_boundary() {
        // Current home = region 2, raw 60ms this cycle. Region 1's CURRENT sample is 20ms (a >2/3,
        // >10ms improvement → raw-vs-raw would SWITCH), but its 5-min MIN (best_recent) is 50ms
        // (it oscillates). Smoothed-best 50ms vs raw-old 60ms: diff 10ms is NOT < 10ms, but
        // 50 > 60*2/3=40 → keepOld. So we KEEP region 2, where the raw comparison would have flapped.
        let m = [region(1, 20), region(2, 60)];
        let mut br = HashMap::new();
        br.insert(rid(1), Duration::from_millis(50)); // smoothed best is worse than its raw sample
        br.insert(rid(2), Duration::from_millis(60));
        assert_eq!(
            select_home_region(Some(rid(2)), &m, &br).unwrap(),
            rid(2),
            "a best region whose 5-min min is only marginally better must not flap the home region"
        );

        // Sanity: with NO smoothing (raw 20ms best), the same inputs WOULD switch — proving the
        // smoothing is what holds it.
        assert_eq!(
            select_home_region(Some(rid(2)), &m, &HashMap::new()).unwrap(),
            rid(1),
            "raw-vs-raw (no smoothing) switches on the 20ms-vs-60ms current samples"
        );
    }

    /// Smoothing can reorder which region is "best": `measurements` is sorted by raw latency, but the
    /// smoothed minimum may favor a different region. `select_home_region` must pick by smoothed
    /// latency, not blindly trust `measurements[0]`.
    #[test]
    fn smoothed_best_may_differ_from_raw_first() {
        // Raw order: region 1 (10ms) is first. But region 2's 5-min min is 5ms while region 1's is
        // 40ms (region 1's 10ms was a lucky low sample). Smoothed-best is region 2. First selection.
        let m = [region(1, 10), region(2, 12)];
        let mut br = HashMap::new();
        br.insert(rid(1), Duration::from_millis(40));
        br.insert(rid(2), Duration::from_millis(5));
        assert_eq!(
            select_home_region(None, &m, &br).unwrap(),
            rid(2),
            "the smoothed-best region wins even when it is not the raw-latency first"
        );
    }

    /// Byte-faithful integer two-thirds boundary (the float-vs-integer divergence): at exactly
    /// `best == old * 2/3` (old=36ms, best=24ms), Go's integer `bestAny > old/3*2` = `24ms > 24ms`
    /// is FALSE, so it does NOT keep on the 2/3 arm; and `cond_a` `36-24=12ms < 10ms` is also false,
    /// so Go SWITCHES. A float `0.024 > 0.036*2.0/3.0 = 0.0239999997` would wrongly KEEP. This test
    /// pins the integer math: it must switch to the best.
    #[test]
    fn two_thirds_boundary_is_integer_not_float() {
        let m = [region(1, 24), region(2, 36)];
        // No smoothing (raw == smoothed): isolates the 2/3 arithmetic at the exact boundary.
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(1),
            "at best == old*2/3 the integer rule does NOT keep (Go switches); a float rule would keep"
        );
    }

    /// The `cond_a` (absolute-diff) arm via `saturating_sub`: when the old region's RAW current
    /// latency is FASTER than the smoothed-best (old=20ms raw, smoothed-best=50ms), `old - best_any`
    /// underflows. Go's signed subtraction is negative (`< 10ms` → keepOld); `saturating_sub` floors
    /// to 0 (`< 10ms` → keepOld) — same outcome. The old region is kept.
    #[test]
    fn old_faster_than_smoothed_best_keeps_via_absolute_diff() {
        let m = [region(1, 15), region(2, 20)];
        let mut br = HashMap::new();
        br.insert(rid(1), Duration::from_millis(18)); // smoothed-best = region 1 at 18ms
        br.insert(rid(2), Duration::from_millis(25)); // region 2 smoothed worse than its raw 20ms
        // best_any = 18ms (region 1). old (region 2) RAW = 20ms. 20 - 18 = 2ms < 10ms → keepOld.
        assert_eq!(
            select_home_region(Some(rid(2)), &m, &br).unwrap(),
            rid(2),
            "old raw (20ms) within 10ms of smoothed-best (18ms) keeps via the absolute-diff arm"
        );
    }

    #[test]
    fn tier1_private_beats_faster_tier2_public() {
        let m = [region(5, 5), region(901, 45)];
        let mut streak = None;
        assert_eq!(
            super::super::select_home_region_tiered(None, &m, &HashMap::new(), None, &mut streak),
            Some(rid(901)),
            "Tier-1 private region >= 900 must beat faster Tier-2 public region"
        );
    }

    #[test]
    fn immediate_single_cycle_failover_when_current_drops() {
        let mut streak = None;
        // 901 disappeared from measurements; 902 is still up -> switch immediately on 1st sample.
        let m = [region(5, 4), region(902, 20)];
        assert_eq!(
            super::super::select_home_region_tiered(
                Some(rid(901)),
                &m,
                &HashMap::new(),
                Some(901),
                &mut streak,
            ),
            Some(rid(902)),
            "dropping current home must failover in 1 cycle and fail open when preferred 901 is down"
        );
    }

    #[test]
    fn failback_requires_two_samples_and_15ms_margin_or_tier_upgrade() {
        let mut streak = None;
        // Both Tier-1 reachable; 901 is 10ms vs 902 at 30ms (>= 15ms margin): 1st stays, 2nd switches.
        let m = [region(901, 10), region(902, 30)];
        assert_eq!(
            super::super::select_home_region_tiered(
                Some(rid(902)),
                &m,
                &HashMap::new(),
                None,
                &mut streak,
            ),
            Some(rid(902))
        );
        assert_eq!(
            super::super::select_home_region_tiered(
                Some(rid(902)),
                &m,
                &HashMap::new(),
                None,
                &mut streak,
            ),
            Some(rid(901))
        );

        // Within 15ms margin (10ms vs 20ms) -> keep current 902 without flapping.
        let m_close = [region(901, 10), region(902, 20)];
        assert_eq!(
            super::super::select_home_region_tiered(
                Some(rid(902)),
                &m_close,
                &HashMap::new(),
                None,
                &mut streak,
            ),
            Some(rid(902))
        );
        assert_eq!(
            super::super::select_home_region_tiered(
                Some(rid(902)),
                &m_close,
                &HashMap::new(),
                None,
                &mut streak,
            ),
            Some(rid(902))
        );

        // Upgrade from Tier-2 (5 at 4ms) back to Tier-1 (901 at 45ms): 2 samples, no latency margin.
        let m_up = [region(5, 4), region(901, 45)];
        assert_eq!(
            super::super::select_home_region_tiered(
                Some(rid(5)),
                &m_up,
                &HashMap::new(),
                None,
                &mut streak,
            ),
            Some(rid(5))
        );
        assert_eq!(
            super::super::select_home_region_tiered(
                Some(rid(5)),
                &m_up,
                &HashMap::new(),
                None,
                &mut streak,
            ),
            Some(rid(901))
        );
    }

    #[test]
    fn preferred_derp_pins_within_tier1() {
        let mut streak = None;
        let m = [region(902, 2), region(901, 45)];
        assert_eq!(
            super::super::select_home_region_tiered(
                None,
                &m,
                &HashMap::new(),
                Some(901),
                &mut streak,
            ),
            Some(rid(901))
        );
    }

    #[test]
    fn single_sweep_lucky_spike_in_best_recent_does_not_force_switch() {
        let mut streak = None;
        let sweep1 = [region(1, 60), region(2, 40)];
        let mut br1 = HashMap::new();
        br1.insert(rid(1), Duration::from_millis(60));
        br1.insert(rid(2), Duration::from_millis(40));

        assert_eq!(
            super::super::select_home_region_tiered(Some(rid(1)), &sweep1, &br1, None, &mut streak),
            Some(rid(1))
        );
        assert_eq!(streak, Some((rid(2), 1)));

        // Sweep 2: region 2 regresses to 62ms while `best_recent` still remembers its 40ms spike.
        // Confirmation must require current-sweep margin, keep region 1, and reset `streak`.
        let sweep2 = [region(1, 60), region(2, 62)];
        assert_eq!(
            super::super::select_home_region_tiered(Some(rid(1)), &sweep2, &br1, None, &mut streak),
            Some(rid(1))
        );
        assert_eq!(streak, None);
    }

    #[test]
    fn measurement_seq_gate_deduplicates_and_rejects_stale_sweeps() {
        use super::super::should_apply_measurement_seq;

        let mut last = 0;
        // Pre-map empty report (seq=0) applies idempotently only before any real sweep (seq >= 1).
        assert!(should_apply_measurement_seq(&mut last, 0));
        assert_eq!(last, 0);

        // First real sweep applies once; duplicate seq=1 is skipped.
        assert!(should_apply_measurement_seq(&mut last, 1));
        assert_eq!(last, 1);
        assert!(!should_apply_measurement_seq(&mut last, 1));

        // Pre-map seq=0 arriving late after real sweep seq=1 is rejected.
        assert!(!should_apply_measurement_seq(&mut last, 0));

        // Interleaved sweep seq=2 advances past seq=1; late seq=1 RPC cannot double-apply or clobber seq=2.
        assert!(should_apply_measurement_seq(&mut last, 2));
        assert_eq!(last, 2);
        assert!(
            !should_apply_measurement_seq(&mut last, 1),
            "late sweep seq=1 must not regress seq=2"
        );
        assert_eq!(last, 2);
    }
}

#[cfg(test)]
mod expiry_action_tests {
    use super::super::{ExpiryAction, expiry_action};

    /// Not expired → `Running`, regardless of the other inputs (the gate fields are only consulted
    /// once the key is expired).
    #[test]
    fn not_expired_is_always_running() {
        for has_auth_key in [false, true] {
            for reauth_enabled in [false, true] {
                assert_eq!(
                    expiry_action(false, has_auth_key, reauth_enabled),
                    ExpiryAction::Running,
                    "a non-expired key is Running for any gate combination"
                );
            }
        }
    }

    /// The ONLY input combination that auto-reauths: expired AND auth key retained AND reauth enabled.
    #[test]
    fn expired_with_authkey_and_reauth_enabled_reauthenticates() {
        assert_eq!(
            expiry_action(true, true, true),
            ExpiryAction::Reauthenticate
        );
    }

    /// Every other expired combination falls back to the terminal `Expired` (no auth key or reauth disabled).
    #[test]
    fn expired_falls_back_to_expired_for_every_other_combination() {
        for has_auth_key in [false, true] {
            for reauth_enabled in [false, true] {
                let action = expiry_action(true, has_auth_key, reauth_enabled);
                if has_auth_key && reauth_enabled {
                    assert_eq!(action, ExpiryAction::Reauthenticate);
                } else {
                    assert_eq!(
                        action,
                        ExpiryAction::Expired,
                        "expired with has_auth_key={has_auth_key}, \
                         reauth_enabled={reauth_enabled} must be Expired"
                    );
                }
            }
        }
    }

    /// No auth key forces `Expired`: there is nothing to non-interactively re-register with, so even
    /// with reauth enabled the node goes terminal.
    #[test]
    fn no_auth_key_forces_expired() {
        assert_eq!(expiry_action(true, false, true), ExpiryAction::Expired);
    }

    /// The config opt-out: `reauth_on_expiry=false` forces `Expired` even with an auth key.
    #[test]
    fn reauth_disabled_forces_expired() {
        assert_eq!(expiry_action(true, true, false), ExpiryAction::Expired);
    }
}

#[cfg(test)]
mod reauth_circuit_tests {
    use super::super::{ExpiryAction, MAX_REAUTH_ATTEMPTS, ReauthState, reauth_circuit_step};

    /// Entering reauth (a `Reauthenticate` verdict while NOT already reauthenticating) fires the
    /// one-shot reauth and starts the counter at 1.
    #[test]
    fn enter_reauth_fires_once_and_starts_counter() {
        let step = reauth_circuit_step(ExpiryAction::Reauthenticate, false, 0);
        assert_eq!(step.next, ReauthState::Reauthenticating);
        assert_eq!(
            step.attempts, 1,
            "the entering attempt starts the counter at 1"
        );
        assert!(step.fire_reauth, "entry fires the one-shot Command::Reauth");
    }

    /// A subsequent expired self-node while ALREADY reauthenticating (prior reauth not recovered)
    /// counts up but does NOT re-fire — re-firing would rotate the node key a second time and lose the
    /// original `OldNodeKey` anchor.
    #[test]
    fn still_reauthing_counts_but_does_not_refire() {
        let step = reauth_circuit_step(ExpiryAction::Reauthenticate, true, 1);
        assert_eq!(step.next, ReauthState::Reauthenticating);
        assert_eq!(
            step.attempts, 2,
            "a non-recovering reauth increments the counter"
        );
        assert!(
            !step.fire_reauth,
            "must NOT re-fire reauth while already reauthenticating (no second rotation)"
        );
    }

    /// At `MAX_REAUTH_ATTEMPTS` consecutive non-recovering reauths, the breaker trips to the terminal
    /// `Expired` and stops re-arming reauth (the one-shot auth-key case settles instead of looping).
    #[test]
    fn trips_to_expired_at_cap() {
        // One step below the cap still stays reauthenticating.
        let below =
            reauth_circuit_step(ExpiryAction::Reauthenticate, true, MAX_REAUTH_ATTEMPTS - 2);
        assert_eq!(below.next, ReauthState::Reauthenticating);
        assert!(!below.fire_reauth);

        // The step that reaches the cap flips to terminal Expired and does not fire.
        let at_cap =
            reauth_circuit_step(ExpiryAction::Reauthenticate, true, MAX_REAUTH_ATTEMPTS - 1);
        assert_eq!(at_cap.attempts, MAX_REAUTH_ATTEMPTS);
        assert_eq!(
            at_cap.next,
            ReauthState::Expired,
            "at the cap the circuit breaker trips to terminal Expired"
        );
        assert!(
            !at_cap.fire_reauth,
            "a tripped breaker never fires another reauth"
        );
    }

    /// A good (non-expired) self-node resets the counter to 0 (the node recovered) — so a later,
    /// genuine expiry cycle gets a fresh full budget of attempts, never a stale leftover count.
    #[test]
    fn running_resets_counter() {
        let step = reauth_circuit_step(ExpiryAction::Running, true, MAX_REAUTH_ATTEMPTS);
        assert_eq!(step.next, ReauthState::Running);
        assert_eq!(
            step.attempts, 0,
            "recovery to Running resets the attempt counter"
        );
        assert!(!step.fire_reauth);
    }

    /// The non-reauth terminal path (`expiry_action` → `Expired`: no auth key / reauth disabled /
    /// TKA-locked) reports `Expired` and never fires reauth; the counter is irrelevant (this path
    /// never armed the machine), so it resets to 0.
    #[test]
    fn expired_action_is_terminal_without_firing() {
        let step = reauth_circuit_step(ExpiryAction::Expired, false, 0);
        assert_eq!(step.next, ReauthState::Expired);
        assert!(!step.fire_reauth);
        assert_eq!(step.attempts, 0);
    }

    /// The full episode as the handler drives it, feeding each step's `attempts` into the next: a
    /// one-shot auth key that never recovers fires reauth exactly ONCE, counts each repeated expired
    /// self-node, and settles on terminal `Expired` at the cap — never an indefinite `Reauthenticating`
    /// spell and never a second rotation.
    #[test]
    fn full_episode_one_shot_key_settles_at_expired_after_one_fire() {
        // Step 1: first expired self-node (state was Running → not already reauthing): enter + fire.
        let s1 = reauth_circuit_step(ExpiryAction::Reauthenticate, false, 0);
        assert_eq!(s1.next, ReauthState::Reauthenticating);
        assert!(s1.fire_reauth);
        let mut attempts = s1.attempts;
        let mut fires = 1; // counted the one fire

        // Steps 2..: still expired while reauthenticating — count only, never re-fire — until the cap.
        loop {
            let s = reauth_circuit_step(ExpiryAction::Reauthenticate, true, attempts);
            if s.fire_reauth {
                fires += 1;
            }
            attempts = s.attempts;
            if s.next == ReauthState::Expired {
                break;
            }
            assert_eq!(s.next, ReauthState::Reauthenticating);
            assert!(attempts < MAX_REAUTH_ATTEMPTS);
        }

        assert_eq!(attempts, MAX_REAUTH_ATTEMPTS, "settles exactly at the cap");
        assert_eq!(
            fires, 1,
            "reauth (and thus a node-key rotation) fires exactly once across the whole episode"
        );

        // Subsequent expired self-node updates AFTER flipping to `Expired` (`already_reauthing == false`)
        // must remain latched at `Expired` without re-arming or firing `Command::Reauth`.
        let post_trip = reauth_circuit_step(ExpiryAction::Reauthenticate, false, attempts);
        assert_eq!(post_trip.next, ReauthState::Expired);
        assert_eq!(post_trip.attempts, MAX_REAUTH_ATTEMPTS);
        assert!(!post_trip.fire_reauth);

        // An intermediate `ExpiryAction::Expired` (e.g. cooldown active) must also preserve the
        // tripped counter rather than resetting it to 0.
        let preserved = reauth_circuit_step(ExpiryAction::Expired, false, attempts);
        assert_eq!(preserved.attempts, MAX_REAUTH_ATTEMPTS);
    }

    /// Recovery then a fresh failing episode: `Reauthenticating → Running` (reset) → a later expiry
    /// re-enters and re-fires. Proves the reset gives the next episode a full attempt budget rather
    /// than carrying a stale count that would trip the breaker early.
    #[test]
    fn recovery_then_new_episode_re_fires() {
        // Episode 1 entry.
        let e1 = reauth_circuit_step(ExpiryAction::Reauthenticate, false, 0);
        assert!(e1.fire_reauth);
        // A non-recovering step, then recovery to Running resets.
        let mid = reauth_circuit_step(ExpiryAction::Reauthenticate, true, e1.attempts);
        assert_eq!(mid.attempts, 2);
        let recovered = reauth_circuit_step(ExpiryAction::Running, true, mid.attempts);
        assert_eq!(recovered.attempts, 0);

        // Episode 2: a fresh expiry (state is Running again → not already reauthing) re-enters + fires.
        let e2 = reauth_circuit_step(ExpiryAction::Reauthenticate, false, recovered.attempts);
        assert_eq!(e2.next, ReauthState::Reauthenticating);
        assert_eq!(e2.attempts, 1, "the new episode starts fresh at 1");
        assert!(
            e2.fire_reauth,
            "a new episode after recovery fires reauth again"
        );
    }
}

#[cfg(test)]
mod force_reauth_startup_tests {
    fn make_test_sinks(
        initial: &ts_keys::NodeState,
    ) -> (
        ts_control::KeyRotationSinks,
        tokio::sync::watch::Receiver<ts_keys::PersistState>,
        tokio::sync::watch::Receiver<ts_keys::NodeKeyPair>,
        ts_control::PersistSync,
    ) {
        let persist_init = ts_keys::PersistState::from(initial);
        let (persist_tx, persist_rx) = tokio::sync::watch::channel(persist_init.clone());
        let (active_tx, active_rx) = tokio::sync::watch::channel(initial.node_keys.clone());
        let sync = ts_control::PersistSync::new(persist_init);
        let sinks = ts_control::KeyRotationSinks {
            persist: persist_tx,
            active_node_key: active_tx,
            persist_sync: Some(sync.clone()),
            reauth_aborted: None,
        };
        (sinks, persist_rx, active_rx, sync)
    }

    #[tokio::test]
    async fn force_reauth_rotates_clean_and_window_b_and_window_a_and_needs_machine_auth() {
        // 1a. Clean registered key (`old_node_key == None`, `K_0` authorized on control): probes
        //     `K_0` first, then anchors `OldNodeKey = Some(K_0)` and rotates `K_0 -> K_1`.
        let mut keys = ts_keys::NodeState::generate();
        let k0 = keys.node_keys.public;
        let (sinks, persist_rx, _active_rx, _sync) = make_test_sinks(&keys);
        let mut auth = Some(zeroize::Zeroizing::new("tskey-auth-1".to_string()));
        let mut probe_calls = 0usize;
        let prep = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut keys,
            &mut auth,
            &sinks,
            |probe_keys, include_tags| {
                probe_calls += 1;
                assert!(include_tags);
                assert_eq!(probe_keys.node_keys.public, k0);
                assert!(probe_keys.old_node_key.is_none());
                async {
                    Ok(ts_control::AuthProbe {
                        authorized: true,
                        node_key_expired: false,
                        auth_url: None,
                    })
                }
            },
        )
        .await
        .expect("clean registered force_reauth succeeds");
        assert_eq!(probe_calls, 1);
        assert!(!prep.already_authorized_by_probe);
        assert!(prep.rotated_for_boot_expiry);
        assert_ne!(keys.node_keys.public, k0);
        assert_eq!(keys.old_node_key, Some(k0));
        assert_eq!(
            keys.old_node_private_key.as_ref().map(|p| p.public_key()),
            Some(k0)
        );
        assert_eq!(
            persist_rx.borrow().node_key.public_key(),
            keys.node_keys.public
        );
        assert!(auth.is_some());

        // 1b. Brand-new unregistered clean key (`old_node_key == None`, `K_0` unknown on control):
        //     mints fresh `K_1 != K_0` WITHOUT setting a bogus `old_node_key = Some(K_0)`.
        let mut fresh = ts_keys::NodeState::generate();
        let fresh_k0 = fresh.node_keys.public;
        let (sinks_fr, persist_fr, _active_fr, _sync_fr) = make_test_sinks(&fresh);
        let mut fresh_auth = Some(zeroize::Zeroizing::new("tskey-fresh".to_string()));
        let prep_fr = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut fresh,
            &mut fresh_auth,
            &sinks_fr,
            async |_probe_keys, _include_tags| {
                Ok(ts_control::AuthProbe {
                    authorized: false,
                    node_key_expired: false,
                    auth_url: Some(url::Url::parse("https://hs.example/auth").unwrap()),
                })
            },
        )
        .await
        .expect("fresh unregistered force_reauth succeeds");
        assert!(!prep_fr.already_authorized_by_probe);
        assert!(prep_fr.rotated_for_boot_expiry);
        assert_ne!(fresh.node_keys.public, fresh_k0);
        assert!(fresh.old_node_key.is_none());
        assert!(fresh.old_node_private_key.is_none());
        assert_eq!(
            persist_fr.borrow().node_key.public_key(),
            fresh.node_keys.public
        );
        assert!(persist_fr.borrow().old_node_key.is_none());

        // 2. Window B (`K_1` already authorized on control, `old_node_key == Some(K_0)`):
        //    probes `K_1` (`old_node_key == None`), anchors on `K_1`, rotates `K_1 -> K_2`,
        //    and keeps `auth` + `!already_authorized_by_probe` so `(K_2, OldNodeKey = K_1, Auth)`
        //    is submitted (and rolls back to `K_1` on auth rejection).
        let k1 = keys.node_keys.public;
        let (sinks_wb, persist_wb, _active_wb, _sync_wb) = make_test_sinks(&keys);
        let mut wb_probes = 0usize;
        let prep_wb = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut keys,
            &mut auth,
            &sinks_wb,
            |probed, include_tags| {
                wb_probes += 1;
                assert!(include_tags);
                assert_eq!(probed.node_keys.public, k1);
                assert!(probed.old_node_key.is_none());
                async {
                    Ok(ts_control::AuthProbe {
                        authorized: true,
                        node_key_expired: false,
                        auth_url: None,
                    })
                }
            },
        )
        .await
        .expect("Window-B force_reauth succeeds");
        assert_eq!(wb_probes, 1);
        assert!(!prep_wb.already_authorized_by_probe);
        assert!(prep_wb.rotated_for_boot_expiry);
        let k2 = keys.node_keys.public;
        assert_ne!(k2, k1);
        assert_ne!(k2, k0);
        assert_eq!(keys.old_node_key, Some(k1));
        assert_eq!(
            keys.old_node_private_key.as_ref().map(|p| p.public_key()),
            Some(k1)
        );
        assert_eq!(persist_wb.borrow().old_node_key, Some(k1));
        assert!(auth.is_some());

        // 3. Window B with `NeedsMachineAuth`: confirms `K_1`, rotates `K_1 -> K_3`, and preserves
        //    `auth` (never dropping `check_auth_key` as normal `NeedsMachineAuth` does).
        let mut nma_keys = ts_keys::NodeState::generate();
        let nma_k0 = nma_keys.node_keys.public;
        nma_keys.rotate_node_key();
        let nma_k1 = nma_keys.node_keys.public;
        let (sinks_nma, _persist_nma, _active_nma, _sync_nma) = make_test_sinks(&nma_keys);
        let mut nma_auth = Some(zeroize::Zeroizing::new("tskey-preapproved".to_string()));
        let prep_nma = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut nma_keys,
            &mut nma_auth,
            &sinks_nma,
            async |_probed, _include_tags| Err(super::super::ControlError::NeedsMachineAuth),
        )
        .await
        .expect("NeedsMachineAuth force_reauth succeeds");
        assert!(!prep_nma.already_authorized_by_probe);
        assert_ne!(nma_keys.node_keys.public, nma_k1);
        assert_ne!(nma_keys.node_keys.public, nma_k0);
        assert_eq!(nma_keys.old_node_key, Some(nma_k1));
        assert!(nma_auth.is_some());

        // 4. Window A (`K_1` unknown on control): preserves `K_0` anchor + private key while
        //    rotating `K_1 -> K_2`.
        let mut wa_keys = ts_keys::NodeState::generate();
        let wa_k0 = wa_keys.node_keys.public;
        wa_keys.rotate_node_key();
        let wa_k1 = wa_keys.node_keys.public;
        let (sinks_wa, _persist_wa, _active_wa, _sync_wa) = make_test_sinks(&wa_keys);
        let mut wa_auth = Some(zeroize::Zeroizing::new("tskey-wa".to_string()));
        let prep_wa = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut wa_keys,
            &mut wa_auth,
            &sinks_wa,
            async |_probed, _include_tags| {
                Ok(ts_control::AuthProbe {
                    authorized: false,
                    node_key_expired: false,
                    auth_url: Some(url::Url::parse("https://hs.example/auth").unwrap()),
                })
            },
        )
        .await
        .expect("Window-A force_reauth succeeds");
        assert!(!prep_wa.already_authorized_by_probe);
        assert_ne!(wa_keys.node_keys.public, wa_k1);
        assert_ne!(wa_keys.node_keys.public, wa_k0);
        assert_eq!(wa_keys.old_node_key, Some(wa_k0));
        assert_eq!(
            wa_keys
                .old_node_private_key
                .as_ref()
                .map(|p| p.public_key()),
            Some(wa_k0)
        );
        assert!(wa_auth.is_some());
    }

    #[tokio::test]
    async fn force_reauth_rolls_back_on_persist_nack() {
        let mut keys = ts_keys::NodeState::generate();
        let (sinks, _persist_rx, _active_rx, sync) = make_test_sinks(&keys);
        let mut auth = Some(zeroize::Zeroizing::new("tskey-auth".to_string()));

        // `ENOSPC` / `nack_seq` on Window-B forced rotation rolls `K_2` back to confirmed `K_1`.
        keys.rotate_node_key();
        let k1 = keys.node_keys.public;
        let (mut synced_rx, _ack_guard) = sync.subscribe_synced();
        let nacker = tokio::spawn(async move {
            synced_rx.changed().await.unwrap();
            let (seq, _) = synced_rx.borrow_and_update();
            synced_rx.nack_seq(seq);
            synced_rx
        });
        let nack_err = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut keys,
            &mut auth,
            &sinks,
            async |_probed, _include_tags| {
                Ok(ts_control::AuthProbe {
                    authorized: true,
                    node_key_expired: false,
                    auth_url: None,
                })
            },
        )
        .await
        .unwrap_err();
        let _rx = nacker.await.unwrap();
        assert!(matches!(
            nack_err,
            super::super::ControlError::NetworkError(_)
        ));
        assert_eq!(keys.node_keys.public, k1);
        assert!(keys.old_node_key.is_none());
        assert!(keys.old_node_private_key.is_none());

        // Legacy `old_node_key` (`old_node_private_key == None`) + Window-A `nack_seq` restores
        // BOTH `persist` and `persist_sync` without advancing `active_node_key`.
        let mut legacy = ts_keys::NodeState::generate();
        let legacy_k0 = legacy.node_keys.public;
        legacy.rotate_node_key();
        legacy.old_node_private_key = None;
        let legacy_k1 = legacy.node_keys.public;
        let (sinks_leg, persist_leg, active_leg, sync_leg) = make_test_sinks(&legacy);
        let (mut leg_rx, _leg_guard) = sync_leg.subscribe_synced();
        let leg_nacker = tokio::spawn(async move {
            leg_rx.changed().await.unwrap();
            let (seq1, rotated_snap) = leg_rx.borrow_and_update();
            assert_ne!(rotated_snap.node_key.public_key(), legacy_k1);
            leg_rx.nack_seq(seq1);
            leg_rx.changed().await.unwrap();
            let (seq2, restored_snap) = leg_rx.borrow_and_update();
            assert!(seq2 > seq1);
            assert_eq!(restored_snap.node_key.public_key(), legacy_k1);
            assert_eq!(restored_snap.old_node_key, Some(legacy_k0));
        });
        let leg_err = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut legacy,
            &mut auth,
            &sinks_leg,
            async |_probed, _include_tags| {
                Ok(ts_control::AuthProbe {
                    authorized: false,
                    node_key_expired: false,
                    auth_url: Some(url::Url::parse("https://hs.example/auth").unwrap()),
                })
            },
        )
        .await
        .unwrap_err();
        leg_nacker.await.unwrap();
        assert!(matches!(
            leg_err,
            super::super::ControlError::NetworkError(_)
        ));
        assert_eq!(legacy.node_keys.public, legacy_k1);
        assert_eq!(legacy.old_node_key, Some(legacy_k0));
        assert!(legacy.old_node_private_key.is_none());
        assert_eq!(persist_leg.borrow().node_key.public_key(), legacy_k1);
        assert_eq!(active_leg.borrow().public, legacy_k1);

        // Unanchored unregistered clean `K_0` + `force_reauth == true` + `nack_seq` restores `K_0`
        // across `persist` and `persist_sync` without advancing `active_node_key`.
        let mut unanch = ts_keys::NodeState::generate();
        let unanch_k0 = unanch.node_keys.public;
        let (sinks_un, persist_un, active_un, sync_un) = make_test_sinks(&unanch);
        let (mut un_rx, _un_guard) = sync_un.subscribe_synced();
        let un_nacker = tokio::spawn(async move {
            un_rx.changed().await.unwrap();
            let (seq1, rotated_snap) = un_rx.borrow_and_update();
            assert_ne!(rotated_snap.node_key.public_key(), unanch_k0);
            assert!(rotated_snap.old_node_key.is_none());
            un_rx.nack_seq(seq1);
            un_rx.changed().await.unwrap();
            let (seq2, restored_snap) = un_rx.borrow_and_update();
            assert!(seq2 > seq1);
            assert_eq!(restored_snap.node_key.public_key(), unanch_k0);
            assert!(restored_snap.old_node_key.is_none());
        });
        let un_err = super::super::prepare_startup_keys(
            true,
            true,
            false,
            &mut unanch,
            &mut auth,
            &sinks_un,
            async |_probed, _include_tags| {
                Ok(ts_control::AuthProbe {
                    authorized: false,
                    node_key_expired: false,
                    auth_url: Some(url::Url::parse("https://hs.example/auth").unwrap()),
                })
            },
        )
        .await
        .unwrap_err();
        un_nacker.await.unwrap();
        assert!(matches!(
            un_err,
            super::super::ControlError::NetworkError(_)
        ));
        assert_eq!(unanch.node_keys.public, unanch_k0);
        assert!(unanch.old_node_key.is_none());
        assert_eq!(persist_un.borrow().node_key.public_key(), unanch_k0);
        assert_eq!(active_un.borrow().public, unanch_k0);

        // Legacy `old_node_key` (`old_node_private_key == None`) with `force_reauth == false`
        // still probes `K_1`: Window-B authorized settles without re-sending a one-shot auth key,
        // and Window-B expired anchors `old_node_private_key` on `K_1` before rotating `K_1 -> K_2`.
        let mut leg_wb = ts_keys::NodeState::generate();
        leg_wb.rotate_node_key();
        leg_wb.old_node_private_key = None;
        let leg_wb_k1 = leg_wb.node_keys.public;
        let (sinks_lwb, persist_lwb, active_lwb, _sync_lwb) = make_test_sinks(&leg_wb);
        let mut lwb_auth = Some(zeroize::Zeroizing::new("tskey-oneshot".to_string()));
        let prep_lwb = super::super::prepare_startup_keys(
            false,
            true,
            false,
            &mut leg_wb,
            &mut lwb_auth,
            &sinks_lwb,
            async |probed, include_tags| {
                assert!(include_tags);
                assert_eq!(probed.node_keys.public, leg_wb_k1);
                assert!(probed.old_node_key.is_none());
                Ok(ts_control::AuthProbe {
                    authorized: true,
                    node_key_expired: false,
                    auth_url: None,
                })
            },
        )
        .await
        .expect("legacy Window-B non-force probe succeeds");
        assert!(prep_lwb.already_authorized_by_probe);
        assert_eq!(leg_wb.node_keys.public, leg_wb_k1);
        assert!(leg_wb.old_node_key.is_none());
        assert_eq!(active_lwb.borrow().public, leg_wb_k1);
        assert!(persist_lwb.borrow().old_node_key.is_none());

        let mut leg_exp = ts_keys::NodeState::generate();
        leg_exp.rotate_node_key();
        leg_exp.old_node_private_key = None;
        let leg_exp_k1 = leg_exp.node_keys.public;
        let (sinks_lexp, _persist_lexp, _active_lexp, _sync_lexp) = make_test_sinks(&leg_exp);
        let mut lexp_auth = Some(zeroize::Zeroizing::new("tskey-reauth".to_string()));
        let prep_lexp = super::super::prepare_startup_keys(
            false,
            true,
            false,
            &mut leg_exp,
            &mut lexp_auth,
            &sinks_lexp,
            async |_probed, _include_tags| {
                Ok(ts_control::AuthProbe {
                    authorized: true,
                    node_key_expired: true,
                    auth_url: None,
                })
            },
        )
        .await
        .expect("legacy Window-B expired rotation succeeds");
        assert!(!prep_lexp.already_authorized_by_probe);
        assert!(prep_lexp.rotated_for_boot_expiry);
        assert_ne!(leg_exp.node_keys.public, leg_exp_k1);
        assert_eq!(leg_exp.old_node_key, Some(leg_exp_k1));
        assert_eq!(
            leg_exp
                .old_node_private_key
                .as_ref()
                .map(|p| p.public_key()),
            Some(leg_exp_k1)
        );

        // Tag-mutating startups (`has_requested_tags == true`, `force_reauth == false`):
        // (a) Clean `K_0` requesting new tags runs ONE tagged probe, receives `Registration`
        //     rejection, and leaves `already_authorized_by_probe == false` + `auth` intact so
        //     `check_auth_with_expiry` presents `auth`.
        let mut clean_tag_keys = ts_keys::NodeState::generate();
        let clean_tag_k0 = clean_tag_keys.node_keys.public;
        let (sinks_ct, _persist_ct, _active_ct, _sync_ct) = make_test_sinks(&clean_tag_keys);
        let mut ct_auth = Some(zeroize::Zeroizing::new("tskey-tag-vps".to_string()));
        let mut ct_calls = Vec::new();
        let prep_ct = super::super::prepare_startup_keys(
            false,
            true,
            true,
            &mut clean_tag_keys,
            &mut ct_auth,
            &sinks_ct,
            |_probed, include_tags| {
                ct_calls.push(include_tags);
                async move {
                    Err(super::super::ControlError::Registration(
                        "requested tags [tag:vps] not permitted".to_string(),
                    ))
                }
            },
        )
        .await
        .expect("clean tag-mutating probe falls through to check_auth_with_expiry");
        assert_eq!(ct_calls, vec![true]);
        assert!(!prep_ct.already_authorized_by_probe);
        assert_eq!(clean_tag_keys.node_keys.public, clean_tag_k0);
        assert!(ct_auth.is_some());

        // (b) Window-B `K_1` (`old_node_key == Some(K_0)`) with unproven new tags: tagged probe
        //     fails with `Registration`, tagless fallback proves `K_1` is committed on control ->
        //     confirms `K_1` (`old_node_key = None`) while keeping `already_authorized_by_probe`
        //     `false` and `auth` intact so `check_auth_with_expiry` authorizes the new tags on
        //     `K_1` (both for `authorized: true` and `NeedsMachineAuth`).
        let mut wb_tag_keys = ts_keys::NodeState::generate();
        wb_tag_keys.rotate_node_key();
        let wb_tag_k1 = wb_tag_keys.node_keys.public;
        let (sinks_wbt, persist_wbt, active_wbt, _sync_wbt) = make_test_sinks(&wb_tag_keys);
        let mut wbt_auth = Some(zeroize::Zeroizing::new("tskey-tag-vps".to_string()));
        let mut wbt_calls = Vec::new();
        let prep_wbt = super::super::prepare_startup_keys(
            false,
            true,
            true,
            &mut wb_tag_keys,
            &mut wbt_auth,
            &sinks_wbt,
            |_probed, include_tags| {
                wbt_calls.push(include_tags);
                async move {
                    if include_tags {
                        Err(super::super::ControlError::Registration(
                            "requested tags [tag:vps] not permitted".to_string(),
                        ))
                    } else {
                        Ok(ts_control::AuthProbe {
                            authorized: true,
                            node_key_expired: false,
                            auth_url: None,
                        })
                    }
                }
            },
        )
        .await
        .expect("Window-B tagless fallback confirms K_1 without skipping check_auth_with_expiry");
        assert_eq!(wbt_calls, vec![true, false]);
        assert!(!prep_wbt.already_authorized_by_probe);
        assert_eq!(wb_tag_keys.node_keys.public, wb_tag_k1);
        assert!(wb_tag_keys.old_node_key.is_none());
        assert!(wb_tag_keys.old_node_private_key.is_none());
        assert_eq!(active_wbt.borrow().public, wb_tag_k1);
        assert!(persist_wbt.borrow().old_node_key.is_none());
        assert!(wbt_auth.is_some());

        let mut wbt_nma = ts_keys::NodeState::generate();
        wbt_nma.rotate_node_key();
        let wbt_nma_k1 = wbt_nma.node_keys.public;
        let (sinks_wbtn, _persist_wbtn, _active_wbtn, _sync_wbtn) = make_test_sinks(&wbt_nma);
        let mut wbtn_auth = Some(zeroize::Zeroizing::new("tskey-tag-vps".to_string()));
        let prep_wbtn = super::super::prepare_startup_keys(
            false,
            true,
            true,
            &mut wbt_nma,
            &mut wbtn_auth,
            &sinks_wbtn,
            async |_probed, include_tags| {
                if include_tags {
                    Err(super::super::ControlError::Registration(
                        "requested tags [tag:vps] not permitted".to_string(),
                    ))
                } else {
                    Err(super::super::ControlError::NeedsMachineAuth)
                }
            },
        )
        .await
        .expect("Window-B NeedsMachineAuth tagless fallback preserves auth key");
        assert!(!prep_wbtn.already_authorized_by_probe);
        assert_eq!(wbt_nma.node_keys.public, wbt_nma_k1);
        assert!(wbt_nma.old_node_key.is_none());
        assert!(wbtn_auth.is_some());

        // (c) Window-B `K_1` with unproven new tags where control responds to `include_tags = true`
        //     with an interactive `AuthURL` (`Ok(AuthProbe { authorized: false, node_key_expired:
        //     false, auth_url: Some(_) })`) rather than `ControlError::Registration`:
        //     - `force_reauth == false, auth == None`: tagless fallback proves `K_1` is committed
        //       on control -> confirms `K_1` (`old_node_key = None`) instead of rolling back to
        //       superseded `K_0`, while keeping `already_authorized_by_probe == false`.
        let mut wb_url_noauth = ts_keys::NodeState::generate();
        wb_url_noauth.rotate_node_key();
        let wb_url_k1 = wb_url_noauth.node_keys.public;
        let (sinks_wbun, persist_wbun, active_wbun, _sync_wbun) = make_test_sinks(&wb_url_noauth);
        let mut wbun_auth: Option<zeroize::Zeroizing<String>> = None;
        let mut wbun_calls = Vec::new();
        let prep_wbun = super::super::prepare_startup_keys(
            false,
            true,
            true,
            &mut wb_url_noauth,
            &mut wbun_auth,
            &sinks_wbun,
            |_probed, include_tags| {
                wbun_calls.push(include_tags);
                async move {
                    if include_tags {
                        Ok(ts_control::AuthProbe {
                            authorized: false,
                            node_key_expired: false,
                            auth_url: Some(url::Url::parse("https://hs.example/reauth").unwrap()),
                        })
                    } else {
                        Ok(ts_control::AuthProbe {
                            authorized: true,
                            node_key_expired: false,
                            auth_url: None,
                        })
                    }
                }
            },
        )
        .await
        .expect("Window-B AuthURL tagless fallback confirms K_1 without rolling back to K_0");
        assert_eq!(wbun_calls, vec![true, false]);
        assert!(!prep_wbun.already_authorized_by_probe);
        assert_eq!(wb_url_noauth.node_keys.public, wb_url_k1);
        assert!(wb_url_noauth.old_node_key.is_none());
        assert!(wb_url_noauth.old_node_private_key.is_none());
        assert_eq!(active_wbun.borrow().public, wb_url_k1);
        assert!(persist_wbun.borrow().old_node_key.is_none());

        //     - `force_reauth == true`: tagless fallback proves `K_1` is committed on control ->
        //       anchors `K_2` on `OldNodeKey = Some(K_1)` (NOT superseded `K_0`).
        let mut wb_url_force = ts_keys::NodeState::generate();
        let wb_uf_k0 = wb_url_force.node_keys.public;
        wb_url_force.rotate_node_key();
        let wb_uf_k1 = wb_url_force.node_keys.public;
        let (sinks_wbuf, _persist_wbuf, _active_wbuf, _sync_wbuf) = make_test_sinks(&wb_url_force);
        let mut wbuf_auth = Some(zeroize::Zeroizing::new("tskey-force-tag".to_string()));
        let mut wbuf_calls = Vec::new();
        let prep_wbuf = super::super::prepare_startup_keys(
            true,
            true,
            true,
            &mut wb_url_force,
            &mut wbuf_auth,
            &sinks_wbuf,
            |_probed, include_tags| {
                wbuf_calls.push(include_tags);
                async move {
                    if include_tags {
                        Ok(ts_control::AuthProbe {
                            authorized: false,
                            node_key_expired: false,
                            auth_url: Some(url::Url::parse("https://hs.example/reauth").unwrap()),
                        })
                    } else {
                        Ok(ts_control::AuthProbe {
                            authorized: true,
                            node_key_expired: false,
                            auth_url: None,
                        })
                    }
                }
            },
        )
        .await
        .expect("Window-B force_reauth AuthURL tagless fallback anchors on K_1");
        assert_eq!(wbuf_calls, vec![true, false]);
        assert!(!prep_wbuf.already_authorized_by_probe);
        assert!(prep_wbuf.rotated_for_boot_expiry);
        assert_ne!(wb_url_force.node_keys.public, wb_uf_k1);
        assert_ne!(wb_url_force.node_keys.public, wb_uf_k0);
        assert_eq!(wb_url_force.old_node_key, Some(wb_uf_k1));
        assert_eq!(
            wb_url_force
                .old_node_private_key
                .as_ref()
                .map(|p| p.public_key()),
            Some(wb_uf_k1)
        );
        assert!(wbuf_auth.is_some());
    }
}

#[cfg(test)]
mod h01_m04_control_clock_tests {
    use core::time::Duration;
    use std::time::Instant;

    use super::super::ControlClock;

    #[test]
    fn control_clock_floors_min_floor_and_reports_accepted_vs_advanced() {
        let floor = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let pre_epoch = chrono::DateTime::from_timestamp(1_000_000_000, 0).unwrap();
        let mono0 = Instant::now();

        let mut clock = ControlClock::default();
        clock.set_min_floor(floor);
        // Unanchored `now_utc` must still floor at `min_floor`.
        assert!(clock.now_utc(mono0, pre_epoch) >= floor);

        // Below `min_floor`: rejected (`(false, false)`).
        assert_eq!(
            clock.observe_with_local(floor - chrono::TimeDelta::seconds(1), floor, mono0),
            (false, false)
        );
        // Initial valid sample: accepted and advances anchor (`(true, true)`).
        let t1 = floor + chrono::TimeDelta::seconds(10);
        assert_eq!(clock.observe_with_local(t1, floor, mono0), (true, true));
        // Keepalive within 1s: accepted without advancing anchor (`(true, false)`).
        assert_eq!(
            clock.observe_with_local(
                t1 + chrono::TimeDelta::milliseconds(500),
                floor,
                mono0 + Duration::from_millis(100),
            ),
            (true, false)
        );
        // Backward regression > 600s: rejected (`(false, false)`).
        assert_eq!(
            clock.observe_with_local(
                t1 - chrono::TimeDelta::seconds(601),
                floor,
                mono0 + Duration::from_secs(1),
            ),
            (false, false)
        );
        // Anchored `now_utc` remains >= `min_floor`.
        assert!(clock.now_utc(mono0 + Duration::from_secs(1), pre_epoch) >= floor);
    }

    #[test]
    fn h07_control_clock_monotonic_floor_and_forward_jump_guards() {
        let floor = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let pre_epoch = chrono::DateTime::from_timestamp(1_000_000_000, 0).unwrap();
        let mono0 = Instant::now();
        let mut clock = ControlClock::default();
        clock.set_min_floor_at(floor, mono0);

        // Unanchored `now_utc` advances monotonically from floor.
        let after_2h = mono0 + Duration::from_secs(7_200);
        assert!(clock.now_utc(after_2h, pre_epoch) >= floor + chrono::TimeDelta::seconds(7_200));

        // Stale `ControlTime == floor` after > 600s uptime is rejected.
        assert_eq!(
            clock.observe_with_local(floor, pre_epoch, after_2h),
            (false, false)
        );

        // Far-future sample > local + 30d rejected when local clock is post-epoch.
        let mut cc2 = ControlClock::default();
        assert_eq!(
            cc2.observe_with_local(floor + chrono::TimeDelta::days(31), floor, mono0),
            (false, false)
        );

        // Pre-NTP mid-stream forward jump > 24h rejected.
        let mut cc3 = ControlClock::default();
        assert_eq!(
            cc3.observe_with_local(floor, pre_epoch, mono0),
            (true, true)
        );
        assert_eq!(
            cc3.observe_with_local(
                floor + chrono::TimeDelta::hours(25),
                pre_epoch,
                mono0 + Duration::from_secs(10),
            ),
            (false, false)
        );
    }

    #[test]
    fn post_b654850_control_clock_non_rolling_origin_and_boottime_suspend() {
        let floor = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let pre_epoch = chrono::DateTime::parse_from_rfc3339("1970-01-01T00:00:10Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mono0 = Instant::now();

        let mut cc = ControlClock::default();
        assert_eq!(
            cc.observe_with_local_and_boottime(
                floor,
                pre_epoch,
                mono0,
                Some(Duration::from_secs(5))
            ),
            (true, true)
        );
        assert_eq!(
            cc.observe_with_local_and_boottime(
                floor + chrono::TimeDelta::hours(20),
                pre_epoch,
                mono0 + Duration::from_secs(1),
                Some(Duration::from_secs(6)),
            ),
            (true, true)
        );
        // Ratcheting +20h again exceeds non-rolling origin + 24h cap (+40h > +24h).
        assert_eq!(
            cc.observe_with_local_and_boottime(
                floor + chrono::TimeDelta::hours(40),
                pre_epoch,
                mono0 + Duration::from_secs(2),
                Some(Duration::from_secs(7)),
            ),
            (false, false)
        );
        // Boottime suspend advances `now_utc_with_boottime`.
        let woken = cc.now_utc_with_boottime(
            mono0 + Duration::from_secs(3),
            Some(Duration::from_secs(5 + 3600)),
            pre_epoch,
        );
        assert!(
            woken >= floor + chrono::TimeDelta::hours(20) + chrono::TimeDelta::seconds(3590)
                && woken < floor + chrono::TimeDelta::hours(25),
            "unexpected woken clock: {woken}"
        );
    }

    #[test]
    fn post_93fc38e_control_clock_boottime_glitch_proof_and_stale_clock_offline_boot() {
        let prev_wm = chrono::DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let server_t0 = chrono::DateTime::parse_from_rfc3339("2026-09-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let stale_local = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mono0 = Instant::now();

        // Without a watermark above local clock, a plausible local clock rejects > +30d jumps.
        let mut cc_trusted = ControlClock::default();
        assert_eq!(
            cc_trusted.observe_with_local_and_boottime(
                server_t0,
                stale_local,
                mono0,
                Some(Duration::from_secs(100))
            ),
            (false, false)
        );

        // With persisted watermark ahead of stale RTC, offline boot > 30d behind server anchors cleanly.
        let mut cc = ControlClock::default();
        cc.set_min_floor_with_boottime(prev_wm, mono0, Some(Duration::from_secs(100)));
        assert_eq!(
            cc.observe_with_local_and_boottime(
                server_t0,
                stale_local,
                mono0,
                Some(Duration::from_secs(100))
            ),
            (true, true)
        );

        // Boottime-backed clock ignores transient forward and backward SystemTime glitches.
        let glitched_fwd = server_t0 + chrono::TimeDelta::days(30);
        let got_fwd = cc.now_utc_with_boottime(
            mono0 + Duration::from_secs(10),
            Some(Duration::from_secs(110)),
            glitched_fwd,
        );
        assert!(
            got_fwd >= server_t0 + chrono::TimeDelta::seconds(5)
                && got_fwd < server_t0 + chrono::TimeDelta::minutes(5),
            "unexpected time on forward wall-clock glitch: {got_fwd}"
        );

        let glitched_back = server_t0 - chrono::TimeDelta::days(30);
        let got_back = cc.now_utc_with_boottime(
            mono0 + Duration::from_secs(20),
            Some(Duration::from_secs(120)),
            glitched_back,
        );
        assert!(
            got_back >= server_t0 + chrono::TimeDelta::seconds(15)
                && got_back < server_t0 + chrono::TimeDelta::minutes(5),
            "unexpected time on backward wall-clock glitch: {got_back}"
        );
    }

    #[test]
    fn post_e7ead44_control_clock_post_ntp_recovery_4h_cap_and_self_latch() {
        let pre_epoch = ts_control::flag_expired_peers_epoch() - chrono::TimeDelta::days(10);
        let real_t = chrono::DateTime::parse_from_rfc3339("2026-08-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mono0 = Instant::now();
        let mut cc = ControlClock::default();

        // Pre-NTP anchor inflated by +5d recovers downward once NTP becomes trusted.
        assert_eq!(
            cc.observe_with_local_and_boottime(
                real_t + chrono::TimeDelta::days(5),
                pre_epoch,
                mono0,
                Some(Duration::from_secs(10)),
            ),
            (true, true)
        );
        assert!(
            cc.observe_with_local_and_boottime(
                real_t,
                real_t,
                mono0 + Duration::from_secs(2),
                Some(Duration::from_secs(12)),
            )
            .0
        );
        let after_ntp = cc.now_utc_with_boottime(
            mono0 + Duration::from_secs(2),
            Some(Duration::from_secs(12)),
            real_t,
        );
        assert!(after_ntp <= real_t + chrono::TimeDelta::minutes(1));

        // Subsequent trusted downward jump > 4h is rejected.
        assert!(
            !cc.observe_with_local_and_boottime(
                real_t - chrono::TimeDelta::hours(6),
                real_t,
                mono0 + Duration::from_secs(4),
                Some(Duration::from_secs(14)),
            )
            .0
        );

        // `self_node_key_expired_latched` keeps a locally-expired self node expired after a
        // downward clock adjustment when the expiry timestamp itself was not extended.
        let exp = real_t + chrono::TimeDelta::minutes(30);
        let self_n = super::self_node_key_expired_tests::make_self_node(0x55, Some(exp), false);
        let mut boot_exp = None;
        let mut local_exp = None;
        let mut cc_high = ControlClock::default();
        assert!(
            cc_high
                .observe_with_local_and_boottime(
                    real_t + chrono::TimeDelta::hours(1),
                    real_t,
                    mono0,
                    Some(Duration::from_secs(10)),
                )
                .0
        );
        assert!(crate::control_runner::self_node_key_expired_latched(
            self_n.node_key,
            &self_n,
            &cc_high,
            mono0,
            real_t,
            &mut boot_exp,
            &mut local_exp,
            false,
        ));
        // Even with a fresh clock behind `exp`, the latched key stays expired until extended.
        assert!(crate::control_runner::self_node_key_expired_latched(
            self_n.node_key,
            &self_n,
            &ControlClock::default(),
            mono0,
            real_t,
            &mut boot_exp,
            &mut local_exp,
            false,
        ));
        let mut unlatched = None;
        assert!(!crate::control_runner::self_node_key_expired_latched(
            self_n.node_key,
            &self_n,
            &ControlClock::default(),
            mono0,
            real_t,
            &mut boot_exp,
            &mut unlatched,
            false,
        ));
    }

    #[test]
    fn post_33064f1_control_clock_slow_ntp_step_and_anchor_refresh() {
        let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let slow_local = t0 - chrono::TimeDelta::hours(2);
        let mono0 = Instant::now();
        let mut cc = ControlClock::default();

        // Non-boottime anchor started slow (`slow_local = t0 - 2h`); NTP jumping local clock forward
        // to `t0 + 10s` after 10s mono must NOT double-count the 2h offset.
        assert_eq!(
            cc.observe_with_local_and_boottime(t0, slow_local, mono0, None),
            (true, true)
        );
        let synced = cc.now_utc_with_boottime(
            mono0 + Duration::from_secs(10),
            None,
            t0 + chrono::TimeDelta::seconds(10),
        );
        assert!(
            synced <= t0 + chrono::TimeDelta::seconds(20),
            "slow-clock NTP step must not double-count offset, got {synced}"
        );

        // When `!advance_anchor` and `is_correction_to_local`, stale `anchor.1` refreshes to NTP time.
        assert!(
            cc.observe_with_local_and_boottime(
                t0 + chrono::TimeDelta::seconds(1),
                t0 + chrono::TimeDelta::seconds(1),
                mono0 + Duration::from_secs(1),
                None,
            )
            .0
        );
        assert_eq!(cc.anchor_local(), Some(t0 + chrono::TimeDelta::seconds(1)));
    }

    #[test]
    fn post_7f7a06a_pre_ntp_latch_clears_after_trusted_anchor_recovery() {
        let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let pre_epoch = ts_control::flag_expired_peers_epoch() - chrono::TimeDelta::days(30);
        let exp = t0 + chrono::TimeDelta::hours(2);
        let self_n = super::self_node_key_expired_tests::make_self_node(0x66, Some(exp), false);
        let mono0 = Instant::now();
        let mut cc = ControlClock::default();
        // Unanchored / pre-NTP server sample claiming future past `exp` latches as untrusted.
        assert!(
            cc.observe_with_local_and_boottime(
                exp + chrono::TimeDelta::hours(1),
                pre_epoch,
                mono0,
                None,
            )
            .0
        );
        let mut boot_exp = None;
        let mut local_exp = None;
        assert!(crate::control_runner::self_node_key_expired_latched(
            self_n.node_key,
            &self_n,
            &cc,
            mono0,
            pre_epoch,
            &mut boot_exp,
            &mut local_exp,
            false,
        ));
        // Once NTP syncs to trusted `t0`, untrusted pre-NTP latch clears because `exp > t0`.
        assert!(
            cc.observe_with_local_and_boottime(t0, t0, mono0 + Duration::from_secs(1), None)
                .0
        );
        assert!(!crate::control_runner::self_node_key_expired_latched(
            self_n.node_key,
            &self_n,
            &cc,
            mono0 + Duration::from_secs(1),
            t0,
            &mut boot_exp,
            &mut local_exp,
            false,
        ));
    }

    #[test]
    fn post_35f8b10_clock_does_not_double_count_when_local_behind_control() {
        let mut cc = ControlClock::default();
        let al = chrono::DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let ct = al + chrono::TimeDelta::hours(2);
        let mono0 = Instant::now();
        assert!(cc.observe_with_local_and_boottime(ct, al, mono0, None).0);
        // When `eff_local` advances by 10 minutes (still `< ct`), `baseline = al.max(ct)` keeps
        // `now_utc_with_boottime` at `ct + 0` (not `ct + 10m`).
        let got = cc.now_utc_with_boottime(
            mono0 + Duration::from_secs(5),
            None,
            al + chrono::TimeDelta::minutes(10),
        );
        assert_eq!(got, ct + chrono::TimeDelta::seconds(5));
    }

    #[test]
    fn post_d1d7da5_unanchored_trusted_local_does_not_clear_boot_expired_key() {
        let cc = ControlClock::default();
        assert!(!cc.is_anchored());
        let now = chrono::DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let exp = now + chrono::TimeDelta::hours(24);
        let self_n = super::self_node_key_expired_tests::make_self_node(0x77, Some(exp), false);
        let mut boot_exp = Some(self_n.node_key);
        let mut local_exp = None;
        assert!(
            crate::control_runner::self_node_key_expired_latched(
                self_n.node_key,
                &self_n,
                &cc,
                Instant::now(),
                now,
                &mut boot_exp,
                &mut local_exp,
                false,
            ),
            "unanchored clock must never clear boot_expired_key even when local wall clock looks post-epoch"
        );
        assert_eq!(boot_exp, Some(self_n.node_key));
    }

    #[test]
    fn post_d4ccb32_needs_login_protected_against_reauthenticating() {
        let login = crate::DeviceState::NeedsLogin(
            url::Url::parse("https://example.invalid/login").unwrap(),
        );
        let (tx, rx) = tokio::sync::watch::channel(login.clone());
        assert!(!crate::control_runner::apply_reauth_step_to_state(
            &tx,
            &crate::DeviceState::Expired
        ));
        assert!(!crate::control_runner::apply_reauth_step_to_state(
            &tx,
            &crate::DeviceState::Reauthenticating
        ));
        assert_eq!(*rx.borrow(), login);
    }
}

#[cfg(test)]
mod post_644bda6_control_runner_regression_tests {
    use tokio::sync::watch;
    use ts_control::{PeerChange, PeerUpdate, StateUpdate};

    use super::super::reauth_gate::{cached_self_reeval_allowed, wire_self_reeval_allowed};
    use super::super::{
        AuthUrlAction, ExpiryAction, MAX_REAUTH_ATTEMPTS, ReauthState, aborted_reauth_bridges_url,
        apply_reauth_step_to_state, auth_url_action, can_auto_reauth_state,
        filter_pre_epoch_peer_expiry, reauth_circuit_step, reauth_cooldown_retry_step,
        untrusted_latch_recovery_state_allowed,
    };
    use super::self_node_key_expired_tests::make_self_node;
    use crate::DeviceState;

    #[test]
    fn post_644bda6_headless_auth_url_triggers_bounded_auto_reauth() {
        assert!(can_auto_reauth_state(true, false, true, 0));
        assert!(can_auto_reauth_state(
            true,
            false,
            true,
            MAX_REAUTH_ATTEMPTS - 1
        ));
        assert!(!can_auto_reauth_state(
            true,
            false,
            true,
            MAX_REAUTH_ATTEMPTS
        ));
        assert!(!can_auto_reauth_state(false, false, true, 0));
        assert!(!can_auto_reauth_state(true, true, true, 0));
        assert!(!can_auto_reauth_state(true, false, false, 0));

        assert_eq!(
            auth_url_action(true, true, false, false, false),
            AuthUrlAction::AutoReauth
        );
        assert_eq!(
            auth_url_action(true, true, true, false, false),
            AuthUrlAction::Ignore,
            "an in-flight reauth must not re-fire on another auth URL"
        );
        assert_eq!(
            auth_url_action(true, true, false, true, false),
            AuthUrlAction::Ignore,
            "cooldown suppresses automatic reauth"
        );
        assert_eq!(
            auth_url_action(true, false, false, false, false),
            AuthUrlAction::NeedsLogin,
            "without a usable auth key the URL locks into interactive login"
        );
        assert_eq!(
            auth_url_action(false, true, false, false, false),
            AuthUrlAction::Ignore
        );
        assert_eq!(
            auth_url_action(true, true, false, false, true),
            AuthUrlAction::NeedsLogin,
            "an existing interactive login must not be overwritten by automatic reauth"
        );

        let step = reauth_circuit_step(ExpiryAction::Reauthenticate, false, 0);
        assert_eq!(step.next, ReauthState::Reauthenticating);
        assert_eq!(step.attempts, 1);
        assert!(step.fire_reauth);
    }

    #[test]
    fn post_644bda6_transient_abort_cooldown_retries_bounded_reauth_without_running_flip() {
        // A transient abort only bridges the URL when the node cannot auto-reauth; otherwise the
        // cooldown wakeup owns the episode (`Dual 3A H-2`, `RT3 #6`).
        assert!(aborted_reauth_bridges_url(true, true));
        assert!(aborted_reauth_bridges_url(true, false));
        assert!(aborted_reauth_bridges_url(false, false));
        assert!(!aborted_reauth_bridges_url(false, true));

        // Out-of-band revocation: the wire self-node has no local key expiry, so the retry must
        // fire the bounded circuit from `Expired` — never consult local expiry.
        let step = reauth_cooldown_retry_step(&DeviceState::Expired, 0).unwrap();
        assert_eq!(step.next, ReauthState::Reauthenticating);
        assert_eq!(step.attempts, 1);
        assert!(step.fire_reauth);

        // Breaker already tripped: stay terminal, do not re-fire.
        let step = reauth_cooldown_retry_step(&DeviceState::Expired, MAX_REAUTH_ATTEMPTS).unwrap();
        assert_eq!(step.next, ReauthState::Expired);
        assert!(!step.fire_reauth);

        // Recovered or interactively-owned states must not trigger a spurious rotation.
        assert!(reauth_cooldown_retry_step(&DeviceState::Running, 0).is_none());
        assert!(
            reauth_cooldown_retry_step(
                &DeviceState::NeedsLogin(url::Url::parse("https://login.example/auth").unwrap()),
                0
            )
            .is_none()
        );
        assert!(reauth_cooldown_retry_step(&DeviceState::Reauthenticating, 0).is_none());

        // Pending cooldown ownership suppresses cached-self re-evaluation even when the state is
        // Expired and the retry window elapsed (StreamMessage::Next must not resurrect Running).
        assert!(!cached_self_reeval_allowed(true, true, false, true));
        assert!(!cached_self_reeval_allowed(true, false, true, true));
        assert!(!cached_self_reeval_allowed(false, false, false, true));
        assert!(cached_self_reeval_allowed(true, true, false, false));
        assert!(!cached_self_reeval_allowed(true, false, false, false));
        assert!(cached_self_reeval_allowed(true, false, true, false));
        assert!(cached_self_reeval_allowed(false, false, false, false));
    }

    #[test]
    fn post_641447d_wire_self_node_cannot_bypass_pending_or_cooldown_reauth_gate() {
        assert!(!wire_self_reeval_allowed(true, false));
        assert!(!wire_self_reeval_allowed(false, true));
        assert!(!wire_self_reeval_allowed(true, true));
        assert!(wire_self_reeval_allowed(false, false));
    }

    #[test]
    fn post_21074fa_running_clears_pending_reauth_episode_guard() {
        let mut cooldown = Some(std::time::Instant::now());
        let mut pending = true;
        super::super::reauth_gate::clear_pending_reauth_on_running(&mut cooldown, &mut pending);
        assert!(!pending);
        assert!(cooldown.is_none());
        // The gate must now allow cached self-node re-evaluation again (no stuck episode).
        assert!(cached_self_reeval_allowed(false, false, false, pending));
    }

    #[test]
    fn post_644bda6_needs_login_and_reauth_block_untrusted_latch_recovery() {
        let login = DeviceState::NeedsLogin(url::Url::parse("https://login.example/auth").unwrap());
        assert!(!untrusted_latch_recovery_state_allowed(&login));
        assert!(!untrusted_latch_recovery_state_allowed(
            &DeviceState::Reauthenticating
        ));
        assert!(untrusted_latch_recovery_state_allowed(
            &DeviceState::Running
        ));
        assert!(untrusted_latch_recovery_state_allowed(
            &DeviceState::Expired
        ));

        let (tx, rx) = watch::channel(login.clone());
        assert!(!apply_reauth_step_to_state(
            &tx,
            &DeviceState::Reauthenticating
        ));
        assert_eq!(*rx.borrow(), login);
    }

    fn patch(id: i64, expiry: Option<chrono::DateTime<chrono::Utc>>) -> PeerChange {
        PeerChange {
            id,
            derp_region: None,
            cap: None,
            cap_map: None,
            underlay_addresses: None,
            node_key: None,
            disco_key: None,
            node_key_expiry: expiry,
            online: None,
            last_seen: None,
        }
    }

    #[test]
    fn post_644bda6_pre_ntp_replay_drops_peer_patches_with_expiry() {
        let exp = chrono::DateTime::from_timestamp(1_900_000_000, 0).unwrap();
        let peer = make_self_node(0x77, None, false);
        let mut update = StateUpdate {
            peer_update: Some(PeerUpdate::Delta {
                upsert: vec![peer.clone()],
                remove: vec![],
            }),
            peer_patches: vec![patch(10, Some(exp)), patch(11, None)],
            ..Default::default()
        };
        filter_pre_epoch_peer_expiry(&mut update);
        match update.peer_update {
            Some(PeerUpdate::Delta { upsert, .. }) => {
                assert_eq!(upsert.len(), 1, "expiry-free delta peer is retained");
            }
            _ => panic!("expected delta peer update"),
        }
        let patches = update.peer_patches;
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].id, 11);
        assert!(patches[0].node_key_expiry.is_none());

        let mut full = StateUpdate {
            peer_update: Some(PeerUpdate::Full(vec![peer])),
            peer_patches: vec![patch(12, Some(exp))],
            ..Default::default()
        };
        filter_pre_epoch_peer_expiry(&mut full);
        match full.peer_update {
            Some(PeerUpdate::Full(peers)) => assert_eq!(peers.len(), 1),
            _ => panic!("expected full peer update"),
        }
        assert!(full.peer_patches.is_empty());
    }

    #[test]
    fn post_644bda6_pre_ntp_replay_drops_peer_update_matching_expiring_patch_ids() {
        let exp = chrono::DateTime::from_timestamp(1_900_000_000, 0).unwrap();

        // Matching ids: the delta peer whose patch carries a finite expiry must be dropped too,
        // otherwise stripping only the patch would strip the expiry (`Dual 3A H-4`, `RT3 #7`).
        let mut delta_peer = make_self_node(0x77, None, false);
        delta_peer.id = 10;
        let mut delta = StateUpdate {
            peer_update: Some(PeerUpdate::Delta {
                upsert: vec![delta_peer],
                remove: vec![10],
            }),
            peer_patches: vec![patch(10, Some(exp))],
            ..Default::default()
        };
        filter_pre_epoch_peer_expiry(&mut delta);
        match delta.peer_update {
            Some(PeerUpdate::Delta { upsert, remove }) => {
                assert!(upsert.is_empty(), "matching-id delta peer must be dropped");
                assert_eq!(remove, vec![10], "remove intent is preserved");
            }
            _ => panic!("expected delta peer update"),
        }
        assert!(delta.peer_patches.is_empty());

        // Full update with a matching id.
        let mut full_peer = make_self_node(0x78, None, false);
        full_peer.id = 11;
        let mut full = StateUpdate {
            peer_update: Some(PeerUpdate::Full(vec![full_peer])),
            peer_patches: vec![patch(11, Some(exp))],
            ..Default::default()
        };
        filter_pre_epoch_peer_expiry(&mut full);
        match full.peer_update {
            Some(PeerUpdate::Full(peers)) => {
                assert!(peers.is_empty(), "matching-id full peer must be dropped")
            }
            _ => panic!("expected full peer update"),
        }

        // Non-matching patch ids leave the peer alone.
        let mut keep = make_self_node(0x79, None, false);
        keep.id = 7;
        let mut other = StateUpdate {
            peer_update: Some(PeerUpdate::Full(vec![keep])),
            peer_patches: vec![patch(12, Some(exp))],
            ..Default::default()
        };
        filter_pre_epoch_peer_expiry(&mut other);
        match other.peer_update {
            Some(PeerUpdate::Full(peers)) => assert_eq!(peers.len(), 1),
            _ => panic!("expected full peer update"),
        }
        assert!(other.peer_patches.is_empty());
    }
}
