use alloc::{string::ToString, vec, vec::Vec};

use chrono::{DateTime, TimeDelta, Utc};
use ts_keys::NodePublicKey;

use super::{CLOCK_SKEW_EXPIRY_FLOOR_SECS, ExpiryManager, MIN_CLOCK_DELTA_SECS};
use crate::{
    Node,
    node::{StableId, tests::test_node},
};

/// A well-after-the-epoch "now" so the epoch guard is never the thing under test.
fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn peer(stable_id: &str, key: u8, expiry: Option<DateTime<Utc>>) -> Node {
    let mut node = test_node();
    node.stable_id = StableId(stable_id.to_string());
    node.node_key = NodePublicKey::from([key; 32]);
    node.node_key_expiry = expiry;
    node.underlay_addresses = vec!["192.0.2.7:41641".parse().unwrap()];
    node.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap()));
    node
}

#[test]
fn flags_a_peer_whose_expiry_has_passed() {
    let mut em = ExpiryManager::new();
    let original_key = NodePublicKey::from([7u8; 32]);
    let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));

    let flagged = em.flag_expired_peer(&p, now()).expect("peer is flagged");
    assert!(
        flagged.first_transition,
        "the first pass is the log-worthy one"
    );
    let p = flagged.peer;

    assert!(p.expired);
    assert!(p.underlay_addresses.is_empty());
    assert_eq!(p.derp_region, None);
    assert_eq!(
        p.node_key,
        ts_keys::node_public_with_bad_old_prefix(original_key)
    );
    // The peer is kept, not dropped: its identity is still resolvable so a caller can report
    // *why* it is unreachable.
    assert_eq!(p.stable_id, StableId("nOdE1".to_string()));
}

#[test]
fn does_not_reflag_an_already_expired_peer() {
    let mut em = ExpiryManager::new();
    let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));

    let flagged = em
        .flag_expired_peer(&p, now())
        .expect("peer is flagged")
        .peer;

    // Second pass over the peer we already rewrote: no change at all, so nothing is
    // re-installed and, in particular, the already-broken key is never broken a second time.
    assert_eq!(em.flag_expired_peer_from_patch(&flagged, now()), None);

    // Control restating the peer unflagged (every full netmap does) still has to be rewritten,
    // but is no longer a transition, so it is not reported a second time.
    let restated = em
        .flag_expired_peer(&p, now())
        .expect("a restated expired peer is rewritten again");
    assert!(restated.peer.expired);
    assert!(
        !restated.first_transition,
        "the log line appears once per episode, not once per netmap"
    );
}

/// `[H-02]`: A control-sent `Expired` peer carrying unbroken key or live reachability fields
/// is sanitized once (`first_transition = false`, endpoints/DERP cleared, key broken); a second
/// pass on the already-sanitized peer is a no-op (`None`).
#[test]
fn control_sent_expired_is_left_alone() {
    let mut em = ExpiryManager::new();
    let mut p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
    p.expired = true;

    let sanitized = em
        .flag_expired_peer(&p, now())
        .expect("unsanitized wire-expired peer must be sanitized");
    assert!(!sanitized.first_transition);
    assert!(sanitized.peer.expired);
    assert!(sanitized.peer.underlay_addresses.is_empty());
    assert_eq!(sanitized.peer.derp_region, None);
    assert_eq!(
        sanitized.peer.node_key,
        ts_keys::node_public_with_bad_old_prefix(p.node_key)
    );
    assert_eq!(em.flag_expired_peer(&sanitized.peer, now()), None);
}

/// The negative case the bead calls out: a tagged node has no expiry at all and is never
/// flagged, however far the clock moves.
#[test]
fn a_peer_with_no_expiry_is_never_flagged() {
    let mut em = ExpiryManager::new();
    let p = peer("tAgGeD", 7, None);

    assert_eq!(em.flag_expired_peer(&p, now()), None);
    assert_eq!(
        em.flag_expired_peer(&p, now() + TimeDelta::days(3650)),
        None
    );
    assert!(!p.expired);
    assert_eq!(em.next_peer_expiry([&p], None, now()), None);
}

#[test]
fn a_future_expiry_is_not_flagged() {
    let mut em = ExpiryManager::new();
    let p = peer("nOdE1", 7, Some(now() + TimeDelta::hours(1)));

    assert_eq!(em.flag_expired_peer(&p, now()), None);
}

/// Control extending a peer's expiry (e.g. a `PeersChangedPatch` that restates only
/// `KeyExpiry`) must give the peer its real node key back, not leave it permanently broken.
#[test]
fn extending_the_expiry_restores_the_pristine_key() {
    let mut em = ExpiryManager::new();
    let original_key = NodePublicKey::from([7u8; 32]);
    let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
    let mut p = em
        .flag_expired_peer(&p, now())
        .expect("peer is flagged")
        .peer;
    assert_ne!(p.node_key, original_key);

    p.node_key_expiry = Some(now() + TimeDelta::days(30));
    let p = em
        .flag_expired_peer_from_patch(&p, now())
        .expect("peer is un-flagged")
        .peer;

    assert!(!p.expired);
    assert_eq!(p.node_key, original_key);
}

/// The key alone does not make a recovered peer reachable. Flagging clears the peer's
/// direct-path candidates and its home DERP, and an expiry-extending `PeerChange` restates
/// neither — so unless they are put back too, the peer comes back with a usable key and nowhere
/// to send. Upstream never has to: it rewrites a netmap derived from a pristine peer store.
#[test]
fn extending_the_expiry_restores_the_routing_fields() {
    let mut em = ExpiryManager::new();
    let live = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
    let flagged = em
        .flag_expired_peer(&live, now())
        .expect("peer is flagged")
        .peer;
    assert!(flagged.underlay_addresses.is_empty());
    assert_eq!(flagged.derp_region, None);

    // Control extends the expiry and says nothing else — the shape of a `PeerChange` that
    // carries only `KeyExpiry`.
    let mut extended = flagged;
    extended.node_key_expiry = Some(now() + TimeDelta::days(30));
    let recovered = em
        .flag_expired_peer_from_patch(&extended, now())
        .expect("peer is un-flagged")
        .peer;

    assert!(!recovered.expired);
    assert_eq!(
        recovered.underlay_addresses, live.underlay_addresses,
        "the peer's direct candidates come back with it"
    );
    assert_eq!(
        recovered.derp_region, live.derp_region,
        "and so does its home DERP route"
    );
}

/// The restore must not clobber. If the same update that extends the expiry also carries fresh
/// endpoints or a new home DERP, control's word is newer than anything we memoized at flagging
/// time and has to survive.
#[test]
fn a_restated_route_beats_the_memo() {
    let mut em = ExpiryManager::new();
    let live = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
    let flagged = em
        .flag_expired_peer(&live, now())
        .expect("peer is flagged")
        .peer;

    let fresh_endpoint: core::net::SocketAddr = "198.51.100.4:41641".parse().unwrap();
    let fresh_derp = ts_derp::RegionId(core::num::NonZeroU32::new(9).unwrap());
    let mut extended = flagged;
    extended.node_key_expiry = Some(now() + TimeDelta::days(30));
    extended.underlay_addresses = vec![fresh_endpoint];
    extended.derp_region = Some(fresh_derp);

    let recovered = em
        .flag_expired_peer_from_patch(&extended, now())
        .expect("peer is un-flagged")
        .peer;

    assert_eq!(recovered.underlay_addresses, vec![fresh_endpoint]);
    assert_eq!(recovered.derp_region, Some(fresh_derp));
}

/// The boundary, pinned in both directions because the two functions in this module genuinely
/// disagree at it — and so do the upstream functions they port.
///
/// `flagExpiredPeers` skips a peer whose `KeyExpiry().After(controlNow)`, so an expiry landing
/// exactly on control's clock **is** expired; `nextPeerExpiry` skips one whose
/// `KeyExpiry().Before(controlNow)`, so the same instant is *not* in the past there. The order
/// of operations makes the disagreement unobservable — the flagging pass runs first and marks
/// the peer, and `next_peer_expiry` then skips it on `expired` — but a peer that reached
/// `next_peer_expiry` unflagged would report an already-due event, exactly as upstream does.
#[test]
fn key_expiry_exactly_at_control_now_is_expired() {
    let mut em = ExpiryManager::new();
    let p = peer("nOdE1", 7, Some(now()));

    let flagged = em
        .flag_expired_peer(&p, now())
        .expect("expiry == control's now is expired, matching Go's `After`");
    assert!(flagged.peer.expired);

    // The same instant is clamped and floored to `local_now + CLOCK_SKEW_EXPIRY_FLOOR_SECS`
    // so an unflagged peer cannot spin a 0ms timer loop; a flagged one is skipped outright.
    let em = ExpiryManager::new();
    assert_eq!(
        em.next_peer_expiry([&p], None, now()),
        Some(now() + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS))
    );
    assert_eq!(
        em.next_peer_expiry([&flagged.peer], None, now()),
        None,
        "the flagged peer is skipped, so no timer is armed for an event already handled"
    );
}

/// `[H-02]`: A pre-epoch `ControlTime` (2001) is rejected outright so a compromised control
/// server cannot disable expiry on a post-epoch host; when `local_now` itself is pre-epoch
/// (e.g. an RTC-less device before NTP sync), expiry stays paused.
#[test]
fn a_vast_backwards_clock_jump_flags_nothing() {
    let mut em = ExpiryManager::new();
    let pre_epoch = DateTime::from_timestamp(1_000_000_000, 0).unwrap();
    em.on_control_time(pre_epoch, now());
    assert_eq!(em.clock_delta(), TimeDelta::zero());

    let p = peer("nOdE1", 7, Some(now() - TimeDelta::hours(1)));
    assert!(em.flag_expired_peer(&p, now()).is_some());

    // Already-expired peer stays sanitized even if local clock jumps pre-epoch (`[H-02]`),
    // whereas a fresh pre-NTP boot before any peer was flagged still skips expiry checks.
    assert!(
        em.flag_expired_peer(&p, pre_epoch)
            .is_some_and(|fp| fp.peer.expired)
    );
    assert_eq!(ExpiryManager::new().flag_expired_peer(&p, pre_epoch), None);
    let future = peer("nOdE2", 8, Some(now() + TimeDelta::hours(1)));
    assert_eq!(em.next_peer_expiry([&future], None, pre_epoch), None);
}

#[test]
fn a_small_control_time_offset_is_ignored() {
    let mut em = ExpiryManager::new();
    let delta = em.on_control_time(now() + TimeDelta::seconds(MIN_CLOCK_DELTA_SECS), now());

    assert_eq!(delta, TimeDelta::zero());
    assert_eq!(em.control_now(now()), now());
}

#[test]
fn a_large_control_time_offset_shifts_every_comparison() {
    let mut em = ExpiryManager::new();
    let skew = TimeDelta::hours(2);
    assert_eq!(em.on_control_time(now() + skew, now()), skew);

    // Local time says the key expires in an hour; control's clock says it went an hour ago.
    let p = peer("nOdE1", 7, Some(now() + TimeDelta::hours(1)));
    let p = em
        .flag_expired_peer(&p, now())
        .expect("expired against control's clock");
    assert!(p.peer.expired);
}

/// A later `ControlTime` that agrees with the local clock clears a previously stored skew.
#[test]
fn a_corrected_control_time_clears_the_delta() {
    let mut em = ExpiryManager::new();
    em.on_control_time(now() + TimeDelta::hours(2), now());
    assert_ne!(em.clock_delta(), TimeDelta::zero());

    em.on_control_time(now(), now());
    assert_eq!(em.clock_delta(), TimeDelta::zero());
}

#[test]
fn next_peer_expiry_picks_the_soonest_future_expiry() {
    let em = ExpiryManager::new();
    let soon = now() + TimeDelta::minutes(5);
    let peers: Vec<Node> = vec![
        peer("a", 1, Some(now() + TimeDelta::hours(4))),
        peer("b", 2, Some(soon)),
        peer("c", 3, None),
    ];

    assert_eq!(em.next_peer_expiry(peers.iter(), None, now()), Some(soon));
}

#[test]
fn next_peer_expiry_skips_expired_and_floors_past_unflagged_peers() {
    let em = ExpiryManager::new();
    let t = now();
    let mut flagged = peer("a", 1, Some(t - TimeDelta::hours(1)));
    flagged.expired = true;
    // Flagged expired peer is skipped; unflagged past-due peer is clamped and floored.
    assert_eq!(em.next_peer_expiry([&flagged], None, t), None);
    let stale = peer("b", 2, Some(t - TimeDelta::minutes(1)));
    assert_eq!(
        em.next_peer_expiry([&flagged, &stale], None, t),
        Some(t + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS)),
        "unflagged past-due peer must schedule floored retry instead of being skipped"
    );
}

#[test]
fn next_peer_expiry_folds_in_the_self_node() {
    let em = ExpiryManager::new();
    let t = now();
    let self_expiry = t + TimeDelta::minutes(2);
    let self_node = peer("self", 9, Some(self_expiry));
    let p = peer("a", 1, Some(t + TimeDelta::hours(4)));

    assert_eq!(
        em.next_peer_expiry([&p], Some(&self_node), t),
        Some(self_expiry)
    );

    // An already-flagged self expiry is skipped, leaving the peer's.
    let mut expired_self = peer("self", 9, Some(t - TimeDelta::minutes(2)));
    expired_self.expired = true;
    assert_eq!(
        em.next_peer_expiry([&p], Some(&expired_self), t),
        p.node_key_expiry
    );
}

/// The local clock running fast makes a genuinely-future control-time expiry look past. Go
/// floors the answer instead of returning a negative delay that spins the timer.
#[test]
fn next_peer_expiry_floors_a_clock_skewed_answer() {
    let mut em = ExpiryManager::new();
    // Control is two hours behind us, so an expiry 30 minutes out in control time is 90
    // minutes in our past.
    em.on_control_time(now() - TimeDelta::hours(2), now());
    let p = peer("a", 1, Some(now() - TimeDelta::minutes(90)));

    assert_eq!(
        em.next_peer_expiry([&p], None, now()),
        Some(now() + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS))
    );
}

#[test]
fn extreme_max_utc_control_time_never_panics_on_subsequent_ticks() {
    let mut em = ExpiryManager::new();
    let t0 = now();
    em.on_control_time(DateTime::<Utc>::MAX_UTC, t0);
    let t1 = t0 + TimeDelta::seconds(5);
    let p = peer("a", 1, Some(t1 + TimeDelta::minutes(10)));
    assert_eq!(
        em.next_peer_expiry([&p], None, t1),
        Some(t1 + TimeDelta::minutes(10))
    );
}

#[test]
fn m08_next_peer_expiry_subtracts_positive_clock_delta_and_retain_peers_prunes() {
    let mut em = ExpiryManager::new();
    let t0 = now();
    // Local clock is 1 hour BEHIND control (`clock_delta = +1h`).
    em.on_control_time(t0 + TimeDelta::hours(1), t0);
    // Peer expires in 5 minutes according to control (`t0 + 1h05m` control-time == `t0 + 5m` local-time).
    let p = peer("lagging", 1, Some(t0 + TimeDelta::minutes(65)));
    assert_eq!(
        em.next_peer_expiry([&p], None, t0),
        Some(t0 + TimeDelta::minutes(5)),
        "[M-08] positive clock_delta must convert control-time expiry to local wall-clock time"
    );

    let expired_p = peer("gone", 2, Some(t0 + TimeDelta::minutes(30)));
    assert!(em.flag_expired_peer(&expired_p, t0).is_some());
    assert_eq!(em.previously_expired.len(), 1);
    em.retain_peers(|id| id.0 != "gone");
    assert!(em.previously_expired.is_empty());
}

#[test]
fn h01_backward_step_walk_rejected_and_wire_expired_sanitized_without_expiry() {
    let mut em = ExpiryManager::new();
    let t0 = now();
    em.on_control_time(t0, t0);
    // Repeated -599s steps must not pull the high-water anchor backward past the 600s window.
    for i in 1..=10 {
        let stepped = t0 - TimeDelta::seconds(599 * i);
        em.on_control_time(stepped, t0);
    }
    assert!(
        em.control_now(t0) >= t0 - TimeDelta::seconds(600),
        "control_time_anchor must remain a monotonic high-water mark"
    );

    // Wire-expired peer with `node_key_expiry: None` or future expiry must still be sanitized.
    let mut wire_exp_none = peer("w-none", 3, None);
    wire_exp_none.expired = true;
    wire_exp_none.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
    let san_none = em
        .flag_expired_peer(&wire_exp_none, t0)
        .expect("wire-expired peer with None expiry must be sanitized");
    assert!(san_none.peer.expired);
    assert!(san_none.peer.derp_region.is_none());
    assert!(san_none.peer.underlay_addresses.is_empty());
    assert_ne!(san_none.peer.node_key, wire_exp_none.node_key);

    let mut wire_exp_future = peer("w-fut", 4, Some(t0 + TimeDelta::hours(2)));
    wire_exp_future.expired = true;
    wire_exp_future.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap()));
    let san_fut = em
        .flag_expired_peer(&wire_exp_future, t0)
        .expect("wire-expired peer with future expiry must be sanitized");
    assert!(san_fut.peer.expired);
    assert!(san_fut.peer.derp_region.is_none());
    assert_ne!(san_fut.peer.node_key, wire_exp_future.node_key);

    // Locally expired peer cannot be resurrected by a backward clock jump or unchanged expiry.
    let mut em_local = ExpiryManager::new();
    let orig_exp = t0 - TimeDelta::minutes(5);
    let local_p = peer("loc", 5, Some(orig_exp));
    let flagged = em_local.flag_expired_peer(&local_p, t0).unwrap();
    let mut same_exp = flagged.peer.clone();
    same_exp.node_key_expiry = Some(orig_exp);
    assert!(
        em_local
            .flag_expired_peer_from_patch(&same_exp, orig_exp - TimeDelta::seconds(1))
            .is_none()
    );

    // Strict expiry extension restores the pristine peer.
    let mut extended = flagged.peer;
    extended.node_key_expiry = Some(t0 + TimeDelta::hours(1));
    let restored = em_local
        .flag_expired_peer_from_patch(&extended, t0)
        .expect("strict expiry extension must restore peer");
    assert!(!restored.peer.expired);
    assert_eq!(restored.peer.node_key, local_p.node_key);
}

#[test]
fn h01_m01_wire_expired_non_resurrection_none_expiry_and_monotonic_local_floor() {
    let mut em = ExpiryManager::new();
    let t0 = now();
    em.on_control_time(t0, t0);

    // Pass 1: wire-expired peer with a past expiry is sanitized and memoized as `wire_expired`.
    let orig_exp = t0 - TimeDelta::minutes(10);
    let mut wp = peer("wire-exp", 11, Some(orig_exp));
    wp.expired = true;
    wp.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
    let san1 = em
        .flag_expired_peer(&wp, t0)
        .expect("pass 1 must sanitize wire-expired peer");
    assert!(san1.peer.expired);
    assert_ne!(san1.peer.node_key, wp.node_key);

    // Pass 2: unflagged/future expiry without key rotation must NOT resurrect a wire-expired peer.
    let mut restated_future = san1.peer.clone();
    restated_future.node_key_expiry = Some(t0 + TimeDelta::hours(1));
    assert!(
        em.flag_expired_peer(&restated_future, t0).is_none(),
        "wire-expired peer must not be resurrected by future expiry alone"
    );
    restated_future.expired = false;
    let resan = em
        .flag_expired_peer(&restated_future, t0)
        .expect("unflagging restated wire-expired peer must re-sanitize");
    assert!(resan.peer.expired);
    assert!(resan.peer.derp_region.is_none());

    // `(None, _)` must never restore a locally expired peer.
    let mut em_none = ExpiryManager::new();
    let lp = peer("loc-none", 12, Some(orig_exp));
    let fl = em_none.flag_expired_peer(&lp, t0).unwrap();
    let mut cleared_exp = fl.peer.clone();
    cleared_exp.node_key_expiry = None;
    assert!(
        em_none.flag_expired_peer(&cleared_exp, t0).is_none(),
        "clearing node_key_expiry to None must not resurrect locally expired peer"
    );

    // Backward local wall-clock jump must stay floored on the monotonic anchor (`[M-01]`).
    let mut em_clock = ExpiryManager::new();
    em_clock.on_control_time(t0, t0);
    let jumped_back = t0 - TimeDelta::hours(2);
    let floored = em_clock.control_now(jumped_back);
    assert!(
        floored >= t0,
        "control_now must floor backward local wall-clock step at anchor: {floored} < {t0}"
    );

    // Initial ControlTime below min floor or >30d behind sane local clock is rejected (`[H-01]`, `[M-02]`).
    let mut em_floor = ExpiryManager::new();
    em_floor.set_min_control_time_floor(t0);
    assert_eq!(
        em_floor.on_control_time(t0 - TimeDelta::seconds(1), t0),
        TimeDelta::zero()
    );
    assert!(em_floor.control_time_anchor.is_none());
    let mut em_far = ExpiryManager::new();
    assert_eq!(
        em_far.on_control_time(t0 - TimeDelta::days(31), t0),
        TimeDelta::zero()
    );
    assert!(em_far.control_time_anchor.is_none());

    // Wire-expired peer is sanitized even when control_now is unusable (`[H-01]`).
    let mut em_unusable = ExpiryManager::new();
    let mut wp = peer("wire-unusable", 15, None);
    wp.expired = true;
    let san = em_unusable
        .flag_expired_peer(&wp, crate::flag_expired_peers_epoch() - TimeDelta::days(1))
        .expect("wire-expired peer must sanitize even with unusable clock");
    assert!(san.peer.expired);
    assert!(san.peer.underlay_addresses.is_empty());
    assert!(san.peer.derp_region.is_none());
}

#[test]
fn h02_clock_jump_floor_unusable_and_patch_non_latch_regressions() {
    use std::time::{Duration, Instant};

    let t0 = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mono0 = Instant::now();

    // 1. Backward-then-forward local wall-clock jump must NOT inflate control_now.
    let mut em = ExpiryManager::new();
    em.on_control_time_at(t0, t0, mono0);
    em.on_control_time_at(
        t0 + TimeDelta::seconds(5),
        t0 - TimeDelta::hours(1),
        mono0 + Duration::from_secs(5),
    );
    let after_recover =
        em.control_now_at(t0 + TimeDelta::seconds(10), mono0 + Duration::from_secs(10));
    assert!(
        after_recover <= t0 + TimeDelta::seconds(15),
        "backward-then-forward wall-clock jump inflated control_now: {after_recover}"
    );

    // 2. Two-packet min_control_time_floor bypass must be rejected.
    let mut em_floor = ExpiryManager::new();
    em_floor.set_min_control_time_floor(t0);
    let rolled_back_local = t0 - TimeDelta::days(9);
    em_floor.on_control_time_at(t0 + TimeDelta::hours(2), rolled_back_local, mono0);
    em_floor.on_control_time_at(
        rolled_back_local,
        rolled_back_local,
        mono0 + Duration::from_secs(1),
    );
    assert!(
        em_floor.control_now_at(rolled_back_local, mono0 + Duration::from_secs(1)) >= t0,
        "two-packet bypass must not push control_now below persisted min_control_time_floor"
    );

    // 3. Unusable clock keeps a previously expired peer sanitized even when wire expired == false.
    let mut em_keep = ExpiryManager::new();
    let exp = t0 - TimeDelta::minutes(5);
    let lp = peer("keep-exp", 30, Some(exp));
    let sanitized = em_keep.flag_expired_peer(&lp, t0).unwrap();
    let mut unflagged = sanitized.peer.clone();
    unflagged.expired = false;
    unflagged.node_key = lp.node_key;
    let resan = em_keep
        .flag_expired_peer(
            &unflagged,
            crate::flag_expired_peers_epoch() - TimeDelta::days(1),
        )
        .expect("previously expired peer must stay sanitized while clock is unusable");
    assert!(resan.peer.expired);
    assert!(resan.peer.underlay_addresses.is_empty());

    // 4. `bad01(K) -> K` preserves wire_expired latch.
    let mut em_bad = ExpiryManager::new();
    let mut wp = peer("bad-wire", 31, Some(t0 + TimeDelta::hours(2)));
    wp.expired = true;
    let ws = em_bad.flag_expired_peer(&wp, t0).unwrap();
    assert!(ws.peer.expired);
    let mut restored = wp.clone();
    restored.expired = false;
    let kept = em_bad
        .flag_expired_peer(&restored, t0)
        .expect("restoring original key K after bad01(K) must not clear wire_expired");
    assert!(kept.peer.expired);

    // 5. `flag_expired_peer_from_patch` must NOT latch wire_expired so later extension restores.
    let mut em_patch = ExpiryManager::new();
    let pp = peer("patch-local", 32, Some(t0 - TimeDelta::minutes(1)));
    let patch_san = em_patch
        .flag_expired_peer_from_patch(&pp, t0)
        .expect("past-expiry patch peer must sanitize");
    assert!(patch_san.peer.expired);
    let mut extended = patch_san.peer.clone();
    extended.node_key_expiry = Some(t0 + TimeDelta::hours(1));
    let restored_patch = em_patch
        .flag_expired_peer_from_patch(&extended, t0)
        .expect("extending expiry on patch-sanitized peer must restore it");
    assert!(!restored_patch.peer.expired);
    assert_eq!(restored_patch.peer.node_key, pp.node_key);
}

#[test]
fn h01_h02_h03_floor_enforced_in_now_and_noncanonical_key_cannot_resurrect() {
    use std::time::{Duration, Instant};

    let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mono0 = Instant::now();

    // `[H-01]`: control_now_at & usable_control_now_at must enforce min_control_time_floor even
    // when local clock is pre-epoch or behind floor.
    let mut em = ExpiryManager::new();
    em.set_min_control_time_floor_at(t0, mono0);
    let pre_epoch = DateTime::from_timestamp(1_000_000_000, 0).unwrap();
    assert!(em.control_now_at(pre_epoch, mono0) >= t0);
    assert!(
        em.usable_control_now_at(pre_epoch, mono0)
            .is_some_and(|now| now >= t0)
    );
    // Raw floor comparison (not floor + elapsed) allows legitimate sample at floor + 1s after 20s.
    let accepted = em.on_control_time_at(
        t0 + TimeDelta::seconds(1),
        t0,
        mono0 + Duration::from_secs(20),
    );
    assert_eq!(accepted, TimeDelta::zero());
    assert!(em.control_time_anchor.is_some());

    // `[H-02]`: non-canonical encoding of the same X25519 key (high bit set) must NOT clear
    // `previously_expired` or resurrect a wire-expired peer.
    let mut em_k = ExpiryManager::new();
    let valid_k = ts_keys::NodePrivateKey::random().public_key();
    let mut wp = peer("noncanon", 41, Some(t0 - TimeDelta::minutes(5)));
    wp.node_key = valid_k;
    wp.expired = true;
    let san = em_k.flag_expired_peer(&wp, t0).unwrap();
    assert!(san.peer.expired);

    let mut high_bit_bytes = valid_k.to_bytes();
    high_bit_bytes[31] |= 0x80;
    let mut spoof = wp.clone();
    spoof.expired = false;
    spoof.node_key = NodePublicKey::from(high_bit_bytes);
    let still_exp = em_k
        .flag_expired_peer(&spoof, t0)
        .expect("non-canonical key alias must remain expired and sanitized");
    assert!(still_exp.peer.expired);
    assert!(still_exp.peer.underlay_addresses.is_empty());

    // `[H-03]`: low-order key `[0u8; 32]` cannot resurrect a wire-expired peer either.
    let mut zero_spoof = wp;
    zero_spoof.expired = false;
    zero_spoof.node_key = NodePublicKey::from([0u8; 32]);
    let still_exp2 = em_k
        .flag_expired_peer(&zero_spoof, t0)
        .expect("low-order key must not clear wire-expired latch");
    assert!(still_exp2.peer.expired);
}

#[test]
fn h02_h03_l01_key_latch_monotonic_floor_suspend_and_canonical_broken() {
    use super::canonical_broken;
    use std::time::{Duration, Instant};

    let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mono0 = Instant::now();

    // `[H-02]`: wire-expired key latch survives `StableId` rotation and `retain_peers`.
    let mut em = ExpiryManager::new();
    let valid_k = ts_keys::NodePrivateKey::random().public_key();
    let mut wp = peer("wire-old", 51, Some(t0 - TimeDelta::minutes(5)));
    wp.node_key = valid_k;
    wp.expired = true;
    drop(em.flag_expired_peer(&wp, t0));
    em.retain_peers(|_| false);
    let mut rotated = peer("wire-new", 52, Some(t0 + TimeDelta::hours(24)));
    rotated.node_key = valid_k;
    rotated.expired = false;
    let res = em
        .flag_expired_peer(&rotated, t0)
        .expect("wire-expired key must stay latched across StableId rotation");
    assert!(res.peer.expired);
    assert_eq!(res.peer.node_key, canonical_broken(valid_k));

    // `[L-01]`: initial local-expiry transition emits canonical broken key even if wire key
    // had non-canonical high bit set.
    let mut em_l01 = ExpiryManager::new();
    let mut raw = ts_keys::NodePrivateKey::random().public_key().to_bytes();
    raw[31] |= 0x80;
    let mut lp = peer("local-nc", 53, Some(t0 - TimeDelta::minutes(1)));
    lp.node_key = NodePublicKey::from(raw);
    let flagged = em_l01.flag_expired_peer(&lp, t0).unwrap();
    assert_eq!(flagged.peer.node_key, canonical_broken(lp.node_key));

    // `[H-03]`: `effective_min_floor_at` advances monotonically (rejects stale `ControlTime`
    // equal to initial floor after >600s uptime) and suspend/sleep wall-clock jump advances
    // `control_now_at`.
    let mut em_f = ExpiryManager::new();
    em_f.set_min_control_time_floor_at(t0, mono0);
    let after_1h = mono0 + Duration::from_secs(3600);
    assert_eq!(
        em_f.effective_min_floor_at(after_1h, false),
        Some(t0 + TimeDelta::seconds(3600))
    );
    em_f.on_control_time_at(t0, t0, after_1h);
    assert!(em_f.control_time_anchor.is_none());

    let mut em_sleep = ExpiryManager::new();
    em_sleep.on_control_time_at(t0 + TimeDelta::seconds(100), t0, mono0);
    let woken_wall = t0 + TimeDelta::hours(2);
    assert!(em_sleep.control_now_at(woken_wall, mono0 + Duration::from_secs(5)) >= woken_wall);
}

#[test]
fn post_b654850_full32_latch_local_latch_cap_forward_bounds_and_boottime() {
    use super::{MAX_LATCHED_EXPIRED_KEYS, canonical_broken};
    use std::time::{Duration, Instant};

    let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let pre_epoch = chrono::DateTime::parse_from_rfc3339("1970-01-01T00:00:10Z")
        .unwrap()
        .with_timezone(&Utc);
    let mono0 = Instant::now();

    // Full 32-byte wire_expired_keys: two keys sharing the same broken prefix do not collide.
    let mut em = ExpiryManager::new();
    let mut k1 = ts_keys::NodePrivateKey::random().public_key().to_bytes();
    let mut k2 = k1;
    k2[0] ^= 0x01;
    k1[31] &= 0x7f;
    k2[31] &= 0x7f;
    let k1 = NodePublicKey::from(k1);
    let k2 = NodePublicKey::from(k2);
    assert_eq!(canonical_broken(k1), canonical_broken(k2));
    let mut p1 = peer("c1", 60, Some(t0 - TimeDelta::minutes(5)));
    p1.node_key = k1;
    p1.expired = true;
    drop(em.flag_expired_peer(&p1, t0));
    let mut p2 = peer("c2", 61, Some(t0 + TimeDelta::hours(24)));
    p2.node_key = k2;
    assert!(
        em.flag_expired_peer(&p2, t0).is_none(),
        "unrelated key sharing broken 48-bit prefix must not inherit wire-expired latch"
    );

    // Local-expired key latch survives StableId rotation and retain_peers.
    let lk = ts_keys::NodePrivateKey::random().public_key();
    let mut lp = peer("loc-old", 62, Some(t0 - TimeDelta::minutes(2)));
    lp.node_key = lk;
    assert!(em.flag_expired_peer(&lp, t0).is_some());
    em.retain_peers(|_| false);
    let mut lp_rot = peer("loc-new", 63, Some(t0 - TimeDelta::minutes(2)));
    lp_rot.node_key = lk;
    let re_flagged = em.flag_expired_peer(&lp_rot, t0).unwrap();
    assert!(re_flagged.peer.expired);

    // Cap pins keys present in `previously_expired`.
    let mut p_pin = peer("pinned", 64, Some(t0 - TimeDelta::minutes(1)));
    let k_pin = ts_keys::NodePrivateKey::random().public_key();
    p_pin.node_key = k_pin;
    p_pin.expired = true;
    drop(em.flag_expired_peer(&p_pin, t0));
    for i in 0..(MAX_LATCHED_EXPIRED_KEYS + 32) {
        let mut raw = [0x11u8; 32];
        raw[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        raw[31] &= 0x7f;
        em.latch_wire_expired_key(raw, super::canonical_broken(NodePublicKey::from(raw)));
    }
    assert_eq!(em.wire_expired_keys.len(), MAX_LATCHED_EXPIRED_KEYS);
    assert!(
        em.wire_expired_keys
            .contains(&ts_keys::x25519_cofactor_id(&k_pin.to_bytes()).unwrap())
    );

    // Pre-NTP non-rolling +24h cap rejects ratcheting forward frames; boottime advances across suspend.
    let mut em_bt = ExpiryManager::new();
    em_bt.on_control_time_with_boottime(t0, pre_epoch, mono0, Some(Duration::from_secs(10)));
    em_bt.on_control_time_with_boottime(
        t0 + TimeDelta::hours(20),
        pre_epoch,
        mono0 + Duration::from_secs(1),
        Some(Duration::from_secs(11)),
    );
    // Second +20h jump from new anchor exceeds origin + 24h (+40h > +24h) and must be ignored.
    em_bt.on_control_time_with_boottime(
        t0 + TimeDelta::hours(40),
        pre_epoch,
        mono0 + Duration::from_secs(2),
        Some(Duration::from_secs(12)),
    );
    let after_suspend = em_bt.control_now_with_boottime(
        pre_epoch,
        mono0 + Duration::from_secs(5),
        Some(Duration::from_secs(10 + 7200)),
    );
    assert!(
        after_suspend >= t0 + TimeDelta::hours(20) + TimeDelta::seconds(7190)
            && after_suspend < t0 + TimeDelta::hours(30),
        "unexpected boottime-adjusted time: {after_suspend}"
    );
}

#[test]
fn post_93fc38e_non_canonical_latch_patch_broken_fifo_and_past_due_timer() {
    let mut em = ExpiryManager::new();
    let t0 = now();
    let raw_k = ts_keys::NodePrivateKey::random().public_key().to_bytes();
    let mut non_canon_k = raw_k;
    non_canon_k[31] |= 0x80;
    let mut p_wire = peer("nc-wire", 70, Some(t0 - TimeDelta::minutes(1)));
    p_wire.node_key = NodePublicKey::from(non_canon_k);
    p_wire.expired = true;
    drop(em.flag_expired_peer(&p_wire, t0));
    let mut p_canon = peer("nc-canon", 71, Some(t0 + TimeDelta::hours(2)));
    p_canon.node_key = NodePublicKey::from(raw_k);
    assert!(
        em.flag_expired_peer(&p_canon, t0).unwrap().peer.expired,
        "non-canonical wire-expired key must latch canonical key"
    );

    // Local-expired key latch applies on PeersChangedPatch (`is_wire_node == false`),
    // even after `retain_peers` drops `previously_expired`, while rejecting non-extended expiry.
    let lk = ts_keys::NodePrivateKey::random().public_key();
    let mut p_loc = peer("loc-patch", 72, Some(t0 - TimeDelta::minutes(5)));
    p_loc.node_key = lk;
    assert!(em.flag_expired_peer(&p_loc, t0).unwrap().peer.expired);
    em.retain_peers(|_| false);
    let mut p_patch = peer("loc-patch-2", 72, Some(t0 - TimeDelta::minutes(5)));
    p_patch.node_key = lk;
    assert!(
        em.flag_expired_peer_from_patch(&p_patch, t0)
            .unwrap()
            .peer
            .expired
    );

    // Contributory key sharing last 26 bytes with a wire-expired key must NOT hit wire_expired_broken.
    let mut same_tail = raw_k;
    same_tail[0] ^= 0x01;
    same_tail[31] &= 0x7f;
    let mut p_tail = peer("bad-look", 73, Some(t0 + TimeDelta::hours(2)));
    p_tail.node_key = NodePublicKey::from(same_tail);
    assert!(em.flag_expired_peer_from_patch(&p_tail, t0).is_none());

    // Unflagged past-due peer returns floored retry instead of None.
    let unflagged_past = peer("past", 74, Some(t0 - TimeDelta::seconds(30)));
    assert_eq!(
        em.next_peer_expiry([&unflagged_past], None, t0),
        Some(t0 + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS))
    );
}

#[test]
fn post_e7ead44_torsion_peer_key_latched_and_post_ntp_recovery_and_4h_cap() {
    // Helper: compute u^{-1} mod (2^255 - 19), a Curve25519 8-torsion variant P + T_2.
    fn add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = u128::from(a[i]) + u128::from(b[i]) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        (out, carry as u64)
    }
    fn sub_p_if_ge(x: [u64; 4]) -> [u64; 4] {
        const P: [u64; 4] = [
            0xffff_ffff_ffff_ffed,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x7fff_ffff_ffff_ffff,
        ];
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let d = i128::from(x[i]) - i128::from(P[i]) - borrow;
            if d < 0 {
                out[i] = (d + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = d as u64;
                borrow = 0;
            }
        }
        if borrow == 0 { out } else { x }
    }
    fn mul_mod_p(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut c = 0u128;
            for j in 0..4 {
                let cur = u128::from(wide[i + j]) + u128::from(a[i]) * u128::from(b[j]) + c;
                wide[i + j] = cur as u64;
                c = cur >> 64;
            }
            wide[i + 4] = c as u64;
        }
        let mut acc = [0u128; 5];
        for i in 0..4 {
            acc[i] = u128::from(wide[i]) + u128::from(wide[i + 4]) * 38;
        }
        let mut lo = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = acc[i] + carry;
            lo[i] = s as u64;
            carry = s >> 64;
        }
        let (lo, ov) = add_raw(&lo, &[carry as u64 * 38, 0, 0, 0]);
        let (lo, _) = add_raw(&lo, &[ov * 38, 0, 0, 0]);
        sub_p_if_ge(sub_p_if_ge(lo))
    }
    fn inv_mod_p(u: [u8; 32]) -> [u8; 32] {
        let mut base = [0u64; 4];
        for i in 0..4 {
            base[i] = u64::from_le_bytes(u[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let exp: [u64; 4] = [
            0xffff_ffff_ffff_ffeb,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x7fff_ffff_ffff_ffff,
        ];
        let mut res = [1u64, 0, 0, 0];
        for bit in (0..255).rev() {
            res = mul_mod_p(res, res);
            if (exp[bit / 64] >> (bit % 64)) & 1 == 1 {
                res = mul_mod_p(res, base);
            }
        }
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&res[i].to_le_bytes());
        }
        out
    }

    let mut em = ExpiryManager::new();
    let t0 = now();
    let raw_k = ts_keys::NodePrivateKey::random().public_key().to_bytes();
    let torsion_k = inv_mod_p(raw_k);
    assert_ne!(raw_k, torsion_k);

    let mut p_wire = peer("torsion-wire", 80, Some(t0 - TimeDelta::minutes(1)));
    p_wire.node_key = NodePublicKey::from(raw_k);
    p_wire.expired = true;
    drop(em.flag_expired_peer(&p_wire, t0));
    let mut p_torsion = peer("torsion-clone", 81, Some(t0 + TimeDelta::hours(2)));
    p_torsion.node_key = NodePublicKey::from(torsion_k);
    assert!(
        em.flag_expired_peer(&p_torsion, t0)
            .expect("torsion variant of wire-expired key must remain flagged")
            .peer
            .expired
    );
    // Non-canonical expired peer restores canonical key on expiry extension while tracking O(1) pin count.
    let mut nc_k = ts_keys::NodePrivateKey::random().public_key().to_bytes();
    let canon_k = ts_keys::canonicalize_x25519_public(nc_k);
    nc_k[31] |= 0x80;
    let mut p_nc = peer("nc-restore", 82, Some(t0 + TimeDelta::minutes(10)));
    p_nc.node_key = NodePublicKey::from(nc_k);
    assert!(
        em.flag_expired_peer(&p_nc, t0 + TimeDelta::hours(1))
            .is_some()
    );
    assert_eq!(em.pinned_cofactor_counts.len(), 2);
    let mut p_nc_ext = peer("nc-restore", 82, Some(t0 + TimeDelta::hours(5)));
    p_nc_ext.node_key = NodePublicKey::from(canon_k);
    let restored = em
        .flag_expired_peer(&p_nc_ext, t0 + TimeDelta::hours(1))
        .expect("expiry extension must restore canonical node key");
    assert!(!restored.peer.expired);
    assert_eq!(restored.peer.node_key, NodePublicKey::from(canon_k));
    assert_eq!(em.pinned_cofactor_counts.len(), 1);

    // Pre-NTP inflated control anchor reconciles downward once NTP becomes trusted;
    // subsequent trusted downward steps exceeding 4h are rejected.
    use std::time::Duration;
    let mut em_clk = ExpiryManager::new();
    let pre_epoch = super::flag_expired_peers_epoch() - TimeDelta::days(30);
    let real_t = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mono0 = std::time::Instant::now();
    em_clk.on_control_time_with_boottime(
        real_t + TimeDelta::days(10),
        pre_epoch,
        mono0,
        Some(Duration::from_secs(10)),
    );
    em_clk.on_control_time_with_boottime(
        real_t,
        real_t,
        mono0 + Duration::from_secs(2),
        Some(Duration::from_secs(12)),
    );
    let after_ntp = em_clk.control_now_with_boottime(
        real_t,
        mono0 + Duration::from_secs(2),
        Some(Duration::from_secs(12)),
    );
    assert!(
        after_ntp <= real_t + TimeDelta::minutes(1),
        "post-NTP anchor must reconcile downward from pre-NTP inflation, got {after_ntp}"
    );
    em_clk.on_control_time_with_boottime(
        real_t - TimeDelta::hours(6),
        real_t,
        mono0 + Duration::from_secs(4),
        Some(Duration::from_secs(14)),
    );
    let after_bad_down = em_clk.control_now_with_boottime(
        real_t,
        mono0 + Duration::from_secs(4),
        Some(Duration::from_secs(14)),
    );
    assert!(
        after_bad_down >= real_t - TimeDelta::minutes(1),
        "trusted downward jump > 4h must be rejected, got {after_bad_down}"
    );
}

#[test]
fn post_33064f1_local_trusted_30d_pin_cap_and_unusable_clock_rotation() {
    use std::time::Duration;

    // Post-epoch host with persisted floor `real_t + 30d` stays `local_trusted` and rejects `+365d`.
    let mut em = ExpiryManager::new();
    let real_t = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mono0 = std::time::Instant::now();
    em.set_min_control_time_floor_at(real_t + TimeDelta::days(30), mono0);
    em.on_control_time_with_boottime(
        real_t + TimeDelta::days(395),
        real_t,
        mono0 + Duration::from_secs(1),
        Some(Duration::from_secs(1)),
    );
    assert!(em.control_time_anchor.is_none());

    // `usable_now == None` key rotation onto an already `local_expired_keys`-latched key stays expired.
    let mut em2 = ExpiryManager::new();
    let k1 = ts_keys::NodePrivateKey::random().public_key();
    let k2 = ts_keys::NodePrivateKey::random().public_key();
    let cid2 = ts_keys::x25519_cofactor_id(&k2.to_bytes()).unwrap();
    let canon2 = ts_keys::canonicalize_x25519_public(k2.to_bytes());
    em2.latch_local_expired_key(cid2, canon2, Some(real_t - TimeDelta::hours(1)), 0);
    let mut p1 = peer("rot-unusable", 90, None);
    p1.node_key = k1;
    p1.expired = true;
    em2.upsert_pristine(
        p1.stable_id.clone(),
        |_| {},
        || super::PristinePeer {
            node_key: k1,
            underlay_addresses: Vec::new(),
            derp_region: None,
            expired_at_expiry: Some(real_t - TimeDelta::hours(1)),
            wire_expired: false,
            key_cofactor_id: ts_keys::x25519_cofactor_id(&k1.to_bytes()),
            pristine_gen: 0,
        },
    );
    let mut p_rot = peer("rot-unusable", 90, None);
    p_rot.node_key = k2;
    p_rot.expired = false;
    let flagged = em2
        .flag_expired_peer(&p_rot, real_t)
        .expect("rotating onto locally-expired key under unusable clock must remain expired");
    assert!(flagged.peer.expired);

    // Pin cap keeps `previously_expired` <= `MAX_LATCHED_EXPIRED_KEYS / 2` so victim latch survives.
    let victim_k = ts_keys::NodePrivateKey::random().public_key();
    let victim_cid = ts_keys::x25519_cofactor_id(&victim_k.to_bytes()).unwrap();
    let victim_broken = super::canonical_broken(victim_k);
    em2.latch_wire_expired_key(victim_cid, victim_broken);
    em2.previously_expired.clear();
    em2.pinned_cofactor_counts.clear();
    em2.pinned_broken_counts.clear();
    em2.upsert_pristine(
        StableId("victim".to_owned()),
        |_| {},
        || super::PristinePeer {
            node_key: victim_broken,
            underlay_addresses: Vec::new(),
            derp_region: None,
            expired_at_expiry: None,
            wire_expired: true,
            key_cofactor_id: Some(victim_cid),
            pristine_gen: 0,
        },
    );
    for i in 0..500u32 {
        let mut raw = [0x11u8; 32];
        raw[..4].copy_from_slice(&i.to_le_bytes());
        let k = NodePublicKey::from(ts_keys::canonicalize_x25519_public(raw));
        let cid = ts_keys::x25519_cofactor_id(&k.to_bytes());
        em2.upsert_pristine(
            StableId(format!("dummy-{i}")),
            |_| {},
            || super::PristinePeer {
                node_key: k,
                underlay_addresses: Vec::new(),
                derp_region: None,
                expired_at_expiry: None,
                wire_expired: true,
                key_cofactor_id: cid,
                pristine_gen: 0,
            },
        );
    }
    assert!(em2.previously_expired.len() <= super::MAX_PREVIOUSLY_EXPIRED_PEERS);
    assert!(em2.wire_expired_keys.contains(&victim_cid));
}

#[test]
fn post_7f7a06a_expiry_cap_eviction_unusable_pin_and_trusted_floor_upper_bound() {
    use chrono::TimeDelta;

    let mut em = ExpiryManager::new();
    let local_2026 = DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let floor = local_2026 + TimeDelta::days(20);
    let mono0 = std::time::Instant::now();
    em.set_min_control_time_floor_at(floor, mono0);
    // `local_trusted` upper bound uses `eff_local.max(floor) + 30d`.
    let accepted = floor + TimeDelta::days(25);
    let delta = em.on_control_time_at(accepted, local_2026, mono0);
    assert!(delta > TimeDelta::zero(), "floor+25d must be accepted");

    // Fill `previously_expired` to cap and verify a newly inserted expired peer still runs
    // `insert()` and latches `local_expired_keys`.
    for i in 0..super::MAX_PREVIOUSLY_EXPIRED_PEERS {
        let mut raw = [0x22u8; 32];
        raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let k = NodePublicKey::from(ts_keys::canonicalize_x25519_public(raw));
        let cid = ts_keys::x25519_cofactor_id(&k.to_bytes());
        em.upsert_pristine(
            StableId(format!("fill-{i}")),
            |_| {},
            || super::PristinePeer {
                node_key: k,
                underlay_addresses: Vec::new(),
                derp_region: None,
                expired_at_expiry: None,
                wire_expired: false,
                key_cofactor_id: cid,
                pristine_gen: 0,
            },
        );
    }
    let fresh_key = NodePublicKey::from(ts_keys::canonicalize_x25519_public([0x77u8; 32]));
    let fresh_cid = ts_keys::x25519_cofactor_id(&fresh_key.to_bytes()).unwrap();
    let mut peer = test_node();
    peer.stable_id = StableId("overflow-local".to_string());
    peer.node_key = fresh_key;
    peer.node_key_expiry = Some(local_2026 - TimeDelta::hours(1));
    let flagged = em.flag_expired_peer(&peer, local_2026).expect("flagged");
    assert!(flagged.first_transition);
    assert!(em.local_expired_keys.contains_key(&fresh_cid));
    assert!(em.previously_expired.len() <= super::MAX_PREVIOUSLY_EXPIRED_PEERS);

    // Unusable clock + `!peer.expired` matching `local_expired_keys` pins `previously_expired`.
    let mut em_unusable = ExpiryManager::new();
    let pre_epoch = crate::flag_expired_peers_epoch() - TimeDelta::days(10);
    let mut p_rot = test_node();
    p_rot.stable_id = StableId("rot-unusable".to_string());
    p_rot.node_key = fresh_key;
    p_rot.expired = false;
    p_rot.node_key_expiry = Some(local_2026 + TimeDelta::days(1));
    em_unusable.latch_local_expired_key(
        fresh_cid,
        ts_keys::canonicalize_x25519_public(fresh_key.to_bytes()),
        Some(local_2026),
        0,
    );
    let res = em_unusable
        .flag_expired_peer(&p_rot, pre_epoch)
        .expect("sanitized");
    assert!(res.peer.expired);
    assert!(
        em_unusable
            .previously_expired
            .contains_key(&p_rot.stable_id)
    );
}

#[test]
fn post_35f8b10_expiry_never_evicts_wire_expired_and_is_effectively_expired_read_only() {
    let mut em = ExpiryManager::new();
    let local_2026 = DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    em.on_control_time(local_2026, local_2026);

    // Fill with 1 wire-expired peer (oldest) and MAX_PREVIOUSLY_EXPIRED_PEERS - 1 local-expired.
    let mut wire_k_bytes = [0x11u8; 32];
    wire_k_bytes[31] &= 0x7f;
    let wire_k = NodePublicKey::from(ts_keys::canonicalize_x25519_public(wire_k_bytes));
    let mut wire_peer = test_node();
    wire_peer.stable_id = StableId("0000-wire".to_string());
    wire_peer.node_key = wire_k;
    wire_peer.expired = true;
    drop(em.flag_expired_peer(&wire_peer, local_2026));

    for i in 0..(super::MAX_PREVIOUSLY_EXPIRED_PEERS - 1) {
        let mut p = test_node();
        p.stable_id = StableId(format!("local-{i:06}"));
        let mut kb = (i as u32 + 100).to_le_bytes();
        let mut full = [0x33u8; 32];
        full[0..4].copy_from_slice(&kb);
        kb[0] = kb[0].wrapping_add(1);
        full[31] &= 0x7f;
        p.node_key = NodePublicKey::from(ts_keys::canonicalize_x25519_public(full));
        p.node_key_expiry = Some(local_2026 - TimeDelta::hours(1));
        drop(em.flag_expired_peer(&p, local_2026));
    }
    assert_eq!(
        em.previously_expired.len(),
        super::MAX_PREVIOUSLY_EXPIRED_PEERS
    );

    let mut newcomer = test_node();
    newcomer.stable_id = StableId("zzz-new-local".to_string());
    let mut nkb = [0x55u8; 32];
    nkb[31] &= 0x7f;
    newcomer.node_key = NodePublicKey::from(ts_keys::canonicalize_x25519_public(nkb));
    newcomer.node_key_expiry = Some(local_2026 - TimeDelta::hours(1));
    drop(em.flag_expired_peer(&newcomer, local_2026));
    assert!(em.previously_expired.contains_key(&wire_peer.stable_id));
    assert!(
        !em.previously_expired
            .contains_key(&StableId("local-000000".to_string()))
    );

    // `is_effectively_expired` matches without mutating `previously_expired`.
    let len_before = em.previously_expired.len();
    let mut probe = test_node();
    probe.stable_id = StableId("probe-read-only".to_string());
    probe.node_key = wire_k;
    probe.expired = false;
    assert!(em.is_effectively_expired(&probe, local_2026));
    assert_eq!(em.previously_expired.len(), len_before);

    // Unusable clock + torsion variant of latched key produces canonical `bad01` key.
    let mut em_unusable = ExpiryManager::new();
    let pre_epoch = crate::flag_expired_peers_epoch() - TimeDelta::days(10);
    let base_k = [
        9u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    let torsion_k = [
        0x12, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0x47,
    ];
    let cid = ts_keys::x25519_cofactor_id(&base_k).unwrap();
    em_unusable.latch_local_expired_key(cid, base_k, Some(local_2026), 0);
    let mut p_tor = test_node();
    p_tor.stable_id = StableId("tor-unusable".to_string());
    p_tor.node_key = NodePublicKey::from(torsion_k);
    p_tor.expired = false;
    // Verify canonical broken key matches `base_k` when cofactor matches.
    let p_same_tor = {
        let mut t = p_tor.clone();
        let mut alias = base_k;
        alias[31] |= 0x80;
        t.node_key = NodePublicKey::from(alias);
        t
    };
    let flagged_tor = em_unusable
        .flag_expired_peer(&p_same_tor, pre_epoch)
        .unwrap();
    assert_eq!(
        flagged_tor.peer.node_key,
        ts_keys::node_public_with_bad_old_prefix(NodePublicKey::from(base_k))
    );
    drop(em_unusable.flag_expired_peer(&p_tor, pre_epoch));
}

#[test]
fn post_44e71b3_saturated_wire_expired_still_latches_local_key_and_compacts_occupied() {
    use super::{MAX_PREVIOUSLY_EXPIRED_PEERS, PristinePeer};
    let mut em = ExpiryManager::new();
    let local_2026 = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
        .unwrap()
        .to_utc();
    let mono = std::time::Instant::now();
    em.on_control_time_at(local_2026, local_2026, mono);
    for i in 0..MAX_PREVIOUSLY_EXPIRED_PEERS {
        let mut b = [(i as u8) | 1; 32];
        b[1] = (i >> 8) as u8;
        b[2] = (i >> 16) as u8;
        b[31] &= 0x7f;
        em.previously_expired.insert(
            StableId(format!("wire-sat-{i}")),
            PristinePeer {
                node_key: NodePublicKey::from(b),
                underlay_addresses: Vec::new(),
                derp_region: None,
                expired_at_expiry: None,
                wire_expired: true,
                key_cofactor_id: None,
                pristine_gen: 0,
            },
        );
    }
    let mut victim = test_node();
    victim.stable_id = StableId("victim-local".to_string());
    victim.node_key = ts_keys::NodePrivateKey::random().public_key();
    victim.expired = false;
    victim.node_key_expiry = Some(local_2026 - TimeDelta::seconds(10));
    let cid = ts_keys::x25519_cofactor_id(&victim.node_key.to_bytes()).unwrap();
    let flagged = em
        .flag_expired_peer(&victim, local_2026)
        .expect("must flag victim");
    assert!(flagged.first_transition);
    assert!(
        em.local_expired_keys.contains_key(&cid),
        "local_expired_keys must latch even when previously_expired is saturated with wire_expired"
    );
    // Clearing expiry must still keep the victim expired via `local_expired_keys`.
    victim.node_key_expiry = None;
    assert!(em.flag_expired_peer(&victim, local_2026).is_some());

    // Occupied rotations must compact `non_wire_pristine_order`.
    let mut em2 = ExpiryManager::new();
    em2.on_control_time_at(local_2026, local_2026, mono);
    let mut p = test_node();
    p.stable_id = StableId("rot".to_string());
    p.expired = false;
    p.node_key_expiry = Some(local_2026 - TimeDelta::seconds(10));
    for i in 0..8usize {
        let mut b = [0x21u8; 32];
        b[0] = (i as u8) | 1;
        b[1] = (i as u8).wrapping_mul(17);
        b[31] &= 0x7f;
        p.node_key = NodePublicKey::from(b);
        drop(em2.flag_expired_peer(&p, local_2026));
    }
    assert!(em2.non_wire_pristine_order.len() <= MAX_PREVIOUSLY_EXPIRED_PEERS * 2);
}

#[test]
fn post_d1d7da5_non_wire_pristine_compaction_retains_new_entry_and_evicts_non_wire() {
    use super::{MAX_PREVIOUSLY_EXPIRED_PEERS, PristinePeer};
    let mut em = ExpiryManager::new();
    let local_2026 = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
        .unwrap()
        .to_utc();
    let mono = std::time::Instant::now();
    em.on_control_time_at(local_2026, local_2026, mono);

    // Fill queue past compaction threshold with stale entries, leaving one live non-wire entry
    // followed by enough wire_expired entries to hit MAX_PREVIOUSLY_EXPIRED_PEERS.
    let mut first = test_node();
    first.stable_id = StableId("evict-me".to_string());
    first.node_key = ts_keys::NodePrivateKey::random().public_key();
    first.expired = false;
    first.node_key_expiry = Some(local_2026 - TimeDelta::seconds(10));
    assert!(em.flag_expired_peer(&first, local_2026).is_some());

    for i in 1..MAX_PREVIOUSLY_EXPIRED_PEERS {
        let mut b = [(i as u8) | 1; 32];
        b[1] = (i >> 8) as u8;
        b[2] = (i >> 16) as u8;
        b[31] &= 0x7f;
        em.previously_expired.insert(
            StableId(format!("w-{i}")),
            PristinePeer {
                node_key: NodePublicKey::from(b),
                underlay_addresses: Vec::new(),
                derp_region: None,
                expired_at_expiry: None,
                wire_expired: true,
                key_cofactor_id: None,
                pristine_gen: 0,
            },
        );
    }
    // Seed stale queue entries right at the compaction threshold (`2 * MAX_PREVIOUSLY_EXPIRED_PEERS`).
    while em.non_wire_pristine_order.len() < MAX_PREVIOUSLY_EXPIRED_PEERS * 2 {
        em.non_wire_pristine_order
            .push_back((StableId("stale".to_string()), 999_999));
    }
    let mut fresh = test_node();
    fresh.stable_id = StableId("fresh-non-wire".to_string());
    fresh.node_key = ts_keys::NodePrivateKey::random().public_key();
    fresh.expired = false;
    fresh.node_key_expiry = Some(local_2026 - TimeDelta::seconds(5));
    let flagged = em
        .flag_expired_peer(&fresh, local_2026)
        .expect("fresh non-wire must evict oldest non-wire");
    assert!(flagged.first_transition);
    assert!(!em.previously_expired.contains_key(&first.stable_id));
    let memo = em
        .previously_expired
        .get(&fresh.stable_id)
        .expect("fresh entry must be inserted");
    assert!(
        em.non_wire_pristine_order
            .contains(&(fresh.stable_id.clone(), memo.pristine_gen)),
        "compaction must run before push_back so newly inserted entry stays queued"
    );
}

#[test]
fn post_d1d7da5_saturated_wire_expired_map_does_not_repeat_first_transition() {
    use super::{MAX_PREVIOUSLY_EXPIRED_PEERS, PristinePeer};
    let mut em = ExpiryManager::new();
    let local_2026 = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
        .unwrap()
        .to_utc();
    let mono = std::time::Instant::now();
    em.on_control_time_at(local_2026, local_2026, mono);
    for i in 0..MAX_PREVIOUSLY_EXPIRED_PEERS {
        let mut b = [(i as u8) | 1; 32];
        b[1] = (i >> 8) as u8;
        b[2] = (i >> 16) as u8;
        b[31] &= 0x7f;
        em.previously_expired.insert(
            StableId(format!("ws-{i}")),
            PristinePeer {
                node_key: NodePublicKey::from(b),
                underlay_addresses: Vec::new(),
                derp_region: None,
                expired_at_expiry: None,
                wire_expired: true,
                key_cofactor_id: None,
                pristine_gen: 0,
            },
        );
    }
    let mut victim = test_node();
    victim.stable_id = StableId("repeat-victim".to_string());
    victim.node_key = ts_keys::NodePrivateKey::random().public_key();
    victim.expired = false;
    victim.node_key_expiry = Some(local_2026 - TimeDelta::seconds(10));
    assert!(
        em.flag_expired_peer(&victim, local_2026)
            .unwrap()
            .first_transition
    );
    // Repeat with rotated StableId and same key: local_expired_keys still holds it so
    // first_transition must be false even though previously_expired is saturated.
    victim.stable_id = StableId("repeat-victim-rotated".to_string());
    assert!(
        !em.flag_expired_peer(&victim, local_2026)
            .unwrap()
            .first_transition
    );
}

#[test]
fn post_b9dc61e_revoked_live_key_survives_removal_and_fifo_churn_and_occupied_flip_dedups() {
    use super::MAX_LATCHED_EXPIRED_KEYS;

    let mut em = ExpiryManager::new();
    let local_2026 = DateTime::parse_from_rfc3339("2026-08-01T00:00:00Z")
        .unwrap()
        .to_utc();
    em.on_control_time(local_2026, local_2026);

    // 1. Accept victim as live, then wire-expire it, remove it (`retain_peers`), and churn
    //    `MAX_LATCHED_EXPIRED_KEYS + 64` disposable expired keys.
    let victim_k = ts_keys::NodePrivateKey::from([0x31; 32]).public_key();
    let mut victim = test_node();
    victim.stable_id = StableId("victim-live-then-revoked".to_string());
    victim.node_key = victim_k;
    victim.expired = false;
    victim.node_key_expiry = Some(local_2026 + TimeDelta::hours(1));
    assert!(em.flag_expired_peer(&victim, local_2026).is_none());

    victim.expired = true;
    drop(em.flag_expired_peer(&victim, local_2026));
    em.retain_peers(|_| false);

    for i in 0..(MAX_LATCHED_EXPIRED_KEYS + 64) {
        let mut raw = [0x44u8; 32];
        raw[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        let k = NodePublicKey::from(ts_keys::canonicalize_x25519_public(raw));
        let cid = ts_keys::x25519_cofactor_id(&k.to_bytes()).unwrap();
        em.latch_wire_expired_key(cid, super::canonical_broken(k));
    }
    victim.expired = false;
    victim.node_key_expiry = None;
    assert!(
        em.flag_expired_peer(&victim, local_2026)
            .is_some_and(|f| f.peer.expired),
        "previously live wire-expired key must not resurrect after PeersRemoved + churn"
    );

    // 2. Occupied key-swap alternating between two already-latched locally-expired keys must not
    //    repeat `first_transition = true`.
    let mut em2 = ExpiryManager::new();
    em2.on_control_time(local_2026, local_2026);
    let k1 = ts_keys::NodePrivateKey::from([0x61; 32]).public_key();
    let k2 = ts_keys::NodePrivateKey::from([0x62; 32]).public_key();
    let mut p = test_node();
    p.stable_id = StableId("flipper".to_string());
    p.expired = false;
    p.node_key_expiry = Some(local_2026 - TimeDelta::seconds(10));
    p.node_key = k1;
    assert!(
        em2.flag_expired_peer(&p, local_2026)
            .unwrap()
            .first_transition
    );
    p.node_key = k2;
    assert!(
        em2.flag_expired_peer(&p, local_2026)
            .unwrap()
            .first_transition
    );
    p.node_key = k1;
    assert!(
        !em2.flag_expired_peer(&p, local_2026)
            .unwrap()
            .first_transition
    );
}

#[test]
fn post_2ab1ce6_previously_live_lru_and_protected_priority_eviction() {
    let mut em = ExpiryManager::new();
    let cap = super::MAX_PREVIOUSLY_EXPIRED_PEERS;
    for i in 0..(cap + 4) {
        let mut raw = [0x21u8; 32];
        raw[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        let cid = ts_keys::x25519_cofactor_id(&ts_keys::canonicalize_x25519_public(raw)).unwrap();
        em.record_previously_live(cid, false);
    }
    assert_eq!(em.previously_live_seq.len(), cap);
    assert_eq!(em.previously_live_lru.len(), cap);

    // Protected priority-LRU never lets a never-live churn key evict a previously-live key.
    let mut em2 = ExpiryManager::new();
    for i in 0..cap {
        let mut raw = [0x33u8; 32];
        raw[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        let cid = ts_keys::x25519_cofactor_id(&ts_keys::canonicalize_x25519_public(raw)).unwrap();
        em2.record_previously_live(cid, false);
        em2.protect_expired_cofactor(cid);
    }
    let churn_cid =
        ts_keys::x25519_cofactor_id(&ts_keys::canonicalize_x25519_public([0x77u8; 32])).unwrap();
    em2.protect_expired_cofactor(churn_cid);
    assert!(!em2.protected_expired_cofactors.contains_key(&churn_cid));
    assert_eq!(em2.protected_expired_cofactors.len(), cap);
}

#[test]
fn post_dc9425c_dedup_evict_queues_and_three_tier_dwell_broken_propagation() {
    let mut em = ExpiryManager::new();
    let now = std::time::Instant::now();
    let k = ts_keys::NodePrivateKey::from([0x88; 32]).public_key();
    let cid = ts_keys::x25519_cofactor_id(&k.to_bytes()).unwrap();
    let broken = super::canonical_broken(k);

    // Repeat pin/unpin re-enqueues must stay deduplicated (`len <= 1`).
    em.latch_wire_expired_key(cid, broken);
    for _ in 0..10 {
        em.reenqueue_cofactor_if_evictable(cid);
        em.reenqueue_broken_if_evictable(broken);
    }
    assert!(em.wire_expired_order.len() <= 1);
    assert!(em.wire_expired_broken_order.len() <= 1);
    em.latch_local_expired_key(cid, k.to_bytes(), None, 0);
    em.latch_local_expired_key(cid, k.to_bytes(), None, 0);
    assert!(em.local_expired_evict.len() <= 1);

    // Dwelt active peer gets Tier 2 and propagates that tier to `protected_expired_broken` even
    // after `previously_live_seq` is evicted by churn.
    let mut em2 = ExpiryManager::new();
    let sid = StableId("dwelt".to_string());
    let old = now.checked_sub(super::LIVE_DWELL_PROTECT).unwrap_or(now);
    em2.note_active_live_peer(&sid, cid, broken, old);
    em2.latch_wire_expired_key(cid, broken);
    let expected_tier = if old < now { 2 } else { 1 };
    assert_eq!(
        em2.protected_expired_cofactors.get(&cid).unwrap().0,
        expected_tier
    );
    assert_eq!(
        em2.protected_expired_broken.get(&broken).unwrap().0,
        expected_tier
    );
}

#[test]
fn post_d4ccb32_no_zero_ms_tier2_escalation_and_local_expired_evict_cleanup() {
    let mut em = ExpiryManager::new();
    let t_now = now();
    em.on_control_time(t_now, t_now);

    let mut p = peer("zero-ms-ext", 0x11, Some(t_now - TimeDelta::seconds(1)));
    let cid = ts_keys::x25519_cofactor_id(&p.node_key.to_bytes()).unwrap();
    let sid = p.stable_id.clone();

    // Frame 1: locally expired key (never live -> Tier 0).
    assert!(em.flag_expired_peer(&p, t_now).is_some());
    assert!(em.local_expired_keys.contains_key(&cid));
    assert!(!em.previously_live_seq.get(&cid).is_some_and(|&(_, d)| d));

    // Drop peer so `(lgen, cid)` enters `local_expired_evict` if unprotected.
    em.remove_protected_cofactor(&cid);
    em.remove_peer(&sid);
    assert!(!em.local_expired_evict.is_empty());

    // Frame 2 (Path B: clean wire extension after peer removal): must clear `local_expired_evict`
    // and NOT mint Tier 2.
    p.node_key_expiry = Some(t_now + TimeDelta::seconds(60));
    assert!(em.flag_expired_peer(&p, t_now).is_none());
    assert!(!em.local_expired_keys.contains_key(&cid));
    assert!(
        em.local_expired_evict.is_empty(),
        "extending a locally-expired key must remove its (lgen, cid) from local_expired_evict"
    );
    assert_eq!(
        em.previously_live_seq.get(&cid).map(|&(_, d)| d),
        Some(false)
    );

    // Frame 3: wire-expire immediately -> must get Tier 1 (not forged Tier 2).
    p.expired = true;
    drop(em.flag_expired_peer(&p, t_now));
    assert_eq!(
        em.protected_expired_cofactors.get(&cid).map(|&(t, _)| t),
        Some(1)
    );

    // Path A: pristine memo present while `(lgen, cid3)` sits in `local_expired_evict`.
    let mut p3 = peer(
        "zero-ms-ext-pristine",
        0x13,
        Some(t_now - TimeDelta::seconds(1)),
    );
    let cid3 = ts_keys::x25519_cofactor_id(&p3.node_key.to_bytes()).unwrap();
    let sid3 = p3.stable_id.clone();
    assert!(em.flag_expired_peer(&p3, t_now).is_some());
    em.remove_protected_cofactor(&cid3);
    em.remove_peer(&sid3);
    assert!(!em.local_expired_evict.is_empty());
    // Re-populate `previously_expired` while `(lgen, cid3)` remains in `local_expired_evict`.
    assert!(em.flag_expired_peer(&p3, t_now).is_some());
    p3.node_key_expiry = Some(t_now + TimeDelta::seconds(60));
    let ext = em
        .flag_expired_peer(&p3, t_now)
        .expect("pristine extension restores peer");
    assert!(ext.first_transition);
    assert!(em.local_expired_evict.is_empty());

    // Absent 1-frame live key stores `dwelt = false`, never an Instant that ages to Tier 2.
    let p2 = peer("one-frame", 0x12, Some(t_now + TimeDelta::seconds(60)));
    let cid2 = ts_keys::x25519_cofactor_id(&p2.node_key.to_bytes()).unwrap();
    let sid2 = p2.stable_id.clone();
    assert!(em.flag_expired_peer(&p2, t_now).is_none());
    em.remove_peer(&sid2);
    assert_eq!(
        em.previously_live_seq.get(&cid2).map(|&(_, d)| d),
        Some(false)
    );
    assert_eq!(
        em.live_tier_for(&cid2, std::time::Instant::now() + super::LIVE_DWELL_PROTECT),
        1
    );
}

fn post_644bda6_cid(i: u64) -> [u8; 32] {
    let mut cid = [0x5au8; 32];
    cid[..8].copy_from_slice(&i.to_le_bytes());
    cid
}

#[test]
fn post_644bda6_previously_live_lru_layered_never_evicts_dwelt_for_transient() {
    let mut em = ExpiryManager::new();
    let cap = super::MAX_PREVIOUSLY_EXPIRED_PEERS;
    for i in 0..cap {
        em.record_previously_live(post_644bda6_cid(i as u64), true);
    }
    assert_eq!(em.previously_live_seq.len(), cap);
    let transient = post_644bda6_cid(0xffff_0001);
    em.record_previously_live(transient, false);
    assert_eq!(em.previously_live_seq.len(), cap);
    assert_eq!(em.previously_live_lru.len(), cap);
    assert!(!em.previously_live_seq.contains_key(&transient));
    assert!(em.previously_live_seq.contains_key(&post_644bda6_cid(0)));

    // A dwelt newcomer may evict the oldest dwelt entry.
    let dwelt_new = post_644bda6_cid(0xffff_0002);
    em.record_previously_live(dwelt_new, true);
    assert!(em.previously_live_seq.contains_key(&dwelt_new));
    assert!(!em.previously_live_seq.contains_key(&post_644bda6_cid(0)));
    assert_eq!(em.previously_live_lru.len(), cap);
    assert_eq!(em.previously_live_seq.len(), cap);
}

#[test]
fn post_644bda6_active_live_lru_layered_promotes_and_protects_dwelt() {
    let cap = super::MAX_PREVIOUSLY_EXPIRED_PEERS;
    let now = std::time::Instant::now();
    let old = now
        .checked_sub(super::LIVE_DWELL_PROTECT + std::time::Duration::from_secs(1))
        .unwrap_or(now);

    // Resident dwelt nodes are never evicted by a transient newcomer.
    let mut em = ExpiryManager::new();
    for i in 0..cap {
        let sid = StableId(format!("dwelt-{i}"));
        em.note_active_live_peer(
            &sid,
            post_644bda6_cid(i as u64),
            NodePublicKey::from([i as u8; 32]),
            old,
        );
    }
    assert_eq!(em.active_live_peers.len(), cap);
    let transient_sid = StableId("transient".to_string());
    em.note_active_live_peer(
        &transient_sid,
        post_644bda6_cid(0xffff_0003),
        NodePublicKey::from([3u8; 32]),
        now,
    );
    assert_eq!(em.active_live_peers.len(), cap);
    assert_eq!(em.active_live_lru.len(), cap);
    assert!(!em.active_live_peers.contains_key(&transient_sid));
    assert!(
        em.active_live_peers
            .contains_key(&StableId("dwelt-0".to_string()))
    );

    // Popping a (false, seq, id) whose peer has since dwelt promotes it in place.
    let mut em2 = ExpiryManager::new();
    let target = StableId("promote-target".to_string());
    let target_cid = post_644bda6_cid(0xffff_0004);
    em2.note_active_live_peer(&target, target_cid, NodePublicKey::from([0x4u8; 32]), now);
    assert!(em2.active_live_lru.contains(&(false, 1, target.clone())));
    if let Some(entry) = em2.active_live_peers.get_mut(&target) {
        entry.2 = old;
    }
    for i in 1..cap {
        let sid = StableId(format!("dwelt2-{i}"));
        em2.note_active_live_peer(
            &sid,
            post_644bda6_cid(0x1000 + i as u64),
            NodePublicKey::from([i as u8; 32]),
            old,
        );
    }
    let transient2 = StableId("transient2".to_string());
    em2.note_active_live_peer(
        &transient2,
        post_644bda6_cid(0xffff_0005),
        NodePublicKey::from([5u8; 32]),
        now,
    );
    assert!(em2.active_live_peers.contains_key(&target));
    assert!(em2.active_live_lru.contains(&(true, 1, target.clone())));
    assert!(!em2.active_live_peers.contains_key(&transient2));
    assert_eq!(em2.active_live_peers.len(), cap);
}

#[test]
fn post_644bda6_renewal_keeps_dwelt_residency_and_transient_not_tier2() {
    let t_now = now();
    let mut em = ExpiryManager::new();
    em.on_control_time(t_now, t_now);

    let mut dwelt_peer = peer("renew-dwelt", 0x41, Some(t_now - TimeDelta::seconds(1)));
    let dwelt_cid = ts_keys::x25519_cofactor_id(&dwelt_peer.node_key.to_bytes()).unwrap();
    let dwelt_sid = dwelt_peer.stable_id.clone();
    assert!(
        em.flag_expired_peer_from_patch(&dwelt_peer, t_now)
            .is_some()
    );
    em.record_previously_live(dwelt_cid, true);
    assert_eq!(
        em.previously_live_seq.get(&dwelt_cid).map(|&(_, d)| d),
        Some(true)
    );
    dwelt_peer.node_key_expiry = Some(t_now + TimeDelta::seconds(60));
    let ext = em
        .flag_expired_peer(&dwelt_peer, t_now)
        .expect("dwelt pristine extension restores peer");
    assert!(ext.first_transition);
    let mono_now = std::time::Instant::now();
    let (_, active_first) = em
        .active_live_cofactors
        .get(&dwelt_cid)
        .expect("active live cofactor recorded");
    assert!(
        mono_now.saturating_duration_since(*active_first) >= super::LIVE_DWELL_PROTECT,
        "dwelt renewal must backdate active residency"
    );
    assert_eq!(
        em.live_tier_for(&dwelt_cid, mono_now),
        2,
        "dwelt renewal must remain Tier 2 immediately"
    );
    assert_eq!(
        em.active_live_peers.get(&dwelt_sid).map(|e| e.4),
        Some(true)
    );

    let mut fresh_peer = peer("renew-fresh", 0x42, Some(t_now - TimeDelta::seconds(1)));
    let fresh_cid = ts_keys::x25519_cofactor_id(&fresh_peer.node_key.to_bytes()).unwrap();
    assert!(
        em.flag_expired_peer_from_patch(&fresh_peer, t_now)
            .is_some()
    );
    fresh_peer.node_key_expiry = Some(t_now + TimeDelta::seconds(60));
    assert!(em.flag_expired_peer(&fresh_peer, t_now).is_some());
    let fresh_now = std::time::Instant::now();
    let (_, fresh_first) = em
        .active_live_cofactors
        .get(&fresh_cid)
        .expect("fresh active live cofactor recorded");
    assert!(
        fresh_now.saturating_duration_since(*fresh_first) < super::LIVE_DWELL_PROTECT,
        "non-dwelt renewal must not backdate residency"
    );
    assert_eq!(em.live_tier_for(&fresh_cid, fresh_now), 1);
}

#[test]
fn post_644bda6_broken_wire_key_latches_pristine_cofactor_and_clears_local() {
    let t_now = now();
    let mut em = ExpiryManager::new();
    em.on_control_time(t_now, t_now);

    let local_peer = peer("broken-latch", 0x43, Some(t_now - TimeDelta::seconds(1)));
    let cid = ts_keys::x25519_cofactor_id(&local_peer.node_key.to_bytes()).unwrap();
    let broken = super::canonical_broken(local_peer.node_key);
    assert!(
        em.flag_expired_peer_from_patch(&local_peer, t_now)
            .is_some()
    );
    assert!(em.local_expired_keys.contains_key(&cid));
    assert!(em.wire_expired_keys.is_empty());

    let mut wire_peer = peer("broken-latch", 0x43, Some(t_now + TimeDelta::seconds(60)));
    wire_peer.expired = true;
    wire_peer.node_key = broken;
    wire_peer.underlay_addresses.clear();
    wire_peer.derp_region = None;
    em.flag_expired_peer(&wire_peer, t_now);

    assert!(em.wire_expired_keys.contains(&cid));
    assert!(em.wire_expired_broken.contains(&broken));
    assert!(em.protected_expired_cofactors.contains_key(&cid));
    assert!(!em.local_expired_keys.contains_key(&cid));
}

/// `[post-0758be6 S1-1]`: wire-expired peers with `node_key_expiry <= control_now` or an
/// unusable/pre-epoch clock must latch the canonical broken key + cofactor id, normalize the
/// pristine memo to the broken key, and clear any local latch for the same cofactor.
#[test]
fn post_0758be6_wire_expired_pre_epoch_latches_cid_and_normalizes_memo() {
    use super::canonical_broken;

    let pre_epoch = crate::flag_expired_peers_epoch() - TimeDelta::days(1);
    let mut em = ExpiryManager::new();

    let real_key = ts_keys::NodePrivateKey::random().public_key();
    let cid = ts_keys::x25519_cofactor_id(&real_key.to_bytes()).unwrap();
    let broken = canonical_broken(real_key);
    let sid = StableId("pre-epoch-wire".to_string());

    // Pass 1: wire-expired peer carrying the canonical key (cofactor id derivable) on a
    // pre-epoch clock. The pristine memo must be normalized to the canonical broken key.
    let mut wp = peer("pre-epoch-wire", 7, Some(pre_epoch - TimeDelta::minutes(5)));
    wp.node_key = real_key;
    wp.expired = true;
    let san = em
        .flag_expired_peer(&wp, pre_epoch)
        .expect("wire-expired peer must be sanitized pre-epoch");
    assert!(san.peer.expired);
    assert_eq!(san.peer.node_key, broken);
    let memo = em
        .previously_expired
        .get(&sid)
        .expect("wire-expired peer must be memoized");
    assert!(memo.wire_expired);
    assert_eq!(memo.node_key, broken, "memo must pin canonical broken key");
    assert!(memo.underlay_addresses.is_empty());
    assert_eq!(memo.key_cofactor_id, Some(cid));
    assert!(em.wire_expired_keys.contains(&cid));
    assert!(em.wire_expired_broken.contains(&broken));

    // Pass 2: unflagged original key with a future expiry must not revive the peer.
    let mut revived = peer("pre-epoch-wire", 7, Some(pre_epoch + TimeDelta::hours(24)));
    revived.node_key = real_key;
    let resan = em
        .flag_expired_peer(&revived, pre_epoch)
        .expect("wire-expired key must stay latched pre-epoch");
    assert!(resan.peer.expired);
    assert_eq!(resan.peer.node_key, broken);
}

/// `[post-0758be6 S1-1 / RT1-2]`: an active, never-locally-expired peer that receives a broken
/// wire key must latch the cofactor id resolved from its active-live record even though the
/// broken key itself yields no cofactor id, and a later un-expiry of the original key must not
/// revive it.
#[test]
fn post_0758be6_active_peer_broken_wire_key_latches_even_without_cid() {
    use std::time::Instant;

    let t0 = now();
    let mut em = ExpiryManager::new();
    em.on_control_time(t0, t0);

    let real_key = ts_keys::NodePrivateKey::random().public_key();
    let cid = ts_keys::x25519_cofactor_id(&real_key.to_bytes()).unwrap();
    let broken = super::canonical_broken(real_key);
    let sid = StableId("active-wire".to_string());

    // Peer is active (never locally expired).
    em.note_active_live_peer(&sid, cid, broken, Instant::now());
    assert!(em.active_live_peers.contains_key(&sid));

    // Wire revokes the key in broken form; no cofactor id is derivable from the wire key.
    let mut wp = peer("active-wire", 7, Some(t0 - TimeDelta::minutes(5)));
    wp.node_key = broken;
    wp.expired = true;
    let san = em
        .flag_expired_peer(&wp, t0)
        .expect("broken wire key must be sanitized");
    assert_eq!(san.peer.node_key, broken);
    assert!(
        em.wire_expired_keys.contains(&cid),
        "cofactor id resolved from the active-live record must be latched"
    );
    assert!(em.wire_expired_broken.contains(&broken));

    // The original key arriving unflagged with a future expiry must remain expired.
    let mut revived = peer("active-wire", 7, Some(t0 + TimeDelta::hours(24)));
    revived.node_key = real_key;
    let resan = em
        .flag_expired_peer(&revived, t0)
        .expect("un-expiry of the original key must not revive the peer");
    assert!(resan.peer.expired);
    assert_eq!(resan.peer.node_key, broken);
}

/// `[post-0758be6 S1-1 / RT1-2]`: a broken wire key for a peer with no active record and no
/// cofactor id is still latched in broken form, and the pristine memo matches the original key
/// by its canonical broken form so an un-expiry cannot clear the memo.
#[test]
fn post_0758be6_broken_wire_key_no_cid_memo_matches_original_key() {
    let t0 = now();
    let mut em = ExpiryManager::new();
    em.on_control_time(t0, t0);

    let real_key = ts_keys::NodePrivateKey::random().public_key();
    let broken = super::canonical_broken(real_key);
    let sid = StableId("ghost-wire".to_string());

    let mut wp = peer("ghost-wire", 7, Some(t0 - TimeDelta::minutes(5)));
    wp.node_key = broken;
    wp.expired = true;
    let san = em
        .flag_expired_peer(&wp, t0)
        .expect("broken wire key must be sanitized");
    assert_eq!(san.peer.node_key, broken);
    assert!(em.wire_expired_broken.contains(&broken));
    let memo = em
        .previously_expired
        .get(&sid)
        .expect("wire-expired peer must be memoized");
    assert_eq!(memo.node_key, broken);
    assert_eq!(memo.key_cofactor_id, None);

    // Unflagged original key with a future expiry must not revive the peer.
    let mut revived = peer("ghost-wire", 7, Some(t0 + TimeDelta::hours(24)));
    revived.node_key = real_key;
    let resan = em
        .flag_expired_peer(&revived, t0)
        .expect("un-expiry must not clear the broken-key memo");
    assert!(resan.peer.expired);
    assert_eq!(resan.peer.node_key, broken);
}

/// `[post-0758be6 S1-1]`: when a peer already has a locally-expired pristine memo and control
/// then wire-expires the key, the memo is normalized to the canonical broken key, and the wire
/// latch replaces the local latch.
#[test]
fn post_0758be6_wire_expiry_normalizes_existing_pristine_and_clears_local_latch() {
    let t0 = now();
    let mut em = ExpiryManager::new();
    em.on_control_time(t0, t0);

    let real_key = ts_keys::NodePrivateKey::random().public_key();
    let cid = ts_keys::x25519_cofactor_id(&real_key.to_bytes()).unwrap();
    let broken = super::canonical_broken(real_key);
    let sid = StableId("loc-then-wire".to_string());

    // Locally expire the peer: local latch created, pristine memo stores the canonical key.
    let mut lp = peer("loc-then-wire", 7, Some(t0 - TimeDelta::minutes(5)));
    lp.node_key = real_key;
    let local = em
        .flag_expired_peer_from_patch(&lp, t0)
        .expect("local expiry must flag the peer");
    assert!(local.peer.expired);
    assert!(em.local_expired_keys.contains_key(&cid));

    // Control now wire-expires the same key in broken form: the memo is normalized to the
    // broken key and the local latch is cleared.
    let mut wp = peer("loc-then-wire", 7, Some(t0 - TimeDelta::minutes(5)));
    wp.node_key = broken;
    wp.expired = true;
    let san = em
        .flag_expired_peer(&wp, t0)
        .expect("wire expiry must sanitize");
    assert_eq!(san.peer.node_key, broken);
    let memo = em.previously_expired.get(&sid).expect("memo must exist");
    assert!(memo.wire_expired);
    assert_eq!(memo.node_key, broken, "memo must pin canonical broken key");
    assert_eq!(memo.key_cofactor_id, Some(cid));
    assert!(em.wire_expired_keys.contains(&cid));
    assert!(em.wire_expired_broken.contains(&broken));
    assert!(
        !em.local_expired_keys.contains_key(&cid),
        "wire latch must replace the local latch"
    );

    // A future un-expiry of the original key must not revive the peer.
    let mut revived = peer("loc-then-wire", 7, Some(t0 + TimeDelta::hours(24)));
    revived.node_key = real_key;
    let resan = em
        .flag_expired_peer(&revived, t0)
        .expect("wire-expired key must stay latched");
    assert!(resan.peer.expired);
    assert_eq!(resan.peer.node_key, broken);
}

#[test]
fn post_v093_wire_expired_broken_key_stays_latched_after_peer_removal() {
    use super::canonical_broken;

    let t0 = chrono::DateTime::parse_from_rfc3339("2026-07-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mut em = ExpiryManager::new();
    let valid_k = ts_keys::NodePrivateKey::random().public_key();
    let mut wp = peer("wire-broken", 71, Some(t0 - TimeDelta::minutes(5)));
    wp.node_key = valid_k;
    wp.expired = true;
    let first = em
        .flag_expired_peer(&wp, t0)
        .expect("wire-expired peer must be sanitized");
    let broken = canonical_broken(valid_k);
    assert_eq!(first.peer.node_key, broken);

    // Removing the peer clears its pristine memo but must not clear key tombstones.
    let mut extra = peer("wire-broken", 71, Some(t0 + TimeDelta::hours(24)));
    extra.node_key = valid_k;
    extra.expired = false;
    drop(em.flag_expired_peer(&extra, t0));
    let sid = extra.stable_id.clone();
    em.remove_peer(&sid);

    // Re-add the peer already carrying the sanitized broken key, unflagged and with a future
    // expiry. The wire branch must still recognize the broken-key tombstone and re-expire it.
    let mut resurrect = peer("wire-broken", 71, Some(t0 + TimeDelta::hours(48)));
    resurrect.node_key = broken;
    resurrect.expired = false;
    let caught = em
        .flag_expired_peer(&resurrect, t0)
        .expect("broken wire key must remain latched after remove_peer");
    assert!(caught.peer.expired);
    assert_eq!(caught.peer.node_key, broken);
}
