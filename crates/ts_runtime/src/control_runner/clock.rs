use core::time::Duration;
use std::time::Instant;

use ts_control::Node;

pub(crate) type ClockAnchor = (
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    Instant,
    Option<Duration>,
);
pub(crate) type ClockStamp = (chrono::DateTime<chrono::Utc>, Instant, Option<Duration>);

pub(crate) fn local_now_utc() -> chrono::DateTime<chrono::Utc> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| chrono::DateTime::from_timestamp(d.as_secs() as i64, d.subsec_nanos()))
        .unwrap_or_default()
}

/// Monotonic-anchored control clock used by `ControlRunner` so self-node expiry evaluation and
/// timer scheduling remain exact across both static clock skew and post-boot NTP `CLOCK_REALTIME`
/// jumps (`sysntpd` on RTC-less OpenWrt routers).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ControlClock {
    anchor: Option<ClockAnchor>,
    pre_ntp_origin: Option<ClockStamp>,
    local_mono_anchor: Option<(chrono::DateTime<chrono::Utc>, Instant, Option<Duration>)>,
    anchor_local_trusted: bool,
    min_raw_floor: Option<chrono::DateTime<chrono::Utc>>,
    min_floor_mono: Option<ClockStamp>,
}

#[cfg(test)]
impl ControlClock {
    pub(super) fn anchor_local(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.anchor.and_then(|(_, al, _, _)| al)
    }
}

pub(crate) fn elapsed_with_boottime(
    mono_now: Instant,
    mono_then: Instant,
    boot_now: Option<Duration>,
    boot_then: Option<Duration>,
) -> Duration {
    let mono_el = mono_now.saturating_duration_since(mono_then);
    match (boot_now, boot_then) {
        (Some(bn), Some(b0)) => bn.saturating_sub(b0).max(mono_el),
        _ => mono_el,
    }
}

pub(crate) fn saturating_add_elapsed(
    base: chrono::DateTime<chrono::Utc>,
    elapsed: Duration,
) -> chrono::DateTime<chrono::Utc> {
    let delta = chrono::TimeDelta::from_std(elapsed).unwrap_or(chrono::TimeDelta::MAX);
    base.checked_add_signed(delta)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC)
}

impl ControlClock {
    pub(crate) fn is_anchored(&self) -> bool {
        self.anchor.is_some()
    }

    pub(crate) fn set_min_floor(&mut self, floor: chrono::DateTime<chrono::Utc>) {
        self.set_min_floor_with_boottime(floor, Instant::now(), ts_control::monotonic_boottime());
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_min_floor_at(
        &mut self,
        floor: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
    ) {
        self.set_min_floor_with_boottime(floor, mono_now, None);
    }

    pub(crate) fn set_min_floor_with_boottime(
        &mut self,
        floor: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
        boot_now: Option<Duration>,
    ) {
        let year = chrono::Datelike::year(&floor);
        if !(1970..=9999).contains(&year) || floor < ts_control::flag_expired_peers_epoch() {
            return;
        }
        self.min_raw_floor = Some(self.min_raw_floor.map_or(floor, |prev| prev.max(floor)));
        if self
            .floored_at(mono_now, boot_now)
            .is_none_or(|wm| floor > wm)
        {
            self.min_floor_mono = Some((floor, mono_now, boot_now));
        }
    }

    fn floored_at(
        &self,
        mono_now: Instant,
        boot_now: Option<Duration>,
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        self.min_floor_mono.map(|(f, at, b0)| {
            saturating_add_elapsed(f, elapsed_with_boottime(mono_now, at, boot_now, b0))
        })
    }

    fn effective_floor(
        &self,
        mono_now: Instant,
        boot_now: Option<Duration>,
        anchored: bool,
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        let wm = self.floored_at(mono_now, boot_now);
        if !anchored {
            return match (wm, self.min_raw_floor) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        let skewed_wm = wm.map(|w| {
            w.checked_sub_signed(chrono::TimeDelta::seconds(600))
                .unwrap_or_else(ts_control::flag_expired_peers_epoch)
        });
        match (skewed_wm, self.min_raw_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    pub(crate) fn effective_local_now(
        &self,
        local_now: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
    ) -> chrono::DateTime<chrono::Utc> {
        self.effective_local_now_with_boottime(
            local_now,
            mono_now,
            ts_control::monotonic_boottime(),
        )
    }

    fn effective_local_now_with_boottime(
        &self,
        local_now: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
        boot_now: Option<Duration>,
    ) -> chrono::DateTime<chrono::Utc> {
        let Some((anchor_local, at, b0)) = self.local_mono_anchor else {
            return local_now;
        };
        local_now.max(saturating_add_elapsed(
            anchor_local,
            elapsed_with_boottime(mono_now, at, boot_now, b0),
        ))
    }

    pub(crate) fn unanchored_now_unix(
        &self,
        mono_now: Instant,
        local_now: chrono::DateTime<chrono::Utc>,
    ) -> i64 {
        let eff = self.effective_local_now(local_now, mono_now);
        let floored = match self.effective_floor(mono_now, ts_control::monotonic_boottime(), false)
        {
            Some(floor) => eff.max(floor),
            None => eff,
        };
        if floored < ts_control::flag_expired_peers_epoch() {
            i64::MAX
        } else {
            floored.timestamp()
        }
    }

    #[cfg(test)]
    pub(crate) fn observe(
        &mut self,
        control_time: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
    ) -> bool {
        self.observe_with_local_and_boottime(control_time, local_now_utc(), mono_now, None)
            .1
    }

    /// Validate and ingest a `ControlTime` sample, returning `(accepted, anchor_advanced)` so
    /// callers can persist accepted keepalive watermarks (`[M-04]`) while re-evaluating self-node
    /// expiry only when the monotonic anchor actually advances.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn observe_with_local(
        &mut self,
        control_time: chrono::DateTime<chrono::Utc>,
        local_now: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
    ) -> (bool, bool) {
        self.observe_with_local_and_boottime(control_time, local_now, mono_now, None)
    }

    pub(crate) fn observe_with_local_and_boottime(
        &mut self,
        control_time: chrono::DateTime<chrono::Utc>,
        local_now: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
        boot_now: Option<Duration>,
    ) -> (bool, bool) {
        let year = chrono::Datelike::year(&control_time);
        if !(1970..=9999).contains(&year) || control_time < ts_control::flag_expired_peers_epoch() {
            tracing::warn!(%control_time, "ignoring out-of-bounds or pre-epoch MapResponse.ControlTime");
            return (false, false);
        }
        if let Some(floor) = self.effective_floor(mono_now, boot_now, true)
            && control_time < floor
        {
            tracing::warn!(%control_time, %floor, "ignoring MapResponse.ControlTime below monotonic watermark floor");
            return (false, false);
        }
        let eff_local = self.effective_local_now_with_boottime(local_now, mono_now, boot_now);
        let epoch_plus_year = ts_control::flag_expired_peers_epoch() + chrono::TimeDelta::days(365);
        let local_trusted = eff_local >= epoch_plus_year
            && self
                .min_raw_floor
                .is_none_or(|f| eff_local + chrono::TimeDelta::days(30) >= f);
        if local_trusted {
            let trusted_upper = self.min_raw_floor.map_or(eff_local, |f| eff_local.max(f))
                + chrono::TimeDelta::days(30);
            if control_time > trusted_upper {
                tracing::warn!(%control_time, %eff_local, %trusted_upper, "ignoring far-future MapResponse.ControlTime");
                return (false, false);
            }
        } else {
            if year > 2100 {
                tracing::warn!(%control_time, "ignoring far-future pre-NTP MapResponse.ControlTime");
                return (false, false);
            }
            if let Some(f) = self.min_raw_floor
                && control_time > f + chrono::TimeDelta::days(365)
            {
                tracing::warn!(
                    %control_time,
                    floor = %f,
                    "ignoring excessive jump beyond persisted watermark floor"
                );
                return (false, false);
            }
            if let Some((orig_ct, orig_mono, orig_boot)) = self.pre_ntp_origin {
                let orig_expected = saturating_add_elapsed(
                    orig_ct,
                    elapsed_with_boottime(mono_now, orig_mono, boot_now, orig_boot),
                );
                if control_time > orig_expected + chrono::TimeDelta::hours(24) {
                    tracing::warn!(
                        %control_time,
                        %orig_expected,
                        "ignoring pre-NTP forward jump in MapResponse.ControlTime"
                    );
                    return (false, false);
                }
            }
        }
        if self.anchor.is_none()
            && local_trusted
            && control_time < eff_local - chrono::TimeDelta::days(30)
        {
            tracing::warn!(%control_time, %eff_local, "ignoring extreme backward initial MapResponse.ControlTime");
            return (false, false);
        }
        const MAX_BACKWARD_SKEW_MS: i64 = 10 * 60 * 1_000;
        let is_correction_to_local = local_trusted
            && (control_time - eff_local).abs()
                <= chrono::TimeDelta::seconds(ts_control::MIN_CLOCK_DELTA_SECS);
        let advance_anchor = match self.anchor {
            None => true,
            Some((prev_ct, prev_local_opt, prev_at, prev_boot)) => {
                let elapsed = elapsed_with_boottime(mono_now, prev_at, boot_now, prev_boot);
                let estimated = saturating_add_elapsed(prev_ct, elapsed);
                let diff_ms = control_time
                    .timestamp_millis()
                    .saturating_sub(estimated.timestamp_millis());
                if diff_ms < -MAX_BACKWARD_SKEW_MS {
                    let post_ntp_recovery = local_trusted && !self.anchor_local_trusted;
                    let max_trusted_downward_ms: i64 = 4 * 60 * 60 * 1_000;
                    let allow_downward_reset = is_correction_to_local
                        && (post_ntp_recovery
                            || prev_local_opt.is_some_and(|prev_local| {
                                let expected_local_min =
                                    saturating_add_elapsed(prev_local, elapsed)
                                        .checked_sub_signed(chrono::TimeDelta::milliseconds(
                                            MAX_BACKWARD_SKEW_MS,
                                        ))
                                        .unwrap_or_else(ts_control::flag_expired_peers_epoch);
                                prev_local >= epoch_plus_year
                                    && prev_ct
                                        > prev_local
                                            + chrono::TimeDelta::seconds(
                                                ts_control::MIN_CLOCK_DELTA_SECS,
                                            )
                                    && eff_local >= expected_local_min
                                    && -diff_ms <= max_trusted_downward_ms
                            }));
                    if !allow_downward_reset {
                        tracing::warn!(
                            %control_time,
                            %estimated,
                            "ignoring backward-regressed MapResponse.ControlTime"
                        );
                        return (false, false);
                    }
                    true
                } else {
                    diff_ms > 1_000
                }
            }
        };
        if local_trusted {
            self.pre_ntp_origin = None;
        } else if self.pre_ntp_origin.is_none() {
            self.pre_ntp_origin = Some((control_time, mono_now, boot_now));
        }
        let local_usable = eff_local >= ts_control::flag_expired_peers_epoch();
        if local_usable {
            let prev_mono_local = self.local_mono_anchor.map(|(al, at, b0)| {
                saturating_add_elapsed(al, elapsed_with_boottime(mono_now, at, boot_now, b0))
            });
            let anchor_local = if eff_local
                > control_time + chrono::TimeDelta::seconds(ts_control::MIN_CLOCK_DELTA_SECS)
            {
                control_time.max(prev_mono_local.unwrap_or(control_time))
            } else {
                eff_local
            };
            if anchor_local >= ts_control::flag_expired_peers_epoch() {
                self.local_mono_anchor = Some((anchor_local, mono_now, boot_now));
            }
        }
        if advance_anchor {
            self.anchor = Some((
                control_time,
                local_usable.then_some(eff_local),
                mono_now,
                boot_now,
            ));
            self.anchor_local_trusted = local_trusted;
        } else if is_correction_to_local
            && local_usable
            && (!self.anchor_local_trusted
                || self.anchor.is_some_and(|(_, al_opt, at, ab)| {
                    al_opt.is_none_or(|al| {
                        let el = elapsed_with_boottime(mono_now, at, boot_now, ab);
                        let est_local = saturating_add_elapsed(al, el);
                        (eff_local - est_local).abs()
                            > chrono::TimeDelta::seconds(ts_control::MIN_CLOCK_DELTA_SECS)
                    })
                }))
        {
            let next_ct = self.anchor.map_or(control_time, |(prev_ct, _, at, ab)| {
                let est = saturating_add_elapsed(
                    prev_ct,
                    elapsed_with_boottime(mono_now, at, boot_now, ab),
                );
                if self.anchor_local_trusted {
                    est.max(control_time)
                } else {
                    control_time
                }
            });
            self.anchor = Some((next_ct, Some(eff_local), mono_now, boot_now));
            self.anchor_local_trusted = local_trusted;
        }
        (true, advance_anchor)
    }

    pub(crate) fn is_anchor_local_trusted(&self) -> bool {
        self.anchor_local_trusted
    }

    pub(crate) fn now_utc(
        &self,
        mono_now: Instant,
        fallback_local: chrono::DateTime<chrono::Utc>,
    ) -> chrono::DateTime<chrono::Utc> {
        self.now_utc_with_boottime(mono_now, ts_control::monotonic_boottime(), fallback_local)
    }

    pub(crate) fn now_utc_with_boottime(
        &self,
        mono_now: Instant,
        boot_now: Option<Duration>,
        fallback_local: chrono::DateTime<chrono::Utc>,
    ) -> chrono::DateTime<chrono::Utc> {
        let eff_local = self.effective_local_now_with_boottime(fallback_local, mono_now, boot_now);
        let base = match self.anchor {
            Some((ct, al_opt, at, ab)) => {
                let elapsed = match (boot_now, ab) {
                    (Some(_), Some(_)) => elapsed_with_boottime(mono_now, at, boot_now, ab),
                    _ => {
                        let mono_el = mono_now.saturating_duration_since(at);
                        if let Some(al) = al_opt {
                            let baseline = al.max(ct);
                            if eff_local >= baseline {
                                let wall_el =
                                    (eff_local - baseline).to_std().unwrap_or(Duration::ZERO);
                                mono_el.max(wall_el)
                            } else {
                                mono_el
                            }
                        } else {
                            mono_el
                        }
                    }
                };
                saturating_add_elapsed(ct, elapsed)
            }
            None => eff_local,
        };
        match self.effective_floor(mono_now, boot_now, self.anchor.is_some()) {
            Some(floor) => base.max(floor),
            None => base,
        }
    }
}

pub(crate) fn self_expiry_delay(
    node: &Node,
    control_clock: &ControlClock,
    mono_now: Instant,
    fallback_local: chrono::DateTime<chrono::Utc>,
) -> Option<Duration> {
    if node.expired {
        return None;
    }
    let exp = node.node_key_expiry?;
    let control_now = control_clock.now_utc(mono_now, fallback_local);
    if control_now < ts_control::flag_expired_peers_epoch() || exp <= control_now {
        return None;
    }
    let slack = chrono::TimeDelta::seconds(ts_control::EXPIRY_TIMER_SLACK_SECS);
    let delta = exp
        .signed_duration_since(control_now)
        .checked_add(&slack)
        .unwrap_or(chrono::TimeDelta::MAX);
    Some(delta.to_std().unwrap_or(Duration::ZERO))
}

/// Evaluate whether `node` (our self-node) has an expired node key using monotonic-anchored
/// [`ControlClock`], wire `Node::expired`, and any `boot_expired_key` latch recorded from
/// `RegisterResponse.NodeKeyExpired` during `on_start`.
#[cfg(test)]
pub(crate) fn self_node_key_expired(
    node: &Node,
    control_clock: &ControlClock,
    mono_now: Instant,
    fallback_local: chrono::DateTime<chrono::Utc>,
    boot_expired_key: &mut Option<ts_keys::NodePublicKey>,
    expiry_cleared_by_control: bool,
) -> bool {
    let mut local_expired_self = None;
    self_node_key_expired_latched(
        node.node_key,
        node,
        control_clock,
        mono_now,
        fallback_local,
        boot_expired_key,
        &mut local_expired_self,
        expiry_cleared_by_control,
    )
}

/// Latching variant of [`self_node_key_expired`] preventing downward clock adjustments from
/// flipping a locally expired self-node back to `Running` without key rotation or expiry extension.
/// Latches are bound to the locally active `active_node_key` cofactor so a mismatched or
/// non-canonical wire `node.node_key` fails closed instead of clearing latches (`Red-Team 3 #2`).
/// The third tuple element records whether the latch was stamped under a trusted post-NTP anchor;
/// once `control_clock.anchor_local_trusted` transitions to `true`, a pre-NTP latch is cleared if
/// `node_key_expiry > control_now` (`Dual 3B #4`, `Red-Team 3 #3`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn self_node_key_expired_latched(
    active_node_key: ts_keys::NodePublicKey,
    node: &Node,
    control_clock: &ControlClock,
    mono_now: Instant,
    fallback_local: chrono::DateTime<chrono::Utc>,
    boot_expired_key: &mut Option<ts_keys::NodePublicKey>,
    local_expired_self: &mut Option<(
        ts_keys::NodePublicKey,
        Option<chrono::DateTime<chrono::Utc>>,
        bool,
    )>,
    expiry_cleared_by_control: bool,
) -> bool {
    let active_bytes = active_node_key.to_bytes();
    let wire_bytes = node.node_key.to_bytes();
    let active_cid = ts_keys::x25519_cofactor_id(&active_bytes);
    let wire_cid = ts_keys::x25519_cofactor_id(&wire_bytes);
    if boot_expired_key
        .is_some_and(|k| !ts_keys::x25519_keys_share_cofactor(&k.to_bytes(), &active_bytes))
    {
        *boot_expired_key = None;
    }
    if local_expired_self
        .is_some_and(|(k, _, _)| !ts_keys::x25519_keys_share_cofactor(&k.to_bytes(), &active_bytes))
    {
        *local_expired_self = None;
    }
    if !ts_keys::is_canonical_x25519_public(&wire_bytes)
        || active_cid.is_none()
        || wire_cid != active_cid
    {
        *local_expired_self = Some((active_node_key, node.node_key_expiry, true));
        return true;
    }
    if node.expired {
        *local_expired_self = Some((active_node_key, node.node_key_expiry, true));
        return true;
    }
    let control_now = control_clock.now_utc(mono_now, fallback_local);
    let clock_usable = control_now >= ts_control::flag_expired_peers_epoch();
    let trusted_now = control_clock.is_anchored() && control_clock.anchor_local_trusted;
    if clock_usable
        && let Some(exp) = node.node_key_expiry
        && exp <= control_now
    {
        *local_expired_self = Some((active_node_key, Some(exp), trusted_now));
        return true;
    }
    if let Some((latched_key, latched_exp, latched_trusted)) = *local_expired_self
        && ts_keys::x25519_keys_share_cofactor(&latched_key.to_bytes(), &active_bytes)
    {
        let recovered_from_untrusted = !latched_trusted
            && control_clock.anchor_local_trusted
            && clock_usable
            && node.node_key_expiry.is_some_and(|exp| exp > control_now);
        let extended = recovered_from_untrusted
            || match (node.node_key_expiry, latched_exp) {
                (Some(new_exp), Some(old_exp)) => {
                    clock_usable && new_exp > old_exp && new_exp > control_now
                }
                (Some(new_exp), None) => clock_usable && new_exp > control_now,
                (None, _) => expiry_cleared_by_control,
            };
        if extended {
            *local_expired_self = None;
        } else {
            return true;
        }
    }
    if boot_expired_key
        .is_some_and(|k| ts_keys::x25519_keys_share_cofactor(&k.to_bytes(), &active_bytes))
    {
        if (trusted_now
            && clock_usable
            && node.node_key_expiry.is_some_and(|exp| exp > control_now))
            || expiry_cleared_by_control
        {
            *boot_expired_key = None;
            return false;
        }
        return true;
    }
    false
}
