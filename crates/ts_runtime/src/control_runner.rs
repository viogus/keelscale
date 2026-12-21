use core::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use std::{collections::HashMap, sync::Arc, time::Instant};

use tokio::sync::watch;
use ts_control::{
    AsyncControlClient, Endpoint, EndpointType, Error as ControlError, LogoutError, Node,
    StateUpdate,
};
use ts_magicsock::SelfEndpointType;

use crate::{
    actor::{Actor, ActorRef, Context, Message, StreamMessage},
    derp_latency::DerpLatencyMeasurement,
    direct::EndpointAdvertisement,
};

type ClockAnchor = (
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    Instant,
    Option<Duration>,
);
type ClockStamp = (chrono::DateTime<chrono::Utc>, Instant, Option<Duration>);

/// Actor responsible for maintaining the connection to control.
///
/// This actor is responsible for proxying the map response stream onto the message bus.
pub struct ControlRunner {
    client: AsyncControlClient,
    params: Params,

    self_node: watch::Sender<Option<Node>>,
    /// Latest cert-domain list from control's netmap DNS config (Go `nm.DNS.CertDomains`), or empty
    /// until control sends a DNS config carrying one. The facade reads this for `Device::cert_domains`.
    cert_domains: watch::Sender<Vec<String>>,
    /// Latest full DNS config from control's netmap (Go `netmap.NetworkMap.DNS`), or `None` until
    /// control sends one. The facade reads this for `Device::dns_config` (the daemon's
    /// `tnet dns status`). A superset of [`cert_domains`](Self::cert_domains), which is kept as its
    /// own cell for the narrower TLS-cert use.
    dns_config: watch::Sender<Option<ts_control::DnsConfig>>,
    /// Latest interactive-login / consent URL control asked this node to open
    /// (`MapResponse.PopBrowserURL`), or `None` until control sends one. The facade reads this for
    /// `Device::pop_browser_url` (a daemon driving a non-authkey login surfaces it to the user), and
    /// [`Runtime::watch_ipn_bus`](crate::Runtime::watch_ipn_bus) subscribes to it for the bus's
    /// `browse_to_url` running-node events.
    ///
    /// **Sticky, not per-update** (Go `controlclient` `sess.lastPopBrowserURL`): control sends
    /// `MapResponse.PopBrowserURL` empty on nearly every netmap tick, so this cell is updated ONLY on
    /// a non-empty URL that differs from its current value (`sticky_update_pop_browser_url`, via
    /// `send_if_modified` — the cell's own value is the "last URL seen", so no separate mirror is
    /// needed). It is never reset to `None` by an empty update — matching Go's `direct.go` guard
    /// `u != "" && u != sess.lastPopBrowserURL`. Updating on every tick would thrash the cell to
    /// `None` and coalesce the URL away for a `watch` subscriber.
    pop_browser_url: watch::Sender<Option<url::Url>>,
    /// Latest network-conditions report (preferred DERP region + per-region latencies), updated each
    /// time the DERP-latency measurer reports in. The facade reads this for `Device::netcheck` (the
    /// daemon's `tnet netcheck`). Empty until the first measurement.
    netcheck: watch::Sender<crate::status::NetcheckReport>,
    /// The DERP home region currently selected, with the latency measured for it at selection time.
    /// `None` until the first home region is chosen. Used to apply selection **hysteresis** (Go
    /// `netcheck.addReportHistoryAndSetPreferredDERP`): the home region is only switched when a new
    /// region is *meaningfully* lower-latency than the current one, so jitter between near-equal
    /// regions does not flap the home relay (which would cause repeated reconnects + brief loss).
    home_region: Option<(ts_derp::RegionId, core::time::Duration)>,
    /// Consecutive measurement streak for a same-tier/tier-upgrade home challenger, used for
    /// 2-sample anti-flapping failback hysteresis when `home_region` is still reachable.
    challenger_streak: Option<(ts_derp::RegionId, u8)>,
    /// Highest `DerpLatencyMeasurer` sweep sequence already applied, deduplicating
    /// `Runtime::netcheck_now` (`ApplyDerpMeasurement` + async bus `DerpLatencyMeasurement`)
    /// while rejecting out-of-order stale sweeps.
    last_applied_seq: u64,
    /// Rolling history of per-cycle DERP-latency reports within the last [`DERP_HISTORY_MAX_AGE`]
    /// (Go `netcheck` `maxAge`), each stamped with its arrival `Instant`. This is Go's one
    /// `netcheck.Client.prev` history and, like it, has two readers:
    ///
    /// 1. the `bestRecent` smoothing (Go `addReportHistoryAndSetPreferredDERP`) — the new home
    ///    candidate is chosen by each region's **minimum** latency over this window, not its raw
    ///    current sample, so a best region whose latency oscillates across the switch boundary does
    ///    not flap the home relay; and
    /// 2. [`ControlRunner::recent_region_latency`] (Go `RecentRegionLatency`) — the per-region
    ///    latencies the exit-node suggestion ranks candidates on, which need the union of several
    ///    *partial* measurements to cover every region at all.
    ///
    /// Aged entries are evicted on each measurement; the buffer is therefore bounded by the netcheck
    /// cadence × the window.
    derp_report_history: Vec<(Instant, Arc<Vec<ts_netcheck::RegionResult>>)>,
    /// Consecutive automatic-reauth attempts that have NOT yet recovered the node to a good (non-
    /// expired) self-node. The circuit breaker for [`expiry_action`]'s `Reauthenticate` path: a
    /// one-shot / already-consumed auth key cannot re-register, so without a bound an expired node
    /// would sit in [`DeviceState::Reauthenticating`] indefinitely (the rotated re-register keeps
    /// failing or control keeps returning a still-expired self-node).
    ///
    /// Incremented once per expired self-node seen while *already* `Reauthenticating` (each such
    /// arrival is evidence the prior reauth did not recover); reset to `0` whenever a good
    /// (non-expired) self-node arrives (the node recovered) — see the [`StreamMessage::Next`] handler.
    /// At [`MAX_REAUTH_ATTEMPTS`] the runner stops re-arming reauth and flips the cell to the terminal
    /// [`DeviceState::Expired`], giving the cell a stable terminal state (a genuinely good self-node
    /// can still recover it later). The one-shot `Command::Reauth` is fired ONLY on the transition
    /// INTO `Reauthenticating`, never re-fired while already reauthenticating, so the node key is
    /// rotated at most once per episode (a second rotation would lose the original `OldNodeKey`
    /// anchor control needs to link the rotation).
    reauth_attempts: u32,
    /// Whether this runner was started with an `auth_key` handed to `AsyncControlClient` for
    /// mid-session `Command::Reauth` rotations (stored as a boolean so the plaintext secret is not
    /// retained inside `ControlRunner`).
    has_reauth_key: bool,
    /// Permanently latched to `true` for the lifetime of this `ControlRunner` once
    /// `AsyncControlClient` reports a permanent auth-key rejection during `Reauth` (and wipes its
    /// stored `auth_key`).
    reauth_exhausted: bool,
    /// Deadline before which automatic `Reauth` is suppressed following a local disk-persistence
    /// failure (`ENOSPC` / `EROFS`).
    reauth_cooldown_until: Option<Instant>,
    /// Control's authoritative UTC time anchored to monotonic `Instant`, updated from
    /// `StateUpdate::control_time` so self-node expiry and timer delays are immune to both static
    /// clock skew and post-boot NTP `CLOCK_REALTIME` jumps (`sysntpd` on RTC-less OpenWrt routers).
    control_clock: ControlClock,
    boot_persisted_control_time: Option<ClockStamp>,
    last_persisted_control_time: Option<chrono::DateTime<chrono::Utc>>,
    last_persisted_mono: Option<ClockStamp>,
    /// Coalescing channel feeding the single background `max_control_time` writer task (`[M-04]`).
    control_time_tx: watch::Sender<Option<chrono::DateTime<chrono::Utc>>>,
    /// Public key reported expired by `RegisterResponse.NodeKeyExpired` during `on_start`, kept
    /// latched so an opening `MapResponse` with a pre-NTP clock or omitted `KeyExpiry` cannot
    /// clobber startup `DeviceState::Expired` back to `Running`.
    boot_expired_key: Option<ts_keys::NodePublicKey>,
    /// Timer armed for `self_node`'s next future `node_key_expiry` (+ `EXPIRY_TIMER_SLACK_SECS`) so
    /// natural wall-clock expiry on an idle `/machine/map` stream triggers `evaluate_self_node_expiry`
    /// even when control only sends `KeepAlive` frames.
    self_expiry_timer: AbortOnDrop,
    /// Delayed self-wakeup timer scheduled when a transient persistence abort enters cooldown;
    /// aborted automatically when replaced, on recovery, or when `ControlRunner` drops.
    reauth_cooldown_timer: AbortOnDrop,
    /// Background task that watches `auth_url_rx` and `reauth_aborted_rx` from `AsyncControlClient`
    /// and forwards [`ReauthBridgeSignal`] messages to this actor so `ControlRunner` is the sole
    /// post-startup writer of [`Self::params`]'s `state_tx`. Aborted on [`Drop`].
    reauth_bridge: tokio::task::JoinHandle<()>,
    /// Control-pushed `Health` lists (capver 24) and incremental `DisplayMessages` patches
    /// (capver 117), surfaced to [`Runtime::status`](crate::Runtime::status).
    control_health: ts_control::ControlHealthTracker,
    /// Last [`EndpointAdvertisement`] sent to control, deduplicating the startup seed snapshot
    /// against an in-flight initial bus tick from `DirectManager`.
    last_endpoint_adv: Option<EndpointAdvertisement>,
}

/// The number of consecutive failed automatic-reauth attempts after which the runner gives up
/// re-arming reauth and flips the device to the terminal [`DeviceState::Expired`] (the circuit
/// breaker from the design's deferred-question Q1). A one-shot auth key was consumed by the first
/// registration, so an auto re-register with it cannot succeed; this bounds that case to today's
/// terminal behavior instead of an indefinite `Reauthenticating` spell. The first arrival fires the
/// reauth; each subsequent expired self-node while still reauthenticating counts toward this cap.
const MAX_REAUTH_ATTEMPTS: u32 = 3;

/// Cooldown before retrying automatic `Reauth` after a local disk-write failure (`ENOSPC` / `EROFS`).
const REAUTH_PERSIST_ERROR_COOLDOWN_MS: u64 = 60_000;

impl Drop for ControlRunner {
    fn drop(&mut self) {
        // Stop the re-auth bridge so it does not outlive the actor (mirrors `DataplaneActor`).
        self.reauth_bridge.abort();
    }
}

/// Control runner args.
pub struct Params {
    /// Control config.
    pub(crate) config: ts_control::Config,

    /// Auth key (if needed), taken and zeroized by `ControlRunner::on_start`.
    pub(crate) auth_key: Option<zeroize::Zeroizing<String>>,

    /// Initial `NodeState` (including any crash-recovery `old_node_private_key`), taken and
    /// zeroized by `ControlRunner::on_start` so `Env.keys` never retains backup private keys.
    pub(crate) initial_keys: Option<ts_keys::NodeState>,

    /// The [`crate::Env`] for this actor.
    pub(crate) env: crate::Env,

    /// Sender for the device connection-state cell. Created in [`Runtime::spawn`](crate::Runtime)
    /// so it outlives the actor's `on_start` (which may publish [`DeviceState::Failed`] and then
    /// return `Err`, before `Self` exists). The runtime keeps the matching `Receiver` for
    /// [`watch_state`](crate::Runtime::watch_state) / [`wait_until_running`](crate::Runtime::wait_until_running).
    pub(crate) state_tx: watch::Sender<crate::DeviceState>,

    /// Sender for the selected DERP home region (the **smoothed** `bestRecent` + hysteresis choice,
    /// Go `report.PreferredDERP`). Created in [`Runtime::spawn`](crate::Runtime); the runner is the
    /// sole writer and [`Multiderp`](crate::multiderp) holds the `Receiver`, so the local DERP relay
    /// follows the SAME home the runner advertises to control — not the raw per-cycle latency
    /// minimum (which would flap on jitter and disagree with the advertised home). `None` until the
    /// first home is chosen.
    pub(crate) home_region: watch::Sender<Option<ts_derp::RegionId>>,

    /// Sinks notified when `AsyncControlClient` rotates or confirms `NodeState` (`persist` +
    /// `active_node_key`).
    pub(crate) key_sinks: ts_control::KeyRotationSinks,
}

#[doc(hidden)]
#[derive(Debug, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StartupKeyPrep {
    already_authorized_by_probe: bool,
    rotated_for_boot_expiry: bool,
    boot_key_expired: bool,
}

async fn probe_once_with_rate_limit<F, Fut>(
    probe_keys: &ts_keys::NodeState,
    include_tags: bool,
    log_ctx: &'static str,
    probe_fn: &mut F,
) -> Result<ts_control::AuthProbe, ControlError>
where
    F: FnMut(ts_keys::NodeState, bool) -> Fut,
    Fut: core::future::Future<Output = Result<ts_control::AuthProbe, ControlError>>,
{
    loop {
        match probe_fn(probe_keys.clone(), include_tags).await {
            Err(ControlError::RateLimited(retry_after)) => {
                tracing::warn!(
                    ?retry_after,
                    context = log_ctx,
                    "control rate-limited startup node-key probe; waiting before retry"
                );
                tokio::time::sleep(retry_after).await;
            }
            other => return other,
        }
    }
}

/// Probes `probe_keys` (`old_node_key = None, auth = None`) with the full configuration
/// (`include_tags = true`) first. If control challenges or rejects that probe (via an `AuthURL`
/// `AuthProbe { authorized: false, node_key_expired: false, .. }`, `ControlError::Registration`,
/// or `ControlError::MachineNotAuthorized`) while BOTH an unconfirmed rotation anchor
/// (`had_old_anchor`) and requested ACL tags (`has_requested_tags`) are present, runs a tagless
/// disambiguation probe (`include_tags = false`) so Window B (`K_1` already committed on control,
/// challenged/rejected only because new `RequestTags` require `auth_key`) is distinguished from
/// Window A (`K_1` unknown on control).
///
/// Returns `(result, used_tagless_fallback)`. When `used_tagless_fallback` is `true`, callers MUST
/// NOT mark `already_authorized_by_probe = true` or discard `check_auth_key`, because the full
/// tagged configuration still requires `check_auth_with_expiry` to present `check_auth_key`.
async fn probe_startup_key_with_tag_fallback<F, Fut>(
    has_requested_tags: bool,
    had_old_anchor: bool,
    log_ctx: &'static str,
    probe_keys: &ts_keys::NodeState,
    probe_fn: &mut F,
) -> (Result<ts_control::AuthProbe, ControlError>, bool)
where
    F: FnMut(ts_keys::NodeState, bool) -> Fut,
    Fut: core::future::Future<Output = Result<ts_control::AuthProbe, ControlError>>,
{
    let first = probe_once_with_rate_limit(probe_keys, true, log_ctx, probe_fn).await;
    if had_old_anchor
        && has_requested_tags
        && matches!(
            first,
            Ok(ts_control::AuthProbe {
                authorized: false,
                node_key_expired: false,
                ..
            }) | Err(ControlError::Registration(_) | ControlError::MachineNotAuthorized(_))
        )
    {
        let fallback = probe_once_with_rate_limit(probe_keys, false, log_ctx, probe_fn).await;
        return (fallback, true);
    }
    (first, false)
}

#[allow(clippy::too_many_arguments)]
async fn prepare_startup_keys<F, Fut>(
    force_reauth: bool,
    reauth_on_expiry: bool,
    has_requested_tags: bool,
    init_keys: &mut ts_keys::NodeState,
    check_auth_key: &mut Option<zeroize::Zeroizing<String>>,
    key_sinks: &ts_control::KeyRotationSinks,
    mut probe_fn: F,
) -> Result<StartupKeyPrep, ControlError>
where
    F: FnMut(ts_keys::NodeState, bool) -> Fut,
    Fut: core::future::Future<Output = Result<ts_control::AuthProbe, ControlError>>,
{
    let mut prep = StartupKeyPrep {
        already_authorized_by_probe: false,
        rotated_for_boot_expiry: false,
        boot_key_expired: false,
    };

    if force_reauth {
        if check_auth_key.is_none() {
            tracing::error!("refusing force_reauth without an auth key");
            return Err(ControlError::Registration(
                "force_reauth requires an auth key".to_owned(),
            ));
        }

        // Always probe the candidate key (`old_node_key = None, auth = None`, with tagless
        // fallback if new `RequestTags` challenge/reject an already-committed key) BEFORE mutating
        // `init_keys` or writing to disk:
        // 1. If control is unreachable, fails transiently without staging an unconfirmed
        //    `old_node_key` on disk.
        // 2. If `probe_keys` is registered on control (clean `K_0`, interrupted `NeedsMachineAuth`,
        //    or Window-B `K_1`), anchors `OldNodeKey` on that confirmed key and rotates `-> K_next`.
        // 3. If `probe_keys` is unknown on control:
        //    - Window A (`old_node_private_key.is_some()` / legacy `old_node_key.is_some()`):
        //      preserves `K_0` anchor and rotates to fresh `K_2`.
        //    - Unregistered / deleted clean key (`old_node_key.is_none() &&
        //      old_node_private_key.is_none()`): mints fresh `K_1` with `old_node_key = None` so
        //      `--force-reauth` still rotates the local node key without sending a bogus
        //      `OldNodeKey = Some(unknown_K_0)` or stranding a stale anchor on disk.
        let mut probe_keys = init_keys.clone();
        probe_keys.clear_old_node_key();
        let (probe_res, _used_tagless) = probe_startup_key_with_tag_fallback(
            has_requested_tags,
            true,
            "force_reauth",
            &probe_keys,
            &mut probe_fn,
        )
        .await;
        match probe_res {
            Ok(probe) if probe.authorized || probe.node_key_expired => {
                init_keys.clear_old_node_key();
                prep.rotated_for_boot_expiry = true;
                init_keys.rotate_node_key();
                if !key_sinks.notify_rotated(init_keys).await {
                    let rolled = init_keys.rollback_node_key();
                    key_sinks.notify_confirmed(init_keys, rolled);
                    tracing::error!(
                        "durable persistence failed before forced node-key rotation; \
                         aborting bring-up transiently"
                    );
                    return Err(ControlError::NetworkError(
                        ts_control::Operation::Registration,
                    ));
                }
                return Ok(prep);
            }
            Err(ControlError::NeedsMachineAuth) => {
                init_keys.clear_old_node_key();
                prep.rotated_for_boot_expiry = true;
                init_keys.rotate_node_key();
                if !key_sinks.notify_rotated(init_keys).await {
                    let rolled = init_keys.rollback_node_key();
                    key_sinks.notify_confirmed(init_keys, rolled);
                    tracing::error!(
                        "durable persistence failed before forced node-key rotation from \
                         NeedsMachineAuth; aborting bring-up transiently"
                    );
                    return Err(ControlError::NetworkError(
                        ts_control::Operation::Registration,
                    ));
                }
                return Ok(prep);
            }
            Ok(_) | Err(ControlError::MachineNotAuthorized(_) | ControlError::Registration(_)) => {
                prep.rotated_for_boot_expiry = true;
                if init_keys.old_node_private_key.is_some() {
                    let _ = init_keys.rollback_node_key();
                    init_keys.rotate_node_key();
                    if !key_sinks.notify_rotated(init_keys).await {
                        let rolled = init_keys.rollback_node_key();
                        key_sinks.notify_confirmed(init_keys, rolled);
                        tracing::error!(
                            "durable persistence failed before post-Window-A forced node-key \
                             rotation; aborting bring-up transiently"
                        );
                        return Err(ControlError::NetworkError(
                            ts_control::Operation::Registration,
                        ));
                    }
                } else if init_keys.old_node_key.is_some() {
                    let pre_rotate = init_keys.clone();
                    init_keys.rotate_node_key();
                    if !key_sinks.notify_rotated(init_keys).await {
                        *init_keys = pre_rotate;
                        key_sinks.restore_unconfirmed(init_keys);
                        tracing::error!(
                            "durable persistence failed before legacy-anchor forced node-key \
                             rotation; aborting bring-up transiently"
                        );
                        return Err(ControlError::NetworkError(
                            ts_control::Operation::Registration,
                        ));
                    }
                } else {
                    let pre_rotate = init_keys.clone();
                    init_keys.node_keys = ts_keys::NodeKeyPair::new();
                    if !key_sinks.notify_rotated(init_keys).await {
                        *init_keys = pre_rotate;
                        key_sinks.restore_unconfirmed(init_keys);
                        tracing::error!(
                            "durable persistence failed before unanchored forced node-key \
                             rotation; aborting bring-up transiently"
                        );
                        return Err(ControlError::NetworkError(
                            ts_control::Operation::Registration,
                        ));
                    }
                }
                return Ok(prep);
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "startup force_reauth probe failed transiently; preserving key state"
                );
                return Err(e);
            }
        }
    }

    // Pre-registration probe (`old_node_key = None, auth_key = None`):
    // 1. Whenever `old_node_key.is_some()` or `old_node_private_key.is_some()`, disambiguates
    //    Window B (`K_new` already committed on control before an interruption, including legacy
    //    `old_node_key` states without `old_node_private_key`) from Window A (`K_new` unknown).
    //    If `RequestTags` causes control to reject the full-config probe, a tagless fallback probe
    //    confirms Window-B `K_new` while keeping `already_authorized_by_probe = false` and
    //    `check_auth_key` intact so `check_auth_with_expiry` can authorize the new tags.
    // 2. Whenever `check_auth_key.is_some()`, checks whether `(init_keys, config.tags)` was
    //    already registered in an earlier interrupted attempt (so a consumed one-shot
    //    `KEEL_AUTHKEY` is not re-submitted) or is already registered-and-expired (even on servers
    //    that return `NodeKeyExpired: true` alongside `AuthURL`, so we rotate `K_1 -> K_2` and
    //    durably persist *before* spending a one-shot auth key).
    let had_old_anchor =
        init_keys.old_node_key.is_some() || init_keys.old_node_private_key.is_some();
    if had_old_anchor || check_auth_key.is_some() {
        let mut probe_keys = init_keys.clone();
        probe_keys.clear_old_node_key();
        let (probe_res, used_tagless_fallback) = probe_startup_key_with_tag_fallback(
            has_requested_tags,
            had_old_anchor,
            "startup",
            &probe_keys,
            &mut probe_fn,
        )
        .await;
        match probe_res {
            Ok(probe) if probe.authorized || probe.node_key_expired => {
                init_keys.clear_old_node_key();
                key_sinks.notify_confirmed(init_keys, had_old_anchor);
                if probe.node_key_expired && check_auth_key.is_some() && reauth_on_expiry {
                    prep.rotated_for_boot_expiry = true;
                    init_keys.rotate_node_key();
                    if !key_sinks.notify_rotated(init_keys).await {
                        let rolled = init_keys.rollback_node_key();
                        key_sinks.notify_confirmed(init_keys, rolled);
                        tracing::error!(
                            "durable persistence failed before expired node-key rotation; \
                             aborting bring-up transiently"
                        );
                        return Err(ControlError::NetworkError(
                            ts_control::Operation::Registration,
                        ));
                    }
                } else {
                    if probe.node_key_expired && !reauth_on_expiry {
                        // `reauth_on_expiry` is disabled: drop `check_auth_key` so
                        // `check_auth_with_expiry` below never submits a potentially one-shot
                        // pre-auth key for the unrotated expired key.
                        *check_auth_key = None;
                    }
                    if !used_tagless_fallback && probe.auth_url.is_none() {
                        prep.boot_key_expired = probe.node_key_expired;
                        prep.already_authorized_by_probe = true;
                    }
                }
            }
            Ok(_unregistered_with_auth_url) => {
                if init_keys.old_node_private_key.is_some()
                    && check_auth_key.is_none()
                    && init_keys.rollback_node_key()
                {
                    key_sinks.notify_confirmed(init_keys, true);
                    tracing::info!(
                        "rolled back unconfirmed pre-crash node-key rotation to prior node key"
                    );
                }
            }
            Err(ControlError::NeedsMachineAuth) => {
                init_keys.clear_old_node_key();
                key_sinks.notify_confirmed(init_keys, had_old_anchor);
                if !used_tagless_fallback {
                    // `(init_keys, config.tags)` is already registered on control and awaiting
                    // admin approval; drop `check_auth_key` so the `NeedsMachineAuth` poll loop
                    // never re-sends an already-consumed one-shot key.
                    *check_auth_key = None;
                }
            }
            Err(ControlError::MachineNotAuthorized(_) | ControlError::Registration(_)) => {
                if init_keys.old_node_private_key.is_some()
                    && check_auth_key.is_none()
                    && init_keys.rollback_node_key()
                {
                    key_sinks.notify_confirmed(init_keys, true);
                    tracing::info!(
                        "rolled back unconfirmed pre-crash node-key rotation to prior node key"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "startup node-key probe failed transiently; preserving key state"
                );
                return Err(e);
            }
        }
    }

    Ok(prep)
}

impl Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(mut params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let initial_ct_floor = replay_cached_netmap(&params).await;

        let mut init_keys = params
            .initial_keys
            .take()
            .unwrap_or_else(|| (*params.env.keys).clone());
        let pre_boot_keys = init_keys.clone();
        let reauth_auth_key = params.auth_key.take();
        let has_reauth_key = reauth_auth_key.is_some();
        let mut check_auth_key = reauth_auth_key.clone();
        // Probe with the full `params.config` (including `RequestTags`) first; only fall back to
        // a tagless disambiguation config when an unconfirmed rotation anchor (`old_node_key`)
        // hits an `AuthURL` challenge (`AuthProbe { authorized: false, node_key_expired: false }`)
        // or `Registration` / `MachineNotAuthorized` error so Window-B `K_1` is confirmed without
        // falsely skipping `check_auth_with_expiry` for unproven new tags.
        let mut cfg_without_tags = params.config.clone();
        cfg_without_tags.tags.clear();
        let StartupKeyPrep {
            already_authorized_by_probe,
            mut rotated_for_boot_expiry,
            mut boot_key_expired,
        } =
            match prepare_startup_keys(
                params.config.force_reauth,
                params.config.reauth_on_expiry,
                !params.config.tags.is_empty(),
                &mut init_keys,
                &mut check_auth_key,
                &params.key_sinks,
                |probe_keys, include_tags| {
                    let cfg = if include_tags {
                        params.config.clone()
                    } else {
                        cfg_without_tags.clone()
                    };
                    async move {
                        AsyncControlClient::check_auth_probe(&cfg, &probe_keys, None, None).await
                    }
                },
            )
            .await
            {
                Ok(prep) => prep,
                Err(ce) => {
                    let reason = crate::RegistrationError::from(&ce);
                    params
                        .state_tx
                        .send_replace(crate::DeviceState::Failed(reason));
                    return Err(ce.into());
                }
            };

        // The interactive AuthURL, captured on the first unauthorized reply and reused as the
        // `followup` on every subsequent poll so control long-polls ONE stable URL (rather than
        // minting a fresh, racing URL each retry) until the user visits it.
        let mut login_url: Option<url::Url> = None;
        let mut interactive_login_started = false;
        if !already_authorized_by_probe {
            loop {
                match AsyncControlClient::check_auth_with_expiry(
                    &params.config,
                    &init_keys,
                    check_auth_key.as_deref().map(String::as_str),
                    login_url.as_ref(),
                )
                .await
                {
                    Ok(expired) => {
                        if expired
                            && check_auth_key.is_some()
                            && params.config.reauth_on_expiry
                            && !rotated_for_boot_expiry
                        {
                            rotated_for_boot_expiry = true;
                            // `check_auth_with_expiry` just confirmed `init_keys.node_keys` is
                            // registered on control (and expired); clear any prior `old_node_key`
                            // anchor first so `rotate_node_key` captures this confirmed key into
                            // both `old_node_key` and `old_node_private_key`.
                            init_keys.clear_old_node_key();
                            init_keys.rotate_node_key();
                            if !params.key_sinks.notify_rotated(&init_keys).await {
                                let rolled = init_keys.rollback_node_key();
                                params.key_sinks.notify_confirmed(&init_keys, rolled);
                                tracing::error!(
                                    "durable persistence failed before expired node-key rotation; \
                                     aborting bring-up transiently"
                                );
                                params.state_tx.send_replace(crate::DeviceState::Failed(
                                    crate::RegistrationError::NetworkUnreachable,
                                ));
                                return Err(ControlError::NetworkError(
                                    ts_control::Operation::Registration,
                                )
                                .into());
                            }
                            tracing::info!(
                                "existing node key reported expired during auth-key login; \
                                 rotating node key to complete re-authentication"
                            );
                            continue;
                        }
                        let had_old = init_keys.old_node_key.is_some()
                            || init_keys.old_node_private_key.is_some();
                        init_keys.clear_old_node_key();
                        params.key_sinks.notify_confirmed(&init_keys, had_old);
                        boot_key_expired = expired;
                        break;
                    }
                    Err(
                        e @ (ControlError::MachineNotAuthorized(_) | ControlError::Registration(_)),
                    ) if init_keys.old_node_private_key.is_some()
                        || (check_auth_key.is_some()
                            && (params.config.force_reauth
                                || init_keys.old_node_key.is_some())) =>
                    {
                        if init_keys.rollback_node_key() {
                            params.key_sinks.notify_confirmed(&init_keys, true);
                        } else {
                            init_keys = pre_boot_keys;
                            params.key_sinks.restore_unconfirmed(&init_keys);
                        }
                        // Never expose a `MachineNotAuthorized(url_for_K_new)` URL after rolling
                        // back and zeroizing `K_new`: report a permanent `AuthRejected` instead.
                        let reason = match &e {
                            ControlError::Registration(msg) => {
                                crate::RegistrationError::AuthRejected(msg.clone())
                            }
                            _ => crate::RegistrationError::AuthRejected(
                                "supplied auth key did not authorize node-key rotation".to_owned(),
                            ),
                        };
                        tracing::error!(
                            error = %e,
                            "supplied auth key rejected during node-key rotation; rolled back to \
                             prior node key and stopping runner"
                        );
                        params
                            .state_tx
                            .send_replace(crate::DeviceState::Failed(reason));
                        return Err(e.into());
                    }
                    Err(ControlError::MachineNotAuthorized(u)) => {
                        interactive_login_started = true;
                        let url = login_url.get_or_insert(u).clone();
                        tracing::info!(
                            auth_url = %url,
                            "please authorize this machine or pass an auth key"
                        );
                        let next = crate::DeviceState::NeedsLogin(url);
                        params.state_tx.send_if_modified(|current| {
                            if *current == next {
                                false
                            } else {
                                *current = next.clone();
                                true
                            }
                        });
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    Err(ControlError::NeedsMachineAuth) => {
                        let had_old = init_keys.old_node_key.is_some()
                            || init_keys.old_node_private_key.is_some();
                        init_keys.clear_old_node_key();
                        params.key_sinks.notify_confirmed(&init_keys, had_old);
                        // Control has accepted `init_keys` (consuming `check_auth_key` if one was
                        // supplied) and is holding the node pending admin approval; clear
                        // `check_auth_key` so subsequent 5s polls probe `(K_new, Auth = None)` and
                        // never re-submit an already-consumed one-shot key.
                        check_auth_key = None;
                        tracing::info!(
                            "machine awaiting admin approval to join the tailnet; polling until \
                             approved"
                        );
                        params
                            .state_tx
                            .send_replace(crate::DeviceState::NeedsMachineAuth);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    Err(ControlError::RateLimited(retry_after)) => {
                        tracing::warn!(
                            ?retry_after,
                            "control rate-limited registration; waiting before retry"
                        );
                        tokio::time::sleep(retry_after).await;
                    }
                    Err(e) => {
                        if login_url.is_some()
                            && matches!(
                                e,
                                ControlError::Internal(
                                    ts_control::InternalErrorKind::Http,
                                    ts_control::Operation::Registration,
                                )
                            )
                        {
                            tracing::info!(
                                "followup auth path gone (approved or expired); re-registering"
                            );
                            login_url = None;
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                        if interactive_login_started
                            && matches!(
                                e,
                                ControlError::NetworkError(_)
                                    | ControlError::Internal(
                                        ts_control::InternalErrorKind::Http,
                                        ts_control::Operation::ConnectToControlServer,
                                    )
                                    | ControlError::Internal(
                                        ts_control::InternalErrorKind::Io
                                            | ts_control::InternalErrorKind::NoiseHandshake
                                            | ts_control::InternalErrorKind::Challenge
                                            | ts_control::InternalErrorKind::SerDe
                                            | ts_control::InternalErrorKind::MessageFormat
                                            | ts_control::InternalErrorKind::Utf8,
                                        _,
                                    )
                            )
                        {
                            tracing::warn!(
                                error = %e,
                                "transient error while polling interactive login; retrying"
                            );
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                        let reason = crate::RegistrationError::from(&e);
                        tracing::error!(error = %e, "registration failed; control runner stopping");
                        params
                            .state_tx
                            .send_replace(crate::DeviceState::Failed(reason));
                        return Err(e.into());
                    }
                }
            }
        }
        // check_auth succeeded, but the node is not "up" until the netmap stream is actually
        // attached below. Publish `Running` only AFTER `attach_stream` so `wait_until_running` never
        // resolves `Ok` for a device whose stream connect failed (which would leave a stopped actor
        // behind). If the connect/subscribe steps fail, publish a transient `Failed` first so the
        // waiter sees an actionable reason instead of the opaque post-mortem `Internal(Actor)`.
        // The control client's live map-poll loop publishes a mid-session re-auth URL here (set when
        // a re-register returns `MachineNotAuthorized` because the node key expired/was revoked). The
        // runtime owns the receiver; `connect` takes the sender. Created before `connect` so the
        // sender is in place for the very first poll, and so the receiver outlives `bring_up`.
        drop(check_auth_key);

        let (auth_url_tx, auth_url_rx) = watch::channel::<Option<url::Url>>(None);
        let (reauth_aborted_tx, mut reauth_aborted_rx) = watch::channel((0u64, false));
        let mut client_key_sinks = params.key_sinks.clone();
        client_key_sinks.reauth_aborted = Some(reauth_aborted_tx);

        // `connect_with_sinks_and_reauth` issues its own `machine/register` POST to attach the
        // session, omitting `initial_auth_key` because `check_auth` above already authorized
        // `init_keys.node_keys.public` (and cleared any `old_node_key` anchor), while retaining
        // `reauth_auth_key` for any future mid-session `Command::Reauth` rotation.
        let (client, initial_endpoint_adv) = loop {
            let bring_up = async {
                let (mut client, stream) = AsyncControlClient::connect_with_sinks_and_reauth(
                    &params.config,
                    &init_keys,
                    None,
                    reauth_auth_key.as_deref().map(String::as_str),
                    auth_url_tx.clone(),
                    Some(client_key_sinks.clone()),
                )
                .await?;

                params.env.subscribe::<DerpLatencyMeasurement>(&slf).await?;
                params.env.subscribe::<EndpointAdvertisement>(&slf).await?;
                let mut seeded_adv = params
                    .env
                    .latest_endpoints
                    .lock()
                    .ok()
                    .and_then(|slot| slot.clone());
                if let Some(ref adv) = seeded_adv {
                    let endpoints = wire_endpoints(&adv.endpoints);
                    if !endpoints.is_empty() {
                        tracing::debug!(
                            n_endpoints = endpoints.len(),
                            "advertising endpoints to control"
                        );
                        client
                            .set_endpoints(endpoints, adv.stun, adv.port_map)
                            .await;
                    } else {
                        seeded_adv = None;
                    }
                }
                slf.attach_stream(stream, (), ());
                Ok::<_, ControlRunnerError>((client, seeded_adv))
            };

            match bring_up.await {
                Ok(pair) => break pair,
                Err(ControlRunnerError::Control(ControlError::RateLimited(retry_after))) => {
                    tracing::warn!(
                        ?retry_after,
                        "control rate-limited the session bring-up; waiting before retry"
                    );
                    tokio::time::sleep(retry_after).await;
                }
                Err(ControlRunnerError::Control(ControlError::NeedsMachineAuth)) => {
                    tracing::info!(
                        "machine awaiting admin approval during session bring-up; polling until \
                         approved"
                    );
                    params
                        .state_tx
                        .send_replace(crate::DeviceState::NeedsMachineAuth);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Err(e) => {
                    tracing::error!(error = %e, "bringing up the control session failed");
                    let reason = match &e {
                        ControlRunnerError::Control(ce) => crate::RegistrationError::from(ce),
                        _ => crate::RegistrationError::NetworkUnreachable,
                    };
                    params
                        .state_tx
                        .send_replace(crate::DeviceState::Failed(reason));
                    return Err(e);
                }
            }
        };

        drop(reauth_auth_key);

        // The netmap stream is attached. If control reported `NodeKeyExpired: true` at boot and no
        // usable auth key could rotate it during `on_start`, publish `Expired` immediately so
        // `wait_until_running` fails fast with `KeyExpired` rather than briefly reporting `Running`.
        let boot_expired_key = boot_key_expired.then_some(init_keys.node_keys.public);
        params.state_tx.send_replace(if boot_key_expired {
            crate::DeviceState::Expired
        } else {
            crate::DeviceState::Running
        });

        let reauth_bridge = {
            let mut auth_url_rx = auth_url_rx;
            let weak_slf = slf.downgrade();
            tokio::spawn(async move {
                let mut url_open = true;
                let mut abort_open = true;
                while url_open || abort_open {
                    tokio::select! {
                        biased;

                        res = reauth_aborted_rx.changed(), if abort_open => {
                            if res.is_err() {
                                abort_open = false;
                                continue;
                            }
                            let (_, permanent_auth_failure) = *reauth_aborted_rx.borrow_and_update();
                            let pending_url = if url_open {
                                auth_url_rx.borrow_and_update().clone()
                            } else {
                                None
                            };
                            let Some(actor) = weak_slf.upgrade() else {
                                break;
                            };
                            if actor
                                .tell(ReauthBridgeSignal::Aborted {
                                    permanent_auth_failure,
                                    pending_url,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        res = auth_url_rx.changed(), if url_open => {
                            if res.is_err() {
                                url_open = false;
                                continue;
                            }
                            let url = auth_url_rx.borrow_and_update().clone();
                            let Some(actor) = weak_slf.upgrade() else {
                                break;
                            };
                            if actor.tell(ReauthBridgeSignal::AuthUrl(url)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            })
        };

        let (control_time_tx, mut control_time_rx) =
            watch::channel::<Option<chrono::DateTime<chrono::Utc>>>(None);
        if let Some(dir) = params.config.netmap_cache_dir.clone() {
            tokio::spawn(async move {
                let cache = ts_control::NetmapCache::new(dir);
                while control_time_rx.changed().await.is_ok() {
                    let watermark = *control_time_rx.borrow_and_update();
                    if let Some(wm) = watermark {
                        cache.store_max_control_time(wm).await;
                    }
                }
            });
        }

        Ok(Self {
            client,
            params,
            self_node: Default::default(),
            cert_domains: Default::default(),
            dns_config: Default::default(),
            pop_browser_url: Default::default(),
            netcheck: Default::default(),
            home_region: None,
            challenger_streak: None,
            last_applied_seq: 0,
            derp_report_history: Vec::new(),
            reauth_attempts: 0,
            has_reauth_key,
            reauth_exhausted: false,
            reauth_cooldown_until: None,
            control_clock: {
                let mut cc = ControlClock::default();
                if let Some(floor) = initial_ct_floor {
                    cc.set_min_floor(floor);
                }
                cc
            },
            boot_persisted_control_time: initial_ct_floor
                .map(|f| (f, Instant::now(), ts_control::monotonic_boottime())),
            last_persisted_control_time: initial_ct_floor,
            last_persisted_mono: initial_ct_floor.map(|_| {
                (
                    chrono::DateTime::UNIX_EPOCH,
                    Instant::now(),
                    ts_control::monotonic_boottime(),
                )
            }),
            control_time_tx,
            boot_expired_key,
            self_expiry_timer: AbortOnDrop(None),
            reauth_cooldown_timer: AbortOnDrop(None),
            reauth_bridge,
            control_health: Default::default(),
            last_endpoint_adv: initial_endpoint_adv,
        })
    }
}

impl ControlRunner {
    async fn evaluate_self_node_expiry(
        &mut self,
        node: &Node,
        mono_now: Instant,
        local_now: chrono::DateTime<chrono::Utc>,
        expiry_cleared_by_control: bool,
    ) -> bool {
        let key_expired = self_node_key_expired(
            node,
            &self.control_clock,
            mono_now,
            local_now,
            &mut self.boot_expired_key,
            expiry_cleared_by_control,
        );
        let already_reauthing = matches!(
            &*self.params.state_tx.borrow(),
            crate::DeviceState::Reauthenticating
        );
        let cooldown_active = self
            .reauth_cooldown_until
            .is_some_and(|until| Instant::now() < until);
        let has_usable_auth_key = self.has_reauth_key && !self.reauth_exhausted && !cooldown_active;
        let action = expiry_action(
            key_expired,
            has_usable_auth_key,
            self.params.config.reauth_on_expiry,
        );

        let step = reauth_circuit_step(action, already_reauthing, self.reauth_attempts);
        self.reauth_attempts = step.attempts;
        if step.next == ReauthState::Running {
            self.reauth_cooldown_until = None;
            self.reauth_cooldown_timer.replace(None);
        }
        if step.next == ReauthState::Expired
            && action == ExpiryAction::Reauthenticate
            && already_reauthing
        {
            tracing::warn!(
                attempts = step.attempts,
                "automatic re-auth did not recover the node after {MAX_REAUTH_ATTEMPTS} \
                 attempts (auth key likely one-shot / consumed); falling back to terminal \
                 Expired"
            );
        }
        let next = match step.next {
            ReauthState::Running => crate::DeviceState::Running,
            ReauthState::Reauthenticating => crate::DeviceState::Reauthenticating,
            ReauthState::Expired => crate::DeviceState::Expired,
        };

        let changed = apply_reauth_step_to_state(&self.params.state_tx, &next);

        if changed && step.fire_reauth {
            tracing::info!(
                "self node-key expired; starting automatic re-auth (rotate node key + \
                 re-register with stored auth key)"
            );
            self.client.reauth().await;
        }
        key_expired
    }

    fn rearm_self_expiry_timer(
        &mut self,
        mono_now: Instant,
        local_now: chrono::DateTime<chrono::Utc>,
        already_expired: bool,
        slf: &ActorRef<Self>,
    ) {
        self.self_expiry_timer.replace(None);
        if already_expired {
            return;
        }
        let Some(node) = self.self_node.borrow().clone() else {
            return;
        };
        let Some(delay) = self_expiry_delay(&node, &self.control_clock, mono_now, local_now) else {
            return;
        };
        let retry_slf = slf.downgrade();
        self.self_expiry_timer
            .replace(Some(tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                if let Some(actor) = retry_slf.upgrade() {
                    let _ = actor.tell(SelfExpiryTimerFired).await;
                }
            })));
    }

    fn with_self_node<F, R>(&self, f: F) -> impl Future<Output = Option<R>> + use<F, R>
    where
        F: FnOnce(&Node) -> R,
    {
        let mut sub = self.self_node.subscribe();
        let mut shutdown = self.params.env.shutdown.clone();

        async move {
            tokio::select! {
                _ = shutdown.wait_for(|x| *x) => {
                    None
                },
                node = sub.wait_for(Option::is_some) => {
                    Some(f(node.ok()?.as_ref()?))
                },
            }
        }
    }
}

/// Apply Go's sticky `PopBrowserURL` semantics to the consent-URL `watch` cell.
///
/// Control sends `MapResponse.PopBrowserURL` empty on nearly every netmap update, so the cell is
/// updated ONLY when `incoming` is a non-empty URL that differs from the cell's current value —
/// Go's `direct.go` guard `u != "" && u != sess.lastPopBrowserURL`. The cell is **never reset to
/// `None`** by an empty/absent update — the running-node consent URL is sticky for the session.
/// Updating unconditionally would thrash the cell to `None` on every tick and coalesce the URL away
/// for a `watch`/bus subscriber.
///
/// The dedupe is in-place via [`watch::Sender::send_if_modified`] — the cell's own value is the
/// "last URL sent" (this sticky path is its only writer), so no separate mirror field is needed and
/// the watch is woken only on a genuine change (Go's `sess.lastPopBrowserURL` role, for free). This
/// matches the [`send_if_modified`](watch::Sender::send_if_modified) idiom already used for the
/// device-state cell in this handler.
///
/// Factored out of the netmap-update handler so the (easy-to-regress) sticky logic is unit-testable
/// against a plain `watch` channel without standing up the actor.
fn sticky_update_pop_browser_url(
    cell: &watch::Sender<Option<url::Url>>,
    incoming: Option<&url::Url>,
) {
    if let Some(url) = incoming {
        cell.send_if_modified(|current| {
            if current.as_ref() == Some(url) {
                false
            } else {
                *current = Some(url.clone());
                true
            }
        });
    }
}

/// Track control's DNS config (Go `netmap.NetworkMap.DNS`) and its cert domains
/// (`nm.DNS.CertDomains`) across netmap responses.
///
/// Most responses are deltas that carry no DNS config; absent means "no change", not "none". Go's
/// map session keeps the last one it saw (`ms.lastDNSConfig`, replaced only when
/// `resp.DNSConfig != nil`) and builds every netmap from it. Clearing the cells on a delta left
/// `tnet dns status` empty and the cert-domain list empty after the first delta, so certificate
/// issuance refused every domain. A present config replaces both cells, even when it is empty.
///
/// Factored out of the netmap-update handler so it is unit-testable against plain `watch` channels
/// (mirrors [`sticky_update_pop_browser_url`]).
fn retain_dns_config(
    dns_config: &watch::Sender<Option<ts_control::DnsConfig>>,
    cert_domains: &watch::Sender<Vec<String>>,
    incoming: Option<&ts_control::DnsConfig>,
) {
    if let Some(cfg) = incoming {
        cert_domains.send_replace(cfg.cert_domains.clone());
        dns_config.send_replace(Some(cfg.clone()));
    }
}

/// Map a mid-session re-auth URL surfaced by the control client onto the device-state cell.
///
/// The control client's live map-poll loop publishes an `Option<url::Url>` into a `watch` cell when
/// a re-register hits `MachineNotAuthorized` (the node key expired/was revoked mid-session — see
/// [`ts_control::AsyncControlClient::connect`]'s `auth_url_tx`). `ts_control` cannot name
/// [`DeviceState`] (it must not depend on this crate), so this bridge fn does the translation:
/// a `Some(url)` sets [`DeviceState::NeedsLogin`]`(url)` so the IPN bus derives `browse_to_url` and
/// the embedder can prompt the user, exactly like the initial-registration `check_auth` path.
///
/// **Only `Some` drives a transition; `None` is ignored here.** The clear back to
/// [`DeviceState::Running`] is owned by the netmap self-node handler (the next good self-node flips
/// it — see the `StreamMessage::Next` arm), which is the authoritative "we are up again" signal; an
/// independent `None`-clear in this bridge could race that and is unnecessary. The
/// [`send_if_modified`](watch::Sender::send_if_modified) guard fires the watch only on a genuine
/// state change (it is a no-op when the cell already holds `NeedsLogin(url)` for the same URL), so a
/// re-auth URL re-surfaced across retries does not thrash the cell — mirroring the device-state
/// dedupe in the netmap handler.
///
/// Factored out so the (regress-prone) map-and-guard is unit-testable against a plain `watch`
/// channel without standing up the actor (mirrors [`sticky_update_pop_browser_url`]).
/// **Auto-reauth ownership.** While an automatic re-auth is in flight (the cell holds
/// [`DeviceState::Reauthenticating`]), this bridge must NOT downgrade it to `NeedsLogin`. An
/// auto-reauth's rotated re-register surfaces an auth URL through the SAME `auth_url_tx` cell this
/// bridge watches, but on a headless / auth-key node there is no human to visit it — flipping to
/// `NeedsLogin` would surface a misleading `browse_to_url` AND, by moving the cell off
/// `Reauthenticating`, let the next expired self-node re-fire reauth (a second node-key rotation that
/// loses the original `OldNodeKey` anchor). The auto-reauth path owns the cell until it recovers to
/// `Running` (the netmap self-node handler) or its circuit breaker trips it to `Expired`; this bridge
/// stands down for the duration.
pub(crate) fn bridge_reauth_url_to_state(
    state_tx: &watch::Sender<crate::DeviceState>,
    incoming: Option<&url::Url>,
) {
    if let Some(url) = incoming {
        let next = crate::DeviceState::NeedsLogin(url.clone());
        state_tx.send_if_modified(|current| {
            // Do not clobber an in-flight automatic re-auth (see the ownership note above): leave
            // `Reauthenticating` untouched so it can recover to `Running` or trip to `Expired` on its
            // own terms.
            if *current == crate::DeviceState::Reauthenticating || *current == next {
                false
            } else {
                *current = next.clone();
                true
            }
        });
    }
}

/// Transition [`DeviceState::Reauthenticating`] to [`DeviceState::Expired`] as soon as
/// `AsyncControlClient` aborts an automatic `Reauth` rotation and rolls back to `K_old`. Never
/// promotes a URL from `auth_url_rx` here because any URL present at rollback time was minted for
/// the discarded `K_new`; if control subsequently offers an interactive `AuthURL` for `K_old`,
/// [`bridge_reauth_url_to_state`] transitions `Expired -> NeedsLogin(url_for_K_old)`.
pub(crate) fn apply_reauth_abort_to_state(state_tx: &watch::Sender<crate::DeviceState>) {
    state_tx.send_if_modified(|current| {
        if *current == crate::DeviceState::Reauthenticating {
            *current = crate::DeviceState::Expired;
            true
        } else {
            false
        }
    });
}

fn local_now_utc() -> chrono::DateTime<chrono::Utc> {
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
    local_mono_anchor: Option<(chrono::DateTime<chrono::Utc>, Instant)>,
    min_raw_floor: Option<chrono::DateTime<chrono::Utc>>,
    min_floor_mono: Option<ClockStamp>,
}

fn elapsed_with_boottime(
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

fn saturating_add_elapsed(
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

    fn effective_local_now(
        &self,
        local_now: chrono::DateTime<chrono::Utc>,
        mono_now: Instant,
    ) -> chrono::DateTime<chrono::Utc> {
        let Some((anchor_local, at)) = self.local_mono_anchor else {
            return local_now;
        };
        local_now.max(saturating_add_elapsed(
            anchor_local,
            mono_now.saturating_duration_since(at),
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
        let eff_local = self.effective_local_now(local_now, mono_now);
        let epoch_plus_year = ts_control::flag_expired_peers_epoch() + chrono::TimeDelta::days(365);
        let local_trusted = eff_local >= epoch_plus_year
            && self
                .min_raw_floor
                .is_none_or(|f| eff_local + chrono::TimeDelta::days(1) >= f);
        if local_trusted {
            if control_time > eff_local + chrono::TimeDelta::days(30) {
                tracing::warn!(%control_time, %eff_local, "ignoring far-future MapResponse.ControlTime");
                return (false, false);
            }
        } else {
            if year > 2100 {
                tracing::warn!(%control_time, "ignoring far-future pre-NTP MapResponse.ControlTime");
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
                    let allow_downward_reset = is_correction_to_local
                        && prev_local_opt.is_some_and(|prev_local| {
                            let expected_local_min = saturating_add_elapsed(prev_local, elapsed)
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
                        });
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
            let prev_mono_local = self
                .local_mono_anchor
                .map(|(al, at)| saturating_add_elapsed(al, mono_now.saturating_duration_since(at)));
            let anchor_local = if eff_local
                > control_time + chrono::TimeDelta::seconds(ts_control::MIN_CLOCK_DELTA_SECS)
            {
                control_time.max(prev_mono_local.unwrap_or(control_time))
            } else {
                eff_local
            };
            if anchor_local >= ts_control::flag_expired_peers_epoch() {
                self.local_mono_anchor = Some((anchor_local, mono_now));
            }
        }
        if advance_anchor {
            self.anchor = Some((
                control_time,
                local_usable.then_some(eff_local),
                mono_now,
                boot_now,
            ));
        }
        (true, advance_anchor)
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
        let eff_local = self.effective_local_now(fallback_local, mono_now);
        let base = match self.anchor {
            Some((ct, al_opt, at, ab)) => {
                let elapsed = match (boot_now, ab) {
                    (Some(bn), Some(b0)) => bn.saturating_sub(b0),
                    _ => {
                        let mono_el = mono_now.saturating_duration_since(at);
                        if let Some(al) = al_opt
                            && eff_local >= al
                        {
                            let wall_el = (eff_local - al).to_std().unwrap_or(Duration::ZERO);
                            mono_el.max(wall_el)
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
pub(crate) fn self_node_key_expired(
    node: &Node,
    control_clock: &ControlClock,
    mono_now: Instant,
    fallback_local: chrono::DateTime<chrono::Utc>,
    boot_expired_key: &mut Option<ts_keys::NodePublicKey>,
    expiry_cleared_by_control: bool,
) -> bool {
    if boot_expired_key.is_some_and(|k| k != node.node_key) {
        *boot_expired_key = None;
    }
    if node.expired {
        return true;
    }
    let control_now = control_clock.now_utc(mono_now, fallback_local);
    let clock_usable = control_now >= ts_control::flag_expired_peers_epoch();
    if clock_usable
        && let Some(exp) = node.node_key_expiry
        && exp <= control_now
    {
        return true;
    }
    if *boot_expired_key == Some(node.node_key) {
        if (clock_usable && node.node_key_expiry.is_some_and(|exp| exp > control_now))
            || expiry_cleared_by_control
        {
            *boot_expired_key = None;
            return false;
        }
        return true;
    }
    false
}

/// Apply the `DeviceState` produced by [`reauth_circuit_step`] without clobbering an active
/// [`DeviceState::NeedsLogin`] URL when `next` is bare [`DeviceState::Expired`].
pub(crate) fn apply_reauth_step_to_state(
    state_tx: &watch::Sender<crate::DeviceState>,
    next: &crate::DeviceState,
) -> bool {
    state_tx.send_if_modified(|s| {
        if *s == *next
            || (*next == crate::DeviceState::Expired
                && matches!(*s, crate::DeviceState::NeedsLogin(_)))
        {
            false
        } else {
            *s = next.clone();
            true
        }
    })
}

/// What to do when control delivers a self-node whose node-key expiry has passed — the decision
/// behind the [`StreamMessage::Next`] handler's expiry branch, factored into a pure function so the
/// full input matrix is unit-testable (mirrors [`bridge_reauth_url_to_state`] being pure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpiryAction {
    /// The key is not expired — the node is up. (`→ DeviceState::Running`.)
    Running,
    /// The key expired and auto-reauth is permitted (auth key retained, reauth enabled, TKA NOT
    /// enforcing): rotate the node key + re-register (`→ DeviceState::Reauthenticating` +
    /// `Command::Reauth`).
    Reauthenticate,
    /// The key expired and auto-reauth is NOT permitted (no auth key, reauth disabled, or TKA
    /// enforcing): fall back to today's terminal behavior (`→ DeviceState::Expired`).
    Expired,
}

/// Decide the action for an expired-or-not self node (pure; the live handler at
/// [`StreamMessage::Next`] applies it). Go's `ipnlocal` runs `doLogin` (rotate the node key +
/// re-register with the stored auth key) when an auth-key node's key expires; this fork does the
/// same, gated by two safety conditions:
///
/// - `key_expired` — control reported the self-node's key expiry is in the past.
/// - `has_auth_key` — a usable auth key is retained for a non-interactive re-register (without one
///   there is nothing to re-register with → fall back to `Expired`, today's behavior).
/// - `reauth_enabled` — the `reauth_on_expiry` config opt-out is on (default true).
///
/// Truth table: not expired → `Running`; expired AND auth-key AND reauth-enabled →
/// `Reauthenticate`; otherwise → `Expired`.
pub(crate) fn expiry_action(
    key_expired: bool,
    has_auth_key: bool,
    reauth_enabled: bool,
) -> ExpiryAction {
    if !key_expired {
        return ExpiryAction::Running;
    }
    if has_auth_key && reauth_enabled {
        ExpiryAction::Reauthenticate
    } else {
        ExpiryAction::Expired
    }
}

/// The outcome of one step of the bounded reauth sub-state-machine: the device state to publish, the
/// updated consecutive-attempt counter, and whether to fire the one-shot `Command::Reauth` this step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReauthStep {
    /// The device state to publish for this self-node.
    pub next: ReauthState,
    /// The consecutive-failed-reauth counter after this step (the caller stores it back).
    pub attempts: u32,
    /// Whether to fire the one-shot `Command::Reauth` (rotate + re-register) this step. Set ONLY on
    /// the transition INTO reauthenticating, so the node key rotates at most once per episode.
    pub fire_reauth: bool,
}

/// The device state a [`ReauthStep`] resolves to — the subset of [`DeviceState`](crate::DeviceState)
/// the circuit breaker can produce. Kept as its own enum so the breaker stays pure (no dependency on
/// the URL-carrying `DeviceState` variants) and the truth table is exhaustively testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReauthState {
    /// The node is up — `→ DeviceState::Running`.
    Running,
    /// An automatic re-auth is in flight — `→ DeviceState::Reauthenticating`.
    Reauthenticating,
    /// Terminal expiry — `→ DeviceState::Expired` (either the non-reauth path or the breaker tripped).
    Expired,
}

/// One step of the bounded reauth sub-state-machine (pure; the [`StreamMessage::Next`] handler stores
/// the result back into [`ControlRunner::reauth_attempts`] and publishes [`ReauthStep::next`]). This
/// is the circuit breaker for the design's deferred-question Q1: a one-shot / already-consumed auth
/// key cannot re-register, so the `Reauthenticate` path must settle rather than loop forever.
///
/// Inputs:
/// - `action` — the [`expiry_action`] verdict for this self-node.
/// - `already_reauthing` — whether the published state is currently
///   [`DeviceState::Reauthenticating`](crate::DeviceState::Reauthenticating) (the prior reauth has
///   not yet recovered the node).
/// - `attempts` — the current consecutive-failed-reauth counter.
///
/// Rules:
/// - `Running` → reset the counter to `0` (the node recovered) and report `Running`.
/// - `Reauthenticate` while NOT already reauthing:
///   - if `attempts >= MAX_REAUTH_ATTEMPTS` (breaker already tripped in this expiry episode), stay
///     at terminal `Expired` without re-firing;
///   - otherwise ENTER reauthenticating (`attempts += 1`) and fire `Command::Reauth`.
/// - `Reauthenticate` while ALREADY reauthing → the prior reauth did not recover; COUNT it (counter
///   `+= 1`) and do NOT re-fire (a second rotation would lose the original `OldNodeKey` anchor). At
///   [`MAX_REAUTH_ATTEMPTS`] the breaker trips to terminal `Expired`; below the cap, stay reauthing.
/// - `Expired` → terminal; preserve `attempts` so a temporary cooldown or policy gate cannot clear
///   a tripped breaker (only `Running` resets `attempts` to `0`).
pub(crate) fn reauth_circuit_step(
    action: ExpiryAction,
    already_reauthing: bool,
    attempts: u32,
) -> ReauthStep {
    match action {
        ExpiryAction::Running => ReauthStep {
            next: ReauthState::Running,
            attempts: 0,
            fire_reauth: false,
        },
        ExpiryAction::Reauthenticate if !already_reauthing => {
            if attempts >= MAX_REAUTH_ATTEMPTS {
                ReauthStep {
                    next: ReauthState::Expired,
                    attempts,
                    fire_reauth: false,
                }
            } else {
                ReauthStep {
                    next: ReauthState::Reauthenticating,
                    attempts: attempts.saturating_add(1),
                    fire_reauth: true,
                }
            }
        }
        ExpiryAction::Reauthenticate => {
            let attempts = attempts.saturating_add(1);
            if attempts >= MAX_REAUTH_ATTEMPTS {
                ReauthStep {
                    next: ReauthState::Expired,
                    attempts,
                    fire_reauth: false,
                }
            } else {
                ReauthStep {
                    next: ReauthState::Reauthenticating,
                    attempts,
                    fire_reauth: false,
                }
            }
        }
        ExpiryAction::Expired => ReauthStep {
            next: ReauthState::Expired,
            attempts,
            fire_reauth: false,
        },
    }
}

// Actor messages are grouped inside `mod msg_impl` where missing-docs is allowed (same pattern
// as PeerTracker's `msg_impl`) and re-exported so callers keep referencing them at
// `control_runner::<Name>`.
pub use msg_impl::*;

#[allow(missing_docs)]
mod msg_impl;

/// Publish the cached netmap (and persisted monotonic `ControlTime` watermark), if present.
async fn replay_cached_netmap(params: &Params) -> Option<chrono::DateTime<chrono::Utc>> {
    let dir = params.config.netmap_cache_dir.as_ref()?;
    let cache = ts_control::NetmapCache::new(dir);
    let floor = cache.load_max_control_time().await;
    if let Some(ct) = floor
        && let Err(e) = params
            .env
            .publish(crate::peer_tracker::SetControlTimeFloor(ct))
            .await
    {
        tracing::warn!(error = %e, "publishing persisted ControlTime watermark");
    }
    let Some(update) = cache
        .load_state_update_for_url(&params.config.server_url)
        .await
    else {
        return floor;
    };
    let peers = match update.peer_update.as_ref() {
        Some(ts_control::PeerUpdate::Full(peers)) => peers.len(),
        _ => 0,
    };
    tracing::info!(peers, "replaying cached netmap on cold start");
    if let Err(e) = params.env.publish(Arc::new(update)).await {
        tracing::warn!(error = %e, "publishing the cached netmap");
    }
    floor
}

impl Message<StreamMessage<Arc<StateUpdate>, (), ()>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<Arc<StateUpdate>, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Started(_) => {
                tracing::trace!("started listening to state updates");
            }

            StreamMessage::Next(msg) => {
                let mono_now = Instant::now();
                let boot_now = ts_control::monotonic_boottime();
                let local_now = local_now_utc();
                let (control_time_accepted, control_time_changed) =
                    msg.control_time.map_or((false, false), |ct| {
                        self.control_clock
                            .observe_with_local_and_boottime(ct, local_now, mono_now, boot_now)
                    });
                if control_time_accepted
                    && let Some(ct) = msg.control_time
                    && self.params.config.netmap_cache_dir.is_some()
                {
                    let eff_local = self.control_clock.effective_local_now(local_now, mono_now);
                    let epoch_plus_year =
                        ts_control::flag_expired_peers_epoch() + chrono::TimeDelta::days(365);
                    let local_trusted = eff_local >= epoch_plus_year
                        && self
                            .boot_persisted_control_time
                            .is_none_or(|(bf, _, _)| eff_local + chrono::TimeDelta::days(1) >= bf);
                    let capped_ct = if local_trusted {
                        Some(ct.min(eff_local + chrono::TimeDelta::minutes(10)))
                    } else {
                        self.boot_persisted_control_time
                            .map(|(boot_floor, boot_mono, boot_b0)| {
                                ct.min(
                                    saturating_add_elapsed(
                                        boot_floor,
                                        elapsed_with_boottime(
                                            mono_now, boot_mono, boot_now, boot_b0,
                                        ),
                                    ) + chrono::TimeDelta::minutes(10),
                                )
                            })
                    };
                    if let Some(capped_ct) = capped_ct {
                        let watermark = capped_ct
                            .checked_sub_signed(chrono::TimeDelta::seconds(600))
                            .unwrap_or(capped_ct)
                            .max(ts_control::flag_expired_peers_epoch());
                        let mono_ok = self.last_persisted_mono.is_none_or(|(_, prev_m, prev_b)| {
                            elapsed_with_boottime(mono_now, prev_m, boot_now, prev_b)
                                >= Duration::from_secs(60)
                        });
                        if mono_ok
                            && self.last_persisted_control_time.is_none_or(|prev| {
                                watermark >= prev + chrono::TimeDelta::seconds(60)
                            })
                        {
                            self.last_persisted_control_time = Some(watermark);
                            self.last_persisted_mono =
                                Some((chrono::DateTime::UNIX_EPOCH, mono_now, boot_now));
                            self.control_time_tx.send_replace(Some(watermark));
                        }
                    }
                }

                if let Some(node) = msg.node.as_ref() {
                    // Reflect node-key expiry into the device state. Control delivering a self-node
                    // whose key is in the past means the node must re-authenticate; the arrival of a
                    // fresh (non-expired) self-node confirms we are Running (recovering the state if a
                    // prior update had flipped it to Expired/Reauthenticating).
                    let expiry_cleared = self
                        .self_node
                        .borrow()
                        .as_ref()
                        .is_some_and(|prev| prev.expired || prev.node_key_expiry.is_some())
                        && !node.expired
                        && node.node_key_expiry.is_none();
                    self.self_node.send_replace(Some(node.clone()));
                    let key_expired = self
                        .evaluate_self_node_expiry(node, mono_now, local_now, expiry_cleared)
                        .await;
                    self.rearm_self_expiry_timer(mono_now, local_now, key_expired, ctx.actor_ref());
                } else if control_time_changed {
                    let cached = self.self_node.borrow().clone();
                    if let Some(node) = cached {
                        let key_expired = self
                            .evaluate_self_node_expiry(&node, mono_now, local_now, false)
                            .await;
                        self.rearm_self_expiry_timer(
                            mono_now,
                            local_now,
                            key_expired,
                            ctx.actor_ref(),
                        );
                    }
                }

                // Track the DNS config for `Device::dns_config` (the daemon's `tnet dns status`) and
                // its cert-domain list for `Device::cert_domains`. See `retain_dns_config`: a delta
                // without a DNS config leaves both as they were.
                retain_dns_config(
                    &self.dns_config,
                    &self.cert_domains,
                    msg.dns_config.as_ref(),
                );

                // Track the interactive-login URL for `Device::pop_browser_url` /
                // `Runtime::watch_ipn_bus`. See `sticky_update_pop_browser_url` for the Go-faithful
                // sticky semantics (update only on a new non-empty URL; never reset to `None`).
                sticky_update_pop_browser_url(&self.pop_browser_url, msg.pop_browser_url.as_ref());

                self.control_health.apply_state_update(&msg);

                if let Err(e) = self.params.env.publish(msg).await {
                    tracing::error!(error = %e, "publishing netmap update");
                }
            }

            StreamMessage::Finished(_) => {
                tracing::error!("state update stream terminated")
            }
        }
    }
}

impl ControlRunner {
    async fn apply_derp_measurement(
        &mut self,
        measurement: Arc<Vec<ts_netcheck::RegionResult>>,
        seq: u64,
    ) -> crate::status::NetcheckReport {
        if !should_apply_measurement_seq(&mut self.last_applied_seq, seq) {
            return self.netcheck.borrow().clone();
        }

        let measurements = measurement.as_ref().clone();

        if measurements.is_empty() {
            self.challenger_streak = None;
            let empty = crate::status::NetcheckReport::default();
            self.netcheck.send_replace(empty.clone());
            tracing::debug!("derp latency measurements empty");
            return empty;
        }

        // Record this cycle into the rolling history and evict reports older than the smoothing
        // window, then compute each region's `bestRecent` (5m+5s rolling min across recent probes).
        let now = Instant::now();
        self.derp_report_history.push((now, measurement));
        self.derp_report_history
            .retain(|(stamp, _)| now.saturating_duration_since(*stamp) <= DERP_HISTORY_MAX_AGE);
        let best_recent = best_recent(&self.derp_report_history, now, DERP_HISTORY_MAX_AGE);

        let Some(selected_id) = select_home_region_tiered(
            self.home_region.map(|(id, _)| id),
            &measurements,
            &best_recent,
            self.params.config.preferred_derp,
            &mut self.challenger_streak,
        ) else {
            let report = crate::status::NetcheckReport::from_region_results(&measurements);
            self.netcheck.send_replace(report.clone());
            return report;
        };

        let mut report = crate::status::NetcheckReport::from_region_results(&measurements);
        report.preferred_derp = Some(selected_id.0.get());
        self.netcheck.send_replace(report.clone());
        let Some(selected_latency) = measurements
            .iter()
            .find(|m| m.id == selected_id)
            .map(|m| m.latency)
        else {
            return report;
        };

        let iter = measurements.iter().map(|result| {
            (
                result.latency_map_key.as_str(),
                result.latency.as_secs_f64(),
            )
        });

        let prev_home = self.home_region.map(|(id, _)| id);
        if prev_home != Some(selected_id) {
            let tier = if selected_id.0.get() >= 900 {
                "tier1_private"
            } else {
                "tier2_public"
            };
            tracing::info!(
                from = ?prev_home,
                to = ?selected_id,
                rtt_ms = selected_latency.as_millis() as u64,
                tier,
                "updating DERP home region"
            );
        }
        self.home_region = Some((selected_id, selected_latency));
        self.params.home_region.send_replace(Some(selected_id));
        self.client.set_home_region(selected_id, iter).await;
        report
    }
}

impl Message<DerpLatencyMeasurement> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: DerpLatencyMeasurement, _ctx: &mut Context<Self, Self::Reply>) {
        drop(self.apply_derp_measurement(msg.measurement, msg.seq).await);
    }
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    fn replace(&mut self, next: Option<tokio::task::JoinHandle<()>>) {
        if let Some(prev) = self.0.take() {
            prev.abort();
        }
        self.0 = next;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

enum ReauthBridgeSignal {
    Aborted {
        permanent_auth_failure: bool,
        pending_url: Option<url::Url>,
    },
    AuthUrl(Option<url::Url>),
}

impl Message<ReauthBridgeSignal> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: ReauthBridgeSignal, ctx: &mut Context<Self, Self::Reply>) {
        match msg {
            ReauthBridgeSignal::Aborted {
                permanent_auth_failure,
                pending_url,
            } => {
                if permanent_auth_failure {
                    self.reauth_cooldown_timer.replace(None);
                    self.reauth_cooldown_until = None;
                    self.reauth_exhausted = true;
                } else if self.reauth_attempts < MAX_REAUTH_ATTEMPTS {
                    let delay = Duration::from_millis(REAUTH_PERSIST_ERROR_COOLDOWN_MS);
                    self.reauth_cooldown_until = Some(Instant::now() + delay);
                    let retry_slf = ctx.actor_ref().downgrade();
                    self.reauth_cooldown_timer
                        .replace(Some(tokio::spawn(async move {
                            tokio::time::sleep(delay.saturating_add(Duration::from_millis(50)))
                                .await;
                            if let Some(actor) = retry_slf.upgrade() {
                                let _ = actor.tell(RetryExpiredReauthAfterCooldown).await;
                            }
                        })));
                } else {
                    self.reauth_cooldown_timer.replace(None);
                    self.reauth_cooldown_until = None;
                }
                apply_reauth_abort_to_state(&self.params.state_tx);
                bridge_reauth_url_to_state(&self.params.state_tx, pending_url.as_ref());
            }
            ReauthBridgeSignal::AuthUrl(url) => {
                bridge_reauth_url_to_state(&self.params.state_tx, url.as_ref());
            }
        }
    }
}

struct SelfExpiryTimerFired;

impl Message<SelfExpiryTimerFired> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _msg: SelfExpiryTimerFired, ctx: &mut Context<Self, Self::Reply>) {
        let mono_now = Instant::now();
        let local_now = local_now_utc();
        let node = self.self_node.borrow().clone();
        if let Some(node) = node {
            let key_expired = self
                .evaluate_self_node_expiry(&node, mono_now, local_now, false)
                .await;
            self.rearm_self_expiry_timer(mono_now, local_now, key_expired, ctx.actor_ref());
        }
    }
}

struct RetryExpiredReauthAfterCooldown;

impl Message<RetryExpiredReauthAfterCooldown> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: RetryExpiredReauthAfterCooldown,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let mono_now = Instant::now();
        let local_now = local_now_utc();
        let node = self.self_node.borrow().clone();
        if let Some(node) = node {
            let key_expired = self
                .evaluate_self_node_expiry(&node, mono_now, local_now, false)
                .await;
            self.rearm_self_expiry_timer(mono_now, local_now, key_expired, ctx.actor_ref());
        }
    }
}

/// Gate measurement application against `last_applied_seq` so paired bus/RPC deliveries apply
/// once and out-of-order stale sweeps cannot overwrite newer measurements (`seq == 0` is only
/// allowed before the first real sweep arrives).
pub(crate) fn should_apply_measurement_seq(last_applied_seq: &mut u64, seq: u64) -> bool {
    if seq == 0 {
        return *last_applied_seq == 0;
    }
    if seq <= *last_applied_seq {
        return false;
    }
    *last_applied_seq = seq;
    true
}

/// Direct synchronous RPC to apply a fresh DERP measurement and return the updated `NetcheckReport`
/// without racing the async `MessageBus`.
pub struct ApplyDerpMeasurement(pub Arc<Vec<ts_netcheck::RegionResult>>, pub u64);

impl Message<ApplyDerpMeasurement> for ControlRunner {
    type Reply = crate::status::NetcheckReport;

    async fn handle(
        &mut self,
        msg: ApplyDerpMeasurement,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.apply_derp_measurement(msg.0, msg.1).await
    }
}

/// Rolling window over which DERP-latency samples stay valid (`PERIODIC_MEASURE_INTERVAL +
/// REPORT_TIMEOUT` = 305s, matching Go `netcheck` `fullReportInterval + ReportTimeout`).
const DERP_HISTORY_MAX_AGE: Duration =
    crate::derp_latency::PERIODIC_MEASURE_INTERVAL.saturating_add(ts_netcheck::REPORT_TIMEOUT);

/// Compute each region's `bestRecent` — its **minimum** latency over the reports within
/// `max_age` of `now` (Go `addReportHistoryAndSetPreferredDERP`'s `bestRecent` map). Reports older
/// than the window are ignored. `now` and `max_age` are parameters (not clock-read) so this is
/// deterministically unit-testable. A region absent from every in-window report is absent from the
/// result.
///
/// This is also the body of Go's `netcheck.Client.RecentRegionLatency()` — the same "lowest latency
/// seen per region across the retained history" map — which is why
/// [`ControlRunner::recent_region_latency`] serves the exit-node suggestion straight out of it
/// rather than keeping a second history.
fn best_recent(
    history: &[(Instant, Arc<Vec<ts_netcheck::RegionResult>>)],
    now: Instant,
    max_age: Duration,
) -> HashMap<ts_derp::RegionId, Duration> {
    let mut best: HashMap<ts_derp::RegionId, Duration> = HashMap::new();
    for (stamp, report) in history {
        // Skip reports outside the window. `saturating_duration_since` guards a `stamp` that is
        // somehow after `now` (clock skew): age 0, always in-window.
        if now.saturating_duration_since(*stamp) > max_age {
            continue;
        }
        for r in report.iter() {
            best.entry(r.id)
                .and_modify(|d| {
                    if r.latency < *d {
                        *d = r.latency;
                    }
                })
                .or_insert(r.latency);
        }
    }
    best
}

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
#[cfg(test)]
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

/// Keelscale Phase 1 DERP home selector:
/// - Tier-1 Private DERP (`region_id >= 900`) strictly outranks Tier-2 Public (`< 900`) whenever
///   any Tier-1 region is reachable in `measurements`.
/// - `preferred_derp`, when set and reachable in the winning tier (or any reachable Tier-1),
///   takes priority; if unreachable it fails open to the lowest-latency reachable region.
/// - If `current` dropped out of `measurements` (timed out / unreachable), switches immediately in
///   1 cycle (failover).
/// - When `current` IS still reachable: upgrades from Tier-2 to Tier-1 or switches back to a newly
///   reachable `preferred_derp` after 2 consecutive healthy probes (`challenger_streak == 2`);
///   same-tier auto-switches additionally require a >= 15 ms advantage over `current`.
pub(crate) fn select_home_region_tiered(
    current: Option<ts_derp::RegionId>,
    measurements: &[ts_netcheck::RegionResult],
    best_recent: &HashMap<ts_derp::RegionId, Duration>,
    preferred_derp: Option<u16>,
    challenger_streak: &mut Option<(ts_derp::RegionId, u8)>,
) -> Option<ts_derp::RegionId> {
    const FAILBACK_MIN_MARGIN: Duration = Duration::from_millis(15);
    const REQUIRED_STREAK: u8 = 2;
    const PRIVATE_TIER_MIN_ID: u32 = 900;

    if measurements.is_empty() {
        *challenger_streak = None;
        return None;
    }

    let is_tier1 = |id: ts_derp::RegionId| id.0.get() >= PRIVATE_TIER_MIN_ID;
    let tier1: Vec<&ts_netcheck::RegionResult> =
        measurements.iter().filter(|m| is_tier1(m.id)).collect();
    let pool: Vec<&ts_netcheck::RegionResult> = if !tier1.is_empty() {
        tier1
    } else {
        measurements.iter().collect()
    };

    let smoothed = |m: &ts_netcheck::RegionResult| -> Duration {
        best_recent.get(&m.id).copied().unwrap_or(m.latency)
    };

    // Check `preferred_derp` across ALL reachable tiers first so pinning a Tier-2 fallback (< 900)
    // is never overridden by Tier-1 auto-selection.
    let preferred_match = preferred_derp.and_then(|pref| {
        measurements
            .iter()
            .find(|m| m.id.0.get() == u32::from(pref))
    });

    let Some(target) = preferred_match.or_else(|| {
        pool.iter()
            .min_by_key(|m| (smoothed(m), m.latency, m.id.0.get()))
            .copied()
    }) else {
        *challenger_streak = None;
        return None;
    };

    let Some(old_id) = current else {
        *challenger_streak = None;
        return Some(target.id);
    };
    if old_id == target.id {
        *challenger_streak = None;
        return Some(target.id);
    }

    let Some(old_cur) = measurements.iter().find(|m| m.id == old_id) else {
        // Current home region dropped out of measurements: immediate 1-cycle failover.
        *challenger_streak = None;
        return Some(target.id);
    };

    let tier_upgrade = !is_tier1(old_id) && is_tier1(target.id);
    let preferred_override = preferred_match.is_some_and(|p| p.id == target.id);
    // Require each consecutive confirmation sweep to genuinely beat `old_cur.latency` on that
    // sweep's own measured `target.latency`, so a 1-sweep lucky spike cached in `best_recent`
    // cannot push `challenger_streak` past 1 when the subsequent confirmation sweep regresses.
    let beats_by_margin = old_cur.latency.saturating_sub(target.latency) >= FAILBACK_MIN_MARGIN;

    if !(tier_upgrade || preferred_override || beats_by_margin) {
        *challenger_streak = None;
        return Some(old_id);
    }

    let streak = match *challenger_streak {
        Some((cand, count)) if cand == target.id => count.saturating_add(1),
        _ => 1,
    };
    if streak >= REQUIRED_STREAK {
        *challenger_streak = None;
        Some(target.id)
    } else {
        *challenger_streak = Some((target.id, streak));
        Some(old_id)
    }
}

/// The wire form of our endpoints, in the advertised (priority) order.
pub(crate) fn wire_endpoints(eps: &[ts_magicsock::SelfEndpoint]) -> Vec<Endpoint> {
    eps.iter()
        .map(|ep| Endpoint {
            endpoint: ep.addr,
            ty: match ep.ty {
                SelfEndpointType::Local => EndpointType::Local,
                SelfEndpointType::Stun => EndpointType::Stun,
                SelfEndpointType::Stun4LocalPort => EndpointType::Stun4LocalPort,
                SelfEndpointType::PortMapped => EndpointType::PortMapped,
            },
        })
        .collect()
}

impl Message<EndpointAdvertisement> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: EndpointAdvertisement, _ctx: &mut Context<Self, Self::Reply>) {
        if self.last_endpoint_adv.as_ref() == Some(&msg) {
            return;
        }
        self.last_endpoint_adv = Some(msg.clone());
        let endpoints = wire_endpoints(&msg.endpoints);

        tracing::debug!(
            n_endpoints = endpoints.len(),
            "advertising endpoints to control"
        );

        self.client
            .set_endpoints(endpoints, msg.stun, msg.port_map)
            .await;
    }
}

/// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) to control — the wire
/// half of a runtime [`Runtime::set_advertise_routes`](crate::Runtime::set_advertise_routes). Sent
/// as a direct `ask` from the runtime (not over the bus), so the route change reaches the live
/// map-poll client. `routes` is the final advertised set the caller wants control to grant.
#[derive(Debug)]
pub struct SetAdvertiseRoutes {
    /// The prefixes to advertise to control (already filtered to the final set).
    pub routes: Vec<ipnet::IpNet>,
}

impl Message<SetAdvertiseRoutes> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetAdvertiseRoutes, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(n_routes = msg.routes.len(), "advertising routes to control");
        self.client.set_routable_ips(msg.routes).await;
    }
}

/// Update this node's `Hostinfo.Hostname` at control — the wire half of a runtime
/// [`Runtime::set_hostname`](crate::Runtime::set_hostname). A direct `ask` from the runtime, so the
/// change reaches the live map-poll client.
#[derive(Debug)]
pub struct SetHostname {
    /// The new hostname to report to control.
    pub hostname: String,
}

impl Message<SetHostname> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetHostname, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!("updating hostname at control");
        self.client.set_hostname(msg.hostname).await;
    }
}

/// Update `Hostinfo.PeerRelay` at control mid-session (`keel set --relay-server-port`).
#[derive(Debug)]
pub struct SetPeerRelay {
    pub enabled: bool,
}

impl Message<SetPeerRelay> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetPeerRelay, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(enabled = msg.enabled, "updating peer_relay at control");
        self.client.set_peer_relay(msg.enabled).await;
    }
}

#[cfg(test)]
mod tests;
