use core::time::Duration;
use std::{sync::Arc, time::Instant};

use tokio::sync::watch;

use crate::actor::{Context, Message};

use super::{AuthUrlAction, ControlRunner, auth_url_action, local_now_utc};

/// The number of consecutive failed automatic-reauth attempts after which the runner gives up
/// re-arming reauth and flips the device to the terminal [`DeviceState::Expired`] (the circuit
/// breaker from the design's deferred-question Q1). A one-shot auth key was consumed by the first
/// registration, so an auto re-register with it cannot succeed; this bounds that case to today's
/// terminal behavior instead of an indefinite `Reauthenticating` spell. The first arrival fires the
/// reauth; each subsequent expired self-node while still reauthenticating counts toward this cap.
pub(crate) const MAX_REAUTH_ATTEMPTS: u32 = 3;

/// Cooldown before retrying automatic `Reauth` after a local disk-write failure (`ENOSPC` / `EROFS`).
const REAUTH_PERSIST_ERROR_COOLDOWN_MS: u64 = 60_000;

pub(crate) fn can_auto_reauth_state(
    has_reauth_key: bool,
    reauth_exhausted: bool,
    reauth_on_expiry: bool,
    reauth_attempts: u32,
) -> bool {
    has_reauth_key && !reauth_exhausted && reauth_on_expiry && reauth_attempts < MAX_REAUTH_ATTEMPTS
}

/// A persisted needs-login prompt or an in-flight reauth must not be cleared by the untrusted
/// clock latch recovery path; keepalive/stream frames cannot steal those states.
pub(crate) fn untrusted_latch_recovery_state_allowed(state: &crate::DeviceState) -> bool {
    !matches!(
        state,
        crate::DeviceState::NeedsLogin(_) | crate::DeviceState::Reauthenticating
    )
}

impl ControlRunner {
    fn can_auto_reauth(&self) -> bool {
        can_auto_reauth_state(
            self.has_reauth_key,
            self.reauth_exhausted,
            self.params.config.reauth_on_expiry,
            self.reauth_attempts,
        )
    }
}

/// Whether an aborted re-auth rotation should surface its pending URL as an interactive
/// [`DeviceState::NeedsLogin`](crate::DeviceState::NeedsLogin) prompt. Only permanent failures or
/// nodes that cannot auto-reauth may latch the URL; a transient abort on an auto-reauth-capable
/// node enters cooldown and the cooldown wakeup re-fires the bounded re-auth instead
/// (`Dual 3A H-2`, `RT3 #6`).
pub(crate) fn aborted_reauth_bridges_url(
    permanent_auth_failure: bool,
    can_auto_reauth: bool,
) -> bool {
    permanent_auth_failure || !can_auto_reauth
}

/// The bounded re-auth step the cooldown wakeup fires after a transient re-auth abort, if any.
///
/// `None` means the device-state cell is no longer `Expired` (the node recovered to `Running`, or
/// an interactive [`DeviceState::NeedsLogin`](crate::DeviceState::NeedsLogin) owns the episode) —
/// the caller must not fire. When `Some`, the caller stores `step.attempts` back, applies
/// `step.next`, and fires `Command::Reauth` when `step.fire_reauth` — never touching the wire
/// self-node's local expiry (`Dual 3A H-2`, `RT3 #6`).
pub(crate) fn reauth_cooldown_retry_step(
    state: &crate::DeviceState,
    attempts: u32,
) -> Option<ReauthStep> {
    match state {
        crate::DeviceState::Expired => Some(reauth_circuit_step(
            ExpiryAction::Reauthenticate,
            false,
            attempts,
        )),
        _ => None,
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

/// Apply the `DeviceState` produced by [`reauth_circuit_step`] without clobbering an active
/// [`DeviceState::NeedsLogin`] URL when `next` is [`DeviceState::Expired`] or
/// [`DeviceState::Reauthenticating`].
pub(crate) fn apply_reauth_step_to_state(
    state_tx: &watch::Sender<crate::DeviceState>,
    next: &crate::DeviceState,
) -> bool {
    state_tx.send_if_modified(|s| {
        if *s == *next
            || (matches!(
                *next,
                crate::DeviceState::Expired | crate::DeviceState::Reauthenticating
            ) && matches!(*s, crate::DeviceState::NeedsLogin(_)))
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

pub(super) struct AbortOnDrop(pub(super) Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    pub(super) fn replace(&mut self, next: Option<tokio::task::JoinHandle<()>>) {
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

pub(super) enum ReauthBridgeSignal {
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
                    self.pending_auth_url_reauth = false;
                } else if self.reauth_attempts < MAX_REAUTH_ATTEMPTS {
                    let delay = Duration::from_millis(REAUTH_PERSIST_ERROR_COOLDOWN_MS);
                    self.reauth_cooldown_until = Some(Instant::now() + delay);
                    // The cooldown wakeup must re-fire the bounded re-auth directly: the aborted
                    // rotation says nothing about the wire self-node's key expiry, and re-deriving
                    // expiry locally would resurrect `Expired` back to `Running` after an
                    // out-of-band revocation (`Dual 3A H-2`, `RT3 #6`).
                    self.pending_auth_url_reauth = true;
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
                    self.pending_auth_url_reauth = false;
                }
                apply_reauth_abort_to_state(&self.params.state_tx);
                if aborted_reauth_bridges_url(permanent_auth_failure, self.can_auto_reauth()) {
                    bridge_reauth_url_to_state(&self.params.state_tx, pending_url.as_ref());
                }
            }
            ReauthBridgeSignal::AuthUrl(url) => {
                let already_reauthing = matches!(
                    &*self.params.state_tx.borrow(),
                    crate::DeviceState::Reauthenticating
                );
                let interactive_login_active = matches!(
                    &*self.params.state_tx.borrow(),
                    crate::DeviceState::NeedsLogin(_)
                );
                let cooldown_active = self
                    .reauth_cooldown_until
                    .is_some_and(|until| Instant::now() < until);
                match auth_url_action(
                    url.is_some(),
                    self.can_auto_reauth(),
                    already_reauthing,
                    cooldown_active,
                    interactive_login_active,
                ) {
                    AuthUrlAction::Ignore => {}
                    AuthUrlAction::NeedsLogin => {
                        bridge_reauth_url_to_state(&self.params.state_tx, url.as_ref());
                    }
                    AuthUrlAction::AutoReauth => {
                        let step = reauth_circuit_step(
                            ExpiryAction::Reauthenticate,
                            false,
                            self.reauth_attempts,
                        );
                        self.reauth_attempts = step.attempts;
                        let next = match step.next {
                            ReauthState::Running => crate::DeviceState::Running,
                            ReauthState::Reauthenticating => crate::DeviceState::Reauthenticating,
                            ReauthState::Expired => crate::DeviceState::Expired,
                        };
                        let changed = apply_reauth_step_to_state(&self.params.state_tx, &next);
                        if changed && step.fire_reauth {
                            tracing::info!("headless auth URL: starting bounded automatic re-auth");
                            self.client.reauth().await;
                        }
                    }
                }
            }
        }
    }
}

pub(super) struct SelfExpiryTimerFired;

impl Message<SelfExpiryTimerFired> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _msg: SelfExpiryTimerFired, ctx: &mut Context<Self, Self::Reply>) {
        let mono_now = Instant::now();
        let local_now = local_now_utc();
        // A transient re-auth abort in cooldown owns the episode: the cooldown wakeup fires the
        // bounded re-auth directly. Local expiry evaluation here could resurrect `Expired` back to
        // `Running` after an out-of-band revocation (no local key expiry to detect).
        if self.pending_auth_url_reauth {
            return;
        }
        let node = self.wire_self_node.clone();
        let in_reauth_or_expired = matches!(
            *self.params.state_tx.borrow(),
            crate::DeviceState::Reauthenticating
                | crate::DeviceState::Expired
                | crate::DeviceState::NeedsLogin(_)
        );
        let retry_ready = matches!(*self.params.state_tx.borrow(), crate::DeviceState::Expired)
            && self.has_reauth_key
            && !self.reauth_exhausted
            && self.reauth_attempts < MAX_REAUTH_ATTEMPTS;
        if (!in_reauth_or_expired || retry_ready)
            && let Some(node) = node
        {
            let prev_eff_expired = self.self_node.borrow().as_ref().is_some_and(|n| n.expired);
            let key_expired = self
                .evaluate_self_node_expiry(&node, mono_now, local_now, false)
                .await;
            if key_expired && !prev_eff_expired {
                let mut eff_node = node.clone();
                eff_node.expired = true;
                self.self_node.send_replace(Some(eff_node.clone()));
                if let Err(e) = self
                    .params
                    .env
                    .publish(Arc::new(ts_control::StateUpdate {
                        node: Some(eff_node),
                        ..Default::default()
                    }))
                    .await
                {
                    tracing::error!(error = %e, "publishing locally-expired self-node state");
                }
            }
            self.rearm_self_expiry_timer(mono_now, local_now, key_expired, ctx.actor_ref());
        }
    }
}

pub(super) struct RetryExpiredReauthAfterCooldown;

impl Message<RetryExpiredReauthAfterCooldown> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: RetryExpiredReauthAfterCooldown,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let mono_now = Instant::now();
        let local_now = local_now_utc();
        self.reauth_cooldown_until = None;
        self.reauth_cooldown_timer.replace(None);
        if std::mem::take(&mut self.pending_auth_url_reauth) {
            // Direct bounded re-auth retry (`Dual 3A H-2`, `RT3 #6`): do NOT re-derive expiry
            // from the wire self-node — an out-of-band revocation has no local key expiry to
            // detect, and re-derivation would resurrect `Expired` back to `Running` (or stall
            // when no wire self-node is known).
            let state = self.params.state_tx.borrow().clone();
            if let Some(step) = reauth_cooldown_retry_step(&state, self.reauth_attempts) {
                self.reauth_attempts = step.attempts;
                let next = match step.next {
                    ReauthState::Running => crate::DeviceState::Running,
                    ReauthState::Reauthenticating => crate::DeviceState::Reauthenticating,
                    ReauthState::Expired => crate::DeviceState::Expired,
                };
                let changed = apply_reauth_step_to_state(&self.params.state_tx, &next);
                if changed && step.fire_reauth {
                    tracing::info!(
                        "reauth persist-error cooldown elapsed; retrying bounded automatic re-auth"
                    );
                    self.client.reauth().await;
                }
            }
            return;
        }
        let node = self.wire_self_node.clone();
        let in_reauth = matches!(
            *self.params.state_tx.borrow(),
            crate::DeviceState::Reauthenticating
                | crate::DeviceState::NeedsLogin(_)
                | crate::DeviceState::Failed(_)
        );
        if !in_reauth && let Some(node) = node {
            let prev_eff_expired = self.self_node.borrow().as_ref().is_some_and(|n| n.expired);
            let key_expired = self
                .evaluate_self_node_expiry(&node, mono_now, local_now, false)
                .await;
            if key_expired != prev_eff_expired {
                let mut eff_node = node.clone();
                eff_node.expired = key_expired || node.expired;
                self.self_node.send_replace(Some(eff_node.clone()));
                if let Err(e) = self
                    .params
                    .env
                    .publish(Arc::new(ts_control::StateUpdate {
                        node: Some(eff_node),
                        ..Default::default()
                    }))
                    .await
                {
                    tracing::error!(error = %e, "publishing cooldown-reauth self-node state");
                }
            }
            self.rearm_self_expiry_timer(mono_now, local_now, key_expired, ctx.actor_ref());
        }
    }
}
