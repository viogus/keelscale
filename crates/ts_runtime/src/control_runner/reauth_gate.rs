use std::time::Instant;

/// Whether the cached-self-node path in `StreamMessage::Next` may re-evaluate local expiry.
///
/// A transient re-auth abort owns the episode while `pending_auth_url_reauth` is set: the
/// cooldown wakeup fires the bounded re-auth directly (mirroring `SelfExpiryTimerFired`), so a
/// cached netmap/clock update must not evaluate local expiry and flip `Expired` back to `Running`
/// (or reset the attempt counter) during the cooldown window.
pub(crate) fn cached_self_reeval_allowed(
    in_reauth_or_expired: bool,
    retry_ready: bool,
    untrusted_latch_recoverable: bool,
    pending_auth_url_reauth: bool,
) -> bool {
    !pending_auth_url_reauth
        && (!in_reauth_or_expired || retry_ready || untrusted_latch_recoverable)
}

/// Whether a wire (non-cached) self-node may drive the local expiry/reauth state machine.
///
/// While a transient re-auth abort owns the episode (`pending_auth_url_reauth`) or its cooldown is
/// still active, an incoming wire self-node (which still reports the old, non-expired key) must not
/// resurrect `Running` or clear the pending guard before the cooldown retry fires.
pub(crate) fn wire_self_reeval_allowed(
    pending_auth_url_reauth: bool,
    cooldown_active: bool,
) -> bool {
    !pending_auth_url_reauth && !cooldown_active
}

/// Clear the transient-reauth episode guard when the self-node has genuinely recovered
/// (`ReauthState::Running`). Leaving `pending_auth_url_reauth` set would make the next transient
/// abort or cooldown wakeup believe an episode is still in flight and skip the bounded retry.
pub(crate) fn clear_pending_reauth_on_running(
    cooldown_until: &mut Option<Instant>,
    pending_auth_url_reauth: &mut bool,
) {
    *cooldown_until = None;
    *pending_auth_url_reauth = false;
}

/// Whether a mid-session auth URL should trigger an automatic, circuit-breaker-bounded re-auth
/// instead of surfacing an interactive [`crate::DeviceState::NeedsLogin`] prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthUrlAction {
    Ignore,
    AutoReauth,
    NeedsLogin,
}

pub(crate) fn auth_url_action(
    has_url: bool,
    can_auto_reauth: bool,
    already_reauthing: bool,
    cooldown_active: bool,
    interactive_login_active: bool,
) -> AuthUrlAction {
    if !has_url {
        return AuthUrlAction::Ignore;
    }
    if interactive_login_active {
        return AuthUrlAction::NeedsLogin;
    }
    if (already_reauthing || cooldown_active) && can_auto_reauth {
        return AuthUrlAction::Ignore;
    }
    if !can_auto_reauth {
        return AuthUrlAction::NeedsLogin;
    }
    AuthUrlAction::AutoReauth
}
