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
