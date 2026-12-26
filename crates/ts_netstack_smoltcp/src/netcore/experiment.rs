//! Data-path feature switches and killswitches controlled by environment variables.
//!
//! Legacy opt-in experiments via [`enabled`] remain off unless explicitly set to `1`. Graduated
//! production defaults (`rx_batch_enabled`, `splice_coalesce_enabled`, `targeted_replay_enabled`)
//! are **on by default** and can be turned off via `TS_DISABLE_*=1` or `TS_EXPERIMENT_*=0`.

/// Kernel receive batching (`recvmmsg`, or `recvmsg_x` on Apple), deferred netstack ingress wakes
/// and a per-poll netstack receive budget.
pub const RX_BATCH: &str = "TS_EXPERIMENT_RX_BATCH";
/// Killswitch disabling graduated netstack deferred batch wakes (`TS_DISABLE_RX_BATCH=1`).
pub const DISABLE_RX_BATCH: &str = "TS_DISABLE_RX_BATCH";
/// Coalesced reads and host writes in the exit-node TCP splice.
pub const SPLICE_COALESCE: &str = "TS_EXPERIMENT_SPLICE_COALESCE";
/// Killswitch disabling graduated TCP splice coalescing (`TS_DISABLE_SPLICE_COALESCE=1`).
pub const DISABLE_SPLICE_COALESCE: &str = "TS_DISABLE_SPLICE_COALESCE";
/// Replay only the blocked socket commands whose socket woke, with a 50 ms safety sweep.
pub const TARGETED_REPLAY: &str = "TS_EXPERIMENT_TARGETED_REPLAY";
/// Killswitch disabling graduated targeted socket replay (`TS_DISABLE_TARGETED_REPLAY=1`).
pub const DISABLE_TARGETED_REPLAY: &str = "TS_DISABLE_TARGETED_REPLAY";

/// Whether the experiment switched by the environment variable `var` is on (its value is `1`).
///
/// Without the `std` feature there is no environment, and every opt-in experiment is off.
pub fn enabled(var: &str) -> bool {
    #[cfg(feature = "std")]
    {
        is_on(std::env::var(var).ok().as_deref())
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = var;
        is_on(None)
    }
}

/// Graduated netstack ingress batch wakes + per-poll ingress budget (default **on**; disabled by
/// `TS_DISABLE_RX_BATCH=1` or `TS_EXPERIMENT_RX_BATCH=0`).
pub fn rx_batch_enabled() -> bool {
    default_on(RX_BATCH, DISABLE_RX_BATCH)
}

/// Graduated TCP splice read/write coalescing (default **on**; disabled by
/// `TS_DISABLE_SPLICE_COALESCE=1` or `TS_EXPERIMENT_SPLICE_COALESCE=0`).
pub fn splice_coalesce_enabled() -> bool {
    default_on(SPLICE_COALESCE, DISABLE_SPLICE_COALESCE)
}

/// Graduated dirty-socket targeted readiness replay (default **on**; disabled by
/// `TS_DISABLE_TARGETED_REPLAY=1` or `TS_EXPERIMENT_TARGETED_REPLAY=0`).
pub fn targeted_replay_enabled() -> bool {
    default_on(TARGETED_REPLAY, DISABLE_TARGETED_REPLAY)
}

fn default_on(experiment_var: &str, disable_var: &str) -> bool {
    #[cfg(feature = "std")]
    {
        is_default_on(
            std::env::var(experiment_var).ok().as_deref(),
            std::env::var(disable_var).ok().as_deref(),
        )
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = (experiment_var, disable_var);
        true
    }
}

/// Pure helper behind graduated default-on flags: on unless `disable == Some("1")` or
/// `experiment == Some("0")`.
#[cfg(any(test, feature = "std"))]
fn is_default_on(experiment: Option<&str>, disable: Option<&str>) -> bool {
    disable != Some("1") && experiment != Some("0")
}

/// The parse behind [`enabled`]: on only for exactly `1`.
fn is_on(value: Option<&str>) -> bool {
    value == Some("1")
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_experiment_is_off_unless_its_value_is_exactly_one() {
        assert!(!super::is_on(None));
        for off in ["0", "", "true", "yes", "01", " 1"] {
            assert!(
                !super::is_on(Some(off)),
                "{off:?} must leave the experiment off"
            );
        }
        assert!(super::is_on(Some("1")));
    }

    #[test]
    fn an_unset_experiment_is_off() {
        assert!(!super::enabled("TS_EXPERIMENT_NEVER_SET_BY_ANYTHING"));
    }

    #[test]
    fn graduated_features_are_on_by_default_and_honor_killswitches() {
        assert!(super::is_default_on(None, None));
        assert!(super::is_default_on(Some("1"), None));
        assert!(super::is_default_on(Some(""), Some("0")));
        assert!(!super::is_default_on(None, Some("1")));
        assert!(!super::is_default_on(Some("1"), Some("1")));
        assert!(!super::is_default_on(Some("0"), None));
        assert_eq!(
            super::rx_batch_enabled(),
            super::is_default_on(
                std::env::var(super::RX_BATCH).ok().as_deref(),
                std::env::var(super::DISABLE_RX_BATCH).ok().as_deref(),
            )
        );
        assert_eq!(
            super::splice_coalesce_enabled(),
            super::is_default_on(
                std::env::var(super::SPLICE_COALESCE).ok().as_deref(),
                std::env::var(super::DISABLE_SPLICE_COALESCE).ok().as_deref(),
            )
        );
        assert_eq!(
            super::targeted_replay_enabled(),
            super::is_default_on(
                std::env::var(super::TARGETED_REPLAY).ok().as_deref(),
                std::env::var(super::DISABLE_TARGETED_REPLAY).ok().as_deref(),
            )
        );
    }
}
