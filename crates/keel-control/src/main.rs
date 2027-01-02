//! Standalone binary entrypoint for `keel-control` (`serve`, `check`, `export-headscale`).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::io::Write as _;

use keel_control::{
    admin::{
        execute_health, execute_nodes_approve_routes, execute_nodes_delete, execute_nodes_list,
        execute_policy_set, execute_preauthkeys_create, execute_preauthkeys_list, execute_status,
        execute_users_create, execute_users_list,
    },
    cli::{CliErrorKind, ControlCommand, execute_check, execute_export_headscale},
    run_control, sys,
};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::{
    filter::Targets, layer::SubscriberExt as _, util::SubscriberInitExt as _,
};

#[cfg(not(debug_assertions))]
const SERVER_WORKER_STACK_BYTES: usize = 512 * 1024;
#[cfg(debug_assertions)]
const SERVER_WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;

fn parse_log_filter(spec: &str) -> Option<Targets> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut targets = Targets::new();
    let mut has_default = false;
    for raw_seg in trimmed.split(',') {
        let seg = raw_seg.trim();
        if seg.is_empty() || seg.contains('[') || seg.contains('{') || seg.contains('}') {
            return None;
        }
        if let Some((raw_target, raw_level)) = seg.split_once('=') {
            if raw_level.contains('=') {
                return None;
            }
            let target = raw_target.trim();
            let level_str = raw_level.trim();
            let valid_target = !target.is_empty()
                && target.split("::").all(|part| {
                    !part.is_empty()
                        && part
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                });
            if !valid_target || level_str.is_empty() {
                return None;
            }
            let level = level_str.parse::<LevelFilter>().ok()?;
            let resolved_target = if target == "keel-control" {
                std::borrow::Cow::Borrowed("keel_control")
            } else if let Some(rest) = target.strip_prefix("keel-control::") {
                std::borrow::Cow::Owned(format!("keel_control::{rest}"))
            } else {
                std::borrow::Cow::Borrowed(target)
            };
            targets = targets.with_target(resolved_target.as_ref(), level);
        } else {
            let level = seg.parse::<LevelFilter>().ok()?;
            targets = targets.with_default(level);
            has_default = true;
        }
    }
    if !has_default {
        targets = targets.with_default(LevelFilter::ERROR);
    }
    Some(targets)
}

fn resolve_log_filter(rust_log: Option<&str>, default_level: &str) -> Targets {
    if let Some(filter) = rust_log.and_then(parse_log_filter) {
        return filter;
    }
    if let Some(raw) = rust_log
        && !raw.trim().is_empty()
    {
        eprintln!(
            "keel-control: warning: ignoring invalid RUST_LOG filter {raw:?}; falling back to --log-level"
        );
    }
    if let Some(filter) = parse_log_filter(default_level) {
        return filter;
    }
    eprintln!("keel-control: warning: invalid --log-level {default_level:?}; falling back to info");
    Targets::new().with_default(LevelFilter::INFO)
}

fn max_targets_level(filter: &Targets) -> LevelFilter {
    let mut max_lvl = filter.default_level().unwrap_or(LevelFilter::OFF);
    for (_, lvl) in filter {
        if lvl > max_lvl {
            max_lvl = lvl;
        }
    }
    max_lvl
}

fn warn_if_static_log_level_clamped(
    requested: LevelFilter,
    static_max: LevelFilter,
) -> Option<String> {
    if requested > static_max {
        Some(format!(
            "keel-control: note: requested log level '{requested}' exceeds compile-time max '{static_max}'; rebuild with '--no-default-features --features debug-logs' to enable debug events"
        ))
    } else {
        None
    }
}

fn init_tracing(default_level: &str) {
    let rust_log = std::env::var("RUST_LOG").ok();
    let filter = resolve_log_filter(rust_log.as_deref(), default_level);
    let requested = max_targets_level(&filter);
    let static_max = tracing::level_filters::STATIC_MAX_LEVEL;
    if let Some(note) = warn_if_static_log_level_clamped(requested, static_max) {
        eprintln!("{note}");
    }
    drop(
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_target(true))
            .try_init(),
    );
}

fn collect_utf8_args<I>(iter: I) -> Result<Vec<String>, String>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let os_args: Vec<std::ffi::OsString> = iter.into_iter().collect();
    let mut out = Vec::with_capacity(os_args.len());
    for arg in os_args {
        match arg.into_string() {
            Ok(s) => out.push(s),
            Err(bad) => {
                return Err(format!(
                    "error: invalid UTF-8 in argument '{}'\n",
                    bad.to_string_lossy()
                ));
            }
        }
    }
    Ok(out)
}

fn build_server_runtime() -> tokio::runtime::Runtime {
    let hw_threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(SERVER_WORKER_STACK_BYTES)
        .max_blocking_threads(hw_threads.clamp(4, 32) + 8)
        .enable_all()
        .build()
        .unwrap_or_else(|err| {
            drop(std::io::stderr().write_all(
                format!("error: failed to initialize Tokio runtime: {err}\n").as_bytes(),
            ));
            std::process::exit(1);
        })
}

fn main() {
    let raw_argv = match collect_utf8_args(std::env::args_os()) {
        Ok(args) => args,
        Err(msg) => {
            drop(std::io::stderr().write_all(msg.as_bytes()));
            std::process::exit(2);
        }
    };

    // Tolerate an optional leading `control` word (`keel-control control ...`) for script parity.
    let mut control_argv = Vec::with_capacity(raw_argv.len().max(1));
    control_argv.push("keel-control".to_string());
    let skip = if raw_argv.get(1).map(String::as_str) == Some("control") {
        2
    } else {
        1
    };
    if let Some(rest) = raw_argv.get(skip..) {
        control_argv.extend_from_slice(rest);
    }

    let cmd = match ControlCommand::try_parse_from(&control_argv) {
        Ok(parsed) => parsed,
        Err(err) => {
            let code = match err.kind() {
                CliErrorKind::DisplayHelp | CliErrorKind::DisplayVersion => {
                    if let Err(io_err) = std::io::stdout().write_all(err.to_string().as_bytes())
                        && io_err.kind() != std::io::ErrorKind::BrokenPipe
                    {
                        std::process::exit(1);
                    }
                    0
                }
                CliErrorKind::InvalidArgs => {
                    drop(std::io::stderr().write_all(err.to_string().as_bytes()));
                    2
                }
            };
            std::process::exit(code);
        }
    };

    match cmd {
        ControlCommand::Serve { config, log_level } => {
            #[cfg(target_os = "linux")]
            sys::disable_transparent_hugepages();

            init_tracing(&log_level);
            let rt = build_server_runtime();
            if let Err(err) = rt.block_on(run_control(config)) {
                tracing::error!(error = %err, "keel-control exited with error");
                std::process::exit(1);
            }
        }
        ControlCommand::Check {
            manifest_path,
            json,
        } => {
            #[cfg(unix)]
            sys::restore_default_sigpipe();

            match execute_check(&manifest_path, json) {
                Ok(out) => {
                    if let Err(io_err) = std::io::stdout().write_all(out.as_bytes())
                        && io_err.kind() != std::io::ErrorKind::BrokenPipe
                    {
                        std::process::exit(1);
                    }
                }
                Err(err) => {
                    drop(std::io::stderr().write_all(format!("error: {err}\n").as_bytes()));
                    std::process::exit(1);
                }
            }
        }
        ControlCommand::ExportHeadscale {
            nodes_json,
            policy,
            derp_file,
            domain,
            out,
        } => {
            #[cfg(unix)]
            sys::restore_default_sigpipe();

            if let Err(err) = execute_export_headscale(
                &nodes_json,
                policy.as_deref(),
                derp_file.as_deref(),
                &domain,
                out.as_deref(),
            ) {
                drop(std::io::stderr().write_all(format!("error: {err}\n").as_bytes()));
                std::process::exit(1);
            }
        }
        cmd @ (ControlCommand::UsersList { .. }
        | ControlCommand::UsersCreate { .. }
        | ControlCommand::PreauthkeysCreate { .. }
        | ControlCommand::PreauthkeysList { .. }
        | ControlCommand::NodesList { .. }
        | ControlCommand::NodesDelete { .. }
        | ControlCommand::NodesApproveRoutes { .. }
        | ControlCommand::PolicySet { .. }
        | ControlCommand::Status { .. }
        | ControlCommand::Health { .. }) => {
            #[cfg(unix)]
            sys::restore_default_sigpipe();
            let result = match cmd {
                ControlCommand::UsersList { manifest, json } => execute_users_list(&manifest, json),
                ControlCommand::UsersCreate {
                    manifest,
                    name,
                    display_name,
                    id,
                    json,
                } => execute_users_create(&manifest, &name, display_name.as_deref(), id, json),
                ControlCommand::PreauthkeysCreate {
                    manifest,
                    user,
                    reusable,
                    ephemeral,
                    tags,
                    expiration_secs,
                    json,
                } => execute_preauthkeys_create(
                    &manifest,
                    &user,
                    reusable,
                    ephemeral,
                    &tags,
                    expiration_secs,
                    json,
                ),
                ControlCommand::PreauthkeysList {
                    manifest,
                    state_file,
                    noise_key,
                    json,
                } => execute_preauthkeys_list(&manifest, state_file.as_deref(), &noise_key, json),
                ControlCommand::NodesList {
                    manifest,
                    state_file,
                    noise_key,
                    json,
                } => execute_nodes_list(&manifest, state_file.as_deref(), &noise_key, json),
                ControlCommand::NodesDelete {
                    manifest,
                    ids,
                    state_file,
                    noise_key,
                } => execute_nodes_delete(&manifest, &ids, state_file.as_deref(), &noise_key),
                ControlCommand::NodesApproveRoutes {
                    manifest,
                    id,
                    routes,
                    state_file,
                    noise_key,
                } => execute_nodes_approve_routes(
                    &manifest,
                    id,
                    &routes,
                    state_file.as_deref(),
                    &noise_key,
                ),
                ControlCommand::PolicySet { manifest, policy } => {
                    execute_policy_set(&manifest, &policy)
                }
                ControlCommand::Status {
                    manifest,
                    state_file,
                    noise_key,
                    json,
                } => execute_status(&manifest, state_file.as_deref(), &noise_key, json),
                ControlCommand::Health {
                    manifest,
                    state_file,
                    noise_key,
                } => execute_health(&manifest, state_file.as_deref(), &noise_key),
                _ => unreachable!(),
            };
            match result {
                Ok(out) => {
                    if let Err(io_err) = std::io::stdout().write_all(out.as_bytes())
                        && io_err.kind() != std::io::ErrorKind::BrokenPipe
                    {
                        std::process::exit(1);
                    }
                }
                Err(err) => {
                    drop(std::io::stderr().write_all(format!("error: {err}\n").as_bytes()));
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warn_if_static_log_level_clamped_recommends_no_default_features_debug_logs() {
        assert!(
            warn_if_static_log_level_clamped(LevelFilter::DEBUG, LevelFilter::INFO)
                .is_some_and(|msg| msg.contains("--no-default-features --features debug-logs"))
        );
        assert_eq!(
            warn_if_static_log_level_clamped(LevelFilter::INFO, LevelFilter::INFO),
            None
        );
        assert_eq!(
            warn_if_static_log_level_clamped(LevelFilter::DEBUG, LevelFilter::DEBUG),
            None
        );
        if !cfg!(debug_assertions) {
            if cfg!(feature = "slim-logs") {
                assert_eq!(tracing::level_filters::STATIC_MAX_LEVEL, LevelFilter::INFO);
            } else {
                assert_eq!(tracing::level_filters::STATIC_MAX_LEVEL, LevelFilter::DEBUG);
            }
        }
    }
}
