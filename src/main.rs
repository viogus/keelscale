//! `keelscale` unified BusyBox-style binary (`keelscaled` daemon / `keel` CLI).

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod cli;
mod daemon;
mod daemon_exit_guard;
mod daemon_socket;
#[cfg(feature = "derper")]
mod derper;
mod ipc;
mod metrics_http;
mod resolv;
mod state;

#[cfg(feature = "derper")]
use std::net::{IpAddr, Ipv6Addr};
use std::{net::SocketAddr, path::PathBuf};

use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    layer::SubscriberExt as _,
    util::SubscriberInitExt as _,
};

use crate::{
    ipc::DEFAULT_SOCKET_PATH,
    state::{
        DEFAULT_STATE_DIR, DEFAULT_TUN_MTU, DEFAULT_TUN_NAME, DEFAULT_WG_PORT, MAX_TUN_MTU,
        MIN_TUN_MTU,
    },
};

const DAEMON_HELP: &str = "\
Keelscale pure-Rust Tailscale-compatible daemon

Usage: keelscaled [OPTIONS]

Options:
      --state-dir <STATE_DIR>            Directory holding state.json (0600) and backups
      --socket <SOCKET_PATH>             Unix socket path for `keel` IPC control
      --tun <TUN>                        Kernel TUN interface name (`keel0`), or `disabled`/`none`
      --mtu <MTU>                        Kernel TUN MTU in bytes (1280..=1408) [default: 1280]
      --userspace-networking             Use unprivileged userspace netstack instead of a kernel TUN
      --port <PORT>                      Fixed WireGuard/magicsock UDP listen port
      --preferred-derp <PREFERRED_DERP>  Optional preferred DERP region override (e.g. 901)
      --metrics-listen <ADDR|off>        Optional isolated Prometheus `/metrics` HTTP listener (e.g. 127.0.0.1:9092)
      --metrics-token-file <PATH|none>   Mode-0600 regular file containing >=16-byte `/metrics` Bearer token
      --allow-insecure-metrics-http      Allow non-loopback HTTP `/metrics` (requires Bearer token; bind to overlay IP)
      --log-level <LOG_LEVEL>            Tracing log level filter [default: info]
  -h, --help                             Print help
  -V, --version                          Print version

Environment:
  KEEL_AUTHKEY / TS_AUTHKEY  Auth key read by `keel up` (or `keelscaled` bootstrap; never pass secrets in CLI args)
  KEEL_METRICS_TOKEN         Optional `/metrics` Bearer token fallback when `--metrics-token-file` is unset
  KEEL_EXTRA_CA_PEM          Optional PEM CA bundle path trusted across control, DERP, and DoH TLS
";

#[derive(Debug, PartialEq, Eq)]
struct DaemonCliArgs {
    /// Directory holding state.json (0600) and backups.
    state_dir: PathBuf,
    /// Unix socket path for `keel` IPC control.
    socket_path: PathBuf,
    /// Kernel TUN interface name (`keel0`), or `disabled`/`none` for userspace networking.
    tun: String,
    /// Optional kernel TUN MTU override in bytes (`1280..=1408`). `None` uses `DEFAULT_TUN_MTU`.
    mtu: Option<u16>,
    /// Use unprivileged userspace netstack instead of a kernel TUN interface.
    userspace_networking: bool,
    /// Fixed WireGuard/magicsock UDP listen port.
    port: u16,
    /// True iff `--port <N>` with `N != 0` was explicitly passed on argv.
    port_pinned: bool,
    /// Optional preferred DERP region override (e.g. 901).
    preferred_derp: Option<u16>,
    /// Optional isolated Prometheus `/metrics` TCP listen address.
    metrics_listen: Option<SocketAddr>,
    /// Optional mode-`0600` file holding the `/metrics` Bearer token.
    metrics_token_file: Option<PathBuf>,
    /// Allow non-loopback HTTP `/metrics` (still requires a Bearer token).
    allow_insecure_metrics_http: bool,
    /// Tracing log level filter (e.g. info, debug, info,keelscaled=debug).
    log_level: String,
}

fn validate_daemon_tun_arg(raw: &str) -> Result<(), String> {
    if raw.eq_ignore_ascii_case("disabled") || raw.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    if raw.is_empty() || raw.len() > 15 {
        return Err("expected a 1..=15 byte interface name (or `disabled`/`none`)".to_string());
    }
    if raw.starts_with('-')
        || raw.starts_with('.')
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || !raw.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return Err(
            "must use [A-Za-z0-9._-], include at least one ASCII letter, and not start with '-' or '.'"
                .to_string(),
        );
    }
    Ok(())
}

impl DaemonCliArgs {
    fn try_parse_from<I, T>(iter: I) -> Result<Self, cli::CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let args: Vec<String> = iter.into_iter().map(|s| s.as_ref().to_string()).collect();
        let mut parsed = Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            tun: DEFAULT_TUN_NAME.to_string(),
            mtu: None,
            userspace_networking: false,
            port: DEFAULT_WG_PORT,
            port_pinned: false,
            preferred_derp: None,
            metrics_listen: None,
            metrics_token_file: None,
            allow_insecure_metrics_http: false,
            log_level: "info".to_string(),
        };

        let mut idx = 1usize;
        while idx < args.len() {
            let tok = &args[idx];
            if tok == "-h" || tok == "--help" {
                return Err(cli::CliParseError::help(DAEMON_HELP));
            }
            if tok == "-V" || tok == "--version" {
                return Err(cli::CliParseError::version(format!(
                    "keelscaled {}\n",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            let (flag, inline) = cli::split_opt(tok);
            match flag {
                "--state-dir" => {
                    parsed.state_dir =
                        PathBuf::from(cli::take_value(&args, &mut idx, "--state-dir", inline)?);
                }
                "--socket" => {
                    parsed.socket_path =
                        PathBuf::from(cli::take_value(&args, &mut idx, "--socket", inline)?);
                }
                "--tun" => {
                    let raw = cli::take_value(&args, &mut idx, "--tun", inline)?;
                    validate_daemon_tun_arg(&raw).map_err(|reason| {
                        cli::CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--tun <TUN>': {reason}\n"
                        ))
                    })?;
                    parsed.tun = raw;
                }
                "--mtu" => {
                    let raw = cli::take_value(&args, &mut idx, "--mtu", inline)?;
                    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(cli::CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--mtu <MTU>': expected an integer between {MIN_TUN_MTU} and {MAX_TUN_MTU}\n"
                        )));
                    }
                    let mtu: u16 = raw.parse().map_err(|e| {
                        cli::CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--mtu <MTU>': {e}\n"
                        ))
                    })?;
                    if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
                        return Err(cli::CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--mtu <MTU>': must be between {MIN_TUN_MTU} and {MAX_TUN_MTU}\n"
                        )));
                    }
                    parsed.mtu = Some(mtu);
                }
                "--userspace-networking" => {
                    parsed.userspace_networking =
                        cli::parse_bool_flag("--userspace-networking", inline)?;
                }
                "--port" => {
                    let raw = cli::take_value(&args, &mut idx, "--port", inline)?;
                    parsed.port = raw.parse().map_err(|e| {
                        cli::CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--port <PORT>': {e}\n"
                        ))
                    })?;
                    parsed.port_pinned = parsed.port != 0;
                }
                "--preferred-derp" => {
                    let raw = cli::take_value(&args, &mut idx, "--preferred-derp", inline)?;
                    let region: u16 = raw.parse().map_err(|e| {
                        cli::CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--preferred-derp <PREFERRED_DERP>': {e}\n"
                        ))
                    })?;
                    parsed.preferred_derp = Some(region);
                }
                "--metrics-listen" => {
                    let raw = cli::take_value(&args, &mut idx, "--metrics-listen", inline)?;
                    if raw.eq_ignore_ascii_case("off")
                        || raw.eq_ignore_ascii_case("none")
                        || raw.eq_ignore_ascii_case("disabled")
                    {
                        parsed.metrics_listen = None;
                    } else {
                        parsed.metrics_listen = Some(raw.parse::<SocketAddr>().map_err(|e| {
                            cli::CliParseError::invalid(format!(
                                "error: invalid value '{raw}' for '--metrics-listen <ADDR|off>': {e}\n"
                            ))
                        })?);
                    }
                }
                "--metrics-token-file" => {
                    let raw = cli::take_value(&args, &mut idx, "--metrics-token-file", inline)?;
                    if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                        parsed.metrics_token_file = None;
                    } else {
                        parsed.metrics_token_file = Some(PathBuf::from(raw));
                    }
                }
                "--metrics-token" => {
                    return Err(cli::CliParseError::invalid(
                        "error: '--metrics-token' is refused to prevent secret exposure in process argv; use '--metrics-token-file <PATH>' (mode 0600) or 'KEEL_METRICS_TOKEN'\n",
                    ));
                }
                "--allow-insecure-metrics-http" => {
                    parsed.allow_insecure_metrics_http =
                        cli::parse_bool_flag("--allow-insecure-metrics-http", inline)?;
                }
                "--log-level" => {
                    parsed.log_level = cli::take_value(&args, &mut idx, "--log-level", inline)?;
                }
                _ => {
                    return Err(cli::CliParseError::invalid(format!(
                        "error: unexpected argument '{tok}' found\n\n{DAEMON_HELP}"
                    )));
                }
            }
            idx += 1;
        }

        let is_userspace = parsed.userspace_networking
            || parsed.tun.eq_ignore_ascii_case("disabled")
            || parsed.tun.eq_ignore_ascii_case("none");
        if is_userspace && parsed.mtu.is_some() {
            return Err(cli::CliParseError::invalid(
                "error: '--mtu' is only supported in kernel TUN mode (remove --userspace-networking / --tun none)\n",
            ));
        }

        Ok(parsed)
    }
}

#[cfg(feature = "derper")]
const DEFAULT_DERPER_SERVER_KEY_PATH: &str = "/var/lib/keelscale/derper.key";
#[cfg(feature = "derper")]
const DEFAULT_DERPER_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8443);
#[cfg(feature = "derper")]
const DEFAULT_DERPER_STUN_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 3478);

pub(crate) const DERPER_HELP: &str = "\
Keelscale built-in pure-Rust DERP v2 + STUN relay server

Usage: keelscaled derper --cert-path <PATH> --key-path <PATH> [OPTIONS]

Options:
      --listen <ADDR>                TCP TLS/HTTP/DERP listen address [default: [::]:8443]
      --stun-listen <ADDR|off>       UDP STUN listen address or `off`/`none` [default: [::]:3478]
      --cert-path <PATH>             PEM TLS certificate chain regular file (non-symlink; SIGHUP/30s reload)
      --key-path <PATH>              PEM TLS private key regular file (non-symlink; SIGHUP/30s reload)
      --server-key-path <PATH>       Persistent DERP server X25519 key path [default: /var/lib/keelscale/derper.key]
      --verify-socket <PATH>         Optional local keelscaled Unix socket for client admission
      --authorized-keys-file <PATH>  Optional file of allowed `nodekey:<hex>` lines (SIGHUP/30s reload)
      --metrics-listen <ADDR|off>    Optional isolated Prometheus `/metrics` listener (TLS automatic on non-loopback)
      --metrics-token-file <PATH>    Mode-0600 regular file containing >=16-byte `/metrics` Bearer token
      --allow-insecure-metrics-http  Allow unencrypted HTTP `/metrics` on non-loopback (still requires Bearer token)
      --log-level <LOG_LEVEL>        Tracing log level filter [default: info]
  -h, --help                         Print help
  -V, --version                      Print version
";

#[cfg(feature = "derper")]
#[derive(Debug, PartialEq, Eq)]
struct DerperCliArgs {
    config: derper::DerperConfig,
    log_level: String,
}

#[cfg(feature = "derper")]
impl DerperCliArgs {
    fn try_parse_from<I, T>(iter: I) -> Result<Self, cli::CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let args: Vec<String> = iter.into_iter().map(|s| s.as_ref().to_string()).collect();
        let mut listen = DEFAULT_DERPER_LISTEN;
        let mut listen_v4_fallback = true;
        let mut stun_listen = Some(DEFAULT_DERPER_STUN_LISTEN);
        let mut stun_v4_fallback = true;
        let mut cert_path: Option<PathBuf> = None;
        let mut key_path: Option<PathBuf> = None;
        let mut server_key_path = PathBuf::from(DEFAULT_DERPER_SERVER_KEY_PATH);
        let mut verify_socket: Option<PathBuf> = None;
        let mut authorized_keys_path: Option<PathBuf> = None;
        let mut metrics_listen: Option<SocketAddr> = None;
        let mut metrics_token_file: Option<PathBuf> = None;
        let mut allow_insecure_metrics_http = false;
        let mut log_level = "info".to_string();

        let mut idx = 1usize;
        while idx < args.len() {
            let tok = &args[idx];
            if tok == "-h" || tok == "--help" {
                return Err(cli::CliParseError::help(DERPER_HELP));
            }
            if tok == "-V" || tok == "--version" {
                return Err(cli::CliParseError::version(format!(
                    "keelscaled derper {}\n",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            let (flag, inline) = cli::split_opt(tok);
            match flag {
                "--listen" => {
                    let raw = cli::take_value(&args, &mut idx, "--listen", inline)?;
                    listen = raw.parse::<SocketAddr>().map_err(|e| {
                        cli::CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--listen <ADDR>': {e}\n"
                        ))
                    })?;
                    listen_v4_fallback = false;
                }
                "--stun-listen" => {
                    let raw = cli::take_value(&args, &mut idx, "--stun-listen", inline)?;
                    if raw.eq_ignore_ascii_case("off")
                        || raw.eq_ignore_ascii_case("none")
                        || raw.eq_ignore_ascii_case("disabled")
                    {
                        stun_listen = None;
                        stun_v4_fallback = false;
                    } else {
                        let parsed = raw.parse::<SocketAddr>().map_err(|e| {
                            cli::CliParseError::invalid(format!(
                                "error: invalid value '{raw}' for '--stun-listen <ADDR|off>': {e}\n"
                            ))
                        })?;
                        stun_listen = Some(parsed);
                        stun_v4_fallback = false;
                    }
                }
                "--cert-path" => {
                    cert_path = Some(PathBuf::from(cli::take_value(
                        &args,
                        &mut idx,
                        "--cert-path",
                        inline,
                    )?));
                }
                "--key-path" => {
                    key_path = Some(PathBuf::from(cli::take_value(
                        &args,
                        &mut idx,
                        "--key-path",
                        inline,
                    )?));
                }
                "--server-key-path" => {
                    server_key_path = PathBuf::from(cli::take_value(
                        &args,
                        &mut idx,
                        "--server-key-path",
                        inline,
                    )?);
                }
                "--verify-socket" => {
                    let raw = cli::take_value(&args, &mut idx, "--verify-socket", inline)?;
                    if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                        verify_socket = None;
                    } else {
                        verify_socket = Some(PathBuf::from(raw));
                    }
                }
                "--authorized-keys-file" => {
                    let raw = cli::take_value(&args, &mut idx, "--authorized-keys-file", inline)?;
                    if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                        authorized_keys_path = None;
                    } else {
                        authorized_keys_path = Some(PathBuf::from(raw));
                    }
                }
                "--metrics-listen" => {
                    let raw = cli::take_value(&args, &mut idx, "--metrics-listen", inline)?;
                    if raw.eq_ignore_ascii_case("off")
                        || raw.eq_ignore_ascii_case("none")
                        || raw.eq_ignore_ascii_case("disabled")
                    {
                        metrics_listen = None;
                    } else {
                        metrics_listen = Some(raw.parse::<SocketAddr>().map_err(|e| {
                            cli::CliParseError::invalid(format!(
                                "error: invalid value '{raw}' for '--metrics-listen <ADDR|off>': {e}\n"
                            ))
                        })?);
                    }
                }
                "--metrics-token-file" => {
                    let raw = cli::take_value(&args, &mut idx, "--metrics-token-file", inline)?;
                    if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                        metrics_token_file = None;
                    } else {
                        metrics_token_file = Some(PathBuf::from(raw));
                    }
                }
                "--metrics-token" => {
                    return Err(cli::CliParseError::invalid(
                        "error: '--metrics-token' is refused to prevent secret exposure in process argv; use '--metrics-token-file <PATH>' (mode 0600) or 'KEEL_METRICS_TOKEN'\n",
                    ));
                }
                "--allow-insecure-metrics-http" => {
                    allow_insecure_metrics_http =
                        cli::parse_bool_flag("--allow-insecure-metrics-http", inline)?;
                }
                "--log-level" => {
                    log_level = cli::take_value(&args, &mut idx, "--log-level", inline)?;
                }
                _ => {
                    return Err(cli::CliParseError::invalid(format!(
                        "error: unexpected argument '{tok}' found\n\n{DERPER_HELP}"
                    )));
                }
            }
            idx += 1;
        }

        let Some(cert_path) = cert_path else {
            return Err(cli::CliParseError::invalid(format!(
                "error: '--cert-path <PATH>' is required\n\n{DERPER_HELP}"
            )));
        };
        let Some(key_path) = key_path else {
            return Err(cli::CliParseError::invalid(format!(
                "error: '--key-path <PATH>' is required\n\n{DERPER_HELP}"
            )));
        };

        Ok(Self {
            config: derper::DerperConfig {
                listen,
                listen_v4_fallback,
                stun_listen,
                stun_v4_fallback,
                cert_path,
                key_path,
                server_key_path,
                verify_socket,
                authorized_keys_path,
                metrics_listen,
                metrics_token_file,
                allow_insecure_metrics_http,
            },
            log_level,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchMode {
    Daemon,
    Derper { skip_count: usize },
    Cli { skip_second: bool },
}

fn detect_dispatch_mode(argv: &[String]) -> DispatchMode {
    let bin_name = argv
        .first()
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("keelscaled");

    if bin_name == "keel-derper" {
        if argv.get(1).map(String::as_str) == Some("derper") {
            return DispatchMode::Derper { skip_count: 2 };
        }
        return DispatchMode::Derper { skip_count: 1 };
    }

    if bin_name == "keel" {
        if argv.get(1).map(String::as_str) == Some("derper") {
            return DispatchMode::Derper { skip_count: 2 };
        }
        return DispatchMode::Cli { skip_second: false };
    }

    if let Some(first_arg) = argv.get(1).map(String::as_str) {
        if first_arg == "derper" {
            return DispatchMode::Derper { skip_count: 2 };
        }
        if first_arg == "cli" {
            if argv.get(2).map(String::as_str) == Some("derper") {
                return DispatchMode::Derper { skip_count: 3 };
            }
            return DispatchMode::Cli { skip_second: true };
        }
        if matches!(
            first_arg,
            "up" | "down"
                | "set"
                | "status"
                | "netcheck"
                | "ping"
                | "path"
                | "ip"
                | "whois"
                | "debug"
                | "migrate-state"
                | "cleanup-net"
                | "version"
                | "help"
        ) {
            return DispatchMode::Cli { skip_second: false };
        }
    }

    DispatchMode::Daemon
}

fn parse_log_filter(spec: &str) -> Option<Targets> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = trimmed.strip_suffix(',').unwrap_or(trimmed).trim();
    if body.is_empty() {
        return None;
    }

    let mut targets = Targets::new();
    let mut has_default = false;
    for raw in body.split(',') {
        let seg = raw.trim();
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
            // Accept both the binary crate name (`keelscaled`) and the package name (`keelscale`)
            // as top-level prefixes; `keelscale_engine` (underscore) passes through unchanged.
            let resolved_target = if target == "keelscale" {
                std::borrow::Cow::Borrowed("keelscaled")
            } else if let Some(rest) = target.strip_prefix("keelscale::") {
                std::borrow::Cow::Owned(format!("keelscaled::{rest}"))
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
        // Keep ERROR logs visible from dependency crates (ts_runtime/ts_control) unless an
        // explicit bare level (e.g. `off`) overrode the default.
        targets = targets.with_default(LevelFilter::ERROR);
    }
    Some(targets)
}

fn resolve_log_filter_inner(rust_log: Option<&str>, default_level: &str, warn: bool) -> Targets {
    if let Some(filter) = rust_log.and_then(parse_log_filter) {
        return filter;
    }
    if warn
        && let Some(raw) = rust_log
        && !raw.trim().is_empty()
    {
        eprintln!(
            "keelscaled: warning: ignoring invalid RUST_LOG filter {raw:?}; falling back to --log-level"
        );
    }
    if let Some(filter) = parse_log_filter(default_level) {
        return filter;
    }
    if warn {
        eprintln!(
            "keelscaled: warning: invalid --log-level {default_level:?}; falling back to info"
        );
    }
    Targets::new().with_default(LevelFilter::INFO)
}

#[cfg(test)]
fn resolve_log_filter(rust_log: Option<&str>, default_level: &str) -> Targets {
    resolve_log_filter_inner(rust_log, default_level, false)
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
            "keelscaled: note: requested log level '{requested}' exceeds compile-time max '{static_max}'; rebuild with '--no-default-features --features derper,debug-logs' to enable debug events"
        ))
    } else {
        None
    }
}

#[cfg_attr(feature = "derper", allow(dead_code))]
fn disabled_derper_feature_error() -> (&'static str, i32) {
    (
        "error: keelscaled was built without 'derper' feature support\n",
        2,
    )
}

fn init_tracing(default_level: &str) {
    let rust_log = std::env::var("RUST_LOG").ok();
    let filter = resolve_log_filter_inner(rust_log.as_deref(), default_level, true);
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

fn collect_utf8_args<I>(iter: I) -> Result<Vec<String>, (String, i32)>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let os_args: Vec<std::ffi::OsString> = iter.into_iter().collect();
    let lossy: Vec<String> = os_args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let exit_code = match detect_dispatch_mode(&lossy) {
        DispatchMode::Cli { .. } => 1,
        DispatchMode::Daemon | DispatchMode::Derper { .. } => 2,
    };
    let mut out = Vec::with_capacity(os_args.len());
    for arg in os_args {
        match arg.into_string() {
            Ok(s) => out.push(s),
            Err(bad) => {
                return Err((
                    format!(
                        "error: invalid UTF-8 in argument '{}'\n",
                        bad.to_string_lossy()
                    ),
                    exit_code,
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn restore_default_sigpipe() {
    // SAFETY: Called in `main()` strictly before spawning any Tokio worker threads, and
    // exclusively on the short-lived `DispatchMode::Cli` path. `DispatchMode::Daemon`
    // retains Rust's default `SIG_IGN` so broken peer/IPC sockets surface `EPIPE` rather
    // than terminating `keelscaled`.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// Per-worker stack size for `keelscaled` Tokio threads: `512 KiB` in release (4x the observed
/// ~132 KiB peak while trimming 6 MiB of virtual stack reservation on 4-core routers/VPS nodes),
/// keeping the standard `2 MiB` in unoptimized debug builds.
#[cfg(not(debug_assertions))]
const DAEMON_WORKER_STACK_BYTES: usize = 512 * 1024;
#[cfg(debug_assertions)]
const DAEMON_WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;

#[cfg(target_os = "linux")]
fn disable_transparent_hugepages() {
    // SAFETY: `prctl(PR_SET_THP_DISABLE, ...)` is a C variadic syscall wrapper taking four
    // `libc::c_ulong` arguments on Linux (`va_arg(ap, unsigned long)` in musl). Passing explicit
    // `c_ulong` values avoids variadic ABI mismatch; kernel errors (e.g. older kernel/seccomp)
    // are benign and ignored.
    unsafe {
        let _ = libc::prctl(
            libc::PR_SET_THP_DISABLE,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
}

fn build_cli_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| {
            drop(std::io::Write::write_all(
                &mut std::io::stderr(),
                format!("error: failed to initialize Tokio CLI runtime: {err}\n").as_bytes(),
            ));
            std::process::exit(1);
        })
}

fn build_daemon_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(DAEMON_WORKER_STACK_BYTES)
        .max_blocking_threads(32)
        .enable_all()
        .build()
        .unwrap_or_else(|err| {
            drop(std::io::Write::write_all(
                &mut std::io::stderr(),
                format!("error: failed to initialize Tokio runtime: {err}\n").as_bytes(),
            ));
            std::process::exit(1);
        })
}

fn main() {
    let raw_argv = match collect_utf8_args(std::env::args_os()) {
        Ok(args) => args,
        Err((msg, code)) => {
            drop(std::io::Write::write_all(
                &mut std::io::stderr(),
                msg.as_bytes(),
            ));
            std::process::exit(code);
        }
    };

    match detect_dispatch_mode(&raw_argv) {
        DispatchMode::Cli { skip_second } => {
            #[cfg(unix)]
            restore_default_sigpipe();

            let mut cli_argv = Vec::with_capacity(raw_argv.len());
            cli_argv.push("keel".to_string());
            let start = if skip_second { 2 } else { 1 };
            cli_argv.extend_from_slice(&raw_argv[start..]);

            let rt = build_cli_runtime();
            if let Err(err) = rt.block_on(cli::run_cli(cli_argv)) {
                drop(std::io::Write::write_all(
                    &mut std::io::stderr(),
                    format!("{err}\n").as_bytes(),
                ));
                std::process::exit(1);
            }
        }
        DispatchMode::Daemon => {
            #[cfg(target_os = "linux")]
            disable_transparent_hugepages();

            let args = match DaemonCliArgs::try_parse_from(&raw_argv) {
                Ok(parsed) => parsed,
                Err(err) => {
                    let code = match err.kind() {
                        cli::CliErrorKind::DisplayHelp | cli::CliErrorKind::DisplayVersion => {
                            if let Err(io_err) = std::io::Write::write_all(
                                &mut std::io::stdout(),
                                err.to_string().as_bytes(),
                            ) && io_err.kind() != std::io::ErrorKind::BrokenPipe
                            {
                                std::process::exit(1);
                            }
                            0
                        }
                        cli::CliErrorKind::InvalidArgs => {
                            drop(std::io::Write::write_all(
                                &mut std::io::stderr(),
                                err.to_string().as_bytes(),
                            ));
                            2
                        }
                    };
                    std::process::exit(code);
                }
            };
            init_tracing(&args.log_level);

            let tun_name = if args.userspace_networking
                || args.tun.eq_ignore_ascii_case("disabled")
                || args.tun.eq_ignore_ascii_case("none")
            {
                None
            } else {
                Some(args.tun)
            };

            let daemon_args = daemon::DaemonArgs {
                state_dir: args.state_dir,
                socket_path: args.socket_path,
                tun_name,
                tun_mtu: args.mtu.unwrap_or(DEFAULT_TUN_MTU),
                wg_port: args.port,
                wg_port_pinned: args.port_pinned,
                preferred_derp: args.preferred_derp,
                metrics_listen: args.metrics_listen,
                metrics_token_file: args.metrics_token_file,
                allow_insecure_metrics_http: args.allow_insecure_metrics_http,
            };

            let rt = build_daemon_runtime();
            if let Err(err) = rt.block_on(daemon::run_daemon(daemon_args)) {
                tracing::error!(error = %err, "keelscaled exited with error");
                std::process::exit(1);
            }
        }
        #[cfg(feature = "derper")]
        DispatchMode::Derper { skip_count } => {
            #[cfg(target_os = "linux")]
            disable_transparent_hugepages();

            let mut derper_argv = Vec::with_capacity(raw_argv.len());
            derper_argv.push("keelscaled derper".to_string());
            if let Some(rest) = raw_argv.get(skip_count..) {
                derper_argv.extend_from_slice(rest);
            }

            let args = match DerperCliArgs::try_parse_from(&derper_argv) {
                Ok(parsed) => parsed,
                Err(err) => {
                    let code = match err.kind() {
                        cli::CliErrorKind::DisplayHelp | cli::CliErrorKind::DisplayVersion => {
                            if let Err(io_err) = std::io::Write::write_all(
                                &mut std::io::stdout(),
                                err.to_string().as_bytes(),
                            ) && io_err.kind() != std::io::ErrorKind::BrokenPipe
                            {
                                std::process::exit(1);
                            }
                            0
                        }
                        cli::CliErrorKind::InvalidArgs => {
                            drop(std::io::Write::write_all(
                                &mut std::io::stderr(),
                                err.to_string().as_bytes(),
                            ));
                            2
                        }
                    };
                    std::process::exit(code);
                }
            };
            init_tracing(&args.log_level);

            let rt = build_daemon_runtime();
            if let Err(err) = rt.block_on(derper::run_derper(args.config)) {
                tracing::error!(error = %err, "keelscaled derper exited with error");
                std::process::exit(1);
            }
        }
        #[cfg(not(feature = "derper"))]
        DispatchMode::Derper { .. } => {
            let (msg, code) = disabled_derper_feature_error();
            drop(std::io::Write::write_all(
                &mut std::io::stderr(),
                msg.as_bytes(),
            ));
            std::process::exit(code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busybox_argv0_dispatch_matches_daemon_and_cli() {
        assert_eq!(
            detect_dispatch_mode(&["/usr/local/bin/keel".into(), "status".into()]),
            DispatchMode::Cli { skip_second: false }
        );
        assert_eq!(
            detect_dispatch_mode(&[
                "/usr/local/bin/keelscaled".into(),
                "--port".into(),
                "41641".into()
            ]),
            DispatchMode::Daemon
        );
        assert_eq!(
            detect_dispatch_mode(&["keelscaled".into(), "cli".into(), "status".into()]),
            DispatchMode::Cli { skip_second: true }
        );
        assert_eq!(
            detect_dispatch_mode(&["keelscaled".into(), "status".into()]),
            DispatchMode::Cli { skip_second: false }
        );
        assert_eq!(
            detect_dispatch_mode(&[
                "/usr/local/bin/keelscaled".into(),
                "cleanup-net".into(),
                "--tun".into(),
                "tailscale0".into()
            ]),
            DispatchMode::Cli { skip_second: false }
        );
        assert_eq!(
            detect_dispatch_mode(&[
                "/usr/local/bin/keelscaled".into(),
                "derper".into(),
                "--cert-path".into(),
                "/c".into()
            ]),
            DispatchMode::Derper { skip_count: 2 }
        );
        assert_eq!(
            detect_dispatch_mode(&["keel".into(), "derper".into(), "--help".into()]),
            DispatchMode::Derper { skip_count: 2 }
        );
        assert_eq!(
            detect_dispatch_mode(&["keelscaled".into(), "cli".into(), "derper".into()]),
            DispatchMode::Derper { skip_count: 3 }
        );
        assert_eq!(
            detect_dispatch_mode(&["keel".into(), "help".into(), "derper".into()]),
            DispatchMode::Cli { skip_second: false }
        );
        assert_eq!(
            detect_dispatch_mode(&["/usr/local/bin/keel-derper".into(), "--version".into()]),
            DispatchMode::Derper { skip_count: 1 }
        );
        assert_eq!(
            detect_dispatch_mode(&[
                "keel-derper".into(),
                "derper".into(),
                "--cert-path".into(),
                "/c".into()
            ]),
            DispatchMode::Derper { skip_count: 2 }
        );
    }

    #[cfg(feature = "derper")]
    #[test]
    fn derper_cli_args_parse_defaults_overrides_and_errors() {
        let def = DerperCliArgs::try_parse_from([
            "keelscaled derper",
            "--cert-path",
            "/etc/derp/cert.pem",
            "--key-path=/etc/derp/key.pem",
        ])
        .unwrap();
        assert_eq!(def.config.listen, DEFAULT_DERPER_LISTEN);
        assert!(def.config.listen_v4_fallback);
        assert_eq!(def.config.stun_listen, Some(DEFAULT_DERPER_STUN_LISTEN));
        assert!(def.config.stun_v4_fallback);
        assert_eq!(def.config.cert_path, PathBuf::from("/etc/derp/cert.pem"));
        assert_eq!(def.config.key_path, PathBuf::from("/etc/derp/key.pem"));
        assert_eq!(
            def.config.server_key_path,
            PathBuf::from(DEFAULT_DERPER_SERVER_KEY_PATH)
        );
        assert_eq!(def.config.verify_socket, None);
        assert_eq!(def.config.authorized_keys_path, None);
        assert_eq!(def.log_level, "info");

        let custom = DerperCliArgs::try_parse_from([
            "keelscaled derper",
            "--listen=127.0.0.1:9443",
            "--stun-listen",
            "off",
            "--cert-path",
            "/c.pem",
            "--key-path",
            "/k.pem",
            "--server-key-path=/tmp/d.key",
            "--verify-socket",
            "/tmp/k.sock",
            "--authorized-keys-file=/etc/derper/authorized_keys",
            "--log-level=debug",
        ])
        .unwrap();
        assert_eq!(custom.config.listen, "127.0.0.1:9443".parse().unwrap());
        assert!(!custom.config.listen_v4_fallback);
        assert_eq!(custom.config.stun_listen, None);
        assert!(!custom.config.stun_v4_fallback);
        assert_eq!(custom.config.server_key_path, PathBuf::from("/tmp/d.key"));
        assert_eq!(
            custom.config.verify_socket,
            Some(PathBuf::from("/tmp/k.sock"))
        );
        assert_eq!(
            custom.config.authorized_keys_path,
            Some(PathBuf::from("/etc/derper/authorized_keys"))
        );
        assert_eq!(custom.log_level, "debug");

        let cleared = DerperCliArgs::try_parse_from([
            "keelscaled derper",
            "--cert-path",
            "/c.pem",
            "--key-path",
            "/k.pem",
            "--authorized-keys-file",
            "/tmp/a.keys",
            "--authorized-keys-file=none",
        ])
        .unwrap();
        assert_eq!(cleared.config.authorized_keys_path, None);

        let missing_cert =
            DerperCliArgs::try_parse_from(["keelscaled derper", "--key-path", "/k.pem"])
                .unwrap_err();
        assert_eq!(missing_cert.kind(), cli::CliErrorKind::InvalidArgs);

        let help = DerperCliArgs::try_parse_from(["keelscaled derper", "--help"]).unwrap_err();
        assert_eq!(help.kind(), cli::CliErrorKind::DisplayHelp);
        assert!(help.to_string().contains("--verify-socket"));
        assert!(help.to_string().contains("--authorized-keys-file"));
    }

    #[test]
    fn resolve_log_filter_handles_defaults_targets_empty_and_invalid() {
        use tracing::Level;

        const DAEMON_TARGET: &str = concat!(env!("CARGO_CRATE_NAME"), "::daemon");
        assert_eq!(DAEMON_TARGET, "keelscaled::daemon");

        let default_info = resolve_log_filter(None, "info");
        assert_eq!(default_info.default_level(), Some(LevelFilter::INFO));
        assert!(default_info.would_enable(DAEMON_TARGET, &Level::INFO));
        assert!(!default_info.would_enable(DAEMON_TARGET, &Level::DEBUG));

        let default_debug = resolve_log_filter(None, "debug");
        assert_eq!(default_debug.default_level(), Some(LevelFilter::DEBUG));

        let targeted = resolve_log_filter(
            Some("info, keelscaled = debug , ts_magicsock = trace"),
            "warn",
        );
        assert_eq!(targeted.default_level(), Some(LevelFilter::INFO));
        assert!(targeted.would_enable(DAEMON_TARGET, &Level::DEBUG));
        assert!(targeted.would_enable("ts_magicsock::sock", &Level::TRACE));
        assert!(targeted.would_enable("other_crate", &Level::INFO));
        assert!(!targeted.would_enable("other_crate", &Level::DEBUG));

        let reordered = resolve_log_filter(Some("keelscaled=debug, info"), "warn");
        assert_eq!(reordered.default_level(), Some(LevelFilter::INFO));
        assert!(reordered.would_enable(DAEMON_TARGET, &Level::DEBUG));
        assert!(reordered.would_enable("other_crate", &Level::INFO));

        let aliased = resolve_log_filter(
            Some("info,keelscale=debug,keelscale::resolv=trace,keelscale_engine=warn"),
            "warn",
        );
        assert!(aliased.would_enable(DAEMON_TARGET, &Level::DEBUG));
        assert!(aliased.would_enable("keelscaled::resolv", &Level::TRACE));
        assert!(aliased.would_enable("keelscale_engine::config", &Level::WARN));
        assert!(!aliased.would_enable("keelscale_engine::config", &Level::DEBUG));
        assert!(aliased.would_enable("other_crate", &Level::INFO));

        let target_only = resolve_log_filter(Some("keelscaled=debug"), "info");
        assert_eq!(target_only.default_level(), Some(LevelFilter::ERROR));
        assert!(target_only.would_enable(DAEMON_TARGET, &Level::DEBUG));
        assert!(target_only.would_enable("ts_runtime::control_runner", &Level::ERROR));
        assert!(!target_only.would_enable("ts_runtime::control_runner", &Level::WARN));
        assert!(!target_only.would_enable("ts_runtime::control_runner", &Level::INFO));

        let explicit_off = resolve_log_filter(Some("off,keelscaled=debug"), "info");
        assert_eq!(explicit_off.default_level(), Some(LevelFilter::OFF));
        assert!(explicit_off.would_enable(DAEMON_TARGET, &Level::DEBUG));
        assert!(!explicit_off.would_enable("ts_runtime::control_runner", &Level::ERROR));

        let uppercase_level = resolve_log_filter(Some("keelscaled=INFO"), "warn");
        assert!(uppercase_level.would_enable(DAEMON_TARGET, &Level::INFO));
        assert!(!uppercase_level.would_enable(DAEMON_TARGET, &Level::DEBUG));

        let trailing_comma = resolve_log_filter(Some("warn,"), "info");
        assert_eq!(trailing_comma.default_level(), Some(LevelFilter::WARN));

        for invalid in [
            "",
            "   ",
            ",",
            "info,,",
            "info,,debug",
            "=trace",
            "keelscaled=",
            "keelscaled=   ",
            "inf",
            "warning",
            "bogus",
            "info debug",
            "keelscaled=bogus",
            "keelscaled:daemon=debug",
            "a::b:c=info",
            "a::::b=info",
            "keelscaled[span]=debug",
            "keelscaled[{foo}]=trace",
            "[{foo}]=trace",
            "keelscaled=warn=debug",
            "bad target=debug",
            ":leading=debug",
            "trailing:=debug",
        ] {
            let fallback = resolve_log_filter(Some(invalid), "debug");
            assert_eq!(
                fallback.default_level(),
                Some(LevelFilter::DEBUG),
                "input: {invalid:?}"
            );
            assert!(
                fallback.would_enable(DAEMON_TARGET, &Level::ERROR),
                "input: {invalid:?}"
            );
            assert!(
                !fallback.would_enable("other_crate", &Level::TRACE),
                "input: {invalid:?}"
            );
        }

        let valid_rust_log_overrides_invalid_default = resolve_log_filter(Some("debug"), "inf");
        assert_eq!(
            valid_rust_log_overrides_invalid_default.default_level(),
            Some(LevelFilter::DEBUG)
        );

        let both_invalid = resolve_log_filter(Some("inf"), "warning");
        assert_eq!(both_invalid.default_level(), Some(LevelFilter::INFO));
        assert!(both_invalid.would_enable(DAEMON_TARGET, &Level::INFO));
    }

    #[test]
    fn daemon_cli_args_parse_defaults_flags_and_errors() {
        let def = DaemonCliArgs::try_parse_from(["keelscaled"]).unwrap();
        assert_eq!(def.state_dir, PathBuf::from(DEFAULT_STATE_DIR));
        assert_eq!(def.socket_path, PathBuf::from(DEFAULT_SOCKET_PATH));
        assert_eq!(def.tun, DEFAULT_TUN_NAME);
        assert_eq!(def.mtu, None);
        assert!(!def.userspace_networking);
        assert_eq!(def.port, DEFAULT_WG_PORT);
        assert!(
            !def.port_pinned,
            "omitted --port must keep port_pinned == false so ephemeral port hopping works by default"
        );
        assert_eq!(def.preferred_derp, None);
        assert_eq!(def.log_level, "info");

        let explicit_zero = DaemonCliArgs::try_parse_from(["keelscaled", "--port", "0"]).unwrap();
        assert_eq!(explicit_zero.port, 0);
        assert!(!explicit_zero.port_pinned, "--port 0 must not pin the port");

        let explicit_default =
            DaemonCliArgs::try_parse_from(["keelscaled", "--port", "41641"]).unwrap();
        assert_eq!(explicit_default.port, 41641);
        assert!(
            explicit_default.port_pinned,
            "explicit --port 41641 must set port_pinned == true"
        );

        let override_to_zero =
            DaemonCliArgs::try_parse_from(["keelscaled", "--port=41641", "--port=0"]).unwrap();
        assert_eq!(override_to_zero.port, 0);
        assert!(!override_to_zero.port_pinned);

        let custom = DaemonCliArgs::try_parse_from([
            "keelscaled",
            "--state-dir",
            "/tmp/ks",
            "--socket=/tmp/ks.sock",
            "--tun=none",
            "--userspace-networking",
            "--port=41642",
            "--preferred-derp",
            "901",
            "--log-level",
            "debug",
        ])
        .unwrap();
        assert_eq!(custom.state_dir, PathBuf::from("/tmp/ks"));
        assert_eq!(custom.socket_path, PathBuf::from("/tmp/ks.sock"));
        assert_eq!(custom.tun, "none");
        assert_eq!(custom.mtu, None);
        assert!(custom.userspace_networking);
        assert_eq!(custom.port, 41642);
        assert!(custom.port_pinned);
        assert_eq!(custom.preferred_derp, Some(901));
        assert_eq!(custom.log_level, "debug");

        for mtu_val in [1280u16, 1400, 1408] {
            let parsed = DaemonCliArgs::try_parse_from([
                "keelscaled",
                "--tun",
                "tailscale0",
                "--mtu",
                &mtu_val.to_string(),
            ])
            .unwrap();
            assert_eq!(parsed.mtu, Some(mtu_val));
        }
        assert_eq!(
            DaemonCliArgs::try_parse_from(["keelscaled", "--mtu=1408"])
                .unwrap()
                .mtu,
            Some(1408)
        );
        assert_eq!(
            DaemonCliArgs::try_parse_from([
                "keelscaled",
                "--userspace-networking",
                "--userspace-networking=false",
                "--mtu",
                "1400",
            ])
            .unwrap()
            .mtu,
            Some(1400)
        );
        for bad_mtu in [
            "0", "1279", "1409", "1420", "9000", "66816", "-1", "+1400", " 1400", "abc",
        ] {
            let err = DaemonCliArgs::try_parse_from(["keelscaled", "--mtu", bad_mtu]).unwrap_err();
            assert_eq!(
                err.kind(),
                cli::CliErrorKind::InvalidArgs,
                "bad mtu: {bad_mtu}"
            );
        }
        assert_eq!(
            DaemonCliArgs::try_parse_from(["keelscaled", "--mtu=-1"])
                .unwrap_err()
                .kind(),
            cli::CliErrorKind::InvalidArgs
        );
        for bad_combo in [
            vec!["keelscaled", "--userspace-networking", "--mtu", "1400"],
            vec!["keelscaled", "--mtu", "1400", "--userspace-networking"],
            vec!["keelscaled", "--tun=none", "--mtu=1400"],
            vec!["keelscaled", "--tun", "disabled", "--mtu", "1280"],
            vec![
                "keelscaled",
                "--tun=disabled",
                "--userspace-networking=false",
                "--mtu",
                "1400",
            ],
        ] {
            let err = DaemonCliArgs::try_parse_from(bad_combo.clone()).unwrap_err();
            assert_eq!(
                err.kind(),
                cli::CliErrorKind::InvalidArgs,
                "combo: {bad_combo:?}"
            );
        }

        let ver = DaemonCliArgs::try_parse_from(["keelscaled", "--version"]).unwrap_err();
        assert_eq!(ver.kind(), cli::CliErrorKind::DisplayVersion);
        assert!(ver.to_string().contains("keelscaled"));
        let help = DaemonCliArgs::try_parse_from(["keelscaled", "--help"]).unwrap_err();
        assert_eq!(help.kind(), cli::CliErrorKind::DisplayHelp);
        assert!(help.to_string().contains("--state-dir"));
        assert_eq!(
            DaemonCliArgs::try_parse_from(["keelscaled", "--bogus"])
                .unwrap_err()
                .kind(),
            cli::CliErrorKind::InvalidArgs
        );
        for good_tun in ["keel0", "utun8", "tun_0.1", "disabled", "none", "NONE"] {
            let parsed = DaemonCliArgs::try_parse_from(["keelscaled", "--tun", good_tun])
                .expect("valid --tun must parse");
            assert_eq!(parsed.tun, good_tun);
        }
        for bad_tun in [
            "",
            "keel%d",
            "10.0.0.1",
            "-keel0",
            ".hidden",
            "a..b",
            "../keel0",
            "iface with space",
            "too_long_tun_name_16",
        ] {
            let err = DaemonCliArgs::try_parse_from(["keelscaled", "--tun", bad_tun])
                .expect_err("invalid --tun must fail");
            assert_eq!(
                err.kind(),
                cli::CliErrorKind::InvalidArgs,
                "bad tun: {bad_tun}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn collect_utf8_args_rejects_invalid_utf8_without_panicking() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        let cli_err = collect_utf8_args([
            OsString::from("keel"),
            OsString::from("--socket"),
            OsString::from_vec(vec![0xff, 0xfe]),
        ])
        .unwrap_err();
        assert_eq!(cli_err.1, 1);
        assert!(cli_err.0.contains("invalid UTF-8"));

        let daemon_err = collect_utf8_args([
            OsString::from("keelscaled"),
            OsString::from("--state-dir"),
            OsString::from_vec(vec![0x80]),
        ])
        .unwrap_err();
        assert_eq!(daemon_err.1, 2);
        assert!(daemon_err.0.contains("invalid UTF-8"));
    }

    #[test]
    fn detect_dispatch_mode_recognizes_all_cli_subcommands_via_keelscaled_argv0() {
        for subcmd in [
            "up",
            "down",
            "set",
            "status",
            "netcheck",
            "ping",
            "path",
            "ip",
            "whois",
            "debug",
            "migrate-state",
            "cleanup-net",
            "version",
            "help",
        ] {
            let mode = detect_dispatch_mode(&[
                "/usr/local/bin/keelscaled".to_string(),
                subcmd.to_string(),
            ]);
            assert_eq!(
                mode,
                DispatchMode::Cli { skip_second: false },
                "subcommand {subcmd} must dispatch in CLI mode"
            );
        }
        assert_eq!(
            detect_dispatch_mode(&["/usr/local/bin/keelscaled".to_string()]),
            DispatchMode::Daemon
        );
    }

    #[test]
    fn v098_daemon_and_derper_cli_parse_metrics_flags_and_reject_raw_metrics_token() {
        let d = DaemonCliArgs::try_parse_from([
            "keelscaled",
            "--metrics-listen",
            "127.0.0.1:9092",
            "--metrics-token-file",
            "/etc/keelscale/metrics.token",
            "--allow-insecure-metrics-http",
        ])
        .unwrap();
        assert_eq!(
            d.metrics_listen,
            Some("127.0.0.1:9092".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(
            d.metrics_token_file,
            Some(PathBuf::from("/etc/keelscale/metrics.token"))
        );
        assert!(d.allow_insecure_metrics_http);

        let d_off = DaemonCliArgs::try_parse_from([
            "keelscaled",
            "--metrics-listen=127.0.0.1:9092",
            "--metrics-listen=off",
            "--metrics-token-file=none",
            "--allow-insecure-metrics-http=false",
        ])
        .unwrap();
        assert_eq!(d_off.metrics_listen, None);
        assert_eq!(d_off.metrics_token_file, None);
        assert!(!d_off.allow_insecure_metrics_http);

        for raw_tok_argv in [
            vec!["keelscaled", "--metrics-token", "supersecretvalue1234"],
            vec!["keelscaled", "--metrics-token=supersecretvalue1234"],
        ] {
            let err = DaemonCliArgs::try_parse_from(raw_tok_argv).unwrap_err();
            assert_eq!(err.kind(), cli::CliErrorKind::InvalidArgs);
            assert!(err.to_string().contains("--metrics-token-file"));
        }

        #[cfg(feature = "derper")]
        {
            let derp = DerperCliArgs::try_parse_from([
                "keel-derper",
                "--cert-path",
                "/etc/derper/cert.pem",
                "--key-path",
                "/etc/derper/key.pem",
                "--metrics-listen",
                "[::1]:9093",
                "--metrics-token-file",
                "/etc/derper/metrics.token",
                "--allow-insecure-metrics-http=true",
            ])
            .unwrap();
            assert_eq!(
                derp.config.metrics_listen,
                Some("[::1]:9093".parse::<SocketAddr>().unwrap())
            );
            assert_eq!(
                derp.config.metrics_token_file,
                Some(PathBuf::from("/etc/derper/metrics.token"))
            );
            assert!(derp.config.allow_insecure_metrics_http);

            let derp_raw_err = DerperCliArgs::try_parse_from([
                "keel-derper",
                "--cert-path",
                "/etc/derper/cert.pem",
                "--key-path",
                "/etc/derper/key.pem",
                "--metrics-token=supersecretvalue1234",
            ])
            .unwrap_err();
            assert_eq!(derp_raw_err.kind(), cli::CliErrorKind::InvalidArgs);
            assert!(derp_raw_err.to_string().contains("--metrics-token-file"));
        }
    }

    #[test]
    fn warn_if_static_log_level_clamped_and_disabled_derper_exit_code() {
        assert!(
            warn_if_static_log_level_clamped(LevelFilter::DEBUG, LevelFilter::INFO)
                .is_some_and(|msg| msg.contains("debug-logs"))
        );
        assert!(
            warn_if_static_log_level_clamped(LevelFilter::TRACE, LevelFilter::INFO)
                .is_some_and(|msg| msg.contains("debug-logs"))
        );
        assert_eq!(
            warn_if_static_log_level_clamped(LevelFilter::INFO, LevelFilter::INFO),
            None
        );
        assert_eq!(
            warn_if_static_log_level_clamped(LevelFilter::DEBUG, LevelFilter::DEBUG),
            None
        );

        let (msg, code) = disabled_derper_feature_error();
        assert_eq!(code, 2);
        assert!(msg.contains("built without 'derper' feature"));
    }

    #[test]
    fn release_static_max_level_respects_debug_logs_feature() {
        if !cfg!(debug_assertions) {
            if cfg!(feature = "slim-logs") {
                assert_eq!(
                    tracing::level_filters::STATIC_MAX_LEVEL,
                    LevelFilter::INFO,
                    "slim-logs feature must clamp STATIC_MAX_LEVEL to INFO"
                );
            } else {
                assert_eq!(
                    tracing::level_filters::STATIC_MAX_LEVEL,
                    LevelFilter::DEBUG,
                    "omitting slim-logs (e.g. --no-default-features --features debug-logs) must keep STATIC_MAX_LEVEL == DEBUG in release profile"
                );
            }
        }
    }
}
