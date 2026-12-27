//! CLI argument parser and command runner for `keel-control` (`serve`, `check`, `export-headscale`).

use std::{
    fmt, fs,
    io::{Read as _, Write as _},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use crate::{
    sys::{ensure_safe_key_parent, write_private_file_atomic},
    tls::{read_regular_limited, read_stamp},
};

use super::{
    ControlConfig, load_manifest_file,
    manifest::{TailnetManifest, export_from_headscale},
    persist::default_state_path_for_noise_key,
    policy::check_manifest_with_summary,
};

/// Exit/output classification for CLI parsing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliErrorKind {
    /// Print `--help` output to stdout and exit `0`.
    DisplayHelp,
    /// Print `--version` output to stdout and exit `0`.
    DisplayVersion,
    /// Print error diagnostic to stderr and exit `2`.
    InvalidArgs,
}

/// Structured CLI argument parsing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliParseError {
    kind: CliErrorKind,
    message: String,
}

impl CliParseError {
    pub fn kind(&self) -> CliErrorKind {
        self.kind
    }

    pub fn help(msg: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::DisplayHelp,
            message: msg.into(),
        }
    }

    pub fn version(msg: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::DisplayVersion,
            message: msg.into(),
        }
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::InvalidArgs,
            message: msg.into(),
        }
    }
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliParseError {}

fn split_opt(tok: &str) -> (&str, Option<&str>) {
    if tok.starts_with("--")
        && let Some((k, v)) = tok.split_once('=')
    {
        return (k, Some(v));
    }
    (tok, None)
}

fn redact_potential_secret_arg(tok: &str) -> String {
    if tok.starts_with("--")
        && let Some((k, _)) = tok.split_once('=')
    {
        let lower = k.to_ascii_lowercase();
        if lower.contains("token")
            || lower.contains("secret")
            || lower.contains("key")
            || lower.contains("pass")
        {
            return format!("{k}=<redacted>");
        }
    }
    tok.to_string()
}

fn take_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&str>,
) -> Result<String, CliParseError> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    *idx += 1;
    let Some(val) = args.get(*idx) else {
        return Err(CliParseError::invalid(format!(
            "error: a value is required for '{flag}' but none was supplied\n"
        )));
    };
    if val.starts_with('-') && val != "-" {
        return Err(CliParseError::invalid(format!(
            "error: unexpected argument '{val}' found while expecting a value for '{flag}'\n"
        )));
    }
    Ok(val.clone())
}

fn parse_bool_flag(flag: &str, inline: Option<&str>) -> Result<bool, CliParseError> {
    match inline {
        None => Ok(true),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(CliParseError::invalid(format!(
            "error: invalid value '{other}' for '{flag}': expected true or false\n"
        ))),
    }
}

const DEFAULT_CONTROL_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8443);
#[cfg(target_os = "freebsd")]
const DEFAULT_NOISE_KEY_PATH: &str = "/var/db/keelscale/control-noise.key";
#[cfg(not(target_os = "freebsd"))]
const DEFAULT_NOISE_KEY_PATH: &str = "/var/lib/keelscale/control-noise.key";
const DEFAULT_EXPORT_DOMAIN: &str = "keel.internal";
const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;

pub const CONTROL_HELP: &str = "\
Keelscale standalone zero-database declarative (GitOps) TS2021 control plane

Usage:
  keel-control [serve] --manifest <PATH> [--cert-path <PATH> --key-path <PATH> | --allow-insecure-http] [OPTIONS]
  keel-control check --manifest <PATH|-> [--json]
  keel-control export-headscale --nodes-json <PATH|-> [--policy <PATH>] [--derp-file <PATH>] [--domain <DOMAIN>] [--out <PATH|->]
  keel-control users list [--manifest <PATH>] [--json]
  keel-control users create <NAME> [--manifest <PATH>] [--display-name <TEXT>] [--id <ID>] [--json]
  keel-control preauthkeys create --user <USER> [--manifest <PATH>] [--reusable] [--ephemeral] [--tags tag:a,tag:b] [--expiration 24h] [--json]
  keel-control preauthkeys list [--manifest <PATH>] [--json]
  keel-control nodes list [--manifest <PATH>] [--state-file <PATH>] [--noise-key-path <PATH>] [--json]
  keel-control nodes delete <ID...> [--manifest <PATH>]
  keel-control nodes approve-routes --identifier <ID> <ROUTE...> [--manifest <PATH>]
  keel-control policy set -f <POLICY_HUJSON> [--manifest <PATH>]
  keel-control status [--manifest <PATH>] [--state-file <PATH>] [--noise-key-path <PATH>] [--json]
  keel-control health [--manifest <PATH>] [--state-file <PATH>] [--noise-key-path <PATH>]

Subcommands:
  serve             Run the TS2021 Noise_IK + HTTP/2 control server (default when flags are given)
  check             Validate a tailnet.hujson / policy.hujson manifest and run declarative ACL tests
  export-headscale  Export Headscale nodes + policy + derp.yaml into a zero-reauth tailnet.hujson

Serve Options:
      --manifest <PATH>             Declarative tailnet.hujson regular file (SIGHUP/30s live reload)
      --listen <ADDR>               TCP HTTPS/HTTP listen address [default: [::]:8443]
      --cert-path <PATH>            PEM TLS certificate chain regular file (SIGHUP/30s reload)
      --key-path <PATH>             PEM TLS private key regular file (SIGHUP/30s reload)
      --allow-insecure-http         Allow outer plaintext HTTP (/key & /ts2021; /machine/* stays Noise_IK)
      --noise-key-path <PATH>       Persistent 0600 Noise server key [default: /var/lib/keelscale/control-noise.key]
      --state-file <PATH|none>      Persistent 0600 dynamic-node & binding state [default: <noise-key-stem>-state.json]
      --authorized-keys-out <PATH>  Atomically write allowed `nodekey:<hex>` file for keel-derper
      --derper-pid-file <PATH>      Optional keel-derper PID file to SIGHUP on authorized-keys updates
      --public-url <URL>            Optional external HTTPS base URL for off-Noise HA PingRequest callbacks
      --metrics-listen <ADDR|none>  Optional isolated Prometheus /metrics listener (HTTP on loopback; TLS on non-loopback unless --allow-insecure-http)
      --metrics-token-file <PATH>   Optional 0600 Bearer token file for /metrics (required on non-loopback)
      --log-level <LOG_LEVEL>       Tracing log level filter [default: info]
  -h, --help                        Print help
  -V, --version                     Print version
";

pub const CONTROL_CHECK_HELP: &str = "\
Validate a declarative tailnet.hujson (or policy.hujson) and run embedded ACL tests against BartFilter

Usage: keel-control check --manifest <PATH|-> [--json]

Options:
      --manifest <PATH|->  Path to tailnet.hujson / policy.hujson, or `-` for stdin
      --json               Emit machine-readable JSON validation summary
  -h, --help               Print help
";

pub const CONTROL_EXPORT_HELP: &str = "\
Convert Headscale `nodes list -o json` (+ optional policy.hujson & derp.yaml) into tailnet.hujson

Usage: keel-control export-headscale --nodes-json <PATH|-> [OPTIONS]

Options:
      --nodes-json <PATH|->  Path to `headscale nodes list -o json` output, or `-` for stdin
      --policy <PATH>        Optional Headscale policy.hujson file
      --derp-file <PATH>     Optional Headscale derp.yaml or DERP JSON file
      --domain <DOMAIN>      Tailnet MagicDNS base domain [default: keel.internal]
      --out <PATH|->         Output file path (written 0600) or `-` for stdout [default: -]
  -h, --help                 Print help
";

#[derive(Debug, PartialEq, Eq)]
pub enum ControlCommand {
    Serve {
        config: ControlConfig,
        log_level: String,
    },
    Check {
        manifest_path: PathBuf,
        json: bool,
    },
    ExportHeadscale {
        nodes_json: PathBuf,
        policy: Option<PathBuf>,
        derp_file: Option<PathBuf>,
        domain: String,
        out: Option<PathBuf>,
    },
    UsersList {
        manifest: PathBuf,
        json: bool,
    },
    UsersCreate {
        manifest: PathBuf,
        name: String,
        display_name: Option<String>,
        id: Option<i64>,
        json: bool,
    },
    PreauthkeysCreate {
        manifest: PathBuf,
        user: String,
        reusable: bool,
        ephemeral: bool,
        tags: Vec<String>,
        expiration_secs: Option<i64>,
        json: bool,
    },
    PreauthkeysList {
        manifest: PathBuf,
        state_file: Option<PathBuf>,
        noise_key: PathBuf,
        json: bool,
    },
    NodesList {
        manifest: PathBuf,
        state_file: Option<PathBuf>,
        noise_key: PathBuf,
        json: bool,
    },
    NodesDelete {
        manifest: PathBuf,
        ids: Vec<i64>,
        state_file: Option<PathBuf>,
        noise_key: PathBuf,
    },
    NodesApproveRoutes {
        manifest: PathBuf,
        id: i64,
        routes: Vec<String>,
        state_file: Option<PathBuf>,
        noise_key: PathBuf,
    },
    PolicySet {
        manifest: PathBuf,
        policy: PathBuf,
    },
    Status {
        manifest: PathBuf,
        state_file: Option<PathBuf>,
        noise_key: PathBuf,
        json: bool,
    },
    Health {
        manifest: PathBuf,
        state_file: Option<PathBuf>,
        noise_key: PathBuf,
    },
}

impl ControlCommand {
    pub fn try_parse_from<I, T>(iter: I) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let args: Vec<String> = iter.into_iter().map(|s| s.as_ref().to_string()).collect();
        let Some(first) = args.get(1).map(String::as_str) else {
            return Err(CliParseError::help(CONTROL_HELP));
        };
        match first {
            "-h" | "--help" | "help" => match args.get(2).map(String::as_str) {
                Some("check") => Err(CliParseError::help(CONTROL_CHECK_HELP)),
                Some("export-headscale") => Err(CliParseError::help(CONTROL_EXPORT_HELP)),
                _ => Err(CliParseError::help(CONTROL_HELP)),
            },
            "-V" | "--version" => Err(CliParseError::version(format!(
                "keel-control {}\n",
                env!("CARGO_PKG_VERSION")
            ))),
            "check" => parse_check_args(&args[2..]),
            "export-headscale" => parse_export_args(&args[2..]),
            "users" => parse_users_args(&args[2..]),
            "preauthkeys" => parse_preauthkeys_args(&args[2..]),
            "nodes" => parse_nodes_args(&args[2..]),
            "policy" => parse_policy_args(&args[2..]),
            "status" => parse_status_args(&args[2..], false),
            "health" => parse_status_args(&args[2..], true),
            "serve" => parse_serve_args(&args[2..]),
            other if other.starts_with('-') => parse_serve_args(&args[1..]),
            other => Err(CliParseError::invalid(format!(
                "error: unknown control subcommand '{other}'\n\n{CONTROL_HELP}"
            ))),
        }
    }
}

fn parse_serve_args(slice: &[String]) -> Result<ControlCommand, CliParseError> {
    let mut args = Vec::with_capacity(slice.len() + 1);
    args.push("serve".to_string());
    args.extend_from_slice(slice);

    let mut listen = DEFAULT_CONTROL_LISTEN;
    let mut listen_v4_fallback = true;
    let mut manifest_path: Option<PathBuf> = None;
    let mut noise_key_path = PathBuf::from(DEFAULT_NOISE_KEY_PATH);
    let mut explicit_state_path: Option<Option<PathBuf>> = None;
    let mut cert_path: Option<PathBuf> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut allow_insecure_http = false;
    let mut authorized_keys_out: Option<PathBuf> = None;
    let mut derper_pid_file: Option<PathBuf> = None;
    let mut public_url: Option<String> = None;
    let mut metrics_listen: Option<SocketAddr> = None;
    let mut metrics_token_file: Option<PathBuf> = None;
    let mut log_level = "info".to_string();

    let mut idx = 1usize;
    while idx < args.len() {
        let tok = &args[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_HELP));
        }
        if tok == "-V" || tok == "--version" {
            return Err(CliParseError::version(format!(
                "keel-control {}\n",
                env!("CARGO_PKG_VERSION")
            )));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--manifest" => {
                manifest_path = Some(PathBuf::from(take_value(
                    &args,
                    &mut idx,
                    "--manifest",
                    inline,
                )?));
            }
            "--listen" => {
                let raw = take_value(&args, &mut idx, "--listen", inline)?;
                listen = raw.parse::<SocketAddr>().map_err(|e| {
                    CliParseError::invalid(format!(
                        "error: invalid value '{raw}' for '--listen <ADDR>': {e}\n"
                    ))
                })?;
                listen_v4_fallback = false;
            }
            "--cert-path" => {
                cert_path = Some(PathBuf::from(take_value(
                    &args,
                    &mut idx,
                    "--cert-path",
                    inline,
                )?));
            }
            "--key-path" => {
                key_path = Some(PathBuf::from(take_value(
                    &args,
                    &mut idx,
                    "--key-path",
                    inline,
                )?));
            }
            "--allow-insecure-http" => {
                allow_insecure_http = parse_bool_flag("--allow-insecure-http", inline)?;
            }
            "--noise-key-path" => {
                noise_key_path =
                    PathBuf::from(take_value(&args, &mut idx, "--noise-key-path", inline)?);
            }
            "--state-file" => {
                let raw = take_value(&args, &mut idx, "--state-file", inline)?;
                if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                    explicit_state_path = Some(None);
                } else {
                    explicit_state_path = Some(Some(PathBuf::from(raw)));
                }
            }
            "--authorized-keys-out" => {
                let raw = take_value(&args, &mut idx, "--authorized-keys-out", inline)?;
                if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                    authorized_keys_out = None;
                } else {
                    authorized_keys_out = Some(PathBuf::from(raw));
                }
            }
            "--derper-pid-file" => {
                let raw = take_value(&args, &mut idx, "--derper-pid-file", inline)?;
                if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
                    derper_pid_file = None;
                } else {
                    derper_pid_file = Some(PathBuf::from(raw));
                }
            }
            "--public-url" => {
                let raw = take_value(&args, &mut idx, "--public-url", inline)?;
                if raw.eq_ignore_ascii_case("none") || raw.is_empty() {
                    public_url = None;
                } else {
                    super::validate_public_url(&raw).map_err(|e| {
                        CliParseError::invalid(format!("error: {e}\n\n{CONTROL_HELP}"))
                    })?;
                    public_url = Some(raw);
                }
            }
            "--metrics-listen" => {
                let raw = take_value(&args, &mut idx, "--metrics-listen", inline)?;
                if raw.eq_ignore_ascii_case("none")
                    || raw.eq_ignore_ascii_case("off")
                    || raw.is_empty()
                {
                    metrics_listen = None;
                } else {
                    let parsed = raw.parse::<SocketAddr>().map_err(|e| {
                        CliParseError::invalid(format!(
                            "error: invalid value '{raw}' for '--metrics-listen <ADDR|none>': {e}\n"
                        ))
                    })?;
                    metrics_listen = Some(parsed);
                }
            }
            "--metrics-token-file" => {
                let raw = take_value(&args, &mut idx, "--metrics-token-file", inline)?;
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("none")
                    || trimmed.eq_ignore_ascii_case("off")
                {
                    return Err(CliParseError::invalid(format!(
                        "error: '--metrics-token-file <PATH>' requires a non-empty regular file path; omit the flag when not using a token file\n\n{CONTROL_HELP}"
                    )));
                }
                metrics_token_file = Some(PathBuf::from(raw));
            }
            "--metrics-token" => {
                return Err(CliParseError::invalid(format!(
                    "error: '--metrics-token' is refused so secrets never leak in process arguments; use '--metrics-token-file <PATH>' (mode 0600) or 'KEEL_CONTROL_METRICS_TOKEN'\n\n{CONTROL_HELP}"
                )));
            }
            "--log-level" => {
                log_level = take_value(&args, &mut idx, "--log-level", inline)?;
            }
            _ => {
                let safe_tok = redact_potential_secret_arg(tok);
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{safe_tok}' found\n\n{CONTROL_HELP}"
                )));
            }
        }
        idx += 1;
    }

    let Some(manifest_path) = manifest_path else {
        return Err(CliParseError::invalid(format!(
            "error: '--manifest <PATH>' is required\n\n{CONTROL_HELP}"
        )));
    };
    let tls_cert_and_key = match (cert_path, key_path) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => {
            if !allow_insecure_http {
                return Err(CliParseError::invalid(format!(
                    "error: '--cert-path <PATH>' and '--key-path <PATH>' are required unless '--allow-insecure-http' is set\n\n{CONTROL_HELP}"
                )));
            }
            None
        }
        _ => {
            return Err(CliParseError::invalid(format!(
                "error: '--cert-path' and '--key-path' must be provided together\n\n{CONTROL_HELP}"
            )));
        }
    };

    let state_path = match explicit_state_path {
        Some(custom) => custom,
        None => Some(default_state_path_for_noise_key(&noise_key_path)),
    };

    Ok(ControlCommand::Serve {
        config: ControlConfig {
            listen,
            listen_v4_fallback,
            manifest_path,
            noise_key_path,
            state_path,
            tls_cert_and_key,
            allow_insecure_http,
            authorized_keys_out,
            derper_pid_file,
            public_url,
            metrics_listen,
            metrics_token_file,
        },
        log_level,
    })
}

fn parse_check_args(slice: &[String]) -> Result<ControlCommand, CliParseError> {
    let mut args = Vec::with_capacity(slice.len() + 1);
    args.push("check".to_string());
    args.extend_from_slice(slice);

    let mut manifest_path: Option<PathBuf> = None;
    let mut json = false;
    let mut idx = 1usize;
    while idx < args.len() {
        let tok = &args[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_CHECK_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--manifest" | "-f" => {
                manifest_path = Some(PathBuf::from(take_value(&args, &mut idx, flag, inline)?));
            }
            "--json" => {
                json = parse_bool_flag("--json", inline)?;
            }
            other if (!other.starts_with('-') || other == "-") && manifest_path.is_none() => {
                manifest_path = Some(PathBuf::from(other));
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n\n{CONTROL_CHECK_HELP}"
                )));
            }
        }
        idx += 1;
    }
    let Some(manifest_path) = manifest_path else {
        return Err(CliParseError::invalid(format!(
            "error: '--manifest <PATH|->' is required\n\n{CONTROL_CHECK_HELP}"
        )));
    };
    Ok(ControlCommand::Check {
        manifest_path,
        json,
    })
}

fn parse_export_args(slice: &[String]) -> Result<ControlCommand, CliParseError> {
    let mut args = Vec::with_capacity(slice.len() + 1);
    args.push("export-headscale".to_string());
    args.extend_from_slice(slice);

    let mut nodes_json: Option<PathBuf> = None;
    let mut policy: Option<PathBuf> = None;
    let mut derp_file: Option<PathBuf> = None;
    let mut domain = DEFAULT_EXPORT_DOMAIN.to_string();
    let mut out: Option<PathBuf> = None;

    let mut idx = 1usize;
    while idx < args.len() {
        let tok = &args[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_EXPORT_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--nodes-json" => {
                nodes_json = Some(PathBuf::from(take_value(
                    &args,
                    &mut idx,
                    "--nodes-json",
                    inline,
                )?));
            }
            "--policy" => {
                policy = Some(PathBuf::from(take_value(
                    &args, &mut idx, "--policy", inline,
                )?));
            }
            "--derp-file" => {
                derp_file = Some(PathBuf::from(take_value(
                    &args,
                    &mut idx,
                    "--derp-file",
                    inline,
                )?));
            }
            "--domain" => {
                domain = take_value(&args, &mut idx, "--domain", inline)?;
            }
            "--out" => {
                let raw = take_value(&args, &mut idx, "--out", inline)?;
                if raw == "-" {
                    out = None;
                } else {
                    out = Some(PathBuf::from(raw));
                }
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n\n{CONTROL_EXPORT_HELP}"
                )));
            }
        }
        idx += 1;
    }

    let Some(nodes_json) = nodes_json else {
        return Err(CliParseError::invalid(format!(
            "error: '--nodes-json <PATH|->' is required\n\n{CONTROL_EXPORT_HELP}"
        )));
    };
    Ok(ControlCommand::ExportHeadscale {
        nodes_json,
        policy,
        derp_file,
        domain,
        out,
    })
}

fn default_admin_manifest() -> PathBuf {
    std::env::var_os("KEEL_CONTROL_MANIFEST")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(crate::admin::DEFAULT_ADMIN_MANIFEST))
}

fn admin_duration_secs(raw: &str) -> Result<i64, CliParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliParseError::invalid("error: empty duration\n"));
    }
    let (digits, mult) = match trimmed.as_bytes().last().copied() {
        Some(b's') => (&trimmed[..trimmed.len() - 1], 1i64),
        Some(b'm') => (&trimmed[..trimmed.len() - 1], 60),
        Some(b'h') => (&trimmed[..trimmed.len() - 1], 3600),
        Some(b'd') => (&trimmed[..trimmed.len() - 1], 86_400),
        _ => (trimmed, 1),
    };
    let n = digits.parse::<i64>().map_err(|_| {
        CliParseError::invalid(format!(
            "error: invalid duration '{raw}': expected e.g. 30m, 12h, or 7d\n"
        ))
    })?;
    n.checked_mul(mult)
        .filter(|v| *v > 0)
        .ok_or_else(|| CliParseError::invalid(format!("error: duration '{raw}' out of range\n")))
}

fn parse_users_args(slice: &[String]) -> Result<ControlCommand, CliParseError> {
    let Some(sub) = slice.first().map(String::as_str) else {
        return Err(CliParseError::invalid(
            "error: 'users' requires 'list' or 'create'\n",
        ));
    };
    let mut manifest = default_admin_manifest();
    let mut json = false;
    let mut name: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut id: Option<i64> = None;
    let mut idx = 1usize;
    while idx < slice.len() {
        let tok = &slice[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--manifest" | "-m" => {
                manifest = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--json" => json = parse_bool_flag("--json", inline)?,
            "--display-name" => {
                display_name = Some(take_value(slice, &mut idx, "--display-name", inline)?);
            }
            "--id" => {
                let raw = take_value(slice, &mut idx, "--id", inline)?;
                id = Some(raw.parse::<i64>().map_err(|_| {
                    CliParseError::invalid(format!("error: invalid user id '{raw}'\n"))
                })?);
            }
            other if !other.starts_with('-') && sub == "create" && name.is_none() => {
                name = Some(other.to_string());
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n"
                )));
            }
        }
        idx += 1;
    }
    match sub {
        "list" => Ok(ControlCommand::UsersList { manifest, json }),
        "create" => {
            let Some(name) = name else {
                return Err(CliParseError::invalid(
                    "error: 'users create' requires <NAME>\n",
                ));
            };
            Ok(ControlCommand::UsersCreate {
                manifest,
                name,
                display_name,
                id,
                json,
            })
        }
        other => Err(CliParseError::invalid(format!(
            "error: unknown users subcommand '{other}'\n"
        ))),
    }
}

fn parse_preauthkeys_args(slice: &[String]) -> Result<ControlCommand, CliParseError> {
    let Some(sub) = slice.first().map(String::as_str) else {
        return Err(CliParseError::invalid(
            "error: 'preauthkeys' requires 'list' or 'create'\n",
        ));
    };
    let mut manifest = default_admin_manifest();
    let mut state_file: Option<PathBuf> = None;
    let mut noise_key = PathBuf::from(DEFAULT_NOISE_KEY_PATH);
    let mut json = false;
    let mut user: Option<String> = None;
    let mut reusable = false;
    let mut ephemeral = false;
    let mut tags = Vec::new();
    let mut expiration: Option<i64> = None;
    let mut idx = 1usize;
    while idx < slice.len() {
        let tok = &slice[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--manifest" | "-m" => {
                manifest = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--state-file" => {
                state_file = Some(PathBuf::from(take_value(slice, &mut idx, flag, inline)?));
            }
            "--noise-key-path" => {
                noise_key = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--json" => json = parse_bool_flag("--json", inline)?,
            "--user" | "-u" => {
                user = Some(take_value(slice, &mut idx, flag, inline)?);
            }
            "--reusable" => reusable = parse_bool_flag("--reusable", inline)?,
            "--ephemeral" => ephemeral = parse_bool_flag("--ephemeral", inline)?,
            "--tags" | "-t" => {
                let raw = take_value(slice, &mut idx, flag, inline)?;
                for t in raw.split(',') {
                    let t = t.trim();
                    if !t.is_empty() {
                        tags.push(t.to_string());
                    }
                }
            }
            "--expiration" | "-e" => {
                let raw = take_value(slice, &mut idx, flag, inline)?;
                expiration = Some(admin_duration_secs(&raw)?);
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n"
                )));
            }
        }
        idx += 1;
    }
    match sub {
        "list" => Ok(ControlCommand::PreauthkeysList {
            manifest,
            state_file,
            noise_key,
            json,
        }),
        "create" => {
            let Some(user) = user else {
                return Err(CliParseError::invalid(
                    "error: 'preauthkeys create' requires --user <USER>\n",
                ));
            };
            Ok(ControlCommand::PreauthkeysCreate {
                manifest,
                user,
                reusable,
                ephemeral,
                tags,
                expiration_secs: expiration.or(Some(3600)),
                json,
            })
        }
        other => Err(CliParseError::invalid(format!(
            "error: unknown preauthkeys subcommand '{other}'\n"
        ))),
    }
}

fn parse_nodes_args(slice: &[String]) -> Result<ControlCommand, CliParseError> {
    let Some(sub) = slice.first().map(String::as_str) else {
        return Err(CliParseError::invalid(
            "error: 'nodes' requires 'list', 'delete', or 'approve-routes'\n",
        ));
    };
    let mut manifest = default_admin_manifest();
    let mut state_file: Option<PathBuf> = None;
    let mut noise_key = PathBuf::from(DEFAULT_NOISE_KEY_PATH);
    let mut json = false;
    let mut ids: Vec<i64> = Vec::new();
    let mut routes: Vec<String> = Vec::new();
    let mut identifier: Option<i64> = None;
    let mut idx = 1usize;
    while idx < slice.len() {
        let tok = &slice[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--manifest" | "-m" => {
                manifest = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--state-file" => {
                state_file = Some(PathBuf::from(take_value(slice, &mut idx, flag, inline)?));
            }
            "--noise-key-path" => {
                noise_key = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--json" => json = parse_bool_flag("--json", inline)?,
            "--identifier" | "-i" => {
                let raw = take_value(slice, &mut idx, flag, inline)?;
                identifier = Some(raw.parse::<i64>().map_err(|_| {
                    CliParseError::invalid(format!("error: invalid node id '{raw}'\n"))
                })?);
            }
            "--routes" | "-r" => {
                let raw = take_value(slice, &mut idx, flag, inline)?;
                for r in raw.split(',') {
                    let r = r.trim();
                    if !r.is_empty() {
                        routes.push(r.to_string());
                    }
                }
            }
            other if !other.starts_with('-') => {
                if sub == "delete" {
                    ids.push(other.parse::<i64>().map_err(|_| {
                        CliParseError::invalid(format!("error: invalid node id '{other}'\n"))
                    })?);
                } else if sub == "approve-routes" {
                    routes.push(other.to_string());
                } else {
                    return Err(CliParseError::invalid(format!(
                        "error: unexpected argument '{tok}' found\n"
                    )));
                }
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n"
                )));
            }
        }
        idx += 1;
    }
    match sub {
        "list" => Ok(ControlCommand::NodesList {
            manifest,
            state_file,
            noise_key,
            json,
        }),
        "delete" => {
            if ids.is_empty() {
                ids.extend(identifier);
            }
            Ok(ControlCommand::NodesDelete {
                manifest,
                ids,
                state_file,
                noise_key,
            })
        }
        "approve-routes" => {
            let Some(id) = identifier else {
                return Err(CliParseError::invalid(
                    "error: 'nodes approve-routes' requires --identifier <ID>\n",
                ));
            };
            Ok(ControlCommand::NodesApproveRoutes {
                manifest,
                id,
                routes,
                state_file,
                noise_key,
            })
        }
        other => Err(CliParseError::invalid(format!(
            "error: unknown nodes subcommand '{other}'\n"
        ))),
    }
}

fn parse_policy_args(slice: &[String]) -> Result<ControlCommand, CliParseError> {
    let Some(sub) = slice.first().map(String::as_str) else {
        return Err(CliParseError::invalid("error: 'policy' requires 'set'\n"));
    };
    if sub != "set" {
        return Err(CliParseError::invalid(format!(
            "error: unknown policy subcommand '{sub}'\n"
        )));
    }
    let mut manifest = default_admin_manifest();
    let mut policy: Option<PathBuf> = None;
    let mut idx = 1usize;
    while idx < slice.len() {
        let tok = &slice[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--manifest" | "-m" => {
                manifest = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--file" | "-f" => {
                policy = Some(PathBuf::from(take_value(slice, &mut idx, flag, inline)?));
            }
            other if !other.starts_with('-') && policy.is_none() => {
                policy = Some(PathBuf::from(other));
            }
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n"
                )));
            }
        }
        idx += 1;
    }
    let Some(policy) = policy else {
        return Err(CliParseError::invalid(
            "error: 'policy set' requires -f <POLICY_HUJSON>\n",
        ));
    };
    Ok(ControlCommand::PolicySet { manifest, policy })
}

fn parse_status_args(slice: &[String], health: bool) -> Result<ControlCommand, CliParseError> {
    let mut manifest = default_admin_manifest();
    let mut state_file: Option<PathBuf> = None;
    let mut noise_key = PathBuf::from(DEFAULT_NOISE_KEY_PATH);
    let mut json = false;
    let mut idx = 0usize;
    while idx < slice.len() {
        let tok = &slice[idx];
        if tok == "-h" || tok == "--help" {
            return Err(CliParseError::help(CONTROL_HELP));
        }
        let (flag, inline) = split_opt(tok);
        match flag {
            "--manifest" | "-m" => {
                manifest = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--state-file" => {
                state_file = Some(PathBuf::from(take_value(slice, &mut idx, flag, inline)?));
            }
            "--noise-key-path" => {
                noise_key = PathBuf::from(take_value(slice, &mut idx, flag, inline)?);
            }
            "--json" => json = parse_bool_flag("--json", inline)?,
            _ => {
                return Err(CliParseError::invalid(format!(
                    "error: unexpected argument '{tok}' found\n"
                )));
            }
        }
        idx += 1;
    }
    if health {
        Ok(ControlCommand::Health {
            manifest,
            state_file,
            noise_key,
        })
    } else {
        Ok(ControlCommand::Status {
            manifest,
            state_file,
            noise_key,
            json,
        })
    }
}

fn read_input_text_bounded(
    path: &Path,
    max_bytes: u64,
    label: &'static str,
) -> Result<String, String> {
    if path == Path::new("-") {
        let mut buf = Vec::new();
        let n = std::io::stdin()
            .take(max_bytes + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read {label} from stdin: {e}"))?;
        if n as u64 > max_bytes {
            return Err(format!("{label} stdin exceeds {max_bytes} bytes"));
        }
        return String::from_utf8(buf).map_err(|e| format!("{label} stdin is not UTF-8: {e}"));
    }
    let stamp = read_stamp(path, label).map_err(|e| e.to_string())?;
    let bytes = read_regular_limited(path, stamp, max_bytes, label).map_err(|e| e.to_string())?;
    String::from_utf8(bytes)
        .map_err(|e| format!("{label} file {} is not UTF-8: {e}", path.display()))
}

fn read_input_text(path: &Path, label: &'static str) -> Result<String, String> {
    read_input_text_bounded(path, MAX_IMPORT_BYTES, label)
}

pub fn execute_check(manifest_path: &Path, json: bool) -> Result<String, String> {
    let validated = if manifest_path == Path::new("-") {
        let text =
            read_input_text_bounded(manifest_path, super::MAX_MANIFEST_BYTES, "tailnet manifest")?;
        TailnetManifest::parse_and_validate(&text)?
    } else {
        load_manifest_file(manifest_path)?.0
    };
    let summary = check_manifest_with_summary(&validated)?;
    if json {
        let payload = serde_json::json!({
            "status": "ok",
            "domain": validated.raw.domain,
            "static_nodes": validated.nodes.len(),
            "bootstrap_keys": validated.bootstrap_keys.len(),
            "derp_regions": validated.wire_derp_map.regions.len(),
            "compiled_rules": summary.compiled_rules,
            "test_blocks": summary.test_blocks,
            "assertions_checked": summary.assertions_checked,
        });
        let mut s = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        s.push('\n');
        Ok(s)
    } else {
        Ok(format!(
            "manifest ok: domain={} static_nodes={} bootstrap_keys={} derp_regions={} compiled_rules={} tests={} ({} assertions passed)\n",
            validated.raw.domain,
            validated.nodes.len(),
            validated.bootstrap_keys.len(),
            validated.wire_derp_map.regions.len(),
            summary.compiled_rules,
            summary.test_blocks,
            summary.assertions_checked,
        ))
    }
}

pub fn execute_export_headscale(
    nodes_json_path: &Path,
    policy_path: Option<&Path>,
    derp_path: Option<&Path>,
    domain: &str,
    out_path: Option<&Path>,
) -> Result<(), String> {
    let nodes_raw = read_input_text(nodes_json_path, "Headscale nodes JSON")?;
    let policy_raw = match policy_path {
        Some(p) => Some(read_input_text(p, "Headscale policy")?),
        None => None,
    };
    let derp_raw = match derp_path {
        Some(p) => Some(read_input_text(p, "Headscale DERP map")?),
        None => None,
    };
    let mut rendered = export_from_headscale(
        &nodes_raw,
        policy_raw.as_deref(),
        derp_raw.as_deref(),
        domain,
    )?;
    rendered.push('\n');

    match out_path {
        None => {
            std::io::stdout()
                .write_all(rendered.as_bytes())
                .map_err(|e| format!("write exported manifest to stdout: {e}"))?;
        }
        Some(target) => {
            let abs_target = ensure_safe_key_parent(target, true)?;
            let target = abs_target.as_path();
            if let Ok(meta) = fs::symlink_metadata(target)
                && meta.file_type().is_symlink()
            {
                return Err(format!(
                    "refusing symlinked output path {}",
                    target.display()
                ));
            }
            write_private_file_atomic(target, rendered.as_bytes(), true)
                .map_err(|e| format!("write manifest {}: {e}", target.display()))?;
        }
    }
    Ok(())
}
