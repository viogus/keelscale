#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(any(target_os = "linux", test))]
use core::fmt::Write as _;
#[cfg(any(target_os = "linux", test))]
use std::collections::HashSet;
#[cfg(all(unix, any(target_os = "linux", test)))]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
#[cfg(any(target_os = "linux", test))]
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(target_os = "linux", test))]
use super::*;
#[cfg(any(target_os = "linux", test))]
use crate::{HostDns, HostNetError, valid_dns_name, valid_if_name};

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_systemd_resolved_active_at(
    resolv_conf: &Path,
    run_stub: &Path,
    run_resolv: &Path,
) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(resolv_conf)
        && meta.file_type().is_symlink()
        && std::fs::read_link(resolv_conf)
            .is_ok_and(|target| target.to_string_lossy().contains("systemd/resolve"))
    {
        return true;
    }
    // `[H-15]` Having `/run/systemd/resolve/*.conf` on disk alone does NOT mean `systemd-resolved`
    // owns `/etc/resolv.conf`; require `/etc/resolv.conf` to actually point at the local stub
    // (`127.0.0.53` / `127.0.0.54`) when one of the runtime files exists.
    if (run_stub.is_file() || run_resolv.is_file())
        && let Ok(contents) = std::fs::read_to_string(resolv_conf)
    {
        return contents.lines().any(|line| {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            trimmed.strip_prefix("nameserver").is_some_and(|rest| {
                let ns = rest.trim();
                ns == "127.0.0.53" || ns == "127.0.0.54"
            })
        });
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn is_trusted_openwrt_uid(meta: &std::fs::Metadata, allowed_uid: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        let uid = meta.uid();
        uid == 0 || allowed_uid.is_some_and(|allowed| uid == allowed)
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, allowed_uid);
        true
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_safe_openwrt_conf_dir(
    path: &Path,
    enforce_tmp_var_prefix: bool,
    allowed_uid: Option<u32>,
) -> bool {
    if !path.is_absolute() {
        return false;
    }
    if path
        .components()
        .any(|comp| matches!(comp, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    let Some(s) = path.to_str() else {
        return false;
    };
    // Reject trailing `/` so POSIX `lstat` (`symlink_metadata`) can never dereference a symlinked
    // directory component into its target.
    if s.is_empty() || s.ends_with('/') || s.contains("//") || s.chars().any(char::is_control) {
        return false;
    }
    if enforce_tmp_var_prefix {
        let rest = s.strip_prefix("/tmp/").or_else(|| s.strip_prefix("/var/"));
        if !rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/')) {
            return false;
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    is_trusted_openwrt_uid(&meta, allowed_uid)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn discover_openwrt_dnsmasq_conf_dirs_at(
    openwrt_release: &Path,
    search_etc_dirs: &[&Path],
    fallback_dir: &Path,
    enforce_tmp_var_prefix: bool,
) -> std::io::Result<Vec<PathBuf>> {
    const MAX_DNSMASQ_CONF_BYTES: u64 = 256 * 1024;

    if !openwrt_release.is_file() {
        return Ok(Vec::new());
    }

    #[cfg(target_os = "linux")]
    // SAFETY: `libc::geteuid()` is always safe to call and requires no preconditions.
    let allowed_uid = Some(unsafe { libc::geteuid() });
    #[cfg(all(unix, not(target_os = "linux")))]
    let allowed_uid = std::fs::symlink_metadata(openwrt_release)
        .ok()
        .map(|meta| meta.uid());
    #[cfg(not(unix))]
    let allowed_uid: Option<u32> = None;

    let mut out = Vec::new();
    #[cfg(unix)]
    let mut seen_dev_ino: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(not(unix))]
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    let mut push_if_safe = |out_dirs: &mut Vec<PathBuf>, cand: &Path| {
        if !is_safe_openwrt_conf_dir(cand, enforce_tmp_var_prefix, allowed_uid) {
            return;
        }
        #[cfg(unix)]
        if let Ok(meta) = std::fs::symlink_metadata(cand)
            && seen_dev_ino.insert((meta.dev(), meta.ino()))
        {
            out_dirs.push(cand.to_path_buf());
        }
        #[cfg(not(unix))]
        if seen_paths.insert(cand.to_path_buf()) {
            out_dirs.push(cand.to_path_buf());
        }
    };

    for etc_dir in search_etc_dirs {
        if !is_safe_openwrt_conf_dir(etc_dir, enforce_tmp_var_prefix, allowed_uid) {
            continue;
        }
        let rd = match std::fs::read_dir(etc_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let mut conf_files = Vec::new();
        for entry_res in rd {
            let entry = entry_res?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("dnsmasq.conf."))
            {
                conf_files.push(entry.path());
            }
        }
        conf_files.sort();
        for conf_path in conf_files {
            let Ok(meta) = std::fs::symlink_metadata(&conf_path) else {
                continue;
            };
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || meta.len() > MAX_DNSMASQ_CONF_BYTES
                || !is_trusted_openwrt_uid(&meta, allowed_uid)
            {
                continue;
            }
            let Ok(contents) = std::fs::read_to_string(&conf_path) else {
                continue;
            };
            for line in contents.lines() {
                let code = line.split('#').next().unwrap_or("").trim();
                let Some(rest) = code.strip_prefix("conf-dir=") else {
                    continue;
                };
                let dir_part = rest
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches('/');
                if !dir_part.is_empty() {
                    push_if_safe(&mut out, Path::new(dir_part));
                }
            }
        }
    }

    if out.is_empty() {
        push_if_safe(&mut out, fallback_dir);
    }

    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn is_reverse_arpa_domain(dom: &str) -> bool {
    dom == "in-addr.arpa"
        || dom == "ip6.arpa"
        || dom.ends_with(".in-addr.arpa")
        || dom.ends_with(".ip6.arpa")
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn dns_is_disabled(dns: &HostDns) -> bool {
    dns.nameservers.is_empty()
        || (!dns.exit_global_dns
            && dns.match_domains.is_empty()
            && dns.route_only_domains.is_empty())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn sanitize_systemd_resolved_dns(dns: &HostDns, has_other_cgnat: bool) -> HostDns {
    if !has_other_cgnat {
        return dns.clone();
    }
    HostDns {
        if_name: dns.if_name.clone(),
        nameservers: dns.nameservers.clone(),
        match_domains: dns
            .match_domains
            .iter()
            .filter(|d| !crate::is_cgnat_rev_arpa_domain(d))
            .cloned()
            .collect(),
        route_only_domains: dns
            .route_only_domains
            .iter()
            .filter(|d| !crate::is_cgnat_rev_arpa_domain(d))
            .cloned()
            .collect(),
        exit_global_dns: dns.exit_global_dns,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn seed_stale_openwrt_dnsmasq_files(
    conf_dirs: &[PathBuf],
    dnsmasq_files: &mut Vec<PathBuf>,
    if_name: &str,
) {
    if !valid_if_name(if_name) {
        return;
    }
    let filename = format!("keelscale-{if_name}.conf");
    for dir in conf_dirs {
        let candidate = dir.join(&filename);
        if std::fs::symlink_metadata(&candidate).is_ok() && !dnsmasq_files.contains(&candidate) {
            dnsmasq_files.push(candidate);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn run_command_with_timeout(
    cmd: &mut std::process::Command,
    label: &str,
    timeout: std::time::Duration,
) -> Result<std::process::ExitStatus, HostNetError> {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(HostNetError::Dns(format!(
                        "{label} timed out after {}s",
                        timeout.as_secs().max(1)
                    )));
                }
                std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(20)));
            }
            Err(err) => {
                drop(child.kill());
                drop(child.wait());
                return Err(HostNetError::Io(err));
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn render_dnsmasq_split_dns_conf(
    dns: &HostDns,
    include_cgnat_rev: bool,
) -> Result<String, HostNetError> {
    if !valid_if_name(&dns.if_name) {
        return Err(HostNetError::Dns(format!(
            "invalid interface name: {:?}",
            dns.if_name
        )));
    }
    let mut domains = Vec::new();
    for raw in dns.match_domains.iter().chain(&dns.route_only_domains) {
        if !valid_dns_name(raw) {
            return Err(HostNetError::Dns(format!("invalid match domain: {raw:?}")));
        }
        let lower = raw.trim_end_matches('.').to_ascii_lowercase();
        if !lower.is_empty() && !domains.contains(&lower) {
            domains.push(lower);
        }
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generated by keelscaled (if={}) — do not edit",
        dns.if_name
    );
    for dom in &domains {
        // `rev-server=100.64.0.0/10,<ns>` covers all 64 CGNAT /16 reverse zones when safe; when
        // another interface already uses 100.64.0.0/10 (`include_cgnat_rev == false`), suppress
        // control-pushed CGNAT reverse zones too so they cannot bypass the interface guard.
        if crate::is_cgnat_rev_arpa_domain(dom) {
            continue;
        }
        for ns in &dns.nameservers {
            let _ = writeln!(out, "server=/{dom}/{ns}");
        }
        // `dnsmasq` `rebind_protection` checks A/AAAA replies only, never PTR records.
        if !is_reverse_arpa_domain(dom) {
            let _ = writeln!(out, "rebind-domain-ok=/{dom}/");
        }
    }
    if include_cgnat_rev {
        for ns in &dns.nameservers {
            let _ = writeln!(out, "rev-server=100.64.0.0/10,{ns}");
        }
    }
    if dns.exit_global_dns {
        out.push_str("no-resolv\n");
        for ns in &dns.nameservers {
            let _ = writeln!(out, "server={ns}");
        }
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn write_atomic_0644_nofollow(target: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    if matches!(
        std::fs::symlink_metadata(target),
        Ok(meta) if meta.file_type().is_symlink()
    ) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing symlinked dnsmasq config {}", target.display()),
        ));
    }

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("keelscale.conf");
    // Leading dot keeps dnsmasq (`--conf-dir` skips dotfiles) from loading partial temp files.
    let tmp_path = target.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o644);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        drop(std::fs::remove_file(&tmp_path));
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, target) {
        drop(std::fs::remove_file(&tmp_path));
        return Err(err);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn remove_non_symlink_file(path: &Path) -> Result<bool, HostNetError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HostNetError::Dns(format!(
                    "refusing to remove symlinked dnsmasq config {}",
                    path.display()
                )));
            }
            if let Err(err) = std::fs::remove_file(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(HostNetError::Io(err));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(HostNetError::Io(err)),
    }
}

#[cfg(any(target_os = "linux", test))]
fn remove_openwrt_dnsmasq_files_with<F>(
    dnsmasq_files: &mut Vec<PathBuf>,
    mut reload: F,
) -> Result<(), HostNetError>
where
    F: FnMut() -> Result<(), HostNetError>,
{
    if dnsmasq_files.is_empty() {
        return Ok(());
    }
    let mut removed_any = false;
    let mut retained = Vec::new();
    let mut first_err: Option<HostNetError> = None;

    for path in std::mem::take(dnsmasq_files) {
        match remove_non_symlink_file(&path) {
            Ok(removed) => {
                if removed {
                    removed_any = true;
                }
            }
            Err(err) => {
                retained.push(path);
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    *dnsmasq_files = retained;

    if removed_any && let Err(err) = reload() {
        return Err(err);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn apply_openwrt_dnsmasq_at<F>(
    conf_dirs: &[PathBuf],
    dnsmasq_files: &mut Vec<PathBuf>,
    dns: &HostDns,
    include_cgnat_rev: bool,
    mut reload: F,
) -> Result<(), HostNetError>
where
    F: FnMut() -> Result<(), HostNetError>,
{
    if dns_is_disabled(dns) || conf_dirs.is_empty() {
        return remove_openwrt_dnsmasq_files_with(dnsmasq_files, reload);
    }

    let rendered = render_dnsmasq_split_dns_conf(dns, include_cgnat_rev)?;
    let filename = format!("keelscale-{}.conf", dns.if_name);
    let desired_paths: Vec<PathBuf> = conf_dirs.iter().map(|dir| dir.join(&filename)).collect();

    let mut changed = false;
    let mut remaining_old = Vec::new();
    let mut stale_err: Option<HostNetError> = None;
    for tracked in std::mem::take(dnsmasq_files) {
        if desired_paths.contains(&tracked) {
            remaining_old.push(tracked);
        } else {
            match remove_non_symlink_file(&tracked) {
                Ok(removed) => {
                    if removed {
                        changed = true;
                    }
                }
                Err(err) => {
                    remaining_old.push(tracked);
                    if stale_err.is_none() {
                        stale_err = Some(err);
                    }
                }
            }
        }
    }
    *dnsmasq_files = remaining_old;
    if let Some(err) = stale_err {
        if changed {
            drop(reload());
        }
        return Err(err);
    }

    let mut undo_log: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let rollback_and_prune = |undo_log: Vec<(PathBuf, Option<Vec<u8>>)>,
                              tracked: &mut Vec<PathBuf>,
                              reload_fn: &mut F| {
        let mut rolled = false;
        for (path, prev) in undo_log.into_iter().rev() {
            match prev {
                Some(bytes) => {
                    if write_atomic_0644_nofollow(&path, &bytes).is_ok() {
                        rolled = true;
                    }
                }
                None => {
                    if remove_non_symlink_file(&path).unwrap_or(false) {
                        rolled = true;
                    }
                }
            }
        }
        if rolled {
            drop(reload_fn());
        }
        tracked.retain(|p| std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink()));
    };

    for target in &desired_paths {
        let prev = match std::fs::symlink_metadata(target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    rollback_and_prune(undo_log, dnsmasq_files, &mut reload);
                    return Err(HostNetError::Dns(format!(
                        "refusing symlinked dnsmasq config {}",
                        target.display()
                    )));
                }
                match std::fs::read(target) {
                    Ok(existing) => {
                        if existing == rendered.as_bytes() {
                            if !dnsmasq_files.contains(target) {
                                dnsmasq_files.push(target.clone());
                            }
                            continue;
                        }
                        Some(existing)
                    }
                    Err(err) => {
                        rollback_and_prune(undo_log, dnsmasq_files, &mut reload);
                        return Err(HostNetError::Io(err));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                rollback_and_prune(undo_log, dnsmasq_files, &mut reload);
                return Err(HostNetError::Io(err));
            }
        };

        if let Err(err) = write_atomic_0644_nofollow(target, rendered.as_bytes()) {
            rollback_and_prune(undo_log, dnsmasq_files, &mut reload);
            return Err(HostNetError::Io(err));
        }
        if !dnsmasq_files.contains(target) {
            dnsmasq_files.push(target.clone());
        }
        undo_log.push((target.clone(), prev));
        changed = true;
    }

    if changed && let Err(err) = reload() {
        rollback_and_prune(undo_log, dnsmasq_files, &mut reload);
        return Err(err);
    }

    *dnsmasq_files = desired_paths;
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn teardown_openwrt_dnsmasq_at<F>(dnsmasq_files: &mut Vec<PathBuf>, reload: F)
where
    F: FnMut() -> Result<(), HostNetError>,
{
    if let Err(err) = remove_openwrt_dnsmasq_files_with(dnsmasq_files, reload) {
        tracing::debug!(error = %err, "ignoring OpenWrt dnsmasq split-DNS teardown failure");
    }
}

#[cfg(any(target_os = "linux", test))]
fn revert_dns_if<F>(dns_if: &mut Option<String>, mut run: F) -> Result<(), HostNetError>
where
    F: FnMut(&[String]) -> Result<bool, HostNetError>,
{
    if let Some(prev_if) = dns_if.as_deref() {
        if !run(&resolvectl_revert_argv(prev_if))? {
            return Err(HostNetError::Dns(format!(
                "resolvectl disappeared before reverting split-DNS on {prev_if}"
            )));
        }
        *dns_if = None;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn apply_dns_with<F>(
    dns_if: &mut Option<String>,
    dns: &HostDns,
    run: F,
) -> Result<(), HostNetError>
where
    F: FnMut(&[String]) -> Result<bool, HostNetError>,
{
    let mut warned_missing = false;
    apply_dns_with_warn_flag(dns_if, &mut warned_missing, dns, run)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn apply_dns_with_warn_flag<F>(
    dns_if: &mut Option<String>,
    warned_missing_resolvectl: &mut bool,
    dns: &HostDns,
    mut run: F,
) -> Result<(), HostNetError>
where
    F: FnMut(&[String]) -> Result<bool, HostNetError>,
{
    // Fail-closed: revert any prior scoped DNS config and return cleanly when MagicDNS /
    // `--accept-dns` is disabled OR when neither split match domains nor exit global DNS is enabled.
    if dns_is_disabled(dns) {
        if !dns.exit_global_dns
            && dns.match_domains.is_empty()
            && dns.route_only_domains.is_empty()
            && !dns.nameservers.is_empty()
        {
            tracing::debug!(
                "Linux host DNS: no match domains to scope to; reverting/skipping global resolvectl DNS"
            );
        }
        revert_dns_if(dns_if, &mut run)?;
        return Ok(());
    }
    if !valid_if_name(&dns.if_name) {
        return Err(HostNetError::Dns(format!(
            "invalid interface name: {:?}",
            dns.if_name
        )));
    }
    // Validate every control-supplied domain before it reaches the
    // resolvectl argv: reject `~.` (the "route all DNS here" wildcard),
    // leading `-` (option injection), and any non-DNS-name character.
    for d in dns.match_domains.iter().chain(&dns.route_only_domains) {
        if !valid_dns_name(d) {
            return Err(HostNetError::Dns(format!("invalid match domain: {d:?}")));
        }
    }
    if dns_if.as_deref().is_some_and(|prev| prev != dns.if_name) {
        revert_dns_if(dns_if, &mut run)?;
    }
    // Configure default-route scoping BEFORE registering nameservers so systemd-resolved matches
    // the active non-exit (split-only) vs exit (global capture) policy cleanly.
    if !run(&resolvectl_default_route_argv(
        &dns.if_name,
        dns.exit_global_dns,
    ))? {
        if let Some(active_if) = dns_if.as_deref() {
            return Err(HostNetError::Dns(format!(
                "resolvectl disappeared while updating split-DNS on {active_if}"
            )));
        }
        if !*warned_missing_resolvectl {
            *warned_missing_resolvectl = true;
            tracing::warn!(
                if_name = %dns.if_name,
                "resolvectl not found in trusted admin paths; skipping DNS programming (resolv.conf write deferred)"
            );
        } else {
            tracing::debug!(
                if_name = %dns.if_name,
                "resolvectl not found in trusted admin paths; skipping DNS programming"
            );
        }
        return Ok(());
    }
    *warned_missing_resolvectl = false;
    *dns_if = Some(dns.if_name.clone());
    let mut apply_rest = || -> Result<(), HostNetError> {
        let mut domain_argv = resolvectl_domain_argv_scoped(
            &dns.if_name,
            &dns.match_domains,
            &dns.route_only_domains,
        );
        if dns.exit_global_dns {
            domain_argv.push("~.".to_owned());
        }
        if !run(&domain_argv)? {
            return Err(HostNetError::Dns(
                "resolvectl disappeared before split-DNS domain step".to_owned(),
            ));
        }
        if !run(&resolvectl_dns_argv(&dns.if_name, &dns.nameservers))? {
            return Err(HostNetError::Dns(
                "resolvectl disappeared before split-DNS nameserver step".to_owned(),
            ));
        }
        Ok(())
    };
    if let Err(e) = apply_rest() {
        if let Err(re) = revert_dns_if(dns_if, &mut run) {
            tracing::debug!(error = %re, "resolvectl revert failed; retaining dns_if for retry");
        }
        return Err(e);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn teardown_dns_with<F>(dns_if: &mut Option<String>, run: F)
where
    F: FnMut(&[String]) -> Result<bool, HostNetError>,
{
    if let Err(e) = revert_dns_if(dns_if, run) {
        tracing::debug!(error = %e, "ignoring resolvectl revert failure");
    }
}

#[cfg(target_os = "linux")]
pub(super) mod imp {
    use std::process::Command;

    use super::{
        LinuxHostNetCore, SysProbe, apply_dns_with_warn_flag, apply_openwrt_dnsmasq_at,
        discover_openwrt_dnsmasq_conf_dirs_at, is_systemd_resolved_active_at,
        remove_openwrt_dnsmasq_files_with, teardown_dns_with, teardown_openwrt_dnsmasq_at,
    };
    use crate::netlink::sys::LinuxNetlinkBackend;
    use crate::{HostDns, HostNet, HostNetError, HostRoutes, valid_tun_cleanup_name};

    /// `resolvectl(1)` binary (systemd-resolved).
    const RESOLVECTL_BIN: &str = "resolvectl";
    const OPENWRT_RELEASE_PATH: &str = "/etc/openwrt_release";
    const OPENWRT_DNSMASQ_INIT: &str = "/etc/init.d/dnsmasq";

    pub(in crate::linux) fn sysctl_flag_disabled(path: &str) -> bool {
        std::fs::read_to_string(path).is_ok_and(|v| v.trim() == "1")
    }

    pub(in crate::linux) fn kernel_ipv6_enabled() -> bool {
        std::path::Path::new("/proc/net/if_inet6").exists()
    }

    pub(in crate::linux) fn iface_ipv6_enabled(if_name: &str) -> bool {
        kernel_ipv6_enabled()
            && !sysctl_flag_disabled(&format!("/proc/sys/net/ipv6/conf/{if_name}/disable_ipv6"))
    }

    pub(in crate::linux) fn lo_ipv6_enabled() -> bool {
        kernel_ipv6_enabled() && !sysctl_flag_disabled("/proc/sys/net/ipv6/conf/lo/disable_ipv6")
    }

    pub(in crate::linux) struct LinuxSysProbe;

    impl SysProbe for LinuxSysProbe {
        fn kernel_ipv6_enabled(&self) -> bool {
            kernel_ipv6_enabled()
        }

        fn iface_ipv6_enabled(&self, if_name: &str) -> bool {
            iface_ipv6_enabled(if_name)
        }

        fn lo_ipv6_enabled(&self) -> bool {
            lo_ipv6_enabled()
        }

        fn attached_lan_v4(&self, exclude_if_name: &str) -> Vec<ipnet::Ipv4Net> {
            if_addrs::get_if_addrs()
                .map(|ifaces| super::super::attached_lan_v4_from_ifaces(&ifaces, exclude_if_name))
                .unwrap_or_default()
        }

        fn attached_lan_v6(&self, exclude_if_name: &str) -> Vec<ipnet::Ipv6Net> {
            if_addrs::get_if_addrs()
                .map(|ifaces| super::super::attached_lan_v6_from_ifaces(&ifaces, exclude_if_name))
                .unwrap_or_default()
        }
    }

    /// Resolve a system binary from trusted admin directories so ambient `PATH` cannot hijack it.
    fn resolve_trusted_bin(name: &str) -> Option<std::path::PathBuf> {
        for dir in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
            let candidate = std::path::Path::new(dir).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    const DNS_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    fn command_sanitized(bin: &str) -> Option<Command> {
        let path = resolve_trusted_bin(bin)?;
        let mut cmd = Command::new(path);
        cmd.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("SYSTEMD_BUS_TIMEOUT", "5s")
            .stdin(std::process::Stdio::null());
        Some(cmd)
    }

    /// Run `resolvectl` with `argv` under a bounded timeout and closed stdio pipes. Returns
    /// `Ok(false)` (graceful skip) if the binary is absent in trusted admin directories (`ENOENT`);
    /// maps timeout or non-zero exit to `Err(Dns)`.
    fn run_resolvectl(argv: &[String]) -> Result<bool, HostNetError> {
        let Some(mut cmd) = command_sanitized(RESOLVECTL_BIN) else {
            return Ok(false);
        };
        cmd.args(argv);
        match super::run_command_with_timeout(
            &mut cmd,
            &format!("{RESOLVECTL_BIN} {}", argv.join(" ")),
            DNS_CMD_TIMEOUT,
        ) {
            Ok(status) if status.success() => Ok(true),
            Ok(status) => Err(HostNetError::Dns(format!(
                "{RESOLVECTL_BIN} {} exited with {status}",
                argv.join(" ")
            ))),
            Err(HostNetError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn is_systemd_resolved_active() -> bool {
        is_systemd_resolved_active_at(
            std::path::Path::new("/etc/resolv.conf"),
            std::path::Path::new("/run/systemd/resolve/stub-resolv.conf"),
            std::path::Path::new("/run/systemd/resolve/resolv.conf"),
        )
    }

    fn discover_openwrt_dnsmasq_conf_dirs() -> std::io::Result<Vec<std::path::PathBuf>> {
        discover_openwrt_dnsmasq_conf_dirs_at(
            std::path::Path::new(OPENWRT_RELEASE_PATH),
            &[
                std::path::Path::new("/tmp/etc"),
                std::path::Path::new("/var/etc"),
            ],
            std::path::Path::new("/tmp/dnsmasq.d"),
            true,
        )
    }

    fn reload_openwrt_dnsmasq() -> Result<(), HostNetError> {
        let init_path = std::path::Path::new(OPENWRT_DNSMASQ_INIT);
        if !init_path.is_file() {
            return Ok(());
        }
        let mut cmd = Command::new(init_path);
        cmd.arg("restart")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        match super::run_command_with_timeout(
            &mut cmd,
            &format!("{OPENWRT_DNSMASQ_INIT} restart"),
            DNS_CMD_TIMEOUT,
        ) {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(HostNetError::Dns(format!(
                "{OPENWRT_DNSMASQ_INIT} restart exited with {status}"
            ))),
            Err(HostNetError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Linux host-networking implementation.
    ///
    /// Tracks exactly what it installed so [`HostNet::teardown`] (and
    /// rollback-on-partial-failure) reverses precisely that and nothing else.
    pub(crate) struct LinuxHostNet {
        core: LinuxHostNetCore<LinuxNetlinkBackend, LinuxSysProbe>,
        /// Interface a `resolvectl` DNS config was applied to, if any.
        dns_if: Option<String>,
        /// Whether active `systemd-resolved` intentionally owns/defers split-DNS (including when
        /// `sanitize_systemd_resolved_dns` stripped CGNAT `.arpa`-only reverse domains so no link
        /// domains remain to program).
        systemd_resolved_handled: bool,
        /// OpenWrt `dnsmasq` `--conf-dir` drop-in files managed by this instance.
        dnsmasq_files: Vec<std::path::PathBuf>,
        /// Latches after warning once when neither `systemd-resolved` nor OpenWrt `dnsmasq` is active.
        warned_missing_resolvectl: bool,
        /// Ensures at least one stale host DNS cleanup runs on startup even if the daemon boots
        /// with MagicDNS disabled after a previous unclean exit.
        reconciled_initial_dns_cleanup: bool,
    }

    impl LinuxHostNet {
        /// Construct an empty instance that has installed nothing yet.
        pub(crate) fn new() -> Self {
            Self {
                core: LinuxHostNetCore::new(LinuxNetlinkBackend::new(), LinuxSysProbe),
                dns_if: None,
                systemd_resolved_handled: false,
                dnsmasq_files: Vec::new(),
                warned_missing_resolvectl: false,
                reconciled_initial_dns_cleanup: false,
            }
        }

        fn apply_dns_inner(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
            let disabled = super::dns_is_disabled(dns);
            if disabled {
                self.systemd_resolved_handled = false;
            }
            let first_disabled_cleanup = disabled && !self.reconciled_initial_dns_cleanup;

            if self.dns_if.is_some()
                || (!disabled && is_systemd_resolved_active())
                || (first_disabled_cleanup
                    && crate::valid_if_name(&dns.if_name)
                    && is_systemd_resolved_active())
            {
                if !disabled && is_systemd_resolved_active() {
                    remove_openwrt_dnsmasq_files_with(
                        &mut self.dnsmasq_files,
                        reload_openwrt_dnsmasq,
                    )?;
                    let has_other_cgnat = crate::has_cgnat_interface(&dns.if_name).unwrap_or(true);
                    let sanitized = super::sanitize_systemd_resolved_dns(dns, has_other_cgnat);
                    let sanitized_empty = super::dns_is_disabled(&sanitized);
                    apply_dns_with_warn_flag(
                        &mut self.dns_if,
                        &mut self.warned_missing_resolvectl,
                        &sanitized,
                        run_resolvectl,
                    )?;
                    if self.dns_if.is_some() || sanitized_empty {
                        self.systemd_resolved_handled = true;
                        self.warned_missing_resolvectl = false;
                        return Ok(());
                    }
                    self.systemd_resolved_handled = false;
                } else if self.dns_if.is_some() {
                    let disable_dns = HostDns {
                        if_name: dns.if_name.clone(),
                        ..Default::default()
                    };
                    apply_dns_with_warn_flag(
                        &mut self.dns_if,
                        &mut self.warned_missing_resolvectl,
                        &disable_dns,
                        run_resolvectl,
                    )?;
                } else {
                    drop(run_resolvectl(&super::resolvectl_revert_argv(&dns.if_name)));
                }
            }

            let conf_dirs = discover_openwrt_dnsmasq_conf_dirs()?;
            if first_disabled_cleanup && !conf_dirs.is_empty() {
                super::seed_stale_openwrt_dnsmasq_files(
                    &conf_dirs,
                    &mut self.dnsmasq_files,
                    &dns.if_name,
                );
            }
            if !conf_dirs.is_empty() || !self.dnsmasq_files.is_empty() {
                let include_cgnat_rev =
                    !disabled && !crate::has_cgnat_interface(&dns.if_name).unwrap_or(true);
                apply_openwrt_dnsmasq_at(
                    &conf_dirs,
                    &mut self.dnsmasq_files,
                    dns,
                    include_cgnat_rev,
                    reload_openwrt_dnsmasq,
                )?;
                if !disabled {
                    self.warned_missing_resolvectl = false;
                }
                return Ok(());
            }

            if !disabled {
                if !self.warned_missing_resolvectl {
                    self.warned_missing_resolvectl = true;
                    tracing::warn!(
                        if_name = %dns.if_name,
                        "neither active systemd-resolved nor OpenWrt dnsmasq detected; skipping host split-DNS programming (resolv.conf write deferred)"
                    );
                } else {
                    tracing::debug!(
                        if_name = %dns.if_name,
                        "neither active systemd-resolved nor OpenWrt dnsmasq detected; skipping host split-DNS programming"
                    );
                }
            }
            Ok(())
        }
    }

    impl HostNet for LinuxHostNet {
        fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
            self.core.apply_routes(routes)
        }

        fn install_pre_tun_exit_killswitch(
            &mut self,
            routes: &HostRoutes,
        ) -> Result<(), HostNetError> {
            self.core.install_pre_tun_exit_killswitch(routes)
        }

        fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
            let res = self.apply_dns_inner(dns);
            if res.is_ok() {
                self.reconciled_initial_dns_cleanup = true;
            }
            res
        }

        fn dns_backend_active(&self) -> bool {
            self.dns_if.is_some() || self.systemd_resolved_handled || !self.dnsmasq_files.is_empty()
        }

        fn teardown(&mut self) {
            // Revert `resolvectl` / OpenWrt `dnsmasq` split-DNS BEFORE tearing down
            // `100.100.100.100/32` and `self_v4` (and while the TUN interface still exists).
            self.systemd_resolved_handled = false;
            teardown_dns_with(&mut self.dns_if, run_resolvectl);
            teardown_openwrt_dnsmasq_at(&mut self.dnsmasq_files, reload_openwrt_dnsmasq);
            self.core.teardown_routes();
        }

        fn active_self_v4s(&self) -> Vec<core::net::Ipv4Addr> {
            self.core.active_self_v4s()
        }

        fn own_netlink_pids(&self) -> Option<std::sync::Arc<crate::OwnNetlinkPids>> {
            Some(self.core.backend.own_pids())
        }
    }

    fn cleanup_crash_dns(if_name: &str) {
        if !valid_tun_cleanup_name(if_name) {
            return;
        }
        if is_systemd_resolved_active() {
            drop(run_resolvectl(&super::resolvectl_revert_argv(if_name)));
        }
        if let Ok(conf_dirs) = discover_openwrt_dnsmasq_conf_dirs()
            && !conf_dirs.is_empty()
        {
            let filename = format!("keelscale-{if_name}.conf");
            let mut stale: Vec<std::path::PathBuf> = conf_dirs
                .into_iter()
                .map(|dir| dir.join(&filename))
                .collect();
            teardown_openwrt_dnsmasq_at(&mut stale, reload_openwrt_dnsmasq);
        }
    }

    pub(crate) fn cleanup_crash_net(if_name: &str) -> Result<(), HostNetError> {
        cleanup_crash_dns(if_name);
        let mut backend = LinuxNetlinkBackend::new();
        super::super::reconcile::cleanup_crash_state(&mut backend, &LinuxSysProbe, if_name)
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::{LinuxHostNet, cleanup_crash_net};
