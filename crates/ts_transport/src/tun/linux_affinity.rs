//! Linux multi-queue TUN (`IFF_MULTI_QUEUE`) `sysfs` XPS/RPS CPU-mask steering.
//!
//! Pure-Rust, zero-`unsafe` helper parsing `/sys/devices/system/cpu/online` (strictly intersected
//! with `/proc/self/status` `Cpus_allowed_list` when running inside a CPU-pinned cgroup/cpuset)
//! into comma-grouped 32-bit lowercase hexadecimal Linux `cpumask` strings and programming
//! `/sys/class/net/<tun>/queues/tx-<q>/xps_cpus` (and optional `rx-<q>/rps_cpus`) with TOCTOU-safe
//! `O_NOFOLLOW | O_NONBLOCK` + post-open `fstat` verification and silent `debug!` fallback on
//! read-only container `sysfs`.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    path::Path,
};

/// Maximum CPU index accepted from `sysfs` / `procfs` range lists (`0..=4095`, i.e. 4096 CPUs).
pub(crate) const MAX_CPU_ID: u32 = 4095;
const CPU_BITMAP_WORDS: usize = (MAX_CPU_ID as usize / 64) + 1;
/// Matches Linux `sysfs` `PAGE_SIZE` (`4096 B`), comfortably covering `1,152 B` 4096-CPU and
/// `2,304 B` 8192-CPU comma-grouped 32-bit hex cpumasks.
const MAX_SYSFS_READ_BYTES: u64 = 4096;
#[cfg(target_os = "linux")]
const MAX_PROC_STATUS_READ_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunAffinityMode {
    Disabled,
    XpsOnly,
    XpsAndRps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

pub(crate) fn parse_affinity_mode(raw: Option<&str>) -> TunAffinityMode {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return TunAffinityMode::XpsOnly;
    };
    if val.eq_ignore_ascii_case("0")
        || val.eq_ignore_ascii_case("false")
        || val.eq_ignore_ascii_case("off")
        || val.eq_ignore_ascii_case("no")
    {
        TunAffinityMode::Disabled
    } else if val.eq_ignore_ascii_case("xps+rps")
        || val.eq_ignore_ascii_case("both")
        || val.eq_ignore_ascii_case("all")
    {
        TunAffinityMode::XpsAndRps
    } else if val.eq_ignore_ascii_case("xps")
        || val.eq_ignore_ascii_case("1")
        || val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("on")
        || val.eq_ignore_ascii_case("yes")
        || val.eq_ignore_ascii_case("auto")
    {
        TunAffinityMode::XpsOnly
    } else {
        tracing::debug!(
            KEEL_TUN_QUEUE_AFFINITY = val,
            "unrecognized KEEL_TUN_QUEUE_AFFINITY value; defaulting to XPS queue steering"
        );
        TunAffinityMode::XpsOnly
    }
}

fn parse_u32_strict_digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = s.parse::<u32>().ok()?;
    (val <= MAX_CPU_ID).then_some(val)
}

/// Parse a Linux `sysfs` / `procfs` CPU range list (e.g. `"0-3\n"`, `"0,2-5"`, `"0,32,64"`) into
/// a sorted, deduplicated list of CPU IDs (`<= MAX_CPU_ID`) using a fixed 512-byte stack bitmap so
/// repeated ranges never amplify heap allocations.
pub(crate) fn parse_cpu_range_list(raw: &str) -> Option<Vec<u32>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut bitmap = [0u64; CPU_BITMAP_WORDS];
    for part in trimmed.split(',') {
        let seg = part.trim();
        if seg.is_empty() {
            return None;
        }
        if let Some((lo_s, hi_s)) = seg.split_once('-') {
            let lo = parse_u32_strict_digits(lo_s)?;
            let hi = parse_u32_strict_digits(hi_s)?;
            if lo > hi {
                return None;
            }
            for cpu in lo..=hi {
                bitmap[(cpu / 64) as usize] |= 1u64 << (cpu % 64);
            }
        } else {
            let cpu = parse_u32_strict_digits(seg)?;
            bitmap[(cpu / 64) as usize] |= 1u64 << (cpu % 64);
        }
    }
    let total_bits: usize = bitmap.iter().map(|w| w.count_ones() as usize).sum();
    if total_bits == 0 {
        return None;
    }
    let mut cpus = Vec::with_capacity(total_bits);
    for (word_idx, &word_val) in bitmap.iter().enumerate() {
        let mut w = word_val;
        while w != 0 {
            let bit = w.trailing_zeros();
            cpus.push((word_idx as u32) * 64 + bit);
            w &= w - 1;
        }
    }
    Some(cpus)
}

/// Format a non-empty set of CPU IDs as a Linux kernel `cpumask` hex string (comma-separated
/// 32-bit lowercase hex words, MSB word first without leading zeros, lower words zero-padded to
/// 8 hex digits, e.g. `"f"`, `"3d"`, `"ffffffff,ffffffff"`, `"1,00000001,00000001"`).
pub(crate) fn format_linux_cpumask(cpus: &[u32]) -> Option<String> {
    let max_cpu = *cpus.iter().max()?;
    if max_cpu > MAX_CPU_ID {
        return None;
    }
    let word_count = (max_cpu as usize / 32) + 1;
    let mut words = vec![0u32; word_count];
    for &cpu in cpus {
        if cpu > MAX_CPU_ID {
            return None;
        }
        words[cpu as usize / 32] |= 1u32 << (cpu % 32);
    }
    let hi = words.iter().rposition(|&w| w != 0)?;
    let mut out = format!("{:x}", words[hi]);
    for &w in words[..hi].iter().rev() {
        use core::fmt::Write as _;
        let _ = write!(out, ",{w:08x}");
    }
    Some(out)
}

pub(crate) fn extract_proc_status_cpus_allowed(status_text: &str) -> Option<&str> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Cpus_allowed_list:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn is_valid_tun_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && !name.starts_with(['-', '.'])
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn real_directory_dev(path: &Path, expected_dev: Option<u64>) -> Option<Option<u64>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let dev = meta.dev();
        if let Some(exp) = expected_dev
            && dev != exp
        {
            return None;
        }
        Some(Some(dev))
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dev;
        Some(None)
    }
}

fn check_regular_metadata(
    meta: &fs::Metadata,
    expected_dev: Option<u64>,
) -> std::io::Result<FileIdentity> {
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink or non-regular sysfs entry",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing hardlinked sysfs entry",
            ));
        }
        if let Some(exp_dev) = expected_dev
            && meta.dev() != exp_dev
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing cross-device sysfs entry",
            ));
        }
        Ok(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dev;
        Ok(FileIdentity {})
    }
}

fn open_verified_regular_for_read(
    path: &Path,
    expected_dev: Option<u64>,
) -> std::io::Result<(fs::File, FileIdentity)> {
    let pre_meta = fs::symlink_metadata(path)?;
    let pre_id = check_regular_metadata(&pre_meta, expected_dev)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let post_meta = file.metadata()?;
    let post_id = check_regular_metadata(&post_meta, expected_dev)?;
    if post_id != pre_id {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sysfs entry inode changed during read open",
        ));
    }
    Ok((file, post_id))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_bounded_regular_text(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let (file, _) = open_verified_regular_for_read(path, None)?;
    let mut buf = Vec::with_capacity(128);
    let n = file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if n as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bounded sysfs/procfs text file exceeds byte ceiling",
        ));
    }
    String::from_utf8(buf).map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

fn read_sysfs_zero_mask_identity(
    path: &Path,
    expected_dev: Option<u64>,
) -> std::io::Result<Option<FileIdentity>> {
    let (file, id) = open_verified_regular_for_read(path, expected_dev)?;
    let mut buf = Vec::with_capacity(64);
    let n = file
        .take(MAX_SYSFS_READ_BYTES + 1)
        .read_to_end(&mut buf)?;
    if n as u64 > MAX_SYSFS_READ_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "sysfs cpumask exceeds 4 KiB bound",
        ));
    }
    let has_nonzero = buf
        .iter()
        .any(|b| matches!(b, b'1'..=b'9' | b'a'..=b'f' | b'A'..=b'F'));
    if has_nonzero {
        Ok(None)
    } else {
        Ok(Some(id))
    }
}

fn write_sysfs_mask_if_zero(path: &Path, expected_dev: Option<u64>, mask: &str) -> bool {
    let read_id = match read_sysfs_zero_mask_identity(path, expected_dev) {
        Ok(None) => {
            tracing::debug!(
                path = %path.display(),
                "preserving existing non-zero operator cpumask on TUN queue"
            );
            return false;
        }
        Ok(Some(id)) => id,
        Err(err) => {
            tracing::debug!(
                path = %path.display(),
                error = %err,
                "skipping TUN queue sysfs cpumask read"
            );
            return false;
        }
    };

    let Ok(pre_write_meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(pre_write_id) = check_regular_metadata(&pre_write_meta, expected_dev) else {
        return false;
    };
    if pre_write_id != read_id {
        tracing::debug!(
            path = %path.display(),
            "refusing TUN queue sysfs write after pre-open inode change"
        );
        return false;
    }

    // Omit `.truncate(true)` from `open(2)` so the kernel never truncates a swapped target prior
    // to post-open `fstat` (`file.metadata()`) identity verification.
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) => {
            tracing::debug!(
                path = %path.display(),
                error = %err,
                "unable to open TUN queue sysfs cpumask for writing (read-only container or unprivileged sysfs)"
            );
            return false;
        }
    };
    let Ok(post_write_meta) = file.metadata() else {
        return false;
    };
    let Ok(post_write_id) = check_regular_metadata(&post_write_meta, expected_dev) else {
        return false;
    };
    if post_write_id != read_id {
        tracing::debug!(
            path = %path.display(),
            "refusing TUN queue sysfs write after post-open inode change"
        );
        return false;
    }

    // On regular mock files `set_len(0)` clears prior content (e.g. `"00\n"`) after `fstat`
    // verification; on Linux `kernfs` `set_len(0)` is a harmless no-op and `write_all` passes the
    // exact buffer at offset 0 to `kernfs_fop_write_iter`.
    drop(file.set_len(0));
    let line = format!("{mask}\n");
    if let Err(err) = file.write_all(line.as_bytes()) {
        tracing::debug!(
            path = %path.display(),
            mask,
            error = %err,
            "writing TUN queue sysfs cpumask failed; continuing with kernel defaults"
        );
        return false;
    }
    true
}

pub(crate) fn apply_tun_queue_affinity_in_roots(
    sysfs_net_root: &Path,
    online_cpus_raw: &str,
    allowed_cpus_raw: Option<&str>,
    tun_name: &str,
    queue_count: usize,
    mode: TunAffinityMode,
) -> usize {
    if mode == TunAffinityMode::Disabled || queue_count <= 1 || !is_valid_tun_ifname(tun_name) {
        return 0;
    }
    let Some(online_cpus) = parse_cpu_range_list(online_cpus_raw) else {
        return 0;
    };
    let effective_cpus: Vec<u32> = match allowed_cpus_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let Some(allowed) = parse_cpu_range_list(raw) else {
                return 0;
            };
            online_cpus
                .into_iter()
                .filter(|c| allowed.binary_search(c).is_ok())
                .collect()
        }
        None => online_cpus,
    };
    if effective_cpus.len() <= 1 {
        return 0;
    }

    let tun_entry = sysfs_net_root.join(tun_name);
    // On Linux `/sys/class/net/<tun>` is a sysfs symlink into `/sys/devices/virtual/net/<tun>`.
    // Resolve it if it is a symlink and enforce strict confinement within `/sys/devices/` (or
    // within `sysfs_net_root` for isolated mock roots).
    let resolved_tun_dir = match fs::symlink_metadata(&tun_entry) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let Ok(canon) = fs::canonicalize(&tun_entry) else {
                return 0;
            };
            if sysfs_net_root == Path::new("/sys/class/net") {
                if !canon.starts_with(Path::new("/sys/devices/")) {
                    tracing::debug!(
                        tun = tun_name,
                        resolved = %canon.display(),
                        "refusing unexpected /sys/class/net symlink target outside /sys/devices/"
                    );
                    return 0;
                }
            } else {
                let Ok(canon_root) = fs::canonicalize(sysfs_net_root) else {
                    return 0;
                };
                if !canon.starts_with(&canon_root) {
                    tracing::debug!(
                        tun = tun_name,
                        resolved = %canon.display(),
                        "refusing mock sysfs symlink target outside root"
                    );
                    return 0;
                }
            }
            canon
        }
        Ok(meta) if meta.is_dir() => tun_entry,
        _ => return 0,
    };

    let queues_dir = resolved_tun_dir.join("queues");
    let Some(queues_dev) = real_directory_dev(&queues_dir, None) else {
        return 0;
    };

    let all_rps_mask = if mode == TunAffinityMode::XpsAndRps {
        format_linux_cpumask(&effective_cpus)
    } else {
        None
    };

    let mut writes = 0usize;
    let mut xps_cpus_for_q = Vec::new();
    for q in 0..queue_count {
        xps_cpus_for_q.clear();
        if effective_cpus.len() > queue_count {
            for &cpu in effective_cpus[q..].iter().step_by(queue_count) {
                xps_cpus_for_q.push(cpu);
            }
        } else {
            xps_cpus_for_q.push(effective_cpus[q % effective_cpus.len()]);
        }

        let tx_dir = queues_dir.join(format!("tx-{q}"));
        if real_directory_dev(&tx_dir, queues_dev).is_some()
            && let Some(xps_mask) = format_linux_cpumask(&xps_cpus_for_q)
            && write_sysfs_mask_if_zero(&tx_dir.join("xps_cpus"), queues_dev, &xps_mask)
        {
            writes += 1;
        }

        if let Some(ref rps_mask) = all_rps_mask {
            let rx_dir = queues_dir.join(format!("rx-{q}"));
            if real_directory_dev(&rx_dir, queues_dev).is_some()
                && write_sysfs_mask_if_zero(&rx_dir.join("rps_cpus"), queues_dev, rps_mask)
            {
                writes += 1;
            }
        }
    }
    writes
}

/// Best-effort multi-core `xps_cpus` (and optional `rps_cpus`) steering for Linux
/// `IFF_MULTI_QUEUE` TUN devices (`tailscale0` / `keel0`).
///
/// Controlled by `KEEL_TUN_QUEUE_AFFINITY`:
/// - unset / `"1"` / `"auto"` / `"xps"`: stripes `queues/tx-<q>/xps_cpus` round-robin across
///   effective online cores while leaving `rx-<q>/rps_cpus` at `0` so inline decrypted packets
///   stay L1-cache-local on the decrypting queue worker's CPU;
/// - `"xps+rps"`: programs both striped `tx-<q>/xps_cpus` and all-core `rx-<q>/rps_cpus`;
/// - `"0"` / `"false"` / `"off"`: disables sysfs queue steering completely.
#[cfg(target_os = "linux")]
pub(crate) fn configure_linux_tun_queue_affinity(tun_name: &str, queue_count: usize) {
    let env_raw = std::env::var("KEEL_TUN_QUEUE_AFFINITY").ok();
    let mode = parse_affinity_mode(env_raw.as_deref());
    if mode == TunAffinityMode::Disabled || queue_count <= 1 {
        return;
    }
    let Ok(online_raw) =
        read_bounded_regular_text(Path::new("/sys/devices/system/cpu/online"), MAX_SYSFS_READ_BYTES)
    else {
        return;
    };
    let proc_status =
        read_bounded_regular_text(Path::new("/proc/self/status"), MAX_PROC_STATUS_READ_BYTES).ok();
    let allowed_raw = proc_status
        .as_deref()
        .and_then(extract_proc_status_cpus_allowed);
    let updated = apply_tun_queue_affinity_in_roots(
        Path::new("/sys/class/net"),
        &online_raw,
        allowed_raw,
        tun_name,
        queue_count,
        mode,
    );
    if updated > 0 {
        tracing::debug!(
            tun = tun_name,
            queues = queue_count,
            ?mode,
            updated_entries = updated,
            "configured Linux multi-queue TUN sysfs CPU affinity"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v098_parses_cpu_range_lists_and_formats_multiword_linux_cpumasks() {
        assert_eq!(
            parse_cpu_range_list("0-3\n").unwrap(),
            alloc::vec![0, 1, 2, 3]
        );
        assert_eq!(
            format_linux_cpumask(&parse_cpu_range_list("0-3\n").unwrap()).unwrap(),
            "f"
        );

        assert_eq!(
            parse_cpu_range_list("0,2-5").unwrap(),
            alloc::vec![0, 2, 3, 4, 5]
        );
        assert_eq!(
            format_linux_cpumask(&parse_cpu_range_list("0,2-5").unwrap()).unwrap(),
            "3d"
        );

        let cpus_64 = parse_cpu_range_list("0-63\n").unwrap();
        assert_eq!(cpus_64.len(), 64);
        assert_eq!(format_linux_cpumask(&cpus_64).unwrap(), "ffffffff,ffffffff");

        // Stack-bitmap deduplication of overlapping/repeated max-width ranges (0..=4095).
        let cpus_4096 = parse_cpu_range_list("0-4095,0-4095,128-512").unwrap();
        assert_eq!(cpus_4096.len(), 4096);
        assert_eq!(cpus_4096[0], 0);
        assert_eq!(cpus_4096[4095], 4095);

        let sparse_hi = parse_cpu_range_list("0,32,64").unwrap();
        assert_eq!(sparse_hi, alloc::vec![0, 32, 64]);
        assert_eq!(
            format_linux_cpumask(&sparse_hi).unwrap(),
            "1,00000001,00000001"
        );

        assert_eq!(format_linux_cpumask(&[35]).unwrap(), "8,00000000");

        assert_eq!(parse_affinity_mode(None), TunAffinityMode::XpsOnly);
        assert_eq!(parse_affinity_mode(Some("auto")), TunAffinityMode::XpsOnly);
        assert_eq!(parse_affinity_mode(Some("xps")), TunAffinityMode::XpsOnly);
        assert_eq!(
            parse_affinity_mode(Some("xps+rps")),
            TunAffinityMode::XpsAndRps
        );
        assert_eq!(parse_affinity_mode(Some("0")), TunAffinityMode::Disabled);
        assert_eq!(parse_affinity_mode(Some("off")), TunAffinityMode::Disabled);

        let status = "Name:\tkeelscaled\nCpus_allowed:\t0f\nCpus_allowed_list:\t0-3\n";
        assert_eq!(extract_proc_status_cpus_allowed(status), Some("0-3"));

        // Malformed, empty, reversed, or out-of-bounds CPU lists fail closed.
        assert!(parse_cpu_range_list("").is_none());
        assert!(parse_cpu_range_list("3-1").is_none());
        assert!(parse_cpu_range_list("0-99999").is_none());
        assert!(parse_cpu_range_list("0,,2").is_none());
        assert!(parse_cpu_range_list("cpu0").is_none());
        assert!(format_linux_cpumask(&[]).is_none());
    }

    #[test]
    fn v098_mock_sysfs_stripes_xps_and_rps_preserves_overrides_and_hardens_toctou() {
        let dir = std::env::temp_dir().join(format!(
            "keel-tun-affinity-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let net_root = dir.join("sys_class_net");
        let tun_dir = net_root.join("tailscale0").join("queues");
        for q in 0..4 {
            let tx_dir = tun_dir.join(format!("tx-{q}"));
            let rx_dir = tun_dir.join(format!("rx-{q}"));
            fs::create_dir_all(&tx_dir).unwrap();
            fs::create_dir_all(&rx_dir).unwrap();
            fs::write(tx_dir.join("xps_cpus"), "0\n").unwrap();
            fs::write(rx_dir.join("rps_cpus"), "00\n").unwrap();
        }
        // Pre-populate tx-2 with a non-zero operator override ("c") which MUST be preserved.
        fs::write(tun_dir.join("tx-2").join("xps_cpus"), "c\n").unwrap();

        // Bounded regular text reader check.
        let online_file = dir.join("online");
        fs::write(&online_file, "0-3\n").unwrap();
        assert_eq!(
            read_bounded_regular_text(&online_file, MAX_SYSFS_READ_BYTES).unwrap(),
            "0-3\n"
        );
        assert!(read_bounded_regular_text(&online_file, 2).is_err());

        // Single-core, single-queue, Disabled mode, restricted 1-CPU cpuset, disjoint cpuset,
        // and malformed Cpus_allowed_list must ALL fail closed with 0 writes.
        for (online, allowed, qcnt, mode) in [
            ("0\n", None, 4usize, TunAffinityMode::XpsAndRps),
            ("0-3\n", None, 1usize, TunAffinityMode::XpsAndRps),
            ("0-3\n", None, 4usize, TunAffinityMode::Disabled),
            ("0-7\n", Some("2\n"), 4usize, TunAffinityMode::XpsAndRps),
            ("0-3\n", Some("4-7\n"), 4usize, TunAffinityMode::XpsAndRps),
            ("0-7\n", Some("invalid\n"), 4usize, TunAffinityMode::XpsAndRps),
        ] {
            assert_eq!(
                apply_tun_queue_affinity_in_roots(
                    &net_root,
                    online,
                    allowed,
                    "tailscale0",
                    qcnt,
                    mode,
                ),
                0
            );
        }

        // Path traversal / invalid leading '-' or '.' or interior '..' ifnames rejected.
        for bad_if in ["../tailscale0", "-keel0", ".keel0", "keel..0"] {
            assert_eq!(
                apply_tun_queue_affinity_in_roots(
                    &net_root,
                    "0-3\n",
                    None,
                    bad_if,
                    4,
                    TunAffinityMode::XpsAndRps,
                ),
                0
            );
        }

        // XpsOnly mode with 4 allowed CPUs ("0-3") programs tx-0,1,3 -> 1,2,8 (leaving tx-2 == "c" and rx-* == "00").
        let xps_written = apply_tun_queue_affinity_in_roots(
            &net_root,
            "0-7\n",
            Some("0-3\n"),
            "tailscale0",
            4,
            TunAffinityMode::XpsOnly,
        );
        assert_eq!(xps_written, 3);
        for q in 0..4 {
            assert_eq!(
                fs::read_to_string(tun_dir.join(format!("rx-{q}")).join("rps_cpus"))
                    .unwrap()
                    .trim(),
                "00"
            );
        }

        // XpsAndRps: tx-0..3 are already non-zero so untouched, while rx-0..3 become "f".
        let rps_written = apply_tun_queue_affinity_in_roots(
            &net_root,
            "0-7\n",
            Some("0-3\n"),
            "tailscale0",
            4,
            TunAffinityMode::XpsAndRps,
        );
        assert_eq!(rps_written, 4);
        assert_eq!(
            fs::read_to_string(tun_dir.join("tx-0").join("xps_cpus"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(tun_dir.join("tx-1").join("xps_cpus"))
                .unwrap()
                .trim(),
            "2"
        );
        assert_eq!(
            fs::read_to_string(tun_dir.join("tx-2").join("xps_cpus"))
                .unwrap()
                .trim(),
            "c"
        );
        assert_eq!(
            fs::read_to_string(tun_dir.join("tx-3").join("xps_cpus"))
                .unwrap()
                .trim(),
            "8"
        );
        for q in 0..4 {
            assert_eq!(
                fs::read_to_string(tun_dir.join(format!("rx-{q}")).join("rps_cpus"))
                    .unwrap()
                    .trim(),
                "f"
            );
        }

        // >4-core round-robin XPS striping + 4096-CPU (1,152-byte) existing zero mask support:
        let wide_tun = net_root.join("keel1").join("queues");
        let zero_4096 = {
            let mut s = "00000000,".repeat(127);
            s.push_str("00000000\n");
            s
        };
        assert_eq!(zero_4096.len(), 1152);
        for q in 0..4 {
            let tx_dir = wide_tun.join(format!("tx-{q}"));
            fs::create_dir_all(&tx_dir).unwrap();
            fs::write(tx_dir.join("xps_cpus"), &zero_4096).unwrap();
        }
        assert_eq!(
            apply_tun_queue_affinity_in_roots(
                &net_root,
                "0-7\n",
                None,
                "keel1",
                4,
                TunAffinityMode::XpsOnly,
            ),
            4
        );
        for (q, want) in [(0, "11"), (1, "22"), (2, "44"), (3, "88")] {
            assert_eq!(
                fs::read_to_string(wide_tun.join(format!("tx-{q}")).join("xps_cpus"))
                    .unwrap()
                    .trim(),
                want
            );
        }

        // Symlinked xps_cpus, escaped net_root symlink, hardlinked xps_cpus, read-only rps_cpus,
        // and readerless FIFO MUST all be refused safely without hanging or clobbering.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt as _, symlink};
            let victim = dir.join("victim_file");
            fs::write(&victim, "0\n").unwrap();
            let sym_tun = net_root.join("keel0").join("queues").join("tx-0");
            fs::create_dir_all(&sym_tun).unwrap();
            symlink(&victim, sym_tun.join("xps_cpus")).unwrap();
            let hl_tun = net_root.join("keel0").join("queues").join("tx-1");
            fs::create_dir_all(&hl_tun).unwrap();
            let hl_victim = dir.join("hardlink_victim");
            fs::write(&hl_victim, "0\n").unwrap();
            fs::hard_link(&hl_victim, hl_tun.join("xps_cpus")).unwrap();

            let sym_rx = net_root.join("keel0").join("queues").join("rx-0");
            fs::create_dir_all(&sym_rx).unwrap();
            fs::write(sym_rx.join("rps_cpus"), "0\n").unwrap();
            fs::set_permissions(sym_rx.join("rps_cpus"), fs::Permissions::from_mode(0o444))
                .unwrap();

            // Escaped device symlink pointing outside `net_root` must be refused.
            let outside_tun = dir.join("outside_tun");
            fs::create_dir_all(outside_tun.join("queues").join("tx-0")).unwrap();
            fs::write(
                outside_tun.join("queues").join("tx-0").join("xps_cpus"),
                "0\n",
            )
            .unwrap();
            symlink(&outside_tun, net_root.join("escape0")).unwrap();

            assert_eq!(
                apply_tun_queue_affinity_in_roots(
                    &net_root,
                    "0-1\n",
                    None,
                    "keel0",
                    2,
                    TunAffinityMode::XpsAndRps,
                ),
                0
            );
            assert_eq!(
                apply_tun_queue_affinity_in_roots(
                    &net_root,
                    "0-1\n",
                    None,
                    "escape0",
                    2,
                    TunAffinityMode::XpsOnly,
                ),
                0
            );
            assert_eq!(fs::read_to_string(&victim).unwrap(), "0\n");
            assert_eq!(fs::read_to_string(&hl_victim).unwrap(), "0\n");
            assert_eq!(
                fs::read_to_string(outside_tun.join("queues").join("tx-0").join("xps_cpus"))
                    .unwrap(),
                "0\n"
            );

            // Readerless FIFO non-blocking verification (if `mkfifo` utility exists).
            let fifo_dir = net_root.join("fifo0").join("queues").join("tx-0");
            fs::create_dir_all(&fifo_dir).unwrap();
            let fifo_path = fifo_dir.join("xps_cpus");
            if let Ok(st) = std::process::Command::new("mkfifo").arg(&fifo_path).status()
                && st.success()
            {
                assert_eq!(
                    apply_tun_queue_affinity_in_roots(
                        &net_root,
                        "0-1\n",
                        None,
                        "fifo0",
                        2,
                        TunAffinityMode::XpsOnly,
                    ),
                    0
                );
            }
        }

        drop(fs::remove_dir_all(&dir));
    }
}
