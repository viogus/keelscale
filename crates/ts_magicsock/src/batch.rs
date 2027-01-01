//! Batched UDP sends:
//! - Apple connected sockets via Darwin's `sendmsg_x` (opt-in),
//! - Linux shared/unconnected sockets via `sendmmsg` (with sticky `IP_PKTINFO` / `IPV6_PKTINFO`
//!   source pinning preserved across every datagram in the batch).

use core::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::{io::Interest, net::UdpSocket};

/// Most datagrams per `sendmsg_x` / `sendmmsg` call.
pub(crate) const MAX_BATCH: usize = 64;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_UDP_GSO_SEGMENTS: usize = 44;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_UDP_GSO_PAYLOAD: usize = 64_000;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_SINGLE_WG_PACKET: usize = 1600;

/// Cleared if `sendmsg_x` turns out to be unusable at runtime.
static USABLE: AtomicBool = AtomicBool::new(true);

/// Cleared on Linux if `sendmmsg` turns out to be unsupported (`ENOSYS` / `EOPNOTSUPP`).
#[cfg(target_os = "linux")]
static UNCONNECTED_USABLE: AtomicBool = AtomicBool::new(true);
/// Cleared on Linux if `UDP_SEGMENT` (UDP GSO) itself is unsupported (`ENOPROTOOPT` / `ENOSYS`).
/// Interface/route-level `EIO` / `EMSGSIZE` / `EOPNOTSUPP` / `EINVAL` disable GSO only for the
/// failing candidate path so hardware-offload interfaces remain fast.
#[cfg(target_os = "linux")]
static UDP_GSO_USABLE: AtomicBool = AtomicBool::new(true);

/// Identify a leading run of `>= 2` same-peer packets eligible for `UDP_SEGMENT` coalescing:
/// segments `0..count - 1` have equal length `gso_size` and the optional final segment has
/// `0 < last_len <= gso_size`, keeping total payload within `MAX_UDP_GSO_PAYLOAD`.
#[cfg(test)]
pub(crate) fn next_gso_run<P: AsRef<[u8]>>(pkts: &[P]) -> Option<(usize, u16)> {
    next_gso_run_capped(pkts, MAX_UDP_GSO_PAYLOAD)
}

/// Variant of `next_gso_run` capped at `max_payload` aggregate bytes (e.g. `12_288 B` on
/// degraded paths).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn next_gso_run_capped<P: AsRef<[u8]>>(
    pkts: &[P],
    max_payload: usize,
) -> Option<(usize, u16)> {
    next_prefixed_gso_run_capped(0, pkts, max_payload)
}

/// Variant of [`next_gso_run`] accounting for a fixed `prefix_len` byte header (e.g. 8-byte Geneve
/// header) prepended via scatter-gather `iovec` onto every UDP segment in the GSO super-packet.
#[cfg(test)]
pub(crate) fn next_prefixed_gso_run<P: AsRef<[u8]>>(
    prefix_len: usize,
    pkts: &[P],
) -> Option<(usize, u16)> {
    next_prefixed_gso_run_capped(prefix_len, pkts, MAX_UDP_GSO_PAYLOAD)
}

/// Variant of `next_prefixed_gso_run` capped at `max_payload` aggregate bytes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn next_prefixed_gso_run_capped<P: AsRef<[u8]>>(
    prefix_len: usize,
    pkts: &[P],
    max_payload: usize,
) -> Option<(usize, u16)> {
    let cap = max_payload.min(MAX_UDP_GSO_PAYLOAD);
    if cap == 0 || pkts.len() < 2 {
        return None;
    }
    let s0 = pkts[0].as_ref().len();
    let s1 = pkts[1].as_ref().len();
    if s0 == 0 || s1 == 0 || s1 > s0 {
        return None;
    }
    let w0 = prefix_len.checked_add(s0)?;
    let w1 = prefix_len.checked_add(s1)?;
    if w0 > MAX_SINGLE_WG_PACKET {
        return None;
    }
    let mut count = 2usize;
    let mut total = w0.checked_add(w1)?;
    if total > cap {
        return None;
    }
    if s1 == s0 {
        for pkt in &pkts[2..] {
            if count >= MAX_UDP_GSO_SEGMENTS {
                break;
            }
            let next_len = pkt.as_ref().len();
            if next_len == 0 {
                break;
            }
            let Some(next_wire) = prefix_len.checked_add(next_len) else {
                break;
            };
            if total.saturating_add(next_wire) > cap {
                break;
            }
            if next_len == s0 {
                total += next_wire;
                count += 1;
            } else if next_len < s0 {
                count += 1;
                break;
            } else {
                break;
            }
        }
    }
    Some((count, w0 as u16))
}

#[cfg(target_os = "linux")]
fn plain_prefix_len<P: AsRef<[u8]>>(pkts: &[P], try_gso: bool, max_gso_payload: usize) -> usize {
    plain_prefixed_len(0, pkts, try_gso, max_gso_payload)
}

#[cfg(target_os = "linux")]
fn plain_prefixed_len<P: AsRef<[u8]>>(
    prefix_len: usize,
    pkts: &[P],
    try_gso: bool,
    max_gso_payload: usize,
) -> usize {
    let limit = pkts.len().min(MAX_BATCH);
    if !try_gso || max_gso_payload == 0 {
        return limit;
    }
    for i in 1..limit {
        if next_prefixed_gso_run_capped(prefix_len, &pkts[i..], max_gso_payload).is_some() {
            return i;
        }
    }
    limit
}

/// Whether batched sends may be attempted on connected sockets (Apple).
pub(crate) fn usable() -> bool {
    cfg!(target_vendor = "apple") && USABLE.load(Ordering::Relaxed)
}

/// Whether batched `sendmmsg` sends may be attempted on the shared Linux socket.
pub(crate) fn unconnected_usable() -> bool {
    #[cfg(target_os = "linux")]
    {
        UNCONNECTED_USABLE.load(Ordering::Relaxed)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Send `pkts` to `dst` on the shared unconnected Linux socket using `UDP_SEGMENT` scatter-gather
/// when `allow_gso` is true and equal-length bursts appear (capped at `max_gso_payload` bytes),
/// falling back transparently to `sendmmsg` and returning
/// `(sent, pktinfo_invalidated, path_gso_disabled, gso_bytes_sent)`.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_to_from_batch<P: AsRef<[u8]>>(
    sock: &UdpSocket,
    pkts: &[P],
    dst: SocketAddr,
    local_ip: Option<IpAddr>,
    bound_addr: SocketAddr,
    allow_gso: bool,
    max_gso_payload: usize,
    abort: &std::sync::atomic::AtomicBool,
) -> (usize, bool, bool, usize) {
    let dst = crate::sock::canonical_socket_addr(dst);
    let src_ip = crate::pktinfo::can_use_pktinfo(dst, local_ip, bound_addr);
    let wire_dst = crate::pktinfo::map_dst_for_socket(dst, bound_addr.is_ipv6());
    let gso_allowed = allow_gso && max_gso_payload > 0 && crate::pktinfo::udp_gso_allowed();

    let mut sent = 0usize;
    let mut gso_bytes_sent = 0usize;
    let mut probe_einval_via_mmsg = false;
    let mut batch_use_gso = true;
    let mut path_gso_disabled = false;
    while sent < pkts.len() {
        if abort.load(Ordering::Acquire) {
            return (sent, false, path_gso_disabled, gso_bytes_sent);
        }
        let rest = &pkts[sent..];
        let use_gso = gso_allowed
            && batch_use_gso
            && !probe_einval_via_mmsg
            && UDP_GSO_USABLE.load(Ordering::Relaxed);
        if use_gso && let Some((run_len, gso_size)) = next_gso_run_capped(rest, max_gso_payload) {
            let chunk = &rest[..run_len];
            match sock
                .async_io(Interest::WRITABLE, || {
                    if abort.load(Ordering::Acquire) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            "only_tcp_443 active",
                        ));
                    }
                    sys_linux::send_gso_chunk(sock, chunk, wire_dst, src_ip, gso_size)
                })
                .await
            {
                Ok(()) => {
                    for p in chunk {
                        gso_bytes_sent = gso_bytes_sent.saturating_add(p.as_ref().len());
                    }
                    sent += run_len;
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {
                    return (sent, false, path_gso_disabled, gso_bytes_sent);
                }
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    // Disambiguate stale PKTINFO / path-specific EINVAL vs global kernel lack of
                    // `UDP_SEGMENT` by retrying this slice once via `sendmmsg` below.
                    probe_einval_via_mmsg = true;
                    continue;
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EIO | libc::EMSGSIZE | libc::EOPNOTSUPP)
                    ) =>
                {
                    tracing::debug!(
                        %dst,
                        error = %e,
                        "magicsock: path-level UDP_SEGMENT unavailable; disabling GSO for candidate path"
                    );
                    batch_use_gso = false;
                    path_gso_disabled = true;
                    continue;
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOPROTOOPT | libc::ENOSYS)) => {
                    tracing::info!(
                        %dst,
                        error = %e,
                        "magicsock: UDP_SEGMENT unsupported by kernel; falling back to sendmmsg"
                    );
                    UDP_GSO_USABLE.store(false, Ordering::Relaxed);
                    continue;
                }
                Err(e)
                    if src_ip.is_some()
                        && crate::pktinfo::should_fallback_from_pktinfo_error(&e) =>
                {
                    tracing::debug!(
                        %dst,
                        src_ip = ?src_ip,
                        error = %e,
                        "magicsock: UDP_SEGMENT with PKTINFO failed; deferring to per-packet send fallback"
                    );
                    return (sent, false, path_gso_disabled, gso_bytes_sent);
                }
                Err(e) => {
                    tracing::trace!(%dst, error = %e, "magicsock: UDP_SEGMENT send failed");
                    return (sent, false, path_gso_disabled, gso_bytes_sent);
                }
            }
        }

        let plain_len = plain_prefix_len(rest, use_gso, max_gso_payload);
        let chunk = &rest[..plain_len];
        match sock
            .async_io(Interest::WRITABLE, || {
                if abort.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "only_tcp_443 active",
                    ));
                }
                sys_linux::send_to_from_chunk(sock, chunk, wire_dst, src_ip)
            })
            .await
        {
            Ok(n) if n > 0 => {
                if probe_einval_via_mmsg {
                    tracing::debug!(
                        %dst,
                        "magicsock: UDP_SEGMENT returned EINVAL while sendmmsg succeeded; disabling GSO for candidate path"
                    );
                    batch_use_gso = false;
                    path_gso_disabled = true;
                    probe_einval_via_mmsg = false;
                }
                sent += n;
            }
            Ok(_) => return (sent, false, path_gso_disabled, gso_bytes_sent),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {
                return (sent, false, path_gso_disabled, gso_bytes_sent);
            }
            Err(e)
                if src_ip.is_some() && crate::pktinfo::should_fallback_from_pktinfo_error(&e) =>
            {
                tracing::debug!(
                    %dst,
                    src_ip = ?src_ip,
                    error = %e,
                    "magicsock: sendmmsg with PKTINFO failed; deferring to per-packet send fallback"
                );
                // Do not clear `local_ip` preemptively here: the caller falls back to per-packet
                // `send_wireguard` for `&pkts[sent..]`, which only invalidates `local_ip` if plain
                // `send_to` succeeds (proving `src_ip`, not the destination/network, caused the error).
                return (sent, false, path_gso_disabled, gso_bytes_sent);
            }
            Err(e) => {
                if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
                    tracing::warn!(error = %e, "magicsock: sendmmsg unusable; batching disabled");
                    UNCONNECTED_USABLE.store(false, Ordering::Relaxed);
                } else {
                    tracing::trace!(%dst, error = %e, "magicsock: sendmmsg batch failed");
                }
                return (sent, false, path_gso_disabled, gso_bytes_sent);
            }
        }
    }
    (sent, false, path_gso_disabled, gso_bytes_sent)
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn send_to_from_batch<P: AsRef<[u8]>>(
    _sock: &UdpSocket,
    _pkts: &[P],
    _dst: SocketAddr,
    _local_ip: Option<IpAddr>,
    _bound_addr: SocketAddr,
    _allow_gso: bool,
    _max_gso_payload: usize,
    _abort: &std::sync::atomic::AtomicBool,
) -> (usize, bool, bool, usize) {
    (0, false, false, 0)
}

/// Send `pkts` to `dst` on the shared unconnected Linux socket with a fixed wire `prefix` (e.g.
/// the 8-byte Geneve WireGuard header) prepended via zero-copy scatter-gather `iovec`:
/// - Uses `2N-iovec` `sendmsg` + `UDP_SEGMENT` (`gso_size = prefix.len() + pkt_len`, capped at
///   `max_gso_payload` bytes) when `allow_gso` is true and equal-length runs appear,
/// - Transparently retries and falls back to `2-iovec` `sendmmsg` on path/kernel GSO errors,
///   returning `(sent, path_gso_disabled)`.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_prefixed_to_batch<P: AsRef<[u8]>>(
    sock: &UdpSocket,
    prefix: &[u8],
    pkts: &[P],
    dst: SocketAddr,
    bound_addr: SocketAddr,
    allow_gso: bool,
    max_gso_payload: usize,
    abort: &std::sync::atomic::AtomicBool,
) -> (usize, bool) {
    let dst = crate::sock::canonical_socket_addr(dst);
    let wire_dst = crate::pktinfo::map_dst_for_socket(dst, bound_addr.is_ipv6());
    let gso_allowed = allow_gso && max_gso_payload > 0 && crate::pktinfo::udp_gso_allowed();
    let mut sent = 0usize;
    let mut probe_einval_via_mmsg = false;
    let mut batch_use_gso = true;
    let mut path_gso_disabled = false;

    while sent < pkts.len() {
        if abort.load(Ordering::Acquire) {
            return (sent, path_gso_disabled);
        }
        let rest = &pkts[sent..];
        let use_gso = gso_allowed
            && batch_use_gso
            && !probe_einval_via_mmsg
            && UDP_GSO_USABLE.load(Ordering::Relaxed);
        if use_gso
            && let Some((run_len, gso_size)) =
                next_prefixed_gso_run_capped(prefix.len(), rest, max_gso_payload)
        {
            let chunk = &rest[..run_len];
            match sock
                .async_io(Interest::WRITABLE, || {
                    if abort.load(Ordering::Acquire) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            "only_tcp_443 active",
                        ));
                    }
                    sys_linux::send_prefixed_gso_chunk(sock, prefix, chunk, wire_dst, gso_size)
                })
                .await
            {
                Ok(()) => {
                    sent += run_len;
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {
                    return (sent, path_gso_disabled);
                }
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    probe_einval_via_mmsg = true;
                    continue;
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EIO | libc::EMSGSIZE | libc::EOPNOTSUPP)
                    ) =>
                {
                    tracing::debug!(
                        %dst,
                        error = %e,
                        "magicsock: path-level prefixed UDP_SEGMENT unavailable; disabling GSO for relay path"
                    );
                    batch_use_gso = false;
                    path_gso_disabled = true;
                    continue;
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOPROTOOPT | libc::ENOSYS)) => {
                    tracing::info!(
                        %dst,
                        error = %e,
                        "magicsock: UDP_SEGMENT unsupported by kernel; falling back to sendmmsg"
                    );
                    UDP_GSO_USABLE.store(false, Ordering::Relaxed);
                    continue;
                }
                Err(e) => {
                    tracing::trace!(%dst, error = %e, "magicsock: prefixed UDP_SEGMENT send failed");
                    return (sent, path_gso_disabled);
                }
            }
        }

        let plain_len = plain_prefixed_len(prefix.len(), rest, use_gso, max_gso_payload);
        let chunk = &rest[..plain_len];
        match sock
            .async_io(Interest::WRITABLE, || {
                if abort.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "only_tcp_443 active",
                    ));
                }
                sys_linux::send_prefixed_chunk(sock, prefix, chunk, wire_dst)
            })
            .await
        {
            Ok(n) if n > 0 => {
                if probe_einval_via_mmsg {
                    tracing::debug!(
                        %dst,
                        "magicsock: prefixed UDP_SEGMENT returned EINVAL while sendmmsg succeeded; disabling GSO for relay path"
                    );
                    batch_use_gso = false;
                    path_gso_disabled = true;
                    probe_einval_via_mmsg = false;
                }
                sent += n;
            }
            Ok(_) => return (sent, path_gso_disabled),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {
                return (sent, path_gso_disabled);
            }
            Err(e) => {
                if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
                    tracing::warn!(error = %e, "magicsock: sendmmsg unusable; batching disabled");
                    UNCONNECTED_USABLE.store(false, Ordering::Relaxed);
                } else {
                    tracing::trace!(%dst, error = %e, "magicsock: prefixed sendmmsg batch failed");
                }
                return (sent, path_gso_disabled);
            }
        }
    }
    (sent, path_gso_disabled)
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn send_prefixed_to_batch<P: AsRef<[u8]>>(
    _sock: &UdpSocket,
    _prefix: &[u8],
    _pkts: &[P],
    _dst: SocketAddr,
    _bound_addr: SocketAddr,
    _allow_gso: bool,
    _max_gso_payload: usize,
    _abort: &std::sync::atomic::AtomicBool,
) -> (usize, bool) {
    (0, false)
}

/// Core retry loop for [`send_per_pkt_prefixed_batch`]: resumes cleanly from `sent += k` on
/// partial writes or `WouldBlock` without ever re-mutating or double-XORing `prefixes`.
#[cfg(any(unix, test))]
async fn send_per_pkt_prefixed_with<P, F>(
    sock: &UdpSocket,
    prefixes: &[[u8; 8]],
    pkts: &[P],
    abort: &std::sync::atomic::AtomicBool,
    mut send_chunk: F,
) -> usize
where
    P: AsRef<[u8]>,
    F: FnMut(&[[u8; 8]], &[P]) -> std::io::Result<usize>,
{
    let total = pkts.len().min(prefixes.len());
    let mut sent = 0usize;
    while sent < total {
        if abort.load(Ordering::Acquire) {
            return sent;
        }
        let end = (sent + MAX_BATCH).min(total);
        let pfx_chunk = &prefixes[sent..end];
        let pkt_chunk = &pkts[sent..end];
        match sock
            .async_io(Interest::WRITABLE, || {
                if abort.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "only_tcp_443 active",
                    ));
                }
                send_chunk(pfx_chunk, pkt_chunk)
            })
            .await
        {
            Ok(k) if k > 0 => sent += k.min(pkt_chunk.len()),
            Ok(_) => return sent,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => return sent,
            Err(e) => {
                #[cfg(target_os = "linux")]
                if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
                    tracing::warn!(error = %e, "magicsock: sendmmsg unusable; batching disabled");
                    UNCONNECTED_USABLE.store(false, Ordering::Relaxed);
                } else {
                    tracing::trace!(error = %e, "magicsock: per-pkt prefixed sendmmsg batch failed");
                }
                #[cfg(not(target_os = "linux"))]
                tracing::trace!(error = %e, "magicsock: per-pkt prefixed send batch failed");
                return sent;
            }
        }
    }
    sent
}

/// Send `pkts` to `dst` with a distinct 8-byte header prefix per packet (`prefixes[i]` + `pkts[i]`)
/// via zero-copy `iovec[2]` scatter-gather (`sendmmsg` on Linux, `sendmsg` fallback on other Unix
/// targets). Partial writes resume from `k` without re-masking any prefix.
pub(crate) async fn send_per_pkt_prefixed_batch<P: AsRef<[u8]>>(
    sock: &UdpSocket,
    prefixes: &[[u8; 8]],
    pkts: &[P],
    dst: SocketAddr,
    bound_addr: SocketAddr,
    abort: &std::sync::atomic::AtomicBool,
) -> usize {
    let dst = crate::sock::canonical_socket_addr(dst);
    let wire_dst = crate::pktinfo::map_dst_for_socket(dst, bound_addr.is_ipv6());
    #[cfg(target_os = "linux")]
    {
        if !UNCONNECTED_USABLE.load(Ordering::Relaxed) {
            return 0;
        }
        send_per_pkt_prefixed_with(sock, prefixes, pkts, abort, |pfxs, chunk| {
            sys_linux::send_per_pkt_prefixed_chunk(sock, pfxs, chunk, wire_dst)
        })
        .await
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        send_per_pkt_prefixed_with(sock, prefixes, pkts, abort, |pfxs, chunk| {
            sys_unix_prefixed::send_per_pkt_prefixed_chunk(sock, pfxs, chunk, wire_dst)
        })
        .await
    }
    #[cfg(not(unix))]
    {
        let _ = (sock, prefixes, pkts, wire_dst, abort);
        0
    }
}

/// Mask each packet's 8-byte Geneve header into a stack array `[[u8; 8]; MAX_BATCH]` and dispatch
/// via [`send_per_pkt_prefixed_batch`] without copying payloads or double-XORing on partial sends.
pub(crate) async fn send_masked_geneve_batch<P: AsRef<[u8]>>(
    sock: &UdpSocket,
    geneve_hdr: [u8; 8],
    relay_key: &crate::header_mask::HeaderMaskKey,
    wire_pkts: &[P],
    dst: SocketAddr,
    bound_addr: SocketAddr,
    abort: &std::sync::atomic::AtomicBool,
) -> usize {
    let mut sent = 0usize;
    let mut masked_hdrs = [[0u8; 8]; MAX_BATCH];
    while sent < wire_pkts.len() {
        let chunk_len = (wire_pkts.len() - sent).min(MAX_BATCH);
        let chunk = &wire_pkts[sent..sent + chunk_len];
        for (hdr, p) in masked_hdrs[..chunk_len].iter_mut().zip(chunk) {
            *hdr = geneve_hdr;
            relay_key.mask_geneve_in_place(hdr, p.as_ref());
        }
        let n = send_per_pkt_prefixed_batch(
            sock,
            &masked_hdrs[..chunk_len],
            chunk,
            dst,
            bound_addr,
            abort,
        )
        .await;
        sent += n;
        if n < chunk_len {
            break;
        }
    }
    sent
}

#[cfg(all(unix, not(target_os = "linux")))]
mod sys_unix_prefixed {
    use core::net::SocketAddr;
    use std::os::fd::AsRawFd;

    use tokio::net::UdpSocket;

    pub(super) fn send_per_pkt_prefixed_chunk<P: AsRef<[u8]>>(
        sock: &UdpSocket,
        prefixes: &[[u8; 8]],
        pkts: &[P],
        wire_dst: SocketAddr,
    ) -> std::io::Result<usize> {
        let n = pkts.len().min(prefixes.len());
        if n == 0 {
            return Ok(0);
        }
        let raw_dst: socket2::SockAddr = wire_dst.into();
        let mut sent = 0usize;
        for (pfx, p) in prefixes[..n].iter().zip(&pkts[..n]) {
            let p = p.as_ref();
            let mut iovs = [
                libc::iovec {
                    iov_base: pfx.as_ptr().cast_mut().cast(),
                    iov_len: pfx.len(),
                },
                libc::iovec {
                    iov_base: p.as_ptr().cast_mut().cast(),
                    iov_len: p.len(),
                },
            ];
            // SAFETY: zeroed `msghdr` avoids platform private padding fields.
            let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
            hdr.msg_name = raw_dst.as_ptr().cast_mut().cast();
            hdr.msg_namelen = raw_dst.len() as _;
            hdr.msg_iov = iovs.as_mut_ptr();
            hdr.msg_iovlen = 2 as _;

            let mut ok = false;
            for _ in 0..3 {
                // SAFETY: `hdr`, `iovs`, `raw_dst`, `pfx`, and `p` outlive this call.
                let r =
                    unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const hdr, libc::MSG_DONTWAIT) };
                if r >= 0 {
                    ok = true;
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return if sent > 0 { Ok(sent) } else { Err(err) };
            }
            if !ok {
                return if sent > 0 {
                    Ok(sent)
                } else {
                    Err(std::io::Error::from_raw_os_error(libc::EINTR))
                };
            }
            sent += 1;
        }
        Ok(sent)
    }
}

#[cfg(target_os = "linux")]
mod sys_linux {
    use core::net::{IpAddr, SocketAddr};
    use std::os::fd::AsRawFd;

    use tokio::net::UdpSocket;

    use super::{MAX_BATCH, MAX_UDP_GSO_SEGMENTS};

    pub(super) fn send_gso_chunk<P: AsRef<[u8]>>(
        sock: &UdpSocket,
        pkts: &[P],
        wire_dst: SocketAddr,
        src_ip: Option<IpAddr>,
        gso_size: u16,
    ) -> std::io::Result<()> {
        let n = pkts.len().min(MAX_UDP_GSO_SEGMENTS);
        if n == 0 {
            return Ok(());
        }
        let raw_dst: socket2::SockAddr = wire_dst.into();
        let mut iovs: [libc::iovec; MAX_UDP_GSO_SEGMENTS] = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; MAX_UDP_GSO_SEGMENTS];
        for (iov, p) in iovs[..n].iter_mut().zip(&pkts[..n]) {
            let p = p.as_ref();
            iov.iov_base = p.as_ptr().cast_mut().cast();
            iov.iov_len = p.len();
        }
        let mut cmsg_buf = crate::pktinfo::AlignedCmsgBuf::default();
        let controllen = crate::pktinfo::encode_tx_cmsgs(&mut cmsg_buf, src_ip, Some(gso_size));
        // SAFETY: zeroed `msghdr` avoids platform private padding fields on musl.
        let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr.msg_name = raw_dst.as_ptr().cast_mut().cast();
        hdr.msg_namelen = raw_dst.len() as _;
        hdr.msg_iov = iovs.as_mut_ptr();
        hdr.msg_iovlen = n as _;
        if controllen > 0 {
            hdr.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
            hdr.msg_controllen = controllen as _;
        }

        for _ in 0..3 {
            // SAFETY: `hdr`, `iovs[..n]`, `raw_dst`, `cmsg_buf`, and every slice in `pkts[..n]`
            // outlive this synchronous nonblocking call.
            let r = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const hdr, libc::MSG_DONTWAIT) };
            if r >= 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
        Err(std::io::Error::from_raw_os_error(libc::EINTR))
    }

    pub(super) fn send_prefixed_gso_chunk<P: AsRef<[u8]>>(
        sock: &UdpSocket,
        prefix: &[u8],
        pkts: &[P],
        wire_dst: SocketAddr,
        gso_size: u16,
    ) -> std::io::Result<()> {
        let n = pkts.len().min(MAX_UDP_GSO_SEGMENTS);
        if n == 0 {
            return Ok(());
        }
        let raw_dst: socket2::SockAddr = wire_dst.into();
        let prefix_iov = libc::iovec {
            iov_base: prefix.as_ptr().cast_mut().cast(),
            iov_len: prefix.len(),
        };
        let mut iovs: [[libc::iovec; 2]; MAX_UDP_GSO_SEGMENTS] = [[
            prefix_iov,
            libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            },
        ]; MAX_UDP_GSO_SEGMENTS];
        for (pair, p) in iovs[..n].iter_mut().zip(&pkts[..n]) {
            let p = p.as_ref();
            pair[1].iov_base = p.as_ptr().cast_mut().cast();
            pair[1].iov_len = p.len();
        }
        let mut cmsg_buf = crate::pktinfo::AlignedCmsgBuf::default();
        let controllen = crate::pktinfo::encode_tx_cmsgs(&mut cmsg_buf, None, Some(gso_size));
        // SAFETY: zeroed `msghdr` avoids platform private padding fields on musl.
        let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr.msg_name = raw_dst.as_ptr().cast_mut().cast();
        hdr.msg_namelen = raw_dst.len() as _;
        // `[[libc::iovec; 2]; N]` has identical contiguous layout to `[libc::iovec; 2 * N]` and
        // `2 * MAX_UDP_GSO_SEGMENTS == 88 <= UIO_MAXIOV (1024)`.
        hdr.msg_iov = iovs.as_mut_ptr().cast::<libc::iovec>();
        hdr.msg_iovlen = (n * 2) as _;
        if controllen > 0 {
            hdr.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
            hdr.msg_controllen = controllen as _;
        }

        for _ in 0..3 {
            // SAFETY: `hdr`, `iovs[..n]`, `prefix`, `raw_dst`, `cmsg_buf`, and every slice in
            // `pkts[..n]` outlive this synchronous nonblocking call.
            let r = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const hdr, libc::MSG_DONTWAIT) };
            if r >= 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
        Err(std::io::Error::from_raw_os_error(libc::EINTR))
    }

    pub(super) fn send_to_from_chunk<P: AsRef<[u8]>>(
        sock: &UdpSocket,
        pkts: &[P],
        wire_dst: SocketAddr,
        src_ip: Option<IpAddr>,
    ) -> std::io::Result<usize> {
        let n = pkts.len().min(MAX_BATCH);
        if n == 0 {
            return Ok(0);
        }

        let raw_dst: socket2::SockAddr = wire_dst.into();
        let mut iovs: [libc::iovec; MAX_BATCH] = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; MAX_BATCH];
        for (iov, p) in iovs.iter_mut().zip(&pkts[..n]) {
            let p = p.as_ref();
            iov.iov_base = p.as_ptr().cast_mut().cast();
            iov.iov_len = p.len();
        }

        let mut cmsg_buf = crate::pktinfo::AlignedCmsgBuf::default();
        let controllen = src_ip
            .map(|ip| crate::pktinfo::encode_pktinfo_cmsg(&mut cmsg_buf, ip))
            .unwrap_or(0);

        let mut hdrs: [libc::mmsghdr; MAX_BATCH] = core::array::from_fn(|i| {
            // SAFETY: zeroed `mmsghdr` avoids platform private padding fields in `msghdr`.
            let mut h: libc::mmsghdr = unsafe { core::mem::zeroed() };
            h.msg_hdr.msg_name = raw_dst.as_ptr().cast_mut().cast();
            h.msg_hdr.msg_namelen = raw_dst.len() as _;
            h.msg_hdr.msg_iov = (&raw const iovs[i]).cast_mut();
            h.msg_hdr.msg_iovlen = 1 as _;
            if controllen > 0 {
                h.msg_hdr.msg_control = cmsg_buf.buf.as_ptr().cast_mut().cast();
                h.msg_hdr.msg_controllen = controllen as _;
            }
            h
        });

        for _ in 0..3 {
            // SAFETY: `hdrs[..n]`, `iovs[..n]`, `raw_dst`, `cmsg_buf`, and every packet slice in
            // `pkts[..n]` outlive this synchronous nonblocking call. Kernel sendmsg only reads
            // `msg_name` and `msg_control`.
            let r = unsafe {
                libc::sendmmsg(
                    sock.as_raw_fd(),
                    hdrs.as_mut_ptr(),
                    n as _,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if r >= 0 {
                return Ok((r as usize).min(n));
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
        Err(std::io::Error::from_raw_os_error(libc::EINTR))
    }

    pub(super) fn send_prefixed_chunk<P: AsRef<[u8]>>(
        sock: &UdpSocket,
        prefix: &[u8],
        pkts: &[P],
        wire_dst: SocketAddr,
    ) -> std::io::Result<usize> {
        let n = pkts.len().min(MAX_BATCH);
        if n == 0 {
            return Ok(0);
        }

        let raw_dst: socket2::SockAddr = wire_dst.into();
        let prefix_iov = libc::iovec {
            iov_base: prefix.as_ptr().cast_mut().cast(),
            iov_len: prefix.len(),
        };
        let mut iovs: [[libc::iovec; 2]; MAX_BATCH] = [[
            prefix_iov,
            libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            },
        ]; MAX_BATCH];
        for (pair, p) in iovs[..n].iter_mut().zip(&pkts[..n]) {
            let p = p.as_ref();
            pair[1].iov_base = p.as_ptr().cast_mut().cast();
            pair[1].iov_len = p.len();
        }

        // Derive the outer base pointer once before building `hdrs` so `IndexMut` never reborrows
        // `iovs` and invalidates pointers stored in earlier `hdrs[0..i].msg_hdr.msg_iov`.
        let iovs_ptr = iovs.as_mut_ptr();
        let mut hdrs: [libc::mmsghdr; MAX_BATCH] = core::array::from_fn(|i| {
            // SAFETY: zeroed `mmsghdr` avoids platform private padding fields in `msghdr`.
            let mut h: libc::mmsghdr = unsafe { core::mem::zeroed() };
            h.msg_hdr.msg_name = raw_dst.as_ptr().cast_mut().cast();
            h.msg_hdr.msg_namelen = raw_dst.len() as _;
            // SAFETY: `i < MAX_BATCH` (`iovs.len()`), derived from the single outer `iovs_ptr`.
            h.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) }.cast::<libc::iovec>();
            h.msg_hdr.msg_iovlen = 2 as _;
            h
        });

        for _ in 0..3 {
            // SAFETY: `hdrs[..n]`, `iovs[..n]`, `raw_dst`, `prefix`, and every packet slice in
            // `pkts[..n]` outlive this synchronous nonblocking call.
            let r = unsafe {
                libc::sendmmsg(
                    sock.as_raw_fd(),
                    hdrs.as_mut_ptr(),
                    n as _,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if r >= 0 {
                return Ok((r as usize).min(n));
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
        Err(std::io::Error::from_raw_os_error(libc::EINTR))
    }

    pub(super) fn send_per_pkt_prefixed_chunk<P: AsRef<[u8]>>(
        sock: &UdpSocket,
        prefixes: &[[u8; 8]],
        pkts: &[P],
        wire_dst: SocketAddr,
    ) -> std::io::Result<usize> {
        let n = pkts.len().min(prefixes.len()).min(MAX_BATCH);
        if n == 0 {
            return Ok(0);
        }

        let raw_dst: socket2::SockAddr = wire_dst.into();
        let mut iovs: [[libc::iovec; 2]; MAX_BATCH] = [[
            libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            },
            libc::iovec {
                iov_base: core::ptr::null_mut(),
                iov_len: 0,
            },
        ]; MAX_BATCH];
        for ((pair, pfx), p) in iovs[..n].iter_mut().zip(&prefixes[..n]).zip(&pkts[..n]) {
            pair[0].iov_base = pfx.as_ptr().cast_mut().cast();
            pair[0].iov_len = pfx.len();
            let p = p.as_ref();
            pair[1].iov_base = p.as_ptr().cast_mut().cast();
            pair[1].iov_len = p.len();
        }

        // Derive the outer base pointer once before building `hdrs` so `IndexMut` never reborrows
        // `iovs` and invalidates pointers stored in earlier `hdrs[0..i].msg_hdr.msg_iov`.
        let iovs_ptr = iovs.as_mut_ptr();
        let mut hdrs: [libc::mmsghdr; MAX_BATCH] = core::array::from_fn(|i| {
            // SAFETY: zeroed `mmsghdr` avoids platform private padding fields in `msghdr`.
            let mut h: libc::mmsghdr = unsafe { core::mem::zeroed() };
            h.msg_hdr.msg_name = raw_dst.as_ptr().cast_mut().cast();
            h.msg_hdr.msg_namelen = raw_dst.len() as _;
            // SAFETY: `i < MAX_BATCH` (`iovs.len()`), derived from the single outer `iovs_ptr`.
            h.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) }.cast::<libc::iovec>();
            h.msg_hdr.msg_iovlen = 2 as _;
            h
        });

        for _ in 0..3 {
            // SAFETY: `hdrs[..n]`, `iovs[..n]`, `raw_dst`, `prefixes[..n]`, and every packet slice
            // in `pkts[..n]` outlive this synchronous nonblocking call.
            let r = unsafe {
                libc::sendmmsg(
                    sock.as_raw_fd(),
                    hdrs.as_mut_ptr(),
                    n as _,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if r >= 0 {
                return Ok((r as usize).min(n));
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
        Err(std::io::Error::from_raw_os_error(libc::EINTR))
    }
}

/// Send every datagram in `pkts` on the connected socket `sock`, in batches of up to
/// [`MAX_BATCH`]. Stops immediately before any datagram exceeding `max_payload` so the caller's
/// per-packet fallback surfaces `EMSGSIZE` cleanly instead of passing an unencodable payload to
/// Darwin `sendmsg_x` under `flow_divert`.
pub(crate) async fn send<P: AsRef<[u8]>>(
    sock: &UdpSocket,
    pkts: &[P],
    max_payload: usize,
    abort: &std::sync::atomic::AtomicBool,
) -> usize {
    let mut sent = 0;
    while sent < pkts.len() {
        if abort.load(Ordering::Acquire) {
            return sent;
        }
        let rest = &pkts[sent..pkts.len().min(sent + MAX_BATCH)];
        let valid_len = rest
            .iter()
            .take_while(|p| p.as_ref().len() <= max_payload)
            .count();
        if valid_len == 0 {
            return sent;
        }
        let chunk = &rest[..valid_len];
        match sock
            .async_io(Interest::WRITABLE, || {
                if abort.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "only_tcp_443 active",
                    ));
                }
                sys::send_batch(sock, chunk)
            })
            .await
        {
            // The kernel may take fewer than offered; continue with the rest.
            Ok(n) if n > 0 => sent += n,
            Ok(_) => return sent,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => return sent,
            Err(e) => {
                if matches!(
                    e.raw_os_error(),
                    Some(sys::ENOSYS | sys::EOPNOTSUPP | sys::EINVAL)
                ) {
                    tracing::warn!(error = %e, "magicsock: sendmsg_x unusable; batching disabled");
                    USABLE.store(false, Ordering::Relaxed);
                } else {
                    tracing::trace!(error = %e, "magicsock: batched send failed");
                }
                return sent;
            }
        }
    }
    sent
}

#[cfg(target_vendor = "apple")]
mod sys {
    use std::os::fd::AsRawFd;

    pub(super) use libc::{EINVAL, ENOSYS, EOPNOTSUPP};
    use tokio::net::UdpSocket;

    use super::MAX_BATCH;

    /// `struct msghdr_x` from xnu `bsd/sys/socket_private.h`.
    #[repr(C)]
    struct MsghdrX {
        msg_name: *mut libc::c_void,
        msg_namelen: libc::socklen_t,
        msg_iov: *mut libc::iovec,
        msg_iovlen: libc::c_int,
        msg_control: *mut libc::c_void,
        msg_controllen: libc::socklen_t,
        msg_flags: libc::c_int,
        msg_datalen: libc::size_t,
    }

    unsafe extern "C" {
        fn sendmsg_x(
            s: libc::c_int,
            msgp: *const MsghdrX,
            cnt: libc::c_uint,
            flags: libc::c_int,
        ) -> isize;
    }

    /// One non-blocking `sendmsg_x` of up to [`MAX_BATCH`] datagrams; `WouldBlock` when the
    /// socket buffer is full.
    pub(super) fn send_batch<P: AsRef<[u8]>>(
        sock: &UdpSocket,
        pkts: &[P],
    ) -> std::io::Result<usize> {
        let n = pkts.len().min(MAX_BATCH);
        let mut iovs: [libc::iovec; MAX_BATCH] = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; MAX_BATCH];
        for (iov, p) in iovs.iter_mut().zip(&pkts[..n]) {
            let p = p.as_ref();
            iov.iov_base = p.as_ptr().cast_mut().cast();
            iov.iov_len = p.len();
        }
        let hdrs: [MsghdrX; MAX_BATCH] = core::array::from_fn(|i| MsghdrX {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: (&raw const iovs[i]).cast_mut(),
            msg_iovlen: 1,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
            msg_datalen: 0,
        });
        // SAFETY: `hdrs[..n]` point at `iovs[..n]`, which point at the `n` borrowed packet buffers;
        // all outlive the call, which only reads them. The socket is connected, so no address is
        // passed. `n <= MAX_BATCH` fits a c_uint.
        let r = unsafe {
            sendmsg_x(
                sock.as_raw_fd(),
                hdrs.as_ptr(),
                n as libc::c_uint,
                libc::MSG_DONTWAIT,
            )
        };
        if r < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(r as usize)
        }
    }
}

#[cfg(not(target_vendor = "apple"))]
mod sys {
    pub(super) const ENOSYS: i32 = 38;
    pub(super) const EOPNOTSUPP: i32 = 95;
    pub(super) const EINVAL: i32 = 22;

    pub(super) fn send_batch<P: AsRef<[u8]>>(
        _: &tokio::net::UdpSocket,
        _: &[P],
    ) -> std::io::Result<usize> {
        Err(std::io::Error::from_raw_os_error(ENOSYS))
    }
}

#[cfg(test)]
mod gso_run_tests {
    use super::*;

    #[test]
    fn next_gso_run_groups_uniform_frames_and_stops_at_tail_or_boundary() {
        let same_and_tail: Vec<Vec<u8>> = vec![
            vec![1; 1456],
            vec![2; 1456],
            vec![3; 1456],
            vec![4; 512],
            vec![5; 1456],
        ];
        assert_eq!(next_gso_run(&same_and_tail), Some((4, 1456)));

        // Increasing packet length breaks GSO segment invariance (cannot put larger after smaller).
        let small_then_large = vec![vec![1; 512], vec![2; 1456], vec![3; 1456]];
        assert_eq!(next_gso_run(&small_then_large), None);

        // Two-packet full + short tail IS a valid GSO run.
        let two_tail = vec![vec![1; 1456], vec![2; 300]];
        assert_eq!(next_gso_run(&two_tail), Some((2, 1456)));

        // Payload ceiling keeps sum <= MAX_UDP_GSO_PAYLOAD (64000 B).
        let huge = vec![vec![9; 1600]; 60];
        let (cnt, sz) = next_gso_run(&huge).unwrap();
        assert_eq!(sz, 1600);
        assert_eq!(cnt * 1600, 64_000);
        assert_eq!(cnt, 40);
    }

    #[test]
    fn next_prefixed_gso_run_accounts_for_geneve_header_and_tail() {
        // 50 x 1280 B WireGuard payloads + 8 B Geneve prefix => capped at 44 segments, stride 1288.
        let pkts_50: Vec<Vec<u8>> = (0..50).map(|_| vec![0x42u8; 1280]).collect();
        assert_eq!(next_prefixed_gso_run(8, &pkts_50), Some((44, 1288)));

        // Single-segment wire ceiling: 8 + 1592 == 1600 is allowed, 8 + 1593 == 1601 is rejected.
        let boundary_ok = [vec![0u8; 1592], vec![0u8; 1592]];
        assert_eq!(next_prefixed_gso_run(8, &boundary_ok), Some((2, 1600)));
        let boundary_over = [vec![0u8; 1593], vec![0u8; 1593]];
        assert_eq!(next_prefixed_gso_run(8, &boundary_over), None);

        // Total wire payload ceiling (64_000 B): 40 * (1592 + 8) = 64_000 B => capped at 40 (< 44).
        let cap_by_bytes: Vec<Vec<u8>> = (0..44).map(|_| vec![0x11u8; 1592]).collect();
        assert_eq!(next_prefixed_gso_run(8, &cap_by_bytes), Some((40, 1600)));

        // Trailing shorter segment is included as the final segment; run stops before a subsequent packet.
        let with_tail = [
            vec![0xAAu8; 1200],
            vec![0xBBu8; 1200],
            vec![0xCCu8; 500],
            vec![0xDDu8; 1200],
        ];
        assert_eq!(next_prefixed_gso_run(8, &with_tail), Some((3, 1208)));

        // Empty payload slice must never enter GSO even when prefix_len > 0.
        let empty_payload = [Vec::<u8>::new(), Vec::<u8>::new()];
        assert_eq!(next_prefixed_gso_run(8, &empty_payload), None);
    }

    #[test]
    fn next_gso_run_capped_respects_12k_ceiling() {
        // 20 x 1280 B packets = 25_600 B total; under 12_288 B cap, 9 * 1280 = 11_520 <= 12_288
        // while 10 * 1280 = 12_800 > 12_288.
        let pkts: Vec<Vec<u8>> = (0..20).map(|_| vec![0x42u8; 1280]).collect();
        assert_eq!(
            next_gso_run_capped(&pkts, crate::path::gso::GSO_DEGRADED_PAYLOAD_CAP),
            Some((9, 1280))
        );
        // Zero cap disables GSO coalescing completely.
        assert_eq!(next_gso_run_capped(&pkts, 0), None);
        // Cap smaller than 2 segments disables GSO coalescing.
        assert_eq!(next_gso_run_capped(&pkts, 2000), None);
    }

    #[tokio::test]
    async fn send_per_pkt_prefixed_batch_handles_partial_send_without_double_masking() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        crate::sock::tune_socket_buffers(&tx);
        let dst = rx.local_addr().unwrap();
        let bound_addr = tx.local_addr().unwrap();

        let key = crate::header_mask::HeaderMaskKey::derive(&[0x11; 32], &[0x22; 32]);
        let plain_geneve = ts_packet::geneve::GeneveHeader {
            control: false,
            protocol: ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD,
            vni: 0x0012_3456,
        }
        .encode();

        // 1. Deterministic partial-send + EAGAIN/WouldBlock test:
        //    send_per_pkt_prefixed_with must resume from k without re-masking any Geneve header.
        let pkts: Vec<Vec<u8>> = (0..10u32)
            .map(|i| {
                let mut v = vec![0x42u8; 128];
                v[0..4].copy_from_slice(&4u32.to_le_bytes());
                v[8..12].copy_from_slice(&i.to_be_bytes());
                v
            })
            .collect();
        let mut prefixes = [[0u8; 8]; 10];
        for (hdr, p) in prefixes.iter_mut().zip(&pkts) {
            *hdr = plain_geneve;
            key.mask_geneve_in_place(hdr, p);
        }

        let mut step = 0usize;
        let abort = std::sync::atomic::AtomicBool::new(false);
        let sent = send_per_pkt_prefixed_with(&tx, &prefixes, &pkts, &abort, |pfxs, chunk| {
            step += 1;
            let take = match step {
                1 => 2,                                                 // partial write k=2
                2 => return Err(std::io::ErrorKind::WouldBlock.into()), // EAGAIN retry
                3 => 3,                                                 // partial write k=3
                _ => chunk.len(),                                       // remaining 5
            }
            .min(chunk.len());
            for (pfx, p) in pfxs[..take].iter().zip(&chunk[..take]) {
                let mut wire = Vec::with_capacity(8 + p.len());
                wire.extend_from_slice(pfx);
                wire.extend_from_slice(p);
                tx.try_send_to(&wire, dst)?;
            }
            Ok(take)
        })
        .await;
        assert_eq!(sent, pkts.len());
        assert!(step >= 4, "expected partial sends and WouldBlock retry");

        let mut buf = [0u8; 2048];
        for (i, want) in pkts.iter().enumerate() {
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                    .await
                    .expect("masked datagram missing")
                    .unwrap();
            assert_eq!(n, 8 + want.len());
            let mut hdr: [u8; 8] = buf[..8].try_into().unwrap();
            assert!(
                key.unmask_geneve_in_place(&mut hdr, &buf[8..n]),
                "packet {i} Geneve header must unmask cleanly (no double-XOR)"
            );
            assert_eq!(hdr, plain_geneve);
            assert_eq!(&buf[8..n], want.as_slice());
        }

        // 2. End-to-end send_masked_geneve_batch across > MAX_BATCH (70 packets).
        let burst: Vec<Vec<u8>> = (0..70u32)
            .map(|i| {
                let mut v = vec![0x55u8; 160];
                v[0..4].copy_from_slice(&4u32.to_le_bytes());
                v[8..12].copy_from_slice(&i.to_be_bytes());
                v
            })
            .collect();
        let sent_burst =
            send_masked_geneve_batch(&tx, plain_geneve, &key, &burst, dst, bound_addr, &abort)
                .await;
        assert_eq!(sent_burst, burst.len());
        for (i, want) in burst.iter().enumerate() {
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                    .await
                    .expect("burst masked datagram missing")
                    .unwrap();
            assert_eq!(n, 8 + want.len());
            let mut hdr: [u8; 8] = buf[..8].try_into().unwrap();
            assert!(
                key.unmask_geneve_in_place(&mut hdr, &buf[8..n]),
                "burst packet {i} Geneve header must unmask cleanly"
            );
            assert_eq!(hdr, plain_geneve);
            assert_eq!(&buf[8..n], want.as_slice());
        }
    }
}

#[cfg(all(test, target_vendor = "apple"))]
mod tests {
    use super::*;

    /// A batch larger than one call goes out in order, every datagram intact.
    #[tokio::test]
    async fn sends_batches_in_order() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.connect(rx.local_addr().unwrap()).await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        crate::sock::tune_socket_buffers(&tx);
        // Prime one datagram via `send` so any active macOS NetworkExtension (`flow_divert`)
        // detaches before `sendmsg_x` runs (mirroring `ConnectedSockets::socket_for_batch`).
        tx.send(b"prime").await.unwrap();
        let mut prime_buf = [0u8; 16];
        assert_eq!(rx.recv(&mut prime_buf).await.unwrap(), 5);
        let pkts: Vec<Vec<u8>> = (0..150u32).map(|i| i.to_le_bytes().repeat(300)).collect();
        assert_eq!(
            send(
                &tx,
                &pkts,
                crate::pktinfo::MAX_UDP_PAYLOAD_IPV4,
                &std::sync::atomic::AtomicBool::new(false),
            )
            .await,
            pkts.len()
        );
        let mut buf = [0u8; 2048];
        for want in &pkts {
            let n = rx.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &want[..]);
        }

        // Stops cleanly right before an oversize datagram after sending the valid prefix.
        let mixed = vec![
            b"ok-1".to_vec(),
            b"ok-2".to_vec(),
            vec![0u8; crate::pktinfo::MAX_UDP_PAYLOAD_IPV4 + 1],
            b"after".to_vec(),
        ];
        assert_eq!(
            send(
                &tx,
                &mixed,
                crate::pktinfo::MAX_UDP_PAYLOAD_IPV4,
                &std::sync::atomic::AtomicBool::new(false),
            )
            .await,
            2
        );
        for want in [&b"ok-1"[..], &b"ok-2"[..]] {
            let n = rx.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], want);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use core::net::{Ipv4Addr, SocketAddr};

    use tokio::net::UdpSocket;

    use super::*;

    #[tokio::test]
    async fn send_to_from_batch_preserves_order_and_handles_stale_src_fallback() {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_nonblocking(true).unwrap();
        s.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into()).unwrap();
        let tx = UdpSocket::from_std(s.into()).unwrap();
        let bound_addr = tx.local_addr().unwrap();

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        crate::sock::tune_socket_buffers(&tx);
        let dst = rx.local_addr().unwrap();

        let pkts: Vec<Vec<u8>> = (0..130u32).map(|i| i.to_le_bytes().repeat(100)).collect();
        let (sent, invalidated, gso_disabled, _) = send_to_from_batch(
            &tx,
            &pkts,
            dst,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            bound_addr,
            true,
            MAX_UDP_GSO_PAYLOAD,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .await;
        assert_eq!(sent, pkts.len());
        assert!(!invalidated);
        assert!(!gso_disabled);

        let mut buf = [0u8; 2048];
        for want in &pkts {
            let (n, _) = rx.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &want[..]);
        }

        // Unowned source IP defers invalidation to per-packet fallback without killing GSO globally.
        let unowned: IpAddr = "198.51.100.99".parse().unwrap();
        let (sent2, invalidated2, gso_disabled2, _) = send_to_from_batch(
            &tx,
            &pkts[..4],
            dst,
            Some(unowned),
            bound_addr,
            true,
            MAX_UDP_GSO_PAYLOAD,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .await;
        assert_eq!(sent2, 0);
        assert!(
            !invalidated2,
            "send_to_from_batch defers local_ip invalidation to per-packet send_wireguard"
        );
        assert!(!gso_disabled2);
        assert!(
            UDP_GSO_USABLE.load(Ordering::Relaxed),
            "stale PKTINFO src_ip must not disable process-wide UDP_SEGMENT"
        );
    }

    #[tokio::test]
    async fn udp_gro_and_gso_loopback_roundtrip() {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_nonblocking(true).unwrap();
        s.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into()).unwrap();
        let tx = UdpSocket::from_std(s.into()).unwrap();
        let bound_addr = tx.local_addr().unwrap();

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        crate::sock::tune_socket_buffers(&tx);
        let gro_enabled = crate::pktinfo::enable_udp_gro(&rx);
        let dst = rx.local_addr().unwrap();

        let mut pkts: Vec<Vec<u8>> = (0..40u32)
            .map(|i| {
                let mut v = vec![0xAAu8; 1456];
                v[..4].copy_from_slice(&i.to_le_bytes());
                v
            })
            .collect();
        let mut tail = vec![0xBBu8; 300];
        tail[..4].copy_from_slice(&40u32.to_le_bytes());
        pkts.push(tail);

        let (sent, invalidated, gso_disabled, _) = send_to_from_batch(
            &tx,
            &pkts,
            dst,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            bound_addr,
            true,
            MAX_UDP_GSO_PAYLOAD,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .await;
        assert_eq!(sent, 41);
        assert!(!invalidated);
        assert!(!gso_disabled);

        let mut receiver = crate::receive_batch::Receiver::with_gro(gro_enabled);
        let mut got = Vec::new();
        while got.len() < pkts.len() {
            let batch =
                tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&rx, None))
                    .await
                    .expect("UDP_GRO/GSO roundtrip timed out")
                    .unwrap();
            got.extend(batch);
        }
        assert_eq!(got.len(), pkts.len());
        for (i, dgram) in got.iter().enumerate() {
            assert_eq!(
                dgram.data.as_ref(),
                pkts[i].as_slice(),
                "packet {i} mismatch"
            );
        }
    }

    #[tokio::test]
    async fn prefixed_udp_gro_and_gso_loopback_roundtrip() {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_nonblocking(true).unwrap();
        s.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into()).unwrap();
        let tx = UdpSocket::from_std(s.into()).unwrap();
        let bound_addr = tx.local_addr().unwrap();

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        crate::sock::tune_socket_buffers(&tx);
        let gro_enabled = crate::pktinfo::enable_udp_gro(&rx);
        let dst = rx.local_addr().unwrap();

        let geneve_hdr = ts_packet::geneve::GeneveHeader {
            control: false,
            protocol: ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD,
            vni: 0x00AB_CDEF,
        }
        .encode();
        let mut pkts: Vec<Vec<u8>> = (0..40u32)
            .map(|i| {
                let mut v = vec![0x5Au8; 1280];
                v[..4].copy_from_slice(&i.to_le_bytes());
                v
            })
            .collect();
        let mut tail = vec![0xC3u8; 320];
        tail[..4].copy_from_slice(&40u32.to_le_bytes());
        pkts.push(tail);

        let (sent, gso_disabled) = send_prefixed_to_batch(
            &tx,
            &geneve_hdr,
            &pkts,
            dst,
            bound_addr,
            true,
            MAX_UDP_GSO_PAYLOAD,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .await;
        assert_eq!(sent, 41);
        assert!(!gso_disabled);
        assert!(
            UDP_GSO_USABLE.load(Ordering::Relaxed),
            "UDP_GSO_USABLE must remain active on Linux 6.8 loopback"
        );

        let mut receiver = crate::receive_batch::Receiver::with_gro_and_max_datagram(
            gro_enabled,
            4096,
        );
        let mut got = Vec::new();
        while got.len() < pkts.len() {
            let batch =
                tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv(&rx, None))
                    .await
                    .expect("prefixed UDP_GRO/GSO roundtrip timed out")
                    .unwrap();
            got.extend(batch);
        }
        assert_eq!(got.len(), pkts.len());
        for (i, dgram) in got.iter().enumerate() {
            assert_eq!(&dgram.data.as_ref()[..8], &geneve_hdr[..]);
            assert_eq!(
                &dgram.data.as_ref()[8..],
                pkts[i].as_slice(),
                "prefixed packet {i} mismatch"
            );
        }
    }

    #[tokio::test]
    async fn send_prefixed_to_batch_einval_retries_via_sendmmsg_without_packet_loss() {
        use std::os::fd::AsRawFd;

        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_nonblocking(true).unwrap();
        s.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into()).unwrap();
        // Enabling `SO_NO_CHECK` on an IPv4 UDP socket causes Linux `udp_sendmsg` with
        // `UDP_SEGMENT` (`CHECKSUM_PARTIAL` required) to fail with `EINVAL` while plain `sendmmsg`
        // succeeds — deterministically exercising our `probe_einval_via_mmsg` zero-loss retry!
        let yes: libc::c_int = 1;
        // SAFETY: valid integer option pointer and size on an open IPv4 UDP fd.
        let rc = unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NO_CHECK,
                (&raw const yes).cast(),
                core::mem::size_of_val(&yes) as _,
            )
        };
        assert_eq!(rc, 0, "setsockopt SO_NO_CHECK failed");
        let tx = UdpSocket::from_std(s.into()).unwrap();
        let bound_addr = tx.local_addr().unwrap();

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        crate::sock::tune_socket_buffers(&rx);
        crate::sock::tune_socket_buffers(&tx);
        let dst = rx.local_addr().unwrap();

        let geneve_hdr = [0x00, 0x00, 0x7A, 0x12, 0x01, 0x02, 0x03, 0x00];
        let pkts: Vec<Vec<u8>> = (0..10u32)
            .map(|i| {
                let mut v = vec![0x3Cu8; 600];
                v[..4].copy_from_slice(&i.to_le_bytes());
                v
            })
            .collect();

        let (sent, path_gso_disabled) = send_prefixed_to_batch(
            &tx,
            &geneve_hdr,
            &pkts,
            dst,
            bound_addr,
            true,
            MAX_UDP_GSO_PAYLOAD,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .await;
        assert_eq!(sent, pkts.len(), "fallback must deliver 100% of burst");
        assert!(
            path_gso_disabled,
            "path_gso_disabled must latch when UDP_SEGMENT fails with EINVAL and sendmmsg succeeds"
        );
        assert!(
            UDP_GSO_USABLE.load(Ordering::Relaxed),
            "socket/path EINVAL must not disable global UDP_GSO_USABLE"
        );

        let mut buf = [0u8; 2048];
        for (i, want) in pkts.iter().enumerate() {
            let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .expect("fallback packet missing")
                .unwrap();
            assert_eq!(&buf[..8], &geneve_hdr[..]);
            assert_eq!(&buf[8..n], want.as_slice(), "fallback packet {i} mismatch");
        }
    }
}
