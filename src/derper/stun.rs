//! RFC 5389 UDP STUN responder (`:3478/udp`).

use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher as _, Hasher as _},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{net::UdpSocket, sync::watch};
use ts_magicsock::stun::{encode_binding_response, parse_binding_request};

use super::{fallback_v4_addr, metrics::DerperMetrics, should_fallback_ipv6_to_v4};

const MAX_STUN_DGRAM: usize = 1500;
const MAX_STUN_REQ_BYTES: usize = 256;
const STUN_STRIPE_COUNT: usize = 1024;
const STUN_SRC_BURST_MT: u64 = 32_000;
const STUN_SRC_REFILL_PER_SEC: u64 = 16;
const STUN_GLOBAL_BURST_MT: u64 = 4_096_000;
const STUN_GLOBAL_REFILL_PER_SEC: u64 = 2_048;

fn stun_src_stripe(ip: IpAddr, hasher_state: &RandomState) -> usize {
    let mut hasher = hasher_state.build_hasher();
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            hasher.write_u8(4);
            hasher.write(&v4.octets());
        }
        IpAddr::V6(v6) => {
            hasher.write_u8(6);
            let oct = v6.octets();
            hasher.write(&oct[..6]);
        }
    }
    (hasher.finish() as usize) & (STUN_STRIPE_COUNT - 1)
}

fn refill_bucket_mt(entry: &mut (u64, Instant), burst_mt: u64, refill_per_sec: u64, now: Instant) {
    let raw_ms = now.saturating_duration_since(entry.1).as_millis();
    let elapsed_ms = raw_ms.min(60_000) as u64;
    if elapsed_ms > 0 {
        let added = elapsed_ms.saturating_mul(refill_per_sec);
        entry.0 = entry.0.saturating_add(added).min(burst_mt);
        if entry.0 >= burst_mt || raw_ms >= 60_000 {
            entry.1 = now;
        } else {
            entry.1 += Duration::from_millis(elapsed_ms);
        }
    }
}

fn try_take_pair_mt(
    src_entry: &mut (u64, Instant),
    global_entry: &mut (u64, Instant),
    now: Instant,
) -> bool {
    refill_bucket_mt(src_entry, STUN_SRC_BURST_MT, STUN_SRC_REFILL_PER_SEC, now);
    refill_bucket_mt(
        global_entry,
        STUN_GLOBAL_BURST_MT,
        STUN_GLOBAL_REFILL_PER_SEC,
        now,
    );
    if src_entry.0 < 1_000 || global_entry.0 < 1_000 {
        return false;
    }
    src_entry.0 -= 1_000;
    global_entry.0 -= 1_000;
    true
}

pub(crate) fn bind_udp_socket(
    addr: SocketAddr,
    allow_v4_fallback: bool,
) -> std::io::Result<(UdpSocket, SocketAddr)> {
    match bind_udp_once(addr) {
        Ok(ok) => Ok(ok),
        Err(err) if should_fallback_ipv6_to_v4(addr, allow_v4_fallback, &err) => {
            tracing::warn!(
                requested = %addr,
                error = %err,
                "IPv6 unavailable for STUN socket; falling back to 0.0.0.0"
            );
            bind_udp_once(fallback_v4_addr(addr.port()))
        }
        Err(err) => Err(err),
    }
}

fn bind_udp_once(addr: SocketAddr) -> std::io::Result<(UdpSocket, SocketAddr)> {
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        drop(sock.set_only_v6(false));
    }
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    let std_sock: std::net::UdpSocket = sock.into();
    let local = std_sock.local_addr()?;
    let tokio_sock = UdpSocket::from_std(std_sock)?;
    Ok((tokio_sock, local))
}

#[cfg(test)]
pub(crate) async fn run_stun_loop(sock: UdpSocket, shutdown_rx: watch::Receiver<bool>) {
    run_stun_loop_with_metrics(sock, None, shutdown_rx).await;
}

pub(crate) async fn run_stun_loop_with_metrics(
    sock: UdpSocket,
    metrics: Option< std::sync::Arc<DerperMetrics> >,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; MAX_STUN_DGRAM];
    let hasher_state = RandomState::new();
    let now0 = Instant::now();
    let mut src_buckets = vec![(STUN_SRC_BURST_MT, now0); STUN_STRIPE_COUNT];
    let mut global_bucket = (STUN_GLOBAL_BURST_MT, now0);
    loop {
        let (len, peer) = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            res = sock.recv_from(&mut buf) => match res {
                Ok(v) => v,
                Err(err) => {
                    tracing::debug!(error = %err, "STUN recv_from error");
                    continue;
                }
            }
        };

        let canon = peer.ip().to_canonical();
        if peer.port() == 0
            || canon.is_unspecified()
            || canon.is_multicast()
            || matches!(canon, IpAddr::V4(v4) if v4.is_broadcast())
            || !(20..=MAX_STUN_REQ_BYTES).contains(&len)
        {
            continue;
        }
        let Some(tx_id) = parse_binding_request(&buf[..len]) else {
            continue;
        };
        let now = Instant::now();
        let stripe = stun_src_stripe(canon, &hasher_state);
        if !try_take_pair_mt(&mut src_buckets[stripe], &mut global_bucket, now) {
            continue;
        }

        if let Some(ref m) = metrics {
            m.record_stun_request();
        }
        let resp = encode_binding_response(tx_id, peer);
        if let Err(err) = sock.send_to(resp.as_bytes(), peer).await {
            tracing::trace!(error = %err, %peer, "STUN send_to transient error");
        }
    }
}
