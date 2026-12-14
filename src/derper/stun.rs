//! RFC 5389 UDP STUN responder (`:3478/udp`).

use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{net::UdpSocket, sync::watch};
use ts_magicsock::stun::{encode_binding_response, parse_binding_request};

use super::{fallback_v4_addr, should_fallback_ipv6_to_v4};

const MAX_STUN_DGRAM: usize = 1500;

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

pub(crate) async fn run_stun_loop(sock: UdpSocket, mut shutdown_rx: watch::Receiver<bool>) {
    let mut buf = [0u8; MAX_STUN_DGRAM];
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

        let Some(tx_id) = parse_binding_request(&buf[..len]) else {
            continue;
        };

        let resp = encode_binding_response(tx_id, peer);
        if let Err(err) = sock.send_to(resp.as_bytes(), peer).await {
            tracing::trace!(error = %err, %peer, "STUN send_to transient error");
        }
    }
}
