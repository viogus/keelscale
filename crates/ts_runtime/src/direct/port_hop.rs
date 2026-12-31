//! Make-before-break ephemeral UDP source-port hop driver, `PortHopNow` / `ConfigurePortHopInterval`
//! actor messages, and uniform `±20%` keepalive/ping timer jitter helpers.

use core::{net::SocketAddr, time::Duration};
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::{Mutex, Notify, watch};
use ts_magicsock::MagicSock;

use super::{
    ADVERTISE_INTERVAL, DirectManager, PING_INTERVAL, SESSION_ACTIVE_TIMEOUT, discovery_now,
    probe_stun_servers_once, stun_probe_should_run,
};
use crate::{
    actor::{ActorRef, Context, Message},
    dataplane::DatapathActivity,
    multiderp::{self, Multiderp},
    peer_tracker::PeerDb,
};

/// Minimum non-zero periodic `--port-hop-interval` in seconds (`0` disables periodic hopping).
pub const MIN_PORT_HOP_INTERVAL_SECS: u64 = 30;

/// Upper bound on periodic `--port-hop-interval` (`1 year`) keeping `Duration` math overflow-free.
pub const MAX_PORT_HOP_INTERVAL_SECS: u64 = 86_400 * 365;

/// Sample a uniform random delay in `[0.8 * base, 1.2 * base)`.
#[inline]
pub(crate) fn jitter_duration_20pct(base: Duration) -> Duration {
    let nanos = base.as_nanos();
    let min_ns = nanos.saturating_mul(4) / 5;
    let max_ns = nanos.saturating_mul(6) / 5;
    let from_ns = |ns: u128| -> Duration {
        let secs = u64::try_from(ns / 1_000_000_000).unwrap_or(u64::MAX);
        let sub = (ns % 1_000_000_000) as u32;
        Duration::new(secs, sub)
    };
    let min_d = from_ns(min_ns);
    let max_d = from_ns(max_ns);
    if min_d >= max_d {
        return min_d;
    }
    rand::random_range(min_d..max_d)
}

/// Uniformly jittered Disco ping interval (`2s` -> `[1600ms, 2400ms)`).
#[inline]
pub(crate) fn ping_interval_delay() -> Duration {
    jitter_duration_20pct(PING_INTERVAL)
}

/// Uniformly jittered endpoint-advertisement / `CallMeMaybe` interval (`5s` -> `[4000ms, 6000ms)`).
#[inline]
pub(crate) fn advertise_interval_delay() -> Duration {
    jitter_duration_20pct(ADVERTISE_INTERVAL)
}

/// Uniformly jittered periodic ephemeral source-port hop delay (`[0.8 * T, 1.2 * T)`).
#[inline]
pub(crate) fn port_hop_interval_delay(interval_secs: u64) -> Duration {
    let clamped = interval_secs.clamp(MIN_PORT_HOP_INTERVAL_SECS, MAX_PORT_HOP_INTERVAL_SECS);
    jitter_duration_20pct(Duration::from_secs(clamped))
}

#[inline]
pub(super) fn normalize_port_hop_interval_secs(interval_secs: u64) -> u64 {
    if interval_secs < MIN_PORT_HOP_INTERVAL_SECS {
        0
    } else {
        interval_secs.min(MAX_PORT_HOP_INTERVAL_SECS)
    }
}

/// Trigger an immediate Make-Before-Break ephemeral UDP source-port hop (`keel debug port-hop`).
#[derive(Debug, Clone, Copy)]
pub struct PortHopNow;

/// Query `(current_local_port, ephemeral_port_hopping_allowed, only_tcp_443)` on the underlay.
#[derive(Debug, Clone, Copy)]
pub struct PortHopState;

/// Configure or disable (`0`) periodic Make-Before-Break ephemeral UDP source-port hopping.
#[derive(Debug, Clone, Copy)]
pub struct ConfigurePortHopInterval {
    pub interval_secs: u64,
}

/// Maximum wait (`250 ms`) after an ephemeral source-port hop for STUN or portmapper to learn the
/// new reflexive/mapped endpoint before falling back to publishing a fresh `EndpointAdvertisement`
/// (prevents transient `working_udp = false` / empty-STUN advertisements on normal STUN networks
/// while keeping LAN-only / STUN-less setups prompt).
const PORT_HOP_STUN_WAIT: Duration = Duration::from_millis(250);

impl Message<PortHopNow> for DirectManager {
    type Reply = Result<Option<(u16, u16)>, ts_magicsock::Error>;

    async fn handle(
        &mut self,
        _: PortHopNow,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(sock) = self.sock.as_ref() else {
            return Ok(None);
        };
        let res = sock.hop_ephemeral_port()?;
        if res.is_some() {
            self.portmap_note_rebind(sock);
        }
        Ok(res)
    }
}

impl Message<PortHopState> for DirectManager {
    type Reply = (Option<u16>, bool, bool);

    async fn handle(
        &mut self,
        _: PortHopState,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(sock) = self.sock.as_ref() else {
            return (None, false, false);
        };
        let port = sock
            .is_bound()
            .then(|| sock.local_addr().ok().map(|a| a.port()))
            .flatten();
        (
            port,
            sock.ephemeral_port_hopping_allowed(),
            sock.only_tcp_443(),
        )
    }
}

impl Message<ConfigurePortHopInterval> for DirectManager {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ConfigurePortHopInterval,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let normalized = normalize_port_hop_interval_secs(msg.interval_secs);
        self.port_hop_interval_tx.send_if_modified(|cur| {
            if *cur == normalized {
                false
            } else {
                *cur = normalized;
                true
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_port_hopper(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    multiderp: ActorRef<Multiderp>,
    stun_cursor: Arc<Mutex<usize>>,
    datapath_activity: DatapathActivity,
    live_self_node_seen: Arc<AtomicBool>,
    adv_wake: Arc<Notify>,
    mut interval_rx: watch::Receiver<u64>,
    #[cfg(feature = "portmapper")] portmap: Option<crate::portmap::PortmapHandle>,
    mut shutdown: watch::Receiver<bool>,
) {
    let hopped_notify = sock.port_hopped_notify();
    let mut current_secs = normalize_port_hop_interval_secs(*interval_rx.borrow_and_update());
    let mut next_periodic = (current_secs >= MIN_PORT_HOP_INTERVAL_SECS)
        .then(|| tokio::time::Instant::now() + port_hop_interval_delay(current_secs));

    while !*shutdown.borrow() {
        enum Event {
            Hopped,
            IntervalChanged,
            PeriodicDue,
        }

        let ev = match next_periodic {
            Some(deadline) => {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = hopped_notify.notified() => Event::Hopped,
                    res = interval_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        Event::IntervalChanged
                    }
                    () = tokio::time::sleep_until(deadline) => Event::PeriodicDue,
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = hopped_notify.notified() => Event::Hopped,
                    res = interval_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        Event::IntervalChanged
                    }
                }
            }
        };

        match ev {
            Event::Hopped => {
                #[cfg(feature = "portmapper")]
                if let Some(pm) = portmap.as_ref() {
                    let port = sock
                        .is_bound()
                        .then(|| sock.local_addr().ok().map(|a| a.port()))
                        .flatten();
                    pm.note_rebind(port);
                }
                if live_self_node_seen.load(Ordering::Acquire)
                    && !sock.only_tcp_443()
                    && stun_probe_should_run(&peer_db)
                {
                    let refl_notify = sock.reflexive_notify();
                    let refl_wait = refl_notify.notified();
                    tokio::pin!(refl_wait);
                    refl_wait.as_mut().enable();
                    sock.expire_reflexive();
                    let servers: Option<Vec<SocketAddr>> =
                        match multiderp.ask(multiderp::StunServers).await {
                            Ok((s,)) => Some(s),
                            Err(_) => None,
                        };
                    if let Some(servers) = servers.filter(|s| !s.is_empty()) {
                        probe_stun_servers_once(&sock, &servers, &stun_cursor).await;
                        if sock.is_awaiting_post_hop_stun(discovery_now()) {
                            tokio::select! {
                                biased;
                                _ = shutdown.changed() => break,
                                _ = &mut refl_wait => {}
                                () = tokio::time::sleep(PORT_HOP_STUN_WAIT) => {}
                            }
                        }
                    }
                }
                sock.clear_post_hop_stun_grace();
                adv_wake.notify_one();
                if current_secs >= MIN_PORT_HOP_INTERVAL_SECS {
                    next_periodic = Some(
                        tokio::time::Instant::now() + port_hop_interval_delay(current_secs),
                    );
                }
            }
            Event::IntervalChanged => {
                current_secs = normalize_port_hop_interval_secs(*interval_rx.borrow_and_update());
                next_periodic = (current_secs >= MIN_PORT_HOP_INTERVAL_SECS)
                    .then(|| tokio::time::Instant::now() + port_hop_interval_delay(current_secs));
            }
            Event::PeriodicDue => {
                next_periodic = (current_secs >= MIN_PORT_HOP_INTERVAL_SECS)
                    .then(|| tokio::time::Instant::now() + port_hop_interval_delay(current_secs));
                let now = discovery_now();
                let active_traffic = sock.has_any_active_peer(now)
                    || datapath_activity.idle_duration() <= SESSION_ACTIVE_TIMEOUT;
                if live_self_node_seen.load(Ordering::Acquire)
                    && !sock.only_tcp_443()
                    && sock.ephemeral_port_hopping_allowed()
                    && active_traffic
                    && let Err(e) = sock.hop_ephemeral_port()
                {
                    tracing::debug!(error = %e, "periodic make-before-break port hop failed");
                }
            }
        }
    }
}
