//! Direct (disco) UDP underlay manager.
//!
//! This actor owns the single [`MagicSock`] that carries WireGuard datagrams directly over
//! UDP to peers' reachable endpoints, discovering and confirming paths with the disco
//! protocol. It mirrors [`crate::multiderp::Multiderp`] but for the direct underlay: it
//! registers one direct underlay transport with the dataplane and bridges packets between
//! [`MagicSock`] and the dataplane's underlay channels.
//!
//! # Anti-leak posture
//!
//! A peer is reported as having a direct path *only* when [`MagicSock::best_addr`] returns
//! `Some` (i.e. a disco pong confirmed the path and its trust has not expired). The route
//! layer upgrades such peers from DERP to direct and auto-downgrades them back to DERP when
//! trust lapses. There is never a silent host-network dial, so the real origin IP cannot leak
//! when direct connectivity is unavailable.

use core::{net::SocketAddr, time::Duration};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use tokio::{sync::Mutex, task::JoinSet};
use ts_capability::CapabilityVersion;
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_magicsock::{BindingVerifier, MagicSock, PeerCapVersionLookup, SelfEndpoint};
use ts_transport::{PeerId, UnderlayTransportId};

use crate::{
    Env, Error,
    actor::{Actor, ActorRef, Context, Message},
    dataplane::{
        DatapathActivity, DataplaneActor, NewUnderlayTransport, PeerActivity,
        UnderlayFromDataplane, UnderlayToDataplane,
    },
    multiderp::{self, Multiderp},
    peer_tracker::{DiscoKeyMatch, PeerDb, PeerState},
};

mod disco_observer;
mod loops;
mod path_diag;
mod port_hop;
mod relay_driver;
#[allow(unused_imports)]
pub(crate) use self::loops::select_derp_region;
#[allow(unused_imports)]
use self::loops::*;
#[cfg(test)]
use self::disco_observer::DiscoKeyObservedRx;
use self::disco_observer::{DiscoKeyObserver, disco_key_observer_channel, run_disco_key_observer};
pub(crate) use self::path_diag::{ping_active_disco_with, relay_node_short_hostname};
pub(crate) use self::port_hop::{advertise_interval_delay, ping_interval_delay};
#[cfg(test)]
use self::port_hop::port_hop_interval_delay;
pub use self::{
    disco_observer::DiscoKeyObserved,
    path_diag::{
        ActiveDiscoPingResult, DirectMetricsSnapshotHandle, InspectPeerPath, MetricsSnapshotHandle,
        PeerPathReport, RelayCandidateRankReport,
    },
    port_hop::{ConfigurePortHopInterval, MIN_PORT_HOP_INTERVAL_SECS, PortHopNow, PortHopState},
    relay_driver::{ConfigureFecMode, ConfigurePathPolicy, ConfigureRelayServer, PeerUdpPaths},
};

/// How often to (re)ping candidate endpoints. [`MagicSock::send_pings`] only pings paths that
/// need (re)confirmation, so this interval just bounds how quickly an expired path
/// (`TRUST_DURATION`) is re-confirmed.
///
/// No-flap timing invariant (spans crates): the magicsock best-path refresh lead
/// `REFRESH_BEFORE_EXPIRY` (3.5s) must exceed this interval plus a realistic best-path RTT, so the
/// best is re-pinged and re-confirmed before `TRUST_DURATION` (6.5s) lapses and `best_addr` goes
/// `None`. Raising this interval shrinks that slack; keep it in step with the magicsock `path.rs`
/// constants (which carry the reciprocal note).
const PING_INTERVAL: Duration = Duration::from_secs(2);

/// Bounds for the **randomized** delay between periodic STUN Binding Request sweeps to the derp map's
/// STUN servers (from the one bound underlay socket, to learn our reflexive/public address even
/// before any peer pongs — complementing the pong-harvest path on the same socket without a second
/// egress). Each sweep waits a fresh uniform delay in `[MIN, MAX)`, matching Go magicsock which arms
/// its `periodicReSTUNTimer` with `tstime.RandomDurationBetween(20s, 26s)` per cycle
/// (`magicsock.go`). The jitter — and the sub-30s ceiling — are deliberate: a fixed 30s beat is a
/// traffic-analysis fingerprint, and 30s is a common UDP NAT mapping timeout on Linux, so Go keeps
/// every interval strictly under it. A real `tailscaled` shows a jittered ~23s mean here, not a
/// deterministic 30.0s tick.
const STUN_PROBE_INTERVAL_MIN: Duration = Duration::from_secs(20);
const STUN_PROBE_INTERVAL_MAX: Duration = Duration::from_secs(26);

/// A uniform random delay in `[STUN_PROBE_INTERVAL_MIN, STUN_PROBE_INTERVAL_MAX)`, the analog of Go
/// `tstime.RandomDurationBetween(min, max)` (`min + rand.N(max-min)`): both are uniform over the
/// half-open interval. Uses the non-crypto thread RNG (`rand`), like the other timing jitters in this
/// crate (e.g. the multiderp reconnect backoff) — this is timing jitter, not key material, so it
/// deliberately does not use the ring/crypto RNG.
///
/// `random_range` panics on an empty range, so the bounds must stay ordered `MIN < MAX` (they are
/// distinct compile-time constants today). If these ever become equal or runtime-configurable, guard
/// the `MIN == MAX` case first (Go's `RandomDurationBetween` returns `min` there rather than panicking).
fn stun_probe_delay() -> Duration {
    rand::random_range(STUN_PROBE_INTERVAL_MIN..STUN_PROBE_INTERVAL_MAX)
}

/// How often to re-evaluate our own candidate endpoints and (if changed) advertise them to
/// control. Reflexive addresses accrue asynchronously as disco pongs arrive, so we poll and
/// only publish when the set actually differs from what we last advertised.
const ADVERTISE_INTERVAL: Duration = Duration::from_secs(5);

/// Our magicsock candidate endpoints, published for [`crate::control_runner::ControlRunner`] to
/// forward to the control server so peers can learn where to attempt direct connections.
///
/// All addresses originate from the single bound underlay socket — there is no second egress.
/// The port-mapped endpoint is an address on the LAN gateway that forwards to that socket.
#[derive(Clone, Debug, PartialEq)]
pub struct EndpointAdvertisement {
    /// The endpoints in priority order (portmapped, STUN, STUN4LocalPort, local), each address
    /// once.
    pub endpoints: Arc<Vec<SelfEndpoint>>,
    /// `WorkingUDP` / `MappingVariesByDestIP`, from the reflexive set before de-duplication.
    pub stun: ts_control::StunFacts,
    /// The port-mapping facets, or `None` when no port mapper runs.
    pub port_map: Option<ts_control::PortMapFacets>,
}

impl EndpointAdvertisement {
    /// The advertisement for the socket's current endpoints and these port-mapping facets.
    pub(crate) fn current(sock: &MagicSock, port_map: Option<ts_control::PortMapFacets>) -> Self {
        let (endpoints, reflexive) = sock.self_endpoints_with_stun();
        Self {
            endpoints: Arc::new(endpoints),
            stun: ts_control::StunFacts::from_reflexive(&reflexive),
            port_map,
        }
    }
}

/// The IPv4 bind address for the direct underlay socket (unit tests).
///
/// IPv4-only and ephemeral-port: per the anti-leak rules this socket is the only egress path for
/// the direct underlay, and IPv6 is disabled in our default deployment. The production bind no
/// longer parses this string (it constructs the address from
/// [`Ipv4Addr::UNSPECIFIED`](core::net::Ipv4Addr) and the resolved port in [`bind_underlay_addr`]);
/// the constant is retained as the canonical `0.0.0.0:0` literal the socket tests bind directly.
#[cfg(test)]
const BIND_ADDR: &str = "0.0.0.0:0";

/// Pure parser computing an active multi-queue count (`1..=max_queues`) from an optional env
/// override (`"1"..="8"`) or `avail_parallelism` (defaulting to `clamp(avail_parallelism, 1, 4)`).
#[cfg_attr(
    not(any(target_os = "linux", all(test, feature = "tun"))),
    allow(dead_code)
)]
pub(crate) fn resolve_linux_queue_count(
    env_override: Option<&str>,
    avail_parallelism: usize,
    max_queues: usize,
) -> usize {
    let cap = max_queues.max(1);
    if let Some(raw) = env_override
        && let Ok(parsed) = raw.trim().parse::<usize>()
    {
        return parsed.clamp(1, cap);
    }
    avail_parallelism.clamp(1, 4).min(cap)
}

/// Pure policy resolving the active Linux `MagicSock` `SO_REUSEPORT` UDP queue count:
/// - Explicit `KEEL_UDP_QUEUES` (`udp_override`) always wins (`1..=max_queues`);
/// - Without `KEEL_UDP_QUEUES`, pure-userspace netstack builds (`!tun_feature_enabled`) default to
///   `1` socket (eliminating idle multi-socket FD/task/buffer overhead when TUN is absent);
/// - In TUN builds, an explicit `KEEL_TUN_QUEUES` (`tun_override`) couples the default UDP queue
///   count (`KEEL_TUN_QUEUES=1` -> `1` UDP socket), otherwise `avail_parallelism.clamp(1, 4)`.
#[cfg_attr(
    not(any(target_os = "linux", all(test, feature = "tun"))),
    allow(dead_code)
)]
pub(crate) fn resolve_linux_udp_queue_count(
    udp_override: Option<&str>,
    tun_override: Option<&str>,
    tun_feature_enabled: bool,
    avail_parallelism: usize,
    max_queues: usize,
) -> usize {
    let cap = max_queues.max(1);
    if let Some(raw) = udp_override
        && let Ok(parsed) = raw.trim().parse::<usize>()
    {
        return parsed.clamp(1, cap);
    }
    if !tun_feature_enabled {
        return 1;
    }
    resolve_linux_queue_count(tun_override, avail_parallelism, cap)
}

fn configured_udp_queues() -> usize {
    #[cfg(target_os = "linux")]
    {
        let udp_env = std::env::var("KEEL_UDP_QUEUES").ok();
        let tun_env = std::env::var("KEEL_TUN_QUEUES").ok();
        let avail = std::thread::available_parallelism()
            .map(core::num::NonZeroUsize::get)
            .unwrap_or(1);
        resolve_linux_udp_queue_count(
            udp_env.as_deref(),
            tun_env.as_deref(),
            cfg!(feature = "tun"),
            avail,
            ts_magicsock::MAX_UDP_QUEUES,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        1
    }
}

/// Bind a [`MagicSock`] to the given UNSPECIFIED-address family at `listen_port`, falling back to an
/// OS-chosen ephemeral port (`:0`) if `listen_port` is non-zero and already taken.
///
/// The single port-collision fallback the initial bind shares with [`rebind_socket`]'s
/// `Err(_) if prefer_port != 0 => bind(0)`: a pinned [`Config::wireguard_listen_port`] that happens
/// to be taken must not fail bring-up. `listen_port == 0` (ephemeral) needs no fallback — there is
/// nothing more permissive to retry — so its error propagates unchanged. `our_disco` is cloned per
/// attempt because [`MagicSock::bind`] consumes it (it is no longer `Copy`); `our_node_key` is a
/// `Copy` public key.
async fn bind_unspecified_with_fallback(
    ip: core::net::IpAddr,
    listen_port: u16,
    our_disco: &ts_keys::DiscoPrivateKey,
    our_node_key: NodePublicKey,
) -> Result<MagicSock, ts_magicsock::Error> {
    let queues = configured_udp_queues();
    let pinned = SocketAddr::new(ip, listen_port);
    if listen_port == 0 {
        return MagicSock::bind_with_queues(pinned, our_disco.clone(), our_node_key, queues).await;
    }
    const PINNED_BIND_ATTEMPTS: usize = 5;
    for attempt in 1..=PINNED_BIND_ATTEMPTS {
        match MagicSock::bind_with_queues(pinned, our_disco.clone(), our_node_key, queues).await {
            Ok(sock) => return Ok(sock),
            Err(e) if attempt < PINNED_BIND_ATTEMPTS => {
                tracing::debug!(
                    %pinned,
                    attempt,
                    max_attempts = PINNED_BIND_ATTEMPTS,
                    error = %e,
                    "pinned underlay port bind failed; retrying briefly before fallback",
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(_) => break,
        }
    }
    tracing::warn!(
        %pinned,
        attempts = PINNED_BIND_ATTEMPTS,
        "underlay bind on pinned port failed after retries; falling back to an ephemeral port",
    );
    MagicSock::bind_with_queues(SocketAddr::new(ip, 0), our_disco.clone(), our_node_key, queues)
        .await
}

/// Choose the underlay UDP socket and the address it bound to, honoring the (default-off)
/// `enable_ipv6` overlay gate and the (default-ephemeral) `listen_port` pin.
///
/// `listen_port` is [`Config::wireguard_listen_port`](ts_control::Config::wireguard_listen_port)
/// resolved to a `u16` (`0` = OS-chosen ephemeral, today's behavior; non-zero = pin that port with
/// an ephemeral fallback if it is taken — see [`bind_unspecified_with_fallback`]). It governs only
/// the bound port; the bind *family* still follows `enable_ipv6`:
///
/// - `enable_ipv6 == false` (default): bind `0.0.0.0:listen_port` (`0.0.0.0:0` = byte-for-byte the
///   historical IPv4-only ephemeral path). This upholds the sacred IPv4-only invariant of the
///   privacy-proxy deployment.
/// - `enable_ipv6 == true`: attempt a dual-stack bind on `[::]:listen_port` so a single socket
///   serves both native v6 and v4-mapped traffic. **Fail inert, never panic**: if the v6 bind fails
///   (e.g. a host with `net.ipv6.conf.all.disable_ipv6=1`), warn and fall back to the IPv4 bind so
///   the node still comes up — protective if the gate is mis-flagged on a hardened box.
///
/// A successful pinned port carries across a later [`MagicSock::rebind`], which re-prefers the
/// socket's current local port.
///
/// NOTE (dep gap reported to the architect): [`MagicSock::bind`] takes only a [`SocketAddr`] and
/// constructs the `tokio::net::UdpSocket` itself, so this site cannot set `IPV6_V6ONLY` explicitly
/// (that would require `socket2::Socket`/`libc`, neither of which is a dependency of `ts_runtime`,
/// or a change to `ts_magicsock`). The dual-stack socket therefore relies on the kernel's
/// `IPV6_V6ONLY` default, which is dual-stack on Linux (our deployment) but v6-only on macOS. To
/// force `set_only_v6(false)` portably, either `socket2` must become a dependency or `MagicSock`
/// must expose a bind that accepts a pre-configured socket.
async fn bind_underlay_addr(
    enable_ipv6: bool,
    listen_port: u16,
    our_disco: ts_keys::DiscoPrivateKey,
    our_node_key: NodePublicKey,
) -> Result<MagicSock, ts_magicsock::Error> {
    use core::net::{Ipv4Addr, Ipv6Addr};

    // IPv4-only default: the historical family, now honoring the pinned port (`0` = ephemeral, i.e.
    // byte-for-byte the original `0.0.0.0:0`).
    if !enable_ipv6 {
        return bind_unspecified_with_fallback(
            Ipv4Addr::UNSPECIFIED.into(),
            listen_port,
            &our_disco,
            our_node_key,
        )
        .await;
    }

    // Overlay IPv6 enabled: try the dual-stack bind (same port pin + ephemeral fallback) first.
    match bind_unspecified_with_fallback(
        Ipv6Addr::UNSPECIFIED.into(),
        listen_port,
        &our_disco,
        our_node_key,
    )
    .await
    {
        Ok(sock) => Ok(sock),
        Err(e) => {
            // Inert fallback: the host likely has IPv6 disabled at the kernel. Come up IPv4-only
            // (still honoring the pinned port) rather than crash — protective on a hardened proxy
            // box even if the gate is set.
            tracing::warn!(
                error = %e,
                "dual-stack underlay bind failed (host IPv6 disabled?); falling back to IPv4-only",
            );
            bind_unspecified_with_fallback(
                Ipv4Addr::UNSPECIFIED.into(),
                listen_port,
                &our_disco,
                our_node_key,
            )
            .await
        }
    }
}

/// Owns the direct (disco) UDP underlay and bridges it to the dataplane.
///
/// `sock`/`transport_id` are `Option`: if the underlay UDP socket fails to bind at startup the
/// manager stays **inert** (both `None`) rather than panicking, and the runtime continues
/// DERP-only. DERP-only is the anti-leak-safe fallback — there is simply no direct path to offer,
/// so no peer is ever upgraded off DERP and the real origin IP cannot leak.
pub struct DirectManager {
    sock: Option<Arc<MagicSock>>,
    transport_id: Option<UnderlayTransportId>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    /// Monotonically incremented under the `peer_db` write lock whenever the snapshot changes,
    /// allowing hot-path `PeerId <-> DiscoPublicKey` 1-entry caches to avoid `RwLock` atomics
    /// without ever serving a revoked or rotated peer entry.
    peer_db_gen: Arc<AtomicU64>,
    /// Retained so the `RebindAndReprobe` handler can fetch the current v4 STUN servers
    /// ([`Multiderp::stun_servers_v4`]) and fire an immediate STUN sweep right after the rebind —
    /// the same source the periodic [`run_stun_prober`] uses. Held here (not just cloned into the
    /// prober task) because the on-demand sweep runs inside the actor handler.
    multiderp: ActorRef<Multiderp>,
    /// Where the next STUN sweep resumes in the derp map's v4 server list. Shared with the periodic
    /// [`run_stun_prober`] task so an on-demand sweep and the periodic one advance one rotation
    /// between them rather than both re-probing the same head. The mutex is also what serializes
    /// the two: it is held for a whole round, not just around the cursor read. See
    /// [`probe_stun_servers_once`].
    stun_cursor: Arc<Mutex<usize>>,
    /// Control's `debug-always-stun` node attribute (Go `controlknobs.Knobs.ForceBackgroundSTUN`),
    /// re-read off the self node on every netmap. Shared with the periodic [`run_stun_prober`] task,
    /// which is the only reader: it is the sole override on that sweep's idle stop condition (see
    /// [`should_do_periodic_restun`]). An `AtomicBool` rather than a bus message or an actor `ask`
    /// because the reader is a plain task and the value is one independent bit.
    force_background_stun: Arc<AtomicBool>,
    /// Becomes `true` only after a **live** (non-cached) `StateUpdate` containing `SelfNode`
    /// arrives from control (`[H-09]`), suppressing unsolicited UDP/STUN/portmap/advertisement
    /// activity until live control knobs (especially `only-tcp-443`) are known.
    live_self_node_seen: Arc<AtomicBool>,
    /// Wakes [`run_advertiser`] immediately when the first live `SelfNode` unlocks advertising.
    adv_wake: Arc<tokio::sync::Notify>,
    /// Which peers have had traffic lately (`Env::peer_activity`). Read by the
    /// [`run_discovery_on_traffic`] task; held here so departed peers can be pruned from it on each
    /// netmap.
    peer_activity: PeerActivity,
    self_node: Arc<RwLock<Option<ts_control::Node>>>,
    cap_grants_rx: tokio::sync::watch::Receiver<crate::packetfilter::CapGrants>,
    disco_private: ts_keys::DiscoPrivateKey,
    enable_ipv6: bool,
    port_hop_interval_tx: tokio::sync::watch::Sender<u64>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    /// The NAT port-mapper driver's handle, when the port mapper runs (see [`crate::portmap`]).
    /// Rebinds invalidate through it synchronously; `re_stun`, the first peer and a lifted
    /// `only-tcp-443` kick it.
    #[cfg(feature = "portmapper")]
    portmap: Option<crate::portmap::PortmapHandle>,
    #[allow(dead_code)]
    tasks: JoinSet<()>,
}

#[derive(Debug, Clone, Copy)]
pub struct DirectTransportId;

#[derive(Debug, Clone)]
pub struct BestAddrs {
    pub ids: Vec<PeerId>,
}

#[derive(Debug, Clone, Copy)]
pub struct DirectPathLatency {
    pub disco: DiscoPublicKey,
}

#[derive(Debug, Clone, Copy)]
pub struct SockHandle;

#[derive(Debug, Clone)]
pub struct PeersWithDirectPath {
    pub ids: Vec<PeerId>,
}

#[derive(Debug, Clone, Copy)]
pub struct ReflexiveAddrs;

#[derive(Debug, Clone, Copy)]
pub struct Rebind;

#[derive(Debug, Clone, Copy)]
pub struct RebindAndReprobe;

#[derive(Debug, Clone, Copy)]
pub struct ReStun;

impl DirectManager {
    /// The id of the single direct underlay transport registered with the dataplane.
    ///
    /// `Some` once the actor has started and the underlay socket bound; `None` if the bind failed
    /// at startup, in which case the route updater stays DERP-only (fail-closed).
    pub fn direct_transport_id(&self) -> Option<UnderlayTransportId> {
        self.transport_id
    }

    /// Of the given peers, the current trusted direct UDP endpoint (`MagicSock::best_addr`) for each
    /// that has one — Go's per-peer `CurAddr`. A peer appears in the map only if its disco key is
    /// known and `best_addr` returns `Some` right now (live query — never cached — so trust expiry
    /// downgrades immediately); an absent peer is relayed via DERP.
    pub fn best_addrs(&self, ids: Vec<PeerId>) -> HashMap<PeerId, SocketAddr> {
        let mut addrs = HashMap::new();

        // No bound underlay socket (bind failed => inert, DERP-only): no peer has a direct path.
        let Some(sock) = self.sock.as_ref() else {
            return addrs;
        };

        let db = poisoned_read(&self.peer_db);
        let Some(db) = db.as_ref() else {
            return addrs;
        };

        for id in ids {
            let Some((_, node)) = db.get(&id) else {
                continue;
            };
            if node.expired || node.unsigned_peer_api_only || !db.is_tunnel_peer_owner(id) {
                continue;
            }
            let Some(disco) = node.disco_key else {
                continue;
            };
            if let Some(addr) = sock.best_addr(&disco) {
                addrs.insert(id, addr);
            }
        }

        addrs
    }

    /// The current trusted direct endpoint **and its last-measured RTT** for the peer with this
    /// disco key, or `None` if it has no direct path right now (relayed via DERP, or the underlay is
    /// inert). The latency is the most recent confirming pong's RTT — up to one probe interval
    /// stale, not a fresh on-demand measurement. Keyed by disco (the caller resolves the peer's
    /// disco key from its node) so no `PeerId`↔node-id ambiguity enters here. Backs `Device`'s
    /// direct-path report.
    pub fn direct_path_latency(&self, disco: DiscoPublicKey) -> Option<(SocketAddr, Duration)> {
        self.sock.as_ref()?.best_addr_and_latency(&disco)
    }

    /// Hand out the underlay [`MagicSock`] handle (or `None` if the bind failed / inert DERP-only
    /// mode). This is a cheap synchronous clone so the caller can run an **awaiting** operation —
    /// `MagicSock::ping_now`, which sends a disco ping and awaits the pong for up to a timeout — OFF
    /// this actor's mailbox. Doing the await here would block the DirectManager
    /// for the whole ping timeout, serializing every other message behind it.
    pub fn sock_handle(&self) -> Option<Arc<MagicSock>> {
        self.sock.clone()
    }

    /// Of the given peers, return those that currently have a trusted UDP path (`Direct` or
    /// `PeerRelay`) under the active `PathPolicy`.
    pub fn peers_with_direct_path(&self, ids: Vec<PeerId>) -> HashSet<PeerId> {
        relay_driver::peers_with_udp_path(self.sock.as_deref(), &self.peer_db, ids)
    }

    /// Current reflexive (STUN / pong-learned) public endpoints reported by the bound MagicSock.
    pub fn reflexive_addrs(&self) -> Vec<SocketAddr> {
        self.sock
            .as_ref()
            .map(|sock| sock.reflexive_addrs())
            .unwrap_or_default()
    }

    /// Re-bind the underlay UDP socket after a network/link change (the engine half of
    /// `Device::rebind`). Delegates to [`MagicSock::rebind`], which swaps the socket and resets the
    /// stale local mapping (clears reflexive + confirmed best paths, keeps candidates) so peers
    /// re-probe over the new socket and fail closed to DERP meanwhile. No-op (`Ok`) when the underlay
    /// bind failed at startup (DERP-only inert mode — there is no socket to rebind).
    pub async fn rebind(&self) -> Result<(), ts_magicsock::Error> {
        ts_forwarder::invalidate_attached_subnets_cache();
        match self.sock.as_ref() {
            Some(sock) => {
                let r = sock.rebind().await;
                self.portmap_note_rebind(sock);
                r
            }
            None => Ok(()),
        }
    }

    /// Re-bind the underlay socket AND immediately re-probe connectivity, atomically in the actor —
    /// the auto-recovery path the [`NetmonSupervisor`](crate::netmon::NetmonSupervisor) fires on a
    /// coalesced link change. This is the engine half of "react to a network change": after a Wi-Fi
    /// switch / sleep-wake the old socket's NAT mapping and learned paths are stale, and the bare
    /// [`rebind`](Self::rebind) only swaps the socket then waits out the periodic ping (2s) / STUN
    /// (~23s) timers before anything re-confirms. This message collapses that wait:
    ///
    /// 1. [`MagicSock::rebind`] — swap the socket; clear reflexive + every confirmed best path
    ///    (keeping candidates), so peers fail closed to DERP and re-probe over the new socket.
    /// 2. [`MagicSock::send_pings`] — re-ping the candidates of every peer with recent traffic
    ///    **now** on the freshly-swapped socket (idle peers are probed when their traffic resumes,
    ///    as after Go's noteConnectivityChange), so a still-reachable active peer re-confirms its
    ///    direct path immediately instead of after up to a full `PING_INTERVAL`.
    /// 3. An immediate STUN sweep to the derp map's v4 STUN servers (same source + gate as the
    ///    periodic [`run_stun_prober`]): re-learn our reflexive/public address on the new socket
    ///    now, rather than waiting out the jittered ~23s timer.
    ///
    /// Doing all three inside the actor handler keeps them ordered against every other message the
    /// actor handles (it processes one at a time). The periodic pinger and prober are *tasks*, not
    /// actor messages, so the mailbox does not order this against them; step 3 takes the shared STUN
    /// cursor lock, which is what serializes it against a periodic sweep already in flight (see
    /// [`probe_stun_servers_once`]).
    ///
    /// A no-op (`Ok`) when the underlay bind failed at startup (DERP-only inert mode — there is no
    /// socket to rebind/probe). The STUN sweep is best-effort and never fails the message: if
    /// multiderp is unavailable or the peer-count gate is closed it is simply skipped (pong-harvest
    /// still re-learns reflexives as the re-ping pongs arrive), mirroring how [`run_stun_prober`]
    /// treats those cases.
    ///
    /// The bare [`rebind`](Self::rebind) message and the `Device::rebind` path are left UNCHANGED so
    /// a manual embedder's rebind stays a first-class, probe-free socket swap.
    pub async fn rebind_and_reprobe(&self) -> Result<(), ts_magicsock::Error> {
        ts_forwarder::invalidate_attached_subnets_cache();
        let Some(sock) = self.sock.as_ref() else {
            // Inert / DERP-only: nothing to rebind or probe.
            return Ok(());
        };

        // 1. Swap the socket + reset stale local mapping (clears best paths, keeps candidates).
        //    The port mapping is invalidated (or, same network and port, re-installed) before
        //    anything else runs.
        let rebound = sock.rebind().await;
        self.portmap_note_rebind(sock);
        rebound?;

        // 2. Re-ping candidates now on the new socket (every best is None post-rebind, so this
        //    re-pings every candidate of every active peer under the normal cadence gates; idle
        //    peers wait for traffic). A send error is non-fatal: the periodic pinger backstops it.
        if let Err(e) = sock.send_pings().await {
            tracing::trace!(error = %e, "rebind-and-reprobe: re-ping after rebind");
        }

        // 3. Immediate STUN sweep on the new socket, gated exactly like the periodic prober (skip
        //    while there are no peers — Go's len(peerSet)==0 stop). Best-effort throughout: a stale
        //    derp/multiderp or empty server list just skips this round; pong-harvest from the
        //    re-pings above still re-learns reflexives.
        self.stun_sweep_once(sock).await;

        Ok(())
    }

    /// Force an immediate STUN/endpoint re-probe **without** rebinding the underlay socket — the
    /// engine half of `Device::re_stun` (Go magicsock's `Conn.ReSTUN`). This is the STUN sweep of
    /// [`rebind_and_reprobe`](Self::rebind_and_reprobe) (step 3) on its own: it does NOT swap the
    /// socket and does NOT re-ping peers, so the existing socket, its NAT mapping, and every learned
    /// path are preserved — it only re-learns our reflexive (public) address right now instead of
    /// waiting out the jittered ~23s periodic [`run_stun_prober`] timer.
    ///
    /// Lighter than [`rebind`](Self::rebind)/[`rebind_and_reprobe`](Self::rebind_and_reprobe): use it
    /// when our public endpoint may have changed (e.g. a NAT rebinding) but the socket itself is
    /// fine. A no-op (`Ok`) when the underlay bind failed at startup (DERP-only inert mode — no
    /// socket to probe from). Best-effort and gated exactly like the periodic prober (skipped while
    /// there are no peers — Go's `len(peerSet)==0` stop): a stale derp/multiderp or empty server list
    /// simply skips this round.
    pub async fn re_stun(&self) -> Result<(), ts_magicsock::Error> {
        let Some(sock) = self.sock.as_ref() else {
            // Inert / DERP-only: no socket to STUN from.
            return Ok(());
        };
        self.stun_sweep_once(sock).await;
        // Go's `ReSTUN` re-runs endpoint determination, which asks the port mapper too.
        #[cfg(feature = "portmapper")]
        if self.live_self_node_seen.load(Ordering::Acquire)
            && !sock.only_tcp_443()
            && let Some(pm) = &self.portmap
        {
            pm.kick();
        }
        Ok(())
    }

    /// Tell the port mapper about a rebind, synchronously: the port of whatever socket is bound
    /// now, or that nothing is. A failed rebind does not mean "no socket": with connected sockets
    /// on (`SO_REUSEPORT`) the old socket keeps serving, and its mapping stays valid.
    fn portmap_note_rebind(&self, sock: &MagicSock) {
        #[cfg(feature = "portmapper")]
        if let Some(pm) = &self.portmap {
            let port = sock
                .is_bound()
                .then(|| sock.local_addr().ok().map(|a| a.port()))
                .flatten();
            pm.note_rebind(port);
        }
        #[cfg(not(feature = "portmapper"))]
        let _ = sock;
    }

    /// One immediate STUN sweep from the bound socket, gated like the periodic prober (skip while
    /// there are no peers — Go's `len(peerSet)==0` stop). Best-effort: a stale/unavailable multiderp
    /// or an empty v4-STUN-server list just skips this round (pong-harvest still re-learns
    /// reflexives). Shared by [`rebind_and_reprobe`](Self::rebind_and_reprobe) (after the rebind +
    /// re-ping) and [`re_stun`](Self::re_stun) (on its own, no rebind), so the gate + server fetch +
    /// per-server fan-out live in one place.
    async fn stun_sweep_once(&self, sock: &MagicSock) {
        if !self.live_self_node_seen.load(Ordering::Acquire) || sock.only_tcp_443() {
            return;
        }
        if stun_probe_should_run(&self.peer_db) {
            // Go's `ReSTUN` re-runs `determineEndpoints`, the only place its endpoint tracker
            // expires anything (`wgengine/magicsock/magicsock.go:1405`, `:3695`).
            sock.expire_reflexive();
            match self.multiderp.ask(multiderp::StunServers).await {
                Ok((servers,)) => probe_stun_servers_once(sock, &servers, &self.stun_cursor).await,
                Err(e) => {
                    tracing::trace!(error = %e, "stun sweep: querying stun servers");
                }
            }
        }
    }
}

impl Message<DirectTransportId> for DirectManager {
    type Reply = Option<UnderlayTransportId>;

    async fn handle(
        &mut self,
        _: DirectTransportId,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.direct_transport_id()
    }
}

impl Message<BestAddrs> for DirectManager {
    type Reply = HashMap<PeerId, SocketAddr>;

    async fn handle(
        &mut self,
        msg: BestAddrs,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.best_addrs(msg.ids)
    }
}

impl Message<DirectPathLatency> for DirectManager {
    type Reply = Option<(SocketAddr, Duration)>;

    async fn handle(
        &mut self,
        msg: DirectPathLatency,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.direct_path_latency(msg.disco)
    }
}

impl Message<SockHandle> for DirectManager {
    type Reply = Option<Arc<MagicSock>>;

    async fn handle(
        &mut self,
        _: SockHandle,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.sock_handle()
    }
}

impl Message<PeersWithDirectPath> for DirectManager {
    type Reply = HashSet<PeerId>;

    async fn handle(
        &mut self,
        msg: PeersWithDirectPath,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.peers_with_direct_path(msg.ids)
    }
}

impl Message<ReflexiveAddrs> for DirectManager {
    type Reply = Vec<SocketAddr>;

    async fn handle(
        &mut self,
        _: ReflexiveAddrs,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.reflexive_addrs()
    }
}

impl Message<Rebind> for DirectManager {
    type Reply = Result<(), ts_magicsock::Error>;

    async fn handle(&mut self, _: Rebind, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.rebind().await
    }
}

impl Message<RebindAndReprobe> for DirectManager {
    type Reply = Result<(), ts_magicsock::Error>;

    async fn handle(
        &mut self,
        _: RebindAndReprobe,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.rebind_and_reprobe().await
    }
}

impl Message<ReStun> for DirectManager {
    type Reply = Result<(), ts_magicsock::Error>;

    async fn handle(&mut self, _: ReStun, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.re_stun().await
    }
}

impl Message<PeerUdpPaths> for DirectManager {
    type Reply = HashMap<PeerId, ts_magicsock::PeerUdpPathSummary>;

    async fn handle(
        &mut self,
        msg: PeerUdpPaths,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        relay_driver::peer_udp_paths(self.sock.as_deref(), &self.peer_db, msg.ids)
    }
}

impl Message<ConfigurePathPolicy> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: ConfigurePathPolicy, _ctx: &mut Context<Self, Self::Reply>) {
        if let Some(sock) = self.sock.as_ref() {
            sock.set_path_policy(msg.policy);
            sock.set_relay_cost_permille(msg.relay_cost_permille);
            sock.set_allow_private_relay_addrs(msg.allow_private_relay_addrs);
        }
    }
}

impl Message<ConfigureFecMode> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: ConfigureFecMode, _ctx: &mut Context<Self, Self::Reply>) {
        if let Some(sock) = self.sock.as_ref() {
            sock.set_fec_mode(msg.mode);
        }
    }
}

impl Message<ConfigureRelayServer> for DirectManager {
    type Reply = (Result<(), std::io::Error>,);

    async fn handle(
        &mut self,
        msg: ConfigureRelayServer,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(sock) = self.sock.as_ref() else {
            return (Ok(()),);
        };
        let ports = msg.effective_ports();
        (relay_driver::apply_relay_server_config(
            sock,
            &self.disco_private,
            self.enable_ipv6,
            &ports,
            msg.static_endpoints,
        )
        .await,)
    }
}

/// Ask the direct manager for the port mapper's client, when it runs: the runtime releases its
/// router rules on shutdown through it and reads its state for status.
#[cfg(feature = "portmapper")]
#[derive(Debug, Clone, Copy)]
pub struct PortmapClient;

#[cfg(feature = "portmapper")]
impl Message<PortmapClient> for DirectManager {
    type Reply = Option<Arc<dyn ts_portmapper::PortMapper>>;

    async fn handle(
        &mut self,
        _: PortmapClient,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.portmap
            .as_ref()
            .map(crate::portmap::PortmapHandle::mapper)
    }
}

mod peer_sync;
#[cfg(test)]
use peer_sync::CachedDiscoToPeer;
pub(crate) use peer_sync::CachedPeerToDisco;
use peer_sync::{
    peer_cap_version_of, poisoned_read, poisoned_write, reconcile_peer_db_to_sock,
    run_direct_rx_queue, verify_binding,
};

impl Actor for DirectManager {
    type Args = (Env, ActorRef<DataplaneActor>, ActorRef<Multiderp>);
    type Error = Error;

    async fn on_start(
        (env, dataplane, multiderp): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        // The self node, for control's `debug-always-stun` knob — the only override on the periodic
        // sweep's idle stop. Peers arrive via `PeerState`; the cap map does not.
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        let peer_db: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        let peer_db_gen = Arc::new(AtomicU64::new(0));
        let self_node: Arc<RwLock<Option<ts_control::Node>>> = Default::default();
        let disco_private = env.keys.disco_keys.private.clone();
        let enable_ipv6 = env.enable_ipv6;
        // Off until control says otherwise: the attribute is a debugging escape hatch, and its
        // absence is the quiet (idle-stops-the-sweep) default.
        let force_background_stun = Arc::new(AtomicBool::new(false));
        let live_self_node_seen = Arc::new(AtomicBool::new(false));
        let adv_wake = Arc::new(tokio::sync::Notify::new());
        // One rotation shared by the periodic prober task and the actor's on-demand sweeps, so the
        // two advance through the derp map's STUN servers together instead of each restarting at
        // the head (see `probe_stun_servers_once`).
        let stun_cursor: Arc<Mutex<usize>> = Default::default();
        let (port_hop_interval_tx, port_hop_interval_rx) = tokio::sync::watch::channel(0u64);
        let mut tasks = JoinSet::new();

        // The disco<->node-key binding verifier: an inbound disco ping must present the node key
        // control bound to its disco key, or `handle_disco` drops it (fail closed). Closed over a
        // live handle to `peer_db` so it tracks netmap changes (revocations take effect at once).
        //
        // A frame that arrives under the peer's *other* known disco key is accepted too, and the
        // sighting is forwarded to the peer tracker over `observed_tx` so that key becomes the one
        // we send to (Go `endpoint.checkAndUpdateDiscoKey`).
        let (observed_tx, observed_rx) = disco_key_observer_channel();
        tasks.spawn(run_disco_key_observer(
            observed_rx,
            env.clone(),
            env.shutdown.clone(),
        ));

        let verifier_db = peer_db.clone();
        let verifier_live = live_self_node_seen.clone();
        let binding_verifier: BindingVerifier = Arc::new(move |disco, claimed_node_key| {
            if !verifier_live.load(Ordering::Acquire) {
                return false;
            }
            verify_binding(&verifier_db, &observed_tx, disco, claimed_node_key)
        });
        let member_db = peer_db.clone();
        let member_live = live_self_node_seen.clone();
        let member_verifier: ts_magicsock::MemberVerifier = Arc::new(move |disco| {
            if !member_live.load(Ordering::Acquire) {
                return false;
            }
            let db = poisoned_read(&member_db);
            db.as_ref().is_some_and(|db| {
                db.peer_by_known_disco_key(disco)
                    .is_some_and(|(pid, node, _)| {
                        !node.expired
                            && !node.unsigned_peer_api_only
                            && db.is_tunnel_peer_owner(pid)
                    })
            })
        });

        // The one netmap fact the inbound `CallMeMaybeVia` gate needs: the sending peer's
        // `Node.Cap`. `MagicSock` holds no netmap, so it cannot evaluate Go's
        // `capVerIsRelayCapable(n.Cap())` itself; this closure is the live read that lets it. A
        // peer that leaves the netmap resolves to `None` and is treated as not relay capable.
        let cap_db = peer_db.clone();
        let peer_cap_version: PeerCapVersionLookup =
            Arc::new(move |node_key| peer_cap_version_of(&cap_db, node_key));
        let relay_db = peer_db.clone();
        let relay_live = live_self_node_seen.clone();
        let relay_server_verifier: ts_magicsock::RelayServerVerifier = Arc::new(move |disco| {
            if !relay_live.load(Ordering::Acquire) {
                return false;
            }
            let db = poisoned_read(&relay_db);
            db.as_ref().is_some_and(|db| {
                db.peer_by_known_disco_key(disco)
                    .is_some_and(|(pid, node, _)| {
                        !node.expired
                            && !node.unsigned_peer_api_only
                            && node.cap.is_relay_capable()
                            && db.is_tunnel_peer_owner(pid)
                    })
            })
        });
        let relay_alloc_authorizer = relay_driver::build_relay_alloc_authorizer(
            peer_db.clone(),
            self_node.clone(),
            env.cap_grants_rx.clone(),
        );

        // Bind the direct underlay UDP socket. A bind failure is transient/environmental (e.g. no
        // ephemeral ports available); rather than panicking the actor we degrade to **DERP-only**
        // and stay inert. DERP-only is the anti-leak-safe fallback (no direct path is ever offered,
        // so the real origin IP can't leak), mirroring the MagicDNS responder's bind-failure
        // posture. The route updater treats a `None` transport id as "stay on DERP" (fail-closed).
        //
        // `enable_ipv6` (default `false`) gates the bind family: IPv4-only `0.0.0.0:0` historically,
        // or a dual-stack `[::]:0` with an inert IPv4 fallback when the overlay opts into IPv6. See
        // [`bind_underlay_addr`].
        let mut node_key_rx = env.watch_node_keys();
        let initial_node_pub = node_key_rx.borrow_and_update().public;
        let configured_listen_port = env.wireguard_listen_port.unwrap_or(0);
        let sock = match bind_underlay_addr(
            env.enable_ipv6,
            // The pinned WireGuard/disco port (`Config::wireguard_listen_port`), or `0` for an
            // OS-chosen ephemeral port (today's default). A pinned-but-taken port falls back to
            // ephemeral inside `bind_underlay_addr` so a collision never fails bring-up.
            configured_listen_port,
            // `.clone()`: the disco private key is no longer `Copy` and `env` is shared (`Arc`),
            // so clone it out for the bind. `node_keys.public` is a `Copy` public key.
            env.keys.disco_keys.private.clone(),
            initial_node_pub,
        )
        .await
        {
            Ok(sock) => {
                sock.set_ephemeral_port_hopping_allowed(!env.wireguard_port_pinned);
                sock.set_expected_tun_mtu(env.tun_mtu());
                Arc::new(
                    sock.with_enable_ipv6(env.enable_ipv6)
                        .with_binding_verifier(binding_verifier)
                        .with_member_verifier(member_verifier)
                        .with_peer_cap_version(peer_cap_version)
                        .with_relay_server_verifier(relay_server_verifier)
                        .with_relay_alloc_authorizer(relay_alloc_authorizer),
                )
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    enable_ipv6 = env.enable_ipv6,
                    "direct underlay udp bind failed; direct manager inert, staying DERP-only",
                );
                return Ok(Self {
                    sock: None,
                    transport_id: None,
                    peer_db,
                    peer_db_gen,
                    multiderp,
                    stun_cursor,
                    force_background_stun,
                    live_self_node_seen,
                    adv_wake,
                    peer_activity: env.peer_activity.clone(),
                    self_node,
                    cap_grants_rx: env.cap_grants_rx.clone(),
                    disco_private,
                    enable_ipv6,
                    port_hop_interval_tx,
                    shutdown_rx: env.shutdown.clone(),
                    #[cfg(feature = "portmapper")]
                    portmap: None,
                    tasks,
                });
            }
        };

        {
            let hook_sock = Arc::downgrade(&sock);
            let hook_db = Arc::downgrade(&peer_db);
            let hook_live = live_self_node_seen.clone();
            *env.auth_udp_rx_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(Arc::new(move |peers| {
                    if !hook_live.load(Ordering::Acquire) {
                        return;
                    }
                    let (Some(hook_sock), Some(hook_db)) =
                        (hook_sock.upgrade(), hook_db.upgrade())
                    else {
                        return;
                    };
                    let db = poisoned_read(&hook_db);
                    let Some(db_ref) = db.as_ref() else {
                        return;
                    };
                    for &(peer_id, confirmed_src, confirmed_local_ip, is_relay) in peers {
                        if !db_ref.is_tunnel_peer_owner(peer_id) {
                            continue;
                        }
                        let primary = db_ref.get(&peer_id).and_then(|(_, node)| node.disco_key);
                        if let Some(dk) = primary.or_else(|| db_ref.inactive_disco_key(peer_id)) {
                            hook_sock.confirm_authenticated_udp_rx_from(
                                &dk,
                                confirmed_src,
                                confirmed_local_ip,
                                is_relay,
                            );
                        }
                    }
                }));
        }

        let (transport_id, from_dataplane, to_dataplane) =
            dataplane.ask(NewUnderlayTransport).await?;
        env.direct_bridge.register_underlay(
            transport_id,
            &sock,
            peer_db.clone(),
            peer_db_gen.clone(),
        );

        let rx_queues = sock.udp_queue_count();
        for queue_idx in 0..rx_queues {
            tasks.spawn(run_direct_rx_queue(
                queue_idx,
                sock.clone(),
                peer_db.clone(),
                peer_db_gen.clone(),
                to_dataplane.clone(),
                env.shutdown.clone(),
            ));
        }
        drop(to_dataplane);
        tasks.spawn(run_direct_tx(
            sock.clone(),
            peer_db.clone(),
            peer_db_gen.clone(),
            from_dataplane,
            env.shutdown.clone(),
        ));
        let path_notify = sock.path_confirmed_notify();
        let direct_path_changed = env.direct_path_changed.clone();
        let mut path_shutdown = env.shutdown.clone();
        tasks.spawn(async move {
            while !*path_shutdown.borrow() {
                tokio::select! {
                    _ = path_shutdown.changed() => break,
                    _ = path_notify.notified() => direct_path_changed.notify_one(),
                }
            }
        });
        tasks.spawn(run_pinger(sock.clone(), env.shutdown.clone()));
        let mut node_key_shutdown = env.shutdown.clone();
        let node_key_sock = sock.clone();
        tasks.spawn(async move {
            while !*node_key_shutdown.borrow() {
                tokio::select! {
                    _ = node_key_shutdown.changed() => break,
                    res = node_key_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let pub_key = node_key_rx.borrow_and_update().public;
                        node_key_sock.set_node_key(pub_key);
                        tracing::info!("updated MagicSock claimed node key after reauth");
                    }
                }
            }
        });
        // The port mapper's facets for the advertiser. Without a port mapper the sender is
        // dropped here and the advertiser keeps its tick only (facets stay `None`).
        let (port_map_tx, port_map_rx) = tokio::sync::watch::channel(None);
        let advertiser_env = env.clone();
        tasks.spawn(run_advertiser(
            sock.clone(),
            port_map_rx,
            live_self_node_seen.clone(),
            adv_wake.clone(),
            env.shutdown.clone(),
            move |adv| {
                let env = advertiser_env.clone();
                async move {
                    if let Ok(mut slot) = env.latest_endpoints.lock() {
                        *slot = Some(adv.clone());
                    }
                    if let Err(e) = env.publish(adv).await {
                        tracing::error!(error = %e, "publishing endpoint advertisement");
                    }
                }
            },
        ));
        // Active STUN probing shares the one bound socket; clone the multiderp ref before it is
        // moved into run_call_me_maybe below. `peer_db`, the datapath idleness clock and the
        // `debug-always-stun` flag are cloned in so the prober can evaluate Go's
        // `shouldDoPeriodicReSTUNLocked` stop conditions itself (see `should_do_periodic_restun`).
        tasks.spawn(run_stun_prober(
            sock.clone(),
            peer_db.clone(),
            multiderp.clone(),
            stun_cursor.clone(),
            env.datapath_activity.clone(),
            force_background_stun.clone(),
            live_self_node_seen.clone(),
            env.shutdown.clone(),
        ));

        // Hand the bound socket to multiderp so a peer's `CallMeMaybe` relayed to us over DERP is
        // demuxed into the magicsock (and can open a direct path) instead of being forwarded to the
        // dataplane as junk. Best-effort: if multiderp has stopped we stay relay-blind for inbound
        // CallMeMaybe but everything else is unaffected.
        if let Err(e) = multiderp
            .tell(multiderp::SetDirectSock { sock: sock.clone() })
            .await
        {
            tracing::warn!(error = %e, "could not install direct socket on multiderp");
        }

        // Path discovery is driven by traffic: start it the moment a peer that was idle has
        // traffic again, and keep it running (the pinger above, the CallMeMaybe loop below) while
        // the peer stays active.
        tasks.spawn(run_discovery_on_traffic(
            sock.clone(),
            peer_db.clone(),
            env.peer_activity.clone(),
            live_self_node_seen.clone(),
            multiderp.clone(),
            env.shutdown.clone(),
        ));

        // Clone for the struct field (the on-demand STUN sweep in `RebindAndReprobe` needs it)
        // before `run_call_me_maybe` consumes the original.
        let multiderp_for_field = multiderp.clone();
        tasks.spawn(relay_driver::run_relay_allocator(
            sock.clone(),
            peer_db.clone(),
            self_node.clone(),
            live_self_node_seen.clone(),
            env.cap_grants_rx.clone(),
            env.exit_node_rx.clone(),
            multiderp.clone(),
            env.shutdown.clone(),
        ));
        tasks.spawn(run_call_me_maybe(
            sock.clone(),
            peer_db.clone(),
            live_self_node_seen.clone(),
            multiderp,
            env.shutdown.clone(),
        ));

        #[cfg(feature = "portmapper")]
        let portmap = env.port_mapper.as_ref().map(|settings| {
            let mapper = match &settings.factory {
                Some(f) => f(),
                None => crate::portmap::system_client(&settings.options),
            };
            let handle = crate::portmap::PortmapHandle::new_deferred(mapper);
            let peers_db = peer_db.clone();
            let gate_db = peer_db.clone();
            let activity = env.datapath_activity.clone();
            let force = force_background_stun.clone();
            tasks.spawn(crate::portmap::run_driver(crate::portmap::DriverArgs {
                handle: handle.clone(),
                sock: sock.clone(),
                has_peers: Arc::new(move || stun_probe_should_run(&peers_db)),
                restun_gate: Arc::new(move || {
                    should_do_periodic_restun(&gate_db, &activity, &force)
                }),
                port_map_tx,
                renew_while_idle: settings.options.renew_while_idle,
                initial_kick: false,
                restun_delay: stun_probe_delay,
                poll: crate::portmap::POLL_INTERVAL,
                shutdown: env.shutdown.clone(),
            }));
            handle
        });
        #[cfg(not(feature = "portmapper"))]
        drop(port_map_tx);

        tasks.spawn(port_hop::run_port_hopper(
            sock.clone(),
            peer_db.clone(),
            multiderp_for_field.clone(),
            stun_cursor.clone(),
            env.datapath_activity.clone(),
            live_self_node_seen.clone(),
            adv_wake.clone(),
            port_hop_interval_rx,
            #[cfg(feature = "portmapper")]
            portmap.clone(),
            env.shutdown.clone(),
        ));

        Ok(Self {
            sock: Some(sock),
            transport_id: Some(transport_id),
            peer_db,
            peer_db_gen,
            multiderp: multiderp_for_field,
            stun_cursor,
            force_background_stun,
            live_self_node_seen,
            adv_wake,
            peer_activity: env.peer_activity.clone(),
            self_node,
            cap_grants_rx: env.cap_grants_rx.clone(),
            disco_private,
            enable_ipv6,
            port_hop_interval_tx,
            shutdown_rx: env.shutdown.clone(),
            #[cfg(feature = "portmapper")]
            portmap,
            tasks,
        })
    }
}

impl Message<Arc<ts_control::StateUpdate>> for DirectManager {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if msg.from_cache {
            // Fail-closed only on cached cold-start snapshots: latch `only-tcp-443` if present,
            // never lift it and never unlock active UDP/STUN/portmap/advertiser traffic (`[H-09]`).
            if msg.node.as_ref().is_some_and(|n| n.only_tcp_443()) {
                if let Some(sock) = self.sock.as_deref() {
                    sock.set_only_tcp_443(true);
                }
                #[cfg(feature = "portmapper")]
                if let Some(pm) = &self.portmap {
                    pm.set_only_tcp_443(true);
                    pm.mark_ready_and_kick(false);
                }
            }
            return;
        }

        if let Some(node) = msg.node.as_ref() {
            let self_live = !node.expired && !node.unsigned_peer_api_only;
            *poisoned_write(&self.self_node) = Some(node.clone());
            if !self_live {
                self.live_self_node_seen.store(false, Ordering::Release);
                if let Some(sock) = self.sock.as_deref() {
                    sock.set_only_tcp_443(node.only_tcp_443());
                    sock.retain_peers(&HashSet::new());
                    relay_driver::revalidate_relay_server_sessions(
                        sock,
                        &self.peer_db,
                        &self.self_node,
                        &self.cap_grants_rx,
                    );
                }
                #[cfg(feature = "portmapper")]
                if let Some(pm) = &self.portmap {
                    pm.set_only_tcp_443(true);
                    pm.mark_ready_and_kick(false);
                }
                return;
            }
        }
        apply_self_node_knobs(
            msg.node.as_ref(),
            &self.force_background_stun,
            self.sock.as_deref(),
        );
        #[cfg(feature = "portmapper")]
        if let (Some(node), Some(pm)) = (msg.node.as_ref(), &self.portmap) {
            pm.set_only_tcp_443(node.only_tcp_443());
            pm.mark_ready_and_kick(!node.only_tcp_443());
        }

        if let Some(node) = msg.node.as_ref()
            && !self.live_self_node_seen.swap(true, Ordering::AcqRel)
        {
            if !node.only_tcp_443() {
                self.adv_wake.notify_one();
            }
            let cached_db = poisoned_read(&self.peer_db).clone();
            if let (Some(sock), Some(db)) = (self.sock.as_ref(), cached_db.as_deref()) {
                reconcile_peer_db_to_sock(sock, node.silent_disco(), None, db).await;
            }
            #[cfg(feature = "portmapper")]
            if !node.only_tcp_443()
                && stun_probe_should_run(&self.peer_db)
                && let Some(pm) = &self.portmap
            {
                pm.kick();
            }
        }
    }
}

/// Apply the self node's control knobs for the direct underlay — the body of the
/// [`ts_control::StateUpdate`] handler above, free-standing and taking exactly what it reads so the
/// wiring is unit-testable without standing up the actor, the dataplane and the DERP mesh behind
/// it. Same reason [`should_do_periodic_restun`] and [`probe_stun_servers_once`] are free functions
/// here.
///
/// `self_node` is `None` when the response carried no self node, and then **neither** knob moves —
/// see the handler's doc for why that is not the same as control withdrawing an attribute.
/// `sock` is `None` when the underlay bind failed at startup: the node is already DERP-only, so
/// there is no UDP to silence and nothing to push the TCP-443-only flag onto.
fn apply_self_node_knobs(
    self_node: Option<&ts_control::Node>,
    force_background_stun: &AtomicBool,
    sock: Option<&MagicSock>,
) {
    let Some(self_node) = self_node else {
        return;
    };

    let force = self_node.force_background_stun();
    if force_background_stun.swap(force, Ordering::Relaxed) != force {
        tracing::info!(
            force_background_stun = force,
            "control changed the background-STUN override; the periodic sweep's idle stop \
             follows it",
        );
    }

    if let Some(sock) = sock {
        sock.set_silent_disco(self_node.silent_disco());
        sock.set_only_tcp_443(self_node.only_tcp_443());
        sock.set_local_header_mask_version(
            self_node.supports_udp_header_mask(),
            self_node.supports_udp_header_mask_v2(),
        );
    }
}

impl Message<Arc<PeerState>> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        if msg.from_cache {
            return;
        }
        let live_self = self.live_self_node_seen.load(Ordering::Acquire);
        let had_peers = stun_probe_should_run(&self.peer_db);
        let previous = {
            // Swap the snapshot and bump the generation inside the write lock. Readers load the
            // generation while holding the read lock, so they can only pair an old generation with
            // the old snapshot or the new generation with the new snapshot; bumping before taking
            // the write lock let a reader cache the old snapshot under the new generation (3A/3B/RT3).
            let mut db = poisoned_write(&self.peer_db);
            let previous = db.replace(msg.peers.clone());
            self.peer_db_gen.fetch_add(1, Ordering::Release);
            previous
        };
        if msg.liveness_only && previous.is_some() {
            return;
        }
        if let Some(ref sock) = self.sock {
            // Revalidate DERP relay sessions against the freshly swapped netmap, before the
            // awaited reconcile to the sock: the revalidation must never observe a generation
            // that lags the one the sock is about to converge to (`[3B-9]`).
            relay_driver::revalidate_relay_server_sessions(
                sock,
                &self.peer_db,
                &self.self_node,
                &self.cap_grants_rx,
            );
        }
        if live_self && let Some(sock) = self.sock.as_ref() {
            reconcile_peer_db_to_sock(sock, msg.silent_disco, previous.as_deref(), &msg.peers)
                .await;
        }

        // Forget the traffic record of peers that left the netmap.
        self.peer_activity.retain(|peer| {
            msg.peers.get(&peer).is_some_and(|(_, n)| {
                !n.expired && !n.unsigned_peer_api_only && msg.peers.is_tunnel_peer_owner(peer)
            })
        });
        // The first peer is a reason to (re)establish the port mapping now.
        #[cfg(feature = "portmapper")]
        if live_self
            && !had_peers
            && !self.sock.as_ref().is_some_and(|s| s.only_tcp_443())
            && stun_probe_should_run(&self.peer_db)
            && let Some(pm) = &self.portmap
        {
            pm.kick();
        }
        #[cfg(not(feature = "portmapper"))]
        let _ = (had_peers, live_self);
    }
}

#[cfg(test)]
use disco_observer::{DiscoKeyRotation, disco_key_rotations, reprobe_rotated_peers};

#[cfg(test)]
mod tests;
