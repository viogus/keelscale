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

mod path_diag;
mod relay_driver;
pub use self::{
    path_diag::{InspectPeerPath, PeerPathReport, RelayCandidateRankReport},
    relay_driver::{ConfigurePathPolicy, ConfigureRelayServer, PeerUdpPaths},
};

/// A peer sent us a disco frame sealed under one of its two known disco keys, and it was **not**
/// the key we are currently sending to.
///
/// Published by the disco ingress gate ([`verify_binding`]) and consumed by the peer tracker, which
/// makes that key active (Go [`endpoint.checkAndUpdateDiscoKey`], which compare-and-swaps
/// `endpointDisco.tsmpActive` and then calls `changedActiveDiscoLocked`). Receiving under a key
/// proves the peer holds its private half and is what the peer is really using, so it beats what
/// control last said.
///
/// Only frames that have already passed the disco<->node-key binding check are reported, so this
/// cannot be used by a third party to steer a peer onto a different key. The peer tracker refuses
/// any key that is neither of the peer's two slots regardless.
///
/// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
#[derive(Debug, Clone, Copy)]
pub struct DiscoKeyObserved {
    /// The peer the frame was attributed to.
    pub peer: PeerId,
    /// The sender disco key the frame was sealed under — the peer's currently-inactive key.
    pub key: DiscoPublicKey,
}

/// The channel the disco ingress gate reports an inactive-key sighting on.
///
/// [`verify_binding`] runs inside a synchronous verifier callback on the packet path, so it cannot
/// `await` a bus publish; it hands the sighting to [`run_disco_key_observer`], which does. Sending
/// is non-blocking and lossy-by-drop only if the forwarder has stopped, which is shutdown.
type DiscoKeyObserver = tokio::sync::mpsc::UnboundedSender<DiscoKeyObserved>;

/// Forward inactive-key sightings from the packet path onto the bus for the peer tracker.
///
/// The tracker is the sole owner of the two-slot disco state, so the switch itself — and the
/// republish that makes the direct manager invalidate the path built under the old key — happens
/// there. Duplicates are expected and harmless: several frames can arrive under the old key before
/// the switch lands, and the tracker no-ops once the key is already active.
async fn run_disco_key_observer(
    mut observed: tokio::sync::mpsc::UnboundedReceiver<DiscoKeyObserved>,
    env: Env,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let msg = tokio::select! {
            _ = shutdown.changed() => break,
            msg = observed.recv() => match msg {
                Some(msg) => msg,
                // Every sender is gone: the verifier closure (and so the socket) has been dropped.
                None => break,
            },
        };

        if let Err(e) = env.publish(msg).await {
            tracing::error!(error = %e, "publishing an observed peer disco key");
        }
    }
}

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
    let pinned = SocketAddr::new(ip, listen_port);
    if listen_port == 0 {
        return MagicSock::bind(pinned, our_disco.clone(), our_node_key).await;
    }
    const PINNED_BIND_ATTEMPTS: usize = 5;
    for attempt in 1..=PINNED_BIND_ATTEMPTS {
        match MagicSock::bind(pinned, our_disco.clone(), our_node_key).await {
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
    MagicSock::bind(SocketAddr::new(ip, 0), our_disco.clone(), our_node_key).await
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
    /// Which peers have had traffic lately (`Env::peer_activity`). Read by the
    /// [`run_discovery_on_traffic`] task; held here so departed peers can be pruned from it on each
    /// netmap.
    peer_activity: PeerActivity,
    self_node: Arc<RwLock<Option<ts_control::Node>>>,
    cap_grants_rx: tokio::sync::watch::Receiver<crate::packetfilter::CapGrants>,
    disco_private: ts_keys::DiscoPrivateKey,
    enable_ipv6: bool,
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
        if let Some(pm) = &self.portmap {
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
        (relay_driver::apply_relay_server_config(
            sock,
            &self.disco_private,
            self.enable_ipv6,
            msg.port,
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

/// The disco<->node-key binding verifier installed on the [`MagicSock`] (see
/// [`ts_magicsock::BindingVerifier`]). A live read of the peer db (it is replaced as netmaps
/// arrive), so revocations take effect immediately.
///
/// - For a disco **Ping** (`claimed_node_key == Some`): returns `true` only if a peer with this
///   disco key exists in the netmap *and* its control-advertised node key equals the claimed one.
///   A peer must not open a direct path under a node key control did not bind to its disco key.
/// - For a **CallMeMaybe**/**CallMeMaybeVia** relayed over DERP (`claimed_node_key == Some`, the
///   node key of the DERP connection it was delivered on — neither message carries one of its
///   own): the same check, so the sealing disco key must be one the netmap gives *that* node. This
///   stops an unknown/spoofed disco key — or a member's key replayed down somebody else's
///   connection — from steering us into host-probing attacker-chosen endpoints.
/// - For a **Pong** (`claimed_node_key == None`, no node key on the wire and no DERP sender to
///   bind to): returns `true` only if the disco key is a current netmap member, which is the most
///   that can be asked of it. It gates only the reflexive-address harvest.
///
/// **Either** of a peer's two known disco keys is accepted — Go
/// [`endpoint.checkAndUpdateDiscoKey`], which every inbound disco comparison in
/// `Conn.handleDiscoMessage` goes through. A peer mid-rotation is still sending under the key it
/// has not switched away from, and refusing that frame costs it its direct path until control
/// catches up. A key belonging to neither slot of any peer is still refused, which is the whole
/// security value of the check.
///
/// When the frame arrived under the peer's *inactive* key — and only after it has passed the
/// binding check above — the sighting is reported on `observed` so the peer tracker can make that
/// key the one we send to (Go's compare-and-swap of `endpointDisco.tsmpActive`). The switch and the
/// path invalidation it triggers both happen there; see [`DiscoKeyObserved`].
///
/// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
fn verify_binding(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    observed: &DiscoKeyObserver,
    disco: &DiscoPublicKey,
    claimed_node_key: Option<&NodePublicKey>,
) -> bool {
    // Resolve and copy out what the decision needs, so the read lock is released before the
    // sighting is reported (the observer channel is unbounded and never blocks, but holding the
    // peer-db lock across an unrelated send is a deadlock shape worth not having).
    let resolved = {
        let db = poisoned_read(peer_db);
        let db = db.as_ref().and_then(|db| db.peer_by_known_disco_key(disco));
        db.map(|(peer, node, matched)| (peer, node.node_key, matched))
    };
    let Some((peer, node_key, matched)) = resolved else {
        return false;
    };

    let bound = match claimed_node_key {
        // Ping (claimed by the frame) or CallMeMaybe{Via} (the node key of the DERP connection it
        // was delivered on): the node key must be exactly the one control bound to this disco key.
        Some(claimed) => node_key == *claimed,
        // Pong: no node key on the frame and no DERP sender to bind to, so membership is all there
        // is — and the disco key resolving to a netmap peer above already proves it.
        None => true,
    };
    if !bound {
        return false;
    }

    if matched == DiscoKeyMatch::Inactive {
        // Best effort: a closed channel means the runtime is shutting down. The frame is still
        // accepted — attribution is correct either way, only the active-key switch is missed.
        let _ = observed.send(DiscoKeyObserved { peer, key: *disco });
    }

    true
}

/// Resolve a peer's advertised capability version (`tailcfg.Node.Cap`) from its node key.
///
/// Backs the [`PeerCapVersionLookup`] the direct manager installs on the magicsock, which is the
/// only route by which `Node.Cap` reaches the disco layer. `None` — no netmap loaded yet, or the
/// node key is not a current peer — is what makes the inbound `CallMeMaybeVia` gate fail closed.
///
/// Deliberately keyed on the **node key**, not the disco key: the gate it feeds runs on the node
/// whose DERP connection delivered the message (Go's `derpNodeSrc`), before that node's disco keys
/// are consulted at all.
fn peer_cap_version_of(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    node_key: &NodePublicKey,
) -> Option<CapabilityVersion> {
    let db = poisoned_read(peer_db);
    let (_, node) = db.as_ref()?.get(node_key)?;
    Some(node.cap)
}

/// Read an [`RwLock`] guarding the peer db, recovering from poisoning rather than propagating the
/// panic. The peer db is a snapshot replaced wholesale on each netmap update with no cross-field
/// invariant a mid-write panic could leave half-applied, so reading the inner value is safe. A
/// single panic while a writer held this lock must not poison it and cascade-kill the pinger, the
/// binding verifier, and the relayed-disco demux — that would take the dataplane down instead of
/// failing closed to DERP.
fn poisoned_read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Write-lock counterpart of [`poisoned_read`]. Same rationale: recover the inner snapshot rather
/// than let one panicking writer poison the lock and cascade-kill every reader.
fn poisoned_write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Generation-guarded 1-entry `DiscoPublicKey -> PeerId` lookup cache for the direct RX hot path.
///
/// Because `peer_db_gen` is bumped while holding the `peer_db` write lock and captured while
/// holding the `peer_db` read lock, a matching generation guarantees zero snapshot mutations since
/// the cached entry was resolved (revocations and disco-key rotations take effect immediately).
struct CachedDiscoToPeer {
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    cached: Option<(u64, DiscoPublicKey, PeerId)>,
}

impl CachedDiscoToPeer {
    fn new(peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>, peer_db_gen: Arc<AtomicU64>) -> Self {
        Self {
            peer_db,
            peer_db_gen,
            cached: None,
        }
    }

    /// Ingress attribution: accepts **either** of the peer's two known disco keys.
    ///
    /// A path opened by a disco ping under the peer's inactive key attributes its source address to
    /// that key (`MagicSock::add_peer_endpoints` records the sender key of the frame that opened
    /// it), so data arriving over that path resolves through the inactive slot until the active-key
    /// switch lands. Resolving only the active key would drop it.
    ///
    /// No active-key switch is reported from here: this is data attributed by *source address*, not
    /// a disco frame, so it is not the proof-of-possession upstream switches on. That signal comes
    /// from [`verify_binding`] alone, matching Go, which drives `checkAndUpdateDiscoKey` from
    /// `Conn.handleDiscoMessage` and `unambiguousNodeKeyOfPingLocked` only.
    #[inline]
    fn resolve(&mut self, key: DiscoPublicKey) -> Option<PeerId> {
        let cur_gen = self.peer_db_gen.load(Ordering::Acquire);
        if let Some((cached_gen, cached_key, peer_id)) = self.cached
            && cached_gen == cur_gen
            && cached_key == key
        {
            return Some(peer_id);
        }
        let db = poisoned_read(&self.peer_db);
        let snap_gen = self.peer_db_gen.load(Ordering::Acquire);
        let (peer_id, ..) = db.as_ref()?.peer_by_known_disco_key(&key)?;
        self.cached = Some((snap_gen, key, peer_id));
        Some(peer_id)
    }
}

/// Generation-guarded 1-entry `PeerId -> DiscoPublicKey` lookup cache for the direct TX hot path.
struct CachedPeerToDisco {
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    cached: Option<(u64, PeerId, DiscoPublicKey)>,
}

impl CachedPeerToDisco {
    fn new(peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>, peer_db_gen: Arc<AtomicU64>) -> Self {
        Self {
            peer_db,
            peer_db_gen,
            cached: None,
        }
    }

    #[inline]
    fn resolve(&mut self, id: PeerId) -> Option<DiscoPublicKey> {
        let cur_gen = self.peer_db_gen.load(Ordering::Acquire);
        if let Some((cached_gen, cached_id, disco_key)) = self.cached
            && cached_gen == cur_gen
            && cached_id == id
        {
            return Some(disco_key);
        }
        let db = poisoned_read(&self.peer_db);
        let snap_gen = self.peer_db_gen.load(Ordering::Acquire);
        let (_, node) = db.as_ref()?.get(&id)?;
        let disco_key = node.disco_key?;
        self.cached = Some((snap_gen, id, disco_key));
        Some(disco_key)
    }
}

/// Longest wait between receive attempts while the underlay keeps returning errors.
const DIRECT_RX_MAX_BACKOFF: Duration = Duration::from_secs(1);

fn direct_rx_backoff(consecutive: u32) -> Option<Duration> {
    let doublings = consecutive.checked_sub(2)?.min(10);
    Some(Duration::from_millis(1 << doublings).min(DIRECT_RX_MAX_BACKOFF))
}

/// Bridge packets received directly from [`MagicSock`] into the dataplane underlay queue.
///
/// Drives [`MagicSock::recv_data_batch`] / [`MagicSock::recv_data`] directly in a dedicated task
/// (no intermediate `DirectTransport` inbox channel or `Vec` re-collection, and never serialized
/// behind direct TX sends).
async fn run_direct_rx(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    to_dataplane: UnderlayToDataplane,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let batching = receive_batching_enabled();
    // On Linux, `recvmmsg` + `UDP_GRO` coalesces up to `128` packets per peer handoff
    // (aligned with `DataPlane`'s `MAX_COALESCED_PKTS` and TUN `IDEAL_BATCH_SIZE`).
    let handoff_limit = if cfg!(target_os = "linux") && batching {
        128
    } else {
        usize::MAX
    };
    if *shutdown.borrow() {
        return;
    }

    enum PeerBuckets {
        Empty,
        Single(PeerId, Vec<ts_packet::PacketMut>),
        Many(HashMap<PeerId, Vec<ts_packet::PacketMut>>),
    }
    impl PeerBuckets {
        #[inline]
        fn push(&mut self, peer: PeerId, pkt: ts_packet::PacketMut, cap_hint: usize) {
            match self {
                Self::Empty => {
                    let mut v = Vec::with_capacity(cap_hint.max(1));
                    v.push(pkt);
                    *self = Self::Single(peer, v);
                }
                Self::Single(existing, v) if *existing == peer => {
                    v.push(pkt);
                }
                Self::Single(_, _) => {
                    let Self::Single(existing, v) = core::mem::replace(self, Self::Empty) else {
                        unreachable!()
                    };
                    let mut map = HashMap::with_capacity(4);
                    map.insert(existing, v);
                    map.entry(peer).or_default().push(pkt);
                    *self = Self::Many(map);
                }
                Self::Many(map) => {
                    map.entry(peer).or_default().push(pkt);
                }
            }
        }
    }

    let mut lookup = CachedDiscoToPeer::new(peer_db, peer_db_gen);
    let mut errors: u32 = 0;
    let mut turns: u8 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }
        if batching {
            let received = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                res = sock.recv_data_batch() => res,
            };
            match received {
                Ok(batch) => {
                    if errors > 0 {
                        tracing::debug!(errors, "direct recv pump recovered");
                        errors = 0;
                    }
                    if !batch.is_empty() {
                        let cap_hint = batch.len();
                        let mut buckets = PeerBuckets::Empty;
                        for data in batch {
                            if let Some(peer_id) = lookup.resolve(data.from_disco) {
                                buckets.push(peer_id, data.data, cap_hint);
                            } else {
                                ts_packet::pool::recycle_packet(data.data);
                            }
                        }
                        match buckets {
                            PeerBuckets::Empty => {}
                            PeerBuckets::Single(peer_id, pkts) => {
                                if !handoff_received(&to_dataplane, peer_id, pkts, handoff_limit)
                                    .await
                                {
                                    tracing::error!("underlay receive channel closed");
                                    return;
                                }
                            }
                            PeerBuckets::Many(groups) => {
                                for (peer_id, pkts) in groups {
                                    if !handoff_received(
                                        &to_dataplane,
                                        peer_id,
                                        pkts,
                                        handoff_limit,
                                    )
                                    .await
                                    {
                                        tracing::error!("underlay receive channel closed");
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    turns = turns.saturating_add(1);
                    if turns >= 16 {
                        turns = 0;
                        tokio::task::yield_now().await;
                    }
                }
                Err(e) => {
                    errors = errors.saturating_add(1);
                    if errors.is_power_of_two() {
                        tracing::warn!(error = %e, consecutive = errors, "direct recv pump error");
                    }
                    if to_dataplane.is_closed() {
                        break;
                    }
                    if let Some(wait) = direct_rx_backoff(errors) {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            () = tokio::time::sleep(wait) => {}
                        }
                    }
                }
            }
        } else {
            let received = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                res = sock.recv_data() => res,
            };
            match received {
                Ok(Some(data)) => {
                    if errors > 0 {
                        tracing::debug!(errors, "direct recv pump recovered");
                        errors = 0;
                    }
                    if let Some(peer_id) = lookup.resolve(data.from_disco) {
                        if !handoff_received(&to_dataplane, peer_id, vec![data.data], handoff_limit)
                            .await
                        {
                            tracing::error!("underlay receive channel closed");
                            return;
                        }
                    } else {
                        ts_packet::pool::recycle_packet(data.data);
                    }
                    turns = turns.saturating_add(1);
                    if turns >= 16 {
                        turns = 0;
                        tokio::task::yield_now().await;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    errors = errors.saturating_add(1);
                    if errors.is_power_of_two() {
                        tracing::warn!(error = %e, consecutive = errors, "direct recv pump error");
                    }
                    if to_dataplane.is_closed() {
                        break;
                    }
                    if let Some(wait) = direct_rx_backoff(errors) {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            () = tokio::time::sleep(wait) => {}
                        }
                    }
                }
            }
        }
    }
}

/// Bridge outbound WireGuard packets from the dataplane directly to [`MagicSock`].
async fn run_direct_tx(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    peer_db_gen: Arc<AtomicU64>,
    mut from_dataplane: UnderlayFromDataplane,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    const MAX_TX_COALESCE_PKTS: usize = 128;
    const TX_IDLE_TRIM_AFTER: std::time::Duration = ts_packet::pool::POOL_IDLE_TRIM;

    let mut lookup = CachedPeerToDisco::new(peer_db, peer_db_gen);
    let mut pending_tx: Option<(PeerId, Vec<ts_packet::PacketMut>)> = None;
    let mut fast_turns: u8 = 0;
    let mut idle_wait: Option<std::time::Duration> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }
        let first_tx = if let Some(pending) = pending_tx.take() {
            fast_turns = fast_turns.saturating_add(1);
            if fast_turns >= 16 {
                fast_turns = 0;
                tokio::task::yield_now().await;
            }
            Some(pending)
        } else {
            match from_dataplane.try_recv() {
                Ok(first) => {
                    fast_turns = fast_turns.saturating_add(1);
                    if fast_turns >= 16 {
                        fast_turns = 0;
                        tokio::task::yield_now().await;
                    }
                    Some(first)
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    tracing::warn!("direct underlay queue closed");
                    break;
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    fast_turns = 0;
                    if let Some(wait) = idle_wait {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = tokio::time::timeout(wait, from_dataplane.recv()) => match res {
                                Ok(Some(first)) => Some(first),
                                Ok(None) => {
                                    tracing::warn!("direct underlay queue closed");
                                    break;
                                }
                                Err(_elapsed) => {
                                    idle_wait = ts_packet::pool::maybe_trim_idle();
                                    continue;
                                }
                            },
                        }
                    } else {
                        tokio::select! {
                            biased;
                            _ = shutdown.changed() => break,
                            res = from_dataplane.recv() => match res {
                                Some(first) => Some(first),
                                None => {
                                    tracing::warn!("direct underlay queue closed");
                                    break;
                                }
                            },
                        }
                    }
                }
            }
        };

        if let Some((peer, mut first_pkts)) = first_tx {
            let first = if first_pkts.len() > MAX_TX_COALESCE_PKTS {
                let tail = first_pkts.split_off(MAX_TX_COALESCE_PKTS);
                pending_tx = Some((peer, tail));
                (peer, first_pkts)
            } else {
                (peer, first_pkts)
            };
            let mut total_pkts = first.1.len();
            let mut batches = vec![first];
            while total_pkts < MAX_TX_COALESCE_PKTS {
                let Ok((peer_id, mut pkts)) = from_dataplane.try_recv() else {
                    break;
                };
                let remaining = MAX_TX_COALESCE_PKTS - total_pkts;
                if pkts.len() > remaining {
                    let tail = pkts.split_off(remaining);
                    pending_tx = Some((peer_id, tail));
                }
                total_pkts += pkts.len();
                if let Some((last_peer, last_pkts)) = batches.last_mut()
                    && *last_peer == peer_id
                {
                    last_pkts.extend(pkts);
                } else if !pkts.is_empty() {
                    batches.push((peer_id, pkts));
                }
            }

            for (peer_id, pkts) in batches {
                if let Some(disco_key) = lookup.resolve(peer_id) {
                    if let Err(e) = sock.send_wireguard_batch(&disco_key, &pkts).await {
                        tracing::trace!(error = %e, "sending direct packet");
                    }
                } else {
                    tracing::trace!(%peer_id, "dropping direct packet for peer without disco key");
                }
                ts_packet::pool::recycle_batch(pkts);
            }
            idle_wait = Some(TX_IDLE_TRIM_AFTER);
        }
    }
}

fn receive_batching_enabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var("TS_DISABLE_RX_BATCH").as_deref() != Ok("1")
    }
    #[cfg(not(target_os = "linux"))]
    {
        ts_netstack_smoltcp::netcore::experiment::enabled(
            ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
        )
    }
}

/// Split only downstream work; the kernel/pump batch and its owned buffers stay intact.
/// No detached tasks or new queue: per-peer order and channel failure semantics are unchanged.
async fn handoff_received(
    to_dataplane: &UnderlayToDataplane,
    peer_id: PeerId,
    packets: Vec<ts_packet::PacketMut>,
    limit: usize,
) -> bool {
    debug_assert!(limit > 0);
    if packets.len() <= limit {
        return to_dataplane.send((peer_id, packets)).is_ok();
    }
    let mut packets = packets.into_iter();
    loop {
        let chunk = packets.by_ref().take(limit).collect();
        if to_dataplane.send((peer_id, chunk)).is_err() {
            return false;
        }
        if packets.len() == 0 {
            return true;
        }
        // A chunk also bounds netstack deferred-wake latency. Yield after publishing, never
        // while holding the WG state or an admission lock, and never wait to fill a chunk.
        tokio::task::yield_now().await;
    }
}

/// The instant path discovery is scheduled against: tokio's clock, the one the discovery timers
/// tick on, so a test that pauses it drives the whole schedule. Outside such a test it is
/// `Instant::now()`.
fn discovery_now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}

/// Periodically (re)ping candidate endpoints to confirm and keep direct paths alive. Only peers
/// with recent traffic are pinged; see [`MagicSock::send_pings_at`].
async fn run_pinger(sock: Arc<MagicSock>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(PING_INTERVAL);
    // If a tick is missed (e.g. send_pings ran long under load), space the next tick a full period
    // out rather than firing a burst of catch-up ticks back-to-back.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = interval.tick() => {
                if let Err(e) = sock.send_pings_at(discovery_now()).await {
                    tracing::trace!(error = %e, "sending disco pings");
                }
            }
        }
    }
}

/// Periodically send active STUN Binding Requests to the derp map's STUN servers, learning our
/// reflexive (public) address even before any peer pongs.
///
/// Leak-safe by construction: every request is emitted from the *one* bound underlay socket (see
/// [`MagicSock::send_stun_request`]) and only FixedAddr-v4 STUN servers are targeted (UseDns
/// nodes are skipped by [`Multiderp::stun_servers_v4`] to avoid a DNS-leak / second egress). This
/// complements — does not replace — the disco pong-harvest reflexive path; if the derp map lists
/// no v4 STUN servers the request list is empty and we simply fall back to pong-harvest.
async fn run_stun_prober(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    multiderp: ActorRef<Multiderp>,
    stun_cursor: Arc<Mutex<usize>>,
    activity: DatapathActivity,
    force_background_stun: Arc<AtomicBool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    // Re-randomize the delay every cycle (Go re-arms `periodicReSTUNTimer` with a fresh
    // `RandomDurationBetween(20s, 26s)` each time) rather than using a fixed `interval`, so the
    // sweep cadence is jittered and never a deterministic beat. No leading immediate sweep: the
    // disco pong-harvest path already learns reflexives from the first peer ping, so we wait a full
    // jittered delay before the first active sweep (matching Go, whose periodic timer is armed for a
    // future instant, not fired immediately).
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(stun_probe_delay()) => {
                // Skip the sweep when any of Go's ported stop conditions holds — no peers, or a
                // datapath idle past `SESSION_ACTIVE_TIMEOUT` without control's override (see
                // [`should_do_periodic_restun`]). On-wire-equivalent to Go stopping its periodic
                // timer, and auto-resumes with no netmap change the moment a peer appears or
                // traffic returns.
                if !should_do_periodic_restun(&peer_db, &activity, &force_background_stun) {
                    continue;
                }

                // Expire reflexive addresses at the sweep, as Go's `determineEndpoints` does
                // (`wgengine/magicsock/magicsock.go:1405`). Skipped sweeps expire nothing, so an
                // idle node keeps advertising its last addresses.
                sock.expire_reflexive();

                // Best-effort: if multiderp is unavailable just skip this round (pong-harvest
                // still runs), matching how the other loops treat multiderp send errors.
                let servers = match multiderp.ask(multiderp::StunServers).await {
                    Ok((servers,)) => servers,
                    Err(e) => {
                        tracing::trace!(error = %e, "querying stun servers from multiderp");
                        continue;
                    }
                };
                probe_stun_servers_once(&sock, &servers, &stun_cursor).await;
            }
        }
    }
}

/// How long the datapath may be idle before the periodic STUN sweep stops — Go magicsock's
/// `sessionActiveTimeout` (45s, `wgengine/magicsock/magicsock.go`).
///
/// Deliberately longer than the ~20-26s sweep cadence, so a node carrying any traffic at all keeps
/// STUNning and only a genuinely quiet datapath goes silent.
const SESSION_ACTIVE_TIMEOUT: Duration = Duration::from_secs(45);

/// Whether the periodic STUN sweep has a peer to keep a path open for — Go magicsock's
/// `len(c.peerSet) == 0` stop condition, on its own.
///
/// Returns `true` only when a netmap is loaded *and* it has at least one peer. STUN exists to keep
/// our NAT mapping open so peers can reach us directly; with no configured peer there is nobody to
/// reach, so the sweep is pure waste — and, more importantly for parity, a real `tailscaled` falls
/// quiet on STUN in that state (Go stops its `periodicReSTUNTimer`). A node that keeps emitting
/// Binding Requests every ~23s with no peer is a visible "no peer traffic but steady STUN"
/// fingerprint.
///
/// This is the arm the **on-demand** sweeps ([`DirectManager::re_stun`],
/// [`DirectManager::rebind_and_reprobe`]) use, and only that arm: Go gates on
/// `shouldDoPeriodicReSTUNLocked` inside `periodicReSTUN` alone, so an explicit `Conn.ReSTUN` after
/// a link change re-probes whatever the datapath has been doing. The periodic sweep's full gate is
/// [`should_do_periodic_restun`], which adds the idle arm on top of this one.
///
/// Factored out of [`run_stun_prober`]'s loop so the gate is unit-testable without the actor/timer
/// machinery, mirroring [`probe_stun_servers_once`]. Uses the same `peer_db` snapshot discipline as
/// [`run_call_me_maybe`] (`poisoned_read`, fail-quiet when no netmap is loaded).
fn stun_probe_should_run(peer_db: &RwLock<Option<Arc<PeerDb>>>) -> bool {
    let db = poisoned_read(peer_db);
    db.as_ref().is_some_and(|db| !db.peers().is_empty())
}

/// Whether the **periodic** STUN sweep should run this round — the fork's
/// `shouldDoPeriodicReSTUNLocked`.
///
/// Go's version has four stop conditions. Two are ported here:
///
/// 1. **No peers** — [`stun_probe_should_run`], above.
/// 2. **Datapath idle past [`SESSION_ACTIVE_TIMEOUT`]** — `idleFor > sessionActiveTimeout`, where
///    Go's `idleFunc` is the TUN device's `IdleDuration` (wired in `wgengine/userspace.go`). Here it
///    is [`DatapathActivity::idle_duration`], fed by the one overlay->dataplane seam every datapath
///    send crosses. Without this arm a node with peers and no traffic STUNs the derp map's STUN
///    servers every ~23s for its entire life, which is the same "steady STUN with no peer traffic"
///    fingerprint arm 1 exists to avoid — a real `tailscaled` falls quiet 45s after the last packet.
///
/// The idle arm has exactly one override, ported with it: when control sets the `debug-always-stun`
/// node attribute ([`Node::force_background_stun`](ts_control::Node::force_background_stun), Go's
/// `controlknobs.Knobs.ForceBackgroundSTUN`) an idle datapath no longer stops the sweep. It
/// overrides nothing else — arm 1 returns first, so a peerless node stays quiet either way, exactly
/// as in Go. The override exists because the idle stop takes away today's behaviour, and this is
/// control's only way to ask for it back.
///
/// Go's other two arms are **not** ported:
///
/// * **Zero private key** (`c.privateKey.IsZero()`, "not running") is structurally impossible in
///   this tree and is recorded here rather than implemented: the underlay socket is bound with a
///   real disco/node key pair before [`run_stun_prober`] is ever spawned (see the
///   [`bind_underlay_addr`] call in `on_start`, whose failure path leaves the manager inert with no
///   prober at all), so there is no state in which this task runs without a key.
/// * **Network down / homeless** (`c.networkDown()`, `c.homeless`) needs an OS link-state backend
///   `ts_netmon` does not have yet; it is deliberately left out rather than faked from something
///   weaker, since guessing "the network is down" wrongly would stop STUN on a working node.
fn should_do_periodic_restun(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    activity: &DatapathActivity,
    force_background_stun: &AtomicBool,
) -> bool {
    if !stun_probe_should_run(peer_db) {
        return false;
    }

    if activity.idle_duration() > SESSION_ACTIVE_TIMEOUT {
        // Control asked for the background sweep regardless of idleness (Go's
        // `ForceBackgroundSTUN` knob). `Relaxed`: the flag is a single independent bool written by
        // the actor on each netmap and read here on a ~23s cadence; it orders nothing else.
        return force_background_stun.load(Ordering::Relaxed);
    }

    true
}

/// Send one STUN Binding Request per server for as much of `servers` as the socket will admit this
/// round, resuming from — and advancing — `cursor`.
///
/// The round is sized by [`MagicSock::stun_in_flight_remaining`] rather than by the server list.
/// `send_stun_request` records a transaction id per request and drops anything past its in-flight
/// cap *silently*, so a blind `for server in servers` fan-out over a list longer than that cap
/// emits nothing at all for every entry past it. A real derp map lists well over a cap's worth of
/// FixedAddr-v4 STUN servers (one per server node, across every region), the list order is stable,
/// and a round's sends all land inside the same microsecond — no response can free a slot mid-round
/// — so the blind form probed the same head every sweep and never once reached the tail. `cursor`
/// makes the window rotate: each round resumes where the last stopped, so every server in the list
/// is probed within a few rounds and a head of unreachable servers can no longer mask the rest.
///
/// The per-round volume is unchanged (it was already capped, just by a silent drop instead of by
/// the loop bound). A transient io error still just skips that server for this round rather than
/// aborting the sweep.
///
/// `cursor`'s lock is held for the **whole** round — the budget query, the sends it sizes, and the
/// advance — because two sweeps can run at once: the periodic [`run_stun_prober`] task and
/// [`DirectManager::stun_sweep_once`] inside the actor handler are separate tasks, and the actor
/// mailbox orders actor messages only against each other, not against that task. Reading the cursor
/// and writing it back as two steps let the pair interleave, and both interleavings hurt:
///
/// - Both rounds read the same cursor, so both address the same window and the second round's sends
///   are all silently dropped by the now-full in-flight set — an on-demand `re_stun` that emits
///   nothing while the tail it was meant to reach stays unprobed.
/// - The round that started first advances the cursor, then the round that read the stale cursor
///   stores its own `next` over it and *rewinds* the rotation — by however much the first round had
///   already consumed, and all the way to the head when the first round had consumed the whole
///   budget (the late round then sees budget zero, sends nothing, and parks the cursor back at
///   `start`). Either way it reinstates the tail starvation the cursor exists to prevent.
///
/// Holding the lock across the sends also restores the premise
/// [`MagicSock::stun_in_flight_remaining`] documents: with one round at a time we really are the
/// only inserter between the budget query and the sends, so a round sized by that budget still never
/// trips the fail-safe drop. A sweep that arrives while another is in flight waits, then finds the
/// in-flight set full, sends nothing and leaves the cursor where the first round left it — the
/// pre-existing "an on-demand sweep within `STUN_TX_TTL` of a periodic one is a no-op" behaviour,
/// now reached without corrupting the rotation. The wait is bounded by one round of UDP sends.
///
/// Factored out of [`run_stun_prober`]'s sweep loop so the per-sweep fan-out (including the
/// empty-list no-op when the derp map lists no FixedAddr-v4 STUN servers) is unit-testable without
/// the actor/timer machinery.
async fn probe_stun_servers_once(sock: &MagicSock, servers: &[SocketAddr], cursor: &Mutex<usize>) {
    // Control put this node in TCP-443-only mode: netcheck's UDP arm is not planned at all, so the
    // round emits nothing and the rotation does not move. Go's netcheck does the same at the same
    // altitude — `runProbes` skips `makeProbePlan` entirely when the knob is set, and skips the ICMP
    // latency probes with it, leaving a report built from its HTTPS measurements alone. This tree's
    // netcheck (`ts_netcheck`) is HTTPS-only by construction — it has no STUN and no ICMP arm at all
    // — so the DERP-latency report it produces is already exactly that report, and the sweep here is
    // the whole of the UDP half that has to stop.
    //
    // `send_stun_request` refuses again underneath this (with `Error::OnlyTcp443`), which is Go's
    // shape too: both the plan and the send check the knob. Skipping here as well keeps the refusal
    // out of the per-server error log, so a skipped probe is never mistaken for a failed one.
    if sock.only_tcp_443() {
        return;
    }

    let mut cursor = cursor.lock().await;
    let (window, next) = stun_probe_window(servers, *cursor, sock.stun_in_flight_remaining());
    for s in window {
        if let Err(e) = sock.send_stun_request(s).await {
            tracing::trace!(error = %e, server = %s, "sending stun binding request");
        }
    }
    *cursor = next;
}

/// The servers one sweep round should probe — at most `budget` of them, starting at `cursor` and
/// wrapping — together with the cursor the next round resumes from.
///
/// Pure so the rotation is unit-testable without a socket: `budget` is the caller's live in-flight
/// budget ([`MagicSock::stun_in_flight_remaining`]) and `cursor` the value the previous round
/// returned. `cursor` is taken modulo the list length, so a derp map that shrinks between rounds
/// cannot push it out of range. `budget` is clamped to the list length so no server is probed twice
/// in one round. An empty list yields an empty round and resets the cursor.
fn stun_probe_window(
    servers: &[SocketAddr],
    cursor: usize,
    budget: usize,
) -> (Vec<SocketAddr>, usize) {
    if servers.is_empty() {
        return (Vec::new(), 0);
    }
    let start = cursor % servers.len();
    let take = budget.min(servers.len());
    let window = (0..take)
        .map(|i| servers[(start + i) % servers.len()])
        .collect();
    (window, (start + take) % servers.len())
}

/// Periodically re-evaluate our own candidate endpoints and publish them on the bus when they
/// change, so control can be told where peers may reach us directly. Only republishes on a real
/// change to avoid spamming control with redundant side-band map requests.
///
/// A change is a change in the ordered endpoint list, in the STUN facts or in the port-mapping
/// facets. Go compares endpoints with the order-insensitive `endpointSetsEqual` and the NetInfo
/// facts with `BasicallyEqual`; the STUN group here is sorted so the ordered comparison is stable.
/// The list is published in priority order. A port-mapper state change (`port_map_rx`) wakes the loop at once instead of waiting for
/// the 5 s tick, which stays as the fallback for reflexive addresses learned from pongs.
///
/// Reflexive (STUN-equivalent) endpoints come solely from the disco pong-harvest path on the one
/// bound socket (peers echo our public `src`); we deliberately do **not** run a netcheck-style
/// multi-socket prober for self-endpoint discovery. Such a prober binds its own sockets (including
/// an IPv6 `[::]:0` egress that violates the IPv4-only invariant), so its reflexive mapping would be
/// both a different NAT path and a potential IPv6 leak — which is why the old `ts_netcheck`
/// `StunProber` was removed entirely rather than left dormant in the production binary. Pong-harvest
/// is the leak-safe, parity-correct source for Tier 1.
async fn run_advertiser<F, Fut>(
    sock: Arc<MagicSock>,
    mut port_map_rx: tokio::sync::watch::Receiver<Option<ts_control::PortMapFacets>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    publish: F,
) where
    F: Fn(EndpointAdvertisement) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let mut interval = tokio::time::interval(ADVERTISE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last: Option<EndpointAdvertisement> = None;
    let mut port_map_open = true;

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = interval.tick() => {}
            r = port_map_rx.changed(), if port_map_open => {
                // The driver is gone (port mapper off or stopped): keep the tick only.
                port_map_open = r.is_ok();
            }
        }
        let adv = EndpointAdvertisement::current(&sock, *port_map_rx.borrow_and_update());
        if last.as_ref() == Some(&adv) {
            continue;
        }
        last = Some(adv.clone());
        publish(adv).await;
    }
}

/// Where `CallMeMaybe`s are relayed: [`Multiderp`] in production, a recorder in tests.
trait DiscoRelay: Send + Sync {
    /// The DERP region to reach `node` on when the netmap gave none for it.
    fn region_for_node(
        &self,
        node: NodePublicKey,
    ) -> impl Future<Output = Option<ts_derp::RegionId>> + Send;

    /// Relay the sealed disco `frame` to `peer` through `region`.
    fn send_disco(
        &self,
        peer: NodePublicKey,
        region: ts_derp::RegionId,
        frame: Vec<u8>,
    ) -> impl Future<Output = ()> + Send;
}

impl DiscoRelay for ActorRef<Multiderp> {
    async fn region_for_node(&self, node: NodePublicKey) -> Option<ts_derp::RegionId> {
        // PeerId lookup + region inference both live in multiderp; ask it.
        match self.ask(multiderp::RegionForNode { node }).await {
            Ok(region) => region,
            Err(e) => {
                tracing::trace!(error = %e, "inferring call-me-maybe relay region");
                None
            }
        }
    }

    async fn send_disco(&self, peer: NodePublicKey, region: ts_derp::RegionId, frame: Vec<u8>) {
        if let Err(e) = self
            .tell(multiderp::SendDisco {
                peer,
                region,
                frame,
            })
            .await
        {
            tracing::trace!(error = %e, "relaying call-me-maybe to multiderp");
        }
    }
}

/// Whether `eps` holds a candidate a remote peer could reach across the internet: a STUN
/// reflexive address or a port mapping. (This gate is a Rust addition; Go's `enqueueCallMeMaybe`
/// sends whatever endpoints it last determined.)
fn has_reflexive_candidate(eps: &[SelfEndpoint]) -> bool {
    eps.iter().any(|e| {
        matches!(
            e.ty,
            ts_magicsock::SelfEndpointType::Stun | ts_magicsock::SelfEndpointType::PortMapped
        )
    })
}

/// Whether a `CallMeMaybe` from us is worth sending at all.
///
/// A CallMeMaybe is only actionable to a remote peer if we have a reflexive (STUN-discovered) or
/// port-mapped candidate it can actually reach across the internet; a purely local LAN address is
/// useless to relay over DERP. See [`has_reflexive_candidate`].
fn have_reflexive(sock: &MagicSock) -> bool {
    has_reflexive_candidate(&sock.self_endpoints())
}

/// Seal a `CallMeMaybe` to `disco` and relay it to `node_key` over DERP.
///
/// The relay region is the peer's netmap home region when control supplied one, else the inferred
/// region from [`Multiderp::region_for_peer`] (an observed route, or our own home region as a last
/// resort) — the same connectivity-floor inference the route updater uses, so a peer whose netmap
/// carried no region can still be prompted to open a direct path (issue #24: without this the
/// WireGuard floor came up over DERP but the direct upgrade was never even attempted for a
/// no-region peer). The frame carries our [`MagicSock::self_endpoints`] — the same set advertised
/// to control — so no host-identifying address beyond that is disclosed.
async fn send_call_me_maybe(
    sock: &MagicSock,
    relay: &impl DiscoRelay,
    node_key: NodePublicKey,
    disco: DiscoPublicKey,
    netmap_region: Option<ts_derp::RegionId>,
) {
    let region = match netmap_region {
        Some(region) => Some(region),
        None => relay.region_for_node(node_key).await,
    };
    let Some(region) = region else {
        // No region from netmap, no observed route, no home region yet: nothing to relay through
        // this round. Recovered on the next cadence once one appears.
        return;
    };

    let frame = match sock.seal_call_me_maybe(&disco) {
        Ok(frame) => frame,
        Err(e) => {
            tracing::trace!(error = %e, "sealing call-me-maybe");
            return;
        }
    };

    relay.send_disco(node_key, region, frame).await;
}

/// Periodically send a `CallMeMaybe` over DERP to each peer with recent traffic that has no
/// confirmed direct path yet, prompting it to disco-ping our candidate endpoints so a direct path
/// can open.
///
/// Gated on [`MagicSock::best_addr`] being `None`: once a path is confirmed we stop relaying to
/// that peer, so this never spams DERP for peers that are already direct. Gated on
/// [`MagicSock::is_peer_active`] too: Go only sends a `CallMeMaybe` from `sendDiscoPingsLocked`,
/// which runs from `endpoint.send` and `endpoint.heartbeat`, both driven by traffic. A peer we
/// exchange nothing with is left on DERP rather than prompted every few seconds forever.
///
/// We only target peers that have a disco key; see [`send_call_me_maybe`] for the relay region.
async fn run_call_me_maybe(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    relay: impl DiscoRelay,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(ADVERTISE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = interval.tick() => {
                // Skip direct DERP `CallMeMaybe` endpoint advertisements when `relay-only`
                // forbids direct UDP paths or before we have a reflexive/port-mapped candidate.
                if !sock.path_policy().allows_direct() || !have_reflexive(&sock) {
                    continue;
                }

                // Snapshot the targets under the read lock, then release it before any await.
                // `region` is the netmap home region when control gave one, else `None` to be
                // resolved via the fallback (outside the lock — it's an actor `ask`). We keep the
                // peer either way so a no-region peer is still prompted to go direct.
                let now = discovery_now();
                let targets: Vec<(
                    NodePublicKey,
                    DiscoPublicKey,
                    Option<DiscoPublicKey>,
                    Option<ts_derp::RegionId>,
                )> = {
                    let db = poisoned_read(&peer_db);
                    let Some(db) = db.as_ref() else { continue; };

                    db.peers()
                        .iter()
                        .filter_map(|(peer_id, node)| {
                            let disco = node.disco_key?;
                            // Only prompt peers with traffic that don't already have a confirmed
                            // direct path.
                            if !sock.is_peer_active(&disco, now) || sock.best_addr(&disco).is_some() {
                                return None;
                            }
                            Some((
                                node.node_key,
                                disco,
                                db.inactive_disco_key(*peer_id),
                                node.derp_region,
                            ))
                        })
                        .collect()
                };

                for (node_key, disco, inactive_disco, netmap_region) in targets {
                    send_call_me_maybe(&sock, &relay, node_key, disco, netmap_region).await;
                    if let Some(alt) = inactive_disco.filter(|k| *k != disco) {
                        send_call_me_maybe(&sock, &relay, node_key, alt, netmap_region).await;
                    }
                }
            }
        }
    }
}

/// Start path discovery for a peer the moment traffic with it resumes — Go magicsock's
/// `endpoint.send`, which arms the heartbeat (`noteTxActivityExtTriggerLocked`) and, with no
/// trusted direct path, pings the peer's candidates and sends a `CallMeMaybe` straight away
/// (`sendDiscoPingsLocked(now, true)`).
///
/// The traffic is reported by [`PeerActivity`], fed by every underlay. Each report marks the peer
/// active on the magicsock, which keeps the periodic pinger and `CallMeMaybe` loop running for it
/// for the next 45s. A peer that was idle until now is also probed here at once, so its first
/// packets leave DERP within a round trip rather than after the next pinger and `CallMeMaybe`
/// ticks.
///
/// Unlike Go, which re-runs discovery on every send while the direct path is untrusted
/// (endpoint.go:1066-1071), only the idle-to-active edge is handled here; a trust lapse during an
/// active session is picked up by the next pinger tick (`PING_INTERVAL`, 2 s) and the
/// `CallMeMaybe` loop (5 s), so the extra delay over Go is at most about 2 s.
async fn run_discovery_on_traffic(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    activity: PeerActivity,
    relay: impl DiscoRelay,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let batch = tokio::select! {
            _ = shutdown.changed() => break,
            batch = activity.next_batch() => batch,
        };
        for peer in batch.active {
            discover_on_traffic(&sock, &peer_db, &relay, peer).await;
        }
        for peer in batch.probe {
            probe_after_handshake_response(&sock, &peer_db, peer).await;
        }
    }
}

/// One peer this node just sent a WireGuard handshake response to (see
/// [`PeerActivityBatch::probe`](crate::dataplane::PeerActivityBatch::probe)).
///
/// The peer initiated a session with us. If this node has never pinged it, it holds no trusted
/// direct path, so the response is routed to DERP; with no DERP reachable it is lost, and the
/// initiator retries every 5 s and eventually gives up, even though it can reach us directly. Go
/// avoids this because `endpoint.send` runs discovery for every packet sent without a trusted
/// direct path, the response included (endpoint.go:1066-1071). This fork does not count handshakes
/// as traffic (persistent keepalives make idle sessions rekey every few minutes, see
/// [`PeerActivity`]), so this pings the initiator's candidates once instead: our own pong confirms
/// a path well inside the initiator's next retry, and the response to that retry goes direct.
///
/// Deliberately narrower than [`discover_on_traffic`]: the peer is not marked active and no
/// `CallMeMaybe` is sent, and `send_discovery_pings` sends nothing when a trusted direct path
/// already exists and floors each candidate at one ping per 5 s. An idle session that merely
/// rekeys therefore costs at most one ping per candidate, not a 45 s discovery window.
async fn probe_after_handshake_response(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    peer: PeerId,
) {
    let disco = {
        let db = poisoned_read(peer_db);
        db.as_ref()
            .and_then(|db| db.get(&peer).and_then(|(_, node)| node.disco_key))
    };
    let Some(disco) = disco else {
        return;
    };
    match sock.send_discovery_pings(&disco, discovery_now()).await {
        Ok(0) => {}
        Ok(sent) => tracing::debug!(
            %disco,
            sent,
            "answered a handshake without a trusted direct path; probing the initiator"
        ),
        Err(e) => tracing::debug!(error = %e, %disco, "probing the initiator after a handshake"),
    }
}

/// One peer's report for [`run_discovery_on_traffic`].
///
/// The `CallMeMaybe` goes only when at least one ping went out, as Go's `sendDiscoPingsLocked`
/// requires (`sentAny`, endpoint.go:1394). It is not gated on a reflexive address: Go sends the
/// `CallMeMaybe` with whatever endpoints it last learned (magicsock.go:2680-2685), re-STUNing first
/// only when they are older than 27 s (magicsock.go:2662-2677). The re-STUN is left to the
/// periodic prober here; the periodic `CallMeMaybe` loop keeps its reflexive gate so a peer that
/// can never go direct is not prompted every 5 s.
async fn discover_on_traffic(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    relay: &impl DiscoRelay,
    peer: PeerId,
) {
    let target = {
        let db = poisoned_read(peer_db);
        db.as_ref().and_then(|db| {
            let (_, node) = db.get(&peer)?;
            Some((
                node.node_key,
                node.disco_key?,
                db.inactive_disco_key(peer),
                node.derp_region,
            ))
        })
    };
    let Some((node_key, disco, inactive_disco, netmap_region)) = target else {
        return;
    };

    let now = discovery_now();
    let _was_idle = sock.note_peer_activity(&disco, now);
    if sock.best_addr(&disco).is_some() {
        // A trusted direct path already exists; the pinger's heartbeat keeps it.
        return;
    }

    let sent = match sock.send_discovery_pings(&disco, now).await {
        Ok(sent) => {
            tracing::trace!(%disco, sent, "traffic resumed; starting path discovery");
            sent
        }
        Err(e) => {
            tracing::debug!(error = %e, %disco, "starting path discovery on traffic");
            0
        }
    };
    if sent > 0 {
        send_call_me_maybe(sock, relay, node_key, disco, netmap_region).await;
        if let Some(alt) = inactive_disco.filter(|k| *k != disco) {
            send_call_me_maybe(sock, relay, node_key, alt, netmap_region).await;
        }
    }
}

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
        // One rotation shared by the periodic prober task and the actor's on-demand sweeps, so the
        // two advance through the derp map's STUN servers together instead of each restarting at
        // the head (see `probe_stun_servers_once`).
        let stun_cursor: Arc<Mutex<usize>> = Default::default();
        let mut tasks = JoinSet::new();

        // The disco<->node-key binding verifier: an inbound disco ping must present the node key
        // control bound to its disco key, or `handle_disco` drops it (fail closed). Closed over a
        // live handle to `peer_db` so it tracks netmap changes (revocations take effect at once).
        //
        // A frame that arrives under the peer's *other* known disco key is accepted too, and the
        // sighting is forwarded to the peer tracker over `observed_tx` so that key becomes the one
        // we send to (Go `endpoint.checkAndUpdateDiscoKey`).
        let (observed_tx, observed_rx) = tokio::sync::mpsc::unbounded_channel();
        tasks.spawn(run_disco_key_observer(
            observed_rx,
            env.clone(),
            env.shutdown.clone(),
        ));

        let verifier_db = peer_db.clone();
        let binding_verifier: BindingVerifier = Arc::new(move |disco, claimed_node_key| {
            verify_binding(&verifier_db, &observed_tx, disco, claimed_node_key)
        });

        // The one netmap fact the inbound `CallMeMaybeVia` gate needs: the sending peer's
        // `Node.Cap`. `MagicSock` holds no netmap, so it cannot evaluate Go's
        // `capVerIsRelayCapable(n.Cap())` itself; this closure is the live read that lets it. A
        // peer that leaves the netmap resolves to `None` and is treated as not relay capable.
        let cap_db = peer_db.clone();
        let peer_cap_version: PeerCapVersionLookup =
            Arc::new(move |node_key| peer_cap_version_of(&cap_db, node_key));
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
        let sock = match bind_underlay_addr(
            env.enable_ipv6,
            // The pinned WireGuard/disco port (`Config::wireguard_listen_port`), or `0` for an
            // OS-chosen ephemeral port (today's default). A pinned-but-taken port falls back to
            // ephemeral inside `bind_underlay_addr` so a collision never fails bring-up.
            env.wireguard_listen_port.unwrap_or(0),
            // `.clone()`: the disco private key is no longer `Copy` and `env` is shared (`Arc`),
            // so clone it out for the bind. `node_keys.public` is a `Copy` public key.
            env.keys.disco_keys.private.clone(),
            initial_node_pub,
        )
        .await
        {
            Ok(sock) => Arc::new(
                sock.with_enable_ipv6(env.enable_ipv6)
                    .with_binding_verifier(binding_verifier)
                    .with_peer_cap_version(peer_cap_version)
                    .with_relay_alloc_authorizer(relay_alloc_authorizer),
            ),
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
                    peer_activity: env.peer_activity.clone(),
                    self_node,
                    cap_grants_rx: env.cap_grants_rx.clone(),
                    disco_private,
                    enable_ipv6,
                    #[cfg(feature = "portmapper")]
                    portmap: None,
                    tasks,
                });
            }
        };

        let (transport_id, from_dataplane, to_dataplane) =
            dataplane.ask(NewUnderlayTransport).await?;

        tasks.spawn(run_direct_rx(
            sock.clone(),
            peer_db.clone(),
            peer_db_gen.clone(),
            to_dataplane,
            env.shutdown.clone(),
        ));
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
        if let Ok(mut slot) = env.latest_endpoints.lock() {
            *slot = Some(EndpointAdvertisement::current(&sock, None));
        }
        let advertiser_env = env.clone();
        tasks.spawn(run_advertiser(
            sock.clone(),
            port_map_rx,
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
            env.cap_grants_rx.clone(),
            env.exit_node_rx.clone(),
            multiderp.clone(),
            env.shutdown.clone(),
        ));
        tasks.spawn(run_call_me_maybe(
            sock.clone(),
            peer_db.clone(),
            multiderp,
            env.shutdown.clone(),
        ));

        #[cfg(feature = "portmapper")]
        let portmap = env.port_mapper.as_ref().map(|settings| {
            let mapper = match &settings.factory {
                Some(f) => f(),
                None => crate::portmap::system_client(&settings.options),
            };
            let handle = crate::portmap::PortmapHandle::new(mapper);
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
                restun_delay: stun_probe_delay,
                poll: crate::portmap::POLL_INTERVAL,
                shutdown: env.shutdown.clone(),
            }));
            handle
        });
        #[cfg(not(feature = "portmapper"))]
        drop(port_map_tx);

        Ok(Self {
            sock: Some(sock),
            transport_id: Some(transport_id),
            peer_db,
            peer_db_gen,
            multiderp: multiderp_for_field,
            stun_cursor,
            force_background_stun,
            peer_activity: env.peer_activity.clone(),
            self_node,
            cap_grants_rx: env.cap_grants_rx.clone(),
            disco_private,
            enable_ipv6,
            #[cfg(feature = "portmapper")]
            portmap,
            tasks,
        })
    }
}

/// A peer whose *active* disco key changed between two consecutive peer-db snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiscoKeyRotation {
    node_key: NodePublicKey,
    previous: DiscoPublicKey,
    current: DiscoPublicKey,
}

/// The peers whose active disco key changed from `previous` to `current`.
///
/// The active key is decided in `peer_tracker` — control's netmap key, a TSMP-advertised one, or
/// whichever of the two `EndpointDisco` holds active — and reaches this actor only as the resolved
/// `Node::disco_key` on the published snapshot. Diffing two consecutive snapshots therefore catches
/// every transition, whatever decided it, without a second channel that each new decision site would
/// have to remember to use. Snapshots arrive in order through this actor's mailbox, so the previous
/// one is exactly the state the magicsock was last reconciled against.
///
/// Only a genuine rotation is reported — a peer that had a key and now has a *different* one:
///
/// - Nodes are matched by **node key**, mirroring Go's peer map. A peer that rotated its node key is
///   a new endpoint upstream, and gets no path state carried over here either.
/// - Acquiring a first disco key (`None` -> `Some`) is not a rotation: there is no path state
///   established under an earlier key, and any state that does exist under the new key was
///   confirmed under that key by an inbound ping, so invalidating it would drop a good path.
/// - Losing a key (`Some` -> `None`) is not one either: with no active key the peer has no path
///   state to carry, and `MagicSock::retain_peers` drops the old entry on this same update.
fn disco_key_rotations(previous: Option<&PeerDb>, current: &PeerDb) -> Vec<DiscoKeyRotation> {
    let Some(previous) = previous else {
        // First snapshot: nothing was reconciled before it, so nothing can have rotated.
        return Vec::new();
    };

    current
        .peers()
        .values()
        .filter_map(|node| {
            let current_key = node.disco_key?;
            let (_, was) = previous.get(&node.node_key)?;
            let previous_key = was.disco_key?;
            (previous_key != current_key).then_some(DiscoKeyRotation {
                node_key: node.node_key,
                previous: previous_key,
                current: current_key,
            })
        })
        .collect()
}

impl Message<Arc<ts_control::StateUpdate>> for DirectManager {
    type Reply = ();

    /// Track the two node attributes control aims at this node's UDP underlay, both refreshed from
    /// `nm.SelfNode`'s cap map on every netmap exactly as Go refreshes its `controlknobs.Knobs`:
    ///
    /// * `debug-always-stun` (Go `Knobs.ForceBackgroundSTUN`) — the only override on the periodic
    ///   STUN sweep's idle stop condition.
    /// * `only-tcp-443` (Go `Knobs.OnlyTCP443`, pushed to magicsock by `ipn/ipnlocal`'s
    ///   `b.MagicConn().SetOnlyTCP443`) — this network alarms on anything that is not TCP/443, so
    ///   the socket must stop emitting UDP altogether and every peer rides DERP. Pushed onto the
    ///   [`MagicSock`] here because that is the chokepoint the refusal lives at; when the underlay
    ///   bind failed (`sock == None`) the node is already DERP-only and there is nothing to silence.
    ///
    /// A response that carries no self node leaves both flags alone rather than clearing them:
    /// control sends field-level and peer-only updates on the same stream, and reading "this
    /// response had no self node" as "control withdrew the attribute" would silently flip a knob off
    /// mid-session — for `only-tcp-443` that would put UDP back on a network that alarms on it. A
    /// response that *does* restate the self node without the attribute is control withdrawing it,
    /// and UDP resumes with no restart (Go's `SetOnlyTCP443` is live too).
    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if let Some(node) = msg.node.as_ref() {
            *poisoned_write(&self.self_node) = Some(node.clone());
        }
        apply_self_node_knobs(
            msg.node.as_ref(),
            &self.force_background_stun,
            self.sock.as_deref(),
        );
        // `only-tcp-443` stops the port mapper's LAN sends too, synchronously and deletes
        // included. Go passes `onlyTCP443` as the portmapper's disable-all knob, which blocks
        // only new creates and probes: Go keeps advertising the cached mapping and still releases
        // it on Close.
        #[cfg(feature = "portmapper")]
        if let (Some(node), Some(pm)) = (msg.node.as_ref(), &self.portmap) {
            pm.set_only_tcp_443(node.only_tcp_443());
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
        sock.set_only_tcp_443(self_node.only_tcp_443());
    }
}

/// Disco-ping every candidate of each peer left without a confirmed path by a disco-key
/// rotation, now rather than on the next pinger tick. Returns the number of pings that left the
/// socket (the caller logs it; the count is what the test asserts on).
///
/// This is what keeps a rotation cheap. `PeerPaths::invalidate_disco_path` drops the trust window,
/// so `MagicSock::best_addr` reports no direct path and the route updater relays the peer over DERP
/// until a fresh pong lands. Upstream covers that gap differently — `addrForSendLocked`
/// (`wgengine/magicsock/endpoint.go`) returns the retained-but-untrusted `bestAddr` *and* the DERP
/// address, so a packet goes over both while the path is re-confirmed — which this tree cannot do:
/// the dataplane routes each peer through exactly one underlay transport
/// (`route_updater::overlay_direct`). What it can do is make the re-confirmation prompt. Without
/// this, nothing re-probes a rotated peer until the next `PING_INTERVAL` tick, so the detour is
/// up to a ping interval *plus* the round trip; with it, the pong is in flight before the netmap
/// handler returns.
///
/// It is the same event-driven trigger a `CallMeMaybe` gets, for the same reason: an event has just
/// told us this peer's path must be re-established now. For a peer whose state was carried over,
/// what it borrows from that trigger is the *immediacy*, not the floor bypass —
/// `invalidate_disco_path` has already cleared every `last_ping`, so nothing is floored. For a peer
/// that reached us under its new key first, nothing cleared those stamps and the bypass does the
/// work, exactly as it does for a `CallMeMaybe`. Rotations are rare and the fan-out is bounded by
/// the peer's candidate set, so the pings stay well inside a stock client's disco volume.
///
/// A send failure is logged and skipped, never retried here: the periodic pinger is still running
/// and will re-probe the peer on its own cadence, so a transient socket error costs the prompt
/// re-confirmation, not the path.
async fn reprobe_rotated_peers(sock: &MagicSock, rotated: &[DiscoPublicKey]) -> usize {
    let mut sent = 0;
    for peer in rotated {
        match sock.send_pings_to_peer_now(peer).await {
            Ok(n) => sent += n,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "re-probing a peer whose disco key changed; it stays on DERP until the \
                     periodic pinger re-confirms a path",
                );
            }
        }
    }
    sent
}

impl Message<Arc<PeerState>> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        // Reconcile, don't just add: control is authoritative for each peer's underlay endpoints,
        // so an address it stops advertising must be pruned (otherwise a revoked/reassigned addr
        // stays a ping candidate forever and could be re-confirmed as a direct path). Peers that
        // leave the netmap entirely are dropped so both path and attribution maps stay bounded.
        //
        // When the underlay bind failed at startup (`sock == None`) we're inert/DERP-only: there is
        // no socket to reconcile endpoints against, so skip it. We still keep `peer_db` current for
        // any other consumers and so the manager recovers no worse than the route-updater's
        // DERP-only path.
        if let Some(sock) = self.sock.as_ref() {
            // Control's `silent-disco` attribute, off the self node this snapshot was built from.
            // Pushed BEFORE the reconcile below so a peer whose path state is created by that
            // reconcile is created already silent, rather than heartbeating until the next netmap.
            // This is Go's ordering too: `updateNetmapLocked` carries `debugFlagsLocked()` into the
            // `updateFromNode` that creates or refreshes each endpoint.
            sock.set_silent_disco(msg.silent_disco);

            // A peer whose active disco key changed keeps its path state, minus the trust window —
            // Go `endpoint.changedActiveDiscoLocked`. This must run BEFORE the reconcile and prune
            // below: those are keyed by the peer's *current* disco key, so the old key's entry would
            // otherwise be deleted whole by `retain_peers` and the peer would have to rediscover
            // every endpoint from scratch. See `disco_key_rotations` for why the previous snapshot
            // is the signal.
            let rotations = {
                let previous = poisoned_read(&self.peer_db);
                disco_key_rotations(previous.as_deref(), &msg.peers)
            };
            let mut needs_probe = Vec::new();
            for rotation in rotations {
                tracing::info!(
                    node_key = %rotation.node_key,
                    previous = %rotation.previous,
                    current = %rotation.current,
                    "peer disco key changed; dropping the direct path built under the old key",
                );
                if sock.changed_active_disco(&rotation.previous, &rotation.current) {
                    needs_probe.push(rotation.current);
                }
            }

            let mut live = HashSet::new();
            for (peer_id, node) in msg.peers.peers() {
                let Some(disco) = node.disco_key else {
                    continue;
                };
                live.insert(disco);
                sock.set_netmap_endpoints(disco, node.underlay_addresses.iter().copied());
                sock.set_peer_inactive_disco(disco, msg.peers.inactive_disco_key(*peer_id));
            }
            sock.retain_peers(&live);

            // Re-probe every peer left without a confirmed path, now rather than on the next
            // periodic tick. Deliberately AFTER the reconcile above so the probe targets the
            // candidate set control just authorized: an endpoint this snapshot revoked is already
            // pruned and is not pinged, and one it just added is.
            let pings = reprobe_rotated_peers(sock, &needs_probe).await;
            if pings > 0 {
                tracing::debug!(
                    pings,
                    peers = needs_probe.len(),
                    "re-probing rotated peers now rather than on the next pinger tick",
                );
            }
        }

        // Forget the traffic record of peers that left the netmap.
        self.peer_activity
            .retain(|peer| msg.peers.get(&peer).is_some());

        let had_peers = stun_probe_should_run(&self.peer_db);
        {
            let mut db = poisoned_write(&self.peer_db);
            *db = Some(msg.peers.clone());
            self.peer_db_gen.fetch_add(1, Ordering::Release);
        }
        if let Some(ref sock) = self.sock {
            relay_driver::revalidate_relay_server_sessions(
                sock,
                &self.peer_db,
                &self.self_node,
                &self.cap_grants_rx,
            );
        }
        // The first peer is a reason to (re)establish the port mapping now.
        #[cfg(feature = "portmapper")]
        if !had_peers
            && stun_probe_should_run(&self.peer_db)
            && let Some(pm) = &self.portmap
        {
            pm.kick();
        }
        #[cfg(not(feature = "portmapper"))]
        let _ = had_peers;
    }
}

#[cfg(test)]
mod tests;
